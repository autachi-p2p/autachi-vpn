//! Bi-directional EndpointID ↔ overlay IPv6 mapping and client routing state.

use std::cmp::Reverse;
use std::collections::BTreeSet;
use std::net::Ipv6Addr;
use std::sync::{Arc, OnceLock};

use arc_swap::ArcSwap;
use dashmap::DashMap;
use iroh::EndpointId;

use crate::access::PeerAccess;
use crate::ports::Ipv6Range;

/// First byte of every mesh address. `02::/8` is part of the IETF-reserved
/// `::/3` space, so it does not collide with routed or ULA addresses.
const MESH_PREFIX: u8 = 0x02;

/// A client-side route: IPv6 ranges accepted from a router peer.
#[derive(Debug, Clone)]
pub struct Route {
    /// The router peer packets are forwarded to.
    pub router: EndpointId,
    /// IPv6 ranges accepted from the router.
    pub ranges: Vec<Ipv6Range>,
}

#[derive(Debug, Clone)]
struct PeerInfo {
    ip: Ipv6Addr,
    access: Arc<PeerAccess>,
}

/// One accepted prefix and the router that accepts it.
#[derive(Debug, Clone, Copy)]
struct RouteEntry {
    router: EndpointId,
    range: Ipv6Range,
}

/// An immutable snapshot of the configured routes, replaced as a whole when
/// the policy changes.
///
/// Route counts are small (one per accepted range, usually a handful), so a
/// flat list scanned linearly is cheaper than a trie's pointer chasing and
/// keeps the policy path trivial. Entries are sorted by descending prefix
/// length, so the first match is the longest one.
#[derive(Default)]
struct RouteTable {
    routes: Vec<RouteEntry>,
    /// Deduplicated ranges in configuration order.
    ranges: Vec<Ipv6Range>,
}

/// The peers this node knows, indexed by key and by mesh address, plus the
/// routes it accepts from router peers.
pub struct Registry {
    /// Address and cached access decision per known peer.
    peers: DashMap<EndpointId, PeerInfo>,
    /// Reverse index for the packet path: mesh address to peer.
    by_ip: DashMap<Ipv6Addr, EndpointId>,
    /// This node's own EndpointID, set once at startup.
    self_endpoint: OnceLock<EndpointId>,
    /// Client-side routes (empty on a router-only node). Readers load the
    /// current snapshot without locking; policy reloads swap the pointer.
    routes: ArcSwap<RouteTable>,
}

impl Default for Registry {
    fn default() -> Self {
        Self::new()
    }
}

impl Registry {
    pub fn new() -> Self {
        Self {
            peers: DashMap::default(),
            by_ip: DashMap::default(),
            self_endpoint: OnceLock::new(),
            routes: ArcSwap::default(),
        }
    }

    // ── Accepted routes ─────────────────────────────────────

    /// Sets which IPv6 ranges this node accepts from which router peers.
    pub fn set_routes(&self, routes: Vec<Route>) {
        let mut table = RouteTable::default();
        for route in &routes {
            for range in &route.ranges {
                table.routes.push(RouteEntry {
                    router: route.router,
                    range: *range,
                });
                if !table.ranges.contains(range) {
                    table.ranges.push(*range);
                }
            }
        }
        // Stable sort: equal-length prefixes keep configuration order, so the
        // first configured router still wins on an exact prefix match.
        table
            .routes
            .sort_by_key(|entry| Reverse(entry.range.prefix_len));
        self.routes.store(Arc::new(table));
    }

    /// The router to forward `dest` to, by longest-prefix match.
    pub fn router_for_dest(&self, dest: &Ipv6Addr) -> Option<EndpointId> {
        self.routes
            .load()
            .routes
            .iter()
            .find(|entry| entry.range.contains(*dest))
            .map(|entry| entry.router)
    }

    /// Whether `ip` lies within a range accepted from `router`.
    pub fn is_routed_source(&self, router: &EndpointId, ip: Ipv6Addr) -> bool {
        self.routes
            .load()
            .routes
            .iter()
            .any(|entry| entry.router == *router && entry.range.contains(ip))
    }

    /// All ranges accepted from any router, deduplicated.
    pub fn routed_ranges(&self) -> Vec<Ipv6Range> {
        self.routes.load().ranges.clone()
    }

    // ── Local identity ──────────────────────────────────────

    pub fn set_self_endpoint(&self, endpoint_id: EndpointId) {
        let _ = self.self_endpoint.set(endpoint_id);
    }

    pub fn self_endpoint(&self) -> Option<EndpointId> {
        self.self_endpoint.get().copied()
    }

    // ── Peer lookup and access ──────────────────────────────

    pub fn get_ip(&self, endpoint_id: EndpointId) -> Option<Ipv6Addr> {
        self.peers.get(&endpoint_id).map(|info| info.ip)
    }

    /// The known peer that owns mesh address `ip`.
    pub fn peer_at(&self, ip: &Ipv6Addr) -> Option<EndpointId> {
        Some(*self.by_ip.get(ip)?)
    }

    pub fn access(&self, endpoint_id: &EndpointId) -> Option<Arc<PeerAccess>> {
        self.peers.get(endpoint_id).map(|info| info.access.clone())
    }

    pub fn is_authorized_peer(&self, endpoint_id: &EndpointId) -> bool {
        self.peers
            .get(endpoint_id)
            .is_some_and(|info| info.access.authorized)
    }

    pub fn peers(&self) -> Vec<EndpointId> {
        self.peers.iter().map(|entry| *entry.key()).collect()
    }

    /// Peers with a cached authorized access decision.
    pub fn authorized_peers(&self) -> Vec<EndpointId> {
        self.peers
            .iter()
            .filter(|entry| entry.value().access.authorized)
            .map(|entry| *entry.key())
            .collect()
    }

    /// Stores the access computed for a peer.
    pub fn set_access(&self, endpoint_id: EndpointId, access: PeerAccess) -> Ipv6Addr {
        let access = Arc::new(access);
        self.upsert(
            endpoint_id,
            |info| info.access = access.clone(),
            || access.clone(),
        )
    }

    /// Makes an endpoint resolvable (DNS AAAA, packet routing) without
    /// granting it access.
    pub fn register_endpoint(&self, endpoint_id: EndpointId) -> Ipv6Addr {
        self.upsert(endpoint_id, |_| {}, Arc::default)
    }

    /// Indexes `endpoint_id` under its mesh address, applying `update` to an
    /// existing entry or creating one with `new_access`. Returns the address.
    fn upsert(
        &self,
        endpoint_id: EndpointId,
        update: impl FnOnce(&mut PeerInfo),
        new_access: impl FnOnce() -> Arc<PeerAccess>,
    ) -> Ipv6Addr {
        let ip = Self::derive_ip(endpoint_id);
        self.by_ip.insert(ip, endpoint_id);
        self.peers
            .entry(endpoint_id)
            .and_modify(update)
            .or_insert_with(|| PeerInfo {
                ip,
                access: new_access(),
            });
        ip
    }

    /// Drop mappings that came from servers snapshots and are no longer present,
    /// except for peers with current access through another source.
    pub fn retain_endpoint_mappings(&self, endpoints: &BTreeSet<EndpointId>) {
        let stale: Vec<EndpointId> = self
            .peers
            .iter()
            .filter(|entry| !entry.value().access.authorized && !endpoints.contains(entry.key()))
            .map(|entry| *entry.key())
            .collect();
        for endpoint in stale {
            if let Some((_, info)) = self.peers.remove(&endpoint) {
                self.by_ip.remove(&info.ip);
            }
        }
    }

    // ── Mesh addresses ──────────────────────────────────────

    /// The mesh address of `endpoint_id`: `MESH_PREFIX` followed by the
    /// key's last 15 bytes. Every node computes the same address for a key,
    /// so no address assignment or exchange is needed.
    pub fn derive_ip(endpoint_id: EndpointId) -> Ipv6Addr {
        let mut octets = [MESH_PREFIX; 16];
        octets[1..].copy_from_slice(&endpoint_id.as_bytes()[17..]);
        Ipv6Addr::from(octets)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(byte: u8) -> EndpointId {
        iroh::SecretKey::from_bytes(&[byte; 32]).public()
    }

    #[test]
    fn mesh_address_is_prefix_plus_key_tail() {
        let endpoint = key(7);
        let octets = Registry::derive_ip(endpoint).octets();
        assert_eq!(octets[0], MESH_PREFIX);
        assert_eq!(&octets[1..], &endpoint.as_bytes()[17..]);
        assert_ne!(Registry::derive_ip(key(8)), Registry::derive_ip(endpoint));
    }

    #[test]
    fn endpoint_mapping_roundtrips() {
        let endpoint = key(1);
        let ip = Registry::derive_ip(endpoint);
        let registry = Registry::new();
        assert_eq!(registry.register_endpoint(endpoint), ip);
        assert_eq!(registry.get_ip(endpoint), Some(ip));
        assert_eq!(registry.peer_at(&ip), Some(endpoint));
    }

    #[test]
    fn access_is_preserved_when_dns_registers_an_endpoint() {
        let endpoint = key(2);
        let registry = Registry::new();
        let access = PeerAccess {
            authorized: true,
            ports: crate::ports::PortSet::none(),
            can_route: false,
        };
        let ip = registry.set_access(endpoint, access);
        assert_eq!(registry.register_endpoint(endpoint), ip);
        assert!(registry.is_authorized_peer(&endpoint));
    }

    #[test]
    fn snapshot_mappings_are_pruned() {
        let endpoint = key(3);
        let registry = Registry::new();
        registry.register_endpoint(endpoint);
        registry.retain_endpoint_mappings(&BTreeSet::new());
        assert!(registry.get_ip(endpoint).is_none());
    }

    #[test]
    fn routed_ranges_use_longest_prefix() {
        let router = key(4);
        let far = Ipv6Range::parse("2001:db8::/32").unwrap();
        let near = Ipv6Range::parse("2001:db8:1::/48").unwrap();
        let registry = Registry::new();
        registry.set_routes(vec![Route {
            router,
            ranges: vec![far, near],
        }]);
        assert_eq!(
            registry.router_for_dest(&"2001:db8:1::1".parse().unwrap()),
            Some(router)
        );
        assert_eq!(
            registry.router_for_dest(&"2001:db8:2::1".parse().unwrap()),
            Some(router)
        );
    }

    #[test]
    fn routed_sources_match_only_their_own_routers_prefixes() {
        let wide = key(5);
        let narrow = key(6);
        let registry = Registry::new();
        registry.set_routes(vec![
            Route {
                router: wide,
                ranges: vec![Ipv6Range::parse("2001:db8::/32").unwrap()],
            },
            Route {
                router: narrow,
                ranges: vec![Ipv6Range::parse("2001:db8:1::/48").unwrap()],
            },
        ]);

        // Overlapping prefixes: each router accepts its own, even when a
        // longer matching prefix belongs to another router.
        let tests = [
            (wide, "2001:db8:1::1", true),
            (narrow, "2001:db8:1::1", true),
            (narrow, "2001:db8:2::1", false),
            (wide, "2001:db9::1", false),
        ];
        for (router, ip, expected) in tests {
            assert_eq!(
                registry.is_routed_source(&router, ip.parse().unwrap()),
                expected,
                "router {router:?} for source {ip}"
            );
        }
    }
}
