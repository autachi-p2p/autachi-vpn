//! Firewall, router and inbound-access rules for root-signed networks.
//!
//! Members (clients and servers) come exclusively from trusted network snapshots. The firewall
//! entries only map a peer's matching networks to exposed ports.

use crate::networks::{NetworkSelector, Networks, RootGrant};
use crate::ports::{LocalhostPorts, PortSet};
use iroh::EndpointId;
use std::sync::RwLock;
use tracing::warn;

/// A set of networks referenced by a firewall or router rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkSelection {
    /// Every trusted network the peer belongs to.
    All,
    /// Only the listed roots or network names.
    Selectors(Vec<NetworkSelector>),
}

impl Default for NetworkSelection {
    fn default() -> Self {
        Self::Selectors(Vec::new())
    }
}

impl NetworkSelection {
    pub fn is_empty(&self) -> bool {
        matches!(self, Self::Selectors(selectors) if selectors.is_empty())
    }

    /// Whether at least one selected network authorizes `peer`; see
    /// [`ZoneState::is_authorized_peer`](crate::networks::ZoneState::is_authorized_peer).
    pub fn matches(&self, peer: EndpointId, dns: &Networks) -> bool {
        match self {
            Self::All => dns.is_authorized_peer(peer),
            Self::Selectors(selectors) => selectors.iter().any(|selector| {
                dns.zone_for_selector(selector)
                    .is_some_and(|zone| zone.is_authorized_peer(peer))
            }),
        }
    }

    fn includes(&self, network: &RootGrant) -> bool {
        match self {
            Self::All => true,
            Self::Selectors(selectors) => selectors.iter().any(|selector| match selector {
                NetworkSelector::Root(root) => *root == network.kid,
                NetworkSelector::Name(name) => *name == network.scope.name,
            }),
        }
    }
}

/// One `firewall:` entry: allow `ports` for members of
/// `networks`.
#[derive(Debug, Clone)]
pub struct FirewallRule {
    pub ports: PortSet,
    pub localhost_ports: LocalhostPorts,
    pub networks: NetworkSelection,
}

/// Cached inbound permissions for one authenticated peer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PeerAccess {
    /// The peer belongs to at least one trusted network (or an open network).
    pub authorized: bool,
    /// Union of the ports allowed by all matching firewall entries.
    pub ports: PortSet,
    /// The peer may use this node as a router.
    pub can_route: bool,
}

/// The configured firewall and routed-network sets.
///
/// The policy can be replaced while the node runs; the daemon serializes
/// replacements and peers' cached permissions are recomputed afterwards.
#[derive(Debug)]
pub struct AccessControl {
    policy: RwLock<AccessPolicy>,
}

#[derive(Debug, Clone, Default)]
struct AccessPolicy {
    firewall: Vec<FirewallRule>,
    routed_networks: NetworkSelection,
}

impl AccessControl {
    pub fn new(firewall: Vec<FirewallRule>, routed_networks: NetworkSelection) -> Self {
        Self {
            policy: RwLock::new(AccessPolicy {
                firewall,
                routed_networks,
            }),
        }
    }

    pub fn set_firewall(&self, firewall: Vec<FirewallRule>) {
        self.policy
            .write()
            .expect("access policy lock poisoned")
            .firewall = firewall;
    }

    pub fn set_routed_networks(&self, routed_networks: NetworkSelection) {
        self.policy
            .write()
            .expect("access policy lock poisoned")
            .routed_networks = routed_networks;
    }

    /// Whether peers may dial this node: it exposes ports or routes for
    /// peers. Outbound-only nodes accept no `autachi-vpn/1` connections.
    pub fn is_reachable(&self) -> bool {
        let policy = self.policy.read().expect("access policy lock poisoned");
        policy.firewall.iter().any(|rule| !rule.ports.is_empty())
            || !policy.routed_networks.is_empty()
    }

    /// The names of the networks that list `endpoint`, this node, as a server
    /// although nobody there can reach anything on it: it neither opens ports
    /// nor routes for them.
    pub fn servers_without_ports(&self, endpoint: EndpointId, dns: &Networks) -> Vec<String> {
        let policy = self.policy.read().expect("access policy lock poisoned");
        let open_rules = policy.firewall.iter().filter(|rule| !rule.ports.is_empty());
        let open: Vec<_> = open_rules
            .map(|rule| &rule.networks)
            .chain([&policy.routed_networks])
            .collect();
        let mut names: Vec<_> = dns
            .zones()
            .iter()
            .map(|zone| zone.snapshot())
            .filter(|state| state.is_usable() && state.is_server(endpoint))
            .filter(|state| !open.iter().any(|networks| networks.includes(&state.root)))
            .map(|state| state.root.scope.name)
            .collect();
        names.sort();
        names
    }

    /// Computes the peer's current inbound permissions from trusted
    /// members and the configured rules.
    pub fn evaluate(&self, peer: EndpointId, dns: &Networks) -> PeerAccess {
        if !dns.is_authorized_peer(peer) {
            return PeerAccess::default();
        }
        let policy = self.policy.read().expect("access policy lock poisoned");
        let ports: Vec<PortSet> = policy
            .firewall
            .iter()
            .filter(|rule| rule.networks.matches(peer, dns))
            .map(|rule| rule.ports.clone())
            .collect();
        PeerAccess {
            authorized: true,
            ports: PortSet::union(&ports.iter().collect::<Vec<_>>()),
            can_route: policy.routed_networks.matches(peer, dns),
        }
    }

    /// Warns about rules that cannot match clients because the local node
    /// lacks the clients list.
    pub fn warn_unusable_networks(&self, dns: &Networks) {
        let policy = self.policy.read().expect("access policy lock poisoned");
        let rules = policy
            .firewall
            .iter()
            .enumerate()
            .map(|(index, rule)| (format!("Firewall entry #{}", index + 1), &rule.networks));
        for (context, selection) in rules.chain(std::iter::once((
            "routed_networks".to_string(),
            &policy.routed_networks,
        ))) {
            match selection {
                NetworkSelection::All => {
                    for zone in dns.zones() {
                        if !zone.snapshot().can_authorize_peers() {
                            warn!(
                                "{context} uses networks: all, but this node is client-only \
                                 for {}; only servers get access, not clients",
                                zone.fingerprint
                            );
                        }
                    }
                }
                NetworkSelection::Selectors(selectors) => {
                    for selector in selectors {
                        warn_client_only(dns, selector, &context);
                    }
                }
            }
        }
    }
}

fn warn_client_only(dns: &Networks, selector: &NetworkSelector, context: &str) {
    match dns.zone_for_selector(selector) {
        None => warn!("{context} references untrusted network {selector}; it is ignored"),
        Some(zone) => {
            let state = zone.snapshot();
            if !state.can_authorize_peers() {
                warn!(
                    "{context} names {selector} (root {}), but this node is client-only there; \
                     only servers get access, not clients",
                    zone.fingerprint
                );
            }
        }
    }
}

/// Collects loopback-delivery marks across all firewall entries. A port may
/// only be marked for one loopback family.
pub fn collect_localhost_ports(rules: &[FirewallRule]) -> Result<LocalhostPorts, String> {
    let mut total = LocalhostPorts::none();
    for (index, rule) in rules.iter().enumerate() {
        let ambiguous = rule.localhost_ports.ambiguous();
        if !ambiguous.is_empty() {
            return Err(format!(
                "firewall entry #{}: ports {} are marked as both localhost_v4 and localhost_v6",
                index + 1,
                ambiguous.to_specs().join(", ")
            ));
        }
        for (port, proto, _family) in rule.localhost_ports.iter() {
            if port == 0 {
                return Err(format!(
                    "firewall entry #{}: port 0 cannot be a localhost port",
                    index + 1
                ));
            }
            if !rule.ports.is_allowed(port, proto) {
                return Err(format!(
                    "firewall entry #{}: localhost port {port}/{} is not in `ports`",
                    index + 1,
                    proto.as_str()
                ));
            }
        }
        total.v4 = PortSet::union(&[&total.v4, &rule.localhost_ports.v4]);
        total.v6 = PortSet::union(&[&total.v6, &rule.localhost_ports.v6]);
    }
    let overlap = total.v4.intersection(&total.v6);
    if !overlap.is_empty() {
        return Err(format!(
            "ports {} are marked as both localhost_v4 and localhost_v6",
            overlap.to_specs().join(", ")
        ));
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::networks::{
        ClientsJws, Fingerprint, GrantPolicy, GrantSecretKey, NetworkRelays, PublicJwk, RootGrant,
        ServersJws, SigningGrant,
    };
    use crate::ports::{PortProtocol, PortRange};
    use iroh::SecretKey;
    use std::sync::Arc;
    use time::OffsetDateTime;

    fn key(byte: u8) -> SecretKey {
        SecretKey::from_bytes(&[byte; 32])
    }

    /// The seed of every test zone, not a member by default.
    fn seed() -> EndpointId {
        key(90).public()
    }

    struct TestZone<'a> {
        open: bool,
        clients: &'a [EndpointId],
        servers: &'a [EndpointId],
        full_state: bool,
    }

    async fn add_zone(dns: &Arc<Networks>, zone: TestZone<'_>) -> Fingerprint {
        let TestZone {
            open,
            clients,
            servers,
            full_state,
        } = zone;
        let root_key = &GrantSecretKey::generate();
        let signing_key = &GrantSecretKey::generate();
        let kid = PublicJwk::from_public(&root_key.public())
            .thumbprint()
            .unwrap();
        let domain = format!("net{}.test", &kid.to_hex()[..16]);
        let root = RootGrant::generate(&domain, None, None, root_key).unwrap();
        let now = OffsetDateTime::now_utc();
        let signing = SigningGrant::sign(
            &root,
            root_key,
            signing_key,
            &GrantPolicy::new(&[seed()], open, NetworkRelays::N0),
            now,
            None,
            None,
        )
        .unwrap();
        let records: String = servers
            .iter()
            .enumerate()
            .map(|(i, server)| {
                format!(
                    "  - dns: s{i}.{domain}\n    endpoint: {}\n",
                    server.to_z32()
                )
            })
            .collect();
        let records = if records.is_empty() {
            "servers: []\n".to_string()
        } else {
            format!("servers:\n{records}")
        };
        let entries = ServersJws::sign(&records, now, &signing, signing_key).unwrap();
        let clients = if full_state {
            let clients: String = clients
                .iter()
                .map(|endpoint| {
                    format!(
                        "  - endpoint: {}\n    description: client\n",
                        endpoint.to_z32()
                    )
                })
                .collect();
            Some(
                ClientsJws::sign(&format!("devices:\n{clients}"), now, &signing, signing_key)
                    .unwrap(),
            )
        } else {
            None
        };
        dns.import_bundle(
            &entries.jws,
            clients.as_ref().map(|clients| clients.jws.as_str()),
            None,
            None,
        )
        .await
        .unwrap();
        root.kid
    }

    fn ports(specs: &[&str]) -> PortSet {
        let mut ranges = Vec::new();
        for spec in specs {
            let (port, protocol) = if let Some(port) = spec.strip_suffix("/tcp") {
                (port, PortProtocol::Tcp)
            } else if let Some(port) = spec.strip_suffix("/udp") {
                (port, PortProtocol::Udp)
            } else {
                (*spec, PortProtocol::Both)
            };
            let port: u16 = port.parse().unwrap();
            ranges.push(PortRange::new(port, port, protocol).unwrap());
        }
        PortSet::merge_ranges(ranges)
    }

    fn rule(port: &str, root: Fingerprint) -> FirewallRule {
        FirewallRule {
            ports: ports(&[port]),
            localhost_ports: LocalhostPorts::none(),
            networks: NetworkSelection::Selectors(vec![NetworkSelector::Root(root)]),
        }
    }

    #[tokio::test]
    async fn firewall_uses_the_union_of_matching_networks() {
        let dir = tempfile::TempDir::new().unwrap();
        let dns = Networks::load(dir.path()).unwrap();
        let peer = key(1).public();
        let first = add_zone(
            &dns,
            TestZone {
                open: false,
                clients: &[peer],
                servers: &[],
                full_state: true,
            },
        )
        .await;
        let second = add_zone(
            &dns,
            TestZone {
                open: false,
                clients: &[peer],
                servers: &[],
                full_state: true,
            },
        )
        .await;
        let access = AccessControl::new(
            vec![rule("22", first), rule("443", second)],
            NetworkSelection::default(),
        );

        let peer_access = access.evaluate(peer, &dns);
        assert!(peer_access.authorized);
        assert!(peer_access.ports.is_allowed(22, PortProtocol::Tcp));
        assert!(peer_access.ports.is_allowed(443, PortProtocol::Tcp));
        assert!(!peer_access.ports.is_allowed(80, PortProtocol::Tcp));
    }

    #[tokio::test]
    async fn firewall_only_grants_ports_from_networks_the_peer_belongs_to() {
        let dir = tempfile::TempDir::new().unwrap();
        let dns = Networks::load(dir.path()).unwrap();
        let member = key(1).public();
        let outsider = key(2).public();
        let first = add_zone(
            &dns,
            TestZone {
                open: false,
                clients: &[member],
                servers: &[],
                full_state: true,
            },
        )
        .await;
        let _second = add_zone(
            &dns,
            TestZone {
                open: false,
                clients: &[outsider],
                servers: &[],
                full_state: true,
            },
        )
        .await;
        let access = AccessControl::new(vec![rule("22", first)], NetworkSelection::default());

        assert!(
            access
                .evaluate(member, &dns)
                .ports
                .is_allowed(22, PortProtocol::Tcp)
        );
        assert!(
            !access
                .evaluate(outsider, &dns)
                .ports
                .is_allowed(22, PortProtocol::Tcp)
        );
    }

    #[tokio::test]
    async fn firewall_domain_selector_matches_a_trusted_zone() {
        let dir = tempfile::TempDir::new().unwrap();
        let dns = Networks::load(dir.path()).unwrap();
        let member = key(1).public();
        let root = add_zone(
            &dns,
            TestZone {
                open: false,
                clients: &[member],
                servers: &[],
                full_state: true,
            },
        )
        .await;
        let name = dns.zone(root).unwrap().snapshot().root.scope.name.clone();
        let access = AccessControl::new(
            vec![FirewallRule {
                ports: ports(&["22"]),
                localhost_ports: LocalhostPorts::none(),
                networks: NetworkSelection::Selectors(vec![NetworkSelector::Name(name)]),
            }],
            NetworkSelection::default(),
        );

        assert!(
            access
                .evaluate(member, &dns)
                .ports
                .is_allowed(22, PortProtocol::Tcp)
        );
    }

    #[tokio::test]
    async fn open_network_authorizes_any_peer() {
        let dir = tempfile::TempDir::new().unwrap();
        let dns = Networks::load(dir.path()).unwrap();
        let peer = key(7).public();
        let root = add_zone(
            &dns,
            TestZone {
                open: true,
                clients: &[],
                servers: &[],
                full_state: true,
            },
        )
        .await;
        let access = AccessControl::new(vec![rule("80", root)], NetworkSelection::default());
        let peer_access = access.evaluate(peer, &dns);
        assert!(peer_access.authorized);
        assert!(peer_access.ports.is_allowed(80, PortProtocol::Tcp));
    }

    #[tokio::test]
    async fn client_only_closed_network_cannot_authorize_peers() {
        let dir = tempfile::TempDir::new().unwrap();
        let dns = Networks::load(dir.path()).unwrap();
        let peer = key(10).public();
        let root = add_zone(
            &dns,
            TestZone {
                open: false,
                clients: &[],
                servers: &[],
                full_state: false,
            },
        )
        .await;
        let access = AccessControl::new(vec![rule("22", root)], NetworkSelection::default());
        let peer_access = access.evaluate(peer, &dns);
        assert!(!peer_access.authorized);
        assert!(peer_access.ports.is_empty());
    }

    #[tokio::test]
    async fn routing_requires_a_member_of_a_selected_network() {
        let dir = tempfile::TempDir::new().unwrap();
        let dns = Networks::load(dir.path()).unwrap();
        let peer = key(13).public();
        let without_peer = add_zone(
            &dns,
            TestZone {
                open: false,
                clients: &[],
                servers: &[],
                full_state: true,
            },
        )
        .await;
        let with_peer = add_zone(
            &dns,
            TestZone {
                open: false,
                clients: &[peer],
                servers: &[],
                full_state: true,
            },
        )
        .await;

        let access = AccessControl::new(
            Vec::new(),
            NetworkSelection::Selectors(vec![NetworkSelector::Root(without_peer)]),
        );
        assert!(!access.evaluate(peer, &dns).can_route);

        let access = AccessControl::new(
            Vec::new(),
            NetworkSelection::Selectors(vec![NetworkSelector::Root(with_peer)]),
        );
        assert!(access.evaluate(peer, &dns).can_route);
    }

    #[tokio::test]
    async fn servers_without_ports_are_found() {
        let dir = tempfile::TempDir::new().unwrap();
        let dns = Networks::load(dir.path()).unwrap();
        let this = key(1).public();
        let mut roots = Vec::new();
        for (clients, servers) in [(&[][..], &[this][..]), (&[], &[this]), (&[this], &[])] {
            let zone = TestZone {
                open: false,
                clients,
                servers,
                full_state: true,
            };
            roots.push(add_zone(&dns, zone).await);
        }
        let [first, second, client] = roots[..] else {
            unreachable!()
        };
        let name = |root| dns.zone(root).unwrap().snapshot().root.scope.name;
        let select = |selector| NetworkSelection::Selectors(vec![selector]);
        let open = |port: &[&str], networks| FirewallRule {
            ports: ports(port),
            localhost_ports: LocalhostPorts::none(),
            networks,
        };
        let none = NetworkSelection::default;
        let all = || NetworkSelection::All;
        let by_name = select(NetworkSelector::Name(name(first)));
        let by_root = select(NetworkSelector::Root(second));
        let cases = [
            ("no rules", vec![], none(), vec![first, second]),
            ("all", vec![open(&["22"], all())], none(), vec![]),
            (
                "no ports",
                vec![open(&[], all())],
                none(),
                vec![first, second],
            ),
            ("name", vec![open(&["22"], by_name)], none(), vec![second]),
            (
                "other",
                vec![rule("22", client)],
                none(),
                vec![first, second],
            ),
            ("router", vec![], by_root, vec![first]),
        ];
        for (case, firewall, routed_networks, expected) in cases {
            let access = AccessControl::new(firewall, routed_networks);
            let mut expected: Vec<_> = expected.into_iter().map(name).collect();
            expected.sort();
            assert_eq!(access.servers_without_ports(this, &dns), expected, "{case}");
        }
    }

    #[tokio::test]
    async fn seeds_need_a_client_or_server_entry_for_access() {
        let seed = seed();
        // (case, clients, servers, full state, expected access)
        type Case<'a> = (&'a str, &'a [EndpointId], &'a [EndpointId], bool, bool);
        let cases: [Case; 5] = [
            ("only a seed", &[], &[], true, false),
            ("also a client", &[seed], &[], true, true),
            ("also a server", &[], &[seed], true, true),
            ("only a seed, no clients list", &[], &[], false, false),
            ("also a server, no clients list", &[], &[seed], false, true),
        ];
        for (case, clients, servers, full_state, expected) in cases {
            let dir = tempfile::TempDir::new().unwrap();
            let dns = Networks::load(dir.path()).unwrap();
            let zone = TestZone {
                open: false,
                clients,
                servers,
                full_state,
            };
            let root = add_zone(&dns, zone).await;
            let access = AccessControl::new(vec![rule("22", root)], NetworkSelection::All);
            let peer_access = access.evaluate(seed, &dns);
            assert_eq!(peer_access.authorized, expected, "authorized: {case}");
            assert_eq!(
                peer_access.ports.is_allowed(22, PortProtocol::Tcp),
                expected,
                "port: {case}"
            );
            assert_eq!(peer_access.can_route, expected, "router: {case}");
            let zone = dns.zone(root).unwrap();
            assert!(zone.read(|state| state.may_sync(seed)), "sync: {case}");
        }
    }
}
