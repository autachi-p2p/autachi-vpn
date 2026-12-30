//! Root-signed networks: trust anchors, clients and servers snapshots.
//!
//! A self-signed root grant scopes the DNS domain and names the network,
//! and authorizes a signing key. The signing key signs the clients and
//! servers snapshots. The root also authorizes the seed list and open/closed
//! policy, so a compromised signing key cannot redirect clients to different
//! seeds or open a closed network.
//!
//! Network names are DNS domains with optional `@`-separated identifiers.
//! Overlapping networks are looked up in lexical name order; the identifiers
//! are never part of a DNS name.

mod clients;
mod dns_answer;
mod grant;
pub(crate) mod grant_key;
mod invite;
mod network_config;
mod relays;
mod root_key;
mod servers;
mod snapshot;
mod store;
mod sync;

pub use clients::{ClientsInput, ClientsJws, ClientsPayload};
pub use dns_answer::CustomAnswer;
pub use grant::{
    DomainScope, EndpointEntry, Fingerprint, GrantPolicy, NetworkSelector, PrivateJwk, PublicJwk,
    RootGrant, RootKeyFile, SigningGrant, SigningKeyFile, format_time, normalize_name,
    normalize_network_name, normalize_root_domain, parse_time, validate_dns_name,
};
pub use grant_key::{GrantPublicKey, GrantSecretKey};
pub use invite::Invite;
pub use network_config::NetworkConfig;
pub use relays::{NetworkHiddenRelay, NetworkRelay, NetworkRelaySet, NetworkRelays};
pub use root_key::{EncryptedRootKey, StoredRootKey};
pub use servers::{DnsRecord, Lookup, RecordType, ServersJws, ServersPayload};
pub use snapshot::{SignedSnapshot, SnapshotPayload};
use store::to_unix;
pub use store::{Zone, ZoneState};
pub use sync::FetchedNetwork;

use crate::access::NetworkSelection;
use crate::mapping::Registry;
use crate::policy::AlpnState;
use anyhow::{Context, Result, bail};
use iroh::{Endpoint, EndpointId};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{Duration, SystemTime};
use time::format_description::well_known::Rfc3339;
use tokio::sync::watch;
use tracing::{info, warn};

/// ALPN for custom servers snapshot sync.
pub const NETWORK_SYNC_ALPN: &[u8] = b"autachi-vpn/network-sync/2";

pub(crate) const IS_MOBILE: bool = cfg!(any(target_os = "android", target_os = "ios"));

/// Mobile passive lookups refresh the cached snapshot at most this often.
pub const MOBILE_REFRESH_AGE: Duration = Duration::from_secs(4 * 60 * 60);

/// After a failed mobile refresh, wait before retrying from a lookup.
pub const MOBILE_REFRESH_RETRY: Duration = Duration::from_secs(3 * 60);

/// How long a mobile lookup waits for its stale-cache refresh.
pub const MOBILE_REFRESH_TIMEOUT: Duration = Duration::from_secs(5);

/// Shared state for all trusted custom DNS zones.
pub struct Networks {
    dir: PathBuf,
    /// Serializes trust-store mutations (import/replace/remove).
    store_lock: std::sync::Mutex<()>,
    zones: RwLock<BTreeMap<Fingerprint, Arc<Zone>>>,
    endpoint: OnceLock<Arc<Endpoint>>,
    self_id: OnceLock<EndpointId>,
    registry: OnceLock<Arc<Registry>>,
    domains_tx: watch::Sender<Vec<String>>,
    /// Notifies access-control users (the protocol) that the clients list or trust
    /// changed and cached peer permissions must be recomputed.
    network_tx: watch::Sender<()>,
    /// Whether mobile has any established application-data Iroh connections.
    data_connections_active: watch::Sender<bool>,
    /// Shared endpoint ALPN set; this store only drives the network-sync bit.
    alpns: OnceLock<Arc<AlpnState>>,
    /// Feeds inbound connections and applied updates to the sync manager.
    sync_events: OnceLock<sync::SyncEventSender>,
    /// The node's relays; its sets follow the networks' relays.
    relay_pool: OnceLock<iroh_utils::RelayPool>,
    /// The hidden relay this node serves and its port, if any.
    own_relay: OnceLock<(iroh_utils::hidden_relay::RelayId, u16)>,
}

impl Networks {
    pub fn load(config_dir: &Path) -> Result<Arc<Self>> {
        let dir = crate::config::network_dir(config_dir);
        let mut zones = BTreeMap::new();
        if dir.is_dir() {
            for entry in std::fs::read_dir(&dir)
                .with_context(|| format!("failed to read {}", dir.display()))?
            {
                let entry = entry?;
                let path = entry.path().join("sync.json");
                if !path.is_file() {
                    continue;
                }
                match Zone::load(path.clone()) {
                    Ok(zone) => {
                        zones.insert(zone.fingerprint, Arc::new(zone));
                    }
                    Err(e) => warn!("Ignoring DNS zone {}: {e:#}", path.display()),
                }
            }
        }
        if !zones.is_empty() {
            info!("Loaded {} trusted custom DNS zone(s)", zones.len());
        }
        let domains = domains_from_zones(&zones);
        let (domains_tx, _) = watch::channel(domains);
        let (network_tx, _) = watch::channel(());
        let (data_connections_active, _) = watch::channel(!IS_MOBILE);
        Ok(Arc::new(Self {
            dir,
            store_lock: std::sync::Mutex::new(()),
            zones: RwLock::new(zones),
            endpoint: OnceLock::new(),
            self_id: OnceLock::new(),
            registry: OnceLock::new(),
            domains_tx,
            network_tx,
            data_connections_active,
            alpns: OnceLock::new(),
            sync_events: OnceLock::new(),
            relay_pool: OnceLock::new(),
            own_relay: OnceLock::new(),
        }))
    }

    pub fn attach_endpoint(
        &self,
        endpoint: Arc<Endpoint>,
        self_id: EndpointId,
        alpns: Arc<AlpnState>,
    ) {
        let _ = self.endpoint.set(endpoint.clone());
        let _ = self.self_id.set(self_id);
        alpns.attach(endpoint);
        let _ = self.alpns.set(alpns);
        let mut dropped_clients = false;
        for zone in self.zones() {
            match self.drop_clients_list(&zone) {
                Ok(true) => dropped_clients = true,
                Ok(false) => {}
                Err(e) => warn!(
                    "Failed to drop clients list from {}: {e:#}",
                    zone.fingerprint
                ),
            }
        }
        self.refresh_alpns();
        if dropped_clients {
            self.notify_network_change();
        }
    }

    /// Drops a cached clients snapshot when this node is client-only for the zone.
    pub(crate) fn drop_clients_list(&self, zone: &Arc<Zone>) -> Result<bool> {
        let Some(self_id) = self.self_id() else {
            return Ok(false);
        };
        let dropped = zone.drop_clients_if_client_only(self_id)?;
        if dropped {
            info!(
                "Dropped clients snapshot for {}: this node is client-only",
                zone.fingerprint
            );
        }
        Ok(dropped)
    }

    /// Attaches the peer registry used for overlay address mappings and
    /// registers every EndpointID already present in trusted servers snapshots.
    pub fn attach_registry(&self, registry: Arc<Registry>) {
        let _ = self.registry.set(registry);
        self.refresh_endpoint_map();
    }

    pub(crate) fn refresh_endpoint_map(&self) {
        let Some(registry) = self.registry.get() else {
            return;
        };
        let mut endpoints = BTreeSet::new();
        for zone in self.zones() {
            let state = zone.snapshot();
            if let Ok(zone_endpoints) = state.servers.endpoint_ids() {
                endpoints.extend(zone_endpoints);
            }
        }
        for endpoint in &endpoints {
            registry.register_endpoint(*endpoint);
        }
        registry.retain_endpoint_mappings(&endpoints);
    }

    /// Recomputes the endpoint's ALPN set after the seed/server role or the
    /// mobile streaming demand changed.
    pub fn refresh_alpns(&self) {
        if self.self_id.get().is_none() {
            return;
        }
        if let Some(alpns) = self.alpns.get() {
            alpns.set_sync_enabled(self.can_serve_sync_now());
        }
    }

    pub(crate) fn data_connections_active(&self) -> bool {
        *self.data_connections_active.borrow()
    }

    #[cfg_attr(not(any(target_os = "android", target_os = "ios")), allow(dead_code))]
    pub(crate) fn set_data_connections_active(&self, active: bool) {
        if *self.data_connections_active.borrow() == active {
            return;
        }
        self.data_connections_active.send_replace(active);
        self.refresh_alpns();
        self.notify_network_change();
    }

    /// Whether sync streaming may run for this zone right now.
    pub(crate) fn sync_streaming_enabled(&self, state: &ZoneState, self_id: EndpointId) -> bool {
        !IS_MOBILE || self.data_connections_active() || state.is_server(self_id)
    }

    /// Whether this zone may sync at all right now (pull or serve).
    pub(crate) fn sync_allowed(&self, state: &ZoneState, self_id: EndpointId) -> bool {
        state.root.is_valid_now() && self.sync_streaming_enabled(state, self_id)
    }

    /// Whether this node currently serves the zone's snapshots.
    pub(crate) fn can_serve_sync(&self, state: &ZoneState, self_id: EndpointId) -> bool {
        self.sync_allowed(state, self_id) && state.is_sync_capable(self_id) && state.is_usable()
    }

    /// Whether this endpoint should currently accept network-sync connections.
    pub fn can_serve_sync_now(&self) -> bool {
        let Some(self_id) = self.self_id() else {
            return false;
        };
        self.zones().into_iter().any(|zone| {
            zone.read(|state| state.root.is_valid_now() && state.is_sync_capable(self_id))
                && zone.read(|state| self.sync_streaming_enabled(state, self_id))
        })
    }

    pub fn endpoint(&self) -> Option<Arc<Endpoint>> {
        self.endpoint.get().cloned()
    }

    pub fn self_id(&self) -> Option<EndpointId> {
        self.self_id.get().copied()
    }

    pub fn zones(&self) -> Vec<Arc<Zone>> {
        self.zones
            .read()
            .expect("dns zones lock poisoned")
            .values()
            .cloned()
            .collect()
    }

    pub fn zone(&self, fingerprint: Fingerprint) -> Option<Arc<Zone>> {
        self.zones
            .read()
            .expect("dns zones lock poisoned")
            .get(&fingerprint)
            .cloned()
    }

    /// The trusted zone selected by a root key ID or network name.
    pub fn zone_for_selector(&self, selector: &NetworkSelector) -> Option<Arc<Zone>> {
        match selector {
            NetworkSelector::Root(fingerprint) => self.zone(*fingerprint),
            NetworkSelector::Name(name) => self
                .zones()
                .into_iter()
                .find(|zone| zone.snapshot().root.scope.name == *name),
        }
    }

    /// Rejects a network name that is already taken by a different root.
    fn ensure_unique_name(&self, root: &RootGrant) -> Result<()> {
        for zone in self.zones() {
            let existing = zone.snapshot().root;
            if existing.kid != root.kid && existing.scope.name == root.scope.name {
                bail!(
                    "network name {} is already used by root {}",
                    root.scope.name,
                    existing.kid
                );
            }
        }
        Ok(())
    }

    /// Union of all trusted DNS domains (the network names without their
    /// optional `@`-separated identifiers).
    pub fn domains(&self) -> Vec<String> {
        domains_from_zones(&self.zones.read().expect("dns zones lock poisoned"))
    }

    pub fn domains_receiver(&self) -> watch::Receiver<Vec<String>> {
        self.domains_tx.subscribe()
    }

    fn notify_domains(&self) {
        let _ = self.domains_tx.send(self.domains());
    }

    /// All trusted zones whose DNS domain covers `name`, ordered by network
    /// name so overlapping networks have a deterministic precedence.
    pub fn matching_zones(&self, name: &str) -> Vec<Arc<Zone>> {
        let mut zones: Vec<(String, Arc<Zone>)> = self
            .zones()
            .into_iter()
            .filter_map(|zone| {
                let state = zone.snapshot();
                (state.root.is_valid_now() && state.root.scope.covers(name))
                    .then(|| (state.root.scope.name.clone(), zone))
            })
            .collect();
        zones.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| a.1.fingerprint.cmp(&b.1.fingerprint))
        });
        zones.into_iter().map(|(_, zone)| zone).collect()
    }

    pub fn is_seed(&self, self_id: EndpointId) -> bool {
        self.zones().into_iter().any(|zone| {
            let state = zone.snapshot();
            state.root.is_valid_now() && state.is_seed(self_id)
        })
    }

    /// Whether any trusted network authorizes `endpoint` (a member of
    /// a closed network, or anyone in an open one).
    pub fn is_authorized_peer(&self, endpoint: EndpointId) -> bool {
        self.zones
            .read()
            .expect("dns zones lock poisoned")
            .values()
            .any(|zone| zone.is_authorized_peer(endpoint))
    }

    /// Whether the network identified by `root` exists, is usable and
    /// authorizes `endpoint`.
    pub fn is_authorized_peer_in(&self, root: Fingerprint, endpoint: EndpointId) -> bool {
        self.zone(root)
            .is_some_and(|zone| zone.is_authorized_peer(endpoint))
    }

    /// The current members and seeds of each selected closed network.  Open
    /// networks are left out: they accept anyone.
    pub fn peers_by_network(
        &self,
        selection: &NetworkSelection,
    ) -> Vec<(Fingerprint, BTreeSet<EndpointId>)> {
        self.selected_zones(selection)
            .iter()
            .map(|zone| (zone.fingerprint, zone.read(ZoneState::closed_network_peers)))
            .collect()
    }

    /// The selected closed networks that list `endpoint` as a member or seed.
    pub fn networks_listing(
        &self,
        selection: &NetworkSelection,
        endpoint: EndpointId,
    ) -> Vec<Fingerprint> {
        self.peers_by_network(selection)
            .into_iter()
            .filter(|(_, clients)| clients.contains(&endpoint))
            .map(|(network, _)| network)
            .collect()
    }

    /// Whether this node has the clients list of at least one selected
    /// closed network, so [`Self::networks_listing`] can find someone.
    pub fn has_clients_list(&self, selection: &NetworkSelection) -> bool {
        self.selected_zones(selection).iter().any(|zone| {
            zone.read(|state| state.is_usable() && !state.is_open() && state.is_full_state())
        })
    }

    fn selected_zones(&self, selection: &NetworkSelection) -> Vec<Arc<Zone>> {
        match selection {
            NetworkSelection::All => self.zones(),
            NetworkSelection::Selectors(selectors) => selectors
                .iter()
                .filter_map(|selector| self.zone_for_selector(selector))
                .collect(),
        }
    }

    /// Whether a trusted open network exists. Open networks accept any peer.
    pub fn has_open_network(&self) -> bool {
        self.zones
            .read()
            .expect("dns zones lock poisoned")
            .values()
            .any(|zone| zone.is_open_now())
    }

    /// Resolves an `AAAA` EndpointID entry inside one trusted root.
    pub fn resolve_endpoint(&self, root: Fingerprint, name: &str) -> Option<EndpointId> {
        self.zone(root)?.resolve_endpoint(name)
    }

    /// Resolves an `AAAA` EndpointID entry by DNS name, using the same
    /// network-precedence rule as DNS queries.
    pub fn resolve_endpoint_by_name(&self, name: &str) -> Option<EndpointId> {
        self.matching_zones(name)
            .into_iter()
            .find_map(|zone| zone.resolve_endpoint(name))
    }

    /// Notifies access-control listeners that the clients list or trust changed.
    pub fn notify_network_change(&self) {
        let _ = self.network_tx.send(());
    }

    pub fn network_changes(&self) -> watch::Receiver<()> {
        self.network_tx.subscribe()
    }

    /// Imports a servers JWS with an optional clients JWS. A full
    /// import must carry the same signing grant in both snapshots.
    pub async fn import_bundle(
        self: &Arc<Self>,
        servers_jws: &str,
        clients_jws: Option<&str>,
        replace: Option<Fingerprint>,
        local_id: Option<EndpointId>,
    ) -> Result<ZoneInfo> {
        let invite = Invite::from_parts(servers_jws, clients_jws)?;
        self.import_invite(invite, replace, local_id)
    }

    /// Imports a verified invite. `replace` names a network this one
    /// supersedes; `local_id` refuses full invites meant for another node.
    pub fn import_invite(
        self: &Arc<Self>,
        invite: Invite,
        replace: Option<Fingerprint>,
        local_id: Option<EndpointId>,
    ) -> Result<ZoneInfo> {
        let _store_guard = self.store_lock.lock().expect("store lock poisoned");
        let Invite { servers, clients } = invite;
        let root = servers.signing.root.clone();
        if clients.is_some()
            && let Some(local_id) = local_id
            && !servers.endpoint_ids()?.contains(&local_id)
            && !servers.seed_ids()?.contains(&local_id)
        {
            bail!("full invite is for a seed or server; use a client invite");
        }
        let now = SystemTime::now();
        let zone = match self.zone(root.kid) {
            Some(zone) => {
                zone.apply(Some(servers), clients, now, true)?;
                zone
            }
            None => {
                if let Some(old) = replace
                    && old != root.kid
                    && let Some(old) = self.remove_locked(old)
                {
                    let same_name = old.snapshot().root.scope.name == root.scope.name;
                    // The folder may already have the keys of the new network.
                    old.delete_state(same_name)?;
                }
                self.insert_zone(servers, clients, now)?
            }
        };
        self.zone_imported(&zone);
        Ok(zone_info(&zone))
    }

    pub fn export_bundle(&self, fingerprint: Fingerprint) -> Result<String> {
        let zone = self.require_zone(fingerprint)?;
        Ok(zone.snapshot().servers.jws)
    }

    pub fn export_servers_yaml(&self, fingerprint: Fingerprint) -> Result<String> {
        let zone = self.require_zone(fingerprint)?;
        zone.snapshot().servers.to_yaml()
    }

    /// The full editable network YAML (domain, open, seeds, servers and clients).
    pub fn export_network_yaml(&self, fingerprint: Fingerprint) -> Result<String> {
        let zone = self.require_zone(fingerprint)?;
        NetworkConfig::from_zone_state(&zone.snapshot())?.to_yaml()
    }

    pub fn export_clients_yaml(&self, fingerprint: Fingerprint) -> Result<String> {
        let zone = self.require_zone(fingerprint)?;
        let state = zone.snapshot();
        state
            .clients
            .as_ref()
            .context("zone has no clients snapshot")?
            .to_yaml()
    }

    /// Exports an invite. Without `target` it is the client invite: one line
    /// with the signed servers snapshot, which carries everything needed to
    /// join. Any node can export it. With `target` it is the invite for that
    /// peer: seeds and servers get a full invite, which adds the clients
    /// snapshot as a second line, e.g. to bring an offline server up to date.
    pub fn export_invite(
        &self,
        fingerprint: Fingerprint,
        target: Option<EndpointId>,
    ) -> Result<String> {
        let zone = self.require_zone(fingerprint)?;
        let state = zone.snapshot();
        let Some(target) = target else {
            return Ok(format!("{}\n", state.servers.jws));
        };
        if !state.is_full_state() {
            bail!("invite export requires a full-state seed/server");
        }
        if !state.is_open() && !state.is_seed(target) && !state.member_ids().contains(&target) {
            bail!("target {target} is neither a member nor a seed");
        }
        let servers = &state.servers.jws;
        match &state.clients {
            Some(clients) if state.is_sync_capable(target) => {
                Ok(format!("{servers}\n{}\n", clients.jws))
            }
            _ => Ok(format!("{servers}\n")),
        }
    }

    pub async fn refresh(self: &Arc<Self>, fingerprint: Fingerprint) -> Result<SyncOutcome> {
        let zone = self.require_zone(fingerprint)?;
        let state = zone.snapshot();
        if !state.root.is_valid_now() {
            bail!("root grant {fingerprint} is no longer valid");
        }
        Ok(self.sync_all(&zone).await)
    }

    /// Leaves a network and deletes everything stored about it, including its
    /// root and signing keys. Returns false if it isn't trusted.
    pub fn remove(&self, fingerprint: Fingerprint) -> Result<bool> {
        let _store_guard = self.store_lock.lock().expect("store lock poisoned");
        let Some(zone) = self.remove_locked(fingerprint) else {
            return Ok(false);
        };
        zone.delete_state(false)?;
        Ok(true)
    }

    /// Stops using a network but leaves its files.
    fn remove_locked(&self, fingerprint: Fingerprint) -> Option<Arc<Zone>> {
        let removed = self
            .zones
            .write()
            .expect("dns zones lock poisoned")
            .remove(&fingerprint)?;
        removed.mark_removed();
        self.notify_domains();
        self.zones_changed();
        info!("Removed trusted DNS root {}", fingerprint);
        Some(removed)
    }

    /// All networks, sorted by name.
    pub fn zone_infos(&self) -> Vec<ZoneInfo> {
        let mut infos: Vec<_> = self.zones().iter().map(zone_info).collect();
        infos.sort_by(|a, b| a.domain.cmp(&b.domain));
        infos
    }

    pub fn zone_info(&self, fingerprint: Fingerprint) -> Option<ZoneInfo> {
        self.zone(fingerprint).map(|zone| zone_info(&zone))
    }

    fn zone_path(&self, name: &str) -> PathBuf {
        self.dir.join(name).join("sync.json")
    }

    fn require_zone(&self, fingerprint: Fingerprint) -> Result<Arc<Zone>> {
        self.zone(fingerprint)
            .with_context(|| format!("no trusted zone with root id {fingerprint}"))
    }

    /// Adds a zone for a root that is not trusted yet.
    fn insert_zone(
        &self,
        servers: ServersJws,
        clients: Option<ClientsJws>,
        now: SystemTime,
    ) -> Result<Arc<Zone>> {
        self.ensure_unique_name(&servers.signing.root)?;
        let path = self.zone_path(&servers.signing.root.scope.name);
        let zone = Arc::new(Zone::new(servers, clients, now, path)?);
        self.zones
            .write()
            .expect("dns zones lock poisoned")
            .insert(zone.fingerprint, zone.clone());
        self.notify_domains();
        Ok(zone)
    }

    /// Finishes a local import into `zone`.
    fn zone_imported(&self, zone: &Arc<Zone>) {
        if let Err(e) = self.drop_clients_list(zone) {
            warn!(
                "Failed to drop clients list for {}: {e:#}",
                zone.fingerprint
            );
        }
        self.zones_changed();
    }

    /// Updates everything derived from the zones after one was added,
    /// changed or removed.
    pub(crate) fn zones_changed(&self) {
        self.refresh_relays();
        self.refresh_endpoint_map();
        self.refresh_alpns();
        self.notify_network_change();
    }
}

fn zone_info(zone: &Arc<Zone>) -> ZoneInfo {
    let state = zone.snapshot();
    ZoneInfo {
        root: state.root.kid.to_hex(),
        domain: state.root.scope.name.clone(),
        valid_from: state
            .root
            .not_before
            .and_then(|time| time.format(&Rfc3339).ok()),
        valid_until: state
            .root
            .not_after
            .and_then(|time| time.format(&Rfc3339).ok()),
        valid_now: state.root.is_valid_now(),
        signing_kid: Some(state.servers.signing.kid.to_hex()),
        signing_created_at: format_time(state.servers.signing.created_at).ok(),
        signing_valid_until: state
            .servers
            .signing
            .not_after
            .and_then(|time| time.format(&Rfc3339).ok()),
        servers_version: format_time(state.servers.version).ok(),
        open: state.is_open(),
        full_state: state.is_full_state(),
        clients_version: state
            .clients
            .as_ref()
            .and_then(|clients| format_time(clients.version).ok()),
        member_count: state.member_ids().len(),
        servers: server_names(&state.servers.payload.records),
        usable: state.is_usable(),
        record_count: state.servers.payload.records.len(),
        seeds: state.servers.signing.policy.seeds.clone(),
        last_attempt_unix: to_unix(state.last_attempt),
        last_success_unix: to_unix(state.last_success),
    }
}

/// A server with several names is one entry, e.g. `nas.home.vpn, files.home.vpn`.
fn server_names(records: &[DnsRecord]) -> Vec<String> {
    let mut names: Vec<_> = records
        .iter()
        .filter(|record| record.rtype == RecordType::Aaaa)
        // Values with a colon are normal IPv6 addresses.
        .filter(|record| record.value.iter().any(|value| !value.contains(':')))
        .map(|record| record.name.0.join(", "))
        .collect();
    names.sort();
    names.dedup();
    names
}

fn domains_from_zones(zones: &BTreeMap<Fingerprint, Arc<Zone>>) -> Vec<String> {
    let mut domains: Vec<String> = zones
        .values()
        .map(|zone| zone.snapshot().root.scope.domain.clone())
        .collect();
    domains.sort();
    domains.dedup();
    domains
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ZoneInfo {
    pub root: String,
    /// Full network name, including an optional `@`-separated identifiers.
    pub domain: String,
    pub valid_from: Option<String>,
    pub valid_until: Option<String>,
    pub valid_now: bool,
    pub signing_kid: Option<String>,
    pub signing_created_at: Option<String>,
    pub signing_valid_until: Option<String>,
    pub servers_version: Option<String>,
    pub open: bool,
    pub full_state: bool,
    pub clients_version: Option<String>,
    pub member_count: usize,
    /// The DNS names of each device that members can connect to.
    #[serde(default)]
    pub servers: Vec<String>,
    pub usable: bool,
    pub record_count: usize,
    pub seeds: Vec<EndpointEntry>,
    pub last_attempt_unix: Option<i64>,
    pub last_success_unix: Option<i64>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SyncOutcome {
    pub attempted: usize,
    pub succeeded: usize,
    pub version: Option<String>,
    pub errors: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use iroh::SecretKey;
    use time::OffsetDateTime;

    const ENTRIES: &str = r#"
records:
  - name: example.vpn
    type: A
    ttl: 60
    value: 192.0.2.10
  - name: example.vpn
    type: AAAA
    ttl: 60
    value: 2001:db8::10
  - name: www.example.vpn
    type: CNAME
    ttl: 60
    value: example.vpn
  - name: multi.example.vpn
    type: AAAA
    ttl: 60
    value: 2001:db8::20
  - name: multi.example.vpn
    type: AAAA
    ttl: 60
    value: 2001:db8::21
"#;

    struct Fixture {
        custom: Arc<Networks>,
        _dir: tempfile::TempDir,
        root_key: GrantSecretKey,
        signing_key: GrantSecretKey,
        root: RootGrant,
        signing: SigningGrant,
        servers: ServersJws,
    }

    fn fixture(created_at: OffsetDateTime) -> Fixture {
        let dir = tempfile::TempDir::new().unwrap();
        let custom = Networks::load(dir.path()).unwrap();
        let root_key = GrantSecretKey::generate();
        let signing_key = GrantSecretKey::generate();
        let root = RootGrant::generate("example.vpn", None, None, &root_key).unwrap();
        let signing = SigningGrant::sign(
            &root,
            &root_key,
            &signing_key,
            &GrantPolicy::new(
                &[EndpointEntry::new(
                    SecretKey::from_bytes(&[1u8; 32]).public(),
                    "seed",
                )],
                false,
                NetworkRelays::N0,
            ),
            created_at,
            None,
            None,
        )
        .unwrap();
        let servers = ServersJws::sign(ENTRIES, created_at, &root, &signing, &signing_key).unwrap();
        Fixture {
            custom,
            _dir: dir,
            root_key,
            signing_key,
            root,
            signing,
            servers,
        }
    }

    fn bundle(servers: &ServersJws) -> String {
        servers.jws.clone()
    }

    async fn import_test_zone(
        custom: &Arc<Networks>,
        name: &str,
        records: &str,
        created_at: OffsetDateTime,
    ) -> Arc<Zone> {
        let root_key = GrantSecretKey::generate();
        let signing_key = GrantSecretKey::generate();
        let root = RootGrant::generate(name, None, None, &root_key).unwrap();
        let signing = SigningGrant::sign(
            &root,
            &root_key,
            &signing_key,
            &GrantPolicy::new(
                &[EndpointEntry::new(
                    SecretKey::from_bytes(&[1u8; 32]).public(),
                    "seed",
                )],
                false,
                NetworkRelays::N0,
            ),
            created_at,
            None,
            None,
        )
        .unwrap();
        let servers = ServersJws::sign(records, created_at, &root, &signing, &signing_key).unwrap();
        custom
            .import_bundle(&bundle(&servers), None, None, None)
            .await
            .unwrap();
        custom.zone(root.kid).unwrap()
    }

    #[tokio::test]
    async fn import_export_round_trip() {
        let fixture = fixture(OffsetDateTime::now_utc());
        let outcome = fixture
            .custom
            .import_bundle(&bundle(&fixture.servers), None, None, None)
            .await
            .unwrap();
        assert!(outcome.usable);
        let info = fixture.custom.zone_info(fixture.root.kid).unwrap();
        assert_eq!(info.domain, "example.vpn");
        assert!(info.usable);
        assert_eq!(info.record_count, 5);
        let exported = fixture.custom.export_bundle(fixture.root.kid).unwrap();
        assert!(exported.contains(&fixture.servers.jws));
    }

    #[tokio::test]
    async fn duplicate_network_name_import_is_rejected() {
        let now = OffsetDateTime::now_utc();
        let fixture = fixture(now);
        fixture
            .custom
            .import_bundle(&bundle(&fixture.servers), None, None, None)
            .await
            .unwrap();

        let other_root_key = GrantSecretKey::generate();
        let other_signing_key = GrantSecretKey::generate();
        let other_root = RootGrant::generate("example.vpn", None, None, &other_root_key).unwrap();
        let other_seed =
            EndpointEntry::new(SecretKey::from_bytes(&[11u8; 32]).public(), "other seed");
        let other_signing = SigningGrant::sign(
            &other_root,
            &other_root_key,
            &other_signing_key,
            &GrantPolicy::new(&[other_seed], false, NetworkRelays::N0),
            now + time::Duration::seconds(1),
            None,
            None,
        )
        .unwrap();
        let other_entries = ServersJws::sign(
            ENTRIES,
            now + time::Duration::seconds(1),
            &other_root,
            &other_signing,
            &other_signing_key,
        )
        .unwrap();
        let error = fixture
            .custom
            .import_bundle(&other_entries.jws, None, None, None)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("already used by root"));
    }

    #[tokio::test]
    async fn networks_can_share_a_dns_domain_with_different_identifiers() {
        let dir = tempfile::TempDir::new().unwrap();
        let custom = Networks::load(dir.path()).unwrap();
        let now = OffsetDateTime::now_utc();
        let base = import_test_zone(&custom, "example.vpn", ENTRIES, now).await;
        let dev_records = "records:\n  - name: dev.example.vpn\n    type: A\n    ttl: 60\n    value: 192.0.2.20\n";
        let dev = import_test_zone(
            &custom,
            "example.vpn@10-dev",
            dev_records,
            now + time::Duration::seconds(1),
        )
        .await;

        assert_eq!(base.snapshot().root.scope.domain, "example.vpn");
        assert_eq!(dev.snapshot().root.scope.name, "example.vpn@10-dev");
        assert_eq!(dev.snapshot().root.scope.domain, "example.vpn");
        assert_eq!(custom.domains(), vec!["example.vpn"]);

        let names: Vec<String> = custom
            .matching_zones("base.example.vpn")
            .into_iter()
            .map(|zone| zone.snapshot().root.scope.name)
            .collect();
        assert_eq!(names, ["example.vpn", "example.vpn@10-dev"]);
        assert!(
            custom
                .zone_for_selector(&NetworkSelector::Name("example.vpn@10-dev".into()))
                .is_some()
        );
        assert!(
            custom
                .zone_for_selector(&NetworkSelector::Name("example.vpn@20-sales".into()))
                .is_none()
        );
    }

    #[tokio::test]
    async fn overlapping_dns_lookups_fall_through_in_name_order() {
        use crate::dns::{DnsUpstreams, handle_dns_payload_with_custom};
        use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
        use hickory_proto::rr::{Name, RData, RecordType as HickoryRecordType};

        let dir = tempfile::TempDir::new().unwrap();
        let custom = Networks::load(dir.path()).unwrap();
        let now = OffsetDateTime::now_utc();
        import_test_zone(
            &custom,
            "example.vpn",
            "records:
  - name: shared.example.vpn
    type: A
    ttl: 60
    value: 192.0.2.10
  - name: base.example.vpn
    type: A
    ttl: 60
    value: 192.0.2.11
",
            now,
        )
        .await;
        import_test_zone(
            &custom,
            "example.vpn@10-dev",
            "records:
  - name: shared.example.vpn
    type: A
    ttl: 60
    value: 192.0.2.20
  - name: dev.example.vpn
    type: A
    ttl: 60
    value: 192.0.2.21
  - name: base.example.vpn
    type: AAAA
    ttl: 60
    value: 2001:db8::21
",
            now + time::Duration::seconds(1),
        )
        .await;

        async fn query(custom: &Arc<Networks>, name: &str, qtype: HickoryRecordType) -> Message {
            let registry = Arc::new(crate::mapping::Registry::new());
            let upstreams = Arc::new(DnsUpstreams::new());
            let mut msg = Message::new(0, MessageType::Query, OpCode::Query);
            msg.metadata.recursion_desired = true;
            msg.add_query(Query::query(
                Name::from_ascii(format!("{name}.")).unwrap(),
                qtype,
            ));
            let response = handle_dns_payload_with_custom(
                &registry,
                &upstreams,
                Some(custom),
                &msg.to_vec().unwrap(),
            )
            .await
            .unwrap();
            Message::from_vec(&response).unwrap()
        }

        let answer = |message: &Message| {
            message
                .answers
                .first()
                .and_then(|record| match &record.data {
                    RData::A(ip) => Some(ip.0.to_string()),
                    _ => None,
                })
        };

        // The base network wins for names defined by both networks.
        assert_eq!(
            answer(&query(&custom, "shared.example.vpn", HickoryRecordType::A).await).as_deref(),
            Some("192.0.2.10")
        );
        assert_eq!(
            answer(&query(&custom, "base.example.vpn", HickoryRecordType::A).await).as_deref(),
            Some("192.0.2.11")
        );
        // A name owned by the base network is not completed from another
        // network's records of a different type.
        let shadowed = query(&custom, "base.example.vpn", HickoryRecordType::AAAA).await;
        assert_eq!(shadowed.metadata.response_code, ResponseCode::NoError);
        assert!(shadowed.answers.is_empty());
        // Names missing from the base network fall through to the identifier.
        assert_eq!(
            answer(&query(&custom, "dev.example.vpn", HickoryRecordType::A).await).as_deref(),
            Some("192.0.2.21")
        );
        assert_eq!(
            query(&custom, "missing.example.vpn", HickoryRecordType::A)
                .await
                .metadata
                .response_code,
            ResponseCode::NXDomain
        );
    }

    #[tokio::test]
    async fn multiple_identifiers_use_the_network_name_as_state_directory() {
        let dir = tempfile::TempDir::new().unwrap();
        let custom = Networks::load(dir.path()).unwrap();
        let name = "example.vpn@10-dev@team";
        import_test_zone(&custom, name, ENTRIES, OffsetDateTime::now_utc()).await;

        let path = crate::config::network_dir(dir.path())
            .join(name)
            .join("sync.json");
        assert!(path.is_file());

        let loaded = Networks::load(dir.path()).unwrap();
        assert!(
            loaded
                .zone_for_selector(&NetworkSelector::Name(name.into()))
                .is_some()
        );
    }

    #[tokio::test]
    async fn removing_deletes_the_keys_but_replacing_keeps_new_ones() {
        let dir = tempfile::TempDir::new().unwrap();
        let custom = Networks::load(dir.path()).unwrap();
        let name = "example.vpn";
        let import = || import_test_zone(&custom, name, ENTRIES, OffsetDateTime::now_utc());
        let root = import().await.fingerprint;
        let key = crate::config::network_root_key_file(dir.path(), name);
        std::fs::write(&key, "new key").unwrap();

        let old = custom.remove_locked(root).unwrap();
        old.delete_state(true).unwrap();
        assert!(key.is_file() && !old.path().exists());

        let root = import().await.fingerprint;
        assert!(custom.remove(root).unwrap());
        assert!(!key.parent().unwrap().exists());
    }

    #[tokio::test]
    async fn same_version_is_rejected() {
        let fixture = fixture(OffsetDateTime::now_utc());
        let bundle = bundle(&fixture.servers);
        fixture
            .custom
            .import_bundle(&bundle, None, None, None)
            .await
            .unwrap();
        assert!(
            fixture
                .custom
                .import_bundle(&bundle, None, None, None)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn seed_change_requires_newer_signing_created_at() {
        let now = OffsetDateTime::now_utc();
        let fixture = fixture(now);
        fixture
            .custom
            .import_bundle(&bundle(&fixture.servers), None, None, None)
            .await
            .unwrap();

        let other_seed = SecretKey::from_bytes(&[2u8; 32]).public();
        let same_time = SigningGrant::sign(
            &fixture.root,
            &fixture.root_key,
            &fixture.signing_key,
            &GrantPolicy::new(
                &[EndpointEntry::new(other_seed, "new seed")],
                false,
                NetworkRelays::N0,
            ),
            now,
            None,
            None,
        )
        .unwrap();
        let servers = ServersJws::sign(
            ENTRIES,
            now + time::Duration::seconds(1),
            &fixture.root,
            &same_time,
            &fixture.signing_key,
        )
        .unwrap();
        assert!(
            fixture
                .custom
                .import_bundle(&bundle(&servers), None, None, None)
                .await
                .is_err(),
            "same created_at with a new seed list must be rejected"
        );

        let newer = SigningGrant::sign(
            &fixture.root,
            &fixture.root_key,
            &fixture.signing_key,
            &GrantPolicy::new(
                &[EndpointEntry::new(other_seed, "new seed")],
                false,
                NetworkRelays::N0,
            ),
            now + time::Duration::milliseconds(1),
            None,
            None,
        )
        .unwrap();
        let servers = ServersJws::sign(
            ENTRIES,
            now + time::Duration::seconds(2),
            &fixture.root,
            &newer,
            &fixture.signing_key,
        )
        .unwrap();
        fixture
            .custom
            .import_bundle(&bundle(&servers), None, None, None)
            .await
            .unwrap();
        let info = fixture.custom.zone_info(fixture.root.kid).unwrap();
        assert_eq!(info.seeds, vec![EndpointEntry::new(other_seed, "new seed")]);
    }

    #[tokio::test]
    async fn expired_bundle_imports_for_bootstrap_but_is_not_usable() {
        let now = OffsetDateTime::now_utc();
        let dir = tempfile::TempDir::new().unwrap();
        let custom = Networks::load(dir.path()).unwrap();
        let root_key = GrantSecretKey::generate();
        let signing_key = GrantSecretKey::generate();
        let root = RootGrant::generate("example.vpn", None, None, &root_key).unwrap();
        let signing = SigningGrant::sign(
            &root,
            &root_key,
            &signing_key,
            &GrantPolicy::new(
                &[EndpointEntry::new(
                    SecretKey::from_bytes(&[3u8; 32]).public(),
                    "seed",
                )],
                false,
                NetworkRelays::N0,
            ),
            now - time::Duration::hours(2),
            None,
            Some(now - time::Duration::hours(1)),
        )
        .unwrap();
        let servers = ServersJws::sign(
            ENTRIES,
            now - time::Duration::hours(2),
            &root,
            &signing,
            &signing_key,
        )
        .unwrap();
        let outcome = custom
            .import_bundle(&bundle(&servers), None, None, None)
            .await
            .unwrap();
        assert!(!outcome.usable);
        let info = custom.zone_info(root.kid).unwrap();
        assert!(!info.usable);
        assert_eq!(info.seeds.len(), 1);
        // Sanity: the cached snapshot still exists for its seeds/high-water.
        assert!(info.servers_version.is_some());
    }

    #[tokio::test]
    async fn custom_names_answer_records_and_follow_endpoint_values() {
        use crate::dns::{DnsUpstreams, handle_dns_payload_with_custom};
        use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
        use hickory_proto::rr::{Name, RData, RecordType as HickoryRecordType};

        let fixture = fixture(OffsetDateTime::now_utc());
        fixture
            .custom
            .import_bundle(&bundle(&fixture.servers), None, None, None)
            .await
            .unwrap();
        let registry = Arc::new(crate::mapping::Registry::new());
        let upstreams = Arc::new(DnsUpstreams::new());

        async fn query(
            custom: &Arc<Networks>,
            registry: &Arc<crate::mapping::Registry>,
            upstreams: &Arc<DnsUpstreams>,
            name: &str,
            qtype: HickoryRecordType,
        ) -> Message {
            let mut msg = Message::new(0, MessageType::Query, OpCode::Query);
            msg.metadata.recursion_desired = true;
            msg.add_query(Query::query(
                Name::from_ascii(format!("{name}.")).unwrap(),
                qtype,
            ));
            let response = handle_dns_payload_with_custom(
                registry,
                upstreams,
                Some(custom),
                &msg.to_vec().unwrap(),
            )
            .await
            .unwrap();
            Message::from_vec(&response).unwrap()
        }

        let a = query(
            &fixture.custom,
            &registry,
            &upstreams,
            "example.vpn",
            HickoryRecordType::A,
        )
        .await;
        assert_eq!(a.metadata.response_code, ResponseCode::NoError);
        assert!(matches!(
            a.answers.first().map(|record| &record.data),
            Some(RData::A(ip)) if ip.0.to_string() == "192.0.2.10"
        ));

        let cname = query(
            &fixture.custom,
            &registry,
            &upstreams,
            "www.example.vpn",
            HickoryRecordType::A,
        )
        .await;
        assert!(matches!(
            cname.answers.first().map(|record| &record.data),
            Some(RData::CNAME(name)) if name.0.to_string() == "example.vpn."
        ));

        // Multiple AAAA records form one RRset and are returned together.
        let multi = query(
            &fixture.custom,
            &registry,
            &upstreams,
            "multi.example.vpn",
            HickoryRecordType::AAAA,
        )
        .await;
        let mut ips: Vec<String> = multi
            .answers
            .iter()
            .filter_map(|record| match &record.data {
                RData::AAAA(ip) => Some(ip.0.to_string()),
                _ => None,
            })
            .collect();
        ips.sort();
        assert_eq!(ips, vec!["2001:db8::20", "2001:db8::21"]);

        // An EndpointID in an AAAA value resolves to the overlay address.
        let peer = SecretKey::from_bytes(&[11u8; 32]).public();
        let servers_yaml = format!(
            "records:\n  - name: peer.example.vpn\n    type: AAAA\n    ttl: 60\n    value: {}\n",
            peer.to_z32()
        );
        let servers = ServersJws::sign(
            &servers_yaml,
            OffsetDateTime::now_utc() + time::Duration::seconds(1),
            &fixture.root,
            &fixture.signing,
            &fixture.signing_key,
        )
        .unwrap();
        fixture
            .custom
            .import_bundle(&servers.jws, None, None, None)
            .await
            .unwrap();
        let peer_answer = query(
            &fixture.custom,
            &registry,
            &upstreams,
            "peer.example.vpn",
            HickoryRecordType::AAAA,
        )
        .await;
        assert!(matches!(
            peer_answer.answers.first().map(|record| &record.data),
            Some(RData::AAAA(ip)) if ip.0 == crate::mapping::Registry::derive_ip(peer)
        ));
        assert_eq!(
            fixture.custom.resolve_endpoint_by_name("peer.example.vpn"),
            Some(peer)
        );
    }

    #[tokio::test]
    async fn newer_signing_grant_resets_servers_version_sequence() {
        let now = OffsetDateTime::now_utc();
        let fixture = fixture(now);
        // Simulate a compromised key publishing a far-future servers version.
        let future = ServersJws::sign(
            ENTRIES,
            now + time::Duration::days(3650),
            &fixture.root,
            &fixture.signing,
            &fixture.signing_key,
        )
        .unwrap();
        fixture
            .custom
            .import_bundle(&bundle(&future), None, None, None)
            .await
            .unwrap();

        let new_key = GrantSecretKey::generate();
        let newer = SigningGrant::sign(
            &fixture.root,
            &fixture.root_key,
            &new_key,
            &GrantPolicy::new(
                &[EndpointEntry::new(
                    SecretKey::from_bytes(&[5u8; 32]).public(),
                    "seed",
                )],
                false,
                NetworkRelays::N0,
            ),
            now + time::Duration::seconds(1),
            None,
            None,
        )
        .unwrap();
        let recovered = ServersJws::sign(
            ENTRIES,
            now + time::Duration::seconds(1),
            &fixture.root,
            &newer,
            &new_key,
        )
        .unwrap();
        fixture
            .custom
            .import_bundle(&bundle(&recovered), None, None, None)
            .await
            .unwrap();
        let info = fixture.custom.zone_info(fixture.root.kid).unwrap();
        assert_eq!(
            info.servers_version,
            Some(format_time(recovered.version).unwrap())
        );
        assert_eq!(
            info.seeds,
            vec![EndpointEntry::new(
                SecretKey::from_bytes(&[5u8; 32]).public(),
                "seed"
            )]
        );
    }

    #[tokio::test]
    async fn signing_high_water_blocks_old_key() {
        let now = OffsetDateTime::now_utc();
        let fixture = fixture(now);
        fixture
            .custom
            .import_bundle(&bundle(&fixture.servers), None, None, None)
            .await
            .unwrap();

        let new_key = GrantSecretKey::generate();
        let newer = SigningGrant::sign(
            &fixture.root,
            &fixture.root_key,
            &new_key,
            &GrantPolicy::new(
                &[EndpointEntry::new(
                    SecretKey::from_bytes(&[4u8; 32]).public(),
                    "seed",
                )],
                false,
                NetworkRelays::N0,
            ),
            now + time::Duration::seconds(1),
            None,
            None,
        )
        .unwrap();
        let servers = ServersJws::sign(
            ENTRIES,
            now + time::Duration::seconds(2),
            &fixture.root,
            &newer,
            &new_key,
        )
        .unwrap();
        fixture
            .custom
            .import_bundle(&bundle(&servers), None, None, None)
            .await
            .unwrap();

        // Replaying the old key with a newer servers version is still rejected.
        let old_newer = ServersJws::sign(
            ENTRIES,
            now + time::Duration::seconds(3),
            &fixture.root,
            &fixture.signing,
            &fixture.signing_key,
        )
        .unwrap();
        assert!(
            fixture
                .custom
                .import_bundle(&bundle(&old_newer), None, None, None)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn clients_and_servers_snapshots_are_stored_together() {
        let dir = tempfile::TempDir::new().unwrap();
        let custom = Networks::load(dir.path()).unwrap();
        let root_key = GrantSecretKey::generate();
        let signing_key = GrantSecretKey::generate();
        let member = SecretKey::from_bytes(&[7u8; 32]).public();
        let other = SecretKey::from_bytes(&[9u8; 32]).public();
        let seed = SecretKey::from_bytes(&[8u8; 32]).public();
        let now = OffsetDateTime::now_utc();
        let root = RootGrant::generate("example.com", None, None, &root_key).unwrap();
        let signing = SigningGrant::sign(
            &root,
            &root_key,
            &signing_key,
            &GrantPolicy::new(
                &[EndpointEntry::new(seed, "seed")],
                false,
                NetworkRelays::N0,
            ),
            now,
            None,
            None,
        )
        .unwrap();
        let clients_yaml = format!(
            "clients:\n  - endpoint: {}\n    description: Alice\n  - endpoint: {}\n    description: Bob\n",
            member.to_z32(),
            other.to_z32()
        );
        let clients = ClientsJws::sign(&clients_yaml, now, &signing, &signing_key).unwrap();
        let servers_yaml = format!(
            "records:\n  - name: alice.example.com\n    type: AAAA\n    ttl: 60\n    value: {}\n",
            member.to_z32()
        );
        let servers = ServersJws::sign(&servers_yaml, now, &root, &signing, &signing_key).unwrap();

        let outcome = custom
            .import_bundle(&servers.jws, Some(&clients.jws), None, None)
            .await
            .unwrap();
        assert!(outcome.full_state);
        assert_eq!(outcome.member_count, 2);
        assert_eq!(outcome.seeds.len(), 1);

        let info = custom.zone_info(root.kid).unwrap();
        assert!(info.full_state);
        assert_eq!(info.member_count, 2);
        assert_eq!(info.clients_version, Some(format_time(now).unwrap()));

        let clients_yaml = custom.export_clients_yaml(root.kid).unwrap();
        assert!(clients_yaml.contains("clients:"));
        let servers_yaml = custom.export_servers_yaml(root.kid).unwrap();
        assert!(servers_yaml.contains("records:"));

        let invites = [
            (Some(seed), 2),
            (Some(member), 2),
            (Some(other), 1),
            (None, 1),
        ];
        for (target, lines) in invites {
            let invite = custom.export_invite(root.kid, target).unwrap();
            assert_eq!(invite.lines().count(), lines, "invite for {target:?}");
            assert!(invite.ends_with('\n'));
        }
    }

    #[tokio::test]
    async fn servers_need_no_other_entry() {
        let dir = tempfile::TempDir::new().unwrap();
        let custom = Networks::load(dir.path()).unwrap();
        let root_key = GrantSecretKey::generate();
        let signing_key = GrantSecretKey::generate();
        let server = SecretKey::from_bytes(&[7u8; 32]).public();
        let now = OffsetDateTime::now_utc();
        let root = RootGrant::generate("example.com", None, None, &root_key).unwrap();
        let signing = SigningGrant::sign(
            &root,
            &root_key,
            &signing_key,
            &GrantPolicy::new(
                &[EndpointEntry::new(
                    SecretKey::from_bytes(&[8u8; 32]).public(),
                    "seed",
                )],
                false,
                NetworkRelays::N0,
            ),
            now,
            None,
            None,
        )
        .unwrap();
        let clients = ClientsJws::sign("clients: []\n", now, &signing, &signing_key).unwrap();
        let servers_yaml = format!(
            "records:\n  - name: server.example.com\n    type: AAAA\n    ttl: 60\n    value: {}\n",
            server.to_z32()
        );
        let servers = ServersJws::sign(&servers_yaml, now, &root, &signing, &signing_key).unwrap();

        let info = custom
            .import_bundle(&servers.jws, Some(&clients.jws), None, None)
            .await
            .unwrap();
        assert_eq!(info.member_count, 1);
        assert!(custom.is_authorized_peer(server));
        let invite = custom.export_invite(root.kid, Some(server)).unwrap();
        assert_eq!(invite.lines().count(), 2, "a server gets a full invite");
    }
}
