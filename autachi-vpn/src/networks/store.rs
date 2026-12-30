//! One-file-per-root persistence for root-signed networks.

use super::clients::ClientsJws;
use super::grant::{Fingerprint, RootGrant};
use super::servers::ServersJws;
use super::snapshot::SnapshotVersions;
use anyhow::{Context, Result};
use iroh::EndpointId;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tracing::warn;

const ZONE_FORMAT: u32 = 1;

#[derive(Clone)]
pub struct ZoneState {
    /// The trust anchor. It is derived from the embedded root grant and is
    /// authoritative for the network name, DNS domain scope and root validity.
    pub root: RootGrant,
    /// The latest accepted self-contained servers JWS.
    pub servers: ServersJws,
    /// The latest accepted clients JWS. Client-only nodes have none.
    pub clients: Option<ClientsJws>,
    pub last_attempt: Option<SystemTime>,
    pub last_success: Option<SystemTime>,
}

impl ZoneState {
    pub fn usable_servers(&self) -> Option<&ServersJws> {
        self.is_usable().then_some(&self.servers)
    }

    /// Whether the root and signing grant are currently valid, so the cached
    /// snapshots may be used for DNS and access control.
    pub fn is_usable(&self) -> bool {
        self.servers.is_usable_now(&self.root)
    }

    pub fn effective_seeds(&self) -> Vec<EndpointId> {
        self.servers.seed_ids().unwrap_or_default()
    }

    pub fn is_open(&self) -> bool {
        self.servers.signing.policy.open
    }

    pub fn is_full_state(&self) -> bool {
        self.clients.is_some()
    }

    /// Whether this node can decide about every peer: open networks accept
    /// everyone, closed ones need the clients list. Without it, only
    /// servers are authorized.
    pub fn can_authorize_peers(&self) -> bool {
        self.is_open() || self.is_full_state()
    }

    pub fn is_seed(&self, endpoint: EndpointId) -> bool {
        self.effective_seeds().contains(&endpoint)
    }

    pub fn is_server(&self, endpoint: EndpointId) -> bool {
        self.servers
            .endpoint_ids()
            .is_ok_and(|servers| servers.contains(&endpoint))
    }

    /// Whether this endpoint is a seed or server for the network.
    pub fn is_sync_capable(&self, endpoint: EndpointId) -> bool {
        self.servers.is_sync_capable(endpoint)
    }

    /// Summaries of the cached snapshots for sync.
    pub(crate) fn versions(&self) -> SnapshotVersions {
        SnapshotVersions {
            servers: Some(self.servers.summary().clone()),
            clients: self
                .clients
                .as_ref()
                .map(|clients| clients.summary().clone()),
        }
    }

    /// Whether this network grants the peer inbound access. Open networks
    /// accept every peer, closed ones their members (clients and servers).
    /// Being a seed grants no access. An expired clients snapshot is ignored.
    pub fn is_authorized_peer(&self, endpoint: EndpointId) -> bool {
        if !self.is_usable() {
            return false;
        }
        self.is_open() || self.is_server(endpoint) || self.valid_client_ids().contains(&endpoint)
    }

    /// Whether the peer may fetch this network's snapshots: every authorized
    /// peer, plus the seeds, which distribute them.
    pub fn may_sync(&self, endpoint: EndpointId) -> bool {
        self.is_authorized_peer(endpoint) || (self.is_usable() && self.is_seed(endpoint))
    }

    /// The members and seeds of a closed network, as long as the network is
    /// valid. Empty for open networks.
    pub fn closed_network_peers(&self) -> BTreeSet<EndpointId> {
        if !self.is_usable() || self.is_open() {
            return BTreeSet::new();
        }
        let mut peers: BTreeSet<EndpointId> = self.valid_client_ids().into_iter().collect();
        peers.extend(self.server_ids());
        peers.extend(self.effective_seeds());
        peers
    }

    /// The members this node knows: every server and listed client, whether
    /// or not the snapshots are currently valid. Seeds only count if they are
    /// listed as well.
    pub fn member_ids(&self) -> BTreeSet<EndpointId> {
        let mut members: BTreeSet<EndpointId> = self.server_ids().into_iter().collect();
        if let Some(clients) = &self.clients {
            members.extend(clients.client_ids().unwrap_or_default());
        }
        members
    }

    fn server_ids(&self) -> Vec<EndpointId> {
        self.servers.endpoint_ids().unwrap_or_default()
    }

    /// The listed clients, or none if the clients snapshot isn't valid.
    fn valid_client_ids(&self) -> Vec<EndpointId> {
        self.clients
            .as_ref()
            .filter(|clients| clients.is_usable_now(&self.root))
            .and_then(|clients| clients.client_ids().ok())
            .unwrap_or_default()
    }

    /// Why `servers` may not replace the cached snapshot, if it may not.
    fn servers_rejection(&self, servers: &ServersJws) -> Option<&'static str> {
        let cached = &self.servers;
        if !servers.signing.root.is_same(&self.root) {
            Some(
                "servers snapshot belongs to a different root with the same key; remove the network first",
            )
        } else if servers.signing.created_at > cached.signing.created_at {
            None
        } else if !servers.signing.is_same(&cached.signing) {
            Some(
                "signing grant is not newer than the cached grant (changing seeds requires a higher created_at)",
            )
        } else if servers.version <= cached.version {
            Some("servers version is not newer than the cached version")
        } else {
            None
        }
    }

    /// Why `clients` may not replace the cached snapshot, if it may not.
    fn clients_rejection(&self, clients: &ClientsJws) -> Option<&'static str> {
        if !clients.signing.root.is_same(&self.root) {
            return Some("clients snapshot belongs to a different root");
        }
        let Some(cached) = &self.clients else {
            return None;
        };
        let newer = clients.signing.created_at > cached.signing.created_at
            || (clients.signing.is_same(&cached.signing) && clients.version > cached.version);
        (!newer).then_some("clients snapshot is not newer than the cached clients")
    }

    /// Checks that a servers and clients snapshot can be stored together.
    fn check_consistency(servers: &ServersJws, clients: &ClientsJws) -> Result<()> {
        if !clients.signing.root.is_same(&servers.signing.root)
            || !clients.signing.is_same(&servers.signing)
        {
            anyhow::bail!("clients and servers snapshots do not share the same signing grant");
        }
        Ok(())
    }
}

/// Keeps `snapshot` only if `rejection` finds no reason against it. A
/// rejected snapshot is an error with `reject_stale`, otherwise ignored.
fn accept<T>(
    snapshot: Option<T>,
    rejection: impl FnOnce(&T) -> Option<&'static str>,
    reject_stale: bool,
) -> Result<Option<T>> {
    let Some(snapshot) = snapshot else {
        return Ok(None);
    };
    match rejection(&snapshot) {
        None => Ok(Some(snapshot)),
        Some(reason) if reject_stale => anyhow::bail!(reason),
        Some(_) => Ok(None),
    }
}

pub struct Zone {
    pub fingerprint: Fingerprint,
    path: PathBuf,
    state: RwLock<ZoneState>,
    /// Serializes persistence so concurrent syncs cannot write an
    /// older snapshot after a newer one.
    save_lock: std::sync::Mutex<()>,
    /// Whether the zone has been removed from the trust store.
    removed: AtomicBool,
    /// Number of connections that currently offer this zone to this node.
    sync_streams: AtomicUsize,
    /// Serializes one-shot sync attempts for this zone.
    pub sync: tokio::sync::Mutex<()>,
}

impl Zone {
    pub fn new(
        servers: ServersJws,
        clients: Option<ClientsJws>,
        now: SystemTime,
        path: PathBuf,
    ) -> Result<Self> {
        let root = servers.signing.root.clone();
        if let Some(clients) = &clients {
            ZoneState::check_consistency(&servers, clients)?;
        }
        let last_success = servers.is_usable_now(&root).then_some(now);
        let zone = Self {
            fingerprint: root.kid,
            path,
            state: RwLock::new(ZoneState {
                root,
                servers,
                clients,
                last_attempt: None,
                last_success,
            }),
            save_lock: std::sync::Mutex::new(()),
            removed: AtomicBool::new(false),
            sync_streams: AtomicUsize::new(0),
            sync: tokio::sync::Mutex::new(()),
        };
        zone.save()?;
        Ok(zone)
    }

    pub fn load(path: PathBuf) -> Result<Self> {
        let contents = crate::fsutil::read_optional(&path)?
            .with_context(|| format!("there is no zone file {}", path.display()))?;
        let file: ZoneFile = serde_json::from_str(&contents)
            .with_context(|| format!("failed to parse zone file {}", path.display()))?;
        if file.format != ZONE_FORMAT {
            anyhow::bail!(
                "unsupported zone file format {} in {}",
                file.format,
                path.display()
            );
        }
        let servers = match ServersJws::parse_embedded(&file.servers) {
            Ok(servers) => servers,
            Err(e) => {
                warn!(
                    "Ignoring invalid cached servers snapshot in {}: {e:#}",
                    path.display()
                );
                return Err(e);
            }
        };
        let root = servers.signing.root.clone();
        let mut clients = match file.clients {
            Some(jws) => match ClientsJws::parse_and_verify(&jws, &root) {
                Ok(clients) => Some(clients),
                Err(e) => {
                    warn!(
                        "Ignoring invalid cached clients in {}: {e:#}",
                        path.display()
                    );
                    None
                }
            },
            None => None,
        };
        // Stale clients must not hide the servers snapshot; sync fetches new ones.
        if let Some(cached) = &clients
            && let Err(e) = ZoneState::check_consistency(&servers, cached)
        {
            warn!(
                "Ignoring inconsistent cached clients in {}: {e:#}",
                path.display()
            );
            clients = None;
        }
        Ok(Self {
            fingerprint: root.kid,
            path,
            state: RwLock::new(ZoneState {
                root,
                servers,
                clients,
                last_attempt: from_unix(file.last_attempt_unix),
                last_success: from_unix(file.last_success_unix),
            }),
            save_lock: std::sync::Mutex::new(()),
            removed: AtomicBool::new(false),
            sync_streams: AtomicUsize::new(0),
            sync: tokio::sync::Mutex::new(()),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn mark_removed(&self) {
        self.removed.store(true, Ordering::SeqCst);
    }

    pub(crate) fn sync_stream_opened(&self) {
        self.sync_streams.fetch_add(1, Ordering::SeqCst);
    }

    pub(crate) fn sync_stream_closed(&self) {
        self.sync_streams.fetch_sub(1, Ordering::SeqCst);
    }

    pub fn sync_streams(&self) -> usize {
        self.sync_streams.load(Ordering::SeqCst)
    }

    /// Drops the clients snapshot when this node is no longer a seed or
    /// server for the network.
    pub(crate) fn drop_clients_if_client_only(&self, self_id: EndpointId) -> Result<bool> {
        let mut state = self.state.write().expect("zone lock poisoned");
        if state.is_sync_capable(self_id) || state.clients.take().is_none() {
            return Ok(false);
        }
        drop(state);
        self.save()?;
        Ok(true)
    }

    /// Deletes the files of a removed network: its whole folder, or with
    /// `keep_keys` only the network itself.
    pub(crate) fn delete_state(&self, keep_keys: bool) -> Result<()> {
        let _save_guard = self.save_lock.lock().expect("zone save lock poisoned");
        let result = match self.path.parent() {
            Some(dir) if !keep_keys => std::fs::remove_dir_all(dir),
            _ => std::fs::remove_file(&self.path),
        };
        match result {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                Err(e).with_context(|| format!("failed to delete {}", self.path.display()))
            }
            _ => Ok(()),
        }
    }

    pub fn snapshot(&self) -> ZoneState {
        self.read(ZoneState::clone)
    }

    /// Runs `f` on the current state without cloning it.
    pub(crate) fn read<T>(&self, f: impl FnOnce(&ZoneState) -> T) -> T {
        f(&self.state.read().expect("zone lock poisoned"))
    }

    /// Whether the peer is authorized by this network (open networks accept
    /// every peer).
    pub fn is_authorized_peer(&self, endpoint: EndpointId) -> bool {
        self.state
            .read()
            .expect("zone lock poisoned")
            .is_authorized_peer(endpoint)
    }

    pub fn is_open_now(&self) -> bool {
        let state = self.state.read().expect("zone lock poisoned");
        state.is_usable() && state.is_open()
    }

    /// Resolves an `AAAA` entry in this root that holds an EndpointID,
    /// following CNAME records inside the snapshot.
    pub fn resolve_endpoint(&self, name: &str) -> Option<EndpointId> {
        let state = self.state.read().expect("zone lock poisoned");
        if !state.root.scope.covers(name) || !state.is_usable() {
            return None;
        }
        let mut name = name.to_string();
        for _ in 0..8 {
            match state
                .servers
                .payload
                .lookup(&name, Some(super::servers::RecordType::Aaaa))
            {
                super::servers::Lookup::Records(records) => {
                    if let Some(endpoint) = records
                        .iter()
                        .flat_map(|record| record.value.iter())
                        .find_map(|value| EndpointId::from_z32(value).ok())
                    {
                        return Some(endpoint);
                    }
                    let cname = records
                        .iter()
                        .find(|record| record.rtype == super::servers::RecordType::Cname)?;
                    name = cname.value.iter().next()?.clone();
                }
                _ => return None,
            }
        }
        None
    }

    pub fn set_attempt(&self, now: SystemTime) -> Result<()> {
        {
            let mut state = self.state.write().expect("zone lock poisoned");
            state.last_attempt = Some(now);
        }
        self.save()
    }

    /// Records a completed exchange with currently usable snapshots.
    pub fn mark_synced(&self, now: SystemTime) -> Result<()> {
        {
            let mut state = self.state.write().expect("zone lock poisoned");
            if !state.is_usable() {
                return Ok(());
            }
            state.last_success = Some(now);
        }
        self.save()
    }

    /// Applies verified servers and/or clients snapshots atomically. A snapshot
    /// that is not newer than the cached one is an error with
    /// `reject_stale`, otherwise it is ignored. Validity is the caller's
    /// decision. The zone is persisted only after the resulting state passes
    /// the consistency check. Returns whether anything changed.
    pub fn apply(
        &self,
        servers: Option<ServersJws>,
        clients: Option<ClientsJws>,
        now: SystemTime,
        reject_stale: bool,
    ) -> Result<bool> {
        let mut state = self.state.write().expect("zone lock poisoned");
        let servers = accept(servers, |e| state.servers_rejection(e), reject_stale)?;
        let clients = accept(clients, |m| state.clients_rejection(m), reject_stale)?;
        if servers.is_none() && clients.is_none() {
            return Ok(false);
        }
        if let Some(clients) = clients.as_ref().or(state.clients.as_ref()) {
            ZoneState::check_consistency(servers.as_ref().unwrap_or(&state.servers), clients)?;
        }
        if let Some(servers) = servers {
            let root = servers.signing.root.clone();
            state.last_success = servers.is_usable_now(&root).then_some(now);
            state.root = root;
            state.servers = servers;
        }
        if clients.is_some() {
            state.clients = clients;
        }
        drop(state);
        self.save()?;
        Ok(true)
    }

    fn save(&self) -> Result<()> {
        let _guard = self.save_lock.lock().expect("zone save lock poisoned");
        if self.removed.load(Ordering::SeqCst) {
            return Ok(());
        }
        let snapshot = self.snapshot();
        self.save_snapshot(&snapshot)
    }

    fn save_snapshot(&self, state: &ZoneState) -> Result<()> {
        #[derive(Serialize)]
        struct ZoneFileRef<'a> {
            format: u32,
            #[serde(rename = "entries")]
            servers: &'a str,
            #[serde(rename = "members")]
            clients: Option<&'a str>,
            last_attempt_unix: Option<i64>,
            last_success_unix: Option<i64>,
        }
        let file = ZoneFileRef {
            format: ZONE_FORMAT,
            servers: &state.servers.jws,
            clients: state.clients.as_ref().map(|clients| clients.jws.as_str()),
            last_attempt_unix: to_unix(state.last_attempt),
            last_success_unix: to_unix(state.last_success),
        };
        let json = serde_json::to_vec_pretty(&file)?;
        crate::fsutil::write_private(&self.path, json)
    }
}

#[derive(Deserialize)]
struct ZoneFile {
    format: u32,
    #[serde(rename = "entries")]
    servers: String,
    #[serde(rename = "members", default)]
    clients: Option<String>,
    #[serde(default)]
    last_attempt_unix: Option<i64>,
    #[serde(default)]
    last_success_unix: Option<i64>,
}

pub(crate) fn to_unix(time: Option<SystemTime>) -> Option<i64> {
    time.and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map(|duration| duration.as_secs() as i64)
}

fn from_unix(seconds: Option<i64>) -> Option<SystemTime> {
    seconds.and_then(|seconds| {
        UNIX_EPOCH.checked_add(Duration::from_secs(u64::try_from(seconds).ok()?))
    })
}
