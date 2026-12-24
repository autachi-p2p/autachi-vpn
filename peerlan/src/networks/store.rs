//! One-file-per-root persistence for root-signed networks.

use super::entries::EntriesJws;
use super::grant::{Fingerprint, RootGrant};
use super::members::MembersJws;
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
    /// The latest accepted self-contained DNS entries JWS.
    pub entries: EntriesJws,
    /// The latest accepted members JWS. Clients may not have one.
    pub members: Option<MembersJws>,
    pub last_attempt: Option<SystemTime>,
    pub last_success: Option<SystemTime>,
}

impl ZoneState {
    pub fn usable_entries(&self) -> Option<&EntriesJws> {
        self.is_usable().then_some(&self.entries)
    }

    /// Whether the root and signing grant are currently valid, so the cached
    /// entries may be used for DNS and access control.
    pub fn is_usable(&self) -> bool {
        self.entries.is_usable_now(&self.root)
    }

    pub fn effective_seeds(&self) -> Vec<EndpointId> {
        self.entries.seed_ids().unwrap_or_default()
    }

    pub fn is_open(&self) -> bool {
        self.entries.signing.policy.open
    }

    pub fn is_full_state(&self) -> bool {
        self.members.is_some()
    }

    /// Whether this node can decide about every peer: open networks accept
    /// everyone, closed ones need the members list. Without it, only
    /// DNS-listed servers are authorized.
    pub fn can_authorize_peers(&self) -> bool {
        self.is_open() || self.is_full_state()
    }

    pub fn is_seed(&self, endpoint: EndpointId) -> bool {
        self.effective_seeds().contains(&endpoint)
    }

    pub fn is_server(&self, endpoint: EndpointId) -> bool {
        self.entries
            .endpoint_ids()
            .is_ok_and(|servers| servers.contains(&endpoint))
    }

    /// Whether this endpoint is a seed or DNS-listed server for the network.
    pub fn is_sync_capable(&self, endpoint: EndpointId) -> bool {
        self.entries.is_sync_capable(endpoint)
    }

    /// Summaries of the cached snapshots for sync.
    pub(crate) fn versions(&self) -> SnapshotVersions {
        SnapshotVersions {
            dns: Some(self.entries.summary().clone()),
            members: self
                .members
                .as_ref()
                .map(|members| members.summary().clone()),
        }
    }

    /// Whether this network grants the peer inbound access. Open networks
    /// accept every peer, closed ones their members and DNS-listed servers.
    /// Being a seed grants no access. An expired members snapshot is ignored.
    pub fn is_authorized_peer(&self, endpoint: EndpointId) -> bool {
        if !self.is_usable() {
            return false;
        }
        self.is_open()
            || self.is_server(endpoint)
            || self.members.as_ref().is_some_and(|members| {
                members.is_usable_now(&self.root)
                    && members
                        .member_ids()
                        .is_ok_and(|ids| ids.contains(&endpoint))
            })
    }

    /// Whether the peer may fetch this network's snapshots: every authorized
    /// peer, plus the seeds, which distribute them.
    pub fn may_sync(&self, endpoint: EndpointId) -> bool {
        self.is_authorized_peer(endpoint) || (self.is_usable() && self.is_seed(endpoint))
    }

    /// The seeds and listed members of a closed network, as long as the
    /// network and its members snapshot are valid.  Empty for open networks.
    pub fn listed_members(&self) -> BTreeSet<EndpointId> {
        let mut listed = BTreeSet::new();
        if self.is_usable() && !self.is_open() {
            listed.extend(self.effective_seeds());
            if let Some(members) = &self.members
                && members.is_usable_now(&self.root)
            {
                listed.extend(members.member_ids().unwrap_or_default());
            }
        }
        listed
    }

    /// Seeds plus every listed member, whether or not the members snapshot
    /// is currently valid.
    pub fn effective_member_ids(&self) -> BTreeSet<EndpointId> {
        let mut members: BTreeSet<EndpointId> = self.effective_seeds().into_iter().collect();
        if let Some(snapshot) = &self.members {
            members.extend(snapshot.member_ids().unwrap_or_default());
        }
        members
    }

    /// Why `entries` may not replace the cached snapshot, if it may not.
    fn entries_rejection(&self, entries: &EntriesJws) -> Option<&'static str> {
        let cached = &self.entries;
        if !entries.signing.root.is_same(&self.root) {
            Some(
                "DNS snapshot belongs to a different root with the same key; remove the network first",
            )
        } else if entries.signing.created_at > cached.signing.created_at {
            None
        } else if !entries.signing.is_same(&cached.signing) {
            Some(
                "signing grant is not newer than the cached grant (changing seeds requires a higher created_at)",
            )
        } else if entries.version <= cached.version {
            Some("DNS entries version is not newer than the cached version")
        } else {
            None
        }
    }

    /// Why `members` may not replace the cached snapshot, if it may not.
    fn members_rejection(&self, members: &MembersJws) -> Option<&'static str> {
        if !members.signing.root.is_same(&self.root) {
            return Some("members snapshot belongs to a different root");
        }
        let Some(cached) = &self.members else {
            return None;
        };
        let newer = members.signing.created_at > cached.signing.created_at
            || (members.signing.is_same(&cached.signing) && members.version > cached.version);
        (!newer).then_some("members snapshot is not newer than the cached members")
    }

    /// Checks that a DNS and members snapshot can be stored together.
    fn check_consistency(entries: &EntriesJws, members: Option<&MembersJws>) -> Result<()> {
        // A client without full state cannot verify members. It still
        // serves public DNS; access control happens at the server.
        let Some(members) = members else {
            return Ok(());
        };
        if !members.signing.root.is_same(&entries.signing.root)
            || !members.signing.is_same(&entries.signing)
        {
            anyhow::bail!("members and DNS snapshots do not share the same signing grant");
        }
        if entries.signing.policy.open {
            return Ok(());
        }
        let allowed = members.effective_member_ids()?;
        for endpoint in entries.endpoint_ids()? {
            if !allowed.contains(&endpoint) {
                anyhow::bail!(
                    "DNS entries reference endpoint {}, which is neither a member nor a seed",
                    endpoint.to_z32()
                );
            }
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
        entries: EntriesJws,
        members: Option<MembersJws>,
        now: SystemTime,
        path: PathBuf,
    ) -> Result<Self> {
        let root = entries.signing.root.clone();
        ZoneState::check_consistency(&entries, members.as_ref())?;
        let last_success = entries.is_usable_now(&root).then_some(now);
        let zone = Self {
            fingerprint: root.kid,
            path,
            state: RwLock::new(ZoneState {
                root,
                entries,
                members,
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
        let contents = std::fs::read_to_string(&path)
            .with_context(|| format!("failed to read zone file {}", path.display()))?;
        let file: ZoneFile = serde_json::from_str(&contents)
            .with_context(|| format!("failed to parse zone file {}", path.display()))?;
        if file.format != ZONE_FORMAT {
            anyhow::bail!(
                "unsupported zone file format {} in {}",
                file.format,
                path.display()
            );
        }
        let entries = match EntriesJws::parse_embedded(&file.entries) {
            Ok(entries) => entries,
            Err(e) => {
                warn!(
                    "Ignoring invalid cached DNS entries in {}: {e:#}",
                    path.display()
                );
                return Err(e);
            }
        };
        let root = entries.signing.root.clone();
        let mut members = match file.members {
            Some(jws) => match MembersJws::parse_and_verify(&jws, &root) {
                Ok(members) => Some(members),
                Err(e) => {
                    warn!(
                        "Ignoring invalid cached members in {}: {e:#}",
                        path.display()
                    );
                    None
                }
            },
            None => None,
        };
        // Stale members must not hide the DNS entries; sync fetches new ones.
        if members.is_some()
            && let Err(e) = ZoneState::check_consistency(&entries, members.as_ref())
        {
            warn!(
                "Ignoring inconsistent cached members in {}: {e:#}",
                path.display()
            );
            members = None;
        }
        if let Err(e) = ZoneState::check_consistency(&entries, members.as_ref()) {
            warn!(
                "Ignoring inconsistent cached zone in {}: {e:#}",
                path.display()
            );
            return Err(e);
        }
        Ok(Self {
            fingerprint: root.kid,
            path,
            state: RwLock::new(ZoneState {
                root,
                entries,
                members,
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

    /// Drops the members snapshot when this node is no longer a seed or
    /// DNS-listed server for the network.
    pub(crate) fn drop_members_if_client(&self, self_id: EndpointId) -> Result<bool> {
        let mut state = self.state.write().expect("zone lock poisoned");
        if state.is_sync_capable(self_id) || state.members.take().is_none() {
            return Ok(false);
        }
        drop(state);
        self.save()?;
        Ok(true)
    }

    pub(crate) fn save_lock(&self) -> std::sync::MutexGuard<'_, ()> {
        self.save_lock.lock().expect("zone save lock poisoned")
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
                .entries
                .payload
                .lookup(&name, Some(super::entries::RecordType::Aaaa))
            {
                super::entries::Lookup::Records(records) => {
                    if let Some(endpoint) = records
                        .iter()
                        .flat_map(|record| record.value.iter())
                        .find_map(|value| EndpointId::from_z32(value).ok())
                    {
                        return Some(endpoint);
                    }
                    let cname = records
                        .iter()
                        .find(|record| record.rtype == super::entries::RecordType::Cname)?;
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

    /// Records a completed exchange with currently usable entries.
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

    /// Applies verified DNS and/or members snapshots atomically. A snapshot
    /// that is not newer than the cached one is an error with
    /// `reject_stale`, otherwise it is ignored. Validity is the caller's
    /// decision. The zone is persisted only after the resulting state passes
    /// the consistency check. Returns whether anything changed.
    pub fn apply(
        &self,
        entries: Option<EntriesJws>,
        members: Option<MembersJws>,
        now: SystemTime,
        reject_stale: bool,
    ) -> Result<bool> {
        let mut state = self.state.write().expect("zone lock poisoned");
        let entries = accept(entries, |e| state.entries_rejection(e), reject_stale)?;
        let members = accept(members, |m| state.members_rejection(m), reject_stale)?;
        if entries.is_none() && members.is_none() {
            return Ok(false);
        }
        ZoneState::check_consistency(
            entries.as_ref().unwrap_or(&state.entries),
            members.as_ref().or(state.members.as_ref()),
        )?;
        if let Some(entries) = entries {
            let root = entries.signing.root.clone();
            state.last_success = entries.is_usable_now(&root).then_some(now);
            state.root = root;
            state.entries = entries;
        }
        if members.is_some() {
            state.members = members;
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
            entries: &'a str,
            members: Option<&'a str>,
            last_attempt_unix: Option<i64>,
            last_success_unix: Option<i64>,
        }
        let file = ZoneFileRef {
            format: ZONE_FORMAT,
            entries: &state.entries.jws,
            members: state.members.as_ref().map(|members| members.jws.as_str()),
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
    entries: String,
    #[serde(default)]
    members: Option<String>,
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
