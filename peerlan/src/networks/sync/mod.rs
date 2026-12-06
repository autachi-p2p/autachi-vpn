//! Signed membership and DNS snapshot sync over iroh: summaries are pushed,
//! snapshots are pulled.
//!
//! There are two node types with different sync behavior:
//! * client-only: syncs only the DNS entries and selects one seed/server
//! * seed/server: syncs the full state and selects up to three random
//!   seeds/servers
//!
//! The planner selects peers per network; the manager keeps at most one
//! connection per peer, whichever side opened it. On a connection each side
//! tells the other which shared networks it wants and offers the snapshot
//! summaries it serves for the networks the other side wants. Whenever an
//! offer changes, the new summary is pushed. A node pulls a network only
//! when an offer is newer than its own snapshot, from one peer at a time,
//! so each update crosses each node about once. Server pairs exchange
//! updates in both directions over the same connection; ordinary clients
//! only pull and never serve.

mod manager;
mod planner;
mod protocol;
mod session;
#[cfg(test)]
mod tests;

pub(super) use manager::{SyncEvent, SyncEventSender};
pub use protocol::FetchedNetwork;

use super::snapshot::SnapshotVersions;
use super::{
    EntriesJws, IS_MOBILE, MOBILE_REFRESH_AGE, MOBILE_REFRESH_RETRY, MembersJws, NetworkSelector,
    Networks, SyncOutcome, Zone, ZoneState,
};
use anyhow::{Context, Result, bail};
use iroh::EndpointId;
use iroh::endpoint::Connection;
use protocol::{
    Fetch, FetchResponse, MAX_FETCH_RESPONSE, Message, connect_sync, message_reader, open_stream,
    read_message, write_message,
};
use rand::seq::SliceRandom;
use session::{Session, Wants};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::sync::{mpsc, watch};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info};

const SYNC_TIMEOUT: Duration = Duration::from_secs(10);
/// A fetch may wait for one of the publisher's limited response slots.
const FETCH_TIMEOUT: Duration = Duration::from_secs(30);

impl Networks {
    /// Fetches the current DNS and members snapshots for `selector` from `via`
    /// without changing local state.
    pub async fn fetch_network(
        self: &Arc<Self>,
        selector: NetworkSelector,
        via: EndpointId,
    ) -> Result<FetchedNetwork> {
        self.fetch_once(via, &selector.to_string(), SnapshotVersions::default())
            .await
    }

    /// Manual refresh: try every sync candidate once.
    pub(crate) async fn sync_all(self: &Arc<Self>, zone: &Arc<Zone>) -> SyncOutcome {
        let mut outcome = SyncOutcome::default();
        let Some(self_id) = self.self_id() else {
            outcome.errors.push("endpoint not attached".into());
            return outcome;
        };
        let peers = zone.read(|state| sync_candidates(state, self_id));
        if peers.is_empty() {
            return outcome;
        }

        let _guard = zone.sync.lock().await;
        for (peer, result) in self
            .fetch_from_peers_locked(zone, peers.into_iter().collect(), false)
            .await
        {
            outcome.attempted += 1;
            match result {
                Ok(true) => outcome.succeeded += 1,
                Ok(false) => {}
                Err(e) => outcome.errors.push(format!("{}: {e:#}", peer.to_z32())),
            }
        }
        outcome.version = Some(zone.read(|state| state.entries.payload.version.clone()));
        outcome
    }

    /// Whether a passive mobile lookup should trigger a refresh now.
    pub(crate) fn mobile_refresh_needed(&self, zone: &Arc<Zone>) -> bool {
        IS_MOBILE
            && zone.sync_streams() == 0
            && zone.read(|state| should_refresh_mobile(state, SystemTime::now()))
    }

    /// Mobile passive lookup refresh: one shot, at most every four hours
    /// (or after the retry backoff following a failure).
    pub(crate) async fn refresh_if_stale(self: &Arc<Self>, zone: &Arc<Zone>) -> Result<()> {
        if !self.mobile_refresh_needed(zone) {
            return Ok(());
        }
        let _guard = zone.sync.lock().await;
        // Another lookup may have refreshed while we waited for the lock.
        if !self.mobile_refresh_needed(zone) {
            return Ok(());
        }
        let self_id = self.self_id().context("endpoint not attached")?;
        let mut peers: Vec<EndpointId> = zone
            .read(|state| sync_candidates(state, self_id))
            .into_iter()
            .collect();
        if peers.is_empty() {
            return Ok(());
        }
        peers.shuffle(&mut rand::rng());
        let mut last_error = None;
        for (_, result) in self.fetch_from_peers_locked(zone, peers, true).await {
            match result {
                Ok(true) => return Ok(()),
                Ok(false) => {}
                Err(e) => last_error = Some(e),
            }
        }
        Err(last_error.unwrap_or_else(|| anyhow::anyhow!("all DNS peers failed")))
    }

    /// One-shot sync of `zone` from each of `peers` in order while holding
    /// `zone.sync`, optionally stopping after the first peer that leaves the
    /// zone usable. Returns each attempted peer's result.
    async fn fetch_from_peers_locked(
        self: &Arc<Self>,
        zone: &Arc<Zone>,
        peers: Vec<EndpointId>,
        until_usable: bool,
    ) -> Vec<(EndpointId, Result<bool>)> {
        let _ = zone.set_attempt(SystemTime::now());
        let mut results = Vec::new();
        for peer in peers {
            let result = self.fetch_zone(zone, peer).await;
            if let Err(e) = &result {
                debug!("network sync with {} failed: {e:#}", peer.to_z32());
            }
            let usable = matches!(result, Ok(true));
            results.push((peer, result));
            if until_usable && usable {
                break;
            }
        }
        results
    }

    /// Pulls `zone` from `peer` on a fresh connection. Returns whether the
    /// zone now has usable entries.
    async fn fetch_zone(self: &Arc<Self>, zone: &Arc<Zone>, peer: EndpointId) -> Result<bool> {
        let have = zone.read(ZoneState::versions);
        let data = self
            .fetch_once(peer, &zone.fingerprint.to_hex(), have)
            .await?;
        self.apply_snapshots(zone, data)?;
        Ok(zone.read(ZoneState::is_usable))
    }

    /// Sends one fetch on a fresh connection.
    async fn fetch_once(
        &self,
        peer: EndpointId,
        network: &str,
        have: SnapshotVersions,
    ) -> Result<FetchedNetwork> {
        if self.self_id() == Some(peer) {
            bail!("refusing to sync with the local endpoint");
        }
        let endpoint = self.endpoint().context("endpoint not attached")?;
        let conn = connect_sync(&endpoint, peer).await?;
        let (mut send, recv) = open_stream(&conn).await?;
        let request = Message::Fetch(Fetch {
            network: network.to_string(),
            have,
        });
        write_message(&mut send, &request).await?;
        let _ = send.finish();
        let mut recv = message_reader(recv, MAX_FETCH_RESPONSE);
        let response = timeout(FETCH_TIMEOUT, read_message(&mut recv))
            .await
            .context("network sync response timed out")??;
        protocol::close(&conn, protocol::CLOSE_NOT_NEEDED, b"fetch done");
        match response {
            FetchResponse::Network(data) => Ok(data),
            FetchResponse::Rejected(reason) => bail!("{reason}"),
        }
    }

    /// Applies snapshots received from a peer. Each snapshot is checked on
    /// its own, so an expired members snapshot cannot block a DNS update and
    /// members are accepted when the new DNS makes this node a server.
    /// Returns whether anything changed.
    pub(super) fn apply_snapshots(
        self: &Arc<Self>,
        zone: &Arc<Zone>,
        data: FetchedNetwork,
    ) -> Result<bool> {
        let self_id = self.self_id().context("endpoint not attached")?;
        let root = zone.read(|state| state.root.clone());
        let entries = data
            .dns
            .as_deref()
            .map(|jws| EntriesJws::parse_and_verify(jws, &root))
            .transpose()?
            .filter(|entries| entries.is_usable_now(&root));
        let members = data
            .members
            .as_deref()
            .map(|jws| MembersJws::parse_and_verify(jws, &root))
            .transpose()?
            .filter(|members| members.is_usable_now(&root));
        // The role follows the newest DNS, which may arrive with the members.
        let full_state = zone.read(|state| match &entries {
            Some(entries) if entries.summary().is_newer_than(state.entries.summary()) => {
                entries.is_sync_capable(self_id)
            }
            _ => state.is_sync_capable(self_id),
        });
        if members.is_some() && !full_state {
            debug!(
                "Ignoring members snapshot for client-only network {}",
                zone.fingerprint
            );
        }
        let members = members.filter(|_| full_state);

        let now = SystemTime::now();
        let applied = zone.apply(entries, members, now, false)?;
        let members_dropped = self.drop_client_members(zone)?;
        if applied || members_dropped {
            self.zones_changed();
            let (dns, members) = zone.read(|state| {
                (
                    state.entries.payload.version.clone(),
                    state
                        .members
                        .as_ref()
                        .map(|members| members.payload.version.clone()),
                )
            });
            info!(
                "Updated network {} to DNS {dns} / members {}",
                zone.fingerprint,
                members.as_deref().unwrap_or("none")
            );
        }
        if applied && let Some(events) = self.sync_events.get() {
            let _ = events.send(SyncEvent::ZoneUpdated {
                zone: zone.fingerprint,
            });
        }
        // Applying newer usable entries already records the success.
        if !applied {
            zone.mark_synced(now)?;
        }
        Ok(applied)
    }

    /// Starts the sync manager: peer selection, connections and pulls.
    pub(crate) fn spawn_sync_tasks(self: &Arc<Self>, shutdown: CancellationToken) {
        let networks = self.clone();
        let (events_tx, events_rx) = mpsc::unbounded_channel();
        let _ = networks.sync_events.set(events_tx.clone());
        tokio::spawn(async move {
            if networks.self_id().is_none() {
                return;
            }
            manager::SyncManager::new(networks, events_tx)
                .run(shutdown, events_rx)
                .await;
        });
    }

    /// Accepts a network sync connection. With a running sync manager the
    /// connection also carries this node's own wants; otherwise it only
    /// serves.
    pub(crate) async fn handle_sync_connection(self: &Arc<Self>, conn: Connection) -> Result<()> {
        let conn = match self.sync_events.get() {
            Some(events) => match events.send(SyncEvent::Inbound(conn)) {
                Ok(()) => return Ok(()),
                Err(mpsc::error::SendError(SyncEvent::Inbound(conn))) => conn,
                Err(_) => unreachable!("only inbound connections are sent"),
            },
            None => conn,
        };
        let (_wants, wants_rx) = watch::channel(Wants::default());
        Session {
            networks: self.clone(),
            conn,
            id: 0,
            outbound: false,
            wants: wants_rx,
            events: None,
        }
        .run()
        .await;
        Ok(())
    }
}

/// Seeds and DNS-listed servers of the network, without this node.
pub(super) fn sync_candidates(state: &ZoneState, self_id: EndpointId) -> BTreeSet<EndpointId> {
    let mut candidates: BTreeSet<EndpointId> = state.effective_seeds().into_iter().collect();
    candidates.extend(state.entries.endpoint_ids().unwrap_or_default());
    candidates.remove(&self_id);
    candidates
}

fn should_refresh_mobile(state: &ZoneState, now: SystemTime) -> bool {
    let recent_failure = state.last_attempt.is_some_and(|attempt| {
        state.last_success.is_none_or(|success| attempt > success)
            && now.duration_since(attempt).unwrap_or_default() < MOBILE_REFRESH_RETRY
    });
    if recent_failure {
        return false;
    }
    if !state.is_usable() {
        return true;
    }
    state
        .last_success
        .is_none_or(|last| now.duration_since(last).unwrap_or_default() >= MOBILE_REFRESH_AGE)
}
