//! Event loop that turns peer selection into connections and pulls newer
//! snapshots.
//!
//! There is at most one established connection per peer, whichever side
//! opened it. Each connection exchanges every network the two peers share.
//! Offers from all connections feed one fetch coordinator that pulls each
//! network from one peer at a time.

use super::super::snapshot::{SnapshotVersions, is_newer};
use super::super::{Fingerprint, Networks, Zone};
use super::planner::{ActiveZone, MAX_SELECTED_PEERS, SyncPlanner};
use super::protocol::{
    CLOSE_DUPLICATE, Fetch, FetchResponse, MAX_FETCH_RESPONSE, Message, Offer, close, connect_sync,
    message_reader, open_stream, read_message, write_message,
};
use super::session::{Session, Wants};
use super::{FETCH_TIMEOUT, sync_candidates};
use anyhow::{Context, Result, bail};
use iroh::EndpointId;
use iroh::endpoint::Connection;
use rand::seq::SliceRandom;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, watch};
use tokio::time::{Instant, sleep_until, timeout};
use tokio_util::sync::CancellationToken;
use tokio_util::task::AbortOnDropHandle;
use tracing::debug;

/// Fallback re-planning interval when no rotation or retry is pending.
const IDLE_REPLAN: Duration = Duration::from_secs(30);

pub(crate) type SyncEventSender = mpsc::UnboundedSender<SyncEvent>;

pub(crate) enum SyncEvent {
    /// A remote opened a sync connection to this node.
    Inbound(Connection),
    /// An outbound connection attempt finished.
    Connected {
        peer: EndpointId,
        attempt: u64,
        result: Result<Connection, String>,
    },
    /// Both sides exchanged their first summary.
    SessionEstablished {
        id: u64,
    },
    /// The remote's offers changed.
    Offers {
        id: u64,
        offers: BTreeMap<Fingerprint, Offer>,
    },
    SessionClosed {
        id: u64,
        failed: bool,
    },
    FetchDone {
        zone: Fingerprint,
        id: u64,
        offer: SnapshotVersions,
        result: Result<(), String>,
    },
    /// A sync applied a newer snapshot of the zone.
    ZoneUpdated {
        zone: Fingerprint,
    },
}

struct SessionEntry {
    peer: EndpointId,
    outbound: bool,
    established: bool,
    conn: Connection,
    wants: watch::Sender<Wants>,
    /// The remote's latest offers.
    offers: BTreeMap<Fingerprint, Offer>,
    /// The offer each network was last fetched for. The same offer is not
    /// fetched again, even if the fetch returned something older.
    fetched: BTreeMap<Fingerprint, SnapshotVersions>,
    _task: AbortOnDropHandle<()>,
}

pub(super) struct SyncManager {
    networks: Arc<Networks>,
    events_tx: SyncEventSender,
    self_id: Option<EndpointId>,
    zones: BTreeMap<Fingerprint, Arc<Zone>>,
    /// Networks that may sync right now (unfiltered candidates).
    active: BTreeMap<Fingerprint, ActiveZone>,
    planner: SyncPlanner,
    selected: BTreeSet<EndpointId>,
    sessions: BTreeMap<u64, SessionEntry>,
    connecting: BTreeMap<EndpointId, (u64, AbortOnDropHandle<()>)>,
    fetching: BTreeMap<Fingerprint, AbortOnDropHandle<()>>,
    /// (network, session) pairs whose remote currently offers the network;
    /// counted in the zone's sync streams.
    live: BTreeMap<(Fingerprint, u64), Arc<Zone>>,
    next_id: u64,
}

impl SyncManager {
    pub(super) fn new(networks: Arc<Networks>, events_tx: SyncEventSender) -> Self {
        Self {
            networks,
            events_tx,
            self_id: None,
            zones: BTreeMap::new(),
            active: BTreeMap::new(),
            planner: SyncPlanner::default(),
            selected: BTreeSet::new(),
            sessions: BTreeMap::new(),
            connecting: BTreeMap::new(),
            fetching: BTreeMap::new(),
            live: BTreeMap::new(),
            next_id: 0,
        }
    }

    pub(super) async fn run(
        mut self,
        shutdown: CancellationToken,
        mut events: mpsc::UnboundedReceiver<SyncEvent>,
    ) {
        let mut changes = self.networks.network_changes();
        self.reconcile(Instant::now());
        loop {
            let now = Instant::now();
            let deadline = self.planner.next_deadline(now).unwrap_or(now + IDLE_REPLAN);
            tokio::select! {
                _ = shutdown.cancelled() => break,
                changed = changes.changed() => {
                    if changed.is_err() {
                        break;
                    }
                    self.reconcile(Instant::now());
                }
                event = events.recv() => {
                    let Some(event) = event else {
                        break;
                    };
                    if self.handle_event(event, Instant::now()) {
                        self.reconcile(Instant::now());
                    }
                }
                _ = sleep_until(deadline) => self.reconcile(Instant::now()),
            }
        }
        self.shutdown_all();
    }

    fn reconcile(&mut self, now: Instant) {
        self.refresh_zones();
        let Some(self_id) = self.networks.self_id() else {
            self.shutdown_all();
            return;
        };
        self.self_id = Some(self_id);
        self.active = active_zones(&self.networks, &self.zones, self_id);

        // Peers that reject a network are no slot candidates for it, but
        // they still learn that we want it, so they can offer it later.
        let mut plannable = self.active.clone();
        for session in self.sessions.values().filter(|s| s.established) {
            for (zone, offer) in &session.offers {
                if matches!(offer, Offer::Rejected { .. })
                    && let Some(plan) = plannable.get_mut(zone)
                {
                    plan.candidates.remove(&session.peer);
                }
            }
        }
        self.selected = self.planner.plan(&plannable, now);

        self.connecting
            .retain(|peer, _| self.selected.contains(peer));
        let selected: Vec<EndpointId> = self.selected.iter().copied().collect();
        for peer in selected {
            if !self.has_session(peer) && !self.connecting.contains_key(&peer) {
                self.connect(peer);
            }
        }
        for session in self.sessions.values() {
            let wants = self.wants_for(session.peer);
            session.wants.send_if_modified(|current| {
                let modified = *current != wants;
                *current = wants;
                modified
            });
        }
        self.update_live();
        let zones: Vec<Fingerprint> = self.active.keys().copied().collect();
        for zone in zones {
            self.evaluate(zone);
        }
    }

    /// Drops state of zones that were removed or replaced.
    fn refresh_zones(&mut self) {
        let current: BTreeMap<Fingerprint, Arc<Zone>> = self
            .networks
            .zones()
            .into_iter()
            .map(|zone| (zone.fingerprint, zone))
            .collect();
        for (fingerprint, zone) in &self.zones {
            if !current
                .get(fingerprint)
                .is_some_and(|current| Arc::ptr_eq(current, zone))
            {
                self.planner.remove_zone(*fingerprint);
                self.fetching.remove(fingerprint);
            }
        }
        self.zones = current;
    }

    /// Whether `peer` has an established connection or an outbound one that
    /// is being set up.
    fn has_session(&self, peer: EndpointId) -> bool {
        self.sessions
            .values()
            .any(|session| session.peer == peer && (session.established || session.outbound))
    }

    /// Every active network in which `peer` is a seed or server.
    fn wants_for(&self, peer: EndpointId) -> Wants {
        Wants {
            networks: self
                .active
                .iter()
                .filter(|(_, plan)| plan.candidates.contains(&peer))
                .map(|(zone, _)| *zone)
                .collect(),
            keep_open: self.selected.contains(&peer),
        }
    }

    fn connect(&mut self, peer: EndpointId) {
        let attempt = self.next_id();
        let networks = self.networks.clone();
        let events = self.events_tx.clone();
        let task = tokio::spawn(async move {
            let result = match networks.endpoint() {
                Some(endpoint) => connect_sync(&endpoint, peer).await,
                None => Err(anyhow::anyhow!("endpoint not attached")),
            };
            let _ = events.send(SyncEvent::Connected {
                peer,
                attempt,
                result: result.map_err(|e| format!("{e:#}")),
            });
        });
        self.connecting
            .insert(peer, (attempt, AbortOnDropHandle::new(task)));
    }

    fn spawn_session(&mut self, conn: Connection, outbound: bool) {
        let id = self.next_id();
        let peer = conn.remote_id();
        let (wants, wants_rx) = watch::channel(self.wants_for(peer));
        let session = Session {
            networks: self.networks.clone(),
            conn: conn.clone(),
            id,
            outbound,
            wants: wants_rx,
            events: Some(self.events_tx.clone()),
        };
        let task = AbortOnDropHandle::new(tokio::spawn(session.run()));
        self.sessions.insert(
            id,
            SessionEntry {
                peer,
                outbound,
                established: false,
                conn,
                wants,
                offers: BTreeMap::new(),
                fetched: BTreeMap::new(),
                _task: task,
            },
        );
    }

    /// Updates state for `event`; returns whether a re-plan is needed.
    fn handle_event(&mut self, event: SyncEvent, now: Instant) -> bool {
        match event {
            SyncEvent::Inbound(conn) => {
                self.spawn_session(conn, false);
                false
            }
            SyncEvent::Connected {
                peer,
                attempt,
                result,
            } => {
                if self
                    .connecting
                    .get(&peer)
                    .is_none_or(|(current, _)| *current != attempt)
                {
                    if let Ok(conn) = result {
                        close(&conn, CLOSE_DUPLICATE, b"sync connection not needed");
                    }
                    return false;
                }
                self.connecting.remove(&peer);
                match result {
                    Ok(conn) if self.has_session(peer) => {
                        close(&conn, CLOSE_DUPLICATE, b"duplicate sync connection");
                    }
                    Ok(conn) => self.spawn_session(conn, true),
                    Err(e) => {
                        debug!("network sync connection to {} failed: {e}", peer.to_z32());
                        self.fail_peer(peer, now);
                    }
                }
                true
            }
            SyncEvent::SessionEstablished { id } => {
                let Some(session) = self.sessions.get_mut(&id) else {
                    return false;
                };
                session.established = true;
                let peer = session.peer;
                self.connecting.remove(&peer);
                self.tie_break(peer);
                true
            }
            SyncEvent::Offers { id, offers } => {
                let Some(session) = self.sessions.get_mut(&id) else {
                    return false;
                };
                let peer = session.peer;
                let changed: Vec<Fingerprint> = offers
                    .iter()
                    .filter(|(zone, offer)| session.offers.get(zone) != Some(offer))
                    .map(|(zone, _)| *zone)
                    .collect();
                session.offers = offers;
                for zone in &changed {
                    match &self.sessions[&id].offers[zone] {
                        Offer::Available(_) => self.planner.succeeded(*zone, peer),
                        Offer::Rejected { reason } => {
                            debug!(
                                "network sync peer {} rejects {zone}: {reason}",
                                peer.to_z32()
                            );
                            self.planner.fail(*zone, peer, now);
                        }
                    }
                }
                true
            }
            SyncEvent::SessionClosed { id, failed } => {
                let Some(session) = self.sessions.remove(&id) else {
                    return false;
                };
                // Inbound connections that never sent a summary are one-shot
                // fetches; their end says nothing about the peer.
                if failed && (session.established || session.outbound) {
                    self.fail_peer(session.peer, now);
                }
                true
            }
            SyncEvent::FetchDone {
                zone,
                id,
                offer,
                result,
            } => {
                self.fetching.remove(&zone);
                if let Some(session) = self.sessions.get_mut(&id) {
                    session.fetched.insert(zone, offer);
                    if let Err(e) = result {
                        debug!(
                            "network sync fetch of {zone} from {} failed: {e}",
                            session.peer.to_z32()
                        );
                        let peer = session.peer;
                        self.planner.fail(zone, peer, now);
                    }
                }
                true
            }
            SyncEvent::ZoneUpdated { zone } => {
                self.planner.zone_updated(zone, now);
                true
            }
        }
    }

    /// Fails every network `peer` was wanted for.
    fn fail_peer(&mut self, peer: EndpointId, now: Instant) {
        for zone in self.wants_for(peer).networks {
            self.planner.fail(zone, peer, now);
        }
    }

    /// Keeps one established connection to `peer`: the one opened by the
    /// endpoint with the lower ID (the newest one if both have the same
    /// initiator). Both sides apply the same rule, so they close the same
    /// connection.
    fn tie_break(&mut self, peer: EndpointId) {
        let Some(self_id) = self.self_id.or_else(|| self.networks.self_id()) else {
            return;
        };
        let mut established: Vec<(EndpointId, std::cmp::Reverse<u64>, u64)> = self
            .sessions
            .iter()
            .filter(|(_, session)| session.peer == peer && session.established)
            .map(|(id, session)| {
                let initiator = if session.outbound { self_id } else { peer };
                (initiator, std::cmp::Reverse(*id), *id)
            })
            .collect();
        established.sort();
        for (_, _, id) in established.into_iter().skip(1) {
            if let Some(session) = self.sessions.remove(&id) {
                close(&session.conn, CLOSE_DUPLICATE, b"duplicate sync connection");
            }
        }
    }

    /// Pulls `zone` from the peer with the newest offer unless a pull for it
    /// is already running.
    fn evaluate(&mut self, zone: Fingerprint) {
        if self.fetching.contains_key(&zone) || !self.active.contains_key(&zone) {
            return;
        }
        let (Some(current), Some(self_id)) = (self.zones.get(&zone).cloned(), self.self_id) else {
            return;
        };
        let (local, full_state) =
            current.read(|state| (state.versions(), state.is_sync_capable(self_id)));
        let mut offers: Vec<(u64, &SnapshotVersions)> = self
            .sessions
            .iter()
            .filter(|(_, session)| session.established)
            .filter_map(|(id, session)| match session.offers.get(&zone) {
                Some(Offer::Available(offer))
                    if session.fetched.get(&zone) != Some(offer)
                        && needs(offer, &local, full_state) =>
                {
                    Some((*id, offer))
                }
                _ => None,
            })
            .collect();
        offers.shuffle(&mut rand::rng());
        let best = offers.into_iter().reduce(|best, candidate| {
            if is_better(candidate.1, best.1) {
                candidate
            } else {
                best
            }
        });
        let Some((id, offer)) = best else {
            return;
        };
        let offer = offer.clone();
        let conn = self.sessions[&id].conn.clone();
        let networks = self.networks.clone();
        let events = self.events_tx.clone();
        let task = tokio::spawn(async move {
            let result = fetch(&networks, &current, &conn, local)
                .await
                .map_err(|e| format!("{e:#}"));
            let _ = events.send(SyncEvent::FetchDone {
                zone,
                id,
                offer,
                result,
            });
        });
        self.fetching.insert(zone, AbortOnDropHandle::new(task));
    }

    /// Counts each (network, connection) pair whose remote offers a network
    /// we want in the zone's sync streams.
    fn update_live(&mut self) {
        let mut desired = BTreeSet::new();
        for (id, session) in &self.sessions {
            if !session.established {
                continue;
            }
            let wants = session.wants.borrow();
            for (zone, offer) in &session.offers {
                if matches!(offer, Offer::Available(_)) && wants.networks.contains(zone) {
                    desired.insert((*zone, *id));
                }
            }
        }
        self.live.retain(|key, zone| {
            let keep = desired.contains(key)
                && self
                    .zones
                    .get(&key.0)
                    .is_some_and(|current| Arc::ptr_eq(current, zone));
            if !keep {
                zone.sync_stream_closed();
            }
            keep
        });
        for key in desired {
            if self.live.contains_key(&key) {
                continue;
            }
            if let Some(zone) = self.zones.get(&key.0) {
                zone.sync_stream_opened();
                self.live.insert(key, zone.clone());
            }
        }
    }

    fn shutdown_all(&mut self) {
        self.planner.clear();
        self.active.clear();
        self.selected.clear();
        self.connecting.clear();
        self.fetching.clear();
        self.sessions.clear();
        self.update_live();
        self.zones.clear();
    }

    fn next_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }
}

impl Drop for SyncManager {
    fn drop(&mut self) {
        for zone in self.live.values() {
            zone.sync_stream_closed();
        }
        self.live.clear();
    }
}

/// Whether `offer` has something this node would apply.
fn needs(offer: &SnapshotVersions, local: &SnapshotVersions, full_state: bool) -> bool {
    is_newer(offer.servers.as_ref(), local.servers.as_ref())
        || (full_state && is_newer(offer.devices.as_ref(), local.devices.as_ref()))
}

/// Whether `candidate` is a better source than `best`: newer servers first, then
/// newer devices list.
fn is_better(candidate: &SnapshotVersions, best: &SnapshotVersions) -> bool {
    if is_newer(candidate.servers.as_ref(), best.servers.as_ref()) {
        return true;
    }
    if is_newer(best.servers.as_ref(), candidate.servers.as_ref()) {
        return false;
    }
    is_newer(candidate.devices.as_ref(), best.devices.as_ref())
}

/// Pulls one network over an existing connection and applies the result.
async fn fetch(
    networks: &Arc<Networks>,
    zone: &Arc<Zone>,
    conn: &Connection,
    have: SnapshotVersions,
) -> Result<()> {
    let (mut send, recv) = open_stream(conn).await?;
    let request = Message::Fetch(Fetch {
        network: zone.fingerprint.to_hex(),
        have,
    });
    write_message(&mut send, &request).await?;
    let _ = send.finish();
    let mut recv = message_reader(recv, MAX_FETCH_RESPONSE);
    let response = timeout(FETCH_TIMEOUT, read_message(&mut recv))
        .await
        .context("network sync fetch timed out")??;
    match response {
        FetchResponse::Network(data) => {
            networks.apply_snapshots(zone, data)?;
            Ok(())
        }
        FetchResponse::Rejected(reason) => bail!("{reason}"),
    }
}

/// Networks that may sync right now, with their unfiltered candidates.
pub(super) fn active_zones(
    networks: &Networks,
    zones: &BTreeMap<Fingerprint, Arc<Zone>>,
    self_id: EndpointId,
) -> BTreeMap<Fingerprint, ActiveZone> {
    zones
        .iter()
        .filter_map(|(fingerprint, zone)| {
            zone.read(|state| {
                if !networks.sync_allowed(state, self_id) {
                    return None;
                }
                let slots = if state.is_sync_capable(self_id) {
                    MAX_SELECTED_PEERS
                } else {
                    1
                };
                Some((
                    *fingerprint,
                    ActiveZone {
                        slots,
                        candidates: sync_candidates(state, self_id),
                    },
                ))
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::networks::snapshot::SnapshotSummary;
    use time::OffsetDateTime;

    fn versions(grant: i64, servers: i64, devices: Option<i64>) -> SnapshotVersions {
        let at = |seconds| OffsetDateTime::from_unix_timestamp(1_767_225_600 + seconds).unwrap();
        SnapshotVersions {
            servers: Some(SnapshotSummary::new(at(grant), at(servers), "s")),
            devices: devices.map(|devices| SnapshotSummary::new(at(grant), at(devices), "c")),
        }
    }

    #[test]
    fn needs_newer_servers_or_devices_for_full_state() {
        let local = versions(0, 10, Some(10));
        // (offer, full state, needed)
        let tests = [
            (versions(0, 11, Some(10)), false, true),
            (versions(0, 10, Some(11)), true, true),
            (versions(0, 10, Some(11)), false, false),
            (versions(0, 10, Some(10)), true, false),
            (versions(1, 1, None), false, true),
            (versions(0, 9, Some(12)), false, false),
        ];
        for (offer, full_state, needed) in tests {
            assert_eq!(needs(&offer, &local, full_state), needed, "{offer:?}");
        }
    }

    #[test]
    fn best_offer_prefers_newer_servers_then_devices() {
        assert!(is_better(
            &versions(0, 11, None),
            &versions(0, 10, Some(20))
        ));
        assert!(is_better(&versions(1, 0, None), &versions(0, 10, None)));
        assert!(is_better(
            &versions(0, 10, Some(11)),
            &versions(0, 10, Some(10))
        ));
        assert!(!is_better(
            &versions(0, 10, Some(10)),
            &versions(0, 10, Some(10))
        ));
    }
}
