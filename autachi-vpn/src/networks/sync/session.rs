//! One sync connection, in either direction.
//!
//! The initiator opens the control stream and sends its summary first; the
//! other side answers with offers for exactly the networks the initiator
//! wants. From then on both sides are equal: each sends a new summary when
//! its wants, its `keep_open` flag or its offers change, and each serves
//! fetch streams the other opens. Offer changes towards ordinary clients
//! are rate-limited across all connections.

use super::super::snapshot::{SnapshotVersions, is_newer};
use super::super::{Fingerprint, NetworkSelector, Networks, ZoneState};
use super::SYNC_TIMEOUT;
use super::manager::{SyncEvent, SyncEventSender};
use super::protocol::{
    CLOSE_NOT_NEEDED, CLOSE_PROTOCOL, Fetch, FetchResponse, FetchedNetwork, MAX_CONTROL_MESSAGE,
    MAX_FETCH_REQUEST, Message, MessageReader, Offer, Summary, SyncReject, close,
    is_intentional_close, message_reader, open_stream, read_message, write_message,
};
use anyhow::{Context, Result, bail};
use iroh::EndpointId;
use iroh::endpoint::{Connection, RecvStream, SendStream};
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{Semaphore, mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep_until, timeout};
use tracing::debug;

/// Offer pushes to ordinary clients, across all connections.
const PUSH_INTERVAL: Duration = Duration::from_millis(10);
const PUSH_BURST: u32 = 10;
/// Fetch responses served at the same time, across all connections.
const MAX_CONCURRENT_FETCHES: usize = 16;

static PUSH_LIMITER: PushLimiter = PushLimiter::new();
static FETCH_SLOTS: Semaphore = Semaphore::const_new(MAX_CONCURRENT_FETCHES);

/// What this node wants from the remote on one connection.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Wants {
    pub(super) networks: BTreeSet<Fingerprint>,
    /// Whether the planner selects the remote.
    pub(super) keep_open: bool,
}

pub(super) struct Session {
    pub(super) networks: Arc<Networks>,
    pub(super) conn: Connection,
    pub(super) id: u64,
    pub(super) outbound: bool,
    pub(super) wants: watch::Receiver<Wants>,
    /// The sync manager, if one runs.
    pub(super) events: Option<SyncEventSender>,
}

/// The control stream once both sides exchanged summaries.
struct Control {
    send: SendStream,
    recv: MessageReader<RecvStream>,
    /// What the remote last told us.
    remote: Summary,
    /// What we last told the remote.
    sent: Summary,
}

impl Session {
    pub(super) async fn run(mut self) {
        let mut failed = true;
        match self.serve(&mut failed).await {
            Ok(()) => {}
            Err(e) => {
                debug!(
                    "network sync connection with {} ended: {e:#}",
                    self.conn.remote_id().to_z32()
                );
                if failed {
                    close(&self.conn, CLOSE_PROTOCOL, b"sync protocol error");
                }
            }
        }
        self.send_event(SyncEvent::SessionClosed {
            id: self.id,
            failed,
        });
    }

    async fn serve(&mut self, failed: &mut bool) -> Result<()> {
        let remote_id = self.conn.remote_id();
        let mut streams = JoinSet::new();
        let (control_tx, mut control_rx) = mpsc::channel(1);
        let mut control = if self.outbound {
            let (mut send, recv) = open_stream(&self.conn).await?;
            let sent = self.summary(&BTreeSet::new());
            write_message(&mut send, &Message::Summary(sent.clone())).await?;
            Some(Control {
                send,
                recv: message_reader(recv, MAX_CONTROL_MESSAGE),
                remote: Summary::default(),
                sent,
            })
        } else {
            None
        };
        // The initiator's control stream is live once the remote answered.
        let mut established = false;
        let mut changes = self.networks.network_changes();
        let mut push_at: Option<Instant> = None;

        loop {
            tokio::select! {
                closed = self.conn.closed() => {
                    *failed = !is_intentional_close(&closed);
                    return Ok(());
                }
                accepted = self.conn.accept_bi() => {
                    let Ok((send, recv)) = accepted else {
                        // The connection is closing; `closed()` reports why.
                        continue;
                    };
                    let networks = self.networks.clone();
                    let control_tx = (!self.outbound).then(|| control_tx.clone());
                    streams.spawn(async move {
                        if let Err(e) = accept_stream(networks, remote_id, send, recv, control_tx).await {
                            debug!("network sync stream from {} failed: {e:#}", remote_id.to_z32());
                        }
                    });
                }
                Some(_) = streams.join_next(), if !streams.is_empty() => {}
                Some((mut send, recv, remote)) = control_rx.recv() => {
                    if control.is_some() {
                        bail!("second control stream");
                    }
                    let sent = self.summary(&remote.want);
                    write_message(&mut send, &Message::Summary(sent.clone())).await?;
                    control = Some(Control { send, recv, remote: remote.clone(), sent });
                    established = true;
                    self.send_event(SyncEvent::SessionEstablished { id: self.id });
                    self.report_offers(&remote);
                }
                message = read_control(&mut control) => {
                    let control = control.as_mut().expect("read_control waits without control");
                    let remote = match message? {
                        Message::Summary(summary) => summary,
                        Message::Fetch(_) => bail!("fetch on the control stream"),
                    };
                    if !established {
                        established = true;
                        self.send_event(SyncEvent::SessionEstablished { id: self.id });
                    }
                    let want_changed = remote.want != control.remote.want;
                    let offer_changed = remote.offer != control.remote.offer;
                    control.remote = remote;
                    if offer_changed {
                        self.report_offers(&control.remote);
                    }
                    if want_changed {
                        self.send_summary(control).await?;
                    }
                }
                changed = self.wants.changed(), if control.is_some() => {
                    if changed.is_err() {
                        // The sync manager stopped.
                        close(&self.conn, CLOSE_NOT_NEEDED, b"sync stopped");
                        *failed = false;
                        return Ok(());
                    }
                    let control = control.as_mut().expect("guarded by control.is_some()");
                    self.send_summary(control).await?;
                }
                changed = changes.changed(), if established && push_at.is_none() => {
                    if changed.is_err() {
                        return Ok(());
                    }
                    let control = control.as_ref().expect("established implies control");
                    if self.summary(&control.remote.want).offer != control.sent.offer {
                        push_at = Some(if self.remote_is_server(&control.remote.want) {
                            Instant::now()
                        } else {
                            PUSH_LIMITER.reserve(Instant::now())
                        });
                    }
                }
                _ = sleep_until(push_at.unwrap_or_else(Instant::now)), if push_at.is_some() => {
                    push_at = None;
                    let control = control.as_mut().expect("pushes need an established control stream");
                    self.send_summary(control).await?;
                }
            }

            if let Some(control) = &control
                && established
                && !control.sent.keep_open
                && !control.remote.keep_open
            {
                close(&self.conn, CLOSE_NOT_NEEDED, b"sync not needed");
                *failed = false;
                return Ok(());
            }
        }
    }

    /// Our current summary towards a remote that wants `remote_want`.
    fn summary(&self, remote_want: &BTreeSet<Fingerprint>) -> Summary {
        let wants = self.wants.borrow();
        let remote = self.conn.remote_id();
        Summary {
            want: wants.networks.clone(),
            offer: remote_want
                .iter()
                .map(|zone| (*zone, offer(&self.networks, *zone, remote)))
                .collect(),
            keep_open: wants.keep_open,
        }
    }

    /// Sends our current summary if it differs from the last one.
    async fn send_summary(&self, control: &mut Control) -> Result<()> {
        let summary = self.summary(&control.remote.want);
        if summary != control.sent {
            write_message(&mut control.send, &Message::Summary(summary.clone())).await?;
            control.sent = summary;
        }
        Ok(())
    }

    /// Whether the remote is a seed or server in a network it asked for.
    /// Such peers spread updates further and skip the push rate limit.
    fn remote_is_server(&self, remote_want: &BTreeSet<Fingerprint>) -> bool {
        let remote = self.conn.remote_id();
        remote_want.iter().any(|zone| {
            self.networks
                .zone(*zone)
                .is_some_and(|zone| zone.read(|state| state.is_sync_capable(remote)))
        })
    }

    fn report_offers(&self, remote: &Summary) {
        self.send_event(SyncEvent::Offers {
            id: self.id,
            offers: remote.offer.clone(),
        });
    }

    fn send_event(&self, event: SyncEvent) {
        if let Some(events) = &self.events {
            let _ = events.send(event);
        }
    }
}

/// Reads the next control message, or waits forever without a control stream.
async fn read_control(control: &mut Option<Control>) -> Result<Message> {
    match control {
        Some(control) => read_message(&mut control.recv).await,
        None => std::future::pending().await,
    }
}

type ControlStream = (SendStream, MessageReader<RecvStream>, Summary);

/// Handles a stream the remote opened: a fetch, or the initiator's control
/// stream (handed to the session through `control_tx`).
async fn accept_stream(
    networks: Arc<Networks>,
    remote: EndpointId,
    mut send: SendStream,
    recv: RecvStream,
    control_tx: Option<mpsc::Sender<ControlStream>>,
) -> Result<()> {
    let mut recv = message_reader(recv, MAX_CONTROL_MESSAGE.max(MAX_FETCH_REQUEST));
    let message: Message = timeout(SYNC_TIMEOUT, read_message(&mut recv))
        .await
        .context("sync request timed out")??;
    match message {
        Message::Fetch(fetch) => {
            let _permit = FETCH_SLOTS.acquire().await.context("fetch slots closed")?;
            let response = fetch_response(&networks, remote, &fetch);
            write_message(&mut send, &response).await?;
            let _ = send.finish();
            // Keep the stream open until the requester has read everything.
            let _ = timeout(SYNC_TIMEOUT, send.stopped()).await;
            Ok(())
        }
        Message::Summary(summary) => {
            let control_tx = control_tx.context("unexpected control stream")?;
            control_tx
                .send((send, recv, summary))
                .await
                .context("session closed")
        }
    }
}

/// The publisher's answer to a fetch.
pub(super) fn fetch_response(
    networks: &Networks,
    remote: EndpointId,
    fetch: &Fetch,
) -> FetchResponse {
    let Ok(selector) = NetworkSelector::parse(&fetch.network) else {
        return FetchResponse::Rejected(SyncReject::InvalidRequest);
    };
    let Some(zone) = networks.zone_for_selector(&selector) else {
        return FetchResponse::Rejected(SyncReject::UnknownNetwork);
    };
    zone.read(|state| match served_versions(networks, state, remote) {
        Err(reason) => FetchResponse::Rejected(reason),
        Ok(served) => {
            let newer = |summary: Option<&_>, have: Option<&_>| is_newer(summary, have);
            FetchResponse::Network(FetchedNetwork {
                servers: newer(served.servers.as_ref(), fetch.have.servers.as_ref())
                    .then(|| state.servers.jws.clone()),
                devices: newer(served.devices.as_ref(), fetch.have.devices.as_ref())
                    .then(|| state.devices.as_ref().map(|devices| devices.jws.clone()))
                    .flatten(),
            })
        }
    })
}

/// What this node offers `remote` for `zone`.
fn offer(networks: &Networks, zone: Fingerprint, remote: EndpointId) -> Offer {
    let Some(zone) = networks.zone(zone) else {
        return Offer::Rejected {
            reason: SyncReject::UnknownNetwork,
        };
    };
    zone.read(|state| match served_versions(networks, state, remote) {
        Ok(versions) => Offer::Available(versions),
        Err(reason) => Offer::Rejected { reason },
    })
}

/// The snapshots this node serves `remote`: servers to every authorized peer
/// and seed, the devices list only to seeds and servers.
fn served_versions(
    networks: &Networks,
    state: &ZoneState,
    remote: EndpointId,
) -> std::result::Result<SnapshotVersions, SyncReject> {
    let Some(self_id) = networks.self_id() else {
        return Err(SyncReject::NotServing);
    };
    if !networks.can_serve_sync(state, self_id) {
        return Err(SyncReject::NotServing);
    }
    if !state.may_sync(remote) {
        return Err(SyncReject::NotAuthorized);
    }
    let devices = state
        .devices
        .as_ref()
        .filter(|devices| state.is_sync_capable(remote) && devices.is_usable_now(&state.root));
    Ok(SnapshotVersions {
        servers: Some(state.servers.summary().clone()),
        devices: devices.map(|devices| devices.summary().clone()),
    })
}

/// Spreads offer pushes to ordinary clients over time: bursts of up to
/// `PUSH_BURST`, then one per `PUSH_INTERVAL`.
struct PushLimiter {
    next: Mutex<Option<Instant>>,
}

impl PushLimiter {
    const fn new() -> Self {
        Self {
            next: Mutex::new(None),
        }
    }

    /// Reserves the next push slot and returns when it starts.
    fn reserve(&self, now: Instant) -> Instant {
        let mut next = self.next.lock().expect("push limiter poisoned");
        let earliest = now
            .checked_sub(PUSH_INTERVAL * (PUSH_BURST - 1))
            .unwrap_or(now);
        let slot = next.map_or(earliest, |next| next.max(earliest));
        *next = Some(slot + PUSH_INTERVAL);
        slot.max(now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn push_limiter_allows_a_burst_then_spreads_pushes() {
        let limiter = PushLimiter::new();
        let now = Instant::now();
        let slots: Vec<Instant> = (0..PUSH_BURST + 3).map(|_| limiter.reserve(now)).collect();
        let immediate = slots.iter().filter(|slot| **slot == now).count();
        assert_eq!(immediate, PUSH_BURST as usize);
        assert_eq!(slots[PUSH_BURST as usize], now + PUSH_INTERVAL);
        assert_eq!(slots[PUSH_BURST as usize + 2], now + PUSH_INTERVAL * 3);

        // After a quiet period the full burst is available again.
        let later = now + PUSH_INTERVAL * (PUSH_BURST * 3);
        assert_eq!(limiter.reserve(later), later);
    }
}
