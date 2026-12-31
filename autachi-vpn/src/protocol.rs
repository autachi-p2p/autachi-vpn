use crate::access::{AccessControl, PeerAccess};
use crate::dns::DnsUpstreams;
use crate::firewall::{
    ConnectionTracker, FragmentVerdicts, IPPROTO_ICMPV6, IPPROTO_TCP, IPPROTO_UDP, ParsedPacket,
    TCP_FLAGS_CLOSE, parse_packet,
};
use crate::fragment::FragmentReassembler;
use crate::log_rate::RateLimit;
use crate::mapping::Registry;
use crate::networks::{NETWORK_SYNC_ALPN, Networks};
use crate::packet::{IPV6_MIN_MTU, OutboundPacket, Packet};
use anyhow::{Context, Result};
use bytes::Bytes;
use dashmap::DashMap;
use iroh::endpoint::SendDatagramError;
use iroh::{Endpoint, EndpointId};
use iroh_utils::{DataOverRelayPolicy, MdnsLookup, RelayPool, StandbyDetector};
use n0_future::StreamExt;
use std::fmt;
use std::net::Ipv6Addr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::{Instant, SystemTime};
use tokio::sync::{mpsc, watch};
use tokio_util::sync::CancellationToken;
use tokio_util::task::AbortOnDropHandle;
use tracing::{debug, error, info, trace, warn};

/// Unified ALPN for one QUIC connection per peer. Data travels over
/// datagrams; packets that exceed the current datagram limit are fragmented
/// below IP. The connection member state is checked from trusted snapshots.
pub const ALPN: &[u8] = b"autachi-vpn/1";

/// How often the connection pool is swept for connections that iroh has
/// already closed. The sweep never evicts an open connection: removing only
/// our pool entry would drop the return path for outbound-only peers. Idle
/// connections are closed by their reader, and only on mobile (see
/// [`ProtocolConfig::close_idle_after`]).
const CONNECTION_CLEANUP_INTERVAL: std::time::Duration = std::time::Duration::from_secs(15);

/// Backstop for a connection that iroh never reports as closed.
///
/// iroh's own idle timeout is 15 s, so a restarted or slept peer normally
/// appears as `close_reason()` and the send path reconnects immediately. This
/// counter exists only in case that signal is missed: a healthy connection
/// receives keepalives every 5 s, so 30 s of complete receive silence is well
/// beyond normal jitter and relay throttling and cannot race the keepalives.
const CONNECTION_SILENT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// How often the receive counter is sampled on a sending connection.
const RX_SAMPLE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(1);

/// Per-packet drop reasons are rate-limited so a bad flow cannot flood logs.
static OVERSIZE_LOG: RateLimit = RateLimit::new(std::time::Duration::from_secs(10));
static SEND_FAILED_LOG: RateLimit = RateLimit::new(std::time::Duration::from_secs(10));
static DGRAM_STALL_LOG: RateLimit = RateLimit::new(std::time::Duration::from_secs(10));
/// A path-policy block is a connectivity failure, but it can persist for many
/// packets; warn once per interval instead of flooding the log.
static RELAY_GATE_LOG: RateLimit = RateLimit::new(std::time::Duration::from_secs(10));
/// A full peer queue is an overload signal that lasts many packets; warn once
/// per interval instead of flooding the log.
static PEER_QUEUE_FULL_LOG: RateLimit = RateLimit::new(std::time::Duration::from_secs(10));

/// Packets drained from a peer queue per send batch.
const SEND_BATCH: usize = 32;
/// Hard limit of packets queued per peer while its sender waits for QUIC
/// buffer space.
///
/// The queue delay is managed by CoDel (see [`crate::codel`]), which drops
/// single packets once a standing queue persists, so this limit only has to
/// absorb bursts: tail-dropping a burst costs inner TCP several consecutive
/// packets. 2048 full-size packets are ~24 ms at 1 Gbit/s.
const PEER_QUEUE: usize = 2048;

/// How often a peer's CoDel interval is re-derived from the outer path RTT.
const CODEL_RTT_REFRESH: std::time::Duration = std::time::Duration::from_secs(1);

/// Process-wide congestion counters for the opt-in connection statistics.
static PEER_QUEUE_TAIL_DROPS: AtomicU64 = AtomicU64::new(0);
static PEER_QUEUE_CODEL_DROPS: AtomicU64 = AtomicU64::new(0);
static PEER_QUEUE_CODEL_MARKS: AtomicU64 = AtomicU64::new(0);

/// A packet in a per-peer send queue, stamped for CoDel's sojourn time.
struct QueuedPacket {
    enqueued: tokio::time::Instant,
    packet: OutboundPacket,
}

/// Datagrams read from a connection per receive wakeup.
const RECV_BATCH: usize = 32;

/// How long to suppress dials to a peer after a failed connect.
///
/// A genuinely unreachable peer would otherwise trigger a full
/// re-discovery + dial on every TUN packet: a UDP app that doesn't back
/// off like TCP keeps the radio and CPU busy for the whole outage.  During
/// the cooldown packets to the peer are dropped (lossy transport; TCP
/// handles loss recovery at its own pace).  Cleared on `network_change`
/// so a fresh network is retried immediately instead of waiting it out.
const DIAL_COOLDOWN: std::time::Duration = std::time::Duration::from_secs(2);

/// How long the first dial to a peer waits for the relay pool's public-address
/// discovery to report the node's NAT-mapped address (see
/// [`VpnProtocol::send_loop`]).  Bounded so an unreachable relay only delays
/// the first packet by this much; once the address is known the wait is
/// immediate.
const ADDRESS_PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);

/// How long to wait for the peer's receive-MTU message after a connection is
/// established. The exchange is mandatory; a timeout fails the connection
/// rather than falling back to an unverified MTU.
const MTU_EXCHANGE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Formats an EndpointID as z32 only when the log line is actually emitted.
pub(crate) struct PeerIdDisplay(pub EndpointId);

impl fmt::Display for PeerIdDisplay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0.to_z32())
    }
}

/// A pooled connection with its last application activity timestamp.
struct ConnectionEntry {
    conn: iroh::endpoint::Connection,
    last_activity: SystemTime,
    /// When `last_udp_rx` was sampled.
    last_rx_sample: SystemTime,
    /// The connection's received-datagram counter at the last sample.
    last_udp_rx: u64,
    /// When `last_udp_rx` last advanced.
    last_rx_change: SystemTime,
    /// Whether the currently selected path may carry application data.
    data_over_relay_allowed: Arc<AtomicBool>,
    /// The peer's TUN MTU, exchanged before application data may flow.
    peer_receive_mtu: u16,
    /// Keeps [`ConnectionEntry::data_over_relay_allowed`] in sync with the
    /// selected path; aborted when the entry is dropped.
    _data_over_relay_watch: AbortOnDropHandle<()>,
}

impl ConnectionEntry {
    fn new(
        conn: iroh::endpoint::Connection,
        data_over_relay: &Arc<DataOverRelayPolicy>,
        peer_receive_mtu: u16,
    ) -> Self {
        let now = SystemTime::now();
        let last_udp_rx = conn.stats().udp_rx.datagrams;
        let (data_over_relay_allowed, watch) =
            spawn_data_over_relay_watch(conn.clone(), data_over_relay.clone());
        Self {
            conn,
            last_activity: now,
            last_rx_sample: now,
            last_udp_rx,
            last_rx_change: now,
            data_over_relay_allowed,
            peer_receive_mtu,
            _data_over_relay_watch: watch,
        }
    }

    fn touch(&mut self) {
        self.last_activity = SystemTime::now();
    }
}

/// The fields the send path needs from a pooled connection.
struct PooledConnection {
    conn: iroh::endpoint::Connection,
    data_over_relay_allowed: Arc<AtomicBool>,
    peer_receive_mtu: u16,
}

/// Computes the data-path gate for a connection's currently selected path.
fn connection_allows_data(
    conn: &iroh::endpoint::Connection,
    data_over_relay: &DataOverRelayPolicy,
) -> bool {
    // At accept time the path is not marked selected yet. Allow the initial
    // data path if any candidate is permitted; the watch below tightens this
    // to the selected path as soon as iroh announces it.
    conn.paths()
        .iter()
        .any(|path| data_over_relay.allows(path.remote_addr()))
}

/// Keeps the connection's data-path gate in sync with the selected path.
fn spawn_data_over_relay_watch(
    conn: iroh::endpoint::Connection,
    data_over_relay: Arc<DataOverRelayPolicy>,
) -> (Arc<AtomicBool>, AbortOnDropHandle<()>) {
    let allowed = Arc::new(AtomicBool::new(connection_allows_data(
        &conn,
        &data_over_relay,
    )));
    let updated = allowed.clone();
    let watch = tokio::spawn(async move {
        let mut paths = conn.paths_stream();
        while let Some(snapshot) = paths.next().await {
            // A selected path is authoritative when present. If iroh has not
            // selected one yet, keep using any permitted candidate: the
            // connection can receive data on a direct path before the path
            // watcher announces it as selected, and blocking that window
            // makes an otherwise healthy connection look dead.
            let allowed = match snapshot.iter().find(|path| path.is_selected()) {
                Some(path) => data_over_relay.allows(path.remote_addr()),
                None => snapshot
                    .iter()
                    .any(|path| data_over_relay.allows(path.remote_addr())),
            };
            updated.store(allowed, Ordering::Relaxed);
        }
        updated.store(false, Ordering::Relaxed);
    });
    (allowed, AbortOnDropHandle::new(watch))
}

/// Live connection stats for the UI: established connections and in-progress
/// dials.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ConnectionStats {
    /// Usable pooled connections (present and not closed).
    pub active: u32,
    /// Connections currently being established (dials in flight).
    pub dialing: u32,
}

/// Shared connection pool + live stats.  Replaces the bare connection map in
/// the send/accept paths so every pool mutation republishes the stats.
#[derive(Clone)]
struct ConnStats {
    connections: Arc<DashMap<EndpointId, ConnectionEntry>>,
    dialing: Arc<AtomicU32>,
    tx: watch::Sender<ConnectionStats>,
    data_over_relay: Arc<DataOverRelayPolicy>,
}

impl ConnStats {
    fn with_data_over_relay(data_over_relay: Arc<DataOverRelayPolicy>) -> Self {
        let connections = Arc::new(DashMap::new());
        let (tx, _rx) = watch::channel(ConnectionStats::default());
        Self {
            connections,
            dialing: Arc::new(AtomicU32::new(0)),
            tx,
            data_over_relay,
        }
    }

    fn data_over_relay(&self) -> &Arc<DataOverRelayPolicy> {
        &self.data_over_relay
    }

    fn snapshot(&self) -> ConnectionStats {
        let active = self
            .connections
            .iter()
            .filter(|entry| entry.conn.close_reason().is_none())
            .count() as u32;
        ConnectionStats {
            active,
            dialing: self.dialing.load(Ordering::Relaxed),
        }
    }

    fn publish(&self) {
        let _ = self.tx.send(self.snapshot());
    }

    fn subscribe(&self) -> watch::Receiver<ConnectionStats> {
        self.tx.subscribe()
    }
}

/// RAII guard counting an in-progress dial (connection establishment).
struct DialGuard<'a> {
    stats: &'a ConnStats,
}

impl<'a> DialGuard<'a> {
    fn new(stats: &'a ConnStats) -> Self {
        stats.dialing.fetch_add(1, Ordering::Relaxed);
        stats.publish();
        Self { stats }
    }
}

impl Drop for DialGuard<'_> {
    fn drop(&mut self) {
        self.stats.dialing.fetch_sub(1, Ordering::Relaxed);
        self.stats.publish();
    }
}

/// Iroh protocol handler for packet transport.
///
/// Bridges TUN interface and an iroh QUIC endpoint.  The single endpoint
/// carries all discovery channels (mDNS + the relay pool with n0 and the
/// networks' custom relay sets)
/// via registered [`iroh::address_lookup::AddressLookup`] services.
///
/// # Transport
///
/// - **Data**: QUIC datagrams (unreliable, unordered).  Avoids TCP-over-TCP
///   double-retransmit; inner transport protocols handle their own loss recovery.
///
/// # Lossy transport / no-retry design
///
/// Autachi VPN is a **lossy transport layer** (like IP or Ethernet).  Packets
/// that cannot be delivered are silently dropped — there is no retry
/// at this layer.  Higher-level protocols (TCP) handle loss recovery
/// at their natural pace, which also provides automatic backoff that
/// saves battery on unreachable peers.
///
/// Stale connections are detected in three ways: the send path checks
/// `close_reason()` before reusing a pooled connection
/// (iroh reports closed connections there; `max_datagram_size()`
/// cannot be used as a liveness signal — it stays non-zero even for
/// closed connections), the connection is otherwise reused, and a send
/// that fails evicts the stale entry and retries the packet exactly once
/// on a fresh connection.
/// Closed connections are swept out periodically.  Open connections are kept
/// on desktop even when the application is idle.  Mobile closes them after
/// [`ProtocolConfig::close_idle_after`], because their keepalives would keep
/// the radio awake.  Dead connections are detected by iroh's own idle
/// timeout ([`crate::node::QUIC_IDLE_TIMEOUT`]) and reappear as
/// `close_reason`.
pub struct VpnProtocol {
    shared: Shared,
    /// Receives packets from TUN to send to peers
    to_network_rx: mpsc::Receiver<OutboundPacket>,
    /// Per-peer send queues (one bounded channel + one worker per peer).
    peer_tx: Arc<DashMap<EndpointId, mpsc::Sender<QueuedPacket>>>,
    /// The relay pool, used to recover relay sessions after standby and to
    /// shut them down.
    relay_pool: RelayPool,
    /// DNS upstream state (shared with the TUN layer).  Its transport is reset
    /// on network change / standby wakeup, so stale DoH/DoT connections the
    /// peers closed while the network was away are dropped.
    dns_upstreams: Arc<DnsUpstreams>,
    /// Shared wakeup detection: sampled by event-driven triggers (screen-on,
    /// first DNS lookup / connection attempt after a sleep).
    wakeup: StandbyDetector,
    /// mDNS lookup, re-bound to the current interface set on network change
    /// (None when mDNS is disabled).
    mdns: Option<MdnsLookup>,
}

/// Construction inputs of [`VpnProtocol`].
pub struct ProtocolConfig {
    pub endpoint: Arc<Endpoint>,
    pub packets: PacketPath,
    /// Receives packets from TUN to send to peers.
    pub to_network_rx: mpsc::Receiver<OutboundPacket>,
    pub relay_pool: RelayPool,
    pub data_over_relay: Arc<DataOverRelayPolicy>,
    pub dns_upstreams: Arc<DnsUpstreams>,
    pub mdns: Option<MdnsLookup>,
    pub networks: Arc<Networks>,
    pub access: Arc<AccessControl>,
    /// Closes connections that carried no packets for this long, so their
    /// keepalives don't drain a phone's battery. The next packet reconnects,
    /// but the peer can't reach an outbound-only node until then. `None` keeps
    /// them open.
    pub close_idle_after: Option<std::time::Duration>,
}

/// Delivery of received packets to the TUN, shared by all connections.
///
/// The send path uses it too: outbound packets update the connection
/// tracker, and packets too big for the peer are answered with a PTB.
#[derive(Clone)]
pub struct PacketPath {
    /// Peer addresses, access decisions and accepted routes.
    pub registry: Arc<Registry>,
    /// Accepted packets, drained by the TUN writer.
    pub from_network_tx: mpsc::Sender<Packet>,
    /// Connection tracker for the stateful firewall (shared with TUN).
    pub connection_tracker: Arc<ConnectionTracker>,
    /// TUN device MTU for packet size enforcement.
    pub mtu: u16,
}

/// Handles shared by the per-peer send workers, the accept loop and the
/// datagram readers.
#[derive(Clone)]
struct Shared {
    endpoint: Arc<Endpoint>,
    packets: PacketPath,
    /// Connection pool + live stats (active connections, in-progress dials).
    stats: ConnStats,
    /// Per-peer dial cooldowns: peer → until when further dials are
    /// suppressed after a failed connect (see [`DIAL_COOLDOWN`]).
    dial_cooldowns: Arc<DashMap<EndpointId, SystemTime>>,
    /// Trusted network snapshots, used for sync and access control.
    dns: Arc<Networks>,
    /// Firewall and router member rules.
    access: Arc<AccessControl>,
    /// See [`ProtocolConfig::close_idle_after`].
    close_idle_after: Option<std::time::Duration>,
}

/// An authenticated sender as seen by its datagram reader.
#[doc(hidden)]
pub struct InboundPeer {
    pub id: EndpointId,
    /// The overlay address derived from `id`.
    pub ip: Ipv6Addr,
    pub base32: String,
    /// Cached access decision, refreshed when the network state changes.
    pub access: Arc<PeerAccess>,
}

/// Shared handle for external network events (mobile connectivity changes,
/// standby wakeup).
///
/// The protocol itself is consumed by [`VpnProtocol::run_with_shutdown`]
/// when the node starts, so the app keeps this handle instead and calls it
/// from its connectivity monitor.
#[derive(Clone)]
pub struct NetworkEvents {
    dial_cooldowns: Arc<DashMap<EndpointId, SystemTime>>,
    relay_pool: RelayPool,
    endpoint: Arc<Endpoint>,
    dns_upstreams: Arc<DnsUpstreams>,
    /// Pooled connections, closed on standby recovery (they are zombies after
    /// a sleep — the peer closed its side while the machine was away).
    stats: ConnStats,
    /// Shared wakeup detection, sampled by event-driven triggers (see
    /// [`Self::wakeup_check`]).
    wakeup: StandbyDetector,
    /// mDNS lookup, re-bound to the current interface set on network change.
    mdns: Option<MdnsLookup>,
}

impl NetworkEvents {
    /// Checks whether the device slept since the last trigger and runs the
    /// standby recovery when it did.
    ///
    /// Triggered by the app on OS wakeup events (screen on) and by the
    /// protocol at the start of DNS lookups and connection attempts — the
    /// first activity after a gap is exactly when stale state would be used,
    /// so recovery runs lazily on demand instead of on a background timer.
    /// All triggers share one [`StandbyDetector`], which counts only the time
    /// the device really slept since the previous trigger, so a burst of
    /// triggers around one wakeup recovers at most once.
    pub async fn wakeup_check(&self) {
        if self.wakeup.check() {
            self.standby_recovery().await;
        }
    }

    /// Reports that the phone's screen was turned on or off.  Turning it on is
    /// a wakeup.  While it is off, DNS lookups are tried less often during an
    /// outage (see [`DnsUpstreams::set_in_background`]).
    pub async fn screen_changed(&self, on: bool) {
        self.dns_upstreams.set_in_background(!on);
        if on {
            self.wakeup_check().await;
        }
    }

    /// Full standby recovery: close pooled connections that survived the
    /// sleep (zombies — the peer closed its side, and iroh's remote state
    /// keeps a stale selected path), then recover like after a network change,
    /// so the next packet reconnects via fresh discovery (direct + freshly
    /// reopened relays).
    pub async fn standby_recovery(&self) {
        info!("Standby detected, closing zombie connections");
        let zombie_count = self.stats.connections.len();
        for entry in self.stats.connections.iter() {
            entry.conn.close(noq::VarInt::from(0u32), b"standby wakeup");
        }
        self.stats.connections.clear();
        self.stats.publish();
        debug!("Closed {zombie_count} zombie connection(s) after standby");
        self.dns_upstreams.reset_after_standby();
        self.reconnect().await;
    }

    /// Notifies the protocol that the underlying network may have changed.
    ///
    /// On desktop the network watch calls this.  Mobile OSes don't expose
    /// route/interface monitoring to native code (Android's netmon is a stub),
    /// so there the app calls it on connectivity events (WiFi↔cellular
    /// switch).  Recovery happens in two places:
    ///
    /// - The relay pool **re-establishes its sessions** (the old network's
    ///   sessions are dead) and invalidates the discovered public address via
    ///   [`RelayPool::on_network_change`].
    /// - [`Endpoint::network_change`] makes iroh invalidate stale paths,
    ///   re-collect local addresses and re-verify its relay connections;
    ///   without it the endpoint keeps zombie connections and stale direct
    ///   addresses across the switch.
    ///
    /// Dial cooldowns are cleared: a new network invalidates whatever made
    /// dials fail, so the next packet retries immediately.  The DNS layer's
    /// cached DoH/DoT connections are dropped for the same reason — they are
    /// zombies after the switch and would otherwise make the first queries
    /// hang until their timeout.
    pub async fn network_change(&self) {
        self.dns_upstreams.reset_transport();
        self.reconnect().await;
    }

    /// Recovers everything but the DNS upstreams.
    async fn reconnect(&self) {
        self.dial_cooldowns.clear();
        self.relay_pool.on_network_change();
        // The mDNS responder re-binds to the current set of acceptable
        // interfaces (its sockets are tied to interfaces that may have
        // appeared or vanished with the network change).
        if let Some(mdns) = &self.mdns {
            mdns.on_interface_change();
        }
        self.endpoint.network_change().await;
    }
}

impl VpnProtocol {
    /// Creates a new protocol handler.
    pub fn new(config: ProtocolConfig) -> Self {
        info!(
            "Creating protocol handler for endpoint {}",
            config.endpoint.id().to_z32()
        );
        Self {
            shared: Shared {
                endpoint: config.endpoint,
                packets: config.packets,
                stats: ConnStats::with_data_over_relay(config.data_over_relay),
                dial_cooldowns: Arc::new(DashMap::new()),
                dns: config.networks,
                access: config.access,
                close_idle_after: config.close_idle_after,
            },
            to_network_rx: config.to_network_rx,
            peer_tx: Arc::new(DashMap::new()),
            relay_pool: config.relay_pool,
            dns_upstreams: config.dns_upstreams,
            wakeup: StandbyDetector::new(),
            mdns: config.mdns,
        }
    }

    /// The iroh endpoint backing this protocol handler.
    pub fn endpoint(&self) -> Arc<Endpoint> {
        self.shared.endpoint.clone()
    }

    /// Snapshot of live connection stats (active + in-progress dials).
    pub fn connection_stats(&self) -> ConnectionStats {
        self.shared.stats.snapshot()
    }

    /// Subscribe to live connection stats changes.
    pub fn stats_receiver(&self) -> watch::Receiver<ConnectionStats> {
        self.shared.stats.subscribe()
    }

    /// A clone of the shared network-events handle, so the app can notify
    /// the protocol after it moved into its background task (see
    /// [`NetworkEvents`]).
    pub fn events(&self) -> NetworkEvents {
        NetworkEvents {
            dial_cooldowns: self.shared.dial_cooldowns.clone(),
            relay_pool: self.relay_pool.clone(),
            endpoint: self.shared.endpoint.clone(),
            dns_upstreams: self.dns_upstreams.clone(),
            stats: self.shared.stats.clone(),
            wakeup: self.wakeup.clone(),
            mdns: self.mdns.clone(),
        }
    }

    /// Spawns the background tasks, then runs the send loop.
    pub async fn run(self) -> Result<()> {
        self.run_with_shutdown(CancellationToken::new()).await
    }

    /// Like [`run`](Self::run), but exits cleanly when `shutdown` is cancelled
    /// (the mobile stop path).  The cleanup below (abort background tasks,
    /// shut down relay session drivers) runs in both cases.
    pub async fn run_with_shutdown(mut self, shutdown: CancellationToken) -> Result<()> {
        // Aborted when dropped at the end of this function.
        let mut tasks = vec![
            self.spawn_accept_loop(),
            self.spawn_access_watch(),
            self.spawn_address_discovery_driver(),
            self.spawn_connection_cleanup(),
        ];
        #[cfg(any(target_os = "android", target_os = "ios"))]
        tasks.push(self.spawn_sync_activity_watch());
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        tasks.extend([self.spawn_standby_watchdog(), self.spawn_network_watch()]);
        if crate::env_switch("AUTACHI_VPN_CONNECTION_STATS") {
            tasks.push(self.spawn_connection_stats_logger());
        }

        let send_result = tokio::select! {
            r = self.send_loop() => r,
            _ = shutdown.cancelled() => {
                info!("Shutdown requested, stopping protocol");
                Ok(())
            }
        };
        drop(tasks);
        // Tells the peers, which can take 3s if they don't answer. Dropping an
        // open endpoint could also deadlock: if an address lookup holds the last
        // reference to it, iroh waits for a lock that this lookup holds.
        self.endpoint().close().await;
        // Shut down the relay session drivers.
        self.relay_pool.shutdown();
        send_result
    }

    fn spawn_accept_loop(&self) -> AbortOnDropHandle<()> {
        let shared = self.shared.clone();
        AbortOnDropHandle::new(tokio::spawn(async move {
            if let Err(e) = shared.accept_loop().await {
                error!("Accept loop failed: {}", e);
            }
        }))
    }

    /// Mobile only streams network sync while app data connections exist.
    /// The sync manager also stays active for networks where this node is a
    /// server.
    #[cfg(any(target_os = "android", target_os = "ios"))]
    fn spawn_sync_activity_watch(&self) -> AbortOnDropHandle<()> {
        let dns = self.shared.dns.clone();
        let mut rx = self.shared.stats.subscribe();
        AbortOnDropHandle::new(tokio::spawn(async move {
            loop {
                dns.set_data_connections_active(rx.borrow().active > 0);
                if rx.changed().await.is_err() {
                    break;
                }
            }
        }))
    }

    /// Opt-in diagnostics for the outer QUIC connection. `ss` only shows
    /// the inner TCP flow; these 5-second deltas distinguish outer loss
    /// from a packet-rate limit and show whether full-size inner packets
    /// are being fragmented.
    fn spawn_connection_stats_logger(&self) -> AbortOnDropHandle<()> {
        let stats = self.shared.stats.clone();
        AbortOnDropHandle::new(tokio::spawn(async move {
            #[derive(Default, Clone, Copy)]
            struct Sample {
                tx_udp: u64,
                rx_udp: u64,
                tx_frames: u64,
                rx_frames: u64,
                sent: u64,
                lost: u64,
            }

            let mut previous: std::collections::HashMap<EndpointId, Sample> =
                std::collections::HashMap::new();
            let mut previous_queue = [0u64; 3];
            let interval = std::time::Duration::from_secs(5);
            let mut ticker =
                tokio::time::interval_at(tokio::time::Instant::now() + interval, interval);
            loop {
                ticker.tick().await;
                let queue = [
                    PEER_QUEUE_TAIL_DROPS.load(Ordering::Relaxed),
                    PEER_QUEUE_CODEL_DROPS.load(Ordering::Relaxed),
                    PEER_QUEUE_CODEL_MARKS.load(Ordering::Relaxed),
                ];
                if queue != previous_queue {
                    info!(
                        "Peer send queues (last {}s): tail_drops={} codel_drops={} codel_marks={}",
                        interval.as_secs(),
                        queue[0] - previous_queue[0],
                        queue[1] - previous_queue[1],
                        queue[2] - previous_queue[2],
                    );
                    previous_queue = queue;
                }
                // Clone the handles so the DashMap shard is not held
                // while noq's connection lock is taken.
                let connections: Vec<(EndpointId, iroh::endpoint::Connection)> = stats
                    .connections
                    .iter()
                    .map(|entry| (*entry.key(), entry.conn.clone()))
                    .collect();
                for (peer, conn) in connections {
                    let totals = conn.stats();
                    let sample = Sample {
                        tx_udp: totals.udp_tx.datagrams,
                        rx_udp: totals.udp_rx.datagrams,
                        tx_frames: totals.frame_tx.datagram,
                        rx_frames: totals.frame_rx.datagram,
                        sent: totals.sent_packets,
                        lost: totals.lost_packets,
                    };
                    let before = previous.insert(peer, sample).unwrap_or_default();
                    let secs = interval.as_secs_f64();
                    let tx_udp = sample.tx_udp.saturating_sub(before.tx_udp) as f64 / secs;
                    let rx_udp = sample.rx_udp.saturating_sub(before.rx_udp) as f64 / secs;
                    let tx_frames = sample.tx_frames.saturating_sub(before.tx_frames) as f64 / secs;
                    let rx_frames = sample.rx_frames.saturating_sub(before.rx_frames) as f64 / secs;
                    let sent = sample.sent.saturating_sub(before.sent);
                    let lost = sample.lost.saturating_sub(before.lost);
                    let loss = if sent + lost == 0 {
                        0.0
                    } else {
                        100.0 * lost as f64 / (sent + lost) as f64
                    };

                    let mut detail = String::new();
                    use std::fmt::Write;
                    let _ = write!(
                        detail,
                        " udp_tx={tx_udp:.0}/s udp_rx={rx_udp:.0}/s \
                         inner_tx={tx_frames:.0}/s inner_rx={rx_frames:.0}/s \
                         lost={lost}/{sent} ({loss:.2}%) max_datagram={:?}",
                        conn.max_datagram_size()
                    );
                    for path in &conn.paths() {
                        let path_stats = path.stats();
                        let bw = path_stats
                            .bandwidth_estimate
                            .map(|bps| format!("{:.0}Mbps", bps as f64 / 1e6))
                            .unwrap_or_else(|| "n/a".to_string());
                        let _ = write!(
                            detail,
                            " path(selected={}, direct={}, rtt={:?}, cwnd={}, \
                             mtu={}, bw={bw}, congestion={}, spurious={}, black_holes={})",
                            path.is_selected(),
                            path.is_ip(),
                            path_stats.rtt,
                            path_stats.cwnd,
                            path_stats.current_mtu,
                            path_stats.congestion_events,
                            path_stats.spurious_congestion_events,
                            path_stats.black_holes_detected
                        );
                    }
                    info!("QUIC stats {}:{detail}", peer.to_z32());
                }
            }
        }))
    }

    /// Recomputes cached peer permissions when the devices list or trust
    /// changes, and once per minute to enforce signing-grant expiry. A peer
    /// that loses its last authorized network is disconnected; connections
    /// this node dialed for a still-authorized peer remain usable for the
    /// application flows that created them.
    fn spawn_access_watch(&self) -> AbortOnDropHandle<()> {
        let Shared {
            dns,
            access,
            packets,
            stats,
            ..
        } = self.shared.clone();
        let registry = packets.registry;
        AbortOnDropHandle::new(tokio::spawn(async move {
            let mut rx = dns.network_changes();
            let mut expiry_check = tokio::time::interval(std::time::Duration::from_secs(60));
            loop {
                let changed = tokio::select! {
                    changed = rx.changed() => {
                        if changed.is_err() {
                            break;
                        }
                        true
                    }
                    _ = expiry_check.tick() => false,
                };
                let peers = if changed {
                    registry.peers()
                } else {
                    registry.authorized_peers()
                };
                let mut access_changed = false;
                for peer in peers {
                    let previous = registry.access(&peer);
                    let previous_authorized =
                        previous.as_ref().is_some_and(|access| access.authorized);
                    let access = access.evaluate(peer, &dns);
                    access_changed |= previous.as_deref() != Some(&access);
                    registry.set_access(peer, access.clone());
                    if previous_authorized
                        && !access.authorized
                        && let Some((_, entry)) = stats.connections.remove(&peer)
                    {
                        entry.conn.close(noq::VarInt::from(0u32), b"access revoked");
                    }
                }
                if access_changed {
                    // Permissions can change without a membership update, e.g.
                    // when a signing grant expires. Let packet readers and
                    // other access listeners refresh their cached decision.
                    dns.notify_network_change();
                }
                if changed {
                    dns.refresh_endpoint_map();
                }
                stats.publish();
            }
        }))
    }

    /// Drives the relay pool's public-address discovery from connection
    /// activity.  While the node has or is establishing connections, an
    /// outbound-only node probes its relays on demand (so its NAT-mapped
    /// address is available for hole punching); once the last connection is
    /// gone it stops again.  Reachable nodes keep probing permanently.
    fn spawn_address_discovery_driver(&self) -> AbortOnDropHandle<()> {
        let stats = self.shared.stats.clone();
        let relay_pool = self.relay_pool.clone();
        AbortOnDropHandle::new(tokio::spawn(async move {
            let mut rx = stats.subscribe();
            let mut active = false;
            loop {
                if rx.changed().await.is_err() {
                    break;
                }
                let current = *rx.borrow();
                let busy = current.active > 0 || current.dialing > 0;
                if busy != active {
                    active = busy;
                    relay_pool.set_address_discovery_active(busy);
                }
            }
        }))
    }

    /// Evicts connections that iroh has closed underneath us, and prunes
    /// expired dial cooldowns so unreachable peers don't grow that map
    /// forever.
    fn spawn_connection_cleanup(&self) -> AbortOnDropHandle<()> {
        let stats = self.shared.stats.clone();
        let dial_cooldowns = self.shared.dial_cooldowns.clone();
        AbortOnDropHandle::new(tokio::spawn(async move {
            loop {
                tokio::time::sleep(CONNECTION_CLEANUP_INTERVAL).await;
                let now = SystemTime::now();
                stats.connections.retain(|eid, entry| {
                    let idle = now.duration_since(entry.last_activity).unwrap_or_default();
                    let closed = entry.conn.close_reason().is_some();
                    if closed {
                        debug!(
                            "Evicting closed connection to {} ({}s since last activity)",
                            eid.to_z32(),
                            idle.as_secs()
                        );
                        false
                    } else {
                        true
                    }
                });
                stats.publish();
                dial_cooldowns.retain(|_peer, until| now < *until);
                if stats.connections.is_empty() {
                    continue;
                }
                // Periodic pool status: which peers have usable connections
                // and how they are reached.  A peer missing from this list
                // while it keeps sending us packets is the bug to chase.
                let mut detail = String::new();
                for entry in stats.connections.iter() {
                    let idle = now.duration_since(entry.last_activity).unwrap_or_default();
                    let closed = entry.conn.close_reason().is_some();
                    use std::fmt::Write;
                    let _ = writeln!(
                        detail,
                        "  {}: path={}, idle={}s, closed={closed}",
                        entry.conn.remote_id().to_z32(),
                        path_kind(&entry.conn),
                        idle.as_secs()
                    );
                }
                debug!("Connection pool:\n{detail}");
            }
        }))
    }

    /// Standby recovery is event-driven: every activity that could use
    /// stale state — an OS wakeup event (screen-on), the start of a DNS
    /// lookup (TUN packet path) or a connection attempt
    /// ([`Self::send_loop`]) — calls [`NetworkEvents::wakeup_check`], which
    /// recovers when the device slept for more than 10s since the last trigger
    /// (see the shared [`StandbyDetector`]).  `Instant` freezes during
    /// sleep (Apple Silicon, Android), so iroh's own wakeup detection
    /// never fires.  The relay pool is recovered through
    /// `on_network_change` (part of [`NetworkEvents::network_change`]) and
    /// additionally self-heal when a session ping detects the connection
    /// died, so inbound reachability recovers even without any local
    /// activity.  Recovery closes QUIC connections that survived the sleep
    /// (zombies: the peer closed its side, and iroh's remote state keeps a
    /// stale selected path), which makes the next packet reconnect via
    /// fresh discovery (direct + freshly reopened relays), and
    /// re-establishes the relay sessions / iroh paths.
    ///
    /// Desktop additionally runs a periodic watchdog: there are no OS
    /// wakeup events wired up, and battery is not a concern, so the 5s
    /// sampler detects the sleep proactively.  Windows needs it, too, to tell
    /// a sleep from a quiet pause.  Mobile is purely event-driven — the app
    /// reports wakeup events, so no background sampling.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    fn spawn_standby_watchdog(&self) -> AbortOnDropHandle<()> {
        let events = self.events();
        AbortOnDropHandle::new(iroh_utils::spawn_standby_watchdog_with(
            events.wakeup.clone(),
            move || {
                let events = events.clone();
                async move { events.wakeup_check().await }
            },
        ))
    }

    /// Desktop: runs [`NetworkEvents::network_change`] when the device
    /// switched networks.  On mobile the app calls it.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    fn spawn_network_watch(&self) -> AbortOnDropHandle<()> {
        let events = self.events();
        AbortOnDropHandle::new(iroh_utils::spawn_network_watch(move || {
            let events = events.clone();
            async move { events.network_change().await }
        }))
    }

    // ── Send path ──────────────────────────────────────────────────

    async fn send_loop(&mut self) -> Result<()> {
        let self_id = self.shared.endpoint.id();
        while let Some(outbound) = self.to_network_rx.recv().await {
            let dest = outbound.dest;
            if dest == self_id {
                warn!("Loopback detected");
                continue;
            }

            let tx = if let Some(tx) = self.peer_tx.get(&dest) {
                tx.clone()
            } else {
                // First contact with this peer: recover from a possible
                // standby before the dial, so it never uses zombie
                // connections or a stale NAT-mapped address.  This is the
                // connection-establishment trigger: recovery runs only when
                // the device slept for more than 10s since the last trigger
                // (screen-on, DNS lookup, previous dial).
                self.events().wakeup_check().await;

                // Make sure the relay pool has discovered our NAT-mapped
                // address before the dial, so the dial's hole-punch
                // candidates already include it and the first connection can
                // go direct instead of via the relay.  Bounded, so an
                // unreachable relay delays the first packet by at most
                // ADDRESS_PROBE_TIMEOUT; once known, this returns
                // immediately.
                let have_public_addr = self
                    .relay_pool
                    .ensure_public_address(ADDRESS_PROBE_TIMEOUT)
                    .await;
                debug!(
                    "Dialing {} (public address for hole punching available: {have_public_addr})",
                    dest.to_z32()
                );

                let (tx, rx) = mpsc::channel::<QueuedPacket>(PEER_QUEUE);
                self.peer_tx.insert(dest, tx.clone());

                let shared = self.shared.clone();
                let peer_tx = Arc::clone(&self.peer_tx);
                tokio::spawn(async move {
                    shared.peer_send_loop(dest, rx).await;
                    peer_tx.remove(&dest);
                });

                tx
            };

            let queued = QueuedPacket {
                enqueued: tokio::time::Instant::now(),
                packet: outbound,
            };
            match tx.try_send(queued) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(_)) => {
                    PEER_QUEUE_TAIL_DROPS.fetch_add(1, Ordering::Relaxed);
                    if PEER_QUEUE_FULL_LOG.allow() {
                        warn!(
                            "Peer send queue for {} is full; dropping packet (sender is not \
                             keeping up with the offered rate)",
                            dest.to_z32()
                        );
                    }
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    warn!("Peer send channel for {} closed", dest.to_z32());
                }
            }
        }
        debug!("Send loop terminated");
        Ok(())
    }

    /// Whether dials to `peer_id` are currently suppressed after a failed
    /// connect (see [`DIAL_COOLDOWN`]).
    fn in_dial_cooldown(
        dial_cooldowns: &DashMap<EndpointId, SystemTime>,
        peer_id: EndpointId,
    ) -> bool {
        dial_cooldowns
            .get(&peer_id)
            .is_some_and(|until| SystemTime::now() < *until)
    }

    /// Whether a pooled connection to `peer_id` can carry packets right now
    /// (present and not closed).  `close_reason()` is `Some` once the
    /// connection has been closed for any reason.
    /// RTT of the path iroh currently transmits on, if a connection exists.
    fn selected_path_rtt(
        connections: &DashMap<EndpointId, ConnectionEntry>,
        peer_id: EndpointId,
    ) -> Option<std::time::Duration> {
        // Clone the handle so the DashMap shard is not held while noq's
        // connection lock is taken.
        let conn = connections.get(&peer_id)?.conn.clone();
        conn.paths()
            .iter()
            .find(|path| path.is_selected())
            .map(|path| path.stats().rtt)
    }

    fn has_usable_connection(
        connections: &DashMap<EndpointId, ConnectionEntry>,
        peer_id: EndpointId,
    ) -> bool {
        connections
            .get(&peer_id)
            .is_some_and(|entry| entry.conn.close_reason().is_none())
    }

    /// Starts the dial cooldown for a peer after a failed connect.
    fn mark_dial_failed(dial_cooldowns: &DashMap<EndpointId, SystemTime>, peer_id: EndpointId) {
        // Wall clock: a cooldown set before sleep has expired by wake, so the
        // standby recovery isn't delayed by it.
        dial_cooldowns.insert(peer_id, SystemTime::now() + DIAL_COOLDOWN);
    }

    /// Exchanges the two peers' TUN receive MTUs over a pair of unidirectional
    /// streams. Returns `None` when the peer does not answer within the
    /// timeout; the caller must fail the connection.
    async fn exchange_receive_mtu(
        conn: &iroh::endpoint::Connection,
        local_mtu: u16,
    ) -> Option<u16> {
        let local = local_mtu.max(IPV6_MIN_MTU);
        let send = async {
            let mut stream = conn.open_uni().await?;
            stream.write_all(&local.to_be_bytes()).await?;
            stream.finish()?;
            Ok::<(), anyhow::Error>(())
        };
        let recv = async {
            let mut stream = conn.accept_uni().await?;
            let mut mtu = [0u8; 2];
            stream.read_exact(&mut mtu).await?;
            Ok::<u16, anyhow::Error>(u16::from_be_bytes(mtu))
        };
        let exchange = async {
            let ((), peer_mtu) = tokio::try_join!(send, recv)?;
            Ok::<u16, anyhow::Error>(peer_mtu)
        };
        match tokio::time::timeout(MTU_EXCHANGE_TIMEOUT, exchange).await {
            Ok(Ok(peer_mtu)) if peer_mtu >= IPV6_MIN_MTU => Some(peer_mtu),
            _ => None,
        }
    }

    /// Encodes payloads for the connection's current datagram limit.
    ///
    /// Returns the datagrams and the number of payloads that could not be
    /// encoded.
    fn encode_payloads(payloads: &[Bytes], max_datagram: usize) -> (Vec<Bytes>, usize) {
        let mut datagrams = Vec::new();
        let mut dropped = 0;
        for payload in payloads {
            match crate::fragment::encode(payload.clone(), max_datagram) {
                Some(encoded) => datagrams.extend(encoded.datagrams().iter().cloned()),
                None => dropped += 1,
            }
        }
        (datagrams, dropped)
    }

    /// Sends datagrams without letting noq's drop-oldest batch path discard
    /// data that is already queued.
    ///
    /// As many datagrams as fit are queued with `send_many_datagrams`. When
    /// the buffer is too full, the first datagram is sent with
    /// `send_datagram_wait`, which applies backpressure instead of dropping.
    /// The wait is bounded so a connection that stops draining can never
    /// block the peer worker forever; on timeout the rest of the batch is
    /// dropped and TCP recovers by retransmission.
    async fn send_datagrams(
        conn: &iroh::endpoint::Connection,
        datagrams: &[Bytes],
    ) -> std::result::Result<(), SendDatagramError> {
        // Conservative per-datagram queue overhead; the exact noq type is
        // private.
        const DATAGRAM_OVERHEAD: usize = 64;

        let mut remaining = datagrams;
        while !remaining.is_empty() {
            let space = conn.datagram_send_buffer_space();
            let mut bytes = 0usize;
            let mut count = 0usize;
            for datagram in remaining {
                let next = bytes.saturating_add(datagram.len());
                if next.saturating_add((count + 1) * DATAGRAM_OVERHEAD) > space {
                    break;
                }
                bytes = next;
                count += 1;
            }

            if count > 0 {
                let queued = conn.send_many_datagrams(&remaining[..count])?;
                if queued > 0 {
                    remaining = &remaining[queued..];
                    continue;
                }
            }

            // Not enough room for a batch: wait for space with the
            // backpressuring single-datagram API, but do not let a stalled
            // connection wedge the peer worker indefinitely.
            const WAIT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);
            match tokio::time::timeout(WAIT_TIMEOUT, conn.send_datagram_wait(remaining[0].clone()))
                .await
            {
                Ok(result) => result?,
                Err(_) => {
                    if DGRAM_STALL_LOG.allow() {
                        warn!(
                            "QUIC datagram buffer did not drain within {}s; dropping {} datagram(s)",
                            WAIT_TIMEOUT.as_secs(),
                            remaining.len()
                        );
                    }
                    return Ok(());
                }
            }
            remaining = &remaining[1..];
        }
        Ok(())
    }
}

impl Shared {
    async fn peer_send_loop(self, peer_id: EndpointId, mut rx: mpsc::Receiver<QueuedPacket>) {
        let base32 = peer_id.to_z32();
        let mut codel = crate::codel::Codel::new(tokio::time::Instant::now());
        let mut codel_updated: Option<tokio::time::Instant> = None;
        while let Some(first) = rx.recv().await {
            let mut batch = Vec::with_capacity(SEND_BATCH);
            let now = tokio::time::Instant::now();
            if codel_updated.is_none_or(|at| now.duration_since(at) >= CODEL_RTT_REFRESH) {
                codel_updated = Some(now);
                if let Some(rtt) = VpnProtocol::selected_path_rtt(&self.stats.connections, peer_id)
                {
                    codel.set_interval(crate::codel::interval_for_rtt(rtt));
                }
            }
            let mut next = Some(first);
            while let Some(QueuedPacket {
                enqueued,
                mut packet,
            }) = next.take()
            {
                let sojourn = now.saturating_duration_since(enqueued);
                match codel.on_dequeue(now, sojourn, rx.len()) {
                    crate::codel::Verdict::Pass => batch.push(packet),
                    crate::codel::Verdict::Signal => {
                        if crate::codel::mark_ce(&mut packet.packet) {
                            PEER_QUEUE_CODEL_MARKS.fetch_add(1, Ordering::Relaxed);
                            batch.push(packet);
                        } else {
                            PEER_QUEUE_CODEL_DROPS.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                if batch.len() < SEND_BATCH {
                    next = rx.try_recv().ok();
                }
            }
            if batch.is_empty() {
                continue;
            }

            // Dial cooldown after a failed connect: drop the batch instead of
            // re-dialing on every TUN packet. Only suppress when there is no
            // usable connection: packets on a live connection (e.g. one the
            // peer established) must keep flowing regardless.
            if VpnProtocol::in_dial_cooldown(&self.dial_cooldowns, peer_id)
                && !VpnProtocol::has_usable_connection(&self.stats.connections, peer_id)
            {
                trace!(
                    "Dropping {} packet(s) to {base32} during dial cooldown",
                    batch.len()
                );
                continue;
            }

            // Lossy transport: on a failed batch, reconnect and retry once.
            // Further failures are dropped and higher-level protocols
            // (e.g. TCP) handle loss recovery.
            match self.send_batch(peer_id, batch).await {
                Ok(()) => {
                    self.dial_cooldowns.remove(&peer_id);
                }
                Err(e) => {
                    warn!("Failed to send batch to {base32}: {e}");
                    VpnProtocol::mark_dial_failed(&self.dial_cooldowns, peer_id);
                }
            }
        }
    }

    /// Sends a batch of packets to one peer as one `send_many_datagrams` call.
    ///
    /// Connection lookup, relay gating, MTU decisions, and activity updates
    /// happen once per batch. Individual packets that exceed the peer MTU or
    /// cannot be fragmented are dropped (with a PTB where possible).
    async fn send_batch(&self, dest: EndpointId, packets: Vec<OutboundPacket>) -> Result<()> {
        let stats = &self.stats;
        let PacketPath {
            from_network_tx,
            connection_tracker,
            mtu,
            ..
        } = &self.packets;
        let mtu = *mtu;
        if packets.is_empty() {
            return Ok(());
        }

        let PooledConnection {
            conn,
            data_over_relay_allowed,
            peer_receive_mtu,
        } = self.get_or_create_connection(dest).await?;

        if !data_over_relay_allowed.load(Ordering::Relaxed) {
            if RELAY_GATE_LOG.allow() {
                warn!(
                    "Dropping batch to {}: selected path does not allow data over relay",
                    PeerIdDisplay(dest)
                );
            }
            if let Some(mut entry) = stats.connections.get_mut(&dest) {
                entry.touch();
            }
            return Ok(());
        }

        let peer_mtu = peer_receive_mtu.max(IPV6_MIN_MTU);
        let mut payloads = Vec::with_capacity(packets.len());
        for outbound in packets {
            let OutboundPacket {
                dest: packet_dest,
                packet,
                five_tuple,
            } = outbound;
            debug_assert_eq!(packet_dest, dest);
            let packet_len = packet.len();

            if packet_len > mtu as usize {
                if OVERSIZE_LOG.allow() {
                    warn!(
                        "Dropping oversized packet to {}: {} bytes (MTU: {mtu})",
                        PeerIdDisplay(dest),
                        packet_len
                    );
                }
                continue;
            }

            if packet_len > peer_mtu as usize {
                let bytes = packet.into_bytes();
                if let Some(reply) = crate::icmpv6::build_packet_too_big(&bytes, peer_mtu) {
                    from_network_tx
                        .send(Packet::new(reply))
                        .await
                        .context("TUN channel closed")?;
                } else if OVERSIZE_LOG.allow() {
                    warn!(
                        "Dropping packet to {}: {} bytes exceeds peer receive MTU ({peer_mtu})",
                        PeerIdDisplay(dest),
                        packet_len
                    );
                }
                continue;
            }

            if let Some(tuple) = five_tuple {
                connection_tracker.track_outbound(&tuple);
            }
            payloads.push(packet.into_bytes());
        }

        if payloads.is_empty() {
            if let Some(mut entry) = stats.connections.get_mut(&dest) {
                entry.touch();
            }
            return Ok(());
        }

        let Some(max_datagram) = conn.max_datagram_size() else {
            if OVERSIZE_LOG.allow() {
                warn!(
                    "Dropping batch to {}: connection has no datagram size",
                    PeerIdDisplay(dest)
                );
            }
            if let Some(mut entry) = stats.connections.get_mut(&dest) {
                entry.touch();
            }
            return Ok(());
        };

        let (datagrams, unencodable) = VpnProtocol::encode_payloads(&payloads, max_datagram);
        if unencodable > 0 && OVERSIZE_LOG.allow() {
            warn!(
                "Dropping {unencodable} packet(s) to {} that cannot be fragmented",
                PeerIdDisplay(dest)
            );
        }
        if datagrams.is_empty() {
            if let Some(mut entry) = stats.connections.get_mut(&dest) {
                entry.touch();
            }
            return Ok(());
        }

        match VpnProtocol::send_datagrams(&conn, &datagrams).await {
            Ok(()) => {
                debug!(
                    "Sent packet batch to {} ({} packets, {} datagrams)",
                    PeerIdDisplay(dest),
                    payloads.len(),
                    datagrams.len()
                );
            }
            Err(SendDatagramError::TooLarge) => {
                if OVERSIZE_LOG.allow() {
                    warn!(
                        "Dropping batch to {}: datagram exceeds the path limit",
                        PeerIdDisplay(dest)
                    );
                }
            }
            Err(e) => {
                if SEND_FAILED_LOG.allow() {
                    warn!(
                        "Sending batch to {} failed: {e}, reconnecting",
                        PeerIdDisplay(dest)
                    );
                }
                stats.connections.remove(&dest);
                stats.publish();

                // Retry the batch once on a fresh connection. Packets that
                // no longer fit the new peer MTU are dropped.
                let retry = self.connect_and_cache(dest).await?;
                if !retry.data_over_relay_allowed.load(Ordering::Relaxed) {
                    return Ok(());
                }
                let peer_mtu = retry.peer_receive_mtu.max(IPV6_MIN_MTU);
                let retry_payloads: Vec<Bytes> = payloads
                    .into_iter()
                    .filter(|payload| payload.len() <= peer_mtu as usize)
                    .collect();
                let Some(max_datagram) = retry.conn.max_datagram_size() else {
                    return Ok(());
                };
                let (datagrams, _) = VpnProtocol::encode_payloads(&retry_payloads, max_datagram);
                if !datagrams.is_empty()
                    && let Err(e) = VpnProtocol::send_datagrams(&retry.conn, &datagrams).await
                {
                    warn!(
                        "Sending retried batch to {} failed: {e}",
                        PeerIdDisplay(dest)
                    );
                }
            }
        }

        if let Some(mut entry) = stats.connections.get_mut(&dest) {
            entry.touch();
        }
        Ok(())
    }

    /// Get a cached connection or establish and cache a new one.
    ///
    /// Evicts dead connections (where [`Connection::close_reason`] is
    /// `Some`, meaning the connection has been closed and can no longer
    /// carry data).
    async fn get_or_create_connection(&self, dest: EndpointId) -> Result<PooledConnection> {
        let stats = &self.stats;
        if let Some(mut entry) = stats.connections.get_mut(&dest) {
            let conn = entry.conn.clone();
            let data_over_relay_allowed = entry.data_over_relay_allowed.clone();
            let peer_receive_mtu = entry.peer_receive_mtu;
            // Proactively evict dead connections.  `close_reason()` is
            // `Some` once the connection has been closed for any reason.
            // (`max_datagram_size()` cannot be used as a liveness signal:
            // it stays non-zero even for closed connections.)
            if conn.close_reason().is_some() {
                warn!(
                    "Cached connection to {} is dead ({}), reconnecting",
                    dest.to_z32(),
                    conn.close_reason().expect("checked above")
                );
                drop(entry);
                // Remove the stale entry.  This races with concurrent
                // inserts from another peer_send_loop or the accept path,
                // but removing a freshly-inserted connection is benign —
                // the next packet simply reconnects.
                stats.connections.remove(&dest);
                stats.publish();
            } else {
                // Backstop for a missed close signal. Sample at most once per
                // second; a healthy connection advances the counter through
                // keepalives long before the 30 s threshold.
                let now = SystemTime::now();
                let since_sample = now.duration_since(entry.last_rx_sample).unwrap_or_default();
                if since_sample >= RX_SAMPLE_INTERVAL {
                    let current = conn.stats().udp_rx.datagrams;
                    if current != entry.last_udp_rx {
                        entry.last_udp_rx = current;
                        entry.last_rx_change = now;
                    }
                    entry.last_rx_sample = now;
                }
                let silent = now.duration_since(entry.last_rx_change).unwrap_or_default();
                if silent < CONNECTION_SILENT_TIMEOUT {
                    trace!("Reusing cached connection to {}", PeerIdDisplay(dest));
                    return Ok(PooledConnection {
                        conn,
                        data_over_relay_allowed,
                        peer_receive_mtu,
                    });
                }
                drop(entry);
                warn!(
                    "Connection to {} received no QUIC packets for {}s, reconnecting",
                    PeerIdDisplay(dest),
                    silent.as_secs()
                );
                stats.connections.remove(&dest);
                stats.publish();
            }
        }
        debug!(
            "No pooled connection to {} (cached entry: {}), dialing",
            dest.to_z32(),
            match stats.connections.get(&dest) {
                Some(e) => {
                    if e.conn.close_reason().is_some() {
                        "removed (closed)"
                    } else {
                        "removed (silent dead)"
                    }
                }
                None => "none",
            }
        );
        self.connect_and_cache(dest).await
    }

    async fn connect_and_cache(&self, dest: EndpointId) -> Result<PooledConnection> {
        let stats = &self.stats;
        let base32 = dest.to_z32();
        info!("Connecting to peer {base32}");
        let _dial = DialGuard::new(stats);
        let conn = self
            .endpoint
            .connect(dest, ALPN)
            .await
            .map_err(|e| anyhow::anyhow!("Failed to connect to peer: {e:#}"))?;
        let peer_receive_mtu = VpnProtocol::exchange_receive_mtu(&conn, self.packets.mtu)
            .await
            .ok_or_else(|| anyhow::anyhow!("peer did not exchange its receive MTU"))?;
        let entry = ConnectionEntry::new(conn.clone(), stats.data_over_relay(), peer_receive_mtu);
        let data_over_relay_allowed = entry.data_over_relay_allowed.clone();
        stats.connections.insert(dest, entry);
        stats.publish();

        // Spawn a datagram reader on outbound-initiated connections.  It is
        // not removed from the pool when the reader ends: the connection may
        // already have been replaced by a newer one.  The cleanup task and
        // get_or_create_connection's dead-connection check handle cleanup.
        tokio::spawn(self.clone().datagram_reader(
            conn.clone(),
            dest,
            peer_receive_mtu,
            Some(data_over_relay_allowed.clone()),
        ));

        // Log how the connection reaches the peer (direct vs. relay/
        // tunneled) for diagnostics: the selected path's transport kind.
        info!("Connected to {base32} via {}", path_kind(&conn));
        Ok(PooledConnection {
            conn,
            data_over_relay_allowed,
            peer_receive_mtu,
        })
    }

    // ── Accept path ─────────────────────────────────────────────────

    async fn accept_loop(self) -> Result<()> {
        info!("Accept loop on {}", self.endpoint.id().to_z32());
        loop {
            let Some(incoming) = self.endpoint.accept().await else {
                info!("Endpoint closed");
                break;
            };
            // A failed handshake only affects that one peer.
            let Ok(conn) = incoming.await.inspect_err(|e| debug!("Accept error: {e}")) else {
                continue;
            };
            if conn.alpn() == NETWORK_SYNC_ALPN {
                let dns_sync = self.dns.clone();
                tokio::spawn(async move {
                    if let Err(e) = dns_sync.handle_sync_connection(conn).await {
                        debug!("Network sync connection failed: {e:#}");
                    }
                });
                continue;
            }
            let peer_id = conn.remote_id();
            let peer_access = self.access.evaluate(peer_id, &self.dns);
            if !peer_access.authorized {
                info!(
                    "Rejecting connection from {} (not a member of a trusted network)",
                    peer_id.to_z32()
                );
                conn.close(noq::VarInt::from(0u32), b"not a network member");
                continue;
            }
            self.packets.registry.set_access(peer_id, peer_access);
            info!("Accepted connection from {}", peer_id.to_z32());

            // The receive-MTU exchange is mandatory. Start the datagram
            // reader only after it succeeds; a peer that stalls the exchange
            // is disconnected instead of being used with an unverified MTU.
            let shared = self.clone();
            tokio::spawn(async move {
                let Some(peer_receive_mtu) =
                    VpnProtocol::exchange_receive_mtu(&conn, shared.packets.mtu).await
                else {
                    debug!(
                        "Connection from {} did not exchange its receive MTU",
                        peer_id.to_z32()
                    );
                    conn.close(noq::VarInt::from(0u32), b"missing receive mtu");
                    return;
                };
                // Not removed from the pool afterwards; see connect_and_cache.
                shared
                    .datagram_reader(conn, peer_id, peer_receive_mtu, None)
                    .await;
            });
        }
        Ok(())
    }

    /// Reads datagrams from a peer connection and forwards them to the TUN.
    async fn datagram_reader(
        self,
        conn: iroh::endpoint::Connection,
        peer_id: EndpointId,
        peer_receive_mtu: u16,
        pre_cached_allowed: Option<Arc<AtomicBool>>,
    ) {
        let Self {
            stats,
            access,
            dns,
            packets,
            close_idle_after,
            ..
        } = &self;
        let registry = &packets.registry;
        // Checked often, because this timer stands still while a phone sleeps.
        let mut idle_check = close_idle_after.map(|after| {
            let mut check = tokio::time::interval(after / 12);
            check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            (check, after)
        });
        let mut last_received = SystemTime::now();
        // Cache the connection on its first datagram so the send path can
        // reuse it for return traffic. Outbound-initiated connections are
        // already in the pool and pass their relay gate in.
        let mut data_over_relay_allowed = pre_cached_allowed;
        let mut cached = data_over_relay_allowed.is_some();
        // The authenticated sender maps to a fixed overlay address, and its
        // access decision only changes with membership, policy, or trust
        // expiry. Cache both instead of looking them up for every packet; this
        // connection re-evaluates the decision when the watch notifies below.
        let mut peer = InboundPeer {
            id: peer_id,
            ip: Registry::derive_ip(peer_id),
            base32: peer_id.to_z32(),
            access: match registry.access(&peer_id) {
                Some(access) if access.authorized => access,
                _ => {
                    let updated = Arc::new(access.evaluate(peer_id, dns));
                    registry.set_access(peer_id, (*updated).clone());
                    updated
                }
            },
        };
        let base32_id = peer.base32.clone();
        let mut access_changes = dns.network_changes();
        let mut fragments = FragmentVerdicts::default();
        let mut reassembler = FragmentReassembler::new(packets.mtu as usize);
        let mut batch = vec![Bytes::new(); RECV_BATCH];
        loop {
            let deadline = reassembler.deadline();
            let count = tokio::select! {
                result = conn.read_many_datagrams(&mut batch) => match result {
                    Ok(count) => count,
                    Err(e) => {
                        debug!("Datagram connection from {base32_id} closed: {e}");
                        break;
                    }
                },
                _ = async {
                    match deadline {
                        Some(deadline) => {
                            tokio::time::sleep_until(tokio::time::Instant::from_std(deadline))
                                .await
                        }
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    reassembler.expire(Instant::now());
                    continue;
                }
                after = async {
                    match &mut idle_check {
                        Some((check, after)) => {
                            check.tick().await;
                            *after
                        }
                        None => std::future::pending().await,
                    }
                } => {
                    // Traffic over another connection to this peer counts,
                    // too. This one stays then, as the peer may send over it.
                    let last_used = stats
                        .connections
                        .get(&peer_id)
                        .map_or(last_received, |entry| entry.last_activity);
                    if last_used.elapsed().unwrap_or_default() < after {
                        continue;
                    }
                    info!("Closing idle connection to {base32_id}");
                    conn.close(noq::VarInt::from(0u32), b"idle");
                    stats.connections.remove(&peer_id);
                    stats.publish();
                    break;
                }
                changed = access_changes.changed() => {
                    if changed.is_err() {
                        break;
                    }
                    // Registry updates are owned by the access watch and do
                    // not depend on this connection; only refresh the local
                    // decision here.
                    peer.access = Arc::new(access.evaluate(peer_id, dns));
                    continue;
                }
            };

            if count == 0 {
                continue;
            }
            last_received = SystemTime::now();

            // The accepted connection carries return traffic for this peer
            // (critical for outbound-only peers, which can never be dialed
            // back). It just delivered a datagram, so prefer it over any
            // previous pooled handle, which may belong to the peer's
            // pre-restart process. The initial path gate includes unselected
            // candidate paths so the first replies are not dropped while
            // iroh is still announcing the selected path.
            if !cached {
                let entry =
                    ConnectionEntry::new(conn.clone(), stats.data_over_relay(), peer_receive_mtu);
                data_over_relay_allowed = Some(entry.data_over_relay_allowed.clone());
                stats.connections.insert(peer_id, entry);
                stats.publish();
                info!(
                    "Cached accepted connection from {base32_id} via {}",
                    path_kind(&conn)
                );
                cached = true;
            } else if !stats.connections.contains_key(&peer_id) {
                // The entry disappeared while this connection stayed alive.
                // Restore it so replies have a return path.
                let entry =
                    ConnectionEntry::new(conn.clone(), stats.data_over_relay(), peer_receive_mtu);
                data_over_relay_allowed = Some(entry.data_over_relay_allowed.clone());
                stats.connections.insert(peer_id, entry);
                stats.publish();
                debug!(
                    "Re-cached accepted connection from {base32_id} via {}",
                    path_kind(&conn)
                );
            }

            // Touch activity timestamp so the pool status and accepted-
            // connection replacement logic can tell active from idle handles.
            if let Some(mut entry) = stats.connections.get_mut(&peer_id) {
                entry.touch();
            }

            // Data must not travel over a relay path.  Datagrams received
            // while such a path is selected would have to be answered over
            // the same relay, so drop them instead of delivering them to
            // the TUN.  The connection stays cached and becomes usable once
            // a direct path is selected.
            if !data_over_relay_allowed
                .as_ref()
                .is_some_and(|allowed| allowed.load(Ordering::Relaxed))
            {
                if RELAY_GATE_LOG.allow() {
                    warn!(
                        "Dropping inbound datagram from {base32_id}: selected path does not allow data over relay"
                    );
                }
                continue;
            }

            for slot in &mut batch[..count] {
                let datagram = std::mem::replace(slot, Bytes::new());
                let datagram = match reassembler.accept(datagram, Instant::now()) {
                    Some(packet) => packet,
                    None => continue,
                };

                trace!(
                    "Received packet from {base32_id} ({} bytes)",
                    datagram.len()
                );

                if let Err(e) = packets
                    .process_data_packet(datagram, &peer, &mut fragments)
                    .await
                {
                    warn!("Failed to process datagram from {base32_id}: {e}");
                }
            }
        }
    }
}

impl PacketPath {
    /// Benchmark-only entry point for the inbound whole-packet path.
    ///
    /// Not part of the supported API. Fragment verdict state is fresh per call,
    /// so this measures whole packets, not later IPv6 fragments.
    #[doc(hidden)]
    pub async fn benchmark_process_data_packet(
        &self,
        packet: Bytes,
        peer: &InboundPeer,
    ) -> Result<()> {
        self.process_data_packet(packet, peer, &mut FragmentVerdicts::default())
            .await
    }

    /// Processes an incoming data packet (native IPv6).
    ///
    /// The QUIC connection already authenticates the sender's EndpointID.
    /// Access is then limited by the cached member-based firewall. IPv6
    /// extension headers are parsed before the firewall decision, and a later
    /// fragment is admitted only when its first fragment was admitted.
    async fn process_data_packet(
        &self,
        packet: Bytes,
        peer: &InboundPeer,
        fragments: &mut FragmentVerdicts,
    ) -> Result<()> {
        let mtu = self.mtu;
        let base32_id = peer.base32.as_str();
        debug!(
            "Received packet from {} ({} bytes)",
            base32_id,
            packet.len()
        );

        if packet.len() > mtu as usize {
            if OVERSIZE_LOG.allow() {
                warn!(
                    "Dropping oversized packet from {base32_id}: {} bytes (MTU: {mtu})",
                    packet.len()
                );
            }
            return Ok(());
        }

        let Some(parsed) = parse_packet(&packet) else {
            debug!(
                "Dropping malformed or unparseable packet from {base32_id} ({} bytes)",
                packet.len()
            );
            return Ok(());
        };

        let src_ip = match &parsed {
            ParsedPacket::Whole(info) => info.src_ip,
            ParsedPacket::Fragment(fragment) => fragment.key.src_ip,
        };
        if let Err(e) =
            VpnProtocol::verify_source_address(src_ip, peer.ip, &peer.id, &self.registry)
        {
            debug!("Dropping spoofed packet from {base32_id}: {e}");
            return Ok(());
        }

        if VpnProtocol::check_firewall(
            &parsed,
            &peer.access,
            &self.connection_tracker,
            base32_id,
            fragments,
        ) {
            self.from_network_tx
                .send(Packet::from_bytes(packet))
                .await
                .context("TUN channel closed")?;
        } else {
            let blocked_port = match &parsed {
                ParsedPacket::Whole(info) => info.dst_port,
                ParsedPacket::Fragment(fragment) => fragment.info.map_or(0, |info| info.dst_port),
            };
            debug!(
                "Firewall disallows destination port {blocked_port} for peer {base32_id}; dropping"
            );
        }
        Ok(())
    }
}

impl VpnProtocol {
    fn check_firewall(
        parsed: &ParsedPacket,
        peer_access: &crate::access::PeerAccess,
        connection_tracker: &ConnectionTracker,
        base32_id: &str,
        fragments: &mut FragmentVerdicts,
    ) -> bool {
        let (info, first_fragment) = match parsed {
            ParsedPacket::Whole(info) => (info, None),
            ParsedPacket::Fragment(fragment) if fragment.first => {
                let Some(info) = fragment.info.as_ref() else {
                    return false;
                };
                (info, Some(fragment.key))
            }
            ParsedPacket::Fragment(fragment) => {
                if fragments.admits(&fragment.key, Instant::now()) {
                    return true;
                }
                debug!(
                    "Dropping later fragment from {base32_id} without an admitted first fragment"
                );
                return false;
            }
        };

        let allowed = if info.dst_ip.octets()[0] != 0x02 {
            // Packets destined outside the 0200::/8 overlay need the router
            // role: peers in `routed_networks` may send them, and the OS
            // handles the actual forwarding/NAT.  Overlay destinations (peers,
            // this node's own address, the magic DNS resolver) go through the
            // normal firewall below.
            if peer_access.can_route {
                trace!(
                    "Router: forwarding packet for {} from {base32_id}",
                    info.dst_ip
                );
                true
            } else {
                debug!("Router access denied for {base32_id} to {}", info.dst_ip);
                false
            }
        } else if !matches!(info.protocol, IPPROTO_TCP | IPPROTO_UDP) {
            // Only ICMPv6 is allowed without a port check. Other non-TCP/UDP
            // protocols (ESP, IPComp, GRE, ...) can encapsulate TCP/UDP
            // traffic that the port rules cannot inspect.
            if info.protocol == IPPROTO_ICMPV6 {
                trace!("ICMPv6 from {}: allowed", base32_id);
                true
            } else {
                debug!(
                    "Dropping unsupported protocol {} from {base32_id}",
                    info.protocol
                );
                false
            }
        } else {
            let tuple = info.five_tuple().expect("protocol is TCP or UDP");
            // FIN and RST get the same check as every other packet: letting
            // them through to any port would allow scanning ports that
            // aren't exposed (closed ports answer with RST).
            let allowed = connection_tracker.is_inbound_allowed(&tuple, &peer_access.ports);
            if allowed && info.protocol == IPPROTO_TCP && info.tcp_flags & TCP_FLAGS_CLOSE != 0 {
                connection_tracker.mark_tcp_closing(&tuple);
            }
            allowed
        };

        if let Some(key) = first_fragment {
            if allowed {
                fragments.allow(key, Instant::now());
            } else {
                fragments.deny(&key);
            }
        }
        allowed
    }

    fn verify_source_address(
        claimed: Ipv6Addr,
        expected: Ipv6Addr,
        sender_id: &EndpointId,
        registry: &Arc<Registry>,
    ) -> Result<()> {
        if claimed != expected {
            // Routed return traffic: a router forwards packets from remote
            // hosts whose source is the remote host's address, not the
            // router's own.  Accept any source within a range we accepted
            // from the sender (the `routes` config).
            if registry.is_routed_source(sender_id, claimed) {
                return Ok(());
            }
            anyhow::bail!("Source mismatch: claimed {claimed} expected {expected}");
        }
        Ok(())
    }
}

/// How a connection reaches its peer, for diagnostics: the selected path's
/// transport kind (direct vs. relay vs. custom relay-set transport).
fn path_kind(conn: &iroh::endpoint::Connection) -> &'static str {
    conn.paths()
        .iter()
        .find(|p| p.is_selected())
        .map(|p| {
            let addr = p.remote_addr();
            if addr.is_ip() {
                "direct"
            } else if addr.is_relay() {
                "relay"
            } else if addr.is_custom() {
                "custom"
            } else {
                "other"
            }
        })
        .unwrap_or("unknown")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::access::PeerAccess;
    use crate::ports::{PortProtocol, PortRange, PortSet};
    use iroh::SecretKey;

    fn peer(byte: u8) -> EndpointId {
        SecretKey::from_bytes(&[byte; 32]).public()
    }

    fn tcp_packet(src: Ipv6Addr, dst: Ipv6Addr, dst_port: u16) -> Vec<u8> {
        ipv6_packet(src, dst, 6, &tcp_segment(dst_port))
    }

    fn ipv6_packet(src: Ipv6Addr, dst: Ipv6Addr, next_header: u8, payload: &[u8]) -> Vec<u8> {
        let mut packet = crate::packet::new_ipv6_packet(next_header, &src, &dst, payload.len());
        packet[40..].copy_from_slice(payload);
        packet
    }

    fn tcp_segment(dst_port: u16) -> Vec<u8> {
        let mut tcp = vec![0u8; 20];
        tcp[0..2].copy_from_slice(&12345u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
        tcp[12] = 0x50;
        tcp
    }

    fn hop_by_hop(next_header: u8) -> Vec<u8> {
        vec![next_header, 0, 0, 0, 0, 0, 0, 0]
    }

    fn fragment_header(next_header: u8, offset_units: u16, more: bool, id: u32) -> Vec<u8> {
        let mut fragment = vec![0u8; 8];
        fragment[0] = next_header;
        let offset_flags = (offset_units << 3) | if more { 1 } else { 0 };
        fragment[2..4].copy_from_slice(&offset_flags.to_be_bytes());
        fragment[4..8].copy_from_slice(&id.to_be_bytes());
        fragment
    }

    fn parsed(packet: &[u8]) -> ParsedPacket {
        parse_packet(packet).expect("test packet should parse")
    }

    fn access(ports: PortSet, can_route: bool) -> PeerAccess {
        PeerAccess {
            authorized: true,
            ports,
            can_route,
        }
    }

    #[test]
    fn alpn_is_the_current_version() {
        assert_eq!(ALPN, b"autachi-vpn/1");
    }

    #[tokio::test]
    async fn mtu_exchange_reports_both_receive_mtus() {
        use iroh::endpoint::presets::Minimal;

        let a = iroh::Endpoint::builder(Minimal)
            .alpns(vec![ALPN.to_vec()])
            .bind()
            .await
            .unwrap();
        let b = iroh::Endpoint::builder(Minimal)
            .alpns(vec![ALPN.to_vec()])
            .bind()
            .await
            .unwrap();
        let (a_conn, b_conn) = tokio::join!(a.connect(b.addr(), ALPN), async {
            b.accept().await.unwrap().await.unwrap()
        });
        let a_conn = a_conn.unwrap();
        let (a_peer_mtu, b_peer_mtu) = tokio::join!(
            VpnProtocol::exchange_receive_mtu(&a_conn, 1280),
            VpnProtocol::exchange_receive_mtu(&b_conn, 1360),
        );
        assert_eq!(a_peer_mtu, Some(1360));
        assert_eq!(b_peer_mtu, Some(1280));

        a.close().await;
        b.close().await;
    }

    #[test]
    fn dial_cooldown_is_per_peer() {
        let cooldowns: DashMap<EndpointId, SystemTime> = DashMap::new();
        let first = peer(1);
        let other = peer(2);
        assert!(!VpnProtocol::in_dial_cooldown(&cooldowns, first));
        VpnProtocol::mark_dial_failed(&cooldowns, first);
        assert!(VpnProtocol::in_dial_cooldown(&cooldowns, first));
        assert!(!VpnProtocol::in_dial_cooldown(&cooldowns, other));
    }

    #[test]
    fn close_flags_need_an_exposed_port_or_a_known_connection() {
        let registry = Arc::new(Registry::new());
        let sender = peer(3);
        let ports =
            PortSet::merge_ranges(vec![PortRange::new(443, 443, PortProtocol::Tcp).unwrap()]);
        registry.set_access(sender, access(ports, false));
        let peer_access = registry.access(&sender).unwrap();
        let tracker = ConnectionTracker::new();
        let src = Registry::derive_ip(sender);
        let dst: Ipv6Addr = "0200::1".parse().unwrap();
        // This node connected from port 40000 to the peer's port 12345.
        tracker.track_outbound(&crate::firewall::FiveTuple {
            src_ip: dst,
            dst_ip: src,
            src_port: 40000,
            dst_port: 12345,
            protocol: IPPROTO_TCP,
        });
        let cases = [
            ("FIN to a closed port", 0x01, 22, false),
            ("RST to a closed port", 0x04, 22, false),
            ("FIN+ACK to a closed port", 0x11, 22, false),
            ("SYN+FIN to a closed port", 0x03, 22, false),
            ("FIN to an exposed port", 0x01, 443, true),
            ("FIN of a connection this node opened", 0x11, 40000, true),
        ];
        for (name, flags, dst_port, expected) in cases {
            let mut packet = tcp_packet(src, dst, dst_port);
            packet[40 + 13] = flags;
            let allowed = VpnProtocol::check_firewall(
                &parsed(&packet),
                &peer_access,
                &tracker,
                "peer",
                &mut FragmentVerdicts::default(),
            );
            assert_eq!(allowed, expected, "{name}");
        }
    }

    #[test]
    fn firewall_allows_only_the_peer_port_union() {
        let registry = Arc::new(Registry::new());
        let sender = peer(3);
        let ports =
            PortSet::merge_ranges(vec![PortRange::new(443, 443, PortProtocol::Tcp).unwrap()]);
        registry.set_access(sender, access(ports, false));
        let peer_access = registry.access(&sender).unwrap();
        let tracker = ConnectionTracker::new();
        let src = Registry::derive_ip(sender);
        let dst = "0200::1".parse().unwrap();
        let mut fragments = FragmentVerdicts::default();

        assert!(VpnProtocol::check_firewall(
            &parsed(&tcp_packet(src, dst, 443)),
            &peer_access,
            &tracker,
            "peer",
            &mut fragments,
        ));
        assert!(!VpnProtocol::check_firewall(
            &parsed(&tcp_packet(src, dst, 80)),
            &peer_access,
            &tracker,
            "peer",
            &mut fragments,
        ));
    }

    #[test]
    fn firewall_checks_tcp_behind_extension_headers() {
        let registry = Arc::new(Registry::new());
        let sender = peer(7);
        let ports =
            PortSet::merge_ranges(vec![PortRange::new(443, 443, PortProtocol::Tcp).unwrap()]);
        registry.set_access(sender, access(ports, false));
        let peer_access = registry.access(&sender).unwrap();
        let tracker = ConnectionTracker::new();
        let src = Registry::derive_ip(sender);
        let dst = "0200::1".parse().unwrap();
        let mut fragments = FragmentVerdicts::default();

        let mut payload = hop_by_hop(6);
        payload.extend_from_slice(&tcp_segment(443));
        let allowed = ipv6_packet(src, dst, 0, &payload);
        assert!(VpnProtocol::check_firewall(
            &parsed(&allowed),
            &peer_access,
            &tracker,
            "peer",
            &mut fragments,
        ));

        let mut payload = hop_by_hop(6);
        payload.extend_from_slice(&tcp_segment(80));
        let denied = ipv6_packet(src, dst, 0, &payload);
        assert!(!VpnProtocol::check_firewall(
            &parsed(&denied),
            &peer_access,
            &tracker,
            "peer",
            &mut fragments,
        ));
    }

    #[test]
    fn later_fragments_need_an_admitted_first_fragment() {
        let registry = Arc::new(Registry::new());
        let sender = peer(8);
        let ports =
            PortSet::merge_ranges(vec![PortRange::new(443, 443, PortProtocol::Tcp).unwrap()]);
        registry.set_access(sender, access(ports, false));
        let peer_access = registry.access(&sender).unwrap();
        let tracker = ConnectionTracker::new();
        let src = Registry::derive_ip(sender);
        let dst = "0200::1".parse().unwrap();
        let mut fragments = FragmentVerdicts::default();

        let mut first_payload = fragment_header(6, 0, true, 7);
        first_payload.extend_from_slice(&tcp_segment(443));
        let first = ipv6_packet(src, dst, 44, &first_payload);
        assert!(VpnProtocol::check_firewall(
            &parsed(&first),
            &peer_access,
            &tracker,
            "peer",
            &mut fragments,
        ));

        let mut later_payload = fragment_header(6, 1, false, 7);
        later_payload.extend_from_slice(&[0u8; 8]);
        let later = ipv6_packet(src, dst, 44, &later_payload);
        assert!(VpnProtocol::check_firewall(
            &parsed(&later),
            &peer_access,
            &tracker,
            "peer",
            &mut fragments,
        ));

        let mut other_payload = fragment_header(6, 1, false, 8);
        other_payload.extend_from_slice(&[0u8; 8]);
        let other = ipv6_packet(src, dst, 44, &other_payload);
        assert!(!VpnProtocol::check_firewall(
            &parsed(&other),
            &peer_access,
            &tracker,
            "peer",
            &mut fragments,
        ));

        // A denied first fragment must not open the later ones.
        let mut denied_first_payload = fragment_header(6, 0, true, 9);
        denied_first_payload.extend_from_slice(&tcp_segment(80));
        let denied_first = ipv6_packet(src, dst, 44, &denied_first_payload);
        assert!(!VpnProtocol::check_firewall(
            &parsed(&denied_first),
            &peer_access,
            &tracker,
            "peer",
            &mut fragments,
        ));

        let mut denied_later_payload = fragment_header(6, 1, false, 9);
        denied_later_payload.extend_from_slice(&[0u8; 8]);
        let denied_later = ipv6_packet(src, dst, 44, &denied_later_payload);
        assert!(!VpnProtocol::check_firewall(
            &parsed(&denied_later),
            &peer_access,
            &tracker,
            "peer",
            &mut fragments,
        ));

        // A denied overlapping first fragment must revoke the older verdict.
        let mut duplicate_denied_payload = fragment_header(6, 0, true, 7);
        duplicate_denied_payload.extend_from_slice(&tcp_segment(80));
        let duplicate_denied = ipv6_packet(src, dst, 44, &duplicate_denied_payload);
        assert!(!VpnProtocol::check_firewall(
            &parsed(&duplicate_denied),
            &peer_access,
            &tracker,
            "peer",
            &mut fragments,
        ));

        let mut revoked_later_payload = fragment_header(6, 1, false, 7);
        revoked_later_payload.extend_from_slice(&[0u8; 8]);
        let revoked_later = ipv6_packet(src, dst, 44, &revoked_later_payload);
        assert!(!VpnProtocol::check_firewall(
            &parsed(&revoked_later),
            &peer_access,
            &tracker,
            "peer",
            &mut fragments,
        ));
    }

    #[test]
    fn only_icmpv6_bypasses_the_port_firewall() {
        let registry = Arc::new(Registry::new());
        let sender = peer(9);
        registry.set_access(sender, access(PortSet::none(), false));
        let peer_access = registry.access(&sender).unwrap();
        let tracker = ConnectionTracker::new();
        let src = Registry::derive_ip(sender);
        let dst = "0200::1".parse().unwrap();
        let mut fragments = FragmentVerdicts::default();

        let icmp = ipv6_packet(src, dst, 58, &[128, 0, 0, 0, 0, 1, 0, 1]);
        assert!(VpnProtocol::check_firewall(
            &parsed(&icmp),
            &peer_access,
            &tracker,
            "peer",
            &mut fragments,
        ));

        let gre = ipv6_packet(src, dst, 47, &[0u8; 8]);
        assert!(!VpnProtocol::check_firewall(
            &parsed(&gre),
            &peer_access,
            &tracker,
            "peer",
            &mut fragments,
        ));
    }

    #[test]
    fn router_requires_routed_network_access() {
        let registry = Arc::new(Registry::new());
        let sender = peer(4);
        registry.set_access(sender, access(PortSet::none(), false));
        let peer_access = registry.access(&sender).unwrap();
        let tracker = ConnectionTracker::new();
        let src = Registry::derive_ip(sender);
        let dst = "2001:db8::1".parse().unwrap();
        let mut fragments = FragmentVerdicts::default();
        assert!(!VpnProtocol::check_firewall(
            &parsed(&tcp_packet(src, dst, 443)),
            &peer_access,
            &tracker,
            "peer",
            &mut fragments,
        ));

        registry.set_access(sender, access(PortSet::none(), true));
        let peer_access = registry.access(&sender).unwrap();
        assert!(VpnProtocol::check_firewall(
            &parsed(&tcp_packet(src, dst, 443)),
            &peer_access,
            &tracker,
            "peer",
            &mut fragments,
        ));
    }

    #[test]
    fn source_address_must_match_the_authenticated_endpoint() {
        let registry = Arc::new(Registry::new());
        let sender = peer(5);
        let expected = Registry::derive_ip(sender);
        let spoofed = Registry::derive_ip(peer(6));
        let packet = tcp_packet(spoofed, "0200::1".parse().unwrap(), 443);
        let ParsedPacket::Whole(info) = parsed(&packet) else {
            panic!("expected a whole packet");
        };
        assert!(
            VpnProtocol::verify_source_address(info.src_ip, expected, &sender, &registry).is_err()
        );

        let packet = tcp_packet(expected, "0200::1".parse().unwrap(), 443);
        let ParsedPacket::Whole(info) = parsed(&packet) else {
            panic!("expected a whole packet");
        };
        assert!(
            VpnProtocol::verify_source_address(info.src_ip, expected, &sender, &registry).is_ok()
        );
    }
}
