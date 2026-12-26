use std::net::Ipv6Addr;
#[cfg(unix)]
use std::os::fd::RawFd;
use std::{sync::Arc, time::Duration};

use anyhow::{Context as _, Result};
use bytes::Bytes;
#[cfg(target_os = "linux")]
use futures::{SinkExt, StreamExt as _};
use tokio::sync::{mpsc, watch};
use tokio_util::sync::CancellationToken;
use tokio_util::task::{AbortOnDropHandle, TaskTracker};
use tracing::{debug, error, info, trace, warn};
use tun_rs::AsyncDevice;
#[cfg(target_os = "linux")]
use tun_rs::{
    VIRTIO_NET_HDR_LEN,
    async_framed::{BytesCodec, DeviceFramedRead, DeviceFramedWrite},
};
// Mobile wraps an OS-created tunnel fd and has no builder (see
// `create_device`).
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use tun_rs::{DeviceBuilder, Layer};

use crate::dns::{DnsUpstreams, MAGIC_DNS_IPV6};
use crate::firewall::{
    ConnectionTracker, IPPROTO_TCP, IPPROTO_UDP, ParsedPacket, TCP_FLAGS_CLOSE, parse_packet,
};
use crate::log_rate::RateLimit;
use crate::mapping::Registry;
use crate::networks::Networks;
use crate::packet::{OutboundPacket, Packet, ipv6_checksum, new_ipv6_packet};
use crate::protocol::{NetworkEvents, PeerIdDisplay};

#[cfg(windows)]
type RawFd = i32;

/// Default TUN MTU on every platform: the IPv6 minimum link MTU (RFC 8200).
///
/// Every IPv6 host must accept packets of this size, so it works with any
/// peer and inner stack. The path below is decoupled from it: packets above
/// the current QUIC datagram limit are fragmented below IP (`fragment.rs`).
/// Configurable with `mtu` in the endpoint config; the mobile apps read the
/// effective value through `Node::tun_mtu`.
pub const DEFAULT_TUN_MTU: u16 = crate::packet::IPV6_MIN_MTU;

/// Maximum number of DNS queries answered concurrently.
///
/// DNS forwarding can take multiple seconds per query when an upstream is
/// slow or unreachable; bounding the concurrency keeps a burst of lookups
/// (e.g. right after wakeup, while the network is still coming back) from
/// piling up unbounded tasks.  Excess queries are dropped and retried by the
/// client.
const DNS_MAX_CONCURRENT_QUERIES: usize = 64;

/// Overload arrives in bursts and every shed query would otherwise log once,
/// so the warning is limited to one per minute.
static DNS_DROP_LOG: RateLimit = RateLimit::new(Duration::from_secs(60));

/// A UDP app can keep sending to an unresolved peer; warn at most occasionally.
static NO_ENDPOINT_LOG: RateLimit = RateLimit::new(Duration::from_secs(10));

/// Packets drained per TUN read/write wakeup.
const TUN_BATCH: usize = 64;

/// Handle for replacing the TUN device of a running [`TunBridge`].
///
/// Mobile platforms re-create their VPN interface when the set of routes
/// changes (Android does a seamless handover and returns a fresh fd).  The new
/// device is handed to the running packet loop through this handle; the old
/// descriptor is closed once no in-flight packet or DNS reply still uses it.
#[derive(Clone)]
pub struct TunHandle {
    #[cfg_attr(windows, allow(dead_code))]
    replace_tx: mpsc::UnboundedSender<AsyncDevice>,
}

impl TunHandle {
    pub(crate) fn new(replace_tx: mpsc::UnboundedSender<AsyncDevice>) -> Self {
        Self { replace_tx }
    }

    /// Wrap an OS-owned TUN fd and queue it as the packet loop's new device.
    ///
    /// Must be called within the runtime that drives the TUN loop: wrapping
    /// the fd registers it with tokio's I/O driver.  Ownership of `fd`
    /// transfers to this call even when the replacement cannot be queued: the
    /// wrapped device is dropped, closing the fd.
    #[cfg(unix)]
    pub fn replace_fd(&self, fd: std::os::fd::RawFd) -> Result<()> {
        // SAFETY: the caller transfers ownership of a valid, open TUN
        // descriptor (Android's VpnService fd after `detachFd()`).
        let device =
            unsafe { AsyncDevice::from_fd(fd) }.context("failed to wrap replacement TUN fd")?;
        self.replace_tx
            .send(device)
            .map_err(|_| anyhow::anyhow!("TUN packet loop is no longer running"))
    }
}

/// Closes an owned TUN fd.  Mobile hands the fd over before calling into the
/// core; this honors that ownership when no node is running.
#[cfg(unix)]
pub fn close_tun_fd(fd: std::os::fd::RawFd) {
    // SAFETY: the caller transfers ownership of a valid, open TUN descriptor.
    drop(unsafe { AsyncDevice::from_fd(fd) });
}

/// Waits for a replacement device; stays pending forever when the interface
/// was created without a replacement channel (desktop, tests).
async fn recv_replacement(rx: &mut Option<mpsc::UnboundedReceiver<AsyncDevice>>) -> AsyncDevice {
    match rx {
        Some(rx) => match rx.recv().await {
            Some(device) => device,
            None => std::future::pending().await,
        },
        None => std::future::pending().await,
    }
}

/// Address and MTU of the local TUN device.
#[derive(Clone, Copy, Debug)]
pub struct TunLink {
    /// The node's own mesh address, derived from its key.
    pub ipv6: Ipv6Addr,
    /// Device MTU in bytes (see [`DEFAULT_TUN_MTU`]).
    pub mtu: u16,
}

/// The packet channels that connect a [`TunBridge`] to the protocol.
pub struct TunChannels {
    /// Packets read from the OS together with the peer they go to.
    pub outbound: mpsc::Sender<OutboundPacket>,
    /// Packets from peers that already passed the firewall and source
    /// rewrite; they are written to the device unchanged.
    pub inbound: mpsc::Receiver<Packet>,
}

/// State the in-process magic DNS resolver needs.
struct DnsContext {
    /// Lets a lookup trigger standby recovery first, so it does not use a
    /// DoH/DoT connection that died while the device slept. `None` when no
    /// protocol exists (tests).
    events: Option<NetworkEvents>,
    /// Upstreams for names outside the trusted roots (Android).
    upstreams: Arc<DnsUpstreams>,
    /// Trusted root-signed network snapshots.
    networks: Option<Arc<Networks>>,
    /// Bounds concurrent lookups (see [`DNS_MAX_CONCURRENT_QUERIES`]).
    in_flight: Arc<tokio::sync::Semaphore>,
    /// Running lookups. Each holds the device, so they must end before the
    /// interface disappears.
    tasks: TaskTracker,
    /// Ends the running lookups.
    stop: CancellationToken,
}

impl DnsContext {
    fn spawn(&self, lookup: impl Future<Output = ()> + Send + 'static) {
        let stop = self.stop.clone();
        self.tasks.spawn(async move {
            stop.run_until_cancelled_owned(lookup).await;
        });
    }
}

/// Moves packets between the OS TUN device and the mesh.
///
/// The reader task picks the peer for each OS packet by its destination (a
/// peer address, else an accepted router range) and queues it on
/// [`TunChannels::outbound`]; DNS queries to [`MAGIC_DNS_IPV6`] are answered
/// locally instead. The writer task drains [`TunChannels::inbound`] into the
/// device. Firewall checks for inbound traffic happen in the protocol before
/// a packet reaches this bridge.
pub struct TunBridge {
    registry: Arc<Registry>,
    link: TunLink,
    channels: TunChannels,
    connection_tracker: Arc<ConnectionTracker>,
    dns: DnsContext,
    /// Replacement devices for mobile VPN handovers; `None` on desktop and
    /// in tests.
    replace_rx: Option<mpsc::UnboundedReceiver<AsyncDevice>>,
}

impl TunBridge {
    pub fn new(
        registry: Arc<Registry>,
        link: TunLink,
        channels: TunChannels,
        connection_tracker: Arc<ConnectionTracker>,
    ) -> Self {
        info!("TUN bridge for {} (MTU {})", link.ipv6, link.mtu);
        Self {
            registry,
            link,
            channels,
            connection_tracker,
            dns: DnsContext {
                events: None,
                upstreams: Arc::new(DnsUpstreams::new()),
                networks: None,
                in_flight: Arc::new(tokio::sync::Semaphore::new(DNS_MAX_CONCURRENT_QUERIES)),
                tasks: TaskTracker::new(),
                stop: CancellationToken::new(),
            },
            replace_rx: None,
        }
    }

    /// Connects the magic DNS resolver to the protocol's network events and
    /// to an upstream store shared with the caller (the mobile layer fills it
    /// in after the node is built).
    pub fn with_dns(mut self, events: NetworkEvents, upstreams: Arc<DnsUpstreams>) -> Self {
        self.dns.events = Some(events);
        self.dns.upstreams = upstreams;
        self
    }

    /// Shares the trusted root-signed network snapshots with the resolver.
    pub(crate) fn set_networks(&mut self, networks: Arc<Networks>) {
        self.dns.networks = Some(networks);
    }

    /// Enables seamless device replacement (mobile VPN handover).
    pub(crate) fn set_replace_receiver(&mut self, rx: mpsc::UnboundedReceiver<AsyncDevice>) {
        self.replace_rx = Some(rx);
    }

    pub fn mtu(&self) -> u16 {
        self.link.mtu
    }

    /// Opens the TUN device.
    ///
    /// Without `fd`, tun-rs creates the device (needs root or Administrator),
    /// assigns the mesh address with a /8 prefix and sets the MTU; on macOS
    /// it also adds the route. With `fd`, the OS already created and
    /// configured the tunnel (Android `VpnService`, iOS
    /// `PacketTunnelProvider`) and ownership of the detached descriptor moves
    /// to the returned device. Mobile always passes an fd.
    ///
    /// This is separate from [`run`](Self::run) because the daemon needs the
    /// device name for per-link DNS setup before the packet loop starts.
    pub(crate) fn create_device(&self, fd: Option<RawFd>) -> Result<AsyncDevice> {
        // tun-rs has no builder and no device name on mobile.
        #[cfg(any(target_os = "android", target_os = "ios"))]
        {
            let fd = fd.context("mobile TUN requires a tunnel fd from the OS")?;
            // SAFETY: ownership of a valid, open fd moves to the device.
            let device =
                unsafe { AsyncDevice::from_fd(fd) }.context("Failed to open TUN device from fd")?;
            info!("TUN device opened from the OS fd for {}", self.link.ipv6);
            Ok(device)
        }
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        {
            let device = match fd {
                #[cfg(not(windows))]
                // SAFETY: ownership of a valid, open fd moves to the device.
                Some(fd) => unsafe { AsyncDevice::from_fd(fd) }
                    .context("Failed to open TUN device from fd")?,
                #[cfg(windows)]
                Some(_) => anyhow::bail!("an existing TUN descriptor is only supported on mobile"),
                None => {
                    let builder = DeviceBuilder::new()
                        .layer(Layer::L3)
                        .ipv6(self.link.ipv6, 8)
                        .mtu(self.link.mtu);
                    // macOS: no 4-byte protocol header on reads and writes.
                    #[cfg(target_os = "macos")]
                    let builder = builder.packet_information(false);
                    // Linux: virtio-net offload lets one read/write carry a GSO
                    // batch of TCP segments instead of one packet per syscall.
                    #[cfg(target_os = "linux")]
                    let builder = builder.offload(true);
                    builder
                        .build_async()
                        .context("Failed to create TUN device (needs root or Administrator)")?
                }
            };
            let name = device.name().context("Failed to get TUN device name")?;
            #[cfg(target_os = "linux")]
            info!(
                "TUN device {name} up: {}/8, MTU {}, offload tcp={} udp={}",
                self.link.ipv6,
                self.link.mtu,
                device.tcp_gso(),
                device.udp_gso()
            );
            #[cfg(not(target_os = "linux"))]
            info!(
                "TUN device {name} up: {}/8, MTU {}",
                self.link.ipv6, self.link.mtu
            );
            Ok(device)
        }
    }

    /// Runs the reader and writer until `shutdown` is cancelled or the
    /// device stream ends. Read errors are logged and do not stop the loop.
    /// The device is closed when this returns.
    pub async fn run(mut self, device: AsyncDevice, shutdown: CancellationToken) -> Result<()> {
        info!("TUN packet loop started");

        // Lazy purge of expired connection tracker entries: while the map is
        // empty (a completely idle tunnel — no mesh traffic) the task sleeps
        // on the tracker's notify instead of running a timer, so an idle VPN
        // has no periodic wakeups at all.  The first tracked connection wakes
        // it, and it keeps purging every 10s until the map is empty again.
        let tracker = self.connection_tracker.clone();
        let _purge_task = AbortOnDropHandle::new(tokio::spawn(async move {
            loop {
                while tracker.active_count() == 0 {
                    tracker.wait_for_connections().await;
                }
                tokio::time::sleep(std::time::Duration::from_secs(10)).await;
                tracker.purge_expired();
                trace!(
                    "Connection tracker purged, active: {}",
                    tracker.active_count()
                );
            }
        }));

        // The device is shared with DNS replies and with the writer task.
        let device = Arc::new(device);
        let (device_tx, device_rx) = watch::channel(Arc::clone(&device));

        // The reader owns `self` for packet handling; the writer only needs
        // the inbound TUN channel and the current device.
        let inbound = std::mem::replace(&mut self.channels.inbound, mpsc::channel(1).1);
        let writer = tokio::spawn(Self::writer_loop(device_rx, inbound, shutdown.clone()));

        let replace_rx = self.replace_rx.take();
        let result = self
            .reader_loop(device, device_tx, replace_rx, shutdown)
            .await;

        writer.abort();
        let _ = writer.await;
        self.dns.stop.cancel();
        self.dns.tasks.close();
        self.dns.tasks.wait().await;
        result
    }

    /// Reads packets from the TUN and hands them to the protocol.
    async fn reader_loop(
        &self,
        device: Arc<AsyncDevice>,
        device_tx: watch::Sender<Arc<AsyncDevice>>,
        mut replace_rx: Option<mpsc::UnboundedReceiver<AsyncDevice>>,
        shutdown: CancellationToken,
    ) -> Result<()> {
        let mut reader = TunReader::new(device, self.link.mtu);
        let mut rate = PacketRate::new();
        let mut batch = Vec::with_capacity(TUN_BATCH);
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => {
                    info!("TUN packet loop stopped");
                    return Ok(());
                }
                _ = rate.tick() => info!("TUN reader: {}", rate.take()),
                // Mobile VPN handover: continue on the platform's new fd.
                device = recv_replacement(&mut replace_rx) => {
                    info!("TUN device replaced by the platform");
                    let device = Arc::new(device);
                    device_tx.send_replace(Arc::clone(&device));
                    reader = TunReader::new(device, self.link.mtu);
                }
                read = reader.read_batch(&mut batch) => match read {
                    Some(Ok(())) => {
                        rate.count(batch.len());
                        let device = Arc::clone(reader.device());
                        self.route_batch(&device, &mut batch).await;
                    }
                    Some(Err(e)) => error!("Failed to read packet from TUN: {e}"),
                    None => anyhow::bail!("TUN reader ended"),
                },
            }
        }
    }

    /// Answers magic DNS queries in `batch` and routes everything else.
    async fn route_batch(&self, device: &Arc<AsyncDevice>, batch: &mut Vec<Bytes>) {
        for packet in batch.drain(..) {
            if self.handle_magic_dns(device, &packet) {
                continue;
            }
            if let Err(e) = self.route_packet(Packet::from_bytes(packet)).await {
                warn!("Dropping packet from the OS: {e:#}");
            }
        }
    }

    /// Writes packets from the protocol to the TUN in batches.
    async fn writer_loop(
        mut device_rx: watch::Receiver<Arc<AsyncDevice>>,
        mut inbound: mpsc::Receiver<Packet>,
        shutdown: CancellationToken,
    ) {
        let mut writer = TunWriter::new(Arc::clone(&device_rx.borrow()));
        let mut rate = PacketRate::new();
        let mut packets = Vec::with_capacity(TUN_BATCH);
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => break,
                _ = rate.tick() => {
                    info!("TUN writer: {}, queued {}", rate.take(), inbound.len());
                }
                changed = device_rx.changed() => {
                    if changed.is_err() {
                        break;
                    }
                    writer = TunWriter::new(Arc::clone(&device_rx.borrow()));
                }
                count = inbound.recv_many(&mut packets, TUN_BATCH) => {
                    if count == 0 {
                        break;
                    }
                    rate.count(count);
                    writer.write(packets.drain(..)).await;
                }
            }
        }
    }

    /// Answers DNS queries addressed to the magic resolver ([`MAGIC_DNS_IPV6`])
    /// in the packet path, so no host-level `:53` socket is needed (see
    /// [`crate::dns::MAGIC_DNS_IPV6`]).
    ///
    /// Returns `true` if the packet was addressed to the resolver — it was
    /// either answered or dropped, and must not be forwarded to the mesh.
    ///
    /// The actual lookup and the reply are run in a spawned task: forwarding
    /// a query to a slow or unreachable upstream can take multiple seconds
    /// (per-upstream timeouts), and doing that inline would stall the whole
    /// packet loop.  Concurrency is bounded by
    /// [`DNS_MAX_CONCURRENT_QUERIES`].
    fn handle_magic_dns(&self, device: &Arc<AsyncDevice>, packet: &[u8]) -> bool {
        // IPv6 header: 40 bytes, version 6.
        if packet.len() < 40 || packet[0] >> 4 != 6 {
            return false;
        }
        let mut dst = [0u8; 16];
        dst.copy_from_slice(&packet[24..40]);
        if Ipv6Addr::from(dst) != MAGIC_DNS_IPV6 {
            return false;
        }
        // There is no TCP resolver yet: reset connection attempts, so a
        // client retrying a truncated answer over TCP fails at once instead
        // of waiting for its connect timeout.
        if packet[6] == IPPROTO_TCP {
            if let Some(reset) = build_tcp_reset(packet) {
                let device = Arc::clone(device);
                self.dns
                    .spawn(async move { write_local(&device, &reset).await });
            }
            return true;
        }
        // UDP only, and enough bytes for the UDP header.
        if packet[6] != IPPROTO_UDP || packet.len() < 48 {
            return true;
        }
        let mut src = [0u8; 16];
        src.copy_from_slice(&packet[8..24]);
        let src_port = u16::from_be_bytes([packet[40], packet[41]]);
        let dst_port = u16::from_be_bytes([packet[42], packet[43]]);
        if dst_port != 53 {
            return true;
        }
        debug!(
            "Magic DNS query ({} bytes) from {}:{} to {}",
            packet.len(),
            Ipv6Addr::from(src),
            src_port,
            MAGIC_DNS_IPV6
        );

        // Under overload (e.g. a burst of lookups while the network is still
        // coming back after wakeup) the semaphore is exhausted; drop the query
        // and let the client retry instead of queueing unbounded tasks.
        let permit = match self.dns.in_flight.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                if DNS_DROP_LOG.allow() {
                    warn!(
                        "Magic DNS query dropped, {} concurrent queries in flight",
                        DNS_MAX_CONCURRENT_QUERIES
                    );
                }
                return true;
            }
        };

        let device = Arc::clone(device);
        let registry = self.registry.clone();
        let upstreams = self.dns.upstreams.clone();
        let networks = self.dns.networks.clone();
        let events = self.dns.events.clone();
        let dns_payload = packet[48..].to_vec();
        let src = Ipv6Addr::from(src);
        let max_payload = self.link.mtu.saturating_sub(40 + 8);
        self.dns.spawn(async move {
            let _permit = permit;
            // Standby recovery trigger: if the wall-clock gap since the last
            // trigger (screen-on, DNS lookup, connection attempt) exceeds 10s,
            // the device likely slept — recover before answering, so the query
            // never uses stale DoH/DoT connections or zombie sessions.
            if let Some(events) = events {
                events.wakeup_check().await;
            }
            match crate::dns::handle_dns_payload_with_custom(
                &registry,
                &upstreams,
                networks.as_ref(),
                &dns_payload,
            )
            .await
            {
                Some(response) => {
                    let response =
                        crate::dns::fit_udp_response(&dns_payload, response, max_payload);
                    log_dns_reply(&response);
                    debug!(
                        "Magic DNS reply ({} bytes) to {}:{}",
                        response.len(),
                        src,
                        src_port
                    );
                    let reply = build_dns_reply(src, src_port, &response);
                    write_local(&device, &reply).await;
                }
                None => warn!(
                    "Magic DNS query unanswered ({} bytes from {}:{})",
                    dns_payload.len(),
                    src,
                    src_port
                ),
            }
        });
        true
    }

    /// Copying variant of [`Self::route_packet`] for tests and benchmarks
    /// that hold a borrowed buffer.
    pub async fn route(&self, packet: &[u8]) -> Result<()> {
        self.route_packet(Packet::from_bytes(Bytes::copy_from_slice(packet)))
            .await
    }

    /// Queues one IPv6 packet from the OS for the peer that owns its
    /// destination: the peer with that mesh address, or else the router
    /// whose accepted range covers it. Non-IPv6, malformed and multicast
    /// packets (MLD, mDNS) and packets without a known peer are dropped.
    ///
    /// Waits while the outbound channel is full, so the kernel's TUN queue
    /// pushes back on the sending apps. Fails only when the protocol has
    /// stopped. Public so tests and benchmarks can drive the send path
    /// without a TUN device.
    pub async fn route_packet(&self, packet: Packet) -> Result<()> {
        let Some(parsed) = parse_packet(packet.as_bytes()) else {
            trace!(
                "Dropping non-IPv6 packet from the OS ({} bytes)",
                packet.len()
            );
            return Ok(());
        };
        let (info, dst) = match &parsed {
            ParsedPacket::Whole(info) => (Some(info), info.dst_ip),
            ParsedPacket::Fragment(fragment) => (fragment.info.as_ref(), fragment.key.dst_ip),
        };
        if dst.is_multicast() {
            return Ok(());
        }

        // The protocol records the flow only once it has decided to send, so
        // dropped packets leave no conntrack entry. Later IPv6 fragments carry
        // no transport header and therefore no tuple. TCP FIN/RST end a flow
        // here instead of opening one, which also revokes its return path.
        let mut five_tuple = info.and_then(|info| info.five_tuple());
        if let (Some(info), Some(tuple)) = (info, &five_tuple)
            && info.protocol == 6
            && info.tcp_flags & TCP_FLAGS_CLOSE != 0
        {
            self.connection_tracker.mark_tcp_closing(tuple);
            five_tuple = None;
        }

        let Some(peer) = self
            .registry
            .peer_at(&dst)
            .or_else(|| self.registry.router_for_dest(&dst))
        else {
            if NO_ENDPOINT_LOG.allow() {
                warn!(
                    "No peer for {dst}, dropping packet. An app may have cached an address \
                     PeerLAN has not seen yet; resolving the peer's name via a trusted DNS \
                     snapshot registers it."
                );
            }
            return Ok(());
        };
        trace!("{dst} -> {} ({} bytes)", PeerIdDisplay(peer), packet.len());
        self.channels
            .outbound
            .send(OutboundPacket::new(peer, packet, five_tuple))
            .await
            .context("protocol stopped")
    }
}

/// Opt-in packet counter for `PEERLAN_CONNECTION_STATS`, logged every 5s.
struct PacketRate {
    ticker: Option<tokio::time::Interval>,
    packets: u64,
}

impl PacketRate {
    const INTERVAL: Duration = Duration::from_secs(5);

    fn new() -> Self {
        Self {
            ticker: crate::env_switch("PEERLAN_CONNECTION_STATS")
                .then(|| tokio::time::interval(Self::INTERVAL)),
            packets: 0,
        }
    }

    /// Completes every interval; never when the stats are disabled.
    async fn tick(&mut self) {
        match &mut self.ticker {
            Some(ticker) => {
                ticker.tick().await;
            }
            None => std::future::pending().await,
        }
    }

    fn count(&mut self, packets: usize) {
        self.packets += packets as u64;
    }

    /// Describes and resets the count of the elapsed interval.
    fn take(&mut self) -> String {
        let packets = std::mem::take(&mut self.packets);
        let secs = Self::INTERVAL.as_secs();
        format!("{packets} packets in {secs}s ({} pps)", packets / secs)
    }
}

/// Reads IP packets from a TUN device.
enum TunReader {
    /// One packet per `recv`; ready packets are drained without waiting.
    Plain {
        device: Arc<AsyncDevice>,
        buf: Vec<u8>,
    },
    /// Linux offload: tun-rs's framed reader owns the virtio-net header
    /// handling and splits a GSO record into the individual IP packets.
    #[cfg(target_os = "linux")]
    Framed {
        device: Arc<AsyncDevice>,
        reader: DeviceFramedRead<BytesCodec, Arc<AsyncDevice>>,
    },
    /// macOS/iOS: up to [`TUN_BATCH`] packets per `recvmsg_x` syscall.
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    Batched {
        device: Arc<AsyncDevice>,
        reader: Box<crate::tun_apple::BatchReader>,
    },
}

impl TunReader {
    #[cfg_attr(
        not(any(target_os = "macos", target_os = "ios")),
        allow(unused_variables)
    )]
    fn new(device: Arc<AsyncDevice>, mtu: u16) -> Self {
        #[cfg(target_os = "linux")]
        if device.tcp_gso() {
            return Self::Framed {
                reader: DeviceFramedRead::new(Arc::clone(&device), BytesCodec::new()),
                device,
            };
        }
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        {
            use std::os::fd::AsRawFd;
            if let Some(reader) =
                crate::tun_apple::BatchReader::new(device.as_raw_fd(), usize::from(mtu))
            {
                return Self::Batched {
                    device,
                    reader: Box::new(reader),
                };
            }
        }
        Self::Plain {
            device,
            buf: vec![0u8; 65536],
        }
    }

    fn device(&self) -> &Arc<AsyncDevice> {
        match self {
            Self::Plain { device, .. } => device,
            #[cfg(target_os = "linux")]
            Self::Framed { device, .. } => device,
            #[cfg(any(target_os = "macos", target_os = "ios"))]
            Self::Batched { device, .. } => device,
        }
    }

    /// Waits for the next packet and appends it, plus up to [`TUN_BATCH`]
    /// packets that are already readable, to `out`. Returns `None` when the
    /// device stream ended. Cancel safe.
    async fn read_batch(&mut self, out: &mut Vec<Bytes>) -> Option<std::io::Result<()>> {
        match self {
            Self::Plain { device, buf } => {
                let len = match device.recv(buf).await {
                    Ok(len) => len,
                    Err(e) => return Some(Err(e)),
                };
                out.push(Bytes::copy_from_slice(&buf[..len]));
                while out.len() < TUN_BATCH {
                    match device.try_recv(buf) {
                        Ok(len) => out.push(Bytes::copy_from_slice(&buf[..len])),
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(e) => {
                            warn!("Failed to read packet from TUN: {e}");
                            break;
                        }
                    }
                }
                Some(Ok(()))
            }
            #[cfg(target_os = "linux")]
            Self::Framed { reader, .. } => {
                Some(reader.next().await?.map(|packet| out.push(packet.freeze())))
            }
            #[cfg(any(target_os = "macos", target_os = "ios"))]
            Self::Batched { reader, .. } => reader.read_batch(out).await,
        }
    }
}

/// Writes IP packets to a TUN device.
enum TunWriter {
    Plain(Arc<AsyncDevice>),
    /// Linux offload: the framed writer keeps one buffer per packet,
    /// coalesces adjacent TCP segments, and submits the batch with the
    /// virtio-net GSO headers the kernel expects.
    #[cfg(target_os = "linux")]
    Framed(Box<DeviceFramedWrite<BytesCodec, Arc<AsyncDevice>>>),
    /// macOS/iOS: up to [`TUN_BATCH`] packets per `sendmsg_x` syscall. Keeps
    /// the device alive while the writer uses its duplicated fd.
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    Batched {
        _device: Arc<AsyncDevice>,
        writer: crate::tun_apple::BatchWriter,
        packets: Vec<Packet>,
    },
}

impl TunWriter {
    fn new(device: Arc<AsyncDevice>) -> Self {
        #[cfg(target_os = "linux")]
        if device.tcp_gso() {
            return Self::Framed(Box::new(DeviceFramedWrite::new(device, BytesCodec::new())));
        }
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        {
            use std::os::fd::AsRawFd;
            if let Some(writer) = crate::tun_apple::BatchWriter::new(device.as_raw_fd()) {
                return Self::Batched {
                    _device: device,
                    writer,
                    packets: Vec::with_capacity(TUN_BATCH),
                };
            }
        }
        Self::Plain(device)
    }

    /// Writes a batch; failures are logged and drop the rest of a framed
    /// batch.
    async fn write(&mut self, packets: impl Iterator<Item = Packet>) {
        match self {
            Self::Plain(device) => {
                for packet in packets {
                    trace!(
                        "Writing packet from network to TUN ({} bytes)",
                        packet.len()
                    );
                    if let Err(e) = device.send(packet.as_bytes()).await {
                        error!("Failed to write packet to TUN: {e}");
                    }
                }
            }
            #[cfg(target_os = "linux")]
            Self::Framed(writer) => {
                // Feeding all packets and flushing once lets one submission
                // cover the whole batch.
                for packet in packets {
                    trace!(
                        "Writing packet from network to TUN ({} bytes)",
                        packet.len()
                    );
                    if let Err(e) = writer.feed(packet.into_bytes()).await {
                        error!("Failed to write packet to TUN: {e}");
                        return;
                    }
                }
                if let Err(e) = SinkExt::<Bytes>::flush(writer).await {
                    error!("Failed to write packets to TUN: {e}");
                }
            }
            #[cfg(any(target_os = "macos", target_os = "ios"))]
            Self::Batched {
                writer,
                packets: buf,
                ..
            } => {
                buf.extend(packets);
                writer.write(buf).await;
                buf.clear();
            }
        }
    }
}

/// Adds OS-level routes for the accepted router ranges into the TUN device,
/// so the kernel hands packets for those ranges to peerlan (which forwards them
/// to the router peer).
///
/// On desktop the daemon runs as root, so `ip` (Linux) / `route` (macOS) /
/// `netsh` (Windows) are used; they are idempotent across restarts.  The
/// routes disappear with the TUN device, so no cleanup is needed.  On mobile
/// the app adds the ranges via the platform VPN API
/// (`VpnService.Builder.addRoute` / `NEPacketTunnelNetworkSettings`).
pub fn add_os_routes(tun_name: &str, ranges: &[crate::ports::Ipv6Range]) -> Result<()> {
    for range in ranges {
        let spec = format!("{}/{}", range.prefix, range.prefix_len);
        change_os_route(true, tun_name, &spec)?;
        info!("OS route added: {spec} dev {tun_name}");
    }
    Ok(())
}

/// Adds a route for exactly the DNS server's address.  The local network can
/// announce routes, too (IPv6 router advertisements), and the most specific
/// one wins: an announced `200::/64` would beat the tunnel's `200::/8` and send
/// all DNS queries to the attacker.  Nothing is more specific than a /128.
pub fn protect_dns_route(tun_name: &str) -> Result<()> {
    change_os_route(true, tun_name, &format!("{MAGIC_DNS_IPV6}/128"))
}

/// Removes OS-level routes for accepted router ranges that are no longer
/// configured. Missing routes are not an error: removing a range twice or
/// after the TUN disappeared is harmless.
pub fn remove_os_routes(tun_name: &str, ranges: &[crate::ports::Ipv6Range]) -> Result<()> {
    for range in ranges {
        let spec = format!("{}/{}", range.prefix, range.prefix_len);
        match change_os_route(false, tun_name, &spec) {
            Ok(()) => info!("OS route removed: {spec} dev {tun_name}"),
            Err(e) => debug!("no OS route removed for {spec} dev {tun_name}: {e:#}"),
        }
    }
    Ok(())
}

/// Adds (idempotently) or removes one OS route into the TUN device.
#[cfg(target_os = "linux")]
fn change_os_route(add: bool, tun_name: &str, spec: &str) -> Result<()> {
    let action = if add { "replace" } else { "del" };
    // The metric decides between equally specific routes; the lowest wins.
    crate::command::run(
        "ip",
        &["-6", "route", action, spec, "dev", tun_name, "metric", "1"],
    )
}

#[cfg(target_os = "macos")]
fn change_os_route(add: bool, tun_name: &str, spec: &str) -> Result<()> {
    let action = if add { "add" } else { "delete" };
    match crate::command::run(
        "route",
        &["-n", action, "-inet6", spec, "-interface", tun_name],
    ) {
        // The route from a previous run is still present.
        Err(e) if add && format!("{e}").contains("file exists") => Ok(()),
        result => result,
    }
}

#[cfg(target_os = "windows")]
fn change_os_route(add: bool, tun_name: &str, spec: &str) -> Result<()> {
    // netsh has no route replace: delete (ignoring failure) then add, so
    // restarts stay idempotent.
    let interface = format!("interface={tun_name}");
    let deleted = crate::command::run(
        "netsh",
        &["interface", "ipv6", "delete", "route", spec, &interface],
    );
    if !add {
        return deleted;
    }
    crate::command::run(
        "netsh",
        &["interface", "ipv6", "add", "route", spec, &interface],
    )
}

/// The platform VPN API owns routes on mobile; elsewhere they must be added
/// manually.
#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn change_os_route(add: bool, _tun_name: &str, spec: &str) -> Result<()> {
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    if add {
        warn!("Route {spec} must be added manually on this platform");
    }
    let _ = (add, spec);
    Ok(())
}

/// Writes a locally generated reply (DNS answer, TCP reset) to the TUN.
async fn write_local(device: &AsyncDevice, reply: &[u8]) {
    #[cfg(target_os = "linux")]
    let result = if device.tcp_gso() {
        let mut framed = vec![0u8; VIRTIO_NET_HDR_LEN + reply.len()];
        framed[VIRTIO_NET_HDR_LEN..].copy_from_slice(reply);
        device.send(&framed).await
    } else {
        device.send(reply).await
    };
    #[cfg(not(target_os = "linux"))]
    let result = device.send(reply).await;
    match result {
        Ok(n) => debug!("Local reply written to TUN ({n} bytes)"),
        Err(e) => warn!("Failed to write local reply to TUN: {e}"),
    }
}

/// Builds the TCP reset answering `packet`, an IPv6 TCP segment without
/// extension headers sent to the magic resolver (RFC 9293 §3.10.7.1).
/// Returns `None` for a malformed segment or one that is itself a reset.
fn build_tcp_reset(packet: &[u8]) -> Option<Vec<u8>> {
    const FIN: u8 = 0x01;
    const SYN: u8 = 0x02;
    const RST: u8 = 0x04;
    const ACK: u8 = 0x10;
    let tcp = packet.get(40..)?;
    let data_offset = usize::from(tcp.get(12)? >> 4) * 4;
    if data_offset < 20 || tcp.len() < data_offset {
        return None;
    }
    let flags = tcp[13];
    if flags & RST != 0 {
        return None;
    }
    let src = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).ok()?);
    let seq = u32::from_be_bytes(tcp[4..8].try_into().ok()?);
    let ack = u32::from_be_bytes(tcp[8..12].try_into().ok()?);
    let (reply_seq, reply_ack, reply_flags) = if flags & ACK != 0 {
        (ack, 0, RST)
    } else {
        let len = (tcp.len() - data_offset) as u32
            + u32::from(flags & SYN != 0)
            + u32::from(flags & FIN != 0);
        (0, seq.wrapping_add(len), RST | ACK)
    };
    let mut p = new_ipv6_packet(IPPROTO_TCP, &MAGIC_DNS_IPV6, &src, 20);
    p[40..42].copy_from_slice(&tcp[2..4]);
    p[42..44].copy_from_slice(&tcp[0..2]);
    p[44..48].copy_from_slice(&reply_seq.to_be_bytes());
    p[48..52].copy_from_slice(&reply_ack.to_be_bytes());
    p[52] = 5 << 4;
    p[53] = reply_flags;
    let checksum = ipv6_checksum(&MAGIC_DNS_IPV6, &src, IPPROTO_TCP, &p[40..]);
    p[56..58].copy_from_slice(&checksum.to_be_bytes());
    Some(p)
}

/// Build an IPv6 UDP reply to a DNS query: source is the magic resolver,
/// destination is the query's source. The UDP checksum is mandatory for IPv6
/// and is computed over the pseudo-header.
fn build_dns_reply(dst: Ipv6Addr, dst_port: u16, dns_payload: &[u8]) -> Vec<u8> {
    let udp_len = 8 + dns_payload.len();
    let mut p = new_ipv6_packet(IPPROTO_UDP, &MAGIC_DNS_IPV6, &dst, udp_len);
    // UDP header (checksum field stays zero during computation)
    p[40..42].copy_from_slice(&53u16.to_be_bytes());
    p[42..44].copy_from_slice(&dst_port.to_be_bytes());
    p[44..46].copy_from_slice(&(udp_len as u16).to_be_bytes());
    p[48..].copy_from_slice(dns_payload);
    let checksum = ipv6_checksum(&MAGIC_DNS_IPV6, &dst, IPPROTO_UDP, &p[40..]);
    p[46..48].copy_from_slice(&checksum.to_be_bytes());
    p
}

/// Log what a DNS reply contains, for diagnosing resolver issues on-device.
fn log_dns_reply(response: &[u8]) {
    match hickory_proto::op::Message::from_vec(response) {
        Ok(msg) => {
            let answers = msg.answers;
            let first = answers
                .first()
                .map(|r| format!(", first={}", r.data))
                .unwrap_or_default();
            debug!(
                "DNS reply: rcode={:?}, {} answer(s){}",
                msg.metadata.response_code,
                answers.len(),
                first
            );
        }
        Err(_) => debug!("DNS reply: unparseable ({} bytes)", response.len()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firewall::FiveTuple;

    fn peer(seed: u8) -> iroh::EndpointId {
        iroh::SecretKey::from_bytes(&[seed; 32]).public()
    }

    #[test]
    fn tcp_resets_to_the_magic_resolver() {
        let client: Ipv6Addr = "200::7".parse().unwrap();
        let segment = |flags: u8, seq: u32, ack: u32, payload: usize| {
            let mut p = new_ipv6_packet(IPPROTO_TCP, &client, &MAGIC_DNS_IPV6, 20 + payload);
            p[40..42].copy_from_slice(&40000u16.to_be_bytes());
            p[42..44].copy_from_slice(&53u16.to_be_bytes());
            p[44..48].copy_from_slice(&seq.to_be_bytes());
            p[48..52].copy_from_slice(&ack.to_be_bytes());
            p[52] = 5 << 4;
            p[53] = flags;
            p
        };
        // (case, flags, seq, ack, payload, expected (seq, ack, flags))
        let cases = [
            ("SYN", 0x02, 1000, 0, 0, Some((0, 1001, 0x14))),
            ("ACK with data", 0x18, 1000, 5000, 10, Some((5000, 0, 0x04))),
            ("FIN without ACK", 0x01, 1000, 0, 0, Some((0, 1001, 0x14))),
            ("RST", 0x04, 1000, 0, 0, None),
        ];
        for (case, flags, seq, ack, payload, expected) in cases {
            let reset = build_tcp_reset(&segment(flags, seq, ack, payload));
            let Some((exp_seq, exp_ack, exp_flags)) = expected else {
                assert!(reset.is_none(), "{case}: no reply");
                continue;
            };
            let reset = reset.unwrap_or_else(|| panic!("{case}: reply"));
            assert_eq!(&reset[8..24], &MAGIC_DNS_IPV6.octets(), "{case}: src");
            assert_eq!(&reset[24..40], &client.octets(), "{case}: dst");
            assert_eq!(&reset[40..44], &[0, 53, 0x9c, 0x40], "{case}: ports");
            let word = |at: usize| u32::from_be_bytes(reset[at..at + 4].try_into().unwrap());
            assert_eq!(
                (word(44), word(48), reset[53]),
                (exp_seq, exp_ack, exp_flags),
                "{case}"
            );
            assert_eq!(
                ipv6_checksum(&MAGIC_DNS_IPV6, &client, IPPROTO_TCP, &reset[40..]),
                0,
                "{case}: checksum"
            );
        }
    }

    /// A bridge for `local`'s address plus the receiving end of its
    /// outbound channel.
    fn bridge(
        registry: Arc<Registry>,
        local: Ipv6Addr,
    ) -> (
        TunBridge,
        mpsc::Receiver<OutboundPacket>,
        Arc<ConnectionTracker>,
    ) {
        let (outbound, outbound_rx) = mpsc::channel(16);
        let tracker = Arc::new(ConnectionTracker::new());
        let link = TunLink {
            ipv6: local,
            mtu: DEFAULT_TUN_MTU,
        };
        let channels = TunChannels {
            outbound,
            inbound: mpsc::channel(1).1,
        };
        let bridge = TunBridge::new(registry, link, channels, tracker.clone());
        (bridge, outbound_rx, tracker)
    }

    /// An IPv6 packet with the given transport header bytes.
    fn ipv6(src: Ipv6Addr, dst: Ipv6Addr, next_header: u8, transport: &[u8]) -> Vec<u8> {
        let mut packet = new_ipv6_packet(next_header, &src, &dst, transport.len());
        packet[40..].copy_from_slice(transport);
        packet
    }

    #[tokio::test]
    async fn test_route_packet_destination() {
        const NO_NEXT_HEADER: u8 = 59;
        let registry = Arc::new(Registry::new());
        let local = registry.register_endpoint(peer(1));
        let known = peer(2);
        let known_ip = registry.register_endpoint(known);
        let router = peer(3);
        registry.set_routes(vec![crate::mapping::Route {
            router,
            ranges: vec![crate::ports::Ipv6Range::parse("2001:db8::/32").unwrap()],
        }]);
        let ip = |s: &str| s.parse::<Ipv6Addr>().unwrap();

        // (destination, raw packet override, expected peer)
        let cases: [(Ipv6Addr, Option<Vec<u8>>, Option<iroh::EndpointId>); 5] = [
            (known_ip, None, Some(known)),
            (ip("2001:db8::7"), None, Some(router)),
            (ip("200:1234::1"), None, None),
            (ip("ff02::fb"), None, None),
            (known_ip, Some(vec![0x60, 0, 0]), None),
        ];
        for (dst, raw, expected) in cases {
            let (bridge, mut rx, _) = bridge(registry.clone(), local);
            let packet = raw.unwrap_or_else(|| ipv6(local, dst, NO_NEXT_HEADER, &[]));
            bridge.route(&packet).await.unwrap();
            let sent = rx.try_recv().ok();
            assert_eq!(
                sent.as_ref().map(|p| p.dest),
                expected,
                "packet to {dst} ({} bytes) should go to {expected:?}",
                packet.len()
            );
            if let Some(sent) = sent {
                assert_eq!(sent.packet.as_bytes(), packet.as_slice());
            }
        }
    }

    #[tokio::test]
    async fn test_route_packet_five_tuple() {
        const SYN: u8 = 0x02;
        const FIN_ACK: u8 = 0x11;
        let registry = Arc::new(Registry::new());
        let local = registry.register_endpoint(peer(1));
        let remote = registry.register_endpoint(peer(2));
        let tcp = |flags: u8| {
            let mut header = [0u8; 20];
            header[0..2].copy_from_slice(&40000u16.to_be_bytes());
            header[2..4].copy_from_slice(&443u16.to_be_bytes());
            header[12] = 5 << 4;
            header[13] = flags;
            ipv6(local, remote, 6, &header)
        };
        let tuple = FiveTuple {
            protocol: 6,
            src_ip: local,
            src_port: 40000,
            dst_ip: remote,
            dst_port: 443,
        };

        // A SYN carries its tuple so the protocol can track the flow after
        // sending; a FIN is still sent but opens nothing.
        for (flags, expected) in [(SYN, Some(tuple)), (FIN_ACK, None)] {
            let (bridge, mut rx, tracker) = bridge(registry.clone(), local);
            bridge.route(&tcp(flags)).await.unwrap();
            let sent = rx.try_recv().expect("TCP packet should be sent");
            assert_eq!(sent.five_tuple, expected, "TCP flags {flags:#04x}");
            assert_eq!(tracker.active_count(), 0, "routing must not track flows");
        }
    }

    #[test]
    fn test_dns_reply_header_and_checksum() {
        let dst = Ipv6Addr::new(0x02, 0, 0, 0, 0, 0, 0, 0x9999);
        let dns_payload = b"\x12\x34\x81\x80\x00\x01\x00\x01";
        let reply = build_dns_reply(dst, 12345, dns_payload);

        // IPv6 header: src = magic resolver, dst = query source, UDP.
        assert_eq!(reply[0] >> 4, 6);
        assert_eq!(&reply[8..24], &MAGIC_DNS_IPV6.octets());
        assert_eq!(&reply[24..40], &dst.octets());
        assert_eq!(reply[6], 17);
        assert_eq!(
            u16::from_be_bytes([reply[4], reply[5]]),
            (8 + dns_payload.len()) as u16
        );

        // UDP header: src port 53, dst port = query's source port.
        assert_eq!(u16::from_be_bytes([reply[40], reply[41]]), 53);
        assert_eq!(u16::from_be_bytes([reply[42], reply[43]]), 12345);
        assert_eq!(&reply[48..], dns_payload);

        // Checksum: zeroing the stored checksum reproduces it, and summing the
        // full packet (checksum included) folds to 0 (valid-checksum property).
        let stored = u16::from_be_bytes([reply[46], reply[47]]);
        let mut zeroed = reply[40..].to_vec();
        zeroed[6..8].copy_from_slice(&[0, 0]);
        assert_eq!(
            ipv6_checksum(&MAGIC_DNS_IPV6, &dst, IPPROTO_UDP, &zeroed),
            stored
        );
        assert_eq!(
            ipv6_checksum(&MAGIC_DNS_IPV6, &dst, IPPROTO_UDP, &reply[40..]),
            0
        );
    }

    #[test]
    fn test_dns_reply_checksum_pads_odd_length() {
        // Odd-length payload must be padded with a zero byte in the checksum
        // rather than producing a different (invalid) checksum.
        let dst = Ipv6Addr::new(0x02, 0, 0, 0, 0, 0, 0, 0x1);
        let reply = build_dns_reply(dst, 53, b"\x12\x34\x01\x00\x00\x01\x00\x00\x00");
        assert_eq!(
            ipv6_checksum(&MAGIC_DNS_IPV6, &dst, IPPROTO_UDP, &reply[40..]),
            0
        );
    }
}
