use crate::access::{AccessControl, collect_localhost_ports};
use crate::config::RuntimeConfig;
use crate::dns::{BaseResolver, DnsUpstreams, VpnResolver};
use crate::firewall::ConnectionTracker;
use crate::mapping::Registry;
use crate::networks::{IS_MOBILE, Networks};
use crate::policy::{AlpnState, PolicyFiles, PolicyRuntime, PolicyTargets, resolve_routes};
use crate::protocol::{NetworkEvents, PacketPath, ProtocolConfig, VpnProtocol};
use crate::tun::{TunBridge, TunChannels, TunLink};
use anyhow::{Context, Result};
use iroh::EndpointId;
use iroh::dns::DnsResolver;
use iroh::endpoint::QuicTransportConfig;
use iroh_utils::hidden_relay::proxy::HiddenRelayProxy;
use iroh_utils::{MdnsLookup, MdnsLookupOptions, NodeIdentity, RelayPool, RelayPoolOptions};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
#[cfg(unix)]
use std::os::fd::RawFd;
#[cfg(windows)]
type RawFd = i32;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};
use tun_rs::AsyncDevice;

/// Connection-level QUIC idle timeout.
///
/// A healthy connection always receives QUIC packets — both sides send
/// keepalives every 5 s (iroh's default), which are acknowledged — so
/// 15 s without any received packet means the peer is gone (restarted,
/// slept, crashed).  This is shorter than noq's 30 s default so dead
/// connections are detected faster; the effective timeout is negotiated
/// as the minimum of both peers' values.
pub const QUIC_IDLE_TIMEOUT: Duration = Duration::from_secs(15);

/// Bytes of DATAGRAM frames noq may queue per connection before the sender
/// waits. This queue only bridges the time until the congestion window opens
/// (cwnd, not this buffer, bounds what is in flight), so it needs just a few
/// milliseconds of drain: 256 KiB is ~2 ms at 1 Gbit/s. Anything beyond that is
/// a FIFO in front of the wire that the per-peer CoDel queue cannot see. With
/// 1 MiB, ping under full TCP load measured ~17 ms instead of ~10 ms at the
/// same throughput.
const DATAGRAM_SEND_BUFFER: usize = 256 * 1024;

/// Bytes of received DATAGRAM frames noq buffers per connection until the
/// datagram reader takes them. noq drops the oldest silently when it is full.
/// The default (1.25 MB, ~950 full-size datagrams) overflowed in bursts at
/// ~80k packets/s: the connection driver can queue a burst faster than the
/// reader task gets scheduled, and each overflow is an inner TCP loss.
const DATAGRAM_RECEIVE_BUFFER: usize = 4 * 1024 * 1024;

/// QUIC starts at the protocol's minimum UDP payload budget. Path MTU
/// discovery raises it when the path allows. Starting higher is unsafe: on an
/// IPv6-minimum path the larger initial packets are black-holed before PMTUD
/// notices, while full TUN packets are fragmented below IP until the path is
/// proven large enough.
const INITIAL_QUIC_MTU: u16 = 1200;

/// How long a phone keeps a connection without packets open. Long enough for
/// apps that send something every minute to stay reachable for their server.
const MOBILE_IDLE_TIMEOUT: Duration = Duration::from_secs(90);

/// QUIC transport: start from the minimum UDP payload budget and let PMTUD
/// probe upward. Packets larger than the current datagram limit are
/// fragmented below IP, so a full TUN packet never has to fit before the path
/// MTU is known.
///
/// The sender checks the free datagram buffer space before each batch and
/// waits for room rather than letting noq discard queued data.
fn quic_transport_config() -> Result<QuicTransportConfig> {
    Ok(QuicTransportConfig::builder()
        .initial_mtu(INITIAL_QUIC_MTU)
        .datagram_send_buffer_size(DATAGRAM_SEND_BUFFER)
        .datagram_receive_buffer_size(Some(DATAGRAM_RECEIVE_BUFFER))
        // DATAGRAM frames are never retransmitted, so loss detection only
        // drives the outer congestion controller. The default thresholds
        // (3 packets / 1.125 RTT) declare a packet lost as soon as a burst
        // is reordered or queued for slightly longer than one RTT, which
        // cuts the window even when every packet arrives. Tolerate more
        // reordering; real loss still reaches the controller, just a few
        // packets later.
        .packet_threshold(16)
        .time_threshold(2.0)
        .max_idle_timeout(Some(
            QUIC_IDLE_TIMEOUT
                .try_into()
                .context("QUIC idle timeout exceeds transport parameter bounds")?,
        ))
        .build())
}

/// Picks a currently free UDP port for the endpoint to bind both address
/// families on.  There is a small probe-to-bind race; a conflicting bind
/// then aborts startup, same as a taken `forwarded_port` would.
async fn free_port() -> std::io::Result<u16> {
    let socket = tokio::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?;
    let port = socket.local_addr()?.port();
    drop(socket);
    Ok(port)
}

pub struct VpnNode {
    registry: Arc<Registry>,
    /// This node's EndpointId (its stable identity).
    endpoint_id: EndpointId,
    tun: TunBridge,
    /// The TUN device, created up front so its name is known before the packet
    /// loop starts (needed for per-link DNS configuration). Taken by `start`.
    tun_device: Option<AsyncDevice>,
    /// Handle for swapping the TUN device while the node runs (mobile VPN
    /// handover, e.g. when the platform adds/removes the IPv6 fallback route).
    tun_handle: crate::tun::TunHandle,
    /// Name of the TUN interface (e.g. `tun0`, `utun9`).
    tun_name: String,
    protocol: VpnProtocol,
    /// Loopback proxies for `.../localhost_v4` and `.../localhost_v6` ports.
    localhost_proxy: Arc<crate::localhost_proxy::LocalhostProxy>,
    /// Live firewall/routing policy.
    #[cfg_attr(any(target_os = "android", target_os = "ios"), allow(dead_code))]
    policy: Arc<PolicyRuntime>,
    /// Trusted root-signed network snapshots.
    networks: Arc<Networks>,
    /// The hidden relay, if this node serves one.
    _relay_server: Option<tokio_util::task::AbortOnDropHandle<()>>,
    /// Lets other apps on this device use the hidden relays.
    _relay_proxy: Option<HiddenRelayProxy>,
}

impl VpnNode {
    /// Creates a new VpnNode with full configuration.
    ///
    /// `tun_fd` is `Some` on mobile, where the OS (Android `VpnService`) has
    /// already created and configured the tunnel; the descriptor is taken over
    /// by the node.  On desktop it is `None` and tun-rs creates the device.
    ///
    /// `dns_upstreams` is shared with the caller so DNS queries outside trusted roots can
    /// be forwarded to a real resolver while the tunnel is the system's
    /// catch-all DNS (Android).
    pub async fn new(
        config_dir: &Path,
        runtime: RuntimeConfig,
        key_store: &crate::keys::FileKeyStore,
        tun_fd: Option<RawFd>,
        dns_upstreams: Arc<DnsUpstreams>,
    ) -> Result<Self> {
        let RuntimeConfig {
            endpoint: endpoint_config,
            policy: policy_config,
            documents: policy_documents,
            policy_state_dir,
        } = runtime;
        let registry = Arc::new(Registry::new());

        // Trusted custom zones are loaded before the endpoint is built so the
        // initial network-sync ALPN set is known; it is updated dynamically when
        // the seed role changes.
        let networks = Networks::load(config_dir)?;
        networks.attach_registry(registry.clone());

        // Ports whose services only listen on loopback need an
        // overlay-address listener; validated before anything starts.
        let localhost_ports =
            collect_localhost_ports(&policy_config.firewall).map_err(anyhow::Error::msg)?;
        let mut warnings = Vec::new();
        registry.set_routes(resolve_routes(
            &networks,
            &policy_config.routing.routes,
            &mut warnings,
        ));
        crate::policy::log_warnings(&warnings);
        let access = Arc::new(AccessControl::new(
            policy_config.firewall,
            policy_config.routing.routed_networks,
        ));
        access.warn_unusable_networks(&networks);

        let mtu = endpoint_config.mtu;

        // The base resolver replaces the system resolver for resolving the
        // configured upstream hostnames.  It is IP-only, so it works at any
        // time — also while the VPN is up and the system DNS routes into the
        // tunnel.
        let base_resolver = BaseResolver::new(endpoint_config.base_resolver.clone());
        dns_upstreams.set_base_resolver(base_resolver.clone());

        // Configured DoH/DoT upstreams replace the app-provided DNS proxy:
        // the magic resolver forwards foreign queries to them itself.  Applied
        // here (at start) so the config wins over anything the app may have
        // set beforehand.
        if !endpoint_config.dns_upstreams.is_empty() {
            dns_upstreams.set(endpoint_config.dns_upstreams.clone());
            info!(
                "DNS upstreams from config: {} server(s)",
                endpoint_config.dns_upstreams.len()
            );
        }

        // The resolver injected into iroh and iroh-utils (relay hostnames,
        // pkarr, n0 DNS, QAD): the configured DoH/DoT upstreams, or the
        // IP-literal base resolver when none are configured.  Never the
        // system resolver.
        let vpn_resolver = DnsResolver::custom(VpnResolver::new(
            if endpoint_config.dns_upstreams.is_empty() {
                base_resolver.upstreams()
            } else {
                dns_upstreams.clone()
            },
        ));

        let transport_config = quic_transport_config()?;

        let secret_key = key_store.load_or_create()?;
        let endpoint_id = secret_key.public();
        registry.set_self_endpoint(endpoint_id);
        let any_reachable = access.is_reachable();
        let alpns = AlpnState::new(any_reachable);

        // ── Build the endpoint with the relay pool ──
        //
        // The endpoint runs with `RelayMode::Disabled`; all relay handling
        // happens through the iroh-utils relay pool: one transport and
        // address lookup for the relay sets of all trusted networks (n0 and
        // custom sets, configured in the signed network snapshots).  A peer
        // is only looked up and dialed through the sets of the networks
        // listing it, so n0 never learns about members of networks without
        // n0 and custom relays never learn about members of other networks.
        // The pool also recovers its relay sessions after standby.
        let identity = NodeIdentity::with_dns_resolver(secret_key.clone(), vpn_resolver.clone());
        let relay_pool = RelayPool::new(RelayPoolOptions {
            identity,
            reachable: any_reachable,
            targets: Some(networks.relay_targets()),
            hold: None,
        });
        let relay_server = match endpoint_config.relay {
            Some(config) => {
                let key =
                    crate::hidden_relay::load_or_create_key(&crate::config::state_dir(config_dir))?;
                networks.set_own_relay(key.public().id(), config.port);
                Some(crate::hidden_relay::server::start(
                    config,
                    key,
                    networks.clone(),
                )?)
            }
            None => None,
        };
        networks.attach_relay_pool(relay_pool.clone());
        info!(
            "Relay pool: {} relay set(s) from the trusted networks{}",
            relay_pool.sets().len(),
            if any_reachable {
                ""
            } else {
                " (outbound-only)"
            }
        );

        // Relay data policy: direct paths carry all traffic by default.
        // Only a peer's sets that explicitly opt in may forward application
        // data over their relays; the n0 set never does.  The same policy
        // drives path selection (so an allowed relay is preferred over a
        // blocked one) and the data-path gate.
        let data_over_relay = relay_pool.data_over_relay_policy();

        // Without any of iroh's defaults that contact n0.
        let mut builder = relay_pool
            .endpoint_builder()
            .transport_config(transport_config.clone());

        // mDNS address lookup (hick-based, in iroh-utils).  Reachable nodes
        // run a quiet responder (answers queries for this node's records,
        // never sends unsolicited traffic); outbound-only nodes bind nothing
        // at all — each lookup creates a temporary socket on demand.
        let mut mdns_lookup: Option<MdnsLookup> = None;
        if endpoint_config.mdns {
            let options = MdnsLookupOptions::new().with_respond(any_reachable);
            let lookup = MdnsLookup::new(endpoint_id, options);
            builder = builder.address_lookup(lookup.clone());
            mdns_lookup = Some(lookup);
        }

        // Bind both address families to the same port so the mDNS SRV port
        // applies to the A and AAAA records alike (and the portmapper maps a
        // single port).  With a configured port forward the forwarded
        // internal port is used so the router's forward reaches it; otherwise
        // a currently free port is picked.  The IPv6 socket stays optional,
        // matching the default builder behavior on IPv6-less hosts.
        let port = match endpoint_config.forwarded_port {
            Some(forwarded) => forwarded.internal,
            None => free_port().await.context("picking an endpoint port")?,
        };
        builder = builder
            .bind_addr((Ipv4Addr::UNSPECIFIED, port))
            .map_err(|e| anyhow::anyhow!("invalid endpoint bind address: {e}"))?;
        builder = builder
            .bind_addr_with_opts(
                (Ipv6Addr::UNSPECIFIED, port),
                iroh::endpoint::BindOpts::default().set_is_required(false),
            )
            .map_err(|e| anyhow::anyhow!("invalid endpoint bind address: {e}"))?;
        if let Some(forwarded) = endpoint_config.forwarded_port {
            info!(
                "Forwarded port {} -> {} (internal -> external), endpoint binds port {}",
                forwarded.internal, forwarded.external, port
            );
        } else {
            info!("Endpoint binds port {port}");
        }

        let endpoint = Arc::new(builder.bind().await?);
        // Also sets the endpoint's ALPNs, including the network-sync one.
        networks.attach_endpoint(endpoint.clone(), endpoint_id, alpns.clone());

        info!(
            "Iroh endpoint created ({}mdns={}): {}",
            if any_reachable { "" } else { "outbound-only, " },
            endpoint_config.mdns,
            endpoint_id.to_z32()
        );

        // Public-address discovery: the pool probes the relays of all its
        // sets (short-lived QAD connections, no held sessions) so the node
        // learns its NAT-mapped address — making it directly dialable /
        // hole-punchable without iroh's standard relay transport.  The
        // address is published only by reachable nodes (outbound-only nodes
        // just use it for hole punching).  A configured port forward pins
        // the external port on the discovered public IPs (IPv4 and IPv6) so
        // the node is directly reachable without hole punching.  iroh-utils
        // never learns or offers mesh (0200::/8) addresses, so this endpoint's own QUIC
        // traffic can never be routed through its TUN.
        let forwarded_external_port = endpoint_config.forwarded_port.map(|p| p.external);
        relay_pool.start_address_discovery(endpoint.clone(), forwarded_external_port);

        // ── Register self ────────────────────────────────────
        let node_ipv6 = Registry::derive_ip(endpoint_id);

        // ── Channels ─────────────────────────────────────────
        // Bounded channels provide backpressure.  tun.rs uses
        // .send().await (not try_send) so the TUN reader blocks
        // when full — the kernel then applies TCP congestion
        // control naturally instead of us dropping packets.
        // 8192 slots ≈ 10 MiB of headroom at 1280-byte packets.
        let (to_network_tx, to_network_rx) = mpsc::channel(8192);
        let (from_network_tx, from_network_rx) = mpsc::channel(8192);

        let connection_tracker = Arc::new(ConnectionTracker::new());
        let policy_relay_pool = relay_pool.clone();
        // Not essential for the VPN, so it keeps running without the proxy.
        let relay_proxy = match endpoint_config.relay_proxy_port {
            Some(port) => {
                let relays = crate::hidden_relay::apps::NetworkRelays(networks.clone());
                HiddenRelayProxy::bind(port, relay_pool.clone(), relays)
                    .await
                    .inspect(|proxy| info!("Relay proxy for other apps on {}", proxy.addr()))
                    .inspect_err(|e| {
                        error!("Other apps can't use the relays: relay_proxy port {port}: {e}");
                    })
                    .ok()
            }
            None => None,
        };
        let policy_mdns = mdns_lookup.clone();

        // ── Components ───────────────────────────────────────
        let protocol = VpnProtocol::new(ProtocolConfig {
            endpoint,
            packets: PacketPath {
                registry: registry.clone(),
                from_network_tx,
                connection_tracker: connection_tracker.clone(),
                mtu,
            },
            to_network_rx,
            relay_pool,
            data_over_relay,
            dns_upstreams: dns_upstreams.clone(),
            mdns: mdns_lookup,
            networks: networks.clone(),
            access: access.clone(),
            close_idle_after: IS_MOBILE.then_some(MOBILE_IDLE_TIMEOUT),
        });

        // DNS lookups in the TUN path share the protocol's network events so
        // they can run standby recovery before using an upstream connection.
        let mut tun = TunBridge::new(
            registry.clone(),
            TunLink {
                ipv6: node_ipv6,
                mtu,
            },
            TunChannels {
                outbound: to_network_tx,
                inbound: from_network_rx,
            },
            connection_tracker,
        )
        .with_dns(protocol.events(), dns_upstreams);
        tun.set_networks(networks.clone());
        let (tun_replace_tx, tun_replace_rx) = mpsc::unbounded_channel();
        tun.set_replace_receiver(tun_replace_rx);
        let tun_handle = crate::tun::TunHandle::new(tun_replace_tx);
        let tun_device = tun
            .create_device(tun_fd)
            .context("Failed to create TUN device")?;
        // Mobile tunnels are created by the OS (VpnService / PacketTunnelProvider),
        // which also handles DNS; tun-rs exposes no device name there, so the
        // per-link DNS config below (desktop only) uses a placeholder.
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        let tun_name = tun_device.name().context("Failed to get TUN device name")?;
        #[cfg(any(target_os = "android", target_os = "ios"))]
        let tun_name = "autachi-vpn".to_string();

        // Add OS routes for the accepted router ranges into the TUN, so the
        // kernel hands packets for those ranges to Autachi VPN.  Desktop: done here
        // (the daemon runs as root).  Mobile: the OS created the tunnel via
        // the platform VPN API, so the app adds the routes before the core
        // starts (the ranges are exposed through the mobile bridge).
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        {
            let routed_ranges = registry.routed_ranges();
            if let Err(e) = crate::tun::protect_dns_route(&tun_name) {
                warn!("The local network could redirect DNS queries: {e:#}");
            }
            if !routed_ranges.is_empty() {
                crate::tun::add_os_routes(&tun_name, &routed_ranges)
                    .context("Failed to add OS routes for the accepted router ranges")?;
            }
        }

        // Loopback proxies bind before the packet loop starts so bind
        // results are visible during startup.
        if cfg!(target_os = "android") && !localhost_ports.is_empty() {
            warn!(
                "localhost_v4/localhost_v6 proxying does not work on Android: the VPN app \
                 is excluded from its own tunnel, so replies bypass the TUN"
            );
        }

        let localhost_proxy = Arc::new(
            crate::localhost_proxy::LocalhostProxy::bind(IpAddr::V6(node_ipv6), &localhost_ports)
                .await,
        );

        let policy = PolicyRuntime::new(
            access,
            PolicyTargets {
                registry: registry.clone(),
                networks: networks.clone(),
                proxy: localhost_proxy.clone(),
                relay_pool: policy_relay_pool,
                mdns: policy_mdns,
                alpns,
                os_routes_tun: cfg!(not(any(target_os = "android", target_os = "ios")))
                    .then(|| tun_name.clone()),
            },
            policy_state_dir.map(|dir| PolicyFiles::in_state_dir(&dir)),
            policy_documents,
        );

        info!("VpnNode initialized successfully");

        Ok(Self {
            registry,
            endpoint_id,
            tun,
            tun_device: Some(tun_device),
            tun_handle,
            tun_name,
            protocol,
            localhost_proxy,
            policy,
            networks,
            _relay_server: relay_server,
            _relay_proxy: relay_proxy,
        })
    }

    /// Returns the EndpointId of this node.
    pub fn endpoint_id(&self) -> EndpointId {
        self.endpoint_id
    }

    /// The iroh endpoint backing this node.
    pub fn endpoint(&self) -> Arc<iroh::Endpoint> {
        self.protocol.endpoint()
    }

    /// Handle for external network events (mobile connectivity changes,
    /// standby wakeup), so the app can notify the protocol after the node
    /// moved into its background task.  Grab it before [`Self::start`].
    pub fn events(&self) -> NetworkEvents {
        self.protocol.events()
    }

    /// Handle for swapping the TUN device of the running packet loop.
    ///
    /// Mobile platforms use this after re-creating their VPN interface (Android
    /// seamless handover) so route changes take effect without restarting the
    /// node or its connections.
    pub fn tun_handle(&self) -> crate::tun::TunHandle {
        self.tun_handle.clone()
    }

    /// Snapshot of live connection stats (established connections and
    /// in-progress dials).
    pub fn connection_stats(&self) -> crate::protocol::ConnectionStats {
        self.protocol.connection_stats()
    }

    /// Subscribe to live connection stats changes.
    pub fn stats_receiver(&self) -> tokio::sync::watch::Receiver<crate::protocol::ConnectionStats> {
        self.protocol.stats_receiver()
    }

    /// Returns the name of the TUN interface (used for per-link DNS config).
    pub fn tun_name(&self) -> &str {
        &self.tun_name
    }

    /// The peer and route registry shared by all components.
    pub fn registry(&self) -> &Arc<Registry> {
        &self.registry
    }

    /// Returns the trusted root-signed network store.
    pub fn networks(&self) -> &Arc<Networks> {
        &self.networks
    }

    /// What the control channel needs to answer requests about this node.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub fn control_handle(&self) -> crate::control::NodeHandle {
        crate::control::NodeHandle {
            networks: self.networks.clone(),
            policy: self.policy.clone(),
            endpoint_id: self.endpoint_id,
            stats: self.stats_receiver(),
        }
    }

    /// Runs the node until the protocol handler exits or `shutdown` is
    /// cancelled.
    ///
    /// Network sync and the TUN loop run as background tasks, which end
    /// together with the protocol. The TUN device is closed when this returns.
    pub async fn start(mut self, shutdown: CancellationToken) -> Result<()> {
        info!("Starting VpnNode (ID: {})", self.endpoint_id().to_z32());
        #[cfg(target_os = "linux")]
        warn_if_small_udp_receive_buffer();

        // DNS is served entirely through the TUN packet path (queries to the
        // magic resolver address are answered in-process), so there is no
        // separate DNS server task or socket.

        self.networks.spawn_sync_tasks(shutdown.clone());

        let device = self.tun_device.take().context("TUN device already taken")?;
        let tun_task = tokio::spawn(self.tun.run(device, shutdown.clone()));

        let result = self.protocol.run_with_shutdown(shutdown.clone()).await;
        // The TUN loop cannot outlive the protocol: nothing would drain its
        // outbound channel.
        shutdown.cancel();
        self.localhost_proxy.shutdown();
        match tun_task.await {
            Ok(Err(e)) => tracing::error!("TUN loop failed: {e:#}"),
            Err(e) if e.is_panic() => tracing::error!("TUN loop panicked: {e}"),
            _ => {}
        }
        info!("VpnNode stopped");
        result
    }
}

/// `netwatch` requests 7 MiB socket buffers, but Linux clamps `SO_RCVBUF`
/// and `SO_SNDBUF` to `net.core.rmem_max` / `net.core.wmem_max`. The usual
/// few-hundred-KiB defaults overflow at 1 Gbit/s once the receiver is busy
/// writing the TUN, which appears as sender-side loss and a packet-rate
/// ceiling. Warn so the host can be tuned before blaming the tunnel.
#[cfg(target_os = "linux")]
fn warn_if_small_udp_receive_buffer() {
    const RECOMMENDED: u64 = 8 * 1024 * 1024;
    let read = |name: &str| {
        std::fs::read_to_string(format!("/proc/sys/net/core/{name}"))
            .ok()
            .and_then(|raw| raw.trim().parse::<u64>().ok())
    };
    let rmem_max = read("rmem_max");
    let wmem_max = read("wmem_max");
    if rmem_max.is_some_and(|v| v < RECOMMENDED) || wmem_max.is_some_and(|v| v < RECOMMENDED) {
        warn!(
            "net.core.rmem_max={rmem_max:?}, net.core.wmem_max={wmem_max:?}; \
             the 7 MiB UDP socket buffers requested by netwatch are clamped to these values. \
             Raise both to at least 8 MiB (e.g. 16 MiB) on both peers, restart Autachi VPN, \
             and check UdpRcvbufErrors/UdpSndbufErrors with `nstat -az`."
        );
    }
}
