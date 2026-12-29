//! Shared harness for the end-to-end and packet-path benchmarks.
//!
//! Injects and drains packets at the same channels the TUN uses, so tests and
//! benchmarks exercise the real protocol path without a kernel TUN device.

#![allow(dead_code)]

use autachi_vpn::DEFAULT_TUN_MTU;
use autachi_vpn::access::{AccessControl, FirewallRule, NetworkSelection};
use autachi_vpn::firewall::{ConnectionTracker, FiveTuple};
use autachi_vpn::mapping::Registry;
use autachi_vpn::networks::{
    ClientsJws, EndpointEntry, Fingerprint, GrantPolicy, GrantSecretKey, NetworkRelays,
    NetworkSelector, Networks, RootGrant, ServersJws, SigningGrant,
};
use autachi_vpn::packet::{OutboundPacket, Packet};
use autachi_vpn::ports::LocalhostPorts;
use autachi_vpn::protocol::{ConnectionStats, PacketPath, ProtocolConfig, VpnProtocol};
use autachi_vpn::tun::{TunBridge, TunChannels, TunLink};
use iroh::SecretKey;
use iroh::address_lookup::EndpointData;
use iroh::address_lookup::memory::MemoryLookup;
use iroh::endpoint::QuicTransportConfig;
use iroh::endpoint::RelayMode;
use iroh::endpoint::presets::Minimal;
use iroh::endpoint_info::EndpointInfo;
use iroh::{Endpoint, EndpointId, TransportAddr};
use iroh_utils::{DataOverRelayPolicy, DirectFirstPathSelector};
use std::net::Ipv6Addr;
use std::sync::Arc;
use std::time::Duration;
use time::OffsetDateTime;
use tokio::sync::{mpsc, watch};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

pub const ALPN: &[u8] = autachi_vpn::protocol::ALPN;
pub const TEST_TIMEOUT: Duration = Duration::from_secs(60);
pub const PACKET_TIMEOUT: Duration = Duration::from_secs(30);

pub const TCP_SYN: u8 = 0x02;
pub const TCP_ACK: u8 = 0x10;
pub const TCP_SYN_ACK: u8 = TCP_SYN | TCP_ACK;

pub const EXPOSED_PORT: u16 = 22;

/// A signed test network shared by all nodes in one test.
pub struct TestBundle {
    pub servers: String,
    pub clients: String,
    pub root: Fingerprint,
    pub signing_key: GrantSecretKey,
}

pub async fn make_bundle(open: bool, clients: &[EndpointId], seeds: &[EndpointId]) -> TestBundle {
    let root_key = GrantSecretKey::generate();
    let signing_key = GrantSecretKey::generate();
    let now = OffsetDateTime::now_utc();
    let root = RootGrant::generate("test.example", None, None, &root_key).unwrap();
    let seeds: Vec<EndpointEntry> = seeds
        .iter()
        .map(|seed| EndpointEntry::new(*seed, "seed"))
        .collect();
    let signing = SigningGrant::sign(
        &root,
        &root_key,
        &signing_key,
        &GrantPolicy::new(&seeds, open, NetworkRelays::N0),
        now,
        None,
        None,
    )
    .unwrap();
    let servers = ServersJws::sign("records: []\n", now, &root, &signing, &signing_key).unwrap();
    let clients: String = clients
        .iter()
        .map(|endpoint| {
            format!(
                "  - endpoint: {}\n    description: client\n",
                endpoint.to_z32()
            )
        })
        .collect();
    let clients =
        ClientsJws::sign(&format!("clients:\n{clients}"), now, &signing, &signing_key).unwrap();
    TestBundle {
        servers: servers.jws,
        clients: clients.jws,
        root: root.kid,
        signing_key,
    }
}

pub fn firewall(port: u16, root: Fingerprint) -> Vec<FirewallRule> {
    vec![FirewallRule {
        ports: autachi_vpn::config::parse_port_specs(&[port.to_string()]).unwrap(),
        localhost_ports: LocalhostPorts::none(),
        networks: NetworkSelection::Selectors(vec![NetworkSelector::Root(root)]),
    }]
}

/// TCP segment with a 20-byte header and `flags`, padded to `len` bytes
/// including the IPv6 header.
fn tcp_packet(src: Ipv6Addr, dst: Ipv6Addr, ports: (u16, u16), flags: u8, len: usize) -> Vec<u8> {
    let mut tcp = vec![0u8; len - 40];
    tcp[0..2].copy_from_slice(&ports.0.to_be_bytes());
    tcp[2..4].copy_from_slice(&ports.1.to_be_bytes());
    tcp[12] = 5 << 4; // data offset: 5 words
    tcp[13] = flags;
    make_ipv6_packet(src, dst, 6, &tcp)
}

pub fn make_tcp_packet(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    src_port: u16,
    dst_port: u16,
    flags: u8,
) -> Vec<u8> {
    tcp_packet(src, dst, (src_port, dst_port), flags, 60)
}

pub fn make_large_tcp_packet(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    src_port: u16,
    dst_port: u16,
) -> Vec<u8> {
    make_tcp_packet_sized(src, dst, src_port, dst_port, 1280)
}

pub fn make_tcp_packet_sized(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    src_port: u16,
    dst_port: u16,
    len: usize,
) -> Vec<u8> {
    tcp_packet(src, dst, (src_port, dst_port), TCP_SYN, len)
}

pub fn make_udp_packet(src: Ipv6Addr, dst: Ipv6Addr, src_port: u16, dst_port: u16) -> Vec<u8> {
    make_udp_packet_sized(src, dst, src_port, dst_port, 48)
}

/// UDP datagram (checksum left zero) padded to `len` bytes including the
/// IPv6 header.
pub fn make_udp_packet_sized(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    src_port: u16,
    dst_port: u16,
    len: usize,
) -> Vec<u8> {
    let mut udp = vec![0u8; len - 40];
    let udp_len = udp.len() as u16;
    udp[0..2].copy_from_slice(&src_port.to_be_bytes());
    udp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    udp[4..6].copy_from_slice(&udp_len.to_be_bytes());
    make_ipv6_packet(src, dst, 17, &udp)
}

/// IPv6 packet with hop limit 64 around `payload`.
pub fn make_ipv6_packet(src: Ipv6Addr, dst: Ipv6Addr, next_header: u8, payload: &[u8]) -> Vec<u8> {
    let payload_len = u16::try_from(payload.len()).expect("payload fits an IPv6 packet");
    let mut packet = Vec::with_capacity(40 + payload.len());
    packet.extend_from_slice(&[0x60, 0, 0, 0]);
    packet.extend_from_slice(&payload_len.to_be_bytes());
    packet.extend_from_slice(&[next_header, 64]);
    packet.extend_from_slice(&src.octets());
    packet.extend_from_slice(&dst.octets());
    packet.extend_from_slice(payload);
    packet
}

pub fn make_hop_by_hop_tcp_packet(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    src_port: u16,
    dst_port: u16,
) -> Vec<u8> {
    let mut payload = vec![0u8; 8 + 20];
    payload[0] = 6; // Next header: TCP
    payload[1] = 0; // Extension header length: (0 + 1) * 8
    payload[8..10].copy_from_slice(&src_port.to_be_bytes());
    payload[10..12].copy_from_slice(&dst_port.to_be_bytes());
    payload[20] = 0x50; // TCP data offset
    payload[21] = TCP_SYN;
    make_ipv6_packet(src, dst, 0, &payload)
}

pub fn make_first_fragment(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    src_port: u16,
    dst_port: u16,
    id: u32,
) -> Vec<u8> {
    let mut payload = vec![0u8; 8 + 20];
    payload[0] = 6; // Next header: TCP
    payload[2..4].copy_from_slice(&1u16.to_be_bytes()); // Offset 0, more fragments
    payload[4..8].copy_from_slice(&id.to_be_bytes());
    payload[8..10].copy_from_slice(&src_port.to_be_bytes());
    payload[10..12].copy_from_slice(&dst_port.to_be_bytes());
    payload[20] = 0x50;
    payload[21] = TCP_SYN;
    make_ipv6_packet(src, dst, 44, &payload)
}

pub fn make_later_fragment(src: Ipv6Addr, dst: Ipv6Addr, id: u32) -> Vec<u8> {
    let mut payload = vec![0u8; 8 + 8];
    payload[0] = 6; // Next header: TCP
    let offset_flags = 3u16 << 3; // Offset 24 bytes, last fragment
    payload[2..4].copy_from_slice(&offset_flags.to_be_bytes());
    payload[4..8].copy_from_slice(&id.to_be_bytes());
    make_ipv6_packet(src, dst, 44, &payload)
}

async fn build_endpoint(
    secret: SecretKey,
    reachable: bool,
    transport: Option<QuicTransportConfig>,
) -> (Endpoint, MemoryLookup) {
    let lookup = MemoryLookup::new();
    let mut builder = Endpoint::builder(Minimal)
        .secret_key(secret)
        .relay_mode(RelayMode::Disabled)
        .path_selector(Arc::new(DirectFirstPathSelector::new()))
        .address_lookup(lookup.clone());
    if let Some(transport) = transport {
        builder = builder.transport_config(transport);
    }
    if reachable {
        builder = builder.alpns(vec![ALPN.to_vec()]);
    }
    (builder.bind().await.unwrap(), lookup)
}

fn peer_addrs(endpoint: &Endpoint) -> Vec<TransportAddr> {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};
    endpoint
        .bound_sockets()
        .into_iter()
        .map(|sa| match sa {
            std::net::SocketAddr::V4(v4) => TransportAddr::Ip(std::net::SocketAddr::V4(
                SocketAddrV4::new(Ipv4Addr::LOCALHOST, v4.port()),
            )),
            std::net::SocketAddr::V6(v6) => TransportAddr::Ip(std::net::SocketAddr::V6(
                SocketAddrV6::new(Ipv6Addr::LOCALHOST, v6.port(), 0, 0),
            )),
        })
        .collect()
}

pub struct TestNode {
    pub endpoint_id: EndpointId,
    pub ip: Ipv6Addr,
    pub registry: Arc<Registry>,
    pub from_network_rx: mpsc::Receiver<Packet>,
    pub to_network_tx: mpsc::Sender<OutboundPacket>,
    pub lookup: MemoryLookup,
    pub addrs: Vec<TransportAddr>,
    pub dns: Arc<Networks>,
    pub access: Arc<AccessControl>,
    pub tracker: Arc<ConnectionTracker>,
    pub mtu: u16,
    pub connections: watch::Receiver<ConnectionStats>,
    _dir: tempfile::TempDir,
    _shutdown: CancellationToken,
    _handle: tokio::task::JoinHandle<()>,
}

impl Drop for TestNode {
    fn drop(&mut self) {
        // Let `run_with_shutdown` abort its child tasks and release the
        // endpoint instead of detaching them.
        self._shutdown.cancel();
    }
}

impl TestNode {
    pub fn add_peer(&self, peer: &TestNode) {
        self.lookup.set_endpoint_info(EndpointInfo::from_parts(
            peer.endpoint_id,
            EndpointData::from_iter(peer.addrs.clone()),
        ));
    }

    pub fn replace_firewall(&self, firewall: Vec<FirewallRule>) {
        self.access.set_firewall(firewall);
        self.dns.notify_network_change();
    }

    pub async fn send(&self, dest: EndpointId, packet: &[u8], outbound_tuple: Option<FiveTuple>) {
        self.to_network_tx
            .send(OutboundPacket::new(
                dest,
                Packet::new(packet.to_vec()),
                outbound_tuple,
            ))
            .await
            .expect("send to protocol failed");
    }

    pub async fn expect_packet(&mut self, expected: &[u8]) {
        let packet = timeout(PACKET_TIMEOUT, self.from_network_rx.recv())
            .await
            .expect("packet receive timed out")
            .expect("packet receive channel closed");
        assert_eq!(packet.as_bytes(), expected, "unexpected packet contents");
    }

    pub async fn expect_no_packet(&mut self) {
        let result = timeout(Duration::from_secs(2), self.from_network_rx.recv()).await;
        assert!(result.is_err(), "expected no packet, but one was received");
    }

    /// A TUN-like outbound interface around this node's protocol channel.
    /// Inbound writes go to an unused channel; callers that need return
    /// traffic use the node's own `from_network_rx`.
    pub fn outbound_tun(&self) -> TunBridge {
        let (dummy_tx, dummy_rx) = mpsc::channel(1);
        drop(dummy_tx);
        TunBridge::new(
            self.registry.clone(),
            TunLink {
                ipv6: self.ip,
                mtu: self.mtu,
            },
            TunChannels {
                outbound: self.to_network_tx.clone(),
                inbound: dummy_rx,
            },
            self.tracker.clone(),
        )
    }
}

pub async fn build_node(
    secret: SecretKey,
    bundle: &TestBundle,
    firewall: Vec<FirewallRule>,
    routed_networks: NetworkSelection,
) -> TestNode {
    build_node_with_options(
        secret,
        bundle,
        firewall,
        routed_networks,
        NodeOptions::default(),
    )
    .await
}

pub async fn build_node_with_mtu(
    secret: SecretKey,
    bundle: &TestBundle,
    firewall: Vec<FirewallRule>,
    routed_networks: NetworkSelection,
    mtu: u16,
) -> TestNode {
    let options = NodeOptions {
        mtu,
        ..Default::default()
    };
    build_node_with_options(secret, bundle, firewall, routed_networks, options).await
}

pub async fn build_node_with_transport(
    secret: SecretKey,
    bundle: &TestBundle,
    firewall: Vec<FirewallRule>,
    routed_networks: NetworkSelection,
    mtu: u16,
    transport: QuicTransportConfig,
) -> TestNode {
    build_node_with_options(
        secret,
        bundle,
        firewall,
        routed_networks,
        NodeOptions {
            mtu,
            transport: Some(transport),
            ..Default::default()
        },
    )
    .await
}

pub struct NodeOptions {
    pub mtu: u16,
    pub transport: Option<QuicTransportConfig>,
    pub close_idle_after: Option<Duration>,
}

impl Default for NodeOptions {
    fn default() -> Self {
        Self {
            mtu: DEFAULT_TUN_MTU,
            transport: None,
            close_idle_after: None,
        }
    }
}

pub async fn build_node_with_options(
    secret: SecretKey,
    bundle: &TestBundle,
    firewall: Vec<FirewallRule>,
    routed_networks: NetworkSelection,
    options: NodeOptions,
) -> TestNode {
    let NodeOptions {
        mtu,
        transport,
        close_idle_after,
    } = options;
    let dir = tempfile::TempDir::new().unwrap();
    let dns = Networks::load(dir.path()).unwrap();
    dns.import_bundle(&bundle.servers, Some(&bundle.clients), None, None)
        .await
        .unwrap();

    let access = Arc::new(AccessControl::new(firewall, routed_networks));
    let reachable = access.is_reachable();
    let endpoint_id = secret.public();
    let ip = Registry::derive_ip(endpoint_id);
    let (endpoint, lookup) = build_endpoint(secret.clone(), reachable, transport).await;
    let addrs = peer_addrs(&endpoint);

    let registry = Arc::new(Registry::new());
    registry.set_self_endpoint(endpoint_id);

    let (to_network_tx, to_network_rx) = mpsc::channel(8192);
    let (from_network_tx, from_network_rx) = mpsc::channel(8192);
    let tracker = Arc::new(ConnectionTracker::new());

    let protocol = VpnProtocol::new(ProtocolConfig {
        endpoint: Arc::new(endpoint),
        packets: PacketPath {
            registry: registry.clone(),
            from_network_tx,
            connection_tracker: tracker.clone(),
            mtu,
        },
        to_network_rx,
        relay_pool: iroh_utils::RelayPool::new(iroh_utils::RelayPoolOptions {
            identity: iroh_utils::NodeIdentity::new(secret.clone()),
            reachable: false,
            targets: None,
            hold: None,
        }),
        data_over_relay: Arc::new(DataOverRelayPolicy::new()),
        dns_upstreams: Arc::new(autachi_vpn::dns::DnsUpstreams::new()),
        mdns: None,
        networks: dns.clone(),
        access: access.clone(),
        close_idle_after,
    });
    let connections = protocol.stats_receiver();
    let shutdown = CancellationToken::new();
    let protocol_shutdown = shutdown.clone();
    let handle = tokio::spawn(async move {
        if let Err(e) = protocol.run_with_shutdown(protocol_shutdown).await {
            tracing::error!("protocol exited with error: {e}");
        }
    });

    TestNode {
        endpoint_id,
        ip,
        registry,
        from_network_rx,
        to_network_tx,
        lookup,
        addrs,
        dns,
        access,
        tracker,
        mtu,
        connections,
        _dir: dir,
        _shutdown: shutdown,
        _handle: handle,
    }
}

pub async fn run_tcp_handshake(initiator: &mut TestNode, responder: &mut TestNode) {
    let initiator_port = 40000;
    let syn = make_tcp_packet(
        initiator.ip,
        responder.ip,
        initiator_port,
        EXPOSED_PORT,
        TCP_SYN,
    );
    initiator
        .send(
            responder.endpoint_id,
            &syn,
            Some(FiveTuple {
                protocol: 6,
                src_ip: initiator.ip,
                src_port: initiator_port,
                dst_ip: responder.ip,
                dst_port: EXPOSED_PORT,
            }),
        )
        .await;
    responder.expect_packet(&syn).await;

    let syn_ack = make_tcp_packet(
        responder.ip,
        initiator.ip,
        EXPOSED_PORT,
        initiator_port,
        TCP_SYN_ACK,
    );
    responder
        .send(
            initiator.endpoint_id,
            &syn_ack,
            Some(FiveTuple {
                protocol: 6,
                src_ip: responder.ip,
                src_port: EXPOSED_PORT,
                dst_ip: initiator.ip,
                dst_port: initiator_port,
            }),
        )
        .await;
    initiator.expect_packet(&syn_ack).await;

    let ack = make_tcp_packet(
        initiator.ip,
        responder.ip,
        initiator_port,
        EXPOSED_PORT,
        TCP_ACK,
    );
    initiator
        .send(
            responder.endpoint_id,
            &ack,
            Some(FiveTuple {
                protocol: 6,
                src_ip: initiator.ip,
                src_port: initiator_port,
                dst_ip: responder.ip,
                dst_port: EXPOSED_PORT,
            }),
        )
        .await;
    responder.expect_packet(&ack).await;
}
