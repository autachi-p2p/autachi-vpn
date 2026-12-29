//! CPU-only benchmarks for the inbound packet path.
//!
//! Feeds packets directly into `process_data_packet` with no QUIC connection or
//! loopback I/O. The measured work is IPv6 parsing, source verification, the
//! firewall/conntrack decision, the packet copy, and the TUN channel send.
//!
//! Run with:
//!
//! ```text
//! cargo bench -p autachi-vpn --bench receiver_cpu
//! ```

#[path = "../tests/common/mod.rs"]
mod common;

use autachi_vpn::access::PeerAccess;
use autachi_vpn::config::parse_port_specs;
use autachi_vpn::firewall::{ConnectionTracker, FiveTuple};
use autachi_vpn::mapping::{Registry, Route};
use autachi_vpn::packet::Packet;
use autachi_vpn::ports::{Ipv6Range, PortSet};
use autachi_vpn::protocol::{InboundPeer, PacketPath};
use bytes::Bytes;
use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use iroh::{EndpointId, SecretKey};
use std::hint::black_box;
use std::net::Ipv6Addr;
use std::sync::Arc;
use tokio::runtime::{Builder, Runtime};
use tokio::sync::mpsc;

const BATCH: usize = 1_000;
const MTU: u16 = 1_360;
const LOCAL: Ipv6Addr = Ipv6Addr::new(0x0200, 0, 0, 0, 0, 0, 0, 1);

struct Case {
    runtime: Runtime,
    sender_id: EndpointId,
    peer_ip: Ipv6Addr,
    registry: Arc<Registry>,
    tracker: Arc<ConnectionTracker>,
    peer_access: PeerAccess,
    tx: mpsc::Sender<Packet>,
    packet: Bytes,
}

fn case(size: usize) -> Case {
    let runtime = Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let (tx, mut rx) = mpsc::channel(8_192);
    runtime.spawn(async move { while rx.recv().await.is_some() {} });

    let sender_id = SecretKey::from_bytes(&[9; 32]).public();
    let peer_ip = Registry::derive_ip(sender_id);
    Case {
        runtime,
        sender_id,
        peer_ip,
        registry: Arc::new(Registry::new()),
        tracker: Arc::new(ConnectionTracker::new()),
        peer_access: PeerAccess::default(),
        tx,
        packet: Bytes::from(common::make_tcp_packet_sized(
            peer_ip, LOCAL, 40_000, 443, size,
        )),
    }
}

fn tracked_case(size: usize) -> Case {
    let mut case = case(size);
    let outbound = FiveTuple {
        protocol: 6,
        src_ip: LOCAL,
        src_port: 443,
        dst_ip: case.peer_ip,
        dst_port: 40_000,
    };
    case.tracker.track_outbound(&outbound);
    case.peer_access = PeerAccess {
        authorized: true,
        ports: PortSet::none(),
        can_route: false,
    };
    case
}

fn exposed_port_case(size: usize) -> Case {
    let mut case = case(size);
    case.peer_access = PeerAccess {
        authorized: true,
        ports: parse_port_specs(&["443".into()]).unwrap(),
        can_route: false,
    };
    case
}

fn routed_case(size: usize) -> Case {
    let mut case = case(size);
    let source: Ipv6Addr = "2001:db8::2".parse().unwrap();
    let destination: Ipv6Addr = "2001:db8:1::1".parse().unwrap();
    case.packet = Bytes::from(common::make_tcp_packet_sized(
        source,
        destination,
        40_000,
        443,
        size,
    ));
    case.peer_access = PeerAccess {
        authorized: true,
        ports: PortSet::none(),
        can_route: true,
    };
    let registry = Arc::new(Registry::new());
    registry.set_routes(vec![Route {
        router: case.sender_id,
        ranges: vec![Ipv6Range::parse("2001:db8::/64").unwrap()],
    }]);
    case.registry = registry;
    case
}

fn receiver_cpu(c: &mut Criterion) {
    let mut group = c.benchmark_group("receiver_cpu");

    for size in [60usize, 512, 1360] {
        group.throughput(Throughput::Bytes((BATCH * size) as u64));
        for (name, case) in [
            ("tracked", tracked_case(size)),
            ("exposed_port", exposed_port_case(size)),
            ("routed", routed_case(size)),
        ] {
            let path = PacketPath {
                registry: case.registry.clone(),
                from_network_tx: case.tx.clone(),
                connection_tracker: case.tracker.clone(),
                mtu: MTU,
            };
            let peer = InboundPeer {
                id: case.sender_id,
                ip: case.peer_ip,
                base32: case.sender_id.to_z32(),
                access: Arc::new(case.peer_access.clone()),
            };
            group.bench_function(format!("{name}/{size}"), |b| {
                b.iter(|| {
                    case.runtime.block_on(async {
                        for _ in 0..BATCH {
                            path.benchmark_process_data_packet(
                                black_box(case.packet.clone()),
                                &peer,
                            )
                            .await
                            .unwrap();
                        }
                    });
                });
            });
        }
    }

    group.finish();
}

criterion_group!(benches, receiver_cpu);
criterion_main!(benches);
