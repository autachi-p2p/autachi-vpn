//! CPU-only benchmark for the outbound TUN-to-protocol path.
//!
//! Runs `TunBridge::route` with a draining channel and no
//! QUIC connection. The measured work is IPv6 parsing, destination lookup,
//! conntrack metadata extraction, the packet copy, and the channel send. The
//! per-peer sender, connection lookup, fragmentation, and `send_datagram_wait`
//! are not included; those are covered end-to-end by `packet_path`.
//!
//! Run with:
//!
//! ```text
//! cargo bench -p autachi-vpn --bench sender_cpu
//! ```

#[path = "../tests/common/mod.rs"]
mod common;

use autachi_vpn::DEFAULT_TUN_MTU;
use autachi_vpn::firewall::ConnectionTracker;
use autachi_vpn::mapping::Registry;
use autachi_vpn::packet::Packet;
use autachi_vpn::tun::{TunBridge, TunChannels, TunLink};
use bytes::Bytes;
use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use iroh::SecretKey;
use std::hint::black_box;
use std::net::Ipv6Addr;
use std::sync::Arc;
use tokio::runtime::{Builder, Runtime};
use tokio::sync::mpsc;

const BATCH: usize = 1_000;
const LOCAL: Ipv6Addr = Ipv6Addr::new(0x0200, 0, 0, 0, 0, 0, 0, 1);

fn setup(runtime: &Runtime) -> (TunBridge, Ipv6Addr) {
    let registry = Arc::new(Registry::new());
    let peer = SecretKey::from_bytes(&[9; 32]).public();
    let peer_ip = registry.register_endpoint(peer);

    let (to_network_tx, mut outbound_rx) = mpsc::channel(8_192);
    runtime.spawn(async move { while outbound_rx.recv().await.is_some() {} });
    let tun = TunBridge::new(
        registry,
        TunLink {
            ipv6: LOCAL,
            mtu: DEFAULT_TUN_MTU,
        },
        TunChannels {
            outbound: to_network_tx,
            inbound: mpsc::channel(1).1,
        },
        Arc::new(ConnectionTracker::new()),
    );
    (tun, peer_ip)
}

fn sender_cpu(c: &mut Criterion) {
    let runtime = Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let (tun, peer_ip) = setup(&runtime);

    let mut group = c.benchmark_group("sender_cpu");
    for size in [60usize, 512, 1360] {
        let packet = Bytes::from(common::make_tcp_packet_sized(
            LOCAL, peer_ip, 40_000, 443, size,
        ));
        group.throughput(Throughput::Bytes((BATCH * size) as u64));
        group.bench_function(format!("tun_copy/{size}"), |b| {
            b.iter(|| {
                runtime.block_on(async {
                    for _ in 0..BATCH {
                        tun.route(black_box(packet.as_ref())).await.unwrap();
                    }
                });
            });
        });
        group.bench_function(format!("owned/{size}"), |b| {
            b.iter(|| {
                runtime.block_on(async {
                    for _ in 0..BATCH {
                        tun.route_packet(Packet::from_bytes(black_box(packet.clone())))
                            .await
                            .unwrap();
                    }
                });
            });
        });
    }
    group.finish();
}

criterion_group!(benches, sender_cpu);
criterion_main!(benches);
