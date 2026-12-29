//! End-to-end packet-path throughput over loopback QUIC, without a TUN device.
//!
//! The sender's `route` is the same call the TUN loop makes
//! after `device.recv`; the receiver's `from_network_rx` is the same channel
//! the TUN loop drains into `device.send`. Only the real TUN syscalls are
//! excluded.
//!
//! This is the loss-free sustained-throughput variant: every packet in a batch
//! must arrive. See `offered_load` for peak goodput and loss curves.

#[path = "../tests/common/mod.rs"]
mod common;

use autachi_vpn::DEFAULT_TUN_MTU;
use autachi_vpn::access::NetworkSelection;
use autachi_vpn::tun::TunBridge;
use common::{
    EXPOSED_PORT, TestNode, build_node, build_node_with_transport, firewall, make_bundle,
    make_udp_packet, make_udp_packet_sized,
};
use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use iroh::SecretKey;
use iroh::endpoint::QuicTransportConfig;
use std::hint::black_box;
use std::time::Duration;
use tokio::runtime::{Builder, Runtime};
use tokio::sync::mpsc;

/// Packets per measured batch. Keeps each Criterion iteration long enough to
/// amortise `block_on`.
const BATCH: usize = 1_024;
/// Default maximum unacknowledged packets in flight. QUIC DATAGRAM is
/// unreliable; larger bursts can lose packets and invalidate the batch.
const DEFAULT_WINDOW: usize = 32;

fn setup(transport: Option<QuicTransportConfig>) -> (Runtime, TestNode, TestNode, TunBridge) {
    let runtime = Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();

    let (sender, receiver) = runtime.block_on(async {
        let a_key = SecretKey::generate();
        let b_key = SecretKey::generate();
        let a_id = a_key.public();
        let b_id = b_key.public();
        let bundle = make_bundle(false, &[a_id, b_id], &[a_id]).await;

        let receiver = match &transport {
            Some(transport) => {
                build_node_with_transport(
                    a_key,
                    &bundle,
                    firewall(EXPOSED_PORT, bundle.root),
                    NetworkSelection::default(),
                    DEFAULT_TUN_MTU,
                    transport.clone(),
                )
                .await
            }
            None => {
                build_node(
                    a_key,
                    &bundle,
                    firewall(EXPOSED_PORT, bundle.root),
                    NetworkSelection::default(),
                )
                .await
            }
        };
        let sender = match &transport {
            Some(transport) => {
                build_node_with_transport(
                    b_key,
                    &bundle,
                    Vec::new(),
                    NetworkSelection::default(),
                    DEFAULT_TUN_MTU,
                    transport.clone(),
                )
                .await
            }
            None => build_node(b_key, &bundle, Vec::new(), NetworkSelection::default()).await,
        };
        let mut receiver = receiver;
        sender.add_peer(&receiver);
        receiver.add_peer(&sender);
        sender.registry.register_endpoint(receiver.endpoint_id);
        receiver.registry.register_endpoint(sender.endpoint_id);

        // Establish the connection and complete the MTU exchange before
        // measuring.
        let tun = sender.outbound_tun();
        let packet = make_udp_packet(sender.ip, receiver.ip, 40000, EXPOSED_PORT);
        tun.route(&packet).await.unwrap();
        receiver.expect_packet(&packet).await;

        (sender, receiver)
    });

    let tun = sender.outbound_tun();
    (runtime, sender, receiver, tun)
}

fn bench_variant(
    c: &mut Criterion,
    name: &str,
    window: usize,
    transport: Option<QuicTransportConfig>,
) {
    let (runtime, sender, mut receiver, tun) = setup(transport);
    let sender_ip = sender.ip;
    let receiver_ip = receiver.ip;

    let mut group = c.benchmark_group(name);
    group.sample_size(20);
    group.warm_up_time(Duration::from_secs(1));
    group.measurement_time(Duration::from_secs(5));

    for size in [128usize, 512, 1000, 1360] {
        let packet = make_udp_packet_sized(sender_ip, receiver_ip, 40000, EXPOSED_PORT, size);
        group.throughput(Throughput::Bytes((BATCH * size) as u64));
        group.bench_with_input(BenchmarkId::from_parameter(size), &packet, |b, packet| {
            b.iter(|| {
                runtime.block_on(async {
                    let (release_tx, mut release_rx) = mpsc::channel(window);
                    for _ in 0..window {
                        release_tx.send(()).await.expect("window channel closed");
                    }
                    let producer = async {
                        for _ in 0..BATCH {
                            release_rx.recv().await.expect("window channel closed");
                            tun.route(black_box(packet.as_slice())).await.unwrap();
                        }
                    };
                    let consumer = async {
                        for _ in 0..BATCH {
                            receiver
                                .from_network_rx
                                .recv()
                                .await
                                .expect("packet receive channel closed");
                            release_tx.send(()).await.expect("window channel closed");
                        }
                    };
                    tokio::time::timeout(Duration::from_secs(10), async {
                        tokio::join!(producer, consumer);
                    })
                    .await
                    .expect("packet lost or protocol stalled");
                });
            });
        });
    }

    group.finish();
}

fn packet_path(c: &mut Criterion) {
    bench_variant(c, "packet_path/default", DEFAULT_WINDOW, None);

    // Tuned buffers let the receiver absorb a larger burst. This is a
    // deliberate non-default configuration; compare it with the default
    // variant above.
    let transport = QuicTransportConfig::builder()
        .datagram_receive_buffer_size(Some(8 * 1024 * 1024))
        .datagram_send_buffer_size(8 * 1024 * 1024)
        .build();
    bench_variant(c, "packet_path/buffered", 40, Some(transport));
}

criterion_group!(benches, packet_path);
criterion_main!(benches);
