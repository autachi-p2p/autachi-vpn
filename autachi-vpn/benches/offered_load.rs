//! Offered-load / goodput benchmark for the packet path.
//!
//! Unlike `packet_path`, this does not require every datagram to arrive. It
//! reports what was sent, what was received, goodput, and loss for:
//!
//! - short unpaced bursts (maximum offered load), and
//! - paced runs at a fixed packet rate.
//!
//! Each trial builds a fresh pair of nodes so a backlog from a lossy run
//! cannot contaminate the next measurement.
//!
//! Run with:
//!
//! ```text
//! cargo bench -p autachi-vpn --bench offered_load
//! ```

#[path = "../tests/common/mod.rs"]
mod common;

use autachi_vpn::access::NetworkSelection;
use autachi_vpn::packet::Packet;
use autachi_vpn::tun::TunBridge;
use common::{
    EXPOSED_PORT, TestNode, build_node, firewall, make_bundle, make_udp_packet,
    make_udp_packet_sized,
};
use iroh::SecretKey;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;
use tokio::runtime::{Builder, Runtime};
use tokio::sync::mpsc;

const DURATION: Duration = Duration::from_secs(1);
const QUIET: Duration = Duration::from_millis(250);
/// Bound the payload retained by an unpaced burst.
const UNPACED_BUDGET: usize = 32 * 1024 * 1024;

struct Stats {
    sent: u64,
    received: u64,
    sent_secs: f64,
    received_secs: f64,
}

fn setup(runtime: &Runtime) -> (TestNode, TestNode, TunBridge) {
    let (sender, receiver) = runtime.block_on(async {
        let a_key = SecretKey::generate();
        let b_key = SecretKey::generate();
        let a_id = a_key.public();
        let b_id = b_key.public();
        let bundle = make_bundle(false, &[a_id, b_id], &[a_id]).await;

        let mut receiver = build_node(
            a_key,
            &bundle,
            firewall(EXPOSED_PORT, bundle.root),
            NetworkSelection::default(),
        )
        .await;
        let sender = build_node(b_key, &bundle, Vec::new(), NetworkSelection::default()).await;
        sender.add_peer(&receiver);
        receiver.add_peer(&sender);
        sender.registry.register_endpoint(receiver.endpoint_id);
        receiver.registry.register_endpoint(sender.endpoint_id);

        let tun = sender.outbound_tun();
        let packet = make_udp_packet(sender.ip, receiver.ip, 40000, EXPOSED_PORT);
        tun.route(&packet).await.unwrap();
        receiver.expect_packet(&packet).await;

        (sender, receiver)
    });

    let tun = sender.outbound_tun();
    (sender, receiver, tun)
}

async fn trial(
    tun: &TunBridge,
    rx: &mut mpsc::Receiver<Packet>,
    packet: &[u8],
    rate: Option<u64>,
    max_sent: u64,
) -> Stats {
    let start = tokio::time::Instant::now();
    let deadline = start + DURATION;
    let sent_count = Arc::new(AtomicU64::new(0));
    let producer_done = Arc::new(AtomicBool::new(false));

    let producer = {
        let sent_count = sent_count.clone();
        let producer_done = producer_done.clone();
        async move {
            let send_loop = async {
                let mut sent = 0u64;
                match rate {
                    None => {
                        while sent < max_sent && tokio::time::Instant::now() < deadline {
                            tun.route(packet).await.unwrap();
                            sent += 1;
                            sent_count.store(sent, Ordering::Release);
                        }
                    }
                    Some(rate) => {
                        // Pace in ~1 ms batches; per-packet timers are too coarse.
                        let batch = (rate / 1_000).max(1);
                        let interval = Duration::from_secs_f64(batch as f64 / rate as f64);
                        let mut next = start;
                        while sent < max_sent && tokio::time::Instant::now() < deadline {
                            for _ in 0..batch {
                                if sent >= max_sent || tokio::time::Instant::now() >= deadline {
                                    break;
                                }
                                tun.route(packet).await.unwrap();
                                sent += 1;
                                sent_count.store(sent, Ordering::Release);
                            }
                            next += interval;
                            if next >= deadline {
                                break;
                            }
                            tokio::time::sleep_until(next).await;
                        }
                    }
                }
                sent
            };
            let sent = tokio::select! {
                sent = send_loop => sent,
                _ = tokio::time::sleep_until(deadline + Duration::from_secs(2)) => {
                    sent_count.load(Ordering::Acquire)
                }
            };
            sent_count.store(sent, Ordering::Release);
            producer_done.store(true, Ordering::Release);
            (sent, start.elapsed())
        }
    };

    let consumer = {
        let sent_count = sent_count.clone();
        let producer_done = producer_done.clone();
        async move {
            let mut received = 0u64;
            let mut last_received = Duration::ZERO;
            let mut quiet_deadline = None;
            let hard_deadline = start + DURATION + Duration::from_secs(2);

            loop {
                if producer_done.load(Ordering::Acquire) {
                    if received >= sent_count.load(Ordering::Acquire) {
                        break;
                    }
                    quiet_deadline.get_or_insert_with(|| tokio::time::Instant::now() + QUIET);
                }
                let quiet = async {
                    match quiet_deadline {
                        Some(deadline) => tokio::time::sleep_until(deadline).await,
                        None => std::future::pending::<()>().await,
                    }
                };
                tokio::select! {
                    packet = rx.recv() => {
                        if packet.is_none() {
                            break;
                        }
                        received += 1;
                        last_received = start.elapsed();
                        quiet_deadline = None;
                    }
                    _ = quiet => break,
                    _ = tokio::time::sleep_until(hard_deadline) => break,
                }
            }
            (received, last_received)
        }
    };

    let ((sent, sent_elapsed), (received, last_received)) = tokio::join!(producer, consumer);
    let sent_secs = sent_elapsed.as_secs_f64().max(f64::EPSILON);
    let received_secs = last_received.as_secs_f64().max(f64::EPSILON);
    Stats {
        sent,
        received,
        sent_secs,
        received_secs,
    }
}

fn report(label: &str, size: usize, rate: Option<u64>, stats: Stats) {
    let sent_pps = stats.sent as f64 / stats.sent_secs;
    let received_pps = stats.received as f64 / stats.received_secs;
    let goodput = stats.received as f64 * size as f64 / stats.received_secs / (1024.0 * 1024.0);
    let loss = if stats.sent == 0 {
        0.0
    } else {
        100.0 * (stats.sent - stats.received) as f64 / stats.sent as f64
    };
    let rate = rate
        .map(|rate| format!("{rate:>7}"))
        .unwrap_or_else(|| "unpaced".to_string());
    println!(
        "{size:>5} {label:>8} {rate:>8} {:>8} {:>8} {sent_pps:>10.0} {received_pps:>10.0} {goodput:>10.1} {loss:>6.1}%",
        stats.sent, stats.received
    );
}

fn run_unpaced(runtime: &Runtime, size: usize) {
    let (sender, mut receiver, tun) = setup(runtime);
    let packet = make_udp_packet_sized(sender.ip, receiver.ip, 40000, EXPOSED_PORT, size);
    let max_sent = (UNPACED_BUDGET / size).max(1) as u64;
    let stats = runtime.block_on(trial(
        &tun,
        &mut receiver.from_network_rx,
        &packet,
        None,
        max_sent,
    ));
    report("unpaced", size, None, stats);
}

fn run_paced(runtime: &Runtime, size: usize, rate: u64) {
    let (sender, mut receiver, tun) = setup(runtime);
    let packet = make_udp_packet_sized(sender.ip, receiver.ip, 40000, EXPOSED_PORT, size);
    let max_sent = (rate as f64 * DURATION.as_secs_f64()).ceil() as u64;
    let stats = runtime.block_on(trial(
        &tun,
        &mut receiver.from_network_rx,
        &packet,
        Some(rate),
        max_sent,
    ));
    report("paced", size, Some(rate), stats);
}

fn main() {
    let runtime = Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();

    println!(
        "{:>5} {:>8} {:>8} {:>8} {:>8} {:>10} {:>10} {:>10} {:>7}",
        "size", "mode", "rate", "sent", "recv", "sent_pps", "recv_pps", "MiB/s", "loss"
    );

    for size in [128usize, 512, 1000, 1360] {
        run_unpaced(&runtime, size);
    }
    for rate in [
        10_000, 25_000, 50_000, 100_000, 200_000, 400_000, 600_000, 800_000,
    ] {
        run_paced(&runtime, 128, rate);
    }
}
