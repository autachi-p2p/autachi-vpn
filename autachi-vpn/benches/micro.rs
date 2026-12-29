//! Microbenchmarks for the packet-path pieces changed by the conntrack and
//! lookup fast path.

#[path = "../tests/common/mod.rs"]
mod common;

use autachi_vpn::config::parse_port_specs;
use autachi_vpn::firewall::{ConnectionTracker, FiveTuple, extract_five_tuple};
use autachi_vpn::mapping::{Registry, Route};
use autachi_vpn::ports::{Ipv6Range, PortSet};
use criterion::{Criterion, criterion_group, criterion_main};
use iroh::{EndpointId, SecretKey};
use std::hint::black_box;
use std::net::Ipv6Addr;

const LOCAL: Ipv6Addr = Ipv6Addr::new(0x0200, 0, 0, 0, 0, 0, 0, 1);
const REMOTE: Ipv6Addr = Ipv6Addr::new(0x0200, 0, 0, 0, 0, 0, 0, 2);

fn endpoint(seed: u8) -> EndpointId {
    SecretKey::from_bytes(&[seed; 32]).public()
}

fn bench_firewall(c: &mut Criterion) {
    let outbound = FiveTuple {
        protocol: 6,
        src_ip: LOCAL,
        src_port: 40000,
        dst_ip: REMOTE,
        dst_port: 443,
    };
    let inbound = FiveTuple {
        protocol: 6,
        src_ip: REMOTE,
        src_port: 443,
        dst_ip: LOCAL,
        dst_port: 40000,
    };
    let denied_port = FiveTuple {
        protocol: 6,
        src_ip: REMOTE,
        src_port: 443,
        dst_ip: LOCAL,
        dst_port: 80,
    };
    let none = PortSet::none();
    let exposed = parse_port_specs(&["443".into()]).unwrap();

    let tracked = ConnectionTracker::new();
    tracked.track_outbound(&outbound);
    let untracked = ConnectionTracker::new();
    let denied = ConnectionTracker::new();

    let mut group = c.benchmark_group("firewall");
    group.bench_function("tracked_inbound", |b| {
        b.iter(|| black_box(tracked.is_inbound_allowed(black_box(&inbound), black_box(&none))));
    });
    group.bench_function("untracked_exposed_port", |b| {
        b.iter(|| {
            black_box(untracked.is_inbound_allowed(black_box(&inbound), black_box(&exposed)))
        });
    });
    group.bench_function("untracked_denied", |b| {
        b.iter(|| black_box(denied.is_inbound_allowed(black_box(&denied_port), black_box(&none))));
    });
    group.finish();
}

fn bench_parsing(c: &mut Criterion) {
    let plain = common::make_tcp_packet(LOCAL, REMOTE, 40000, 443, common::TCP_SYN);
    let hop_by_hop = common::make_hop_by_hop_tcp_packet(LOCAL, REMOTE, 40000, 443);

    let mut group = c.benchmark_group("parse");
    group.bench_function("five_tuple_plain", |b| {
        b.iter(|| black_box(extract_five_tuple(black_box(&plain))));
    });
    group.bench_function("five_tuple_hop_by_hop", |b| {
        b.iter(|| black_box(extract_five_tuple(black_box(&hop_by_hop))));
    });
    group.finish();
}

fn route_setup(count: u8) -> (Registry, EndpointId, Ipv6Addr) {
    let router = endpoint(7);
    let ranges: Vec<Ipv6Range> = (0..count)
        .map(|index| {
            Ipv6Range::parse(&format!("2001:db8:{index}::/48")).expect("valid route range")
        })
        .collect();
    let hit: Ipv6Addr = format!("2001:db8:{}::1", count / 2)
        .parse()
        .expect("valid address");
    let registry = Registry::new();
    registry.set_routes(vec![Route { router, ranges }]);
    (registry, router, hit)
}

fn bench_routes(c: &mut Criterion) {
    let miss: Ipv6Addr = "2001:db9::1".parse().unwrap();

    let mut group = c.benchmark_group("routes");
    for count in [1u8, 10] {
        let (registry, router, hit) = route_setup(count);
        group.bench_function(format!("router_for_dest/hit/{count}"), |b| {
            b.iter(|| black_box(registry.router_for_dest(black_box(&hit))));
        });
        group.bench_function(format!("router_for_dest/miss/{count}"), |b| {
            b.iter(|| black_box(registry.router_for_dest(black_box(&miss))));
        });
        group.bench_function(format!("is_routed_source/hit/{count}"), |b| {
            b.iter(|| black_box(registry.is_routed_source(black_box(&router), black_box(hit))));
        });
    }
    group.finish();
}

fn endpoint_id(index: u64) -> EndpointId {
    let mut bytes = [0u8; 32];
    bytes[..8].copy_from_slice(&index.to_be_bytes());
    SecretKey::from_bytes(&bytes).public()
}

fn bench_lookups(c: &mut Criterion) {
    for count in [1u64, 1000] {
        let registry = Registry::new();
        let mut hit = None;
        for index in 0..count {
            let endpoint = endpoint_id(index);
            let ip = registry.register_endpoint(endpoint);
            if index == count / 2 {
                hit = Some(ip);
            }
        }
        let hit = hit.expect("lookup target registered");

        let mut group = c.benchmark_group(format!("registry_endpoint_lookup/{count}"));
        group.bench_function("peer_at", |b| {
            b.iter(|| black_box(registry.peer_at(black_box(&hit))));
        });
        group.finish();
    }
}

criterion_group!(
    micro,
    bench_firewall,
    bench_parsing,
    bench_routes,
    bench_lookups
);
criterion_main!(micro);
