# Packet path performance: analysis and optimization plan

Status: analysis and proposal. The remaining performance items are not
implemented.

Scope: the Autachi VPN data plane (`autachi-vpn/src/tun.rs`, `protocol.rs`, `firewall.rs`,
`mapping.rs`, `node.rs`) on desktop and mobile, with iroh 1.5 / noq 1.5 as the
transport. The goal is to move from the current one-packet-at-a-time pipeline to
a batched, allocation-light path whose backpressure and queueing behavior are
under our control.

Autachi VPN is still in development and has no deployed production peers, so wire
changes do not need a compatibility path: bump the data ALPN and require both
ends to run the new build. This document assumes that.

Sources:

- Rayfish's `src/forward.rs`, `src/forward/fq_codel.rs`,
  `src/forward/fragment.rs`, `src/tun/` and `src/transport/congestion.rs`.
- [What we learned building a VPN on QUIC](https://rayfish.xyz/blog/07-vpn-over-quic)
  (Rayfish, 2026-11-23).
- [Pushing WireGuard on macOS to 5+ Gbit/s](https://www.firezone.dev/blog/apple-client-performance)
  (Firezone, 2026-11-19).

## TL;DR

**Measured on the arm64 test pair (§2.6):** library bugs, not Autachi VPN's own
packet path, capped throughput at ~220 Mbit/s with heavy loss: iroh silently
dropped transmits that netwatch refused because of tokio's cooperative budget,
noq held its connection lock across every `sendmsg`, the iroh-utils relay
transport disabled QUIC GSO for all paths, and noq's `send_buffer_space()`
overstated free space so batched sends silently dropped queued datagrams.
With those fixed, a pipelined noq send path, a larger datagram receive buffer
and GSO on by default, TCP over the tunnel reaches 810-900 Mbit/s (2.5 GbE
link). A CoDel-managed per-peer queue then cut inner TCP retransmits from
~1000 to ~2-25 per 10 s and ping under load from 13-19 to 10-14 ms. Other
outer congestion controllers (loss-tolerant, BBR3) were tried and rejected.
The next limit is the kernel transmit path of the single per-connection sender
task (§4.7).

Open work, in priority order (details in §4, order in §5):

1. **Cache connection state in the per-peer sender and move lazy dialing off
   the central send loop** (§4.2).
2. **Optional flow queueing (FQ-CoDel) and a global queue budget** (§4.3).
   Without flow queueing a bulk transfer still makes an SSH keystroke wait
   behind its (now short) standing queue. Rayfish's FQ-CoDel cut a 73 MB
   burst from 2.5-3.8 s to 0.7-1.2 s and more than doubled a small flow during
   a UDP flood, at the cost of 13-33% peak throughput.
3. **Release profile (LTO) and per-stage metrics** (§4.6).
4. **Remaining TUN-side work on Apple platforms:** TCP coalescing on macOS TUN
   writes (§4.1) and the per-packet socketpair syscalls in the iOS bridge
   (§4.5). TUN I/O is batched on every platform (§2.3).
5. **Restore macOS UDP backpressure / Apple fast datapath** if we are willing
   to carry a small iroh/noq patch (§4.4). This is the one optimization that
   cannot be done entirely inside Autachi VPN today; iroh 1.5 does not expose the
   socket hook needed to enable noq-udp's `fast-apple-datapath` runtime path,
   and noq uses an unconnected UDP socket whose XNU sends never report queue
   pressure.

## 1. What the reference implementations changed

### 1.1 Rayfish

Rayfish's data plane is closest to Autachi VPN's (QUIC datagrams carrying IP, one
connection per peer identity) and its post is a direct list of what it took to
make QUIC competitive with Tailscale on a fast link. The numbers below are from
two Linux cloud VMs with two dedicated vCPUs each, direct paths, and `iperf3`;
the loss tests use a 100 Mbit/s link with 20 ms one-way delay. They are not
macOS numbers.

| Change | Problem | Published effect |
|---|---|---|
| Datagrams, not streams | A second retransmission loop under TCP and head-of-line blocking | Autachi VPN already does this; no action |
| Loss-tolerant congestion controller | Outer Cubic and inner TCP both back off for one lost packet | 0.1% loss: 9.0→12.2 Mbit/s; 1%: 2.3→3.0; p99 67→42 ms. No change at 0% loss |
| Batching on both sides of the daemon | One syscall / wake / lock per packet | 375→1,411 Mbit/s from batching alone (1,551 with LTO and fewer ACKs); 5.9→1.9 CPU cores per Gbit/s (1.7 with the rest); 95% of Tailscale |
| FQ-CoDel send queue | A fixed queue is always too deep or too shallow | 73 MB burst: 2.5-3.8 s→0.7-1.2 s; small flow during flood: 0.35→0.54 Mbit/s; peak throughput -13% (shipped) / -33% (benchmark build) |

Rayfish also had to add a fragmentation layer below IP because a QUIC DATAGRAM
cannot be fragmented by QUIC and a 1280-byte IPv6 packet does not fit every
path. Its framing is documented in `src/forward/fragment.rs`; the important
parameters are: at most 16 fragments per packet, 64 incomplete packets per
peer, a 5 s reassembly timeout, no retransmission of lost fragments, and an
8 MiB process-wide reassembly budget.

Three details from the Rayfish measurements matter for planning:

- Either offload alone gave less than half the speedup of both. Interface
  offload alone raised p99 from 3.2 ms to 20.1 ms because the daemon drained
  TUN faster than it could write datagrams one syscall at a time. Batching must
  be end-to-end, not just on the receive side.
- Batching barely mattered at 100 Mbit/s shaped throughput (88.2 vs 88.5
  Mbit/s) but cut CPU from 1.31 to 0.44 cores. On fast links it is throughput;
  on ordinary links it is battery and headroom.
- Rayfish's batching existed only in a benchmark build. Interface batching had
  been disabled as a precaution while chasing a connection stall, and socket
  offload was blocked by a Linux GSO bug on NICs without checksum offload
  (iroh#4555). iroh 1.5 / noq 1.5 already exposes the batch APIs and enables
  segmentation offload by default, so this should be less of a blocker for us;
  verify against our exact dependency versions and NICs.

### 1.2 Firezone on macOS

Firezone's post is about a WireGuard userspace tunnel, but it is the best
available explanation of why macOS needs a different I/O strategy. Its
step-by-step throughput on a pair of M1 Macs over Thunderbolt:

| Step | Upload / download (Gbit/s) |
|---|---|
| Baseline (one packet per syscall, unconnected UDP) | 1.16 / 1.16 |
| + connected UDP sockets and `ENOBUFS` backpressure | 1.73 / 1.81 |
| + UDP batching (`sendmsg_x` / `recvmsg_x`) | 2.63 / 2.60 |
| + TUN batching (`sendmsg_x` / `recvmsg_x`) | 4.95 / 5.07 |
| + 8 MiB TUN receive buffer | 5.18 / 5.50 |
| + TCP coalescing on TUN writes | 5.87 / 5.76 |

The XNU findings that matter:

- **Unconnected UDP sockets have no working send buffer.** XNU allocates one,
  but packets go straight to the interface transmit queue and the buffer's fill
  level stays zero. A non-blocking `sendmsg` therefore succeeds even when the
  interface queue is full; the packet is dropped later, invisibly. `SO_SNDBUF`
  only caps the maximum datagram size on this path.
- **Connected UDP sockets behave differently.** Once the interface transmit
  queue is full, sends fail with `ENOBUFS` instead of `EWOULDBLOCK`. Registering
  for write-readiness after `ENOBUFS` does wake when there is room again, so it
  can be used for backpressure with special handling.
- **`sendmsg_x` / `recvmsg_x` batch TUN and socket I/O.** They are private but
  present and usable; `sendmsg_x` with connected sockets also has a kernel fast
  path that does socket setup once per batch.
- **TUN write slots are larger than the MTU.** XNU stores each utun packet in a
  fixed-size slot (about 4096 bytes on the tested Macs), so up to three
  MTU-sized TCP segments can be coalesced before writing to the TUN. Only TCP
  can be merged; UDP is message-based and must stay separate.

The direct lesson for Autachi VPN: on macOS, TUN batching is under our control and
is the largest single step. UDP batching and backpressure depend on the QUIC
stack's socket layer, which iroh/noq owns.

### 1.3 What transfers to Autachi VPN

| Mechanism | Autachi VPN today | Applicability |
|---|---|---|
| QUIC datagrams | Already used | No change |
| Fragmentation below IP | Implemented lazily; whole packets unchanged | Done; see `fragment.rs` |
| Loss-tolerant controller | Tried and removed (§2.6) | Not needed once drops were fixed |
| TUN read/write batching | Linux GSO/GRO, macOS/iOS `recvmsg_x`/`sendmsg_x`, Windows Wintun ring | Done (§2.3) |
| QUIC datagram batching | Implemented | Done |
| FQ-CoDel | CoDel per peer, no flow queueing | FQ applicable as opt-in (§4.3) |
| Rate-limited hot-path logging | DNS and send path; other `warn!` sites unaudited | Applicable |
| macOS `sendmsg_x`/`recvmsg_x` TUN | Implemented (`tun_apple.rs`) | Done |
| Connected UDP + `ENOBUFS` | Not possible with current noq | Requires iroh/noq change |
| UDP `sendmsg_x` fast path | Compiled in but runtime-disabled | Requires iroh socket hook |
| TCP coalescing on TUN writes | Linux via tun-rs GRO; macOS missing | Optional, macOS (§4.1) |

## 2. Autachi VPN today

### 2.1 Data flow

```
OS -> TunReader::read_batch (up to 64 packets, one copy each) -> handle_packet
    -> parse IPv6 headers, registry lookup
    -> to_network_tx (bounded, 8192; one send per packet)
    -> send_loop -> peer_tx (bounded CoDel queue, one per peer)
    -> peer_send_loop -> send_batch (up to 32 packets)
    -> QUIC connection lookup -> whole packet or fragment datagrams

QUIC datagram_reader (read_many_datagrams, up to 32)
    -> reassemble Autachi VPN fragments
    -> PacketPath::process_data_packet: source check, firewall/conntrack
    -> from_network_tx (bounded, 8192; one send per packet)
    -> TUN writer task (recv_many, up to 64) -> TunWriter::write
```

The TUN reader and writer are separate tasks sharing the current device. DNS
replies are written from spawned tasks on the same device. The protocol has
one global `send_loop` and one task per peer; every connection has one
`datagram_reader` task.

### 2.2 Outbound per-packet cost

The TUN reader takes up to 64 packets per wakeup (§2.3), then
`route` does, per packet:

1. `firewall::parse_packet`: walks the IPv6 header and extension headers once,
   returning source/destination, effective protocol, ports, and TCP flags.
2. Multicast check on the parsed destination.
3. `Registry::peer_at`: a `DashMap` lookup keyed by `Ipv6Addr`
   (SipHash). A destination outside the overlay uses the precomputed route
   snapshot in `Registry::router_for_dest`.
4. `Packet` from a copied `Bytes`: heap allocation plus copy from the read
   buffer.
5. Bounded channel send.

The global send loop then does `peer_tx.get(&dest)` and clones the sender. On
first contact it also runs `wakeup_check()` and `ensure_public_address()` on the
central loop; the latter can wait up to `ADDRESS_PROBE_TIMEOUT` (1 s) per relay
set, stalling every other outbound packet while one peer is dialed.

The per-peer task drains up to 32 packets, then does, per batch:

1. `in_dial_cooldown`: `SystemTime::now()` and a `DashMap` lookup.
2. `get_or_create_connection`: `connections.get`, `close_reason()`,
   `SystemTime::now()`, a `duration_since`, and an occasional
   `conn.stats().udp_rx.datagrams`.
3. Atomic load of `data_over_relay_allowed`, the peer's receive MTU, and
   `max_datagram_size()`.
4. Per packet: local/peer MTU checks, `ConnectionTracker::track_outbound`, and
   `fragment::encode`. Peer IDs are formatted as z32 only through a lazy
   `Display` wrapper, so log arguments are not allocated on the normal path.
5. One `conn.send_many_datagrams(&batch)` call.
6. One `connections.get_mut(&dest)` and `entry.touch()`, which stores the
   wall-clock time.

`DashMap` uses the default `RandomState` (SipHash 1-3) for all of these maps,
including the 40-byte flow key.

### 2.3 Inbound per-packet cost

`datagram_reader` reads batches of up to 32 datagrams with
`read_many_datagrams`, then:

1. Before the loop: cache the peer's derived IPv6 address and access decision;
   re-evaluate on network-change notifications. Outbound-initiated
   connections pass their existing relay gate in; only accepted connections
   create a `ConnectionEntry` on the first datagram.
2. Once per batch: `connections.contains_key(&peer_id)` and
   `connections.get_mut(&peer_id)` plus `entry.touch()`, and one atomic load
   of the relay policy.
3. Per datagram, `FragmentReassembler::accept`: whole IP packets pass through
   unchanged; a fragment is copied into a bounded per-connection assembly and
   returned only when complete.
4. Per packet, `process_data_packet`:
   - MTU check, then one `firewall::parse_packet`.
   - `verify_source_address`: compares the parsed source against the cached
     derived address; a routed source is checked against the precomputed
     route snapshot.
   - `check_firewall` uses the parsed fields:
     - the router path uses the parsed destination and the cached access;
     - a later IPv6 fragment is admitted only by a live first-fragment verdict;
     - TCP close flags come from `PacketInfo::tcp_flags`;
     - `is_inbound_allowed`: one `DashMap` `get_mut` for the reverse
       (outbound-keyed) tuple; the matching entry is refreshed in the same
       guard. An untracked flow checks the cached `PeerAccess::ports` without
       cloning it.
   - `from_network_tx.send(Packet::from_bytes(packet))`: ownership transfer,
     no copy.

At connection start, both sides exchange their TUN receive MTU over one
unidirectional stream each. Outbound dials wait for the exchange; accepted
connections start the datagram reader only after it succeeds. The exchange is
mandatory: a missing or malformed MTU fails the dial or closes the connection;
there is no fallback to an unverified local MTU.

TUN I/O is batched on every desktop platform and on iOS. The reader and writer
are separate tasks, so a slow write never delays reads.

- **Linux:** tun-rs's framed virtio-net GSO/GRO path
  (`DeviceFramedRead`/`DeviceFramedWrite`). It is selected only when the
  device reports `tcp_gso()`, so a kernel that rejected offload falls back to
  plain framing instead of mixing framed and raw packets.
- **macOS and iOS:** `tun_apple.rs` moves up to 64 packets per
  `recvmsg_x`/`sendmsg_x` call. Both syscalls are exported by libSystem but
  not declared in the SDK, so they are resolved with `dlsym`; without them the
  device falls back to tun-rs's per-packet I/O. Each message is two iovecs:
  the 4-byte big-endian utun address family and the packet. The reader and
  writer each register a duplicated fd with tokio, so a batch syscall's
  `EAGAIN` clears readiness correctly. A packet that fills its whole receive
  slot (MTU plus headroom) is treated as truncated and dropped; not every
  socket type reports `MSG_TRUNC` per message. Over the same framing on a
  local datagram socketpair (M-series Mac, 1280-byte packets), batching
  moved 1.4-1.5 M packets/s against 0.46-0.50 M packets/s per packet.
- **Windows:** tun-rs's `try_recv`/`try_send` read and write Wintun's
  shared-memory ring without a syscall per packet. The reader drains the
  ring with `try_recv` (up to 64 per wakeup) and only waits on Wintun's event
  when it is empty, so no further batching is needed.
- **Android:** the VpnService fd is a plain Linux TUN without offload; the
  reader drains up to 64 packets with `try_recv` per wakeup.

### 2.4 Transport configuration

`VpnNode::new` builds:

```rust
QuicTransportConfig::builder()
    .initial_mtu(1200)
    .datagram_send_buffer_size(256 * 1024)
    .datagram_receive_buffer_size(Some(4 * 1024 * 1024))
    .max_idle_timeout(Some(15 s))
    .build();
```

`initial_mtu` is the UDP payload budget the QUIC stack starts from, not the IP
path MTU; this distinction matters when reasoning about whether a TUN packet
fits before PMTUD settles.

Relevant defaults from noq 1.5 that Autachi VPN inherits:

- Congestion controller: Cubic.
- `initial_mtu`: 1200; `min_mtu`: 1200.
- `datagram_send_buffer_size`: 1 MiB. Autachi VPN lowers it to 256 KiB (it used
  to raise it to 5 MiB). The buffer only bridges the time until the
  congestion window opens, so ~2 ms of drain is enough; a deeper buffer is a
  FIFO the per-peer CoDel queue cannot manage. With the fixed send path
  256 KiB and 1 MiB reach the same throughput, and ping under full TCP load
  drops from ~17 ms to ~10 ms. (Before the noq fixes 256 KiB measured slower,
  336 vs 386 Mbit/s, because the sender could not refill it quickly enough.)
  The sender still checks free space before each batch and a full buffer
  never wedges the worker.
- `datagram_receive_buffer_size`: 1.25 MB; Autachi VPN raises it to 4 MiB because
  bursts overflowed the default at ~80k packets/s (§2.6, fix 6).
- `enable_segmentation_offload`: true; Autachi VPN keeps noq's default. (Its
  microbursts were once suspected of causing loss; that was fix 1 in §2.6,
  and with fix 3 GSO nearly doubled throughput.)
- Loss detection: Autachi VPN sets `packet_threshold = 16` and
  `time_threshold = 2.0` (defaults 3 and 1.125). DATAGRAM frames are never
  retransmitted, so loss detection only drives congestion control, and
  tolerating reordering avoids cutting the window when every packet arrives
  (e.g. reordering on Wi-Fi). On the clean LAN they measured equal or slightly
  better than the defaults (TCP reverse 872-893 vs 841-856 Mbit/s).
- `send_fairness`: deprecated and a no-op in noq 1.5; do not bother setting it.
- Peers exchange their TUN receive MTU over a pair of unidirectional streams
  at connection start.
- Below-IP fragmentation for packets above the current QUIC datagram limit.
- QUIC starts at the 1200-byte datagram budget; PMTUD raises it.

The TUN MTU defaults to `tun::DEFAULT_TUN_MTU` (1280, the IPv6 minimum) on
every platform, including tests; the mobile apps size their VPN interface from
`Node::tun_mtu`, so a configured `mtu` reaches the OS interface too.

UDP socket buffers: netwatch requests 7 MiB `SO_RCVBUF`/`SO_SNDBUF`, but
Linux clamps them to `net.core.rmem_max`/`wmem_max`, and Autachi VPN logs a
startup warning when either is below 8 MiB. Raising both to 16 MiB on the test
pair is general hardening, not a measured fix (`UdpRcvbufErrors` stayed 0):

```bash
sudo sysctl -w net.core.rmem_max=16777216 net.core.wmem_max=16777216
```

Persist it in `/etc/sysctl.d/99-autachi-vpn.conf` on both peers.

There is no `[profile.release]` section in the Autachi VPN workspace, so LTO and
codegen-units 1 are not enabled. `tracing` is built with
`release_max_level_info`, which correctly strips `debug!`/`trace!` from release
builds, but `warn!` remains and several warning sites are per-packet.

### 2.5 iOS packet-flow bridge

The iOS provider does not hand Rust a utun descriptor; `PacketFlowBridge.swift`
creates a Unix datagram socketpair and moves packets between the
`NEPacketTunnelFlow` and the fd the core wraps. Each datagram uses utun
framing (4-byte big-endian address family, then the packet), so the core
treats it exactly like the macOS utun device, including the batched
`recvmsg_x`/`sendmsg_x` path. (The bridge used to write bare packets, while
tun-rs strips and adds a 4-byte header on Apple platforms, so every packet
lost the start of its IPv6 header in both directions.)

- flow -> fd: `readPackets` returns a batch; each packet is written with one
  `writev` (header + packet).
- fd -> flow: one blocking `recv`, then non-blocking `recv`s drain up to 64
  queued packets, and one `writePackets` call delivers the batch with the
  family from each header.

The socketpair side still costs one syscall per packet in the bridge (§4.5).

### 2.6 Measured bottlenecks on the 1G arm64 test pair (2026-12)

Test pair: two RK3588 hosts (4×A55 + 4×A76, RTL8125 NICs behind a Linux
bridge) on 1 Gbit/s Ethernet, later directly on 2.5 GbE (direct iperf3: 2353
Mbit/s TCP). iperf3 over the tunnel, Cubic, TUN offload on; QUIC GSO off until
fix 3.

| Build | TCP → | TCP ← | UDP (900 Mbit/s offered unless noted) |
|---|---|---|---|
| Before | ~220 Mbit/s | ~218 Mbit/s | 155 Mbit/s, 82% loss |
| Fixes 1 + 2 below | ~390 Mbit/s | ~380 Mbit/s | ~575 Mbit/s |
| + fix 3 (GSO effective) | 590-740 Mbit/s | 480-756 Mbit/s | 520-784 Mbit/s |
| + fix 4 | 730-740 Mbit/s | ~795 Mbit/s | not measured |
| 2.5 GbE link, same build | 720-750 Mbit/s | 450-760 Mbit/s | ~400 Mbit/s (2.4 Gbit/s offered) |
| + fixes 5 and 6 (2.5 GbE) | 810-837 Mbit/s | 841-873 Mbit/s | 630-710 Mbit/s (2.4 Gbit/s offered) |

Runs vary by about ±40 Mbit/s; the numbers are medians of 3-4 runs.

**1. Silent transmit drops (iroh + netwatch).** noq hands each encrypted
packet to iroh's `Sender::poll_send`. When the transport returns `Pending`,
iroh 1.5 (and 1.6/main) returns `Ready(Ok(()))` and drops the packet, logged
only at trace level (`socket/transports.rs`). netwatch's `UdpSender` returned
`Pending` even when the socket was writable: tokio's
`UdpSocket::poll_send_ready` consumes the task's cooperative budget (~128
operations per task poll), and noq's driver sends up to
`MAX_TRANSMIT_DATAGRAMS` packets per poll plus other socket work. Every packet
past the budget was dropped, noq counted it as sent and then lost, and Cubic
cut its window. In the measurements the dropped-packet count matched noq's
`lost` counter exactly; under UDP overload this produced 82% loss. Fix (local
`../net-tools`, branch `fix/send-coop-budget`): netwatch polls send readiness
inside `tokio::task::unconstrained`, since its callers bound their own work.
After the fix noq reports ~0 lost packets at full load. The iroh drop itself
remains a latent upstream bug: propagating `Pending` would be the proper fix,
but tokio's `poll_send_ready` keeps only the last waker and netwatch's send
waker is a single `AtomicWaker`, so with several connections a wakeup could be
lost. Rayfish's iroh fork has the same drop; with stock noq's 20-datagram limit
it rarely hits the budget.

**2. noq connection lock held across socket sends.** noq's
`ConnectionDriver::poll` held the connection state mutex for the whole poll,
including `sendmsg` for every packet (~17 µs each on the A76 cores). The
per-peer sender needs the same lock for `send_many_datagrams`,
`datagram_send_buffer_space`, `close_reason` and stats, so sender and driver
ran strictly in turn: ~31k packets/s, ~250 Mbit/s even with lost=0. Fix (local
`../noq`, branch `perf/unlocked-transmit`): the driver builds and encrypts up to
`MAX_TRANSMIT_DATAGRAMS` transmits under the lock into a queue of pooled
buffers, releases the lock, then hands them to the socket; a `Pending` socket
keeps the rest queued in order. With the lock free, 256 datagrams per poll
measured better than upstream's 20 (TCP ~390 vs ~340 Mbit/s, UDP ~575 vs ~520).

**3. QUIC GSO silently disabled (iroh-utils).** iroh gives every connection
the minimum `max_transmit_segments` of all transports, and the trait default
for custom transports is 1. The iroh-utils relay-set transport did not override
it, so enabling QUIC GSO changed nothing: noq never batched more than one
packet per `sendmsg`, even on direct UDP paths. Fix (iroh-utils
`transport.rs`): report 10 segments; the relay protocol already carries
`segment_size`. With GSO effective, the per-packet `sendmsg` cost disappears
from the profile, and Cubic + GSO reaches 590-740 Mbit/s TCP. BBR3 is clearly
worse here (TCP 460-590, UDP 260-340 Mbit/s): it underestimates the bandwidth.

**4. Silent datagram drops on a nearly full send buffer (noq).**
`Datagrams::send_buffer_space()` subtracted only the queued payload bytes,
while the actual limit check counts 32 bytes of overhead per queued datagram.
With ~750 datagrams queued in a 1 MiB buffer it overstated the space by ~24 KB,
so Autachi VPN's precheck let a batch through and `send_many_datagrams` (drop
oldest) discarded already-queued datagrams. Inner TCP saw these as losses
(hundreds of fast retransmits and RTOs per 10 s run, with QUIC reporting 0
lost). Fix (local `../noq`, `noq-proto/src/connection/datagrams.rs`, with a
regression test): subtract the full queued memory.

**5. Building and sending alternate on one core (noq).** On 2.5 GbE the tunnel
stayed at ~750 Mbit/s: no core was saturated, but the connection driver
encrypted a batch and then sent it, one after the other, in one task (~0.75
core, ~60% of it in the kernel send path). Fix (local `../noq`): a separate
`SendFlusher` task per connection owns the UDP sender and sends the
transmits the driver queues into a small pipe (two driver batches, 512
segments). The driver keeps encrypting while the flusher is in `sendmsg`.
Ordering is preserved (one FIFO), a full pipe parks the driver until the
flusher frees room, and the flusher sends what is queued after the driver
exits (CONNECTION_CLOSE). A pipe of only one batch did not help: the driver
then waited for the flusher in 87% of its polls.

**6. Receive-side datagram drops (noq default buffer).** noq buffers received
DATAGRAM frames until the application reads them and drops the oldest
silently when its buffer (default 1.25 MB, ~950 datagrams) is full. At
~80k packets/s the receiver's connection driver queued bursts faster than
Autachi VPN's datagram reader got scheduled: ~100 drops per 10 s run, matching
the inner TCP retransmits. Autachi VPN now sets `datagram_receive_buffer_size` to
4 MiB (no drops measured).

**7. Burst losses from the tail-dropping per-peer queue (Autachi VPN).** Once
the flusher limits the rate, the per-peer queue (then 1024 packets, tail
drop) filled in TCP bursts and dropped runs of consecutive packets: ~1000
inner TCP retransmits per 10 s run. The queue now uses CoDel (`codel.rs`,
RFC 8289): packets are stamped on enqueue, and when the sojourn time stays
above the target for a whole interval the sender drops single packets at a
rate rising with `interval/sqrt(count)`, or sets CE on ECN-capable packets.
The RFC's fixed 5 ms/100 ms suits Internet RTTs, but on this 2 ms path the
queue tail-dropped long before 100 ms of standing delay had passed (10 CoDel
drops against ~800 tail drops), so the interval is `4 × RTT` of the selected
outer path, clamped to 20-100 ms and refreshed every second, with target =
interval/10. The hard limit is 2048 packets (~24 ms at 1 Gbit/s); it only
absorbs bursts. Lowering the QUIC datagram send buffer from 1 MiB to 256 KiB
moved most of the remaining queue in front of CoDel (§2.4).

Measured on 2.5 GbE (10 s iperf3, inner TCP retransmits, ping through the
tunnel during the transfer; idle ping 1.9 ms):

| Queue | TCP→ / ← (Mbit/s) | Retransmits →/← | 4 streams → / ← | Ping avg under load |
|---|---|---|---|---|
| Tail drop, 1024 | 819 / 889 | 1200 / 76 | 959 / 1334 | 13-19 ms |
| CoDel 5/100 ms, 2048 | 828-859 / 919-958 | 2-136 / 106-251 | 415-668 / 202-211 | 22-28 ms |
| CoDel 2/20 ms (= adaptive on LAN), 2048 | 818-843 / 872-909 | 2-3 / 2-4 | 13-25 / 20-25 | 15-22 ms |
| Same + 256 KiB QUIC send buffer | 798-827 / 872-896 | 2-5 / 3-4 | 24-25 / 20-25 | 10-14 ms |

1 ms/10 ms behaved like 2 ms/20 ms; 1024 vs 4096 packets made no difference
once CoDel was active. The remaining ~10 ms under load sits behind the
per-peer queue (socket buffers on both hosts), where CoDel cannot see it.

**Remaining limit.** At ~86k packets/s (~850 Mbit/s inner TCP) the flusher is
the bottleneck: the driver finds the pipe full in about half its polls. The
flusher's cost is mostly the kernel: `sendmsg` with
software UDP segmentation (the RTL8125 driver offers no
`tx-udp-segmentation`), forwarding through the bridge (`br_forward`, ~18% of
the process CPU), and an IOMMU map/unmap per segment in the NIC driver.
Candidates are in §4.7. Two costs are fixed by design: the bridge (the hosts
need bridged ports) and the 1280-byte TUN MTU, which costs ~12% to header
overhead (inner TCP can carry at most ~880 Mbit/s per 1 Gbit/s of wire) but
works on all common network types.

**Tried and rejected: other outer congestion controllers.** In a tunnel the
inner TCP already reacts to loss, so an outer controller that also backs off
seemed to charge one loss twice. Two alternatives to Cubic were implemented
as opt-in switches, measured, and removed (they remain in git history):

- A loss-tolerant controller modeled on Rayfish's `LossTolerant` (grow by
  every acked byte up to a 16 MiB ceiling, ignore ordinary loss, halve on ECN
  CE). Without pacing at a measured delivery rate its multi-hundred-KB bursts
  overran the path: 34% real loss and less goodput than Cubic.
- noq's BBR3 (`Bbr3Config`). After fixes 1-3 it was clearly slower than
  Cubic: TCP 460-590 vs 590-740 Mbit/s, UDP 260-340 vs 520-784 Mbit/s on the
  1 Gbit/s link. It underestimates the bandwidth of this path.

The original motivation, ~0.5% declared loss and constant congestion events
under Cubic, was fix 1. With that fixed Cubic sees ~0 loss on the LAN.

**Things that did not help (measured after fixes 1 + 2):** per-batch size 32 vs 256, skipping
the buffer-space precheck, QUIC GSO (only because fix 3 was still missing),
datagram send buffer 512 KiB-5 MiB, datagram receive buffer 1.25 vs 8 MiB. Turning
TUN offload off is clearly worse (TCP 323, UDP 518).

**Profile before fix 3.** With GSO effectively off, the noq connection driver
took ~65-70% of the process CPU, ~42 percentage points of it in per-packet
`sendmsg`; that is what fix 3 removed.

### 2.7 Service priority on macOS

launchd throttles the CPU usage of jobs without a `ProcessType`: the daemon ran
at priority 20, below the 31 of normal processes, and starved while they kept
all cores busy. The service therefore sets `ProcessType` to `Interactive`
(`service.rs`), which has no such limit.

Measured before the change (M1 Max with 10 cores to a Linux host, one TCP
stream sent for 5 s; the direct link did 2.3 Gbit/s in every case it was
tested):

| Other CPU load | Upload through the tunnel |
|---|---|
| none | 550 Mbit/s |
| 8 busy threads | 284-305 Mbit/s |
| 12 busy threads | 0.6-5 Mbit/s |
| 12 busy threads at background priority | 556 Mbit/s |

## 3. Correctness gaps found while analyzing the hot path

These are not purely performance issues, but they must be fixed in the same
area and they change what the fast path must do.

### 3.1 Unbounded per-peer queues (fixed)

`peer_tx` used to be an unbounded `mpsc` per peer. A slow or congested peer, or
a peer whose worker was blocked in `send_datagram_wait`, could accumulate
arbitrary memory. On the 1G test pair it held ~77k packets (about 90 MB) at the
end of a 15 s UDP run; those packets were then delivered after iperf3 had
stopped, which is why the receiver reported 28% loss even though the outer
QUIC connection transmitted everything it accepted. The channel is now bounded
(2048 packets per peer, tail drop with a rate-limited warning) and managed by
CoDel (§2.6, fix 7).

## 4. Optimization opportunities

Only open work is listed here; finished work and its measurements are in §2
(see §2.6 for the measured fixes). Each section lists the problem, the
proposed change, the technical details needed to implement it, and the
expected effect. Effects marked "published" come from Rayfish or Firezone;
"expected" is an estimate for Autachi VPN and must be measured.

### 4.1 TCP coalescing on macOS TUN writes

TUN I/O is batched on all platforms (§2.3); this is the remaining optional
macOS step. XNU accepts packets
larger than the TUN MTU on the write path and stores each in a fixed-size slot
(about 4096 bytes on the tested Macs; query the slot size if the API exposes it
rather than hard-coding it). Within a write batch, consecutive TCP segments
of the same flow with contiguous sequence numbers can be merged up to that slot
size before writing; this requires recomputing the TCP checksum over the merged
payload. It is TCP-only: UDP is message-based and must not be merged. Firezone's
final step gained 5.18→5.87 Gbit/s from this. On Linux, `tun-rs`'s GRO support
does the equivalent for GSO writes.

**Expected effect.** Firezone's final macOS step, 5.18→5.87 Gbit/s. Fewer,
larger packets for the receiving TCP stack; only relevant above several
hundred Mbit/s.

### 4.2 Cache connection state in the per-peer sender

**Problem.** The per-peer sender batches (32 packets per `send_many_datagrams`,
32 per `read_many_datagrams`) but still looks up the pooled connection and its
relay gate in shared maps for every batch, and the central `send_loop` runs
the lazy dial and `ensure_public_address` probe inline, which delays packets
for all peers while one peer is being dialed.

**Change.**

```
PeerSender {
    conn: ConnectionState { conn, data_over_relay_allowed, generation },
    queue: CoDel-managed queue,
    cooldown: Option<Instant>,
    activity: AtomicU64 / wall-clock sample,
}
```

- Cache the `Connection`, the `Arc<AtomicBool>` relay gate, and the last
  activity in the worker's local state. A reconnect swaps them in one place.
- The router (TUN reader) parses the packet, resolves the destination to an
  endpoint, and enqueues into that peer's queue. If the peer is not yet
  connected, enqueue into a small lazy-dial buffer and spawn the dial off the
  packet path; do not block the router or the TUN reader for a dial or an
  `ensure_public_address` probe. On success, flush the buffer; on failure,
  drop it and count it (Rayfish's `LazyDialBuffers` is a good model).
- Check `close_reason()` and the liveness counter once per batch or on a timer,
  not per packet (already the case; keep it when restructuring).

**Expected effect.** Removes the remaining per-batch map lookups and the
head-of-line blocking of all peers during one peer's dial. Small at the
current packet rates; matters with many peers and on mobile CPUs.

### 4.3 Flow queueing (FQ-CoDel) on top of the CoDel queue

**Problem.** The per-peer queue is a single CoDel FIFO (§2.6, fix 7). It keeps
the standing queue short, but all flows to a peer share it: an SSH keystroke
still waits behind a bulk transfer's packets, and a UDP flood takes the
bandwidth of TCP flows. A global byte budget across peers is also missing
(each peer may hold up to 2048 packets). Rayfish's FQ-CoDel cut a 73 MB burst
from 2.5-3.8 s to 0.7-1.2 s and more than doubled a small flow during a UDP
flood, at the cost of 13-33% peak throughput.

**Change.** Port Rayfish's `forward::fq_codel` as an opt-in mode:

- 1024 flow buckets, hashed on the inner 5-tuple plus (in Rayfish) the network
  handle. IPv6 fragments must hash by endpoints only (protocol 44, ports 0), or
  a fragment can be sent before its head; Rayfish's
  `Admission::scheduler_info` does this.
- Byte-deficit round robin, new/old active lists so a flow that just woke from
  idle is served before established bulk flows.
- CoDel per bucket, reusing `codel.rs` and its RTT-derived interval (Rayfish
  uses a fixed 5 ms/100 ms, which reacts too late on LAN paths; §2.6, fix 7).
- A global byte/packet budget (Rayfish uses 1 MiB/10,240 packets per sender and
  an 8 MiB global semaphore) with drop of the fattest queue under overload.
- Size QUIC's own buffer from the measured send rate (Rayfish: ~3 ms, 16 KiB
  floor) instead of the fixed 256 KiB, so the backlog stays in the scheduler.
  Rayfish's `QuicFill` samples the send rate every 10 ms and uses
  `datagram_send_buffer_space()` to decide when to hand more to QUIC.
- The sender must use `send_many_datagrams` (non-blocking) rather than
  `send_datagram_wait`; otherwise the scheduler cannot make progress and the
  CoDel timestamps become meaningless.
- The scheduler needs an `active` gate and must release its budget on standby,
  close, and sender shutdown; Rayfish's `while_active` and `Drop` handling is a
  good model.

**Expected effect.** Published: 73 MB burst 2.5-3.8 s→0.7-1.2 s, small flow
during UDP flood 0.35→0.54 Mbit/s, but peak throughput -13% (shipped) to -33%
(benchmark build) and +19% CPU at 88 Mbit/s. Expected: a large latency and
fairness improvement when our queue is the bottleneck; no benefit when a home
router or Wi-Fi link is the bottleneck. Make it opt-in and keep the plain
CoDel queue available. On mobile, the extra hashing/timestamping work
works against battery; do not enable it there by default.

### 4.4 macOS UDP backpressure and Apple fast datapath

This is the one area where Autachi VPN cannot get the Firezone result purely inside
its own code.

**Problem.** iroh 1.5 uses unconnected UDP sockets (one per address family) for
the endpoint. On XNU, unconnected UDP sends bypass the send buffer and almost
always succeed; the packet is dropped at the interface transmit queue when it is
full. noq's `UdpSenderHelper` treats any send error other than `WouldBlock` as a
successful send (it logs and returns `Ok(())`), so `ENOBUFS`-style pressure is
invisible even if it were reported. `SO_SNDBUF` does not create a queue; it only
limits datagram size. Therefore `send_datagram_wait` can only apply backpressure
at noq's own buffer, not at the kernel/interface.

**Change options.**

1. **Upstream or fork a socket hook in iroh.** The Rayfish iroh fork carries
   PR #4406, a `SocketConfigurator` hook run on every socket the endpoint
   opens. With that hook we can:
   - enable noq-udp's `fast-apple-datapath` runtime path
     (`UdpSocketState::set_apple_fast_path()`), which uses `sendmsg_x` and
     `recvmsg_x` and sets `max_gso_segments` to its batch size; and/or
   - implement connected-socket mode for paths/peers where it makes sense and
     translate `ENOBUFS` into `WouldBlock` so the sender waits for writability
     (Firezone's fix).
   Note that noq-udp's fast path is compiled into iroh 1.5 by default
   (`fast-apple-datapath` feature) but is runtime-disabled; nothing in iroh 1.5
   calls `set_apple_fast_path()`, so the code is currently dormant.
2. **Patch noq-udp only.** Treat `ENOBUFS` as `WouldBlock` and retry after
   writability, and/or use connected sockets per selected path. This is a
   transport-level change and is larger than it sounds: a QUIC endpoint shares
   one socket across peers and paths, so "connected" means multiple sockets and
   a mapping from path to socket.
3. **Mitigate without a fork.** Keep the user-space queue shallow and paced so
   bursts do not overflow the interface queue; this is what FQ-CoDel's dynamic
   fill limit does. It reduces the frequency of invisible drops but does not
   restore the backpressure signal. Do not claim this solves the problem.

**Expected effect.** Published: Firezone 1.16→1.73 Gbit/s from connected
sockets/backpressure and 1.73→2.63 from UDP batching, on macOS. Autachi VPN's TUN
batching (4.1) is independent and should be done regardless; the UDP socket
work is a dependency-level project with upstream maintenance cost.

**Recommendation.** Treat this as a separate spike: prototype on macOS with a
patched iroh/noq, measure, and only then decide whether to carry the patch.
Upstream the socket hook if it works; avoid a permanent fork for one platform.

### 4.5 iOS bridge: socketpair syscalls per packet

The bridge batches `writePackets` and the core batches its socketpair I/O
(§2.5), but the Swift side still makes one socketpair syscall per packet in
each direction.

- Batch the Swift side with `sendmsg_x`/`recvmsg_x` too. `msghdr_x` is not in
  a public header, so this needs a small C shim in the extension target (or a
  Rust FFI helper in `autachi-vpn-mobile` that the bridge calls with the packet
  array).
- Or remove the socketpair: the provider could pass the core the extension's
  own utun fd (found by scanning descriptors for a utun control socket, as
  WireGuard's iOS app does), which already uses the batched path. That
  relies on undocumented behavior and needs an App Store review check.
- Keep the 2 MiB socketpair buffers; they are cheap and absorb bursts.

**Expected effect.** Lower CPU and fewer wakeups on iOS under load. Smaller
than the `writePackets` batching already done, since a socketpair syscall is
cheaper than a NetworkExtension call.

### 4.6 Build profile, logging, and metrics

**Build.**

- Add `[profile.release] lto = "fat"`, `codegen-units = 1`, and
  `strip = "symbols"` (Rayfish's profile). Rayfish measured LTO alone at
  375→407 Mbit/s (8.5%) and 5.9→5.3 cores per Gbit/s. It costs build time but
  no runtime risk.
- Keep `release_max_level_info`; it already removes the per-packet
  `debug!`/`trace!` formatting. The send path's warnings are rate-limited;
  audit the remaining `warn!` sites in the packet path.
- ACK-frequency tuning is low priority. Rayfish's "fewer acknowledgements only"
  build was 375→378 Mbit/s and 5.9→5.7 cores, far below batching; iroh 1.5
  exposes `ack_frequency_config` if we want to try it later.

**Metrics.** The opt-in connection statistics (`install --connection-stats`)
log outer QUIC rates, loss, path state, TUN batch sizes and the per-peer queue
drop/mark counters every 5 s. Still missing are per-stage counters, all
atomics, exposed through the status/FFI surface:

- TUN read/write batches and packets per batch;
- QUIC datagrams sent/received, batches, queue depth per peer, send-buffer
  space;
- drops by reason (oversized, no peer, firewall, conntrack, fragment, queue
  full, send failure, relay policy);
- reassembly pending/evicted/timeout;
- offload active (Linux TUN GSO/GRO, QUIC GSO, macOS batched TUN) as booleans,
  like Rayfish's stats.

Without these, a throughput change is hard to attribute and a regression looks
like "the link is slow". Do not log per packet; update atomics per batch.

### 4.7 Kernel transmit path on the sender

**Problem.** At ~86k packets/s (~850 Mbit/s inner TCP) the noq flusher task is
the bottleneck (§2.6, remaining limit). Its cost is mostly the kernel: software
UDP segmentation (the RTL8125 offers no `tx-udp-segmentation`), bridge
forwarding, and an IOMMU map/unmap per segment.

**Candidates.**

- Host: IOMMU passthrough (`iommu.passthrough=1`) removes the per-segment
  IOMMU mapping. This is a host setting, not an Autachi VPN change.
- noq: several flusher tasks per connection would parallelize the kernel path
  but reorder packets between them; worth measuring with the raised
  reordering thresholds (§2.4).

### 4.8 Inner TCP congestion control (opt-in)

Rayfish exposes a
`tcp-congestion bbr` setting that selects BBR for TCP connections over the mesh
routes. This is not outer packet handling, but it is the largest loss-path lever
for the flows inside the tunnel: in a later local test at 1% loss, switching
only the inner TCP to BBR carried 84.8 Mbit/s where Cubic carried 3.1. Autachi VPN
could offer the same as an opt-in scoped to the TUN routes, with a fallback to
the system setting; never change the host-wide default silently.


### 4.9 Remaining per-packet overhead

Smaller costs that remain after batching. Each is cheap to change and should
be checked with the `receiver_cpu` and `micro` benchmarks.

- **Conntrack takes a write lock per packet in both directions.**
  `track_outbound` (send path) and `is_inbound_allowed` (receive path) both
  call `DashMap::get_mut` on the same outbound-keyed entry, plus
  `Instant::now()`, for every TCP/UDP packet. Both directions of one flow
  therefore serialize on one shard lock. Store the expiry in an atomic
  (coarse milliseconds) and look entries up with `get`; only refresh when the
  expiry moved by more than a second. Inserts and closes keep the write lock.
- **Faster map hashing.** All packet-path maps (`FiveTuple`, `Ipv6Addr`,
  `EndpointId` keys) use SipHash. A seeded `foldhash` keeps flooding
  resistance and is several times cheaper for the 40-byte flow key.
- **One channel operation per packet.** The TUN reader awaits
  `to_network_tx.send` per packet, `send_loop` clones the peer's `Sender` per
  packet, and every datagram reader awaits `from_network_tx.send` per packet.
  Sending a batch (`Vec<Packet>`) per read, or `reserve_many`, cuts these
  semaphore and atomic operations by up to the batch size. §4.2 removes the
  `send_loop` hop entirely.
- **One allocation per outbound packet.** `TunReader` copies each packet into
  a new `Bytes`. Reading into a reusable `BytesMut` slab and handing out
  `split_to(len).freeze()` allocates once per slab instead.
- **Connection map lookups per receive batch.** The datagram reader does
  `contains_key` plus `get_mut` per batch on the shard the sender also locks
  (twice per batch, in `get_or_create_connection` and for `touch`). Share the
  activity timestamp as an atomic between the entry and its reader and
  sender.
- **Per-batch buffers.** `peer_send_loop` and `send_batch` allocate three
  `Vec`s per batch; keep them in the worker and reuse them.
- **ECN marking copies the packet.** `codel::mark_ce` copies an ECT(0/1)
  packet to set CE, exactly when the queue is congested. `Bytes::try_into_mut`
  avoids the copy when the packet is uniquely owned (always the case there).
- **Debug-build logging.** `process_data_packet` logs every packet at debug
  level (duplicating the reader's trace line) and `handle_packet` formats
  peer IDs per packet. Release builds strip both, but debug-build
  measurements are skewed; drop the duplicate and keep per-packet lines at
  trace.

## 5. Suggested implementation order

The work has dependencies; this order keeps the tree shippable.

| Phase | Work | Why |
|---|---|---|
| 1 | Cache connection state; move lazy dialing off the central loop (§4.2) | Removes head-of-line blocking during dials |
| 2 | Optional FQ-CoDel and a global queue budget (§4.3) | Latency/fairness between flows; opt-in until benchmarks justify it |
| 3 | Release profile and per-stage metrics (§4.6) | Cheap; makes later changes measurable |
| 4 | iOS bridge syscalls, macOS TCP coalescing (§4.5, §4.1) | Remaining Apple TUN-side work |
| 5 | macOS UDP socket spike (patched iroh/noq) (§4.4) | High macOS upside, highest dependency/maintenance cost |
| any | Remaining per-packet overhead (§4.9) | Small, independent changes; measure each |

## 6. Benchmark and acceptance plan

Do not rely on the Rayfish/Firezone numbers as Autachi VPN targets; use them to
choose what to implement, then measure on our own hardware.

### Topologies

- Two Linux VMs in one region, 2 dedicated vCPUs, direct path; `iperf3` TCP and
  UDP; 10 s per run, median of 3-6 runs per direction.
- The same pair shaped to 100 Mbit/s with 20 ms one-way delay and a 1000-packet
  queue, with 0%, 0.1%, 1%, and 2% random loss. Disable NIC segmentation and
  checksum offloads on the shaped interface so all tunnels see the same
  per-packet behavior (Rayfish and Firezone both hit accounting quirks here).
- A pair of Apple Silicon Macs over Thunderbolt (or a fast LAN) for the macOS
  batched-TUN and UDP-socket work.
- Android/iOS: throughput, CPU time, wakeups, and battery over a fixed transfer;
  the mobile bridge and batching should show up as CPU/wakeup reductions even
  when the radio is the throughput limit.

### Local packet-path benchmarks

The `packet_path` bench runs real loopback QUIC between two nodes and feeds the
sender through `TunBridge::route` (the same call the TUN loop
makes after `device.recv`); the receiver drains `from_network_rx` instead of
writing to a device. Only the real TUN syscalls are excluded.

`packet_path` runs two variants: `default` with production transport buffers
and a 32-packet window, and `buffered` with 8 MiB datagram send/receive buffers
and a 40-packet window. Both require every packet in a batch to arrive, so they
measure loss-free sustained throughput, not peak goodput. A lost packet fails
the batch instead of silently lowering the packet count.

```bash
cargo bench -p autachi-vpn --bench packet_path
cargo bench -p autachi-vpn --bench packet_path -- --quick
```

`offered_load` does not require delivery. It runs short unpaced bursts and a
paced rate sweep, and reports sent/received packets, goodput, and loss. Each
trial builds a fresh node pair so a backlog from a lossy run cannot contaminate
the next measurement.

```bash
cargo bench -p autachi-vpn --bench offered_load
```

`receiver_cpu` feeds packets directly into `process_data_packet` with no QUIC
connection. It measures IPv6 parsing, source verification, the firewall and
conntrack decision, the packet copy, and the TUN channel send for tracked,
exposed-port, and routed packets at 60, 512, and 1360 bytes.

`sender_cpu` runs `TunBridge::route` with a draining channel
(`tun_copy`) and the owned `handle_packet` path (`owned`). It covers IPv6
parsing, destination lookup, conntrack metadata, the packet copy, and the
channel send; the per-peer sender, fragmentation, and QUIC send are covered by
`packet_path`.

```bash
cargo bench -p autachi-vpn --bench receiver_cpu
cargo bench -p autachi-vpn --bench sender_cpu
cargo bench -p autachi-vpn --bench receiver_cpu -- --quick
```

`micro` isolates the pieces the optimization changes: tracked/untracked
firewall decisions, IPv6 parsing with and without extension headers, route
lookups with one and ten ranges, and endpoint-map lookups with one and 1000
entries.

```bash
cargo bench -p autachi-vpn --bench micro
```

For live outer-QUIC diagnostics, install the service with
`sudo autachi-vpn install --connection-stats` (or start the daemon with
`AUTACHI_VPN_CONNECTION_STATS=1`). The flag adds
`Environment=AUTACHI_VPN_CONNECTION_STATS=1` to the systemd unit, so the lines go
to journald; read them with `journalctl -u autachi-vpn -f | grep 'QUIC stats'`.
Every five seconds it logs each connection's 5-second deltas and current path
state:

- `udp_tx`/`udp_rx`: outer UDP datagrams per second;
- `inner_tx`/`inner_rx`: inner packet frames per second;
- `lost/sent`: outer QUIC loss over the interval;
- `max_datagram` and path `mtu`: the budget available to one datagram;
- `rtt`, `cwnd`, `bw` (controller estimate), congestion events, black-hole
  detections, selected/direct state.

`udp_tx` clearly above `inner_tx` means full-size inner packets are being
fragmented into multiple QUIC datagrams. `inner_tx` well below the offered
rate without corresponding `lost` growth means the sender or receiver is
queue-limited rather than losing on the wire. This is the outer connection;
`ss -tin` only shows the inner TCP flow.

The same mode also makes the TUN tasks log every five seconds:

- `TUN reader: N packets in 5s (...)` on the sending side. If this tracks the
  offered rate while `inner_tx` is lower, the QUIC transmit path is the limit;
  if the reader itself is lower, the kernel/TUN read side is.
- `TUN writer: N packets in 5s (...), queued Q` on the receiving side. A large
  `Q` (the channel holds 8192 packets) means the TUN writer is behind; the
  datagram reader then blocks and noq drops received datagrams. `Q` near zero
  means the writer is keeping up and the limit is earlier in the receive path.

### Metrics

- Throughput per direction (single TCP stream, 4 streams, UDP at a fixed rate).
- Packet rate with small UDP packets (e.g. 64/128/512 bytes), because the
  per-packet overhead matters most there.
- CPU cores per Gbit/s on both machines, and total CPU at a fixed 88 Mbit/s.
- p99 ping under load (idle baseline separately), plus loss.
- Drop counters by reason, queue depth, batch sizes, and whether offload is
  actually active.
- For fairness: 100 Mbit/s shaped link, 150 Mbit/s UDP flood, 1 Mbit/s TCP
  alongside; report both flows and ping loss.

### Acceptance checks

- No packet reordering within a TCP flow after batching or FQ-CoDel.
- Idle CPU and wakeups do not regress; batching should reduce both.
- No unbounded memory growth with one unreachable peer and a UDP sender.

## 7. Appendix: API and constants

### noq 1.5 / iroh 1.5 APIs used by the proposals

- `Connection::read_many_datagrams(&mut [Bytes]) -> Result<usize>`
- `Connection::send_many_datagrams(&[Bytes]) -> Result<usize, SendDatagramError>`
  (queues as many as fit; drops older queued datagrams to make room)
- `Connection::datagram_send_buffer_space() -> usize`
- `Connection::max_datagram_size() -> Option<usize>`
- `Connection::stats().udp_rx.datagrams` for liveness sampling
- `QuicTransportConfigBuilder::congestion_controller_factory`,
  `initial_mtu`, `datagram_send_buffer_size`,
  `enable_segmentation_offload`, `ack_frequency_config`
- `send_fairness` is deprecated and does nothing in noq 1.5; ignore it.

Defaults to be aware of: Cubic controller, 1 MiB datagram send buffer, 1200
initial MTU, segmentation offload enabled, 30 s idle timeout (Autachi VPN overrides
to 15 s).

### `tun-rs` 2.8.x APIs

- `DeviceBuilder::offload(true)` (Linux), `.mtu(...)`, `.multi_queue(true)`.
- `DeviceFramed<BytesCodec, _>` / `DeviceFramedRead` / `DeviceFramedWrite`:
  GSO/GRO-aware read/write, `set_read_buffer_size`.
- `AsyncDevice::recv_multiple` / `send_multiple` (Linux) with `GROTable` and
  `IDEAL_BATCH_SIZE`; Autachi VPN uses the framed wrappers instead.
- `AsyncDevice::recv` / `send` (all platforms; per-packet fallback).
- On macOS/iOS, batched utun access is not exposed by `tun-rs`; use a duplicate
  fd plus `recvmsg_x`/`sendmsg_x` as in Rayfish's `src/tun/apple.rs`.

### Rayfish constants worth copying

- Loss-tolerant controller: initial window 14,720 bytes; max 16 MiB
  (configurable); ECN halves; persistent congestion resets to `2 * MTU`.
- FQ-CoDel: 1024 buckets; quantum 1514; 5 ms target; 100 ms interval; 1 MiB /
  10,240 packets per sender; 256 ingress slots; 64-packet ingress batch;
  32-packet send batch; 3 ms QUIC fill time with a 16 KiB floor; 10 ms rate
  window.
- TUN batching: 64 packets per `sendmsg_x`/`recvmsg_x` call; Linux TUN MTU
  1280; 8 MiB-class receive buffer for bursts.

Rayfish also raises the reliable stream and connection receive windows (8 MiB /
32 MiB) for bulk transfers. Autachi VPN's packet data plane uses datagrams, so this
only matters for network sync or future file streams, not the hot path.

### Firezone XNU notes

- Unconnected UDP: send buffer stays empty, sends succeed, drops happen at the
  interface transmit queue.
- Connected UDP: `ENOBUFS` when the interface queue is full; write-readiness
  wakes when there is room. `SO_SNDBUF` only caps datagram size.
- `sendmsg_x`/`recvmsg_x` work on utun fds and sockets; connected +
  `sendmsg_x` has a per-batch kernel fast path.
- utun receive slots are about 4096 bytes on tested Macs; consecutive TCP
  segments of one flow can be coalesced up to the slot size. UDP cannot be
  coalesced.
