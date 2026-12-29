//! Stateful connection tracking firewall.
//!
//! Tracks outbound connections as 5-tuples (protocol, source IP, source port,
//! destination IP, destination port) with protocol-specific timeouts.
//! Inbound packets are allowed if a matching tracked connection exists (not yet
//! expired) or if the destination port is among the exposed ports of any
//! network the sending peer belongs to.
//!
//! IPv6 extension headers are walked before the transport fields are read, so
//! TCP/UDP cannot hide behind them. For a fragmented packet, the first fragment
//! carries the transport header and is checked normally; later fragments are
//! admitted only while that first-fragment verdict is live. Packets that cannot
//! be classified are dropped. Only ICMPv6 is allowed without a port check;
//! other non-TCP/UDP protocols can encapsulate traffic and are denied.
//!
//! # Connection Timeouts
//!
//! - **TCP**: 2-hour idle timeout (refreshed by both inbound and outbound
//!   traffic).  Connections are removed immediately when FIN or RST is seen.
//! - **UDP**: 90 seconds idle timeout (UDP is connectionless, timeout acts
//!   as an "activity" window).

use crate::ports::{PortProtocol, PortSet};
use dashmap::DashMap;
use std::collections::HashMap;
use std::net::Ipv6Addr;
use std::time::{Duration, Instant};
use tokio::sync::Notify;
use tracing::{debug, trace};

pub(crate) const IPPROTO_TCP: u8 = 6;
pub(crate) const IPPROTO_UDP: u8 = 17;
pub(crate) const IPPROTO_ICMPV6: u8 = 58;
const IPV6_HOP_BY_HOP: u8 = 0;
const IPV6_ROUTING: u8 = 43;
const IPV6_FRAGMENT: u8 = 44;
const IPV6_AH: u8 = 51;
const IPV6_DESTINATION_OPTIONS: u8 = 60;

/// TCP flags that end a connection (FIN or RST).
pub(crate) const TCP_FLAGS_CLOSE: u8 = 0x05;

/// Stop walking an extension-header chain after this many headers. A valid
/// chain is short; the limit prevents a loop from a malformed length field.
const MAX_EXTENSION_HEADERS: usize = 8;

/// How long a first fragment's firewall verdict admits later fragments of the
/// same packet.
const FRAGMENT_VERDICT_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum verdicts retained per connection. A peer can create entries only
/// with first fragments that pass the firewall, but a UDP sender can still
/// produce many small fragmented packets; bound the memory.
const MAX_FRAGMENT_VERDICTS: usize = 256;

/// 5-tuple identifying a transport-layer connection.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FiveTuple {
    /// IP protocol number (6 = TCP, 17 = UDP).
    pub protocol: u8,
    /// Source IPv6 address.
    pub src_ip: Ipv6Addr,
    /// Source port.
    pub src_port: u16,
    /// Destination IPv6 address.
    pub dst_ip: Ipv6Addr,
    /// Destination port.
    pub dst_port: u16,
}

/// Return the reverse 5-tuple (swapping src↔dst) for matching return traffic.
fn reverse_tuple(tuple: &FiveTuple) -> FiveTuple {
    FiveTuple {
        protocol: tuple.protocol,
        src_ip: tuple.dst_ip,
        src_port: tuple.dst_port,
        dst_ip: tuple.src_ip,
        dst_port: tuple.src_port,
    }
}

/// Header fields the packet path needs, parsed in one pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PacketInfo {
    pub src_ip: Ipv6Addr,
    pub dst_ip: Ipv6Addr,
    /// Effective next header after any extension headers (6 = TCP, 17 = UDP).
    pub protocol: u8,
    pub src_port: u16,
    pub dst_port: u16,
    pub tcp_flags: u8,
}

impl PacketInfo {
    /// The connection-tracking tuple, for TCP and UDP only.
    pub(crate) fn five_tuple(&self) -> Option<FiveTuple> {
        matches!(self.protocol, IPPROTO_TCP | IPPROTO_UDP).then_some(FiveTuple {
            protocol: self.protocol,
            src_ip: self.src_ip,
            src_port: self.src_port,
            dst_ip: self.dst_ip,
            dst_port: self.dst_port,
        })
    }
}

/// Identifies one IPv6 fragment series (RFC 8200 fragment header).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct FragmentKey {
    pub src_ip: Ipv6Addr,
    pub dst_ip: Ipv6Addr,
    pub id: u32,
}

/// A non-atomic IPv6 fragment. Only the first fragment carries the transport
/// header; `info` is therefore `Some` for the first fragment and `None` for
/// later ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Ipv6Fragment {
    pub key: FragmentKey,
    pub first: bool,
    pub info: Option<PacketInfo>,
}

/// A packet after walking the IPv6 fixed and extension headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ParsedPacket {
    Whole(PacketInfo),
    Fragment(Ipv6Fragment),
}

/// Parses an IPv6 packet, walking Hop-by-Hop, Routing, Destination Options,
/// Fragment, and Authentication headers until it reaches the transport header.
///
/// Returns `None` for anything it cannot safely classify: truncated packets, a
/// malformed or non-advancing extension header, an unsupported fragment chain,
/// or a TCP/UDP header too short to contain the ports. Callers must drop those
/// packets rather than treating them as "non-TCP/UDP, therefore allowed".
pub(crate) fn parse_packet(packet: &[u8]) -> Option<ParsedPacket> {
    if packet.len() < 40 || packet[0] >> 4 != 6 {
        return None;
    }
    let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    let total_len = 40usize.checked_add(payload_len)?;
    if packet.len() < total_len {
        return None;
    }
    let packet = &packet[..total_len];

    let mut src = [0u8; 16];
    src.copy_from_slice(&packet[8..24]);
    let mut dst = [0u8; 16];
    dst.copy_from_slice(&packet[24..40]);
    let src_ip = Ipv6Addr::from(src);
    let dst_ip = Ipv6Addr::from(dst);

    let mut next_header = packet[6];
    let mut offset = 40usize;
    let mut fragment: Option<(FragmentKey, bool)> = None;

    for _ in 0..MAX_EXTENSION_HEADERS {
        match next_header {
            IPV6_HOP_BY_HOP | IPV6_ROUTING | IPV6_DESTINATION_OPTIONS => {
                let length = (usize::from(*packet.get(offset + 1)?) + 1) * 8;
                let end = offset.checked_add(length)?;
                if end > packet.len() {
                    return None;
                }
                next_header = packet[offset];
                offset = end;
            }
            IPV6_AH => {
                let length = (usize::from(*packet.get(offset + 1)?) + 2) * 4;
                let end = offset.checked_add(length)?;
                if end > packet.len() {
                    return None;
                }
                next_header = packet[offset];
                offset = end;
            }
            IPV6_FRAGMENT => {
                if fragment.is_some() {
                    return None;
                }
                let end = offset.checked_add(8)?;
                if end > packet.len() {
                    return None;
                }
                let fragment_next = packet[offset];
                let offset_flags = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
                let fragment_offset = offset_flags >> 3;
                let more = offset_flags & 1 != 0;
                let id = u32::from_be_bytes([
                    packet[offset + 4],
                    packet[offset + 5],
                    packet[offset + 6],
                    packet[offset + 7],
                ]);
                let key = FragmentKey { src_ip, dst_ip, id };
                if fragment_offset != 0 {
                    return Some(ParsedPacket::Fragment(Ipv6Fragment {
                        key,
                        first: false,
                        info: None,
                    }));
                }
                fragment = Some((key, more));
                next_header = fragment_next;
                offset = end;
            }
            _ => {
                let info = parse_transport(packet, offset, src_ip, dst_ip, next_header)?;
                return Some(match fragment {
                    Some((key, true)) => ParsedPacket::Fragment(Ipv6Fragment {
                        key,
                        first: true,
                        info: Some(info),
                    }),
                    // An atomic fragment (offset 0, M=0) is a complete packet.
                    Some((_, false)) | None => ParsedPacket::Whole(info),
                });
            }
        }
    }
    None
}

fn parse_transport(
    packet: &[u8],
    offset: usize,
    src_ip: Ipv6Addr,
    dst_ip: Ipv6Addr,
    protocol: u8,
) -> Option<PacketInfo> {
    let mut info = PacketInfo {
        src_ip,
        dst_ip,
        protocol,
        src_port: 0,
        dst_port: 0,
        tcp_flags: 0,
    };
    if !matches!(protocol, IPPROTO_TCP | IPPROTO_UDP) {
        return Some(info);
    }
    let end = offset.checked_add(4)?;
    if end > packet.len() {
        return None;
    }
    info.src_port = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
    info.dst_port = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
    if protocol == IPPROTO_TCP && offset + 14 <= packet.len() {
        info.tcp_flags = packet[offset + 13];
    }
    Some(info)
}

/// Tracks which first fragments passed the firewall so later fragments of the
/// same packet can be admitted. Kept per connection; no locking.
#[derive(Default)]
pub(crate) struct FragmentVerdicts {
    entries: HashMap<FragmentKey, Instant>,
}

impl FragmentVerdicts {
    /// Records that the first fragment of `key` passed the firewall.
    pub(crate) fn allow(&mut self, key: FragmentKey, now: Instant) {
        // A repeated first fragment does not extend the verdict: otherwise a
        // peer could keep an old verdict alive indefinitely.
        if self.entries.contains_key(&key) {
            return;
        }
        if self.entries.len() >= MAX_FRAGMENT_VERDICTS
            && let Some(victim) = self.entries.keys().next().copied()
        {
            self.entries.remove(&victim);
        }
        self.entries.insert(key, now + FRAGMENT_VERDICT_TIMEOUT);
    }

    /// Whether a later fragment belongs to a first fragment that was admitted
    /// recently. Expired entries are removed on access.
    pub(crate) fn admits(&mut self, key: &FragmentKey, now: Instant) -> bool {
        match self.entries.get(key).copied() {
            Some(expiry) if expiry > now => true,
            Some(_) => {
                self.entries.remove(key);
                false
            }
            None => false,
        }
    }

    /// Revokes a verdict, e.g. when a duplicate first fragment is denied. This
    /// also prevents a denied overlapping first fragment from reusing an older
    /// admitted packet's verdict.
    pub(crate) fn deny(&mut self, key: &FragmentKey) {
        self.entries.remove(key);
    }
}

/// State of a tracked connection.
#[derive(Debug, Clone)]
enum ConnectionState {
    /// TCP connection is established and idle.
    TcpEstablished {
        /// When the idle timeout expires (5 min from last activity).
        expiry: Instant,
    },
    /// TCP connection is closing (FIN seen, waiting for final ACK).
    TcpClosing {
        /// When the close timeout expires (2×MSL ~ 120s).
        expiry: Instant,
    },
    /// UDP "connection" is tracked with a short idle timeout.
    UdpAssured {
        /// When the idle timeout expires (90s from last activity).
        expiry: Instant,
    },
}

impl ConnectionState {
    fn is_expired(&self, now: Instant) -> bool {
        match self {
            ConnectionState::TcpEstablished { expiry } => now >= *expiry,
            ConnectionState::TcpClosing { expiry } => now >= *expiry,
            ConnectionState::UdpAssured { expiry } => now >= *expiry,
        }
    }

    /// Extends the idle timeout after activity. Closing TCP connections are
    /// already being torn down and are not refreshed.
    fn refresh(&mut self, now: Instant) {
        match self {
            ConnectionState::TcpEstablished { expiry } => *expiry = now + TCP_IDLE_TIMEOUT,
            ConnectionState::UdpAssured { expiry } => *expiry = now + UDP_IDLE_TIMEOUT,
            ConnectionState::TcpClosing { .. } => {}
        }
    }
}

const TCP_IDLE_TIMEOUT: Duration = Duration::from_mins(15);

const TCP_CLOSE_TIMEOUT: Duration = Duration::from_mins(2);

const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(90);

/// Connection tracker implementing stateful firewall semantics.
///
/// For outbound traffic (OS → Network), adds connections to the tracker.
/// For inbound traffic (Network → OS), checks whether the packet's reverse
/// 5-tuple matches a tracked outbound connection, or whether the destination
/// port is in the exposed port set.
pub struct ConnectionTracker {
    /// Active connection entries keyed by the original outbound 5-tuple.
    connections: DashMap<FiveTuple, ConnectionState>,
    /// Wakes the purge task when the first connection is tracked, so it only
    /// runs while the map is non-empty (an idle tunnel has no periodic timer).
    notify: Notify,
}

impl ConnectionTracker {
    /// Creates a new empty connection tracker.
    pub fn new() -> Self {
        Self {
            connections: DashMap::new(),
            notify: Notify::new(),
        }
    }

    /// Waits until a connection is tracked.
    ///
    /// The purge loop uses this to sleep while the tracker is empty instead
    /// of running a periodic timer.  Returns immediately when a connection
    /// was tracked in the meantime (the notification is stored until awaited).
    pub(crate) async fn wait_for_connections(&self) {
        self.notify.notified().await;
    }

    /// Track an outbound packet.
    ///
    /// If a matching entry already exists, refreshes its timeout.
    /// Call this for every outbound TCP or UDP packet.
    pub fn track_outbound(&self, tuple: &FiveTuple) {
        let now = Instant::now();
        let is_tcp = tuple.protocol == 6;

        // Check if this tuple already exists — if so, just refresh the expiry
        if let Some(mut entry) = self.connections.get_mut(tuple) {
            match entry.value_mut() {
                ConnectionState::TcpEstablished { expiry } => {
                    *expiry = now + TCP_IDLE_TIMEOUT;
                }
                ConnectionState::UdpAssured { expiry } => {
                    *expiry = now + UDP_IDLE_TIMEOUT;
                }
                ConnectionState::TcpClosing { .. } => {
                    // Don't refresh closing connections — they're being torn down.
                }
            }
            return;
        }

        // New entry
        let state = if is_tcp {
            ConnectionState::TcpEstablished {
                expiry: now + TCP_IDLE_TIMEOUT,
            }
        } else {
            ConnectionState::UdpAssured {
                expiry: now + UDP_IDLE_TIMEOUT,
            }
        };

        trace!("Tracking new connection: {:?}", tuple);
        let previous = self.connections.insert(tuple.clone(), state);
        if previous.is_none() {
            // New entry: wake the purge task, which sleeps while the map is
            // empty (an idle tunnel has no periodic timer).
            self.notify.notify_one();
        }
    }

    /// Notify the tracker that a TCP connection is closing.
    ///
    /// Call this when a FIN or RST flag is detected on an outbound or inbound
    /// TCP packet. The connection enters the closing state and will be removed
    /// after the close timeout.
    pub fn mark_tcp_closing(&self, tuple: &FiveTuple) {
        let now = Instant::now();
        let reverse = reverse_tuple(tuple);

        if let Some(mut entry) = self.connections.get_mut(tuple) {
            debug!("TCP connection closing: {:?}", tuple);
            *entry.value_mut() = ConnectionState::TcpClosing {
                expiry: now + TCP_CLOSE_TIMEOUT,
            };
        } else if let Some(mut entry) = self.connections.get_mut(&reverse) {
            debug!("TCP connection closing (reverse): {:?}", reverse);
            *entry.value_mut() = ConnectionState::TcpClosing {
                expiry: now + TCP_CLOSE_TIMEOUT,
            };
        }
    }

    /// Remove a connection immediately (e.g., on RST).
    pub fn remove_connection(&self, tuple: &FiveTuple) {
        let reverse = reverse_tuple(tuple);
        self.connections.remove(tuple);
        self.connections.remove(&reverse);
    }

    /// Check whether an inbound packet is allowed.
    ///
    /// An inbound packet is allowed if:
    /// 1. The reverse 5-tuple matches a tracked outbound connection that is
    ///    not expired, OR
    /// 2. The destination port is in the superset of exposed ports across all
    ///    networks the sender belongs to.
    ///
    /// Matching tracked connections have their idle timeout refreshed so
    /// long-lived sessions (SSH, DB connections) stay alive as long as
    /// traffic flows in either direction.
    ///
    /// Returns `true` if the packet should be accepted.
    pub fn is_inbound_allowed(&self, tuple: &FiveTuple, exposed_ports: &PortSet) -> bool {
        // 1. The tracker is keyed by outbound packets, so an inbound return
        // packet matches the reverse tuple. Refresh in the same lookup.
        let reverse = reverse_tuple(tuple);
        if self.refresh_tracked_connection(&reverse) {
            trace!("Inbound allowed by connection tracker: {:?}", tuple);
            return true;
        }

        // 2. Check exposed ports from all networks the sender belongs to
        if !exposed_ports.is_empty() {
            let proto = if tuple.protocol == 6 {
                PortProtocol::Tcp
            } else if tuple.protocol == 17 {
                PortProtocol::Udp
            } else {
                // Non-TCP/UDP protocol — check both
                PortProtocol::Both
            };
            if exposed_ports.is_allowed(tuple.dst_port, proto)
                || (proto != PortProtocol::Both
                    && exposed_ports.is_allowed(tuple.dst_port, PortProtocol::Both))
            {
                trace!(
                    "Inbound allowed by exposed ports: {:?} (port {}/{})",
                    tuple, tuple.dst_port, tuple.protocol
                );
                return true;
            }
        }

        trace!("Inbound dropped: {:?}", tuple);
        false
    }

    /// Refresh a valid tracked connection keyed by `tuple`.
    ///
    /// Refreshing the entry in the same guard avoids a separate validity
    /// check and refresh lookup.
    fn refresh_tracked_connection(&self, tuple: &FiveTuple) -> bool {
        let now = Instant::now();
        if let Some(mut entry) = self.connections.get_mut(tuple)
            && !entry.is_expired(now)
        {
            entry.refresh(now);
            return true;
        }
        false
    }

    /// Purge expired entries from the tracker.
    ///
    /// Should be called periodically (e.g., every 10 seconds) to prevent
    /// unbounded memory growth.
    pub fn purge_expired(&self) {
        let now = Instant::now();
        self.connections
            .retain(|_key, state| !state.is_expired(now));
    }

    /// Returns the number of active tracked connections.
    pub fn active_count(&self) -> usize {
        self.connections.len()
    }
}

impl Default for ConnectionTracker {
    fn default() -> Self {
        Self::new()
    }
}

/// Parse an IPv6 packet and extract transport-layer information.
///
/// Returns `Some(FiveTuple)` if the effective transport header is TCP (6) or
/// UDP (17), otherwise `None`. Unlike a fixed-header parser, this walks IPv6
/// extension headers and accepts a first fragment that carries the transport
/// header.
pub fn extract_five_tuple(packet: &[u8]) -> Option<FiveTuple> {
    match parse_packet(packet)? {
        ParsedPacket::Whole(info) => info.five_tuple(),
        ParsedPacket::Fragment(fragment) => fragment.info?.five_tuple(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Check if a TCP packet has FIN or RST flags set, indicating connection close.
    ///
    /// Extension headers are walked, and a first IPv6 fragment is inspected like a
    /// whole packet.
    fn has_tcp_close_flags(packet: &[u8]) -> bool {
        let info = match parse_packet(packet) {
            Some(ParsedPacket::Whole(info)) => info,
            Some(ParsedPacket::Fragment(fragment)) if fragment.first => {
                let Some(info) = fragment.info else {
                    return false;
                };
                info
            }
            Some(ParsedPacket::Fragment(_)) | None => return false,
        };
        info.protocol == IPPROTO_TCP && info.tcp_flags & TCP_FLAGS_CLOSE != 0
    }

    use std::net::Ipv6Addr;

    fn make_tuple(proto: u8, src_port: u16, dst_port: u16) -> FiveTuple {
        FiveTuple {
            protocol: proto,
            src_ip: Ipv6Addr::new(0x02, 0, 0, 0, 0, 0, 0, 1),
            src_port,
            dst_ip: Ipv6Addr::new(0x02, 0, 0, 0, 0, 0, 0, 2),
            dst_port,
        }
    }

    fn ipv6_packet(next_header: u8, payload: &[u8]) -> Vec<u8> {
        let mut packet = vec![0u8; 40];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        packet[6] = next_header;
        packet[7] = 64;
        packet[8..24].copy_from_slice(&Ipv6Addr::new(0x02, 0, 0, 0, 0, 0, 0, 1).octets());
        packet[24..40].copy_from_slice(&Ipv6Addr::new(0x02, 0, 0, 0, 0, 0, 0, 2).octets());
        packet.extend_from_slice(payload);
        packet
    }

    fn tcp_segment(dst_port: u16, flags: u8) -> Vec<u8> {
        let mut tcp = vec![0u8; 20];
        tcp[0..2].copy_from_slice(&12345u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
        tcp[12] = 0x50;
        tcp[13] = flags;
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

    #[test]
    fn parses_tcp_behind_extension_headers() {
        let mut payload = hop_by_hop(IPPROTO_TCP);
        payload.extend_from_slice(&tcp_segment(443, 0x10));
        let packet = ipv6_packet(IPV6_HOP_BY_HOP, &payload);

        let info = match parse_packet(&packet) {
            Some(ParsedPacket::Whole(info)) => info,
            other => panic!("expected a whole packet, got {other:?}"),
        };
        assert_eq!(info.protocol, IPPROTO_TCP);
        assert_eq!(info.dst_port, 443);
        assert_eq!(extract_five_tuple(&packet).unwrap().dst_port, 443);
    }

    #[test]
    fn first_fragment_carries_transport_ports() {
        let mut payload = fragment_header(IPPROTO_TCP, 0, true, 7);
        payload.extend_from_slice(&tcp_segment(443, 0x10));
        let packet = ipv6_packet(IPV6_FRAGMENT, &payload);

        let fragment = match parse_packet(&packet) {
            Some(ParsedPacket::Fragment(fragment)) => fragment,
            other => panic!("expected a first fragment, got {other:?}"),
        };
        assert!(fragment.first);
        assert_eq!(fragment.info.unwrap().dst_port, 443);
    }

    #[test]
    fn later_fragment_has_no_transport_info() {
        let mut payload = fragment_header(IPPROTO_TCP, 1, false, 7);
        payload.extend_from_slice(&[0u8; 8]);
        let packet = ipv6_packet(IPV6_FRAGMENT, &payload);

        let fragment = match parse_packet(&packet) {
            Some(ParsedPacket::Fragment(fragment)) => fragment,
            other => panic!("expected a later fragment, got {other:?}"),
        };
        assert!(!fragment.first);
        assert!(fragment.info.is_none());
    }

    #[test]
    fn truncated_or_malformed_headers_are_rejected() {
        let first_fragment_without_transport =
            ipv6_packet(IPV6_FRAGMENT, &fragment_header(IPPROTO_TCP, 0, true, 7));
        assert!(parse_packet(&first_fragment_without_transport).is_none());

        let extended_header_past_end =
            ipv6_packet(IPV6_HOP_BY_HOP, &[IPPROTO_TCP, 5, 0, 0, 0, 0, 0, 0]);
        assert!(parse_packet(&extended_header_past_end).is_none());
    }

    #[test]
    fn fragment_verdicts_require_a_first_fragment_and_expire() {
        let now = Instant::now();
        let key = FragmentKey {
            src_ip: Ipv6Addr::new(0x02, 0, 0, 0, 0, 0, 0, 1),
            dst_ip: Ipv6Addr::new(0x02, 0, 0, 0, 0, 0, 0, 2),
            id: 9,
        };
        let mut verdicts = FragmentVerdicts::default();
        assert!(!verdicts.admits(&key, now));
        verdicts.allow(key, now);
        assert!(verdicts.admits(&key, now));
        assert!(!verdicts.admits(&key, now + FRAGMENT_VERDICT_TIMEOUT));
    }

    #[test]
    fn repeated_first_fragments_do_not_extend_a_verdict() {
        let now = Instant::now();
        let key = FragmentKey {
            src_ip: Ipv6Addr::new(0x02, 0, 0, 0, 0, 0, 0, 1),
            dst_ip: Ipv6Addr::new(0x02, 0, 0, 0, 0, 0, 0, 2),
            id: 10,
        };
        let mut verdicts = FragmentVerdicts::default();
        verdicts.allow(key, now);
        verdicts.allow(key, now + FRAGMENT_VERDICT_TIMEOUT - Duration::from_secs(1));
        assert!(!verdicts.admits(&key, now + FRAGMENT_VERDICT_TIMEOUT));
    }

    #[test]
    fn tcp_close_flags_are_found_behind_extension_headers() {
        let mut payload = hop_by_hop(IPPROTO_TCP);
        payload.extend_from_slice(&tcp_segment(443, 0x01));
        let fin = ipv6_packet(IPV6_HOP_BY_HOP, &payload);
        assert!(has_tcp_close_flags(&fin));

        let mut payload = hop_by_hop(IPPROTO_TCP);
        payload.extend_from_slice(&tcp_segment(443, 0x10));
        let ack = ipv6_packet(IPV6_HOP_BY_HOP, &payload);
        assert!(!has_tcp_close_flags(&ack));
    }

    #[test]
    fn test_track_and_allow_outbound_tcp() {
        let tracker = ConnectionTracker::new();
        let tuple = make_tuple(6, 12345, 80);
        let reverse = reverse_tuple(&tuple);

        // Not allowed before tracking
        assert!(!tracker.is_inbound_allowed(&reverse, &PortSet::none()));

        // Track outbound
        tracker.track_outbound(&tuple);

        // Now inbound (reverse) should be allowed
        assert!(tracker.is_inbound_allowed(&reverse, &PortSet::none()));
    }

    #[test]
    fn test_track_and_allow_outbound_udp() {
        let tracker = ConnectionTracker::new();
        let tuple = make_tuple(17, 12345, 53);
        let reverse = reverse_tuple(&tuple);

        tracker.track_outbound(&tuple);
        assert!(tracker.is_inbound_allowed(&reverse, &PortSet::none()));
    }

    #[test]
    fn test_is_inbound_allowed_via_tracker() {
        let tracker = ConnectionTracker::new();
        let tuple = make_tuple(6, 12345, 80);
        tracker.track_outbound(&tuple);

        let reverse = reverse_tuple(&tuple);

        // Without any exposed ports, should be allowed via tracker
        assert!(tracker.is_inbound_allowed(&reverse, &PortSet::none()));
    }

    #[test]
    fn test_is_inbound_allowed_via_exposed_ports() {
        let tracker = ConnectionTracker::new();
        let tuple = make_tuple(6, 12345, 443);
        let exposed = crate::config::parse_port_specs(&["443".into()]).unwrap();

        // No tracked connection, but port 443 is exposed
        assert!(tracker.is_inbound_allowed(&tuple, &exposed));
    }

    #[test]
    fn test_is_inbound_allowed_denied() {
        let tracker = ConnectionTracker::new();
        let tuple = make_tuple(6, 12345, 9999);

        // No tracked connection, no exposed ports
        assert!(!tracker.is_inbound_allowed(&tuple, &PortSet::none()));
    }

    #[test]
    fn expired_tracked_flow_is_denied() {
        let tracker = ConnectionTracker::new();
        let tuple = make_tuple(6, 12345, 80);
        let reverse = reverse_tuple(&tuple);
        tracker.track_outbound(&tuple);

        if let Some(mut entry) = tracker.connections.get_mut(&tuple) {
            *entry.value_mut() = ConnectionState::TcpEstablished {
                expiry: Instant::now() - Duration::from_secs(1),
            };
        }

        assert!(!tracker.is_inbound_allowed(&reverse, &PortSet::none()));
    }

    #[test]
    fn test_tcp_closing_detection() {
        let tracker = ConnectionTracker::new();
        let tuple = make_tuple(6, 12345, 80);
        tracker.track_outbound(&tuple);

        // Mark closing
        tracker.mark_tcp_closing(&tuple);

        // Should still be in closing state (not yet expired)
        let reverse = reverse_tuple(&tuple);
        assert!(tracker.is_inbound_allowed(&reverse, &PortSet::none()));

        // After close timeout, it should expire
        // (We can't easily test this without time manipulation, but we can
        // verify the state was changed)
    }

    #[test]
    fn test_remove_connection() {
        let tracker = ConnectionTracker::new();
        let tuple = make_tuple(6, 12345, 80);
        tracker.track_outbound(&tuple);

        tracker.remove_connection(&tuple);
        let reverse = reverse_tuple(&tuple);
        assert!(!tracker.is_inbound_allowed(&reverse, &PortSet::none()));
    }

    #[test]
    fn test_reverse_tuple() {
        let tuple = FiveTuple {
            protocol: 6,
            src_ip: Ipv6Addr::new(0x02, 0, 0, 0, 0, 0, 0, 1),
            src_port: 12345,
            dst_ip: Ipv6Addr::new(0x02, 0, 0, 0, 0, 0, 0, 2),
            dst_port: 80,
        };
        let rev = reverse_tuple(&tuple);
        assert_eq!(rev.protocol, 6);
        assert_eq!(rev.src_ip, tuple.dst_ip);
        assert_eq!(rev.src_port, tuple.dst_port);
        assert_eq!(rev.dst_ip, tuple.src_ip);
        assert_eq!(rev.dst_port, tuple.src_port);

        // Double reverse should be identity
        let rev2 = reverse_tuple(&rev);
        assert_eq!(tuple, rev2);
    }

    #[test]
    fn test_extract_five_tuple_tcp() {
        // Build a minimal IPv6/TCP packet
        let mut packet = vec![0u8; 60]; // 40 IPv6 + 20 TCP
        packet[0] = 0x60; // Version 6
        packet[4] = 0x00; // Payload length high byte
        packet[5] = 20; // Payload length low byte (TCP header)
        packet[6] = 6; // Next header = TCP
        packet[7] = 64; // Hop limit

        // Source IP
        packet[8] = 0xfd;
        packet[9] = 0x69;
        packet[10] = 0x72;
        packet[11] = 0x6f;
        packet[22] = 0x01; // ...:1

        // Dest IP
        packet[24] = 0xfd;
        packet[25] = 0x69;
        packet[26] = 0x72;
        packet[27] = 0x6f;
        packet[38] = 0x02; // ...:2

        // TCP header: src port 12345, dst port 80
        packet[40] = 0x30; // 12345 hi
        packet[41] = 0x39; // 12345 lo
        packet[42] = 0x00; // 80 hi
        packet[43] = 0x50; // 80 lo

        let tuple = extract_five_tuple(&packet).unwrap();
        assert_eq!(tuple.protocol, 6);
        assert_eq!(tuple.src_port, 12345);
        assert_eq!(tuple.dst_port, 80);
    }

    #[test]
    fn test_extract_five_tuple_udp() {
        let mut packet = vec![0u8; 48]; // 40 IPv6 + 8 UDP
        packet[0] = 0x60;
        packet[5] = 8; // Payload length (UDP header)
        packet[6] = 17; // Next header = UDP
        packet[7] = 64;

        // UDP header: src port 53, dst port 1024
        packet[40] = 0x00;
        packet[41] = 0x35; // 53
        packet[42] = 0x04;
        packet[43] = 0x00; // 1024

        let tuple = extract_five_tuple(&packet).unwrap();
        assert_eq!(tuple.protocol, 17);
        assert_eq!(tuple.src_port, 53);
        assert_eq!(tuple.dst_port, 1024);
    }

    #[test]
    fn test_extract_five_tuple_non_tcp_udp() {
        let mut packet = vec![0u8; 40];
        packet[0] = 0x60;
        packet[6] = 58; // ICMPv6
        packet[7] = 64;

        assert!(extract_five_tuple(&packet).is_none());
    }

    #[test]
    fn test_extract_five_tuple_too_short() {
        let packet = vec![0u8; 39];
        assert!(extract_five_tuple(&packet).is_none());
    }

    #[test]
    fn test_tcp_close_flags() {
        // Build a TCP packet with FIN flag
        let mut packet = vec![0u8; 60];
        packet[0] = 0x60;
        packet[5] = 20;
        packet[6] = 6; // TCP
        packet[7] = 64;
        // Data offset (5) + flags: FIN = 0x01
        packet[52] = 0x50; // Data offset 5 (0101 0000)
        packet[53] = 0x01; // FIN flag

        assert!(has_tcp_close_flags(&packet));
    }

    #[test]
    fn test_tcp_close_flags_rst() {
        let mut packet = vec![0u8; 60];
        packet[0] = 0x60;
        packet[5] = 20;
        packet[6] = 6; // TCP
        packet[7] = 64;
        packet[52] = 0x50; // Data offset 5
        packet[53] = 0x04; // RST flag

        assert!(has_tcp_close_flags(&packet));
    }

    #[test]
    fn test_tcp_close_flags_no_fin_rst() {
        let mut packet = vec![0u8; 60];
        packet[0] = 0x60;
        packet[5] = 20;
        packet[6] = 6; // TCP
        packet[7] = 64;
        packet[52] = 0x50; // Data offset 5
        packet[53] = 0x10; // ACK flag only

        assert!(!has_tcp_close_flags(&packet));
    }

    #[test]
    fn test_purge_expired() {
        let tracker = ConnectionTracker::new();
        let tuple = make_tuple(17, 12345, 53);
        tracker.track_outbound(&tuple);

        assert_eq!(tracker.active_count(), 1);

        // Force expiry by reducing timeout to 0 (we can directly manipulate
        // the entry for testing)
        if let Some(mut entry) = tracker.connections.get_mut(&tuple) {
            *entry.value_mut() = ConnectionState::UdpAssured {
                expiry: Instant::now() - Duration::from_secs(1),
            };
        }

        tracker.purge_expired();
        assert_eq!(tracker.active_count(), 0);
    }
}
