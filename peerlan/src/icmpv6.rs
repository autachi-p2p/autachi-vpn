//! ICMPv6 Packet Too Big generation for the local TUN.
//!
//! The peer's receive MTU is exchanged at connection start. When a local IP
//! packet exceeds it, PeerLAN synthesizes a PTB as if it came from the peer,
//! so the local stack reduces the path MTU instead of black-holing traffic.

use crate::packet::{ipv6_checksum, new_ipv6_packet};
use std::net::Ipv6Addr;

/// IPv6 next-header value for ICMPv6.
const ICMPV6: u8 = 58;

/// ICMPv6 type for "Packet Too Big" (RFC 4443 §3.2).
const PACKET_TOO_BIG: u8 = 2;
/// IPv6 minimum link MTU; a PTB must never advertise less.
const MIN_MTU: u16 = 1280;

/// Builds an ICMPv6 Packet Too Big for `packet`, addressed back to its local
/// source. Returns `None` for a non-IPv6 packet or an invalid MTU.
pub(crate) fn build_packet_too_big(packet: &[u8], mtu: u16) -> Option<Vec<u8>> {
    if mtu < MIN_MTU || packet.len() < 40 || packet[0] >> 4 != 6 {
        return None;
    }

    let mut src = [0u8; 16];
    src.copy_from_slice(&packet[8..24]);
    let mut dst = [0u8; 16];
    dst.copy_from_slice(&packet[24..40]);
    let src = Ipv6Addr::from(src);
    let dst = Ipv6Addr::from(dst);

    // Keep the ICMPv6 packet within IPv6's minimum link MTU. The quoted
    // packet needs at least the IPv6 header plus the first transport bytes;
    // the local stack uses it to match the flow.
    let quoted_len = packet.len().min(1280 - 40 - 8);
    let payload_len = 8 + quoted_len;
    // The peer (original destination) reports the problem to our source.
    let mut reply = new_ipv6_packet(ICMPV6, &dst, &src, payload_len);
    reply[40] = PACKET_TOO_BIG;
    reply[41] = 0;
    reply[44..48].copy_from_slice(&u32::from(mtu).to_be_bytes());
    reply[48..].copy_from_slice(&packet[..quoted_len]);

    let checksum = ipv6_checksum(&dst, &src, ICMPV6, &reply[40..]);
    reply[42..44].copy_from_slice(&checksum.to_be_bytes());
    Some(reply)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A TCP packet with a zeroed 20-byte header.
    fn ipv6_packet(src: Ipv6Addr, dst: Ipv6Addr) -> Vec<u8> {
        crate::packet::new_ipv6_packet(6, &src, &dst, 20)
    }

    #[test]
    fn builds_a_valid_packet_too_big() {
        let local = Ipv6Addr::new(0x02, 1, 0, 0, 0, 0, 0, 1);
        let peer = Ipv6Addr::new(0x02, 2, 0, 0, 0, 0, 0, 2);
        let original = ipv6_packet(local, peer);
        let reply = build_packet_too_big(&original, 1280).unwrap();

        assert_eq!(reply[0] >> 4, 6);
        assert_eq!(reply[6], 58);
        assert_eq!(&reply[8..24], &peer.octets());
        assert_eq!(&reply[24..40], &local.octets());
        assert_eq!(reply[40], PACKET_TOO_BIG);
        assert_eq!(reply[41], 0);
        assert_eq!(u32::from_be_bytes(reply[44..48].try_into().unwrap()), 1280);
        assert_eq!(&reply[48..], &original[..]);
        assert_eq!(ipv6_checksum(&peer, &local, ICMPV6, &reply[40..]), 0);
    }

    #[test]
    fn rejects_an_invalid_mtu_or_non_ipv6_packet() {
        let local = Ipv6Addr::LOCALHOST;
        let peer = Ipv6Addr::LOCALHOST;
        let original = ipv6_packet(local, peer);
        assert!(build_packet_too_big(&original, 1279).is_none());
        assert!(build_packet_too_big(&[0u8; 60], 1280).is_none());
    }

    #[test]
    fn truncates_the_quoted_packet_to_the_minimum_link_mtu() {
        let local = Ipv6Addr::new(0x02, 1, 0, 0, 0, 0, 0, 1);
        let peer = Ipv6Addr::new(0x02, 2, 0, 0, 0, 0, 0, 2);
        let mut original = ipv6_packet(local, peer);
        original.resize(1500, 0);
        original[4..6].copy_from_slice(&1460u16.to_be_bytes());

        let reply = build_packet_too_big(&original, 1280).unwrap();
        assert_eq!(reply.len(), 1280);
        assert_eq!(&reply[48..], &original[..1232]);
        assert_eq!(ipv6_checksum(&peer, &local, ICMPV6, &reply[40..]), 0);
    }
}
