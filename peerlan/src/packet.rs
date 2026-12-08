use bytes::Bytes;
use std::net::Ipv6Addr;

/// IPv6 minimum link MTU (RFC 8200): every IPv6 link and host handles
/// packets of this size.
pub const IPV6_MIN_MTU: u16 = 1280;

/// One IP packet as read from or written to the TUN device. Clones share
/// the buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet(Bytes);

impl Packet {
    pub fn new(data: Vec<u8>) -> Self {
        Self(data.into())
    }

    /// Wraps `data` without copying.
    pub fn from_bytes(data: Bytes) -> Self {
        Self(data)
    }

    pub fn into_bytes(self) -> Bytes {
        self.0
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl From<Bytes> for Packet {
    fn from(data: Bytes) -> Self {
        Self(data)
    }
}

impl From<Packet> for Bytes {
    fn from(packet: Packet) -> Self {
        packet.0
    }
}

/// A packet from the local TUN addressed to a peer.
///
/// The connection-tracking tuple is carried alongside the packet so the send
/// path can track it after deciding to send, without parsing the IPv6 and
/// extension headers a second time.
#[derive(Debug)]
pub struct OutboundPacket {
    /// The peer that should receive the packet.
    pub dest: iroh::EndpointId,
    /// The raw IPv6 packet.
    pub packet: Packet,
    /// The connection-tracking tuple when the first fragment carries TCP or
    /// UDP.
    pub five_tuple: Option<crate::firewall::FiveTuple>,
}

impl OutboundPacket {
    pub fn new(
        dest: iroh::EndpointId,
        packet: Packet,
        five_tuple: Option<crate::firewall::FiveTuple>,
    ) -> Self {
        Self {
            dest,
            packet,
            five_tuple,
        }
    }
}

/// Builds an IPv6 packet (hop limit 64) carrying `payload_len` zeroed
/// payload bytes for the caller to fill in.
pub(crate) fn new_ipv6_packet(
    next_header: u8,
    src: &Ipv6Addr,
    dst: &Ipv6Addr,
    payload_len: usize,
) -> Vec<u8> {
    let mut packet = Vec::with_capacity(40 + payload_len);
    packet.extend_from_slice(&[0x60, 0, 0, 0]);
    packet.extend_from_slice(&(payload_len as u16).to_be_bytes());
    packet.extend_from_slice(&[next_header, 64]);
    packet.extend_from_slice(&src.octets());
    packet.extend_from_slice(&dst.octets());
    packet.resize(40 + payload_len, 0);
    packet
}

/// Transport checksum (UDP, TCP, ICMPv6) over the IPv6 pseudo-header and
/// `payload`, whose own checksum field must be zero.
pub(crate) fn ipv6_checksum(
    src: &Ipv6Addr,
    dst: &Ipv6Addr,
    next_header: u8,
    payload: &[u8],
) -> u16 {
    let mut sum = add_u16_words(0, &src.octets());
    sum = add_u16_words(sum, &dst.octets());
    sum += payload.len() as u32 + u32::from(next_header);
    sum = add_u16_words(sum, payload);
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Sums 16-bit big-endian words; an odd trailing byte is padded with zero.
fn add_u16_words(mut sum: u32, bytes: &[u8]) -> u32 {
    let (words, remainder) = bytes.as_chunks::<2>();
    for word in words {
        sum += u32::from(u16::from_be_bytes(*word));
    }
    if let [last] = remainder {
        sum += u32::from(*last) << 8;
    }
    sum
}
