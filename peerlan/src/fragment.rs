//! PeerLAN datagram fragmentation below IP.
//!
//! A QUIC DATAGRAM must fit in one QUIC packet, and the packet's usable size
//! follows the path MTU. A full 1280-byte IPv6 packet does not fit on an
//! IPv6-minimum path, so packets that exceed the current datagram limit are
//! split here and reassembled by the peer before the IP packet reaches the
//! firewall or TUN.
//!
//! Whole IP packets are sent unchanged: their first byte carries an IP version
//! nibble (4 or 6). A fragment frame starts with `0x00`, a value an IP packet
//! cannot have, followed by the fragment ID, original length, and offset. The
//! receiver therefore decides per datagram whether it is a whole packet or a
//! fragment; nothing is enabled or disabled per connection, and a sender can
//! stop or start fragmenting at any packet boundary without a mode handshake.
//!
//! Fragments are unreliable like the datagrams that carry them: missing
//! fragments are never retransmitted. Incomplete packets are bounded per
//! connection and by a process-wide budget, and expire after a short timeout.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// `[0x00][id: u64][total: u16][offset: u16][payload]`.
const HEADER: usize = 13;
/// A TUN packet fits this many fragments even on a very small QUIC datagram.
const MAX_FRAGMENTS: usize = 16;
/// Incomplete packets retained per connection.
const MAX_PENDING: usize = 64;
/// How long an incomplete packet waits for its remaining fragments.
const REASSEMBLY_TIMEOUT: Duration = Duration::from_secs(5);
/// Per-incomplete-packet overhead beyond the packet buffer and coverage map.
const ASSEMBLY_OVERHEAD: usize = 512;
/// Process-wide memory budget for incomplete packets.
const GLOBAL_BUDGET: usize = 8 * 1024 * 1024;

static NEXT_ID: AtomicU64 = AtomicU64::new(1);
static BUDGET: LazyLock<Arc<Semaphore>> = LazyLock::new(|| Arc::new(Semaphore::new(GLOBAL_BUDGET)));

/// One IP packet encoded for one or more QUIC datagrams.
pub(crate) enum Encoded {
    Whole(Bytes),
    Fragments(Vec<Bytes>),
}

impl Encoded {
    pub(crate) fn datagrams(&self) -> &[Bytes] {
        match self {
            Self::Whole(packet) => std::slice::from_ref(packet),
            Self::Fragments(parts) => parts,
        }
    }
}

/// Encodes `packet` for a connection whose current datagram limit is
/// `max_datagram`. Whole packets are returned without a copy, extra header,
/// or fragment-ID allocation.
pub(crate) fn encode(packet: Bytes, max_datagram: usize) -> Option<Encoded> {
    if !is_ip_packet(&packet) {
        return None;
    }
    if packet.len() <= max_datagram {
        return Some(Encoded::Whole(packet));
    }
    encode_fragments(
        NEXT_ID.fetch_add(1, Ordering::Relaxed),
        packet,
        max_datagram,
    )
}

fn is_ip_packet(packet: &[u8]) -> bool {
    matches!(packet.first().map(|byte| byte >> 4), Some(4 | 6))
}

fn encode_fragments(id: u64, packet: Bytes, max_datagram: usize) -> Option<Encoded> {
    if !is_ip_packet(&packet) || packet.len() > u16::MAX as usize {
        return None;
    }
    let chunk = max_datagram.checked_sub(HEADER).filter(|size| *size > 0)?;
    let count = packet.len().div_ceil(chunk);
    if count > MAX_FRAGMENTS {
        return None;
    }
    let mut parts = Vec::with_capacity(count);
    for (index, payload) in packet.chunks(chunk).enumerate() {
        let offset = index * chunk;
        let mut part = BytesMut::with_capacity(HEADER + payload.len());
        part.extend_from_slice(&[0]);
        part.extend_from_slice(&id.to_be_bytes());
        part.extend_from_slice(&(packet.len() as u16).to_be_bytes());
        part.extend_from_slice(&(offset as u16).to_be_bytes());
        part.extend_from_slice(payload);
        parts.push(part.freeze());
    }
    Some(Encoded::Fragments(parts))
}

#[cfg(test)]
fn encode_with_id(id: u64, packet: Bytes, max_datagram: usize) -> Option<Encoded> {
    if !is_ip_packet(&packet) {
        return None;
    }
    if packet.len() <= max_datagram {
        return Some(Encoded::Whole(packet));
    }
    encode_fragments(id, packet, max_datagram)
}

/// Reassembles PeerLAN fragment frames for one connection.
pub(crate) struct FragmentReassembler {
    max_packet: usize,
    pending: HashMap<u64, Assembly>,
    budget: Arc<Semaphore>,
}

struct Assembly {
    packet: Vec<u8>,
    covered: Vec<bool>,
    received: usize,
    fragments: usize,
    deadline: Instant,
    _permit: OwnedSemaphorePermit,
}

impl FragmentReassembler {
    pub(crate) fn new(max_packet: usize) -> Self {
        Self {
            max_packet,
            pending: HashMap::new(),
            budget: Arc::clone(&BUDGET),
        }
    }

    /// Returns the earliest expiry of an incomplete packet.
    pub(crate) fn deadline(&self) -> Option<Instant> {
        self.pending.values().map(|part| part.deadline).min()
    }

    pub(crate) fn expire(&mut self, now: Instant) {
        self.pending.retain(|_, part| part.deadline > now);
    }

    /// Accepts one datagram. Whole IP packets are returned unchanged; a
    /// fragment is stored until the packet is complete.
    pub(crate) fn accept(&mut self, datagram: Bytes, now: Instant) -> Option<Bytes> {
        let first = *datagram.first()?;
        // Whole IP packets are self-describing; this also accepts IPv4 for
        // framing, though the IPv6-only packet path drops it later.
        if matches!(first >> 4, 4 | 6) {
            return Some(datagram);
        }
        if first != 0 || datagram.len() < HEADER {
            return None;
        }
        let id = u64::from_be_bytes(datagram[1..9].try_into().ok()?);
        let total = u16::from_be_bytes(datagram[9..11].try_into().ok()?) as usize;
        let offset = u16::from_be_bytes(datagram[11..13].try_into().ok()?) as usize;
        let payload = &datagram[HEADER..];
        if total < 40
            || total > self.max_packet
            || payload.is_empty()
            || offset.checked_add(payload.len())? > total
        {
            self.pending.remove(&id);
            return None;
        }

        if self
            .pending
            .get(&id)
            .is_some_and(|part| part.packet.len() != total)
        {
            self.pending.remove(&id);
            return None;
        }
        if !self.pending.contains_key(&id) {
            let permit = self.reserve()?;
            self.pending.insert(
                id,
                Assembly {
                    packet: vec![0u8; total],
                    covered: vec![false; total],
                    received: 0,
                    fragments: 0,
                    deadline: now + REASSEMBLY_TIMEOUT,
                    _permit: permit,
                },
            );
        }

        let mut conflict = false;
        let mut complete = false;
        {
            let part = self.pending.get_mut(&id)?;
            if part.fragments >= MAX_FRAGMENTS {
                conflict = true;
            } else {
                for (index, byte) in payload.iter().enumerate() {
                    let at = offset + index;
                    if !part.covered[at] {
                        part.covered[at] = true;
                        part.received += 1;
                    } else if part.packet[at] != *byte {
                        conflict = true;
                        break;
                    }
                    part.packet[at] = *byte;
                }
                part.fragments += 1;
                complete = part.received == total;
            }
        }

        if conflict {
            self.pending.remove(&id);
            return None;
        }
        if complete {
            let part = self.pending.remove(&id)?;
            // The overlay is IPv6-only. Reject malformed payloads before they
            // enter the IPv6 parser and firewall.
            if part.packet.first()? >> 4 != 6 {
                return None;
            }
            return Some(Bytes::from(part.packet));
        }
        None
    }

    fn reserve(&mut self) -> Option<OwnedSemaphorePermit> {
        if self.pending.len() >= MAX_PENDING
            && let Some(oldest) = self.oldest()
        {
            self.pending.remove(&oldest);
        }
        let cost = self
            .max_packet
            .saturating_mul(2)
            .saturating_add(ASSEMBLY_OVERHEAD) as u32;
        match Arc::clone(&self.budget).try_acquire_many_owned(cost) {
            Ok(permit) => Some(permit),
            Err(_) => {
                let oldest = self.oldest()?;
                self.pending.remove(&oldest);
                Arc::clone(&self.budget).try_acquire_many_owned(cost).ok()
            }
        }
    }

    fn oldest(&self) -> Option<u64> {
        self.pending
            .iter()
            .min_by_key(|(_, part)| part.deadline)
            .map(|(id, _)| *id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv6_packet(len: usize) -> Bytes {
        let mut packet = vec![0u8; len];
        packet[0] = 0x60;
        Bytes::from(packet)
    }

    #[test]
    fn whole_packets_pass_through() {
        let packet = ipv6_packet(80);
        let encoded = encode_with_id(1, packet.clone(), 1162).unwrap();
        assert_eq!(encoded.datagrams().len(), 1);

        let mut reassembler = FragmentReassembler::new(1280);
        let accepted = reassembler.accept(packet.clone(), Instant::now()).unwrap();
        assert_eq!(accepted, packet);
    }

    #[test]
    fn fragments_reassemble_out_of_order() {
        let packet = ipv6_packet(1280);
        let encoded = encode_with_id(7, packet.clone(), 1162).unwrap();
        assert_eq!(encoded.datagrams().len(), 2);

        let mut reassembler = FragmentReassembler::new(1280);
        let now = Instant::now();
        let parts = encoded.datagrams();
        assert!(reassembler.accept(parts[1].clone(), now).is_none());
        let accepted = reassembler.accept(parts[0].clone(), now).unwrap();
        assert_eq!(accepted, packet);
        assert!(reassembler.pending.is_empty());
    }

    #[test]
    fn conflicting_overlap_discards_the_packet() {
        let packet = ipv6_packet(1280);
        let encoded = encode_with_id(8, packet, 1162).unwrap();
        let parts = encoded.datagrams();
        let mut reassembler = FragmentReassembler::new(1280);
        let now = Instant::now();
        assert!(reassembler.accept(parts[0].clone(), now).is_none());

        let mut conflicting = parts[0].to_vec();
        conflicting[HEADER] ^= 0xff;
        assert!(reassembler.accept(Bytes::from(conflicting), now).is_none());
        assert!(reassembler.pending.is_empty());
    }

    #[test]
    fn oversized_or_malformed_fragments_are_dropped() {
        let mut reassembler = FragmentReassembler::new(1280);
        let now = Instant::now();

        let mut oversized = vec![0u8; HEADER + 8];
        oversized[9..11].copy_from_slice(&1281u16.to_be_bytes());
        oversized[11..13].copy_from_slice(&0u16.to_be_bytes());
        assert!(reassembler.accept(Bytes::from(oversized), now).is_none());

        let mut past_end = vec![0u8; HEADER + 8];
        past_end[9..11].copy_from_slice(&1280u16.to_be_bytes());
        past_end[11..13].copy_from_slice(&1274u16.to_be_bytes());
        assert!(reassembler.accept(Bytes::from(past_end), now).is_none());
    }

    #[test]
    fn incomplete_packets_expire() {
        let packet = ipv6_packet(1280);
        let encoded = encode_with_id(9, packet, 1162).unwrap();
        let parts = encoded.datagrams();
        let mut reassembler = FragmentReassembler::new(1280);
        let now = Instant::now();
        assert!(reassembler.accept(parts[0].clone(), now).is_none());
        reassembler.expire(now + REASSEMBLY_TIMEOUT);
        assert!(reassembler.pending.is_empty());
        assert!(reassembler.accept(parts[1].clone(), now).is_none());
    }
}
