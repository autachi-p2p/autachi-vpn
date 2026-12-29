//! Autachi VPN datagram fragmentation below IP.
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
//!
//! The budget is split fairly: when it is full, the connection that holds the
//! most memory gives back its oldest incomplete packet. A peer that only sends
//! first fragments can't take the memory away from other peers. Example with
//! room for 4 packets: A holds 3 and B holds 1. C's packet pushes out one of
//! A's. Then A holds 2, B and C 1 each: their next packets replace their own
//! oldest, because taking one of A's would leave A with less than them.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};

/// `[0x00][id: u64][total: u16][offset: u16][payload]`.
const HEADER: usize = 13;
/// A TUN packet fits this many fragments even on a very small QUIC datagram.
const MAX_FRAGMENTS: usize = 16;
/// Incomplete packets retained per connection.  Without loss a packet is
/// complete within one round trip, so a few are enough.
const MAX_PENDING: usize = 16;
/// How long an incomplete packet waits for its remaining fragments.
const REASSEMBLY_TIMEOUT: Duration = Duration::from_secs(5);
/// Per-incomplete-packet overhead beyond the packet buffer and coverage map.
const ASSEMBLY_OVERHEAD: usize = 512;
/// Process-wide memory budget for incomplete packets.
const GLOBAL_BUDGET: usize = 8 * 1024 * 1024;

static NEXT_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_CONNECTION: AtomicU64 = AtomicU64::new(1);
/// Fragments are rare (mostly at the start of a connection, while QUIC still
/// sends small packets), so one lock for all connections costs little.
static POOL: LazyLock<Arc<Mutex<Pool>>> =
    LazyLock::new(|| Arc::new(Mutex::new(Pool::new(GLOBAL_BUDGET))));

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

/// The incomplete packets of all connections.
struct Pool {
    budget: usize,
    used: usize,
    /// Per connection: incomplete packets by fragment ID.
    connections: HashMap<u64, HashMap<u64, Assembly>>,
}

struct Assembly {
    packet: Vec<u8>,
    covered: Vec<bool>,
    received: usize,
    fragments: usize,
    deadline: Instant,
    /// Bytes charged against the budget.
    cost: usize,
}

impl Pool {
    fn new(budget: usize) -> Self {
        Self {
            budget,
            used: 0,
            connections: HashMap::new(),
        }
    }

    fn held(&self, connection: u64) -> usize {
        self.connections
            .get(&connection)
            .map_or(0, |pending| pending.values().map(|part| part.cost).sum())
    }

    fn remove(&mut self, connection: u64, id: u64) -> Option<Assembly> {
        let pending = self.connections.get_mut(&connection)?;
        let part = pending.remove(&id)?;
        if pending.is_empty() {
            self.connections.remove(&connection);
        }
        self.used -= part.cost;
        Some(part)
    }

    fn remove_oldest(&mut self, connection: u64) -> bool {
        let oldest = self.connections.get(&connection).and_then(|pending| {
            pending
                .iter()
                .min_by_key(|(_, part)| part.deadline)
                .map(|(id, _)| *id)
        });
        oldest.is_some_and(|id| self.remove(connection, id).is_some())
    }

    /// Makes room for `cost` more bytes for `connection`.  When the budget is
    /// full, the connection holding the most gives back its oldest packet,
    /// unless that would leave it with less than `connection`.  Then
    /// `connection` has to give back one of its own.
    fn reserve(&mut self, connection: u64, cost: usize) -> bool {
        if self
            .connections
            .get(&connection)
            .is_some_and(|pending| pending.len() >= MAX_PENDING)
        {
            self.remove_oldest(connection);
        }
        while self.used + cost > self.budget {
            let mine = self.held(connection);
            let biggest = self
                .connections
                .keys()
                .map(|&other| (self.held(other), other))
                .max();
            let giver = match biggest {
                // After giving back, `other` still holds at least as much.
                Some((held, other)) if held >= mine + 2 * cost => other,
                _ if mine > 0 => connection,
                _ => return false,
            };
            self.remove_oldest(giver);
        }
        self.used += cost;
        true
    }

    fn expire(&mut self, connection: u64, now: Instant) {
        let expired: Vec<u64> = self
            .connections
            .get(&connection)
            .into_iter()
            .flatten()
            .filter(|(_, part)| part.deadline <= now)
            .map(|(id, _)| *id)
            .collect();
        for id in expired {
            self.remove(connection, id);
        }
    }
}

/// Reassembles Autachi VPN fragment frames for one connection.
pub(crate) struct FragmentReassembler {
    connection: u64,
    max_packet: usize,
    pool: Arc<Mutex<Pool>>,
}

impl FragmentReassembler {
    pub(crate) fn new(max_packet: usize) -> Self {
        Self::with_pool(max_packet, Arc::clone(&POOL))
    }

    fn with_pool(max_packet: usize, pool: Arc<Mutex<Pool>>) -> Self {
        Self {
            connection: NEXT_CONNECTION.fetch_add(1, Ordering::Relaxed),
            max_packet,
            pool,
        }
    }

    fn pool(&self) -> std::sync::MutexGuard<'_, Pool> {
        self.pool.lock().expect("fragment pool poisoned")
    }

    /// Returns the earliest expiry of an incomplete packet.
    pub(crate) fn deadline(&self) -> Option<Instant> {
        let pool = self.pool();
        let pending = pool.connections.get(&self.connection)?;
        pending.values().map(|part| part.deadline).min()
    }

    pub(crate) fn expire(&mut self, now: Instant) {
        self.pool().expire(self.connection, now);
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
        let connection = self.connection;
        let cost = self
            .max_packet
            .saturating_mul(2)
            .saturating_add(ASSEMBLY_OVERHEAD);
        let mut pool = self.pool();
        if total < 40
            || total > self.max_packet
            || payload.is_empty()
            || offset.checked_add(payload.len())? > total
        {
            pool.remove(connection, id);
            return None;
        }

        let existing = pool
            .connections
            .get(&connection)
            .and_then(|pending| pending.get(&id))
            .map(|part| part.packet.len());
        match existing {
            Some(len) if len != total => {
                pool.remove(connection, id);
                return None;
            }
            Some(_) => {}
            None => {
                if !pool.reserve(connection, cost) {
                    return None;
                }
                pool.connections.entry(connection).or_default().insert(
                    id,
                    Assembly {
                        packet: vec![0u8; total],
                        covered: vec![false; total],
                        received: 0,
                        fragments: 0,
                        deadline: now + REASSEMBLY_TIMEOUT,
                        cost,
                    },
                );
            }
        }

        let mut conflict = false;
        let mut complete = false;
        {
            let part = pool.connections.get_mut(&connection)?.get_mut(&id)?;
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
            pool.remove(connection, id);
            return None;
        }
        if complete {
            let part = pool.remove(connection, id)?;
            // The overlay is IPv6-only. Reject malformed payloads before they
            // enter the IPv6 parser and firewall.
            if part.packet.first()? >> 4 != 6 {
                return None;
            }
            return Some(Bytes::from(part.packet));
        }
        None
    }
}

impl Drop for FragmentReassembler {
    fn drop(&mut self) {
        let mut pool = self.pool();
        if let Some(pending) = pool.connections.remove(&self.connection) {
            pool.used -= pending.values().map(|part| part.cost).sum::<usize>();
        }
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
        assert!(reassembler.deadline().is_none());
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
        assert!(reassembler.deadline().is_none());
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

    /// Sends the first fragment of packet `id` on `reassembler`.
    fn first_fragment(reassembler: &mut FragmentReassembler, id: u64) {
        let encoded = encode_with_id(id, ipv6_packet(1280), 1162).unwrap();
        let now = Instant::now();
        assert!(
            reassembler
                .accept(encoded.datagrams()[0].clone(), now)
                .is_none()
        );
    }

    fn held(reassembler: &FragmentReassembler) -> usize {
        let pool = reassembler.pool();
        pool.connections
            .get(&reassembler.connection)
            .map_or(0, HashMap::len)
    }

    #[test]
    fn a_full_budget_is_split_fairly() {
        let cost = 2 * 1280 + ASSEMBLY_OVERHEAD;
        let pool = Arc::new(Mutex::new(Pool::new(4 * cost)));
        let mut a = FragmentReassembler::with_pool(1280, pool.clone());
        let mut b = FragmentReassembler::with_pool(1280, pool.clone());
        let mut c = FragmentReassembler::with_pool(1280, pool.clone());
        for id in 0..3 {
            first_fragment(&mut a, id);
        }
        first_fragment(&mut b, 10);
        assert_eq!((held(&a), held(&b)), (3, 1));

        // The budget is full: A holds the most, so it gives back.
        first_fragment(&mut c, 20);
        assert_eq!((held(&a), held(&b), held(&c)), (2, 1, 1));
        // Now taking from A would leave A with less: B and A replace their own.
        first_fragment(&mut b, 11);
        assert_eq!((held(&a), held(&b), held(&c)), (2, 1, 1));
        first_fragment(&mut a, 3);
        assert_eq!((held(&a), held(&b), held(&c)), (2, 1, 1));

        // At most MAX_PENDING per connection, even with room in the budget.
        drop((a, b, c));
        let mut d = FragmentReassembler::with_pool(1280, pool.clone());
        let pool = Arc::new(Mutex::new(Pool::new(100 * cost)));
        let mut e = FragmentReassembler::with_pool(1280, pool.clone());
        for id in 0..20 {
            first_fragment(&mut e, id);
        }
        assert_eq!(held(&e), MAX_PENDING);
        drop(e);
        assert_eq!(pool.lock().unwrap().used, 0, "dropping frees the memory");
        first_fragment(&mut d, 1);
        assert_eq!(held(&d), 1);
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
        assert!(reassembler.deadline().is_none());
        assert!(reassembler.accept(parts[1].clone(), now).is_none());
    }
}
