//! Puts handshakes back together: a handshake is too big for one datagram, so it
//! arrives as [`FRAGMENTS`] separate datagrams, in any order and mixed with
//! those of other handshakes.

use super::bounded::BoundedMap;
use super::rate::{network, sender};
use iroh_utils::hidden_relay::handshake::{FRAGMENTS, HiddenRelayHandshakeId};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

/// How long an incomplete handshake waits for its remaining fragments.
const TIMEOUT: Duration = Duration::from_secs(3);
/// Incomplete handshakes kept at most, which bounds the memory.  When full, a
/// random one is forgotten (see [`BoundedMap`]).
const MAX_INCOMPLETE: usize = 4096;
/// Incomplete handshakes per sender.  A member sends one at a time, and a
/// new attempt at most every second, so 3 cover retries.  More would let a
/// single sender take a large part of the table.
const MAX_PER_SENDER: usize = 3;
/// Incomplete handshakes per IPv6 /48 together, as many as for ten senders,
/// so that an attacker with a /48 doesn't get 3 for each of its 65,536 /64s.
const MAX_PER_NETWORK: usize = 30;

type Key = (SocketAddr, HiddenRelayHandshakeId);

/// One handshake datagram's part of the message.
pub struct Chunk<'a> {
    pub msg_id: HiddenRelayHandshakeId,
    pub index: usize,
    pub chunk: &'a [u8],
}

/// The handshakes of which some fragments are still missing.
pub struct Reassembly {
    incomplete: BoundedMap<Key, Incomplete>,
    counts: Counts,
}

/// How many incomplete handshakes each [`sender`] and each IPv6 [`network`]
/// has.
#[derive(Default)]
struct Counts {
    senders: HashMap<IpAddr, usize>,
    networks: HashMap<IpAddr, usize>,
}

impl Counts {
    /// Counts one more for `ip`, unless its sender or network is at its limit.
    fn add(&mut self, ip: IpAddr) -> bool {
        let sender = sender(ip);
        let network = network(ip);
        if self
            .senders
            .get(&sender)
            .is_some_and(|n| *n >= MAX_PER_SENDER)
            || network.is_some_and(|network| {
                self.networks
                    .get(&network)
                    .is_some_and(|n| *n >= MAX_PER_NETWORK)
            })
        {
            return false;
        }
        *self.senders.entry(sender).or_default() += 1;
        if let Some(network) = network {
            *self.networks.entry(network).or_default() += 1;
        }
        true
    }

    /// Counts one less for `ip`.
    fn remove(&mut self, ip: IpAddr) {
        decrement(&mut self.senders, sender(ip));
        if let Some(network) = network(ip) {
            decrement(&mut self.networks, network);
        }
    }

    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.senders.is_empty() && self.networks.is_empty()
    }
}

fn decrement(counts: &mut HashMap<IpAddr, usize>, key: IpAddr) {
    if let Some(count) = counts.get_mut(&key) {
        *count -= 1;
        if *count == 0 {
            counts.remove(&key);
        }
    }
}

impl Default for Reassembly {
    fn default() -> Self {
        Self {
            incomplete: BoundedMap::new(MAX_INCOMPLETE),
            counts: Counts::default(),
        }
    }
}

struct Incomplete {
    /// The fragments received so far, by index.
    chunks: [Option<Vec<u8>>; FRAGMENTS],
    since: Instant,
}

impl Reassembly {
    /// Adds one fragment.  Returns the whole message if this was the last
    /// missing fragment of its handshake; otherwise keeps the fragment until the
    /// others arrive.
    pub fn add(&mut self, from: SocketAddr, fragment: Chunk, now: Instant) -> Option<Vec<u8>> {
        let key = (from, fragment.msg_id);
        if !self.incomplete.contains_key(&key) && !self.counts.add(from.ip()) {
            return None;
        }
        // The first fragment of a handshake creates the entry, the others find it.
        let (handshake, pushed_out) = self.incomplete.get_or_insert_with(key, || Incomplete {
            chunks: Default::default(),
            since: now,
        });
        handshake.chunks[fragment.index] = Some(fragment.chunk.to_vec());
        let complete = handshake.chunks.iter().all(Option::is_some);
        if let Some(((from, _), _)) = pushed_out {
            self.counts.remove(from.ip());
        }
        if !complete {
            // Fragments are still missing; a later call completes the handshake.
            return None;
        }
        let handshake = self.incomplete.remove(&key)?;
        self.counts.remove(from.ip());
        Some(handshake.chunks.into_iter().flatten().flatten().collect())
    }

    /// Whether the table is at least half full.
    pub fn is_half_full(&self) -> bool {
        self.incomplete.is_half_full()
    }

    /// Forgets handshakes whose remaining fragments didn't arrive in time.
    pub fn remove_expired(&mut self, now: Instant) {
        let counts = &mut self.counts;
        self.incomplete.retain(|(from, _), handshake| {
            let keep = now.duration_since(handshake.since) < TIMEOUT;
            if !keep {
                counts.remove(from.ip());
            }
            keep
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fragments_in_any_order() {
        let now = Instant::now();
        let mut reassembly = Reassembly::default();
        // (sender port, message id, fragment index, completed message)
        assert_eq!(FRAGMENTS, 3);
        let events: &[(u16, u8, usize, Option<&[u8]>)] = &[
            (1, 1, 0, None),
            (1, 2, 2, None),
            (1, 2, 1, None),
            // The same message id from another sender is another handshake.
            (2, 1, 1, None),
            (2, 1, 2, None),
            // A duplicate doesn't complete the handshake.
            (1, 1, 0, None),
            (1, 1, 2, None),
            (1, 1, 1, Some(&[0, 1, 2])),
            (1, 2, 0, Some(&[0, 1, 2])),
        ];
        for (port, id, index, message) in events {
            let from = SocketAddr::from(([192, 0, 2, 1], *port));
            let fragment = Chunk {
                msg_id: [*id; 8],
                index: *index,
                chunk: &[*index as u8],
            };
            assert_eq!(reassembly.add(from, fragment, now).as_deref(), *message);
        }
        assert_eq!(reassembly.incomplete.len(), 1);
        reassembly.remove_expired(now + TIMEOUT);
        assert_eq!(reassembly.incomplete.len(), 0);
        assert!(reassembly.counts.is_empty());
    }

    #[test]
    fn a_sender_gets_at_most_three_slots() {
        let now = Instant::now();
        let mut reassembly = Reassembly::default();
        let first = |id: u8| Chunk {
            msg_id: [id; 8],
            index: 0,
            chunk: &[0],
        };
        // Other ports and addresses of the same /64 count as the same sender.
        let ports = ["[2001:db8::1]:1", "[2001:db8::2]:2", "[2001:db8::3]:3"];
        for (id, from) in ports.iter().enumerate() {
            reassembly.add(from.parse().unwrap(), first(id as u8), now);
        }
        assert_eq!(reassembly.incomplete.len(), 3);
        reassembly.add("[2001:db8::4]:4".parse().unwrap(), first(9), now);
        assert_eq!(reassembly.incomplete.len(), 3, "fourth refused");
        reassembly.add("[2001:db8:0:1::1]:1".parse().unwrap(), first(9), now);
        assert_eq!(reassembly.incomplete.len(), 4, "another /64");

        // At most 30 per /48, however many /64s it uses; the 4 above are in
        // the same /48.
        for i in 2..40u16 {
            let from = SocketAddr::new(
                std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, i, 0, 0, 0, 1).into(),
                1,
            );
            reassembly.add(from, first(1), now);
        }
        assert_eq!(
            reassembly.counts.networks.values().sum::<usize>(),
            MAX_PER_NETWORK
        );
        assert_eq!(reassembly.incomplete.len(), MAX_PER_NETWORK);

        // A full table still accepts new handshakes, and the counts stay right.
        for i in 0..MAX_INCOMPLETE as u32 {
            let from = SocketAddr::from((
                std::net::Ipv4Addr::from(u32::from(std::net::Ipv4Addr::new(10, 0, 0, 0)) + i),
                1,
            ));
            reassembly.add(from, first(1), now);
        }
        assert_eq!(reassembly.incomplete.len(), MAX_INCOMPLETE);
        let counted: usize = reassembly.counts.senders.values().sum();
        assert_eq!(counted, MAX_INCOMPLETE);
        let networks: usize = reassembly.counts.networks.values().sum();
        assert!(networks <= MAX_PER_NETWORK);
        reassembly.remove_expired(now + TIMEOUT);
        assert!(reassembly.counts.is_empty());
    }
}
