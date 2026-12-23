//! Puts handshakes back together: a handshake is too big for one datagram, so it
//! arrives as [`FRAGMENTS`] separate datagrams, in any order and mixed with
//! those of other handshakes.

use iroh_utils::hidden_relay::handshake::{
    FRAGMENTS, HiddenRelayHandshakeFragment, HiddenRelayHandshakeId,
};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

/// How long an incomplete handshake waits for its remaining fragments.
const TIMEOUT: Duration = Duration::from_secs(3);
/// Incomplete handshakes kept at most, which bounds the memory.
const MAX_INCOMPLETE: usize = 4096;

/// The handshakes of which some fragments are still missing.
#[derive(Default)]
pub struct Reassembly {
    incomplete: HashMap<(SocketAddr, HiddenRelayHandshakeId), Incomplete>,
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
    pub fn add(
        &mut self,
        from: SocketAddr,
        fragment: HiddenRelayHandshakeFragment,
        now: Instant,
    ) -> Option<Vec<u8>> {
        let key = (from, fragment.msg_id);
        if self.incomplete.len() >= MAX_INCOMPLETE && !self.incomplete.contains_key(&key) {
            self.remove_expired(now);
            if self.incomplete.len() >= MAX_INCOMPLETE {
                return None;
            }
        }
        // The first fragment of a handshake creates the entry, the others find it.
        let handshake = self.incomplete.entry(key).or_insert_with(|| Incomplete {
            chunks: Default::default(),
            since: now,
        });
        handshake.chunks[fragment.index] = Some(fragment.chunk.to_vec());
        if handshake.chunks.iter().any(Option::is_none) {
            // Fragments are still missing; a later call completes the handshake.
            return None;
        }
        let handshake = self.incomplete.remove(&key)?;
        Some(handshake.chunks.into_iter().flatten().flatten().collect())
    }

    /// Forgets handshakes whose remaining fragments didn't arrive in time.
    pub fn remove_expired(&mut self, now: Instant) {
        self.incomplete
            .retain(|_, handshake| now.duration_since(handshake.since) < TIMEOUT);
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
            let fragment = HiddenRelayHandshakeFragment {
                msg_id: [*id; 8],
                index: *index,
                chunk: &[*index as u8],
            };
            assert_eq!(reassembly.add(from, fragment, now).as_deref(), *message);
        }
        assert_eq!(reassembly.incomplete.len(), 1);
        reassembly.remove_expired(now + TIMEOUT);
        assert!(reassembly.incomplete.is_empty());
    }
}
