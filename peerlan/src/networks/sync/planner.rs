//! Peer selection: which seeds/servers this node keeps connections to.
//!
//! The planner is pure state. It only decides which peers are selected;
//! every live connection then exchanges all networks the two peers share.

use super::super::Fingerprint;
use iroh::EndpointId;
use rand::RngExt;
use rand::seq::SliceRandom;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;
use tokio::time::Instant;

/// Random seeds/servers selected per network by full-state nodes.
pub(super) const MAX_SELECTED_PEERS: usize = 3;
const SWITCH_INTERVAL: Duration = Duration::from_secs(30 * 60);
const SWITCH_JITTER: Duration = Duration::from_secs(5 * 60);
/// A failed (network, peer) pair is not used again before this delay.
pub(super) const PEER_COOLDOWN: Duration = Duration::from_secs(3);
/// A failed slot waits this long before switching to another peer, so a
/// series of broken peers cannot burn CPU and battery in bursts. Doubles
/// with every further failure of the slot up to `MAX_FAILOVER_DELAY`.
pub(super) const FAILOVER_DELAY: Duration = Duration::from_secs(1);
pub(super) const MAX_FAILOVER_DELAY: Duration = Duration::from_secs(60);

/// Planning facts for one network that may sync right now.
#[derive(Clone, Debug)]
pub(super) struct ActiveZone {
    /// Selected peer slots (three for seeds/servers, one for clients).
    pub(super) slots: usize,
    /// Seeds and DNS-listed servers other than this node.
    pub(super) candidates: BTreeSet<EndpointId>,
}

#[derive(Clone, Debug)]
pub(super) struct Slot {
    pub(super) peer: Option<EndpointId>,
    pub(super) next_rotation: Instant,
    /// An empty slot is not filled before this instant.
    pub(super) retry_at: Instant,
    /// Delay applied after the slot's next failure.
    pub(super) backoff: Duration,
}

impl Slot {
    fn new(now: Instant) -> Self {
        Self {
            peer: None,
            next_rotation: now,
            retry_at: now,
            backoff: FAILOVER_DELAY,
        }
    }
}

#[derive(Default)]
pub(super) struct SyncPlanner {
    /// Selected peer slots per network; peers are unique within a network.
    pub(super) slots: BTreeMap<Fingerprint, Vec<Slot>>,
    /// Failed (network, peer) pairs that must not be used before the instant.
    avoided: BTreeMap<(Fingerprint, EndpointId), Instant>,
}

impl SyncPlanner {
    /// Updates the slots and returns the selected peers.
    pub(super) fn plan(
        &mut self,
        active: &BTreeMap<Fingerprint, ActiveZone>,
        now: Instant,
    ) -> BTreeSet<EndpointId> {
        self.slots.retain(|zone, _| active.contains_key(zone));
        self.avoided
            .retain(|(zone, _), until| active.contains_key(zone) && *until > now);
        for (zone, plan) in active {
            let candidates = plan
                .candidates
                .iter()
                .copied()
                .filter(|peer| self.is_usable(*zone, *peer))
                .collect();
            let slots = self.slots.entry(*zone).or_default();
            slots.resize_with(plan.slots, || Slot::new(now));
            fill_slots(slots, candidates, now);
        }
        self.slots
            .values()
            .flatten()
            .filter_map(|slot| slot.peer)
            .collect()
    }

    /// Whether `peer` may currently carry `zone`.
    pub(super) fn is_usable(&self, zone: Fingerprint, peer: EndpointId) -> bool {
        !self.avoided.contains_key(&(zone, peer))
    }

    /// Asks every selected slot of the network to rotate to an unused peer.
    pub(super) fn zone_updated(&mut self, zone: Fingerprint, now: Instant) {
        for slot in self.slots.get_mut(&zone).into_iter().flatten() {
            slot.next_rotation = now;
        }
    }

    /// `peer` failed for `zone`: its slot switches to another peer after the
    /// slot's failover delay, and `peer` is avoided for `PEER_COOLDOWN`.
    pub(super) fn fail(&mut self, zone: Fingerprint, peer: EndpointId, now: Instant) {
        for slot in self.slots.get_mut(&zone).into_iter().flatten() {
            if slot.peer == Some(peer) {
                slot.peer = None;
                slot.retry_at = now + slot.backoff;
                slot.backoff = (slot.backoff * 2).min(MAX_FAILOVER_DELAY);
            }
        }
        self.avoided.insert((zone, peer), now + PEER_COOLDOWN);
    }

    /// `peer` serves `zone`: reset its slot's failover delay.
    pub(super) fn succeeded(&mut self, zone: Fingerprint, peer: EndpointId) {
        for slot in self.slots.get_mut(&zone).into_iter().flatten() {
            if slot.peer == Some(peer) {
                slot.backoff = FAILOVER_DELAY;
            }
        }
    }

    pub(super) fn remove_zone(&mut self, zone: Fingerprint) {
        self.slots.remove(&zone);
        self.avoided.retain(|(avoided, _), _| *avoided != zone);
    }

    /// The next instant at which planning may change the selection.
    pub(super) fn next_deadline(&self, now: Instant) -> Option<Instant> {
        let slots = self.slots.values().flatten().filter_map(|slot| {
            if slot.peer.is_some() {
                Some(slot.next_rotation)
            } else {
                (slot.retry_at > now).then_some(slot.retry_at)
            }
        });
        slots.chain(self.avoided.values().copied()).min()
    }

    pub(super) fn clear(&mut self) {
        self.slots.clear();
        self.avoided.clear();
    }
}

/// Keeps the slots' peers among `candidates` (unique per network), fills
/// empty slots whose retry delay has passed and moves slots whose rotation
/// is due to an unused peer if possible.
fn fill_slots(slots: &mut [Slot], mut candidates: Vec<EndpointId>, now: Instant) {
    candidates.shuffle(&mut rand::rng());
    for slot in slots.iter_mut() {
        // A peer that left the candidates did not fail: replace it right away.
        if slot.peer.is_some_and(|peer| !candidates.contains(&peer)) {
            slot.peer = None;
            slot.retry_at = now;
        }
    }
    for index in 0..slots.len() {
        let slot = &slots[index];
        let rotation_due = slot.peer.is_some() && slot.next_rotation <= now;
        let waiting = slot.peer.is_none() && slot.retry_at > now;
        if (slot.peer.is_some() && !rotation_due) || waiting {
            continue;
        }
        let taken: BTreeSet<EndpointId> = slots.iter().filter_map(|slot| slot.peer).collect();
        let slot = &mut slots[index];
        if let Some(peer) = candidates.iter().find(|peer| !taken.contains(*peer)) {
            slot.peer = Some(*peer);
            slot.next_rotation = now + switch_delay();
        } else if rotation_due {
            slot.next_rotation = now + switch_delay();
        }
    }
}

fn switch_delay() -> Duration {
    SWITCH_INTERVAL + Duration::from_secs(rand::rng().random_range(0..=SWITCH_JITTER.as_secs()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use iroh::SecretKey;

    fn peers(count: u8) -> Vec<EndpointId> {
        (1..=count)
            .map(|i| SecretKey::from_bytes(&[i; 32]).public())
            .collect()
    }

    fn slot(peer: Option<EndpointId>, next_rotation: Instant) -> Slot {
        Slot {
            peer,
            next_rotation,
            retry_at: next_rotation,
            backoff: FAILOVER_DELAY,
        }
    }

    #[test]
    fn fill_slots_keeps_peers_unique_and_rotates_due_slots() {
        let peers = peers(4);
        let now = Instant::now();
        let later = now + Duration::from_secs(3600);
        // (slots, candidates, peers that must stay, filled count)
        let tests = [
            (vec![slot(None, now); 3], peers.clone(), vec![], 3),
            (vec![slot(None, now); 3], peers[..2].to_vec(), vec![], 2),
            (
                vec![slot(Some(peers[0]), later)],
                peers.clone(),
                vec![peers[0]],
                1,
            ),
            (
                vec![slot(Some(peers[0]), now)],
                peers[..1].to_vec(),
                vec![peers[0]],
                1,
            ),
            (
                vec![slot(Some(peers[3]), later)],
                peers[..1].to_vec(),
                vec![peers[0]],
                1,
            ),
            // An empty slot waits for its retry delay.
            (vec![slot(None, later)], peers.clone(), vec![], 0),
        ];
        for (mut slots, candidates, kept, filled) in tests {
            let before = slots.clone();
            fill_slots(&mut slots, candidates.clone(), now);
            let selected: Vec<EndpointId> = slots.iter().filter_map(|slot| slot.peer).collect();
            let unique: BTreeSet<EndpointId> = selected.iter().copied().collect();
            assert_eq!(unique.len(), selected.len(), "unique peers: {before:?}");
            assert_eq!(selected.len(), filled, "filled slots: {before:?}");
            assert!(selected.iter().all(|peer| candidates.contains(peer)));
            assert!(
                kept.iter().all(|peer| selected.contains(peer)),
                "{before:?}"
            );
        }

        let mut slots = vec![slot(Some(peers[0]), now)];
        fill_slots(&mut slots, peers.clone(), now);
        assert_ne!(slots[0].peer, Some(peers[0]), "a due slot must rotate");
    }

    #[test]
    fn servers_select_three_peers_and_clients_one() {
        let peers = peers(5);
        let now = Instant::now();
        let server_zone = Fingerprint::from_bytes([1; 32]);
        let client_zone = Fingerprint::from_bytes([2; 32]);
        let mut planner = SyncPlanner::default();
        let active = BTreeMap::from([
            (
                server_zone,
                ActiveZone {
                    slots: MAX_SELECTED_PEERS,
                    candidates: peers.iter().copied().collect(),
                },
            ),
            (
                client_zone,
                ActiveZone {
                    slots: 1,
                    candidates: peers.iter().copied().collect(),
                },
            ),
        ]);
        planner.plan(&active, now);
        let filled = |zone| {
            planner.slots[&zone]
                .iter()
                .filter(|slot| slot.peer.is_some())
                .count()
        };
        assert_eq!(filled(server_zone), 3);
        assert_eq!(filled(client_zone), 1);
    }

    #[test]
    fn failed_slot_waits_before_switching_and_backs_off() {
        let peers = peers(3);
        let zone = Fingerprint::from_bytes([1; 32]);
        let active = BTreeMap::from([(
            zone,
            ActiveZone {
                slots: 1,
                candidates: peers.iter().copied().collect(),
            },
        )]);
        let now = Instant::now();
        let mut planner = SyncPlanner::default();
        let first = *planner.plan(&active, now).first().unwrap();

        planner.fail(zone, first, now);
        assert!(planner.plan(&active, now).is_empty(), "no immediate switch");
        assert_eq!(planner.next_deadline(now), Some(now + FAILOVER_DELAY));

        let later = now + FAILOVER_DELAY;
        let second = *planner.plan(&active, later).first().unwrap();
        assert_ne!(second, first, "the failed peer is still cooling down");

        planner.fail(zone, second, later);
        assert!(planner.plan(&active, later + FAILOVER_DELAY).is_empty());
        let third = planner.plan(&active, later + FAILOVER_DELAY * 2);
        assert_eq!(third.len(), 1, "the second failure waits twice as long");

        let peer = *third.first().unwrap();
        planner.succeeded(zone, peer);
        assert_eq!(planner.slots[&zone][0].backoff, FAILOVER_DELAY);
    }
}
