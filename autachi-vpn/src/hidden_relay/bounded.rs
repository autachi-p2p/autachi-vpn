//! A map with a maximum size that pushes out a random entry when it is full.
//!
//! Refusing new entries when full would let an attacker who keeps the map
//! full lock everybody else out.  Pushing out the oldest entry would let the
//! attacker push out a member's entry reliably by sending fast enough.  With a
//! random entry, a member's entry survives as long as the attacker's entries
//! do on average: e.g. with 4096 entries and 100,000 attacker packets per
//! second, about 40 ms, while a member's three handshake datagrams arrive
//! within a fraction of that.

use std::collections::HashMap;
use std::hash::Hash;

pub struct BoundedMap<K, V> {
    entries: Vec<(K, V)>,
    /// The position of each key in `entries`.
    index: HashMap<K, usize>,
    max: usize,
}

impl<K: Hash + Eq + Clone, V> BoundedMap<K, V> {
    pub fn new(max: usize) -> Self {
        assert!(max > 0);
        Self {
            entries: Vec::new(),
            index: HashMap::new(),
            max,
        }
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether at least half of the room is used, a sign of an attack.
    pub fn is_half_full(&self) -> bool {
        self.entries.len() >= self.max / 2
    }

    pub fn contains_key(&self, key: &K) -> bool {
        self.index.contains_key(key)
    }

    /// The value of `key`, inserting `value()` if it is missing.  If the map
    /// is full, a random entry makes room first and is returned as well.
    pub fn get_or_insert_with(
        &mut self,
        key: K,
        value: impl FnOnce() -> V,
    ) -> (&mut V, Option<(K, V)>) {
        if let Some(&at) = self.index.get(&key) {
            return (&mut self.entries[at].1, None);
        }
        let pushed_out = (self.entries.len() >= self.max)
            .then(|| self.remove_at(rand::random_range(0..self.entries.len())));
        self.index.insert(key.clone(), self.entries.len());
        self.entries.push((key, value()));
        let last = self.entries.len() - 1;
        (&mut self.entries[last].1, pushed_out)
    }

    pub fn remove(&mut self, key: &K) -> Option<V> {
        let at = *self.index.get(key)?;
        Some(self.remove_at(at).1)
    }

    /// Keeps only the entries for which `keep` returns `true`.
    pub fn retain(&mut self, mut keep: impl FnMut(&K, &mut V) -> bool) {
        self.entries.retain_mut(|(key, value)| keep(key, value));
        self.index = self
            .entries
            .iter()
            .enumerate()
            .map(|(at, (key, _))| (key.clone(), at))
            .collect();
    }

    fn remove_at(&mut self, at: usize) -> (K, V) {
        let removed = self.entries.swap_remove(at);
        self.index.remove(&removed.0);
        if let Some((moved, _)) = self.entries.get(at) {
            self.index.insert(moved.clone(), at);
        }
        removed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_map_pushes_out_a_random_entry() {
        let mut map = BoundedMap::new(3);
        for key in 0..3 {
            let (_, pushed_out) = map.get_or_insert_with(key, || key * 10);
            assert!(pushed_out.is_none());
        }
        // An existing key pushes out nothing.
        let (value, pushed_out) = map.get_or_insert_with(1, || 0);
        assert_eq!((*value, pushed_out), (10, None));

        let (_, pushed_out) = map.get_or_insert_with(3, || 30);
        let (key, value) = pushed_out.unwrap();
        assert_eq!(value, key * 10);
        assert_eq!(map.len(), 3);
        assert!(!map.contains_key(&key));
        for key in (0..4).filter(|other| *other != key) {
            assert!(map.contains_key(&key));
            assert_eq!(map.remove(&key), Some(key * 10));
        }
        assert_eq!(map.len(), 0);

        // Each entry gets pushed out sometimes.
        let mut seen = [false; 3];
        let mut map = BoundedMap::<usize, ()>::new(3);
        for _ in 0..200 {
            for key in 0..3 {
                map.get_or_insert_with(key, || ());
            }
            let (_, pushed_out) = map.get_or_insert_with(9, || ());
            seen[pushed_out.unwrap().0] = true;
            map.remove(&9);
        }
        assert_eq!(seen, [true; 3]);

        for key in 0..3 {
            map.get_or_insert_with(key, || ());
        }
        map.retain(|key, _| *key != 0);
        assert!(!map.contains_key(&0));
        assert_eq!(map.len(), 2);
        for key in 1..3 {
            assert_eq!(map.remove(&key), Some(()));
        }
    }
}
