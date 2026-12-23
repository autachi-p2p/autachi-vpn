//! Rate limits with a moving window: at most `max` events within any period
//! of length `per`.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv6Addr};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy)]
pub struct Limit {
    pub max: usize,
    pub per: Duration,
}

/// The times of the events accepted within the last `per`.
#[derive(Debug, Default)]
pub struct MovingWindow(VecDeque<Instant>);

impl MovingWindow {
    /// Whether another event is allowed now.  Only allowed events are
    /// remembered, so there are never more than `max` times.
    pub fn allow(&mut self, now: Instant, limit: Limit) -> bool {
        while self.0.front().is_some_and(|t| expired(*t, now, limit)) {
            self.0.pop_front();
        }
        if self.0.len() >= limit.max {
            return false;
        }
        self.0.push_back(now);
        true
    }
}

fn expired(time: Instant, now: Instant, limit: Limit) -> bool {
    now.duration_since(time) >= limit.per
}

/// One [`MovingWindow`] per sender: an IPv4 address or an IPv6 /64, because a
/// single device can usually pick any address of its /64.
#[derive(Debug, Default)]
pub struct SenderLimits(HashMap<IpAddr, MovingWindow>);

impl SenderLimits {
    /// Senders remembered at most, which bounds the memory.  When full, new
    /// senders are refused until [`Self::remove_expired`] makes room.
    const MAX_SENDERS: usize = 10_000;

    pub fn allow(&mut self, ip: IpAddr, now: Instant, limit: Limit) -> bool {
        let sender = match ip {
            IpAddr::V4(_) => ip,
            IpAddr::V6(v6) => Ipv6Addr::from_bits(v6.to_bits() & (!0 << 64)).into(),
        };
        if self.0.len() >= Self::MAX_SENDERS && !self.0.contains_key(&sender) {
            return false;
        }
        self.0.entry(sender).or_default().allow(now, limit)
    }

    /// Forgets senders without events within the last `limit.per`.
    pub fn remove_expired(&mut self, now: Instant, limit: Limit) {
        self.0
            .retain(|_, w| w.0.back().is_some_and(|t| !expired(*t, now, limit)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    const LIMIT: Limit = Limit {
        max: 2,
        per: Duration::from_secs(10),
    };

    #[test]
    fn moving_window() {
        let start = Instant::now();
        let mut window = MovingWindow::default();
        // (seconds since start, allowed)
        let events = [
            (0, true),
            (9, true),
            (9, false),
            // The event at 0 s has left the window, the one at 9 s has not.
            (10, true),
            (11, false),
            // Refused events don't count.
            (19, true),
            (20, true),
        ];
        for (secs, allowed) in events {
            let now = start + Duration::from_secs(secs);
            assert_eq!(window.allow(now, LIMIT), allowed, "at {secs} s");
        }
    }

    #[test]
    fn senders() {
        let now = Instant::now();
        let mut senders = SenderLimits::default();
        let events = [
            ("192.0.2.1", true),
            ("192.0.2.1", true),
            ("192.0.2.1", false),
            ("192.0.2.2", true),
            ("2001:db8:0:1::1", true),
            ("2001:db8:0:1::2", true),
            ("2001:db8:0:1::3", false),
            ("2001:db8:0:2::1", true),
        ];
        for (ip, allowed) in events {
            assert_eq!(senders.allow(ip.parse().unwrap(), now, LIMIT), allowed);
        }

        let mut next = u32::from(Ipv4Addr::new(10, 0, 0, 0));
        while senders.0.len() < SenderLimits::MAX_SENDERS {
            assert!(senders.allow(Ipv4Addr::from(next).into(), now, LIMIT));
            next += 1;
        }
        let new = Ipv4Addr::from(next).into();
        assert!(!senders.allow(new, now, LIMIT), "table full");
        assert!(senders.allow("192.0.2.2".parse().unwrap(), now, LIMIT));
        let later = now + LIMIT.per;
        senders.remove_expired(later, LIMIT);
        assert!(senders.0.is_empty());
        assert!(senders.allow(new, later, LIMIT));
    }
}
