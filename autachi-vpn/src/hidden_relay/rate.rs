//! Rate limits with a moving window: at most `max` events within any period
//! of length `per`.

use super::bounded::BoundedMap;
use std::collections::VecDeque;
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
        let allowed = self.has_room(now, limit);
        if allowed {
            self.0.push_back(now);
        }
        allowed
    }

    /// How many events are within the last `limit.per`.
    pub fn count(&mut self, now: Instant, limit: Limit) -> usize {
        self.has_room(now, limit);
        self.0.len()
    }

    /// Whether another event would be allowed now, without counting it.
    fn has_room(&mut self, now: Instant, limit: Limit) -> bool {
        while self.0.front().is_some_and(|t| expired(*t, now, limit)) {
            self.0.pop_front();
        }
        self.0.len() < limit.max
    }
}

fn expired(time: Instant, now: Instant, limit: Limit) -> bool {
    now.duration_since(time) >= limit.per
}

/// The sender of a packet from `ip`: the IPv4 address or the IPv6 /64,
/// because a single device can usually pick any address of its /64.
pub fn sender(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => Ipv6Addr::from_bits(v6.to_bits() & (!0 << 64)).into(),
    }
}

/// The IPv6 /48 of `ip`, the network that hosting providers and many ISPs
/// give one customer.  `None` for IPv4: a single address is scarce enough,
/// and grouping more would put many users behind carrier NAT together.
pub fn network(ip: IpAddr) -> Option<IpAddr> {
    match ip {
        IpAddr::V4(_) => None,
        IpAddr::V6(v6) => Some(Ipv6Addr::from_bits(v6.to_bits() & (!0 << 80)).into()),
    }
}

/// One [`MovingWindow`] per [`sender`], and a second, larger one per IPv6
/// [`network`].  Without the second one, an attacker with one /48 would have
/// 65,536 /64s, each with its own limit.  Example with 45 packets per /64 and
/// 450 per /48: one /64 gets 45 packets, all /64s of the /48 together 450.
pub struct SenderLimits {
    senders: BoundedMap<IpAddr, MovingWindow>,
    networks: BoundedMap<IpAddr, MovingWindow>,
    sender_limit: Limit,
    network_limit: Limit,
}

impl SenderLimits {
    /// Senders and networks remembered at most, which bounds the memory.
    /// When full, a random one is forgotten, so attackers with many addresses
    /// can't lock out new senders.  The forgotten one starts over with a full
    /// limit, so the limits only work against attackers with few networks.
    const MAX_SENDERS: usize = 10_000;

    pub fn new(sender_limit: Limit, network_limit: Limit) -> Self {
        Self {
            senders: BoundedMap::new(Self::MAX_SENDERS),
            networks: BoundedMap::new(Self::MAX_SENDERS),
            sender_limit,
            network_limit,
        }
    }

    /// Whether a packet from `ip` is within both limits.  Only allowed
    /// packets count.
    pub fn allow(&mut self, ip: IpAddr, now: Instant) -> bool {
        let sender = sender(ip);
        let (window, _) = self
            .senders
            .get_or_insert_with(sender, MovingWindow::default);
        if !window.has_room(now, self.sender_limit) {
            return false;
        }
        if let Some(network) = network(ip) {
            let (window, _) = self
                .networks
                .get_or_insert_with(network, MovingWindow::default);
            if !window.allow(now, self.network_limit) {
                return false;
            }
        }
        let (window, _) = self
            .senders
            .get_or_insert_with(sender, MovingWindow::default);
        window.allow(now, self.sender_limit)
    }

    /// Whether a table is at least half full.
    pub fn is_half_full(&self) -> bool {
        self.senders.is_half_full() || self.networks.is_half_full()
    }

    /// Forgets senders and networks without packets within their limit's
    /// period.
    pub fn remove_expired(&mut self, now: Instant) {
        for (map, limit) in [
            (&mut self.senders, self.sender_limit),
            (&mut self.networks, self.network_limit),
        ] {
            map.retain(|_, w| w.0.back().is_some_and(|t| !expired(*t, now, limit)));
        }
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
        let network_limit = Limit {
            max: 3,
            per: LIMIT.per,
        };
        let mut senders = SenderLimits::new(LIMIT, network_limit);
        // 2 per IPv4 address or /64, 3 per /48.
        let events = [
            ("192.0.2.1", true),
            ("192.0.2.1", true),
            ("192.0.2.1", false),
            ("192.0.2.2", true),
            ("2001:db8:0:1::1", true),
            ("2001:db8:0:1::2", true),
            ("2001:db8:0:1::3", false),
            ("2001:db8:0:2::1", true),
            // The /48 is used up, also for its /64s that sent nothing yet.
            ("2001:db8:0:3::1", false),
            ("2001:db8:0:2::1", false),
            // Another /48 has its own limit.
            ("2001:db8:1::1", true),
        ];
        for (ip, allowed) in events {
            assert_eq!(senders.allow(ip.parse().unwrap(), now), allowed, "{ip}");
        }

        let mut next = u32::from(Ipv4Addr::new(10, 0, 0, 0));
        while senders.senders.len() < SenderLimits::MAX_SENDERS {
            assert!(senders.allow(Ipv4Addr::from(next).into(), now));
            next += 1;
        }
        // A full table still lets new senders in.
        let new = Ipv4Addr::from(next).into();
        assert!(senders.allow(new, now), "table full");
        assert_eq!(senders.senders.len(), SenderLimits::MAX_SENDERS);
        senders.remove_expired(now + LIMIT.per);
        assert_eq!(senders.senders.len(), 0);
        assert_eq!(senders.networks.len(), 0);
    }
}
