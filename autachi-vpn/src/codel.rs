//! CoDel ("Controlled Delay", RFC 8289) active queue management for the
//! per-peer send queue.
//!
//! When the outer QUIC connection cannot keep up with the offered rate, the
//! per-peer queue fills up. Plain tail-drop then loses whole bursts of
//! consecutive packets once the queue is full, which inner TCP sees as a
//! multi-packet loss (often an RTO) and which only starts after the queue has
//! already added its full delay. CoDel instead watches how long packets wait
//! (their sojourn time). Once the wait stays above a target for a whole
//! interval, it drops (or ECN-marks) single packets at an increasing
//! rate until the standing queue is gone. Inner TCP then backs off after one
//! isolated loss, early and with a short queue.

use std::time::Duration;

use tokio::time::Instant;

use crate::packet::Packet;

/// Bounds of the CoDel interval: the time the queue delay must stay above
/// target before CoDel acts, and the base of its drop-rate control law. It
/// should be about the RTT of the flows through the queue: much shorter
/// over-drops on long paths, much longer reacts only after the queue has
/// already tail-dropped on short ones. The upper bound is RFC 8289's default.
pub const MIN_INTERVAL: Duration = Duration::from_millis(20);
pub const MAX_INTERVAL: Duration = Duration::from_millis(100);

/// Interval for a path with the given outer RTT: a few RTTs, within
/// [`MIN_INTERVAL`, `MAX_INTERVAL`]. The target is a tenth of the interval
/// (RFC 8289 recommends 5-10%).
pub fn interval_for_rtt(rtt: Duration) -> Duration {
    (rtt * 4).clamp(MIN_INTERVAL, MAX_INTERVAL)
}

/// What to do with a dequeued packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Send unchanged.
    Pass,
    /// Congestion signal: mark CE if the packet is ECN-capable, else drop.
    Signal,
}

/// CoDel state for one queue.
#[derive(Debug)]
pub struct Codel {
    target: Duration,
    interval: Duration,
    /// When the sojourn time first exceeded `TARGET` plus `INTERVAL`, or
    /// `None` while it is below `TARGET`.
    first_above: Option<Instant>,
    dropping: bool,
    drop_next: Instant,
    count: u32,
    last_count: u32,
}

impl Codel {
    /// Starts with the most conservative interval until the path RTT is
    /// known (see [`Codel::set_interval`]).
    pub fn new(now: Instant) -> Self {
        Self {
            target: MAX_INTERVAL / 10,
            interval: MAX_INTERVAL,
            first_above: None,
            dropping: false,
            drop_next: now,
            count: 0,
            last_count: 0,
        }
    }

    /// Decides the fate of a packet that is being dequeued.
    ///
    /// `sojourn` is how long it waited in the queue, `backlog` how many
    /// packets are still queued behind it.
    pub fn on_dequeue(&mut self, now: Instant, sojourn: Duration, backlog: usize) -> Verdict {
        let ok_to_drop = self.above_target(now, sojourn, backlog);
        if self.dropping {
            if !ok_to_drop {
                // Delay is back below target: leave the dropping state.
                self.dropping = false;
                return Verdict::Pass;
            }
            if now >= self.drop_next {
                self.count = self.count.saturating_add(1);
                self.drop_next = self.control_law(self.drop_next, self.count);
                return Verdict::Signal;
            }
            Verdict::Pass
        } else if ok_to_drop {
            self.dropping = true;
            // If we were dropping recently, resume near the previous drop
            // rate instead of starting over (RFC 8289 section 5.4).
            let delta = self.count.saturating_sub(self.last_count);
            self.count = if delta > 1
                && now.saturating_duration_since(self.drop_next) < self.interval * 16
            {
                delta
            } else {
                1
            };
            self.last_count = self.count;
            self.drop_next = self.control_law(now, self.count);
            Verdict::Signal
        } else {
            Verdict::Pass
        }
    }

    /// Adapts the interval (and target) to the current path, e.g. from the
    /// outer QUIC RTT via [`interval_for_rtt`].
    pub fn set_interval(&mut self, interval: Duration) {
        self.interval = interval;
        self.target = interval / 10;
    }

    fn above_target(&mut self, now: Instant, sojourn: Duration, backlog: usize) -> bool {
        // An almost empty queue cannot be a standing queue, whatever the
        // sojourn time of this packet (it may have waited behind a stalled
        // connection). RFC 8289 uses "less than one MTU of bytes queued".
        if sojourn < self.target || backlog == 0 {
            self.first_above = None;
            return false;
        }
        match self.first_above {
            None => {
                self.first_above = Some(now + self.interval);
                false
            }
            Some(deadline) => now >= deadline,
        }
    }

    /// Next drop time: `interval / sqrt(count)` after `t`.
    fn control_law(&self, t: Instant, count: u32) -> Instant {
        t + self.interval.div_f64(f64::from(count.max(1)).sqrt())
    }
}

/// Sets the ECN field of an ECN-capable IPv6 packet to CE (congestion
/// experienced). Returns false if the packet is not ECN-capable (Not-ECT) or
/// not IPv6; such packets must be dropped instead.
pub fn mark_ce(packet: &mut Packet) -> bool {
    let bytes = packet.as_bytes();
    if bytes.len() < 40 || bytes[0] >> 4 != 6 {
        return false;
    }
    // Traffic class is the 8 bits after the version; ECN is its low 2 bits,
    // which are bits 4-5 of the second byte. IPv6 has no header checksum.
    match (bytes[1] >> 4) & 0b11 {
        0b00 => false,
        0b11 => true,
        _ => {
            let mut data = bytes.to_vec();
            data[1] |= 0b0011_0000;
            *packet = Packet::new(data);
            true
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    #[test]
    fn short_delay_never_signals() {
        let start = Instant::now();
        let mut codel = Codel::new(start);
        for i in 0..10_000 {
            let now = start + Duration::from_micros(i * 100);
            assert_eq!(codel.on_dequeue(now, ms(9), 500), Verdict::Pass);
        }
    }

    #[test]
    fn standing_queue_signals_after_interval_then_faster() {
        let start = Instant::now();
        let mut codel = Codel::new(start);
        let mut signals = Vec::new();
        // One packet every 0.1 ms with a constant 20 ms standing queue.
        for i in 0..20_000u64 {
            let now = start + Duration::from_micros(i * 100);
            if codel.on_dequeue(now, ms(20), 1000) == Verdict::Signal {
                signals.push(now - start);
            }
        }
        assert!(
            signals[0] >= MAX_INTERVAL,
            "first signal at {:?}",
            signals[0]
        );
        assert!(signals[0] < MAX_INTERVAL + ms(1));
        // Second signal one interval later, then shrinking gaps (1/sqrt(n)).
        let gap1 = signals[1] - signals[0];
        let gap_late = signals[signals.len() - 1] - signals[signals.len() - 2];
        assert!(
            gap1 >= MAX_INTERVAL - ms(1) && gap1 <= MAX_INTERVAL + ms(1),
            "{gap1:?}"
        );
        assert!(gap_late < gap1 / 2, "{gap_late:?} vs {gap1:?}");
    }

    #[test]
    fn leaves_dropping_state_when_delay_recovers() {
        let start = Instant::now();
        let mut codel = Codel::new(start);
        let mut now = start;
        while codel.on_dequeue(now, ms(20), 1000) == Verdict::Pass {
            now += ms(1);
        }
        assert!(codel.dropping);
        now += ms(1);
        assert_eq!(codel.on_dequeue(now, ms(1), 1000), Verdict::Pass);
        assert!(!codel.dropping);
        // Below target again: a new interval must pass before the next signal.
        now += ms(1);
        assert_eq!(codel.on_dequeue(now, ms(20), 1000), Verdict::Pass);
    }

    #[test]
    fn empty_backlog_resets() {
        let start = Instant::now();
        let mut codel = Codel::new(start);
        for i in 0..1000u64 {
            let now = start + ms(i);
            assert_eq!(codel.on_dequeue(now, ms(50), 0), Verdict::Pass);
        }
    }

    #[test]
    fn interval_follows_rtt_within_bounds() {
        assert_eq!(interval_for_rtt(ms(1)), MIN_INTERVAL);
        assert_eq!(interval_for_rtt(ms(10)), ms(40));
        assert_eq!(interval_for_rtt(ms(80)), MAX_INTERVAL);

        // A LAN-scale interval reacts within 20 ms instead of 100 ms.
        let start = Instant::now();
        let mut codel = Codel::new(start);
        codel.set_interval(interval_for_rtt(ms(2)));
        let mut now = start;
        while codel.on_dequeue(now, ms(3), 1000) == Verdict::Pass {
            now += ms(1);
        }
        assert_eq!(now - start, MIN_INTERVAL);
    }

    fn ipv6_with_ecn(ecn: u8) -> Packet {
        let mut data = vec![0u8; 40];
        data[0] = 0x60;
        data[1] = ecn << 4 | 0x0a; // keep flow label bits intact
        Packet::new(data)
    }

    #[test]
    fn marks_ect_packets_ce() {
        for ecn in [0b01, 0b10, 0b11] {
            let mut packet = ipv6_with_ecn(ecn);
            assert!(mark_ce(&mut packet));
            assert_eq!(packet.as_bytes()[1], 0x3a);
            assert_eq!(packet.as_bytes()[0], 0x60);
        }
    }

    #[test]
    fn does_not_mark_not_ect_or_non_ipv6() {
        let mut packet = ipv6_with_ecn(0);
        assert!(!mark_ce(&mut packet));
        assert_eq!(packet.as_bytes()[1], 0x0a);
        let mut v4 = Packet::new(vec![0x45; 40]);
        assert!(!mark_ce(&mut v4));
        let mut short = Packet::new(vec![0x60; 10]);
        assert!(!mark_ce(&mut short));
    }
}
