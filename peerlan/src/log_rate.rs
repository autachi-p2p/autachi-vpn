//! Rate limiting for recurring log messages.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Allows one log message per interval, even when many callers race.
pub(crate) struct RateLimit {
    interval_secs: u64,
    last_secs: AtomicU64,
}

impl RateLimit {
    pub(crate) const fn new(interval: Duration) -> Self {
        Self {
            interval_secs: interval.as_secs(),
            last_secs: AtomicU64::new(0),
        }
    }

    /// Returns `true` for the caller that may log now.  The first call always
    /// wins; later calls within the interval are suppressed.
    pub(crate) fn allow(&self) -> bool {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let last = self.last_secs.load(Ordering::Relaxed);
        if !may_log(now, last, self.interval_secs) {
            return false;
        }
        self.last_secs
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    }
}

/// Whether a message last logged at `last_secs` may be logged at `now_secs`.
fn may_log(now_secs: u64, last_secs: u64, interval_secs: u64) -> bool {
    last_secs == 0 || now_secs.saturating_sub(last_secs) >= interval_secs
}

#[cfg(test)]
mod tests {
    use super::may_log;

    #[test]
    fn test_may_log() {
        let tests = [
            // now, last, interval, expected
            (100, 0, 60, true),
            (100, 100, 60, false),
            (159, 100, 60, false),
            (160, 100, 60, true),
            // A backwards clock jump stays quiet until time catches up.
            (50, 100, 60, false),
        ];
        for (now, last, interval, expected) in tests {
            assert_eq!(
                may_log(now, last, interval),
                expected,
                "may_log(now={now}, last={last}, interval={interval})"
            );
        }
    }
}
