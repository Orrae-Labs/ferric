//! How often a peer may do what costs this endpoint more than the peer.

use std::time::{Duration, Instant};

/// A thousandth of an event, so that a slow refill adds up.
const PARTS: u64 = 1000;

/// Allows a burst of events, and then as many as the refill gives back. A
/// connection that lives long thus never runs out through rare events.
pub(super) struct RateBudget {
    burst: u64,
    per_second: u64,
    /// In thousandths of an event.
    left: u64,
    updated: Instant,
}

impl RateBudget {
    pub(super) const fn new(burst: u64, per_second: u64, now: Instant) -> Self {
        Self {
            burst,
            per_second,
            left: burst.saturating_mul(PARTS),
            updated: now,
        }
    }

    /// A budget for stream resets, which gives back up to 33 a second.
    pub(super) fn for_resets(burst: usize, now: Instant) -> Self {
        let burst = u64::try_from(burst).unwrap_or(u64::MAX);
        Self::new(burst, burst.clamp(1, 33), now)
    }

    /// Counts one event. Returns whether the peer stays within the budget.
    pub(super) fn take(&mut self, now: Instant) -> bool {
        // One event a second gives back one thousandth a millisecond. The rest
        // of a millisecond counts next time.
        let elapsed = now.saturating_duration_since(self.updated).as_millis();
        let elapsed = u64::try_from(elapsed).unwrap_or(u64::MAX);
        self.updated = self
            .updated
            .checked_add(Duration::from_millis(elapsed))
            .unwrap_or(now);
        let refill = elapsed.saturating_mul(self.per_second);
        let full = self.burst.saturating_mul(PARTS);
        self.left = self.left.saturating_add(refill).min(full);
        if self.left < PARTS {
            return false;
        }
        self.left -= PARTS;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_burst_then_the_refill() {
        let start = Instant::now();
        let mut budget = RateBudget::new(5, 2, start);
        let taken = (0..10).filter(|_| budget.take(start)).count();
        assert_eq!(taken, 5);
        let mut now = start;
        // Polled far more often than it refills.
        let taken = (0..20_000)
            .filter(|_| {
                now += Duration::from_micros(500);
                budget.take(now)
            })
            .count();
        assert_eq!(taken, 20, "two a second for ten seconds");
        now += Duration::from_secs(3600);
        let taken = (0..10).filter(|_| budget.take(now)).count();
        assert_eq!(taken, 5, "no more than the burst");
    }

    #[test]
    fn rare_events_never_exhaust_it() {
        let mut now = Instant::now();
        let mut budget = RateBudget::for_resets(20, now);
        for _ in 0..100_000 {
            now += Duration::from_secs(1);
            assert!(budget.take(now));
        }
        let mut none = RateBudget::for_resets(0, now);
        assert!(!none.take(now + Duration::from_secs(10)));
    }
}
