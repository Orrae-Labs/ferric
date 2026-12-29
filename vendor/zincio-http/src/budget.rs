//! How often a peer may do what costs this endpoint more than the peer.

use std::time::{Duration, Instant};

/// A thousandth of an event, so that a slow refill adds up.
const PARTS: u64 = 1000;

/// How many requests may end in a burst before their response by default. The
/// connection of a proxy carries the cancellations of all its users, so this is
/// much more than one browser needs. `nghttp2` has the same default.
pub(crate) const DEFAULT_UNANSWERED_RESETS: usize = 1000;

/// How many frames without an effect a peer may send for each request.
pub(crate) const IGNORED_PER_REQUEST: u64 = 16;

/// Allows a burst of events, and then as many as the refill gives back. A
/// connection that lives long thus never runs out through rare events.
#[derive(Debug)]
pub(crate) struct RateBudget {
    burst: u64,
    per_second: u64,
    /// In thousandths of an event.
    left: u64,
    updated: Instant,
}

impl RateBudget {
    pub(crate) const fn new(burst: u64, per_second: u64, now: Instant) -> Self {
        Self {
            burst,
            per_second,
            left: burst.saturating_mul(PARTS),
            updated: now,
        }
    }

    /// A budget for stream resets, which gives back up to 33 a second.
    pub(crate) fn for_resets(burst: usize, now: Instant) -> Self {
        let burst = u64::try_from(burst).unwrap_or(u64::MAX);
        Self::new(burst, burst.clamp(1, 33), now)
    }

    /// A budget for frames that are read and ignored, or do next to nothing,
    /// and that no window limits. Clients send a few with each request, which
    /// [`give`](Self::give) allows for.
    pub(crate) const fn for_ignored_frames(now: Instant) -> Self {
        Self::new(10_000, 1000, now)
    }

    /// Allows `events` more, because the peer did something that goes with
    /// them.
    #[inline]
    pub(crate) const fn give(&mut self, events: u64) {
        self.left = self.left.saturating_add(events.saturating_mul(PARTS));
    }

    /// Counts one event. Returns whether the peer stays within the budget.
    #[inline]
    pub(crate) fn take(&mut self, now: Instant) -> bool {
        self.take_many(1, now)
    }

    /// Counts several events.
    pub(crate) fn take_many(&mut self, events: u64, now: Instant) -> bool {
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
        let Some(left) = self.left.checked_sub(events.saturating_mul(PARTS)) else {
            return false;
        };
        self.left = left;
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
    fn what_is_given_counts_up_to_the_burst() {
        let start = Instant::now();
        let mut budget = RateBudget::new(5, 1, start);
        assert!(budget.take_many(5, start));
        budget.give(2);
        assert!(budget.take_many(2, start));
        assert!(!budget.take(start));
        budget.give(100);
        assert!(!budget.take_many(6, start));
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
