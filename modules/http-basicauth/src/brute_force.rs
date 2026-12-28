//! Brute-force protection engine for HTTP Basic Authentication.
//!
//! Tracks failed authentication attempts per client IP address and locks out
//! addresses that reach the configured threshold within a sliding time window.

use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use dashmap::DashMap;
use rustc_hash::FxBuildHasher;

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct BruteForceLimits {
    /// The failed attempt within the window that triggers the lockout.
    pub max_attempts: usize,
    pub lockout_duration_secs: u64,
    pub window_secs: u64,
}

impl BruteForceLimits {
    /// The longest `lockout_duration` and `window`, 100 years. An `Instant` can
    /// represent it, which is not true of every number of seconds.
    pub(crate) const MAX_DURATION_SECS: u64 = 100 * 365 * 24 * 60 * 60;

    const DEFAULT_MAX_ATTEMPTS: usize = 5;
    const DEFAULT_LOCKOUT_DURATION_SECS: u64 = 900; // 15 minutes
    const DEFAULT_WINDOW_SECS: u64 = 300; // 5 minutes
}

impl Default for BruteForceLimits {
    fn default() -> Self {
        Self {
            max_attempts: Self::DEFAULT_MAX_ATTEMPTS,
            lockout_duration_secs: Self::DEFAULT_LOCKOUT_DURATION_SECS,
            window_secs: Self::DEFAULT_WINDOW_SECS,
        }
    }
}

/// Failed attempts of one client IP address.
#[derive(Debug)]
struct AttemptTracker {
    /// Times of the failed attempts. Concurrent failures can add them out of
    /// order, because each request reads the clock before it takes the lock.
    attempts: Vec<Instant>,
    /// Stays set after the lockout has expired, until the tracker is dropped or
    /// replaced.
    locked_until: Option<Instant>,
}

impl AttemptTracker {
    const fn new() -> Self {
        Self {
            attempts: Vec::new(),
            locked_until: None,
        }
    }

    fn prune_attempts(&mut self, now: Instant, window: Duration) {
        self.attempts.retain(|&t| is_within(t, now, window));
    }

    fn is_locked(&self, now: Instant) -> bool {
        self.locked_until.is_some_and(|until| now < until)
    }

    fn is_lockout_expired(&self, now: Instant) -> bool {
        self.locked_until.is_some_and(|until| now >= until)
    }

    fn retry_after(&self, now: Instant) -> Option<Duration> {
        self.locked_until
            .and_then(|until| until.checked_duration_since(now))
    }

    /// Returns `true` if this failure starts a lockout.
    fn record_failure(
        &mut self,
        now: Instant,
        max_attempts: usize,
        lockout_duration: Duration,
    ) -> bool {
        self.attempts.push(now);

        if self.attempts.len() >= max_attempts && self.locked_until.is_none() {
            // `BruteForceEngine::new` limits the duration to one that fits.
            self.locked_until = Some(now.checked_add(lockout_duration).unwrap_or(now));
            true
        } else {
            false
        }
    }

    /// Whether dropping this tracker would lose a lockout or a counted attempt.
    fn is_needed(&self, now: Instant, window: Duration) -> bool {
        self.is_locked(now) || self.attempts.iter().any(|&t| is_within(t, now, window))
    }
}

/// Compares ages, because the start of a window longer than the uptime may not be
/// representable as an `Instant`.
fn is_within(attempt: Instant, now: Instant, window: Duration) -> bool {
    now.saturating_duration_since(attempt) <= window
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct BruteForceEngine {
    trackers: DashMap<IpAddr, AttemptTracker, FxBuildHasher>,
    limits: BruteForceLimits,
    /// The failure that takes this to zero evicts stale trackers and resets it to
    /// the number of trackers left (at least `MIN_FAILURES_PER_SWEEP`), so sweeping
    /// costs amortised O(1) per failure.
    failures_until_sweep: AtomicUsize,
}

impl BruteForceEngine {
    const MIN_FAILURES_PER_SWEEP: usize = 64;

    pub(crate) fn new(mut limits: BruteForceLimits) -> Self {
        for secs in [&mut limits.lockout_duration_secs, &mut limits.window_secs] {
            *secs = (*secs).min(BruteForceLimits::MAX_DURATION_SECS);
        }
        Self {
            trackers: DashMap::with_hasher(FxBuildHasher),
            limits,
            failures_until_sweep: AtomicUsize::new(Self::MIN_FAILURES_PER_SWEEP),
        }
    }

    /// The time left until the lockout of `ip` expires. `None` if `ip` is not
    /// locked out.
    pub(crate) fn retry_after(&self, ip: IpAddr, now: Instant) -> Option<Duration> {
        self.trackers.get(&ip.to_canonical())?.retry_after(now)
    }

    pub(crate) fn is_locked(&self, ip: IpAddr, now: Instant) -> bool {
        let ip = ip.to_canonical();
        let Some(tracker) = self.trackers.get(&ip) else {
            return false;
        };
        if tracker.is_locked(now) {
            return true;
        }
        let lockout_expired = tracker.is_lockout_expired(now);
        // `remove_if` deadlocks while this thread holds a guard of the same shard.
        drop(tracker);
        if lockout_expired {
            self.trackers
                .remove_if(&ip, |_, tracker| tracker.is_lockout_expired(now));
        }

        false
    }

    /// Returns `true` if `ip` is locked out after this failure.
    pub(crate) fn record_failure(&self, ip: IpAddr, now: Instant) -> bool {
        if self.failures_until_sweep.fetch_sub(1, Ordering::Relaxed) == 1 {
            self.evict_stale(now);
            self.failures_until_sweep.store(
                self.trackers.len().max(Self::MIN_FAILURES_PER_SWEEP),
                Ordering::Relaxed,
            );
        }

        let window = Duration::from_secs(self.limits.window_secs);
        let mut tracker = self
            .trackers
            .entry(ip.to_canonical())
            .or_insert_with(AttemptTracker::new);
        // An expired lockout ends its attempt history. If it stayed, later
        // failures could not start a new lockout.
        if tracker.is_lockout_expired(now) || !tracker.is_needed(now, window) {
            *tracker = AttemptTracker::new();
        }
        tracker.prune_attempts(now, window);

        // Concurrent requests pass `is_locked` before the failure that locks the IP.
        if tracker.is_locked(now) {
            return true;
        }

        let lockout_duration = Duration::from_secs(self.limits.lockout_duration_secs);
        tracker.record_failure(now, self.limits.max_attempts, lockout_duration)
    }

    fn evict_stale(&self, now: Instant) {
        let window = Duration::from_secs(self.limits.window_secs);
        self.trackers
            .retain(|_, tracker| tracker.is_needed(now, window));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_test_limits() -> BruteForceLimits {
        BruteForceLimits {
            max_attempts: 3,
            lockout_duration_secs: 60,
            window_secs: 10,
        }
    }

    #[test]
    fn allows_attempts_below_threshold() {
        let engine = BruteForceEngine::new(make_test_limits());
        let now = Instant::now();

        assert!(!engine.is_locked("127.0.0.1".parse().unwrap(), now));
        engine.record_failure("127.0.0.1".parse().unwrap(), now);
        assert!(!engine.is_locked("127.0.0.1".parse().unwrap(), now));
        engine.record_failure("127.0.0.1".parse().unwrap(), now);
        assert!(!engine.is_locked("127.0.0.1".parse().unwrap(), now));
    }

    #[test]
    fn locks_after_max_attempts() {
        let engine = BruteForceEngine::new(make_test_limits());
        let now = Instant::now();

        engine.record_failure("127.0.0.1".parse().unwrap(), now);
        engine.record_failure("127.0.0.1".parse().unwrap(), now);
        let locked = engine.record_failure("127.0.0.1".parse().unwrap(), now);

        assert!(locked, "IP should be locked after 3 failures");
        assert!(engine.is_locked("127.0.0.1".parse().unwrap(), now));
    }

    #[test]
    fn different_users_tracked_separately() {
        let engine = BruteForceEngine::new(make_test_limits());
        let now = Instant::now();

        engine.record_failure("127.0.0.1".parse().unwrap(), now);
        engine.record_failure("127.0.0.1".parse().unwrap(), now);
        engine.record_failure("127.0.0.1".parse().unwrap(), now);

        assert!(engine.is_locked("127.0.0.1".parse().unwrap(), now));
        assert!(!engine.is_locked("127.0.0.2".parse().unwrap(), now));
    }

    #[test]
    fn stale_trackers_are_evicted() {
        let engine = BruteForceEngine::new(make_test_limits());
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        let first_failure = Instant::now();
        engine.record_failure(ip, first_failure);

        engine.evict_stale(first_failure + Duration::from_secs(10));
        assert!(
            engine.trackers.contains_key(&ip),
            "attempt is in the window"
        );

        engine.evict_stale(first_failure + Duration::from_secs(11));
        assert!(
            !engine.trackers.contains_key(&ip),
            "attempt left the window"
        );
    }

    #[test]
    fn an_attempt_recorded_out_of_order_still_counts() {
        let engine = BruteForceEngine::new(make_test_limits());
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        let earlier = Instant::now();
        let later = earlier + Duration::from_secs(5);
        engine.record_failure(ip, later);
        engine.record_failure(ip, earlier);

        // Only the later attempt, recorded first, is still in the window.
        let now = earlier + Duration::from_secs(11);
        engine.evict_stale(now);
        assert!(!engine.record_failure(ip, now));
        assert!(engine.record_failure(ip, now));
    }

    #[test]
    fn locked_trackers_are_evicted_after_the_lockout() {
        let engine = BruteForceEngine::new(make_test_limits());
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        let locked_at = Instant::now();
        for _ in 0..3 {
            engine.record_failure(ip, locked_at);
        }

        engine.evict_stale(locked_at + Duration::from_secs(59));
        assert!(engine.trackers.contains_key(&ip), "IP is locked out");

        engine.evict_stale(locked_at + Duration::from_mins(1));
        assert!(!engine.trackers.contains_key(&ip), "lockout has expired");
    }

    #[test]
    fn recording_failures_sweeps_stale_trackers() {
        let engine = BruteForceEngine::new(make_test_limits());
        let start = Instant::now();
        let later = start + Duration::from_secs(11);
        for host in 1..BruteForceEngine::MIN_FAILURES_PER_SWEEP {
            let host = u8::try_from(host).unwrap();
            engine.record_failure(IpAddr::from([10, 0, 0, host]), start);
        }
        assert_eq!(
            engine.trackers.len(),
            BruteForceEngine::MIN_FAILURES_PER_SWEEP - 1
        );

        let ip = IpAddr::from([10, 0, 1, 1]);
        engine.record_failure(ip, later);

        assert_eq!(engine.trackers.len(), 1);
        assert!(engine.trackers.contains_key(&ip));
    }

    #[test]
    fn lookups_do_not_create_trackers() {
        let engine = BruteForceEngine::new(make_test_limits());
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        let now = Instant::now();

        assert!(!engine.is_locked(ip, now));
        assert_eq!(engine.retry_after(ip, now), None);
        assert!(engine.trackers.is_empty());
    }

    #[test]
    fn expired_lockout_resets_the_attempt_history() {
        let engine = BruteForceEngine::new(BruteForceLimits {
            window_secs: 3600,
            ..make_test_limits()
        });
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        let locked_at = Instant::now();
        for _ in 0..3 {
            engine.record_failure(ip, locked_at);
        }
        assert_eq!(
            engine.retry_after(ip, locked_at + Duration::from_secs(20)),
            Some(Duration::from_secs(40))
        );

        let expired_at = locked_at + Duration::from_mins(1);
        assert!(!engine.is_locked(ip, expired_at));
        assert!(!engine.record_failure(ip, expired_at));
        assert!(!engine.record_failure(ip, expired_at));
        assert!(engine.record_failure(ip, expired_at));
    }

    #[test]
    fn an_unrepresentable_duration_still_locks() {
        let engine = BruteForceEngine::new(BruteForceLimits {
            max_attempts: 2,
            lockout_duration_secs: u64::MAX,
            window_secs: u64::MAX,
        });
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        let now = Instant::now();
        assert!(!engine.record_failure(ip, now));
        assert!(engine.record_failure(ip, now + Duration::from_secs(1)));
        assert!(engine.is_locked(ip, now + Duration::from_hours(24)));
    }

    // Requirement: an attempt counts if the clock cannot go back by the whole
    // window, for example on Windows soon after boot.
    #[test]
    fn attempts_count_if_the_window_starts_before_the_clock() {
        let window = Duration::MAX;
        let start = Instant::now();
        let later = start + Duration::from_secs(1);
        assert_eq!(later.checked_sub(window), None);

        let mut tracker = AttemptTracker::new();
        assert!(!tracker.record_failure(start, 2, window));
        assert!(tracker.is_needed(later, window));
        tracker.prune_attempts(later, window);
        assert!(tracker.record_failure(later, 2, Duration::from_secs(60)));
    }

    // Requests that passed `is_locked` before the lockout can fail after it.
    #[test]
    fn failures_after_an_expired_lockout_lock_again() {
        let engine = BruteForceEngine::new(BruteForceLimits {
            max_attempts: 2,
            lockout_duration_secs: 1,
            window_secs: 60,
        });
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        let start = Instant::now();
        engine.record_failure(ip, start);
        assert!(engine.record_failure(ip, start));

        let later = start + Duration::from_secs(2);
        assert!(!engine.record_failure(ip, later));
        assert!(engine.record_failure(ip, later));
        assert!(engine.is_locked(ip, later));
    }
}
