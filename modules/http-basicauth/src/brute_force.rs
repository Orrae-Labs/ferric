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
pub(crate) struct BruteForceConfig {
    pub enabled: bool,
    /// The failed attempt within the window that triggers the lockout.
    pub max_attempts: usize,
    pub lockout_duration_secs: u64,
    pub window_secs: u64,
}

impl BruteForceConfig {
    const DEFAULT_MAX_ATTEMPTS: usize = 5;
    const DEFAULT_LOCKOUT_DURATION_SECS: u64 = 900; // 15 minutes
    const DEFAULT_WINDOW_SECS: u64 = 300; // 5 minutes
}

impl Default for BruteForceConfig {
    fn default() -> Self {
        Self {
            enabled: true,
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
    /// Stays set after the lockout has expired, until the tracker is dropped.
    // FIXME: the phase (counting, locked, expired) is this `Option` plus the
    // clock. While an expired value remains, `record_failure` cannot start a
    // lockout, and the next `is_locked` drops the failures counted since. A
    // request that passed `is_locked` before the lockout and fails after it hits
    // this when the window is longer than the lockout. Use a phase enum.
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
        let cutoff = window_start(now, window);
        self.attempts.retain(|&t| t >= cutoff);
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
            // FIXME: panics when the configured `lockout_duration` is too long to
            // represent, for example the largest number the configuration accepts.
            self.locked_until = Some(now + lockout_duration);
            true
        } else {
            false
        }
    }

    /// Whether dropping this tracker would lose a lockout or a counted attempt.
    fn is_needed(&self, now: Instant, window: Duration) -> bool {
        let cutoff = window_start(now, window);
        self.is_locked(now) || self.attempts.iter().any(|&t| t >= cutoff)
    }
}

// FIXME: on platforms where `Instant` cannot go below its epoch (Windows), a
// window longer than the uptime makes this `now`, which discards every earlier
// attempt, so no IP is locked out until the uptime exceeds the window.
fn window_start(now: Instant, window: Duration) -> Instant {
    now.checked_sub(window).unwrap_or(now)
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct BruteForceEngine {
    trackers: DashMap<IpAddr, AttemptTracker, FxBuildHasher>,
    config: BruteForceConfig,
    /// The failure that takes this to zero evicts stale trackers and resets it to
    /// the number of trackers left (at least `MIN_FAILURES_PER_SWEEP`), so sweeping
    /// costs amortised O(1) per failure.
    failures_until_sweep: AtomicUsize,
}

impl BruteForceEngine {
    const MIN_FAILURES_PER_SWEEP: usize = 64;

    pub(crate) fn new(config: BruteForceConfig) -> Self {
        Self {
            trackers: DashMap::with_hasher(FxBuildHasher),
            config,
            failures_until_sweep: AtomicUsize::new(Self::MIN_FAILURES_PER_SWEEP),
        }
    }

    /// The time left until the lockout of `ip` expires. `None` if `ip` is not
    /// locked out.
    pub(crate) fn retry_after(&self, ip: IpAddr, now: Instant) -> Option<Duration> {
        if !self.config.enabled {
            return None;
        }

        self.trackers.get(&ip.to_canonical())?.retry_after(now)
    }

    pub(crate) fn is_locked(&self, ip: IpAddr, now: Instant) -> bool {
        if !self.config.enabled {
            return false;
        }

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
        if !self.config.enabled {
            return false;
        }

        if self.failures_until_sweep.fetch_sub(1, Ordering::Relaxed) == 1 {
            self.evict_stale(now);
            self.failures_until_sweep.store(
                self.trackers.len().max(Self::MIN_FAILURES_PER_SWEEP),
                Ordering::Relaxed,
            );
        }

        let window = Duration::from_secs(self.config.window_secs);
        let mut tracker = self
            .trackers
            .entry(ip.to_canonical())
            .or_insert_with(AttemptTracker::new);
        if !tracker.is_needed(now, window) {
            *tracker = AttemptTracker::new();
        }
        tracker.prune_attempts(now, window);

        // Concurrent requests pass `is_locked` before the failure that locks the IP.
        if tracker.is_locked(now) {
            return true;
        }

        let lockout_duration = Duration::from_secs(self.config.lockout_duration_secs);
        tracker.record_failure(now, self.config.max_attempts, lockout_duration)
    }

    fn evict_stale(&self, now: Instant) {
        let window = Duration::from_secs(self.config.window_secs);
        self.trackers
            .retain(|_, tracker| tracker.is_needed(now, window));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_test_config() -> BruteForceConfig {
        BruteForceConfig {
            enabled: true,
            max_attempts: 3,
            lockout_duration_secs: 60,
            window_secs: 10,
        }
    }

    #[test]
    fn allows_attempts_below_threshold() {
        let engine = BruteForceEngine::new(make_test_config());
        let now = Instant::now();

        assert!(!engine.is_locked("127.0.0.1".parse().unwrap(), now));
        engine.record_failure("127.0.0.1".parse().unwrap(), now);
        assert!(!engine.is_locked("127.0.0.1".parse().unwrap(), now));
        engine.record_failure("127.0.0.1".parse().unwrap(), now);
        assert!(!engine.is_locked("127.0.0.1".parse().unwrap(), now));
    }

    #[test]
    fn locks_after_max_attempts() {
        let engine = BruteForceEngine::new(make_test_config());
        let now = Instant::now();

        engine.record_failure("127.0.0.1".parse().unwrap(), now);
        engine.record_failure("127.0.0.1".parse().unwrap(), now);
        let locked = engine.record_failure("127.0.0.1".parse().unwrap(), now);

        assert!(locked, "IP should be locked after 3 failures");
        assert!(engine.is_locked("127.0.0.1".parse().unwrap(), now));
    }

    #[test]
    fn disabled_engine_never_locks() {
        let config = BruteForceConfig {
            enabled: false,
            ..make_test_config()
        };
        let engine = BruteForceEngine::new(config);
        let now = Instant::now();

        for _ in 0..100 {
            engine.record_failure("127.0.0.1".parse().unwrap(), now);
        }

        assert!(!engine.is_locked("127.0.0.1".parse().unwrap(), now));
    }

    #[test]
    fn different_users_tracked_separately() {
        let engine = BruteForceEngine::new(make_test_config());
        let now = Instant::now();

        engine.record_failure("127.0.0.1".parse().unwrap(), now);
        engine.record_failure("127.0.0.1".parse().unwrap(), now);
        engine.record_failure("127.0.0.1".parse().unwrap(), now);

        assert!(engine.is_locked("127.0.0.1".parse().unwrap(), now));
        assert!(!engine.is_locked("127.0.0.2".parse().unwrap(), now));
    }

    #[test]
    fn stale_trackers_are_evicted() {
        let engine = BruteForceEngine::new(make_test_config());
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
        let engine = BruteForceEngine::new(make_test_config());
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
        let engine = BruteForceEngine::new(make_test_config());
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
        let engine = BruteForceEngine::new(make_test_config());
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
        let engine = BruteForceEngine::new(make_test_config());
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        let now = Instant::now();

        assert!(!engine.is_locked(ip, now));
        assert_eq!(engine.retry_after(ip, now), None);
        assert!(engine.trackers.is_empty());
    }

    #[test]
    fn expired_lockout_resets_the_attempt_history() {
        let engine = BruteForceEngine::new(BruteForceConfig {
            window_secs: 3600,
            ..make_test_config()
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
}
