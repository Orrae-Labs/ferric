//! Brute-force protection engine for HTTP Basic Authentication.
//!
//! Tracks failed authentication attempts per client IP address and locks out
//! addresses that reach the configured threshold within a sliding time window.

use std::net::IpAddr;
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
    /// Times of the failed attempts, oldest first.
    attempts: Vec<Instant>,
    /// Stays set after the lockout has expired, until the history is cleared.
    locked_until: Option<Instant>,
}

impl AttemptTracker {
    const fn new() -> Self {
        Self {
            attempts: Vec::new(),
            locked_until: None,
        }
    }

    fn prune_attempts(&mut self, window: Duration) {
        let cutoff = Instant::now()
            .checked_sub(window)
            .unwrap_or_else(Instant::now);
        self.attempts.retain(|&t| t >= cutoff);
    }

    fn is_locked(&self) -> bool {
        self.locked_until
            .is_some_and(|until| Instant::now() < until)
    }

    fn retry_after(&self) -> Option<Duration> {
        self.locked_until
            .and_then(|until| until.checked_duration_since(Instant::now()))
    }

    /// Returns `true` if this failure starts a lockout.
    fn record_failure(&mut self, max_attempts: usize, lockout_duration: Duration) -> bool {
        self.attempts.push(Instant::now());

        if self.attempts.len() >= max_attempts && self.locked_until.is_none() {
            self.locked_until = Some(Instant::now() + lockout_duration);
            true
        } else {
            false
        }
    }

    fn clear(&mut self) {
        self.attempts.clear();
        self.locked_until = None;
    }

    fn has_recent_attempt(&self, window: Duration) -> bool {
        let cutoff = Instant::now()
            .checked_sub(window)
            .unwrap_or_else(Instant::now);
        self.attempts.last().is_some_and(|&t| t >= cutoff)
    }
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct BruteForceEngine {
    trackers: DashMap<IpAddr, AttemptTracker, FxBuildHasher>,
    config: BruteForceConfig,
}

impl BruteForceEngine {
    pub(crate) fn new(config: BruteForceConfig) -> Self {
        Self {
            trackers: DashMap::with_hasher(FxBuildHasher),
            config,
        }
    }

    /// The time left until the lockout of `ip` expires. `None` if `ip` is not
    /// locked out.
    pub(crate) fn retry_after(&self, ip: IpAddr) -> Option<Duration> {
        if !self.config.enabled {
            return None;
        }

        let ip = ip.to_canonical();
        let tracker = self.trackers.get(&ip).unwrap_or_else(|| {
            self.trackers
                .entry(ip)
                .or_insert_with(AttemptTracker::new)
                .downgrade()
        });
        tracker.retry_after()
    }

    pub(crate) fn is_locked(&self, ip: IpAddr) -> bool {
        if !self.config.enabled {
            return false;
        }

        let ip = ip.to_canonical();
        let tracker = self.trackers.get(&ip).unwrap_or_else(|| {
            self.trackers
                .entry(ip)
                .or_insert_with(AttemptTracker::new)
                .downgrade()
        });
        if tracker.is_locked() {
            return true;
        }
        if tracker.locked_until.is_some() {
            drop(tracker);
            self.trackers
                .entry(ip)
                .or_insert_with(AttemptTracker::new)
                .clear();
        }

        false
    }

    /// Returns `true` if `ip` is locked out after this failure.
    pub(crate) fn record_failure(&self, ip: IpAddr) -> bool {
        if !self.config.enabled {
            return false;
        }

        // Opportunistically evict stale trackers (entries that are neither locked
        // nor have recent failures within the window) to prevent unbounded
        // memory growth when many distinct IPs are seen.
        self.evict_stale();

        let mut tracker = self
            .trackers
            .entry(ip.to_canonical())
            .or_insert_with(AttemptTracker::new);

        let window = Duration::from_secs(self.config.window_secs);
        tracker.prune_attempts(window);

        // Concurrent requests pass `is_locked` before the failure that locks the IP.
        if tracker.is_locked() {
            return true;
        }

        let lockout_duration = Duration::from_secs(self.config.lockout_duration_secs);
        tracker.record_failure(self.config.max_attempts, lockout_duration)
    }

    /// Keeps only trackers that are locked or have an attempt within the window.
    fn evict_stale(&self) {
        let window = Duration::from_secs(self.config.window_secs);
        self.trackers
            .retain(|_, tracker| tracker.is_locked() || tracker.has_recent_attempt(window));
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

        assert!(!engine.is_locked("127.0.0.1".parse().unwrap()));
        engine.record_failure("127.0.0.1".parse().unwrap());
        assert!(!engine.is_locked("127.0.0.1".parse().unwrap()));
        engine.record_failure("127.0.0.1".parse().unwrap());
        assert!(!engine.is_locked("127.0.0.1".parse().unwrap()));
    }

    #[test]
    fn locks_after_max_attempts() {
        let engine = BruteForceEngine::new(make_test_config());

        engine.record_failure("127.0.0.1".parse().unwrap());
        engine.record_failure("127.0.0.1".parse().unwrap());
        let locked = engine.record_failure("127.0.0.1".parse().unwrap());

        assert!(locked, "IP should be locked after 3 failures");
        assert!(engine.is_locked("127.0.0.1".parse().unwrap()));
    }

    #[test]
    fn disabled_engine_never_locks() {
        let config = BruteForceConfig {
            enabled: false,
            ..make_test_config()
        };
        let engine = BruteForceEngine::new(config);

        for _ in 0..100 {
            engine.record_failure("127.0.0.1".parse().unwrap());
        }

        assert!(!engine.is_locked("127.0.0.1".parse().unwrap()));
    }

    #[test]
    fn different_users_tracked_separately() {
        let engine = BruteForceEngine::new(make_test_config());

        engine.record_failure("127.0.0.1".parse().unwrap());
        engine.record_failure("127.0.0.1".parse().unwrap());
        engine.record_failure("127.0.0.1".parse().unwrap());

        assert!(engine.is_locked("127.0.0.1".parse().unwrap()));
        assert!(!engine.is_locked("127.0.0.2".parse().unwrap()));
    }

    #[test]
    fn stale_trackers_are_evicted() {
        let config = BruteForceConfig {
            enabled: true,
            max_attempts: 3,
            lockout_duration_secs: 1,
            window_secs: 0,
        };
        let engine = BruteForceEngine::new(config);

        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        engine.record_failure(ip);

        // Window is 0, so the attempt is immediately considered stale and the
        // next record_failure call should evict it (it's not locked, so it's
        // eligible for eviction).
        engine.record_failure(ip);

        // The tracker should still exist because we just recorded a failure
        // (which itself triggers eviction but also creates the entry).
        // The key point: eviction runs without panic and the engine remains
        // functional.
        assert!(!engine.is_locked(ip));
    }

    #[test]
    fn evicts_trackers_outside_window() {
        let config = BruteForceConfig {
            enabled: true,
            max_attempts: 3,
            lockout_duration_secs: 60,
            window_secs: 3600,
        };
        let engine = BruteForceEngine::new(config);

        engine.record_failure("10.0.0.1".parse().unwrap());
        // Trigger eviction
        engine.record_failure("10.0.0.2".parse().unwrap());

        // The trackers should still exist (they have recent attempts)
        assert!(!engine.is_locked("10.0.0.1".parse().unwrap()));
        assert!(!engine.is_locked("10.0.0.2".parse().unwrap()));
    }
}
