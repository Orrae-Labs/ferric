//! Token bucket algorithm for rate limiting.
//!
//! Each bucket has a capacity (max tokens) and a refill rate (tokens per second).
//! Tokens are lazily refilled on access, no background timer is needed.

use std::sync::Arc;
use std::time::Instant;

use ferric_core::cast::u64_to_f64;
use parking_lot::Mutex;

use crate::backends::runtime::sleep_for_throttle;

/// A single token bucket (not thread-safe).
///
/// Uses floating-point tokens to support fractional refill rates.
/// Tokens are refilled lazily on each `try_consume` call.
#[derive(Debug)]
struct TokenBucket {
    /// Maximum number of tokens the bucket can hold.
    capacity: u64,
    /// Current number of tokens (fractional for sub-token refill).
    tokens: f64,
    /// Tokens added per second.
    refill_rate: f64,
    last_refill: Instant,
}

impl TokenBucket {
    /// The bucket starts full (`tokens == capacity`).
    #[inline]
    const fn new(capacity: u64, refill_rate: f64, now: Instant) -> Self {
        Self {
            capacity,
            tokens: u64_to_f64(capacity),
            refill_rate,
            last_refill: now,
        }
    }

    #[inline]
    #[cfg(any(test, feature = "fuzz"))]
    fn try_consume(&mut self, n: u64, now: Instant) -> bool {
        self.refill(now);
        let needed = u64_to_f64(n);
        if self.tokens >= needed {
            self.tokens -= needed;
            true
        } else {
            false
        }
    }

    #[inline]
    fn refill(&mut self, now: Instant) {
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        if elapsed > 0.0 {
            let new_tokens = elapsed * self.refill_rate;
            self.tokens = (self.tokens + new_tokens).min(u64_to_f64(self.capacity));
            self.last_refill = now;
        }
    }

    #[inline]
    fn available_tokens(&self, now: Instant) -> f64 {
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        elapsed
            .mul_add(self.refill_rate, self.tokens)
            .min(u64_to_f64(self.capacity))
    }

    #[inline]
    fn secs_until_available(&self, n: u64, now: Instant) -> f64 {
        let current = self.available_tokens(now);
        let needed = u64_to_f64(n) - current;
        if needed <= 0.0 {
            0.0
        } else if self.refill_rate > 0.0 {
            needed / self.refill_rate
        } else {
            f64::INFINITY
        }
    }
}

/// Token bucket shared between clones behind a `parking_lot::Mutex`.
///
/// Per-key rate limiting shards contention across buckets, so the lock is
/// rarely contended.
#[derive(Clone)]
#[cfg_attr(
    not(feature = "fuzz"),
    expect(
        unreachable_pub,
        reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
    )
)]
pub struct ConcurrentTokenBucket {
    inner: Arc<Mutex<TokenBucket>>,
}

impl ConcurrentTokenBucket {
    #[inline]
    #[must_use]
    pub(super) fn new(capacity: u64, refill_rate: f64, now: Instant) -> Self {
        Self {
            inner: Arc::new(Mutex::new(TokenBucket::new(capacity, refill_rate, now))),
        }
    }

    #[inline]
    #[cfg(any(test, feature = "fuzz"))]
    #[cfg_attr(
        not(feature = "fuzz"),
        expect(
            unreachable_pub,
            reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
        )
    )]
    pub fn try_consume(&self, n: u64, now: Instant) -> bool {
        self.inner.lock().try_consume(n, now)
    }
}

/// The bucket that makes a request wait longest.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) struct Shortage {
    pub(super) index: usize,
    pub(super) wait_secs: f64,
}

/// Takes a token from each bucket if all of them have one, and from none otherwise.
///
/// The locks are held at the same time, so all callers must name the buckets in the same order.
///
/// # Errors
///
/// Returns the bucket without a token that needs the longest time to get one.
pub(super) fn try_consume_all(
    buckets: &[ConcurrentTokenBucket],
    now: Instant,
) -> Result<(), Shortage> {
    let mut locked: Vec<_> = buckets.iter().map(|bucket| bucket.inner.lock()).collect();
    let mut shortage: Option<Shortage> = None;
    for (index, bucket) in locked.iter_mut().enumerate() {
        bucket.refill(now);
        let wait_secs = bucket.secs_until_available(1, now);
        if wait_secs > 0.0 && shortage.is_none_or(|longest| wait_secs > longest.wait_secs) {
            shortage = Some(Shortage { index, wait_secs });
        }
    }
    if let Some(shortage) = shortage {
        return Err(shortage);
    }
    for bucket in &mut locked {
        bucket.tokens -= 1.0;
    }
    Ok(())
}

/// The longest single sleep. The wait for a bucket without a refill has no end, which is no
/// `Duration`.
const MAX_SLEEP_SECS: f64 = 3600.0;

/// Takes a token from each bucket, and waits until all of them have one. Returns `true` if
/// throttled.
#[expect(
    clippy::future_not_send,
    reason = "the throttle sleep may use zincio timers, which belong to one thread-per-core runtime and never move between threads"
)]
pub(super) async fn consume_all(buckets: &[ConcurrentTokenBucket]) -> bool {
    let mut throttled = false;
    while let Err(shortage) = try_consume_all(buckets, Instant::now()) {
        throttled = true;
        let wait_secs = shortage.wait_secs.min(MAX_SLEEP_SECS);
        sleep_for_throttle(std::time::Duration::from_secs_f64(wait_secs)).await;
    }
    throttled
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;
    use std::time::Duration;

    /// Asserts two token counts or wait times agree up to float rounding.
    fn assert_close(actual: f64, expected: f64) {
        assert!(
            (actual - expected).abs() < 1e-9,
            "expected {expected}, got {actual}"
        );
    }

    // Requirement: a throttled request passes only with a token.
    #[tokio::test]
    async fn a_bucket_without_refill_never_passes_a_throttled_request() {
        let bucket = ConcurrentTokenBucket::new(1, 0.0, Instant::now());
        let buckets = [bucket];
        assert!(!consume_all(&buckets).await);
        let refused = tokio::time::timeout(Duration::from_millis(20), consume_all(&buckets));
        assert!(refused.await.is_err());
    }

    #[test]
    fn bucket_starts_full() {
        let now = Instant::now();
        let bucket = TokenBucket::new(10, 1.0, now);
        assert_close(bucket.available_tokens(now), 10.0);
    }

    #[test]
    fn consumes_tokens() {
        let now = Instant::now();
        let mut bucket = TokenBucket::new(10, 1.0, now);
        assert!(bucket.try_consume(5, now));
        assert_close(bucket.available_tokens(now), 5.0);
    }

    #[test]
    fn rejects_when_empty() {
        let now = Instant::now();
        let mut bucket = TokenBucket::new(2, 0.0, now); // zero refill rate
        assert!(bucket.try_consume(2, now));
        assert!(!bucket.try_consume(1, now));
    }

    #[test]
    fn refills_over_time() {
        // Requirement: an empty bucket regains `rate * elapsed` tokens.
        let start = Instant::now();
        let mut bucket = TokenBucket::new(10, 100.0, start); // 100 tokens/sec
        assert!(bucket.try_consume(10, start)); // drain the bucket

        let later = start + Duration::from_millis(50);
        assert_close(bucket.available_tokens(later), 5.0);
        assert!(bucket.try_consume(3, later));
        assert!(!bucket.try_consume(3, later));
    }

    #[test]
    fn capacity_is_capped() {
        let start = Instant::now();
        let mut bucket = TokenBucket::new(5, 1000.0, start); // very fast refill
        bucket.refill(start + Duration::from_millis(10));
        assert_close(bucket.tokens, 5.0);
    }

    #[test]
    fn secs_until_available_zero_when_full() {
        let now = Instant::now();
        let bucket = TokenBucket::new(10, 1.0, now);
        assert_close(bucket.secs_until_available(5, now), 0.0);
    }

    #[test]
    fn secs_until_available_positive_when_low() {
        // Requirement: 4 tokens at 2 tokens/s from an empty bucket take 2 s.
        let now = Instant::now();
        let mut bucket = TokenBucket::new(10, 2.0, now);
        assert!(bucket.try_consume(10, now)); // drain
        assert_close(bucket.secs_until_available(4, now), 2.0);
    }

    #[test]
    fn concurrent_bucket_exhaustion() {
        let now = Instant::now();
        let bucket = ConcurrentTokenBucket::new(5, 0.0, now);
        let mut handles = Vec::new();

        for _ in 0..10 {
            let b = bucket.clone();
            handles.push(thread::spawn(move || b.try_consume(1, now)));
        }

        let successes: usize = handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .filter(|&s| s)
            .count();

        assert_eq!(successes, 5, "exactly 5 of 10 should succeed");
    }
}
