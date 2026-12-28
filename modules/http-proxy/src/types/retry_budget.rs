//! Token-bucket retry budget for preventing cascading retry storms.
//!
//! Allocates a shared pool of retry tokens per backend group. Requests that a
//! backend answered deposit tokens into the bucket (up to a max capacity), while retries
//! consume tokens. When the budget is exhausted, retries are refused with a fast
//! 503 response to preserve upstream infrastructure.

use std::sync::Arc;
use std::time::Instant;

use ferron_core::cast::u64_to_f64;
use parking_lot::Mutex;

#[derive(Debug)]
struct Bucket {
    /// Has fractions, as a refill can add less than one token.
    tokens: f64,
    last_refill: Instant,
    /// Counts the requests that a backend answered, whatever the status.
    total_requests: u64,
    total_retries: u64,
}

impl Bucket {
    /// `refill_rate` is in tokens per second.
    #[inline]
    fn refill(&mut self, refill_rate: f64, capacity: u64) {
        let now = Instant::now();
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        if elapsed > 0.0 && refill_rate > 0.0 {
            let refilled = elapsed * refill_rate;
            self.tokens = (self.tokens + refilled).min(u64_to_f64(capacity));
            self.last_refill = now;
        }
    }

    /// Whether one more retry stays within `max_retry_rate`.
    ///
    /// A budget with no answered requests cannot calculate a rate,
    /// so allow the burst/token bucket to decide. This preserves startup
    /// behavior while preventing a zero configured rate from deadlocking
    /// recovery.
    #[inline]
    fn retry_rate_allows(&self, max_retry_rate: f64) -> bool {
        self.total_requests == 0
            || u64_to_f64(self.total_retries) + 1.0
                <= max_retry_rate.mul_add(u64_to_f64(self.total_requests), f64::EPSILON)
    }
}

#[derive(Debug)]
struct RetryBudgetState {
    bucket: Mutex<Bucket>,
    /// The most tokens that the bucket holds, and what it starts with.
    capacity: u64,
    /// Tokens added per second, on top of those of answered requests.
    refill_rate: f64,
    /// The most retries, as a share of the answered requests.
    max_retry_rate: f64,
}

impl RetryBudgetState {
    #[inline]
    fn new(capacity: u64, refill_rate: f64, max_retry_rate: f64) -> Self {
        Self {
            bucket: Mutex::new(Bucket {
                tokens: u64_to_f64(capacity),
                last_refill: Instant::now(),
                total_requests: 0,
                total_retries: 0,
            }),
            capacity,
            refill_rate,
            max_retry_rate: max_retry_rate.clamp(0.0, 1.0),
        }
    }

    /// Counts the retry and takes a token for it. `false` if the retry is
    /// refused, as the bucket is empty or the maximum retry rate has been
    /// reached.
    #[inline]
    fn try_consume_retry_token(&self) -> bool {
        // Under one lock, so that requests that fail together cannot all take
        // the same place.
        let mut bucket = self.bucket.lock();
        if !bucket.retry_rate_allows(self.max_retry_rate) {
            return false;
        }
        bucket.refill(self.refill_rate, self.capacity);
        if bucket.tokens < 1.0 {
            return false;
        }
        bucket.tokens -= 1.0;
        bucket.total_retries = bucket.total_retries.saturating_add(1);
        true
    }

    /// Counts a request that a backend answered, and deposits a token for it.
    #[inline]
    fn record_request(&self) {
        let mut bucket = self.bucket.lock();
        bucket.total_requests = bucket.total_requests.saturating_add(1);
        bucket.refill(self.refill_rate, self.capacity);
        bucket.tokens = (bucket.tokens + 1.0).min(u64_to_f64(self.capacity));
    }

    #[inline]
    fn available_tokens(&self) -> f64 {
        let mut bucket = self.bucket.lock();
        bucket.refill(self.refill_rate, self.capacity);
        bucket.tokens
    }

    /// Estimate seconds until `n` tokens are available.
    ///
    /// Returns `0.0` if tokens are already available. When the refill rate is
    /// zero (tokens only arrive via `record_request`), returns a conservative
    /// fallback of `5.0` seconds since the arrival rate is unpredictable.
    #[inline]
    fn time_until_available(&self, n: u64) -> f64 {
        let current = self.available_tokens();
        let needed = u64_to_f64(n) - current;
        if needed <= 0.0 {
            0.0
        } else if self.refill_rate > 0.0 {
            needed / self.refill_rate
        } else {
            5.0
        }
    }
}

/// Clones share one budget.
#[derive(Clone)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct SharedRetryBudget {
    inner: Arc<RetryBudgetState>,
}

impl SharedRetryBudget {
    /// `refill_rate` is in tokens per second. `max_retry_rate` is the share of
    /// answered requests that can be retries, from 0 to 1.
    #[inline]
    #[must_use]
    pub(crate) fn new(capacity: u64, refill_rate: f64, max_retry_rate: f64) -> Self {
        Self {
            inner: Arc::new(RetryBudgetState::new(capacity, refill_rate, max_retry_rate)),
        }
    }

    /// Counts the retry and takes a token for it. `false` if the retry is
    /// refused.
    #[inline]
    #[must_use]
    pub(crate) fn try_consume_retry_token(&self) -> bool {
        self.inner.try_consume_retry_token()
    }

    /// Counts a request that a backend answered, and deposits a token for it.
    #[inline]
    pub(crate) fn record_request(&self) {
        self.inner.record_request();
    }

    #[inline]
    #[must_use]
    pub(crate) fn available_tokens(&self) -> f64 {
        self.inner.available_tokens()
    }

    /// Estimate seconds until `n` tokens are available.
    #[inline]
    #[must_use]
    pub(crate) fn time_until_available(&self, n: u64) -> f64 {
        self.inner.time_until_available(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    #[test]
    fn budget_starts_full() {
        let budget = RetryBudgetState::new(10, 1.0, 1.0);
        assert!(budget.available_tokens() >= 10.0);
    }

    #[test]
    fn consumes_retry_tokens() {
        let budget = RetryBudgetState::new(5, 0.0, 1.0);
        assert!(budget.try_consume_retry_token());
        assert!(budget.try_consume_retry_token());
        assert!(budget.try_consume_retry_token());
        assert!(budget.try_consume_retry_token());
        assert!(budget.try_consume_retry_token());
        assert!(!budget.try_consume_retry_token());
    }

    #[test]
    fn deposits_tokens_on_success() {
        let budget = RetryBudgetState::new(5, 0.0, 1.0);
        // As many as the retries, so that the maximum rate leaves room.
        for _ in 0..5 {
            budget.record_request();
        }
        // Drain the bucket
        for _ in 0..5 {
            assert!(budget.try_consume_retry_token());
        }
        assert!(!budget.try_consume_retry_token());

        // Record successful requests to replenish
        budget.record_request();
        assert!(budget.try_consume_retry_token());
    }

    #[test]
    fn capacity_is_capped() {
        let budget = RetryBudgetState::new(3, 1000.0, 1.0);
        budget.record_request();
        budget.record_request();
        budget.record_request();
        budget.record_request();
        assert!(budget.available_tokens() <= 3.0);
    }

    // Requirement: retries stay within `max_retry_rate` of the answered
    // requests, however many tokens are left.
    #[test]
    fn retries_stay_within_their_share_of_the_answered_requests() {
        let budget = RetryBudgetState::new(1_000, 0.0, 0.2);
        for _ in 0..10 {
            budget.record_request();
        }
        for _ in 0..2 {
            assert!(budget.try_consume_retry_token());
        }
        assert!(!budget.try_consume_retry_token());

        for _ in 0..5 {
            budget.record_request();
        }
        assert!(budget.try_consume_retry_token());
    }

    #[test]
    fn shared_budget_clone_shares_state() {
        let budget = SharedRetryBudget::new(5, 0.0, 0.1);
        let budget2 = budget.clone();
        assert!(budget.try_consume_retry_token());
        assert!(budget.try_consume_retry_token());
        assert!((budget2.available_tokens() - 3.0).abs() < 0.1);
    }

    #[test]
    fn concurrent_access() {
        let budget = SharedRetryBudget::new(100, 0.0, 0.1);
        let mut handles = Vec::new();

        for _ in 0..10 {
            let b = budget.clone();
            handles.push(thread::spawn(move || {
                let mut count = 0;
                for _ in 0..20 {
                    if b.try_consume_retry_token() {
                        count += 1;
                    }
                }
                count
            }));
        }

        let total: u64 = handles.into_iter().map(|h| h.join().unwrap()).sum();
        assert_eq!(total, 100, "exactly 100 of 200 should succeed");
    }

    // Requirement: requests that fail together get no more retries than those
    // that fail one after the other.
    #[test]
    fn concurrent_failures_share_the_retries_of_the_rate() {
        const THREADS: usize = 8;
        for _ in 0..200 {
            let budget = SharedRetryBudget::new(1_000, 0.0, 0.1);
            for _ in 0..10 {
                budget.record_request();
            }
            let start = std::sync::Barrier::new(THREADS);
            let retries: usize = thread::scope(|scope| {
                let failures: Vec<_> = (0..THREADS)
                    .map(|_| {
                        scope.spawn(|| {
                            start.wait();
                            usize::from(budget.try_consume_retry_token())
                        })
                    })
                    .collect();
                failures
                    .into_iter()
                    .map(|failure| failure.join().unwrap())
                    .sum()
            });
            assert_eq!(retries, 1);
        }
    }

    #[test]
    fn enforces_maximum_retry_rate() {
        let budget = RetryBudgetState::new(1_000, 1_000.0, 0.1);
        for _ in 0..10 {
            budget.record_request();
        }

        assert!(budget.try_consume_retry_token());
        assert!(!budget.try_consume_retry_token());
    }

    #[test]
    fn allows_first_retry_before_any_successful_request() {
        let budget = RetryBudgetState::new(1, 0.0, 0.0);
        assert!(budget.try_consume_retry_token());
        assert!(!budget.try_consume_retry_token());
    }

    #[test]
    fn time_until_available_zero_when_full() {
        let budget = RetryBudgetState::new(10, 1.0, 1.0);
        assert_eq!(budget.time_until_available(1), 0.0);
    }

    #[test]
    fn time_until_available_positive_when_drained() {
        let budget = RetryBudgetState::new(10, 2.0, 1.0);
        // Drain the bucket
        for _ in 0..10 {
            budget.try_consume_retry_token();
        }
        let wait = budget.time_until_available(1);
        assert!(wait > 0.0, "expected positive wait time, got {wait}");
        // At 2 tokens/sec, 1 token takes 0.5s
        assert!((wait - 0.5).abs() < 0.1);
    }

    #[test]
    fn time_until_available_fallback_when_no_refill() {
        let budget = RetryBudgetState::new(10, 0.0, 1.0);
        for _ in 0..10 {
            budget.try_consume_retry_token();
        }
        assert_eq!(budget.time_until_available(1), 5.0);
    }
}
