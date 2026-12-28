//! In-memory rate limiting backend.
//!
//! Per-key token buckets stored in a sharded `DashMap` on this node. This is
//! the backend used when no `rate_limit_backend` block selects another.

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) mod registry;
mod token_bucket;

use std::time::Instant;

use registry::TokenBucketRegistry;
use token_bucket::{ConcurrentTokenBucket, consume_all, try_consume_all};

use super::RateLimitDecision;

/// The registry holds `max_buckets` buckets and none is stale enough to evict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct AtCapacity;

impl std::fmt::Display for AtCapacity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("rate limit registry at capacity")
    }
}

impl std::error::Error for AtCapacity {}

/// In-memory backend backed by [`TokenBucketRegistry`].
///
/// Each `MemoryBackend` instance owns one registry (i.e. one
/// `(zone, rule)` shard). Cloning shares the underlying buckets.
#[derive(Clone)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct MemoryBackend {
    registry: TokenBucketRegistry,
}

impl MemoryBackend {
    #[must_use]
    pub(crate) fn new(capacity: u64, refill_rate: f64, ttl_secs: u64, max_buckets: usize) -> Self {
        Self {
            registry: TokenBucketRegistry::new(capacity, refill_rate, ttl_secs, max_buckets),
        }
    }

    /// Takes a token for each key, or none at all. The keys must be sorted.
    pub(crate) fn try_consume(&self, keys: &[String]) -> Result<RateLimitDecision, AtCapacity> {
        let now = Instant::now();
        let buckets = self.buckets(keys, now)?;
        Ok(match try_consume_all(&buckets, now) {
            Ok(()) => RateLimitDecision::Allowed,
            Err(shortage) => RateLimitDecision::Denied {
                retry_after_secs: shortage.wait_secs,
                key_index: shortage.index,
            },
        })
    }

    /// Waits until there is a token for each key, and returns whether it had to wait. The keys
    /// must be sorted.
    #[expect(
        clippy::future_not_send,
        reason = "the throttle sleep may use zincio timers, which belong to one thread-per-core runtime and never move between threads"
    )]
    pub(crate) async fn consume_throttled(&self, keys: &[String]) -> Result<bool, AtCapacity> {
        let buckets = self.buckets(keys, Instant::now())?;
        Ok(consume_all(&buckets).await)
    }

    fn buckets(
        &self,
        keys: &[String],
        now: Instant,
    ) -> Result<Vec<ConcurrentTokenBucket>, AtCapacity> {
        keys.iter()
            .map(|key| self.registry.get_or_create(key, now).ok_or(AtCapacity))
            .collect()
    }
}
