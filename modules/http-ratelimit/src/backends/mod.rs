//! Pluggable rate limiting backends.
//!
//! The in-memory backend (`memory`) keeps per-key token buckets on this
//! node. The Valkey backend (`valkey`) provides distributed
//! limiting over Valkey via an atomic Lua token-bucket script.

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) mod memory;
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) mod runtime;
mod valkey;

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) use memory::MemoryBackend;
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) use valkey::{ValkeyBackend, ValkeyBackendError, check};

/// Outcome of a single token-bucket consume attempt.
#[derive(Debug, Clone, Copy, PartialEq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum RateLimitDecision {
    /// A token was taken.
    Allowed,
    /// A key had no token.
    Denied {
        /// Seconds until a token is available.
        retry_after_secs: f64,
        /// The key that has to wait longest.
        key_index: usize,
    },
}
