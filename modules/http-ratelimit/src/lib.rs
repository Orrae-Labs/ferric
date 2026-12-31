//! HTTP rate limiting module for Ferric.
//!
//! Provides the `rate_limit` directive for request rate control using token bucket
//! algorithms with configurable keys (IP, URI, custom headers).

#![forbid(unsafe_code)]

mod backends;
mod config;
mod key_extractor;
mod loader;
mod stage;
#[cfg(test)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
mod test_valkey;
mod validator;
mod valkey;

/// Items the fuzz targets in `fuzz/` reach. Built only with the `fuzz` feature; not a stable API.
#[cfg(feature = "fuzz")]
#[doc(hidden)]
pub mod fuzz {
    pub use crate::backends::memory::registry::TokenBucketRegistry;
}

pub use loader::{HttpRateLimitModule, HttpRateLimitModuleLoader};
