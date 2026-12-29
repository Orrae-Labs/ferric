use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::header::{HeaderName, HeaderValue};
use http::{HeaderMap, StatusCode};

use crate::lscache::ScopedTag;
use crate::policy::CacheScope;

#[derive(Clone, Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum LookupHit {
    Fresh,
    StaleWhileRevalidate,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct VaryRule {
    pub header_names: Vec<HeaderName>,
    pub cookie_names: Vec<String>,
    pub value: Option<String>,
    /// When true (set from `X-LiteSpeed-Cache-Control: no-vary`), request
    /// cookies starting with a `DEFAULT_VARY_COOKIE_PREFIXES`
    /// prefix are not part of the cache key. Defaults to false so that the
    /// automatic vary cookies apply.
    pub no_vary: bool,
}

impl VaryRule {
    /// Whether a key built with this rule separates every request that `other`
    /// separates.
    pub(super) fn covers(&self, other: &Self) -> bool {
        other
            .header_names
            .iter()
            .all(|name| self.header_names.contains(name))
            && other
                .cookie_names
                .iter()
                .all(|name| self.cookie_names.contains(name))
            && (other.value.is_none() || other.value == self.value)
            && (other.no_vary || !self.no_vary)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) struct StoredVariant {
    pub scope: CacheScope,
    pub vary: VaryRule,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredEntry {
    pub scope: CacheScope,
    pub base_key: String,
    pub vary: VaryRule,
    pub status: StatusCode,
    pub headers: Arc<HeaderMap>,
    pub body: Option<Bytes>,
    pub lsc_cookies: Arc<Vec<HeaderValue>>,
    pub created_at: Instant,
    pub ttl: Duration,
    pub private_key: Option<String>,
    pub tags: Vec<ScopedTag>,
    pub purge_url: String,
    pub purge_host: String,
    pub etag: Option<HeaderValue>,
    pub last_modified: Option<HeaderValue>,
    pub stale_while_revalidate: Option<Duration>,
    pub stale_if_error: Option<Duration>,
    pub must_revalidate: bool,
    /// Whether the response may answer a request with `Authorization`
    /// (RFC 9111 section 3.5). Only checked for public entries.
    pub answers_authorized: bool,
}

impl StoredEntry {
    /// Whether nothing can use the entry any more, not even stale.
    pub(super) fn is_past_use(&self) -> bool {
        let stale_window = if self.must_revalidate {
            None
        } else {
            self.stale_while_revalidate.max(self.stale_if_error)
        };
        self.created_at.elapsed() > self.ttl + stale_window.unwrap_or_default()
    }
}

#[derive(Clone, Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct LookupEntry {
    pub scope: CacheScope,
    pub status: StatusCode,
    pub headers: Arc<HeaderMap>,
    pub body: Option<Bytes>,
    pub lsc_cookies: Arc<Vec<HeaderValue>>,
    pub created_at: Instant,
    pub age: Duration,
    pub etag: Option<HeaderValue>,
    pub last_modified: Option<HeaderValue>,
    pub stale_if_error: Option<Duration>,
    pub must_revalidate: bool,
    pub ttl: Duration,
}

impl LookupEntry {
    pub(super) fn from_stored(stored: StoredEntry, age: Duration) -> Self {
        Self {
            scope: stored.scope,
            status: stored.status,
            headers: stored.headers,
            body: stored.body,
            lsc_cookies: stored.lsc_cookies,
            created_at: stored.created_at,
            age,
            etag: stored.etag,
            last_modified: stored.last_modified,
            stale_if_error: stored.stale_if_error,
            must_revalidate: stored.must_revalidate,
            ttl: stored.ttl,
        }
    }
}

#[derive(Default, Clone, Copy)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct StoreStats {
    pub size_evictions: usize,
    pub expired_evictions: usize,
    pub purged: usize,
}

/// How many entries of each scope an invalidation removed.
#[derive(Default, Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct InvalidatedEntries {
    pub public: usize,
    pub private: usize,
}

/// Why a lookup found no entry to serve.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum LookupMiss {
    /// No variant is stored for the base key.
    UnknownBaseKey,
    /// Variants are stored for the base key, but none has the values of the
    /// request for the headers and cookies that select one.
    NoMatchingVariant,
    /// Like [`Self::NoMatchingVariant`], but some of the variants are private,
    /// so they can also belong to other clients.
    NoMatchingEntry,
    /// The entry must not answer a request with `Authorization`.
    NotForAuthorized,
    /// The entry is past its stale-while-revalidate window.
    Expired,
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct LookupOutcome {
    pub entry: Result<(LookupEntry, String, LookupHit), LookupMiss>,
    pub stats: StoreStats,
    pub items: usize,
}
