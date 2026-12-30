use std::sync::Arc;
use std::time::{Duration, Instant};

use ahash::AHashMap;
use bytes::Bytes;
use http::header::{HeaderName, HeaderValue};
use http::{HeaderMap, StatusCode};
use rustc_hash::FxHashMap;

use crate::lscache::ScopedTag;
use crate::policy::CacheScope;

use super::purges::PurgeId;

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

/// How long an expired entry with a validator stays stored, so that the upstream can
/// confirm it with a 304. It takes no place from other entries: a full store
/// removes such entries first.
const REVALIDATION_RETENTION: Duration = Duration::from_hours(1);

/// What an entry can still do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum EntryUse {
    /// It answers requests, at least in place of an error of the upstream.
    Answers,
    /// It answers a request once the upstream has confirmed it.
    AwaitsConfirmation,
    None,
}

impl StoredEntry {
    pub(super) fn current_use(&self) -> EntryUse {
        let stale_window = if self.must_revalidate {
            None
        } else {
            self.stale_while_revalidate.max(self.stale_if_error)
        };
        let age = self.created_at.elapsed();
        if age <= self.ttl + stale_window.unwrap_or_default() {
            EntryUse::Answers
        } else if self.has_validator() && age <= self.ttl + REVALIDATION_RETENTION {
            EntryUse::AwaitsConfirmation
        } else {
            EntryUse::None
        }
    }

    fn has_validator(&self) -> bool {
        can_be_validated(self.status, self.etag.as_ref(), self.last_modified.as_ref())
    }

    /// When the entry stopped to be fresh.
    pub(super) fn expired_at(&self) -> Option<Instant> {
        self.created_at.checked_add(self.ttl)
    }
}

/// Whether a conditional request can ask for a stored response. A server
/// evaluates preconditions only when the answer without them is a success (RFC
/// 9110 section 13.2.1), so a 304 never confirms an error or a redirect.
///
/// `*` is no entity tag. In `If-None-Match` it would match whatever the upstream has.
fn can_be_validated(
    status: StatusCode,
    etag: Option<&HeaderValue>,
    last_modified: Option<&HeaderValue>,
) -> bool {
    status.is_success() && (etag.is_some_and(|etag| etag != "*") || last_modified.is_some())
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

    pub(crate) fn has_validator(&self) -> bool {
        can_be_validated(self.status, self.etag.as_ref(), self.last_modified.as_ref())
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
}

/// A number of entries by scope.
#[derive(Default, Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ScopeCounts {
    pub public: usize,
    pub private: usize,
}

impl ScopeCounts {
    pub(super) const fn add(&mut self, scope: CacheScope) {
        match scope {
            CacheScope::Public => self.public += 1,
            CacheScope::Private => self.private += 1,
        }
    }

    pub(crate) const fn total(self) -> usize {
        self.public + self.private
    }
}

/// What a purge did.
#[derive(Clone, Copy, Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct Purged {
    pub id: PurgeId,
    pub deleted: ScopeCounts,
    /// The entries that are stale now.
    pub expired: ScopeCounts,
}

/// Why a response that may be stored was not.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum NotStored {
    /// A write to its URL came after its request began.
    WrittenMeanwhile,
    /// A purge of its entry came after its request began.
    PurgedMeanwhile,
    /// `max_entries` of the zone is 0.
    ZoneWithoutCapacity,
}

impl NotStored {
    /// The `detail` in `Cache-Status`.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::WrittenMeanwhile => "written-meanwhile",
            Self::PurgedMeanwhile => "purged-meanwhile",
            Self::ZoneWithoutCapacity => "zone-without-capacity",
        }
    }
}

/// The request that a response answers.
#[derive(Clone, Copy)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct AnsweredRequest<'a> {
    pub headers: &'a HeaderMap,
    pub cookies: &'a AHashMap<String, String>,
    pub variables: &'a FxHashMap<String, String>,
    pub private_key: Option<&'a str>,
    /// When the request was sent.
    pub time: Instant,
    /// The purge that the response asked for.
    pub own_purge: Option<PurgeId>,
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct StoreOutcome {
    pub stats: StoreStats,
    pub items: usize,
    /// Why the response is not stored, or `None` when it is.
    pub not_stored: Option<NotStored>,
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
    /// The entry is past its stale-while-revalidate window. The upstream may still
    /// confirm it.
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
