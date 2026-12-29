mod key;
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) mod persist;
mod purge;
mod tests;
mod types;
mod validators;
mod writes;

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use ahash::{AHashMap, AHashSet, RandomState};
use dashmap::Entry;
use http::header::{self, HeaderMap};
use quick_cache::sync::Cache;
use quick_cache::{DefaultHashBuilder, Lifecycle, UnitWeighter};
use rustc_hash::{FxBuildHasher, FxHashMap, FxHashSet};
use tokio::sync::Notify;

use crate::lscache::{LiteSpeedCacheControl, PurgeOperation};
use crate::policy::{
    CacheScope, RevalidatedReuse, reuse_after_revalidation, strip_no_cache_fields, upstream_age,
};
use crate::store::persist::writer::ZonePersistState;

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) use self::key::{PART_END, key_text, normalize_key_value};
use self::key::{build_entry_key, requested_url};
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) use self::purge::PrivatePurge;
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) use self::purge::{remove_hop_by_hop_headers, strip_store_headers};
use self::types::StoredVariant;
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) use self::types::{
    InvalidatedEntries, LookupEntry, LookupHit, LookupMiss, LookupOutcome, StoreStats, StoredEntry,
    VaryRule,
};

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) use self::validators::{HeadMatch, NotModifiedMatch, Validators};
use self::writes::RecentWrites;

/// Maximum number of variants tracked per base key. Bounds the variant map so
/// arbitrary `Vary` combinations cannot grow it without limit.
const MAX_VARIANTS_PER_BASE: usize = 64;

/// `cleanup_expired` iterates the whole entry cache, so it runs on this
/// interval and not per request. Lookups skip expired entries between scans.
const CLEANUP_INTERVAL: Duration = Duration::from_secs(1);

/// Build the candidate entry keys for a request under a set of registered
/// variants, in lookup order: private variants (when a private key is present)
/// first, then public ones, each in insertion order.
fn build_candidate_keys(
    base_key: &str,
    private_key: Option<&str>,
    headers: &HeaderMap,
    cookies: &AHashMap<String, String>,
    variables: &FxHashMap<String, String>,
    variants: &[StoredVariant],
) -> Vec<String> {
    let mut candidate_keys = Vec::with_capacity(variants.len());
    if let Some(private_key) = private_key {
        for variant in variants
            .iter()
            .filter(|variant| variant.scope == CacheScope::Private)
        {
            candidate_keys.push(build_entry_key(
                base_key,
                variant.scope,
                Some(private_key),
                &variant.vary,
                headers,
                cookies,
                variables,
            ));
        }
    }
    for variant in variants
        .iter()
        .filter(|variant| variant.scope == CacheScope::Public)
    {
        candidate_keys.push(build_entry_key(
            base_key,
            variant.scope,
            None,
            &variant.vary,
            headers,
            cookies,
            variables,
        ));
    }
    candidate_keys
}

/// Whether the entry must not answer the request because of its `Authorization`.
///
/// RFC 9111 section 3.5: a shared cache must not use a stored response for a
/// request with `Authorization` unless the response allows it. Such a request
/// goes to the origin.
fn is_refused_for(headers: &HeaderMap, entry: &StoredEntry) -> bool {
    headers.contains_key(header::AUTHORIZATION)
        && entry.scope == CacheScope::Public
        && !entry.answers_authorized
}

/// The header fields of an answer without content, a `304` or one to `HEAD`, for
/// the entry it is about.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct HeaderUpdate<'a> {
    pub headers: HeaderMap,
    /// The rule of the new headers, `None` when they rule out storing.
    pub vary: Option<&'a VaryRule>,
    pub ls_control: Option<&'a LiteSpeedCacheControl>,
    pub litespeed_override_cache_control: bool,
    pub enable_stale_if_error: bool,
    /// Whether the request had `Authorization`.
    pub has_authorization: bool,
    /// When the request was sent.
    pub request_time: Instant,
    /// The validators of the entry that the answer was compared with.
    pub validators: Validators<'a>,
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct CacheStore {
    entries: Cache<String, StoredEntry, UnitWeighter, DefaultHashBuilder, StoreLifecycle>,
    base_key_entries: Arc<dashmap::DashMap<String, FxHashSet<String>, FxBuildHasher>>,
    variants_by_base: dashmap::DashMap<String, Arc<Vec<StoredVariant>>, RandomState>,
    /// The keys of `variants_by_base` by requested path and query, whatever
    /// their host. Changed only while the entry of `variants_by_base` is locked.
    base_keys_by_url: dashmap::DashMap<String, FxHashSet<String>, FxBuildHasher>,
    writes: RecentWrites,
    max_entries: AtomicUsize,
    inflight: dashmap::DashMap<String, Arc<Notify>, FxBuildHasher>,
    persist: OnceLock<Arc<ZonePersistState>>,
    expired_count: Arc<AtomicUsize>,
    cleanup_task_active: AtomicBool,
    cached_len: AtomicUsize,
}

/// Which of several entries that can answer a request does, by the first field
/// that differs.
///
/// A fresh entry goes before a stale one, and the client's own entry before a
/// public one. Of the others the most recent by `Date` is used (RFC 9111 section
/// 4), and `created_at` orders those of the same second.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Rank {
    is_fresh: bool,
    is_private: bool,
    date: SystemTime,
    created_at: Instant,
}

impl Rank {
    fn of(entry: &StoredEntry, age: Duration) -> Self {
        let date = entry
            .headers
            .get(header::DATE)
            .and_then(|date| httpdate::parse_http_date(date.to_str().ok()?).ok());
        Self {
            is_fresh: age <= entry.ttl,
            is_private: entry.scope == CacheScope::Private,
            date: date
                .or_else(|| SystemTime::now().checked_sub(age))
                .unwrap_or(SystemTime::UNIX_EPOCH),
            created_at: entry.created_at,
        }
    }
}

/// The part a request plays in the upstream fetch for a cache key.
#[derive(Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum Fetch {
    /// Fetches, and must call [`CacheStore::complete_fetch`] afterwards.
    Leader,
    /// Is notified when the leader completes.
    Follower(Arc<Notify>),
}

/// Cache lifecycle hook, meant to write a `Delete` record for each eviction
/// (size pressure, capacity shrink, rejected overweight inserts).
// FIXME: `persist` is always `None`: `CacheStore::new` passes none, and
// `attach_persistence` only sets the store's own field. Evictions write no
// `Delete`, so replay can bring an evicted entry back.
#[derive(Clone, Default)]
struct StoreLifecycle {
    persist: Option<Arc<ZonePersistState>>,
    base_key_entries: Arc<dashmap::DashMap<String, FxHashSet<String>, FxBuildHasher>>,
}

#[derive(Default)]
struct StoreRequestState {
    size_evictions: usize,
    evicted_base_keys: Vec<String>,
}

impl Lifecycle<String, StoredEntry> for StoreLifecycle {
    type RequestState = StoreRequestState;

    #[inline]
    fn before_evict(&self, _state: &mut Self::RequestState, key: &String, entry: &mut StoredEntry) {
        // From quick_cache documentation:
        // Note that value replacement (e.g. insertions for the same key) won’t call this method.
        //
        // This is why base key entry eviction is in `before_evict`, not `on_evict`.
        if let Some(mut e) = self.base_key_entries.get_mut(&entry.base_key) {
            e.remove(key);
            if e.is_empty() {
                drop(e);
                self.base_key_entries.remove(&entry.base_key);
            }
        }
    }

    #[inline]
    fn on_evict(&self, state: &mut Self::RequestState, key: String, entry: StoredEntry) {
        state.size_evictions += 1;
        state.evicted_base_keys.push(entry.base_key);
        if let Some(persist) = &self.persist {
            persist.record_delete(&key);
        }
    }
}

impl CacheStore {
    #[inline]
    #[must_use]
    pub(crate) fn new(max_entries: usize) -> Self {
        Self::with_persistence(max_entries, None)
    }

    /// Create a store that mirrors mutations to the given persistence state.
    #[inline]
    fn with_persistence(max_entries: usize, persist: Option<Arc<ZonePersistState>>) -> Self {
        let base_key_entries = Arc::new(dashmap::DashMap::with_hasher(FxBuildHasher));
        let store = Self {
            entries: Cache::with(
                max_entries.max(1),
                max_entries as u64,
                UnitWeighter,
                DefaultHashBuilder::default(),
                StoreLifecycle {
                    persist,
                    base_key_entries: base_key_entries.clone(),
                },
            ),
            base_key_entries,
            variants_by_base: dashmap::DashMap::with_hasher(RandomState::new()),
            base_keys_by_url: dashmap::DashMap::with_hasher(FxBuildHasher),
            writes: RecentWrites::default(),
            max_entries: AtomicUsize::new(max_entries),
            inflight: dashmap::DashMap::with_hasher(FxBuildHasher),
            persist: OnceLock::new(),
            expired_count: Arc::new(AtomicUsize::new(0)),
            cleanup_task_active: AtomicBool::new(false),
            cached_len: AtomicUsize::new(0),
        };
        store.set_max_entries(max_entries);
        store
    }

    /// Attach a persistence state after creation. Only meaningful before the
    /// store is shared; callers create the store and attach in one step.
    #[inline]
    pub(crate) fn attach_persistence(self: &Arc<Self>, persist: Arc<ZonePersistState>) {
        // Weak reference so the store can be dropped: the persistence state
        // outlives the store through the manager's zone registry.
        let weak = Arc::downgrade(self);
        let entry_source: crate::store::persist::writer::EntrySource = Arc::new(move |visit| {
            let Some(store) = weak.upgrade() else {
                return;
            };
            for (key, entry) in store.entries.iter() {
                visit(&key, &entry);
            }
        });
        persist.register_entry_source(entry_source);
        // Persistence is attached once per store; a second attach keeps the
        // first writer.
        let _already_attached = self.persist.set(persist);
    }

    #[inline]
    fn record_put(&self, key: &str, entry: &StoredEntry) {
        if let Some(persist) = self.persist.get() {
            persist.record_put(key, entry);
        }
    }

    #[inline]
    fn record_delete(&self, key: &str) {
        if let Some(persist) = self.persist.get() {
            persist.record_delete(key);
        }
    }

    #[inline]
    pub(crate) fn set_max_entries(&self, max_entries: usize) {
        self.max_entries.store(max_entries, Ordering::Relaxed);
        // The cache splits its capacity over its shards and rounds each share up, so only a
        // multiple of the number of shards holds. Below one entry per shard, `trim` helps.
        let remainder = max_entries % self.entries.num_shards();
        let capacity = if remainder == max_entries {
            max_entries
        } else {
            max_entries - remainder
        };
        self.entries.set_capacity(capacity as u64);
        for base_key in self.trim(None) {
            self.remove_orphaned_base_key(&base_key);
        }
        self.sync_cached_len();
    }

    /// Removes entries other than `newest` until `max_entries` holds, and returns the base keys
    /// of the removed ones. Only a store that was created for many more entries has shards
    /// enough to need this, after a reload that lowers the limit.
    fn trim(&self, newest: Option<&str>) -> Vec<String> {
        let max_entries = self.max_entries.load(Ordering::Relaxed);
        let mut base_keys = Vec::new();
        while self.entries.len() > max_entries {
            let Some((key, _)) = self
                .entries
                .iter()
                .find(|(key, _)| Some(key.as_str()) != newest)
            else {
                break;
            };
            if let Some((_, entry)) = self.remove(&key) {
                self.record_delete(&key);
                base_keys.push(entry.base_key);
            }
        }
        base_keys
    }

    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.cached_len.load(Ordering::Relaxed)
    }

    #[inline]
    fn sync_cached_len(&self) {
        self.cached_len.store(self.entries.len(), Ordering::Relaxed);
    }

    #[inline]
    fn insert_base_key_entry(&self, entry_key: &str, base_key: &str) {
        self.base_key_entries
            .entry(base_key.to_owned())
            .or_default()
            .insert(entry_key.to_owned());
    }

    #[inline]
    fn remove(&self, key: &str) -> Option<(String, StoredEntry)> {
        let res = self.entries.remove(key)?;
        let (ref orig_key, ref entry) = res;
        if !self.entries.contains_key(orig_key)
            && let Some(mut e) = self.base_key_entries.get_mut(&entry.base_key)
        {
            e.remove(orig_key.as_str());
            if e.is_empty() {
                drop(e);
                self.base_key_entries.remove(&entry.base_key);
            }
        }
        self.sync_cached_len();
        Some(res)
    }

    #[inline]
    fn insert(&self, key: String, entry: StoredEntry) {
        self.insert_base_key_entry(&key, &entry.base_key);
        self.entries.insert(key, entry);
        self.sync_cached_len();
    }

    #[inline]
    fn insert_with_lifecycle(
        &self,
        key: String,
        entry: StoredEntry,
        request_state: &mut StoreRequestState,
    ) {
        self.insert_base_key_entry(&key, &entry.base_key);
        self.entries
            .insert_with_lifecycle(key, entry, request_state);
        self.sync_cached_len();
    }

    /// Return the number of active in-flight upstream fetches currently
    /// being coordinated by the singleflight mechanism.
    #[inline]
    pub(crate) fn active_locks(&self) -> usize {
        self.inflight.len()
    }

    #[inline]
    pub(crate) fn begin_fetch(&self, cache_key: &str) -> Fetch {
        match self.inflight.entry(cache_key.to_string()) {
            Entry::Occupied(slot) => Fetch::Follower(Arc::clone(slot.get())),
            Entry::Vacant(slot) => {
                slot.insert(Arc::new(Notify::new()));
                Fetch::Leader
            }
        }
    }

    /// Complete an in-flight fetch: remove the entry and wake all waiters.
    #[inline]
    pub(crate) fn complete_fetch(&self, cache_key: &str) {
        if let Some((_, notify)) = self.inflight.remove(cache_key) {
            notify.notify_waiters();
        }
    }

    #[inline]
    pub(crate) fn lookup(
        &self,
        base_key: &str,
        headers: &HeaderMap,
        cookies: &AHashMap<String, String>,
        private_key: Option<&str>,
        variables: &FxHashMap<String, String>,
    ) -> LookupOutcome {
        let stats = StoreStats {
            expired_evictions: self.take_expired_count(),
            ..Default::default()
        };

        let Some(variants) = self.variants_by_base.get(base_key) else {
            return LookupOutcome {
                entry: Err(LookupMiss::UnknownBaseKey),
                stats,
                items: self.cached_len.load(Ordering::Relaxed),
            };
        };
        let variants = Arc::clone(variants.value());

        let candidate_keys = build_candidate_keys(
            base_key,
            private_key,
            headers,
            cookies,
            variables,
            &variants,
        );

        let now = Instant::now();
        let mut miss = if variants
            .iter()
            .any(|variant| variant.scope == CacheScope::Private)
        {
            LookupMiss::NoMatchingEntry
        } else {
            LookupMiss::NoMatchingVariant
        };
        let mut best: Option<(Rank, (LookupEntry, String, LookupHit))> = None;
        for key in candidate_keys {
            let Some(entry) = self.entries.get(&key) else {
                continue;
            };
            if is_refused_for(headers, &entry) {
                miss = LookupMiss::NotForAuthorized;
                continue;
            }
            let age = now.saturating_duration_since(entry.created_at);
            let hit = if age <= entry.ttl {
                LookupHit::Fresh
            } else {
                let swr_window = entry.stale_while_revalidate.unwrap_or_default();
                if age > entry.ttl + swr_window || entry.must_revalidate {
                    miss = LookupMiss::Expired;
                    continue;
                }
                LookupHit::StaleWhileRevalidate
            };
            let rank = Rank::of(&entry, age);
            if best.as_ref().is_none_or(|(other, _)| rank > *other) {
                best = Some((rank, (LookupEntry::from_stored(entry, age), key, hit)));
            }
        }

        LookupOutcome {
            entry: best.map(|(_, found)| found).ok_or(miss),
            stats,
            items: self.cached_len.load(Ordering::Relaxed),
        }
    }

    /// The entries that can be chosen for the request with their keys, in the
    /// order of preference. They may be expired.
    pub(crate) fn candidates(
        &self,
        base_key: &str,
        headers: &HeaderMap,
        cookies: &AHashMap<String, String>,
        private_key: Option<&str>,
        variables: &FxHashMap<String, String>,
    ) -> Vec<(String, LookupEntry)> {
        let Some(variants) = self
            .variants_by_base
            .get(base_key)
            .map(|list| Arc::clone(&list))
        else {
            return Vec::new();
        };
        let mut ranked: Vec<_> = build_candidate_keys(
            base_key,
            private_key,
            headers,
            cookies,
            variables,
            &variants,
        )
        .into_iter()
        .filter_map(|key| {
            let entry = self.entries.get(&key)?;
            if is_refused_for(headers, &entry) {
                return None;
            }
            let age = entry.created_at.elapsed();
            let rank = Rank::of(&entry, age);
            Some((rank, key, LookupEntry::from_stored(entry, age)))
        })
        .collect();
        ranked.sort_by(|(left, ..), (right, ..)| right.cmp(left));
        ranked
            .into_iter()
            .map(|(_, key, entry)| (key, entry))
            .collect()
    }

    /// Return the first candidate entry key for `base_key` under this
    /// request's scope/vary/private context, matching `lookup`'s candidate
    /// ordering (private variants before public ones). Singleflight coalescing
    /// keys on this so that distinct vary variants of the same URL do not
    /// share an in-flight upstream fetch.
    #[inline]
    pub(crate) fn primary_candidate_key(
        &self,
        base_key: &str,
        headers: &HeaderMap,
        cookies: &AHashMap<String, String>,
        private_key: Option<&str>,
        variables: &FxHashMap<String, String>,
    ) -> Option<String> {
        let variants = self.variants_by_base.get(base_key)?;
        build_candidate_keys(
            base_key,
            private_key,
            headers,
            cookies,
            variables,
            variants.value(),
        )
        .into_iter()
        .next()
    }

    #[inline]
    pub(crate) fn insert_with_request(
        &self,
        mut entry: StoredEntry,
        private_key: Option<&str>,
        request_headers: &HeaderMap,
        request_cookies: &AHashMap<String, String>,
        variables: &FxHashMap<String, String>,
    ) -> (StoreStats, usize) {
        let mut stats = StoreStats {
            expired_evictions: self.take_expired_count(),
            ..Default::default()
        };

        let max_entries = self.max_entries.load(Ordering::Relaxed);
        if max_entries == 0 {
            return (stats, self.cached_len.load(Ordering::Relaxed));
        }

        let key = build_entry_key(
            &entry.base_key,
            entry.scope,
            private_key,
            &entry.vary,
            request_headers,
            request_cookies,
            variables,
        );

        if entry.scope == CacheScope::Private {
            entry.private_key = private_key.map(str::to_string);
        }

        // Record before the insert, so that a `Delete` for an entry that is
        // not admitted (overweight) comes after its `Put`. That `Delete` is
        // still missing: see the FIXME on `StoreLifecycle`.
        self.record_put(&key, &entry);

        self.remember_variant(&entry);

        let mut request_state = StoreRequestState::default();
        self.insert_with_lifecycle(key.clone(), entry, &mut request_state);
        let trimmed = self.trim(Some(&key));
        request_state.size_evictions += trimmed.len();
        request_state.evicted_base_keys.extend(trimmed);
        stats.size_evictions = request_state.size_evictions;
        for base_key in request_state.evicted_base_keys {
            self.remove_orphaned_base_key(&base_key);
        }
        (stats, self.cached_len.load(Ordering::Relaxed))
    }

    #[inline]
    pub(crate) fn purge(
        &self,
        operations: &[PurgeOperation],
        private: PrivatePurge<'_>,
        requesting_host: Option<&str>,
    ) -> (StoreStats, usize) {
        let mut stats = StoreStats::default();
        let mut keys_to_remove = AHashSet::default();

        for (key, entry) in self.entries.iter() {
            if operations.iter().any(|operation| {
                purge::entry_matches_purge(&entry, operation, private, requesting_host)
            }) {
                keys_to_remove.insert(key);
            }
        }

        let mut affected_base_keys = AHashSet::default();
        stats.purged = keys_to_remove.len();
        for key in keys_to_remove {
            if let Some((_, entry)) = self.remove(&key) {
                self.record_delete(&key);
                affected_base_keys.insert(entry.base_key);
            }
        }

        for base_key in &affected_base_keys {
            self.remove_orphaned_base_key(base_key);
        }

        (stats, self.cached_len.load(Ordering::Relaxed))
    }

    /// Records a write to the URL of `base_key` on `host`, and removes its entries
    /// like [`Self::remove_url`].
    pub(crate) fn invalidate_url(&self, host: &str, base_key: &str) -> InvalidatedEntries {
        // Recorded first: a response that is stored in between is then removed
        // here or by the one who stored it.
        self.writes.record(host, requested_url(base_key));
        self.remove_url(host, base_key)
    }

    /// Whether [`Self::invalidate_url`] may have run for the URL since `time`.
    pub(crate) fn was_written_since(&self, host: &str, base_key: &str, time: Instant) -> bool {
        self.writes.any_since(host, requested_url(base_key), time)
    }

    /// Removes every entry of `host` for the path and query of `base_key`: all
    /// variants, scopes and clients, whatever listener stored them.
    pub(crate) fn remove_url(&self, host: &str, base_key: &str) -> InvalidatedEntries {
        let base_keys: Vec<String> = self
            .base_keys_by_url
            .get(requested_url(base_key))
            .map_or_default(|base_keys| base_keys.iter().cloned().collect());
        let mut invalidated = InvalidatedEntries::default();
        for base_key in base_keys {
            let entry_keys: Vec<String> = self
                .base_key_entries
                .get(&base_key)
                .map_or_default(|keys| keys.iter().cloned().collect());
            for key in entry_keys {
                if self
                    .entries
                    .get(&key)
                    .is_none_or(|entry| entry.purge_host != host)
                {
                    continue;
                }
                if let Some((_, entry)) = self.remove(&key) {
                    self.record_delete(&key);
                    match entry.scope {
                        CacheScope::Public => invalidated.public += 1,
                        CacheScope::Private => invalidated.private += 1,
                    }
                }
            }
            self.remove_orphaned_base_key(&base_key);
        }
        invalidated
    }

    /// Soft-purge matching entries: expire them in place instead of deleting.
    ///
    /// Expired entries stay stored with `ttl` zeroed, so the next lookup can
    /// still serve them as `StaleWhileRevalidate` (or `StaleIfError`) when the
    /// stored freshness windows allow it. Without a stale window this degrades
    /// to a plain miss, exactly like a hard purge. Persistence mirrors the
    /// mutation via `Put` records so replay converges.
    #[inline]
    pub(crate) fn purge_stale(
        &self,
        operations: &[PurgeOperation],
        private: PrivatePurge<'_>,
        requesting_host: Option<&str>,
    ) -> (StoreStats, usize) {
        let mut stats = StoreStats::default();

        let mut keys_to_expire = AHashSet::default();
        for (key, entry) in self.entries.iter() {
            if operations.iter().any(|operation| {
                purge::entry_matches_purge(&entry, operation, private, requesting_host)
            }) {
                keys_to_expire.insert(key);
            }
        }

        stats.purged = keys_to_expire.len();
        for key in keys_to_expire {
            self.expire(&key);
        }

        (stats, self.cached_len.load(Ordering::Relaxed))
    }

    /// Makes the entry stale and keeps it.
    pub(crate) fn expire(&self, cache_key: &str) {
        self.change_entry(cache_key, |entry| entry.ttl = Duration::ZERO);
    }

    fn change_entry(&self, cache_key: &str, change: impl FnOnce(&mut StoredEntry)) {
        let Some(mut entry) = self.entries.get(cache_key) else {
            return;
        };
        change(&mut entry);
        if self
            .entries
            .replace(cache_key.to_owned(), entry.clone(), false)
            .is_ok()
        {
            self.record_put(cache_key, &entry);
        }
    }

    /// Drop a base key's variant registry once no entry references it, so the
    /// map does not leak orphaned base keys after expiry, size eviction, or
    /// purge.
    #[inline]
    fn remove_orphaned_base_key(&self, base_key: &str) {
        let has_remaining = self
            .base_key_entries
            .get(base_key)
            .is_some_and(|keys| !keys.is_empty());
        if has_remaining {
            return;
        }
        if let Entry::Occupied(variants) = self.variants_by_base.entry(base_key.to_owned()) {
            let url = requested_url(base_key);
            if let Some(mut base_keys) = self.base_keys_by_url.get_mut(url) {
                base_keys.remove(base_key);
            }
            self.base_keys_by_url
                .remove_if(url, |_, base_keys| base_keys.is_empty());
            variants.remove();
        }
    }

    #[inline]
    fn cleanup_expired(&self) -> usize {
        let expired_keys: Vec<String> = self
            .entries
            .iter()
            .filter(|(_, entry)| entry.is_past_use())
            .map(|(key, _)| key)
            .collect();

        let mut count = 0;
        let mut orphaned_base_keys = AHashSet::default();
        for key in expired_keys {
            if let Some((_, entry)) = self.remove(&key) {
                self.record_delete(&key);
                count += 1;
                orphaned_base_keys.insert(entry.base_key);
            }
        }
        for base_key in orphaned_base_keys {
            self.remove_orphaned_base_key(&base_key);
        }
        self.expired_count.fetch_add(count, Ordering::Relaxed);
        count
    }

    /// Update headers on an existing cache entry without replacing the body,
    /// or drop the entry when the new headers no longer allow storing it. An
    /// entry whose own vary rule does not cover the new one is dropped too: its
    /// key could match requests that need another response.
    ///
    /// Returns the merged headers in both cases: the revalidated response
    /// still answers the request that asked for it. Returns `None` when the
    /// entry is gone, or was replaced by one with other validators.
    ///
    /// Header fields that may be meant for one client must not get into a public
    /// entry. It then stays as it was, and the result is `None` too.
    #[inline]
    pub(crate) fn update_entry_headers_by_key(
        &self,
        cache_key: &str,
        update: HeaderUpdate<'_>,
    ) -> Option<Arc<HeaderMap>> {
        let HeaderUpdate {
            headers: mut new_headers,
            vary,
            ls_control,
            litespeed_override_cache_control,
            enable_stale_if_error,
            has_authorization,
            request_time,
            validators,
        } = update;
        let has_set_cookie = new_headers.contains_key(header::SET_COOKIE);
        let mut entry = self.entry_with_validators(cache_key, validators)?;
        let age = upstream_age(&new_headers).unwrap_or_default();
        strip_store_headers(&mut new_headers);
        {
            let headers = Arc::make_mut(&mut entry.headers);
            headers.remove(header::SET_COOKIE);
            merge_revalidation_headers(headers, new_headers);
        }
        entry.etag = entry.headers.get(header::ETAG).cloned();
        entry.last_modified = entry.headers.get(header::LAST_MODIFIED).cloned();

        let merged_headers = Arc::clone(&entry.headers);
        let reuse = vary
            .filter(|vary| entry.vary.covers(vary))
            .and_then(|_covered| {
                reuse_after_revalidation(
                    entry.scope,
                    entry.status,
                    &merged_headers,
                    ls_control,
                    litespeed_override_cache_control,
                )
            });
        let Some(RevalidatedReuse {
            freshness,
            no_cache_field_names,
        }) = reuse
        else {
            if self.remove(cache_key).is_some() {
                self.record_delete(cache_key);
                self.remove_orphaned_base_key(&entry.base_key);
            }
            return Some(merged_headers);
        };
        let answers_authorized = crate::policy::permits_authorized_reuse(
            &merged_headers,
            ls_control,
            litespeed_override_cache_control,
        );
        if entry.scope == CacheScope::Public {
            // RFC 9111 section 3.5: a shared cache must not store the answer to such
            // a request without this permission.
            let lost_permission = has_authorization && !answers_authorized;
            if lost_permission {
                self.change_entry(cache_key, |entry| entry.answers_authorized = false);
            }
            if lost_permission || has_set_cookie {
                return None;
            }
        }
        if !no_cache_field_names.is_empty() {
            strip_no_cache_fields(Arc::make_mut(&mut entry.headers), &no_cache_field_names);
        }
        let (created_at, freshness) = freshness
            .with_stale_if_error(enable_stale_if_error)
            .counted_from(request_time, age);
        entry.created_at = created_at;
        entry.ttl = freshness.ttl;
        entry.stale_while_revalidate = freshness.stale_while_revalidate;
        entry.stale_if_error = freshness.stale_if_error;
        entry.must_revalidate = freshness.must_revalidate;
        entry.answers_authorized = answers_authorized;

        let replaced = self
            .entries
            .replace(cache_key.to_string(), entry.clone(), false);
        // Only mirror the revalidated state when it was actually admitted;
        // an overweight replacement is evicted again by the lifecycle, so
        // replaying a Put here would diverge from memory.
        if replaced.is_ok() {
            self.record_put(cache_key, &entry);
        }
        Some(merged_headers)
    }

    /// Removes the entry, unless it was replaced by one with other validators.
    pub(crate) fn remove_with_validators(&self, cache_key: &str, validators: Validators<'_>) {
        if self.entry_with_validators(cache_key, validators).is_none() {
            return;
        }
        if let Some((_, entry)) = self.remove(cache_key) {
            self.record_delete(cache_key);
            self.remove_orphaned_base_key(&entry.base_key);
        }
    }

    fn entry_with_validators(
        &self,
        cache_key: &str,
        validators: Validators<'_>,
    ) -> Option<StoredEntry> {
        self.entries.get(cache_key).filter(|entry| {
            validators
                == Validators {
                    etag: entry.etag.as_ref(),
                    last_modified: entry.last_modified.as_ref(),
                }
        })
    }

    /// Replay a restored `Put` record into the store. Returns `false` when
    /// the entry was skipped (persistence disabled by `max_entries 0`, or
    /// the entry is already expired beyond its stale windows).
    pub(crate) fn restore_entry(&self, key: String, entry: StoredEntry) -> bool {
        if self.max_entries.load(Ordering::Relaxed) == 0 {
            return false;
        }
        if entry.is_past_use() {
            return false;
        }

        self.remember_variant(&entry);

        self.insert(key, entry);
        true
    }

    /// Records `entry`'s scope and vary rule as a variant of its base key.
    ///
    /// Variant cardinality per base is bounded: the oldest variant (front of
    /// the insertion-ordered list) is dropped before a new one is admitted.
    fn remember_variant(&self, entry: &StoredEntry) {
        let variant = StoredVariant {
            scope: entry.scope,
            vary: entry.vary.clone(),
        };
        let mut variants = self
            .variants_by_base
            .entry(entry.base_key.clone())
            .or_insert_with(|| {
                self.base_keys_by_url
                    .entry(requested_url(&entry.base_key).to_owned())
                    .or_default()
                    .insert(entry.base_key.clone());
                Arc::new(Vec::new())
            });
        if !variants.contains(&variant) {
            let list = Arc::make_mut(&mut *variants);
            if list.len() >= MAX_VARIANTS_PER_BASE {
                list.remove(0);
            }
            list.push(variant);
        }
        drop(variants);
    }

    pub(crate) fn restore_delete(&self, key: &str) {
        if let Some((_, entry)) = self.remove(key) {
            self.remove_orphaned_base_key(&entry.base_key);
        }
    }

    #[inline]
    pub(crate) fn ensure_cleanup_task(
        self: &Arc<Self>,
        secondary_runtime: &tokio::runtime::Handle,
    ) {
        if self.cleanup_task_active.swap(true, Ordering::Relaxed) {
            return;
        }
        let store = self.clone();
        secondary_runtime.spawn(async move {
            let mut interval = tokio::time::interval(CLEANUP_INTERVAL);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                store.cleanup_expired();
            }
        });
    }

    #[inline]
    fn take_expired_count(&self) -> usize {
        self.expired_count.swap(0, Ordering::Relaxed)
    }

    #[inline]
    pub(crate) fn is_cleanup_active(&self) -> bool {
        self.cleanup_task_active.load(Ordering::Relaxed)
    }
}

/// Merge 304 revalidation headers into the stored headers.
///
/// Per RFC 9111 section 4.3.4, field values received in a 304 response replace the
/// stored values for the same field names. Field names absent from the 304
/// keep their stored values. `HeaderMap::extend` appends instead, which would
/// accumulate duplicate `Cache-Control` (and other) values on every revalidation.
/// `Content-Length` is never updated (section 3.2): it describes the stored body.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn merge_revalidation_headers(stored: &mut HeaderMap, mut update: HeaderMap) {
    update.remove(header::CONTENT_LENGTH);
    let names: Vec<http::header::HeaderName> = update.keys().cloned().collect();
    for name in names {
        stored.remove(name);
    }
    stored.extend(update);
}
