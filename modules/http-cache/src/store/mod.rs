mod index;
mod key;
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) mod persist;
mod purge;
mod purges;
mod retained;
mod tests;
mod types;
mod validators;
mod writes;

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use ahash::AHashMap;
use dashmap::Entry;
use http::header::{self, HeaderMap};
use parking_lot::Mutex;
use quick_cache::sync::{Cache, EntryAction, EntryResult};
use quick_cache::{DefaultHashBuilder, Lifecycle, UnitWeighter};
use rustc_hash::{FxBuildHasher, FxHashMap};
use tokio::sync::Notify;
use tokio::sync::futures::OwnedNotified;

use crate::lscache::{LiteSpeedCacheControl, PurgeMode, PurgeOperation};
use crate::policy::{
    CacheScope, RevalidatedReuse, reuse_after_revalidation, strip_no_cache_fields, upstream_age,
};
use crate::search::SearchVariation;
use crate::store::persist::writer::ZonePersistState;

use self::index::KeyIndex;

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) use self::key::{PART_END, key_text, normalize_key_value, origin_of};
use self::key::{build_entry_key, requested_url, simplified_base_key};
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
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) use self::purges::PurgeId;
use self::purges::RecentPurges;
use self::retained::RetainedKeys;
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) use self::types::{
    AnsweredRequest, LookupEntry, LookupHit, LookupMiss, LookupOutcome, NotStored, Purged,
    ScopeCounts, StoreOutcome, StoreStats, StoredEntry, VaryRule,
};
use self::types::{EntryUse, StoredVariant};

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) use self::validators::{HeadMatch, NotModifiedMatch, Validators};
use self::writes::RecentWrites;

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

/// What a lookup looks for.
#[derive(Default)]
struct Candidates {
    /// The keys of the entries that can answer the request. One that is stored for another
    /// URL can do so only if it has the search variation.
    keys: Vec<(String, Option<Arc<SearchVariation>>)>,
    /// Whether there is any entry for the URL.
    is_known: bool,
    has_private: bool,
    /// The base key that a response will probably be stored under.
    expected_base_key: Option<String>,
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
    /// The purge that the answer asked for.
    pub own_purge: Option<PurgeId>,
    /// The validators of the entry that the answer was compared with.
    pub validators: Validators<'a>,
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct CacheStore {
    entries: Cache<String, StoredEntry, UnitWeighter, DefaultHashBuilder, StoreLifecycle>,
    index: KeyIndex,
    writes: RecentWrites,
    purges: RecentPurges,
    max_entries: AtomicUsize,
    inflight: dashmap::DashMap<String, Arc<Notify>, FxBuildHasher>,
    persist: SharedPersistence,
    retained: RetainedKeys,
    expired_count: Arc<AtomicUsize>,
    cleanup_task_active: AtomicBool,
    cached_len: AtomicUsize,
    /// Held while `cached_len` is updated.
    counting: Mutex<()>,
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
    /// Is notified when the leader completes, also if that is before the first
    /// poll.
    Follower(OwnedNotified),
}

/// The persistence state of a store, empty until one is attached.
type SharedPersistence = Arc<OnceLock<Arc<ZonePersistState>>>;

/// Handles the evictions of the entry cache, which happen under one of its locks.
#[derive(Clone)]
struct StoreLifecycle {
    persist: SharedPersistence,
}

struct EvictedKey {
    key: String,
    base_key: String,
}

impl Lifecycle<String, StoredEntry> for StoreLifecycle {
    type RequestState = Vec<EvictedKey>;

    // Not `on_evict`, which also gets the entries that another one for the same
    // key replaces.
    #[inline]
    fn before_evict(
        &self,
        evicted: &mut Self::RequestState,
        key: &String,
        entry: &mut StoredEntry,
    ) {
        if let Some(persist) = self.persist.get() {
            persist.record_delete(key);
        }
        evicted.push(EvictedKey {
            key: key.clone(),
            base_key: entry.base_key.clone(),
        });
    }
}

impl CacheStore {
    #[inline]
    #[must_use]
    pub(crate) fn new(max_entries: usize) -> Self {
        let persist = SharedPersistence::default();
        let store = Self {
            entries: Cache::with(
                max_entries.max(1),
                max_entries as u64,
                UnitWeighter,
                DefaultHashBuilder::default(),
                StoreLifecycle {
                    persist: Arc::clone(&persist),
                },
            ),
            index: KeyIndex::new(),
            writes: RecentWrites::default(),
            purges: RecentPurges::default(),
            max_entries: AtomicUsize::new(max_entries),
            inflight: dashmap::DashMap::with_hasher(FxBuildHasher),
            persist,
            retained: RetainedKeys::default(),
            expired_count: Arc::new(AtomicUsize::new(0)),
            cleanup_task_active: AtomicBool::new(false),
            cached_len: AtomicUsize::new(0),
            counting: Mutex::new(()),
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

    pub(crate) fn persistence(&self) -> Option<&Arc<ZonePersistState>> {
        self.persist.get()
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
        for shard in 0..self.entries.num_shards() {
            while self.entries.len() > capacity && self.remove_retained(shard) {}
        }
        self.entries.set_capacity(capacity as u64);
        // The cache doesn't tell which entries that evicted.
        self.index.retain(|key| self.is_stored(key));
        self.trim(None);
        self.sync_cached_len();
    }

    /// Removes entries other than `newest` until `max_entries` holds, and returns how many it
    /// removed. Only a store that was created for many more entries has shards
    /// enough to need this, after a reload that lowers the limit.
    fn trim(&self, newest: Option<&str>) -> usize {
        let max_entries = self.max_entries.load(Ordering::Relaxed);
        let mut trimmed = 0;
        while self.entries.len() > max_entries {
            let Some((key, _)) = self
                .entries
                .iter()
                .find(|(key, _)| Some(key.as_str()) != newest)
            else {
                break;
            };
            trimmed += usize::from(self.remove(&key).is_some());
        }
        trimmed
    }

    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.cached_len.load(Ordering::Relaxed)
    }

    #[inline]
    fn sync_cached_len(&self) {
        // Otherwise a slower thread could store an older length last.
        let _counting = self.counting.lock();
        self.cached_len.store(self.entries.len(), Ordering::Relaxed);
    }

    #[inline]
    fn is_stored(&self, key: &str) -> bool {
        self.entries.contains_key(key)
    }

    #[inline]
    fn remove(&self, key: &str) -> Option<StoredEntry> {
        self.remove_if(key, |_| true)
    }

    /// Removes the entry if it meets `condition` when it is removed.
    fn remove_if(
        &self,
        key: &str,
        condition: impl FnOnce(&StoredEntry) -> bool,
    ) -> Option<StoredEntry> {
        let (_, entry) = self.entries.remove_if(key, condition)?;
        self.record_delete(key);
        self.index
            .forget(&entry.base_key, key, |key| self.is_stored(key));
        self.sync_cached_len();
        Some(entry)
    }

    /// Stores the entry and returns how many others were evicted for it.
    #[inline]
    fn insert(&self, key: String, entry: StoredEntry) -> usize {
        let made_room = self.is_crowded()
            && !self.is_stored(&key)
            && self.remove_retained(self.entries.shard_index(&key));
        let mut evicted = Vec::new();
        self.index.add(key, entry, |key, entry| {
            self.entries.insert_with_lifecycle(key, entry, &mut evicted);
        });
        for EvictedKey { key, base_key } in &evicted {
            self.index.forget(base_key, key, |key| self.is_stored(key));
        }
        self.sync_cached_len();
        evicted.len() + usize::from(made_room)
    }

    /// Whether the next new entry may take the place of another one.
    ///
    /// The entry cache doesn't tell how full one of its parts is. Keys spread over
    /// the parts unevenly, so with several parts one can be full before the store
    /// is.
    fn is_crowded(&self) -> bool {
        let max_entries = self.max_entries.load(Ordering::Relaxed);
        let limit = if self.entries.num_shards() == 1 {
            max_entries
        } else {
            max_entries - max_entries / 4
        };
        self.len() >= limit
    }

    /// Removes the entry that expired first among those in the part `shard` that
    /// are only kept to be revalidated. Returns whether there was one.
    fn remove_retained(&self, shard: usize) -> bool {
        while let Some(key) = self.retained.take(shard) {
            let removed = self.remove_if(&key, |entry| entry.current_use() != EntryUse::Answers);
            if removed.is_some() {
                return true;
            }
        }
        false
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
            // While the slot is locked, so that the leader can't complete in between.
            Entry::Occupied(slot) => Fetch::Follower(Arc::clone(slot.get()).notified_owned()),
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

        let candidates = self.find_candidates(base_key, headers, cookies, private_key, variables);
        if !candidates.is_known {
            return LookupOutcome {
                entry: Err(LookupMiss::UnknownBaseKey),
                stats,
                items: self.cached_len.load(Ordering::Relaxed),
            };
        }

        let now = Instant::now();
        let mut miss = if candidates.has_private {
            LookupMiss::NoMatchingEntry
        } else {
            LookupMiss::NoMatchingVariant
        };
        let mut best: Option<(Rank, (LookupEntry, String, LookupHit))> = None;
        for (key, variation) in candidates.keys {
            let Some(entry) = self.candidate(&key, variation.as_deref()) else {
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
        let candidates = self.find_candidates(base_key, headers, cookies, private_key, variables);
        let mut ranked: Vec<_> = candidates
            .keys
            .into_iter()
            .filter_map(|(key, variation)| {
                let entry = self.candidate(&key, variation.as_deref())?;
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

    /// The keys that a request can find its response under: those for its URL, and then
    /// those for URLs that are the same by the search variation of their responses.
    fn find_candidates(
        &self,
        base_key: &str,
        headers: &HeaderMap,
        cookies: &AHashMap<String, String>,
        private_key: Option<&str>,
        variables: &FxHashMap<String, String>,
    ) -> Candidates {
        let equivalents = self.index.equivalents(base_key);
        let mut candidates = Candidates {
            expected_base_key: equivalents.first().map(|(base_key, _)| base_key.clone()),
            ..Candidates::default()
        };
        let own = (base_key.to_owned(), None);
        let equivalents = equivalents
            .into_iter()
            .filter(|(equivalent, _)| equivalent != base_key)
            .map(|(base_key, variation)| (base_key, Some(variation)));
        for (base_key, variation) in std::iter::once(own).chain(equivalents) {
            let Some(variants) = self.index.variants(&base_key) else {
                continue;
            };
            candidates.is_known = true;
            candidates.has_private |= variants
                .iter()
                .any(|variant| variant.scope == CacheScope::Private);
            let keys = build_candidate_keys(
                &base_key,
                private_key,
                headers,
                cookies,
                variables,
                &variants,
            );
            candidates
                .keys
                .extend(keys.into_iter().map(|key| (key, variation.clone())));
        }
        candidates
    }

    /// The entry, if it has the search variation that it was looked up by.
    fn candidate(&self, key: &str, variation: Option<&SearchVariation>) -> Option<StoredEntry> {
        let entry = self.entries.get(key)?;
        let is_match = variation.is_none_or(|variation| {
            SearchVariation::of(&entry.headers).as_ref() == Some(variation)
        });
        is_match.then_some(entry)
    }

    /// Return the first candidate entry key for `base_key` under this
    /// request's scope/vary/private context, matching `lookup`'s candidate
    /// ordering (private variants before public ones). Singleflight coalescing
    /// keys on this so that distinct vary variants of the same URL do not
    /// share an in-flight upstream fetch, and URLs that are the same by
    /// `No-Vary-Search` do.
    #[inline]
    pub(crate) fn primary_candidate_key(
        &self,
        base_key: &str,
        headers: &HeaderMap,
        cookies: &AHashMap<String, String>,
        private_key: Option<&str>,
        variables: &FxHashMap<String, String>,
    ) -> Option<String> {
        let candidates = self.find_candidates(base_key, headers, cookies, private_key, variables);
        candidates
            .keys
            .into_iter()
            .next()
            .map(|(key, _)| key)
            .or(candidates.expected_base_key)
    }

    /// Stores a response, unless the store has no capacity, or its URL was written to or its entry was purged
    /// since the request.
    pub(crate) fn store_response(
        &self,
        mut entry: StoredEntry,
        request: AnsweredRequest<'_>,
    ) -> StoreOutcome {
        if self.max_entries.load(Ordering::Relaxed) == 0 {
            return StoreOutcome {
                stats: StoreStats {
                    expired_evictions: self.take_expired_count(),
                    ..Default::default()
                },
                items: self.len(),
                not_stored: Some(NotStored::ZoneWithoutCapacity),
            };
        }
        if entry.scope == CacheScope::Private {
            entry.private_key = request.private_key.map(str::to_owned);
        }
        if let Some(variation) = SearchVariation::of(&entry.headers) {
            entry.base_key = simplified_base_key(&entry.base_key, &variation);
        }
        if let Some(not_stored) = self.overtaken(&entry, request.time, request.own_purge) {
            return StoreOutcome {
                stats: StoreStats {
                    expired_evictions: self.take_expired_count(),
                    ..Default::default()
                },
                items: self.len(),
                not_stored: Some(not_stored),
            };
        }
        let key = build_entry_key(
            &entry.base_key,
            entry.scope,
            request.private_key,
            &entry.vary,
            request.headers,
            request.cookies,
            request.variables,
        );
        let headers = Arc::clone(&entry.headers);
        let stats = self.insert_new(&key, entry);
        // A write or a purge that is recorded after the check above can have
        // looked for the entry before it was stored. This must not count as a use
        // of the entry, which would take the place of one that clients use.
        let mut not_stored = None;
        self.remove_if(&key, |stored| {
            if Arc::ptr_eq(&stored.headers, &headers) {
                not_stored = self.overtaken(stored, request.time, request.own_purge);
            }
            not_stored.is_some()
        });
        StoreOutcome {
            stats,
            items: self.len(),
            not_stored,
        }
    }

    /// Stores an entry for a request that nothing overtook.
    #[cfg(test)]
    pub(crate) fn insert_with_request(
        &self,
        entry: StoredEntry,
        private_key: Option<&str>,
        headers: &HeaderMap,
        cookies: &AHashMap<String, String>,
        variables: &FxHashMap<String, String>,
    ) -> (StoreStats, usize) {
        let outcome = self.store_response(
            entry,
            AnsweredRequest {
                headers,
                cookies,
                variables,
                private_key,
                time: Instant::now(),
                own_purge: None,
            },
        );
        assert!(matches!(
            outcome.not_stored,
            None | Some(NotStored::ZoneWithoutCapacity)
        ));
        (outcome.stats, outcome.items)
    }

    fn insert_new(&self, key: &str, entry: StoredEntry) -> StoreStats {
        let mut stats = StoreStats {
            expired_evictions: self.take_expired_count(),
            ..Default::default()
        };
        // Before the insert, so that the `Delete` of an eviction or a purge that
        // comes right after it follows the `Put`.
        self.record_put(key, &entry);
        stats.size_evictions = self.insert(key.to_owned(), entry) + self.trim(Some(key));
        stats
    }

    /// What happened to the entry of a response since its request at `time`. The
    /// purge that the response itself asked for doesn't count.
    fn overtaken(
        &self,
        entry: &StoredEntry,
        time: Instant,
        own_purge: Option<PurgeId>,
    ) -> Option<NotStored> {
        let url = requested_url(&entry.base_key);
        // The URL of the request is not known any more when others share its entry.
        let is_written = if SearchVariation::of(&entry.headers).is_some() {
            self.writes.any_to_path_since(&entry.purge_host, url, time)
        } else {
            self.writes.any_since(&entry.purge_host, url, time)
        };
        if is_written {
            Some(NotStored::WrittenMeanwhile)
        } else if self.purges.any_since(entry, time, own_purge) {
            Some(NotStored::PurgedMeanwhile)
        } else {
            None
        }
    }

    /// Runs a purge: deletes the entries that it is about, or makes them stale.
    ///
    /// A stale entry stays stored, so the next lookup can still serve it within
    /// its stale windows, or ask the upstream to confirm it.
    pub(crate) fn purge(
        &self,
        operations: &[PurgeOperation],
        private: PrivatePurge<'_>,
        requesting_host: Option<&str>,
    ) -> Purged {
        // Recorded first: a response that is stored in between is then removed
        // here or by the one who stored it.
        let mut purged = Purged {
            id: self.purges.record(operations, private, requesting_host),
            deleted: ScopeCounts::default(),
            expired: ScopeCounts::default(),
        };
        let mode_of =
            |entry: &StoredEntry| purge::purge_mode(entry, operations, private, requesting_host);
        let keys: Vec<String> = self
            .entries
            .iter()
            .filter(|(_, entry)| mode_of(entry).is_some())
            .map(|(key, _)| key)
            .collect();
        for key in keys {
            self.change_entry(&key, |entry| match mode_of(entry) {
                None => (EntryChange::Keep, ()),
                Some(PurgeMode::Delete) => {
                    purged.deleted.add(entry.scope);
                    (EntryChange::Remove, ())
                }
                Some(PurgeMode::Expire) => {
                    purged.expired.add(entry.scope);
                    entry.ttl = Duration::ZERO;
                    (EntryChange::Save, ())
                }
            });
        }
        purged
    }

    /// Records a write to the URL of `base_key` on `host`, and removes the
    /// entries of `host` for its path and query: all variants, scopes and
    /// clients, whatever listener stored them.
    pub(crate) fn invalidate_url(&self, host: &str, base_key: &str) -> ScopeCounts {
        let url = requested_url(base_key);
        // Recorded first, as in `purge`.
        self.writes.record(host, url);
        let mut invalidated = ScopeCounts::default();
        for key in self.index.entry_keys_of_url(url) {
            if let Some(entry) = self.remove_if(&key, |entry| entry.purge_host == host) {
                invalidated.add(entry.scope);
            }
        }
        invalidated
    }

    /// Makes the entry stale and keeps it.
    pub(crate) fn expire(&self, cache_key: &str) {
        self.change_entry(cache_key, |entry| {
            entry.ttl = Duration::ZERO;
            (EntryChange::Save, ())
        });
    }

    /// Changes or removes an entry, so that nothing else can store, change or
    /// remove it meanwhile. Returns the second value that `change` returned, or
    /// `None` when there is no entry.
    ///
    /// `change` must not use the entry cache, which is locked.
    fn change_entry<T>(
        &self,
        cache_key: &str,
        change: impl FnOnce(&mut StoredEntry) -> (EntryChange, T),
    ) -> Option<T> {
        let mut answer = None;
        let result = self
            .entries
            .entry(cache_key, Some(Duration::ZERO), |key, entry| {
                let (change, value) = change(entry);
                answer = Some(value);
                match change {
                    EntryChange::Keep => EntryAction::Retain(()),
                    EntryChange::Save => {
                        self.record_put(key, entry);
                        EntryAction::Retain(())
                    }
                    EntryChange::Remove => {
                        self.record_delete(key);
                        EntryAction::Remove
                    }
                }
            });
        if let EntryResult::Removed(key, entry) = result {
            self.index
                .forget(&entry.base_key, &key, |key| self.is_stored(key));
            self.sync_cached_len();
        }
        answer
    }

    #[inline]
    fn cleanup_expired(&self) -> usize {
        let mut unused = Vec::new();
        let mut retained = vec![Vec::new(); self.entries.num_shards()];
        for (key, entry) in self.entries.iter() {
            match entry.current_use() {
                EntryUse::Answers => {}
                EntryUse::AwaitsConfirmation => {
                    if let Some(keys) = retained.get_mut(self.entries.shard_index(&key)) {
                        keys.push((entry.expired_at(), key));
                    }
                }
                EntryUse::None => unused.push(key),
            }
        }
        let retained = retained
            .into_iter()
            .map(|mut keys| {
                keys.sort_unstable_by(|left, right| right.cmp(left));
                keys.into_iter().map(|(_, key)| key).collect()
            })
            .collect();
        self.retained.replace(retained);

        let mut count = 0;
        for key in unused {
            // A fresh response can have replaced the entry by now.
            let removed = self.remove_if(&key, |entry| entry.current_use() == EntryUse::None);
            count += usize::from(removed.is_some());
        }
        self.expired_count.fetch_add(count, Ordering::Relaxed);
        count
    }

    /// Update headers on an existing cache entry without replacing the body,
    /// or drop the entry when the new headers no longer allow storing it. An
    /// entry whose own vary rule does not cover the new one, or whose
    /// `No-Vary-Search` changes, is dropped too: its key could match requests that
    /// need another response.
    ///
    /// Returns the merged headers in both cases: the revalidated response
    /// still answers the request that asked for it. Returns `None` when the
    /// entry is gone, or was replaced by one with other validators.
    ///
    /// Header fields that may be meant for one client must not get into a public
    /// entry. It then stays as it was, and the result is `None` too. So it does
    /// when its URL was written to or it was purged since the request.
    #[inline]
    pub(crate) fn update_entry_headers_by_key(
        &self,
        cache_key: &str,
        update: HeaderUpdate<'_>,
    ) -> Option<Arc<HeaderMap>> {
        self.change_entry(cache_key, |entry| {
            if update.validators != Validators::of(entry)
                || self
                    .overtaken(entry, update.request_time, update.own_purge)
                    .is_some()
            {
                return (EntryChange::Keep, None);
            }
            apply_header_update(entry, update)
        })
        .flatten()
    }

    /// Removes the entry, unless it was replaced by one with other validators.
    pub(crate) fn remove_with_validators(&self, cache_key: &str, validators: Validators<'_>) {
        self.remove_if(cache_key, |entry| validators == Validators::of(entry));
    }

    /// Replay a restored `Put` record into the store. Returns `false` when
    /// the entry was skipped (persistence disabled by `max_entries 0`, or
    /// nothing can use the entry any more).
    pub(crate) fn restore_entry(&self, key: String, entry: StoredEntry) -> bool {
        if self.max_entries.load(Ordering::Relaxed) == 0 {
            return false;
        }
        if entry.current_use() == EntryUse::None {
            // It replaced the entry that an earlier record stored.
            self.remove(&key);
            return false;
        }

        self.insert(key, entry);
        true
    }

    pub(crate) fn restore_delete(&self, key: &str) {
        self.remove(key);
    }

    #[inline]
    pub(crate) fn ensure_cleanup_task(
        self: &Arc<Self>,
        secondary_runtime: &tokio::runtime::Handle,
    ) {
        if self.cleanup_task_active.swap(true, Ordering::Relaxed) {
            return;
        }
        // The task must not keep the store.
        let store = Arc::downgrade(self);
        secondary_runtime.spawn(async move {
            let mut interval = tokio::time::interval(CLEANUP_INTERVAL);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                let Some(store) = store.upgrade() else {
                    return;
                };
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

/// What happens to an entry that was looked at under its lock.
enum EntryChange {
    Keep,
    /// The entry was changed.
    Save,
    Remove,
}

/// Applies a header update to the entry it is about, see
/// [`CacheStore::update_entry_headers_by_key`].
fn apply_header_update(
    stored: &mut StoredEntry,
    update: HeaderUpdate<'_>,
) -> (EntryChange, Option<Arc<HeaderMap>>) {
    let HeaderUpdate {
        headers: mut new_headers,
        vary,
        ls_control,
        litespeed_override_cache_control,
        enable_stale_if_error,
        has_authorization,
        request_time,
        own_purge: _,
        validators: _,
    } = update;
    let has_set_cookie = new_headers.contains_key(header::SET_COOKIE);
    let mut entry = stored.clone();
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
    // The key of the entry is for the URLs of its old search variation.
    let has_same_urls =
        SearchVariation::of(&stored.headers) == SearchVariation::of(&merged_headers);
    let reuse = vary
        .filter(|vary| has_same_urls && entry.vary.covers(vary))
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
        return (EntryChange::Remove, Some(merged_headers));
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
            stored.answers_authorized = false;
            return (EntryChange::Save, None);
        }
        if has_set_cookie {
            return (EntryChange::Keep, None);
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

    *stored = entry;
    (EntryChange::Save, Some(merged_headers))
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
