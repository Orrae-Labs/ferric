//! Application-level cache for DNS lookups of upstreams.
//!
//! Caches the addresses of strict DNS lookups and the targets of SRV lookups
//! for the TTL of the DNS answer.
//!
//! The cache holds only what DNS answered. Upstreams with different settings,
//! such as client certificates, can share a name.
//!
//! For each name, one lookup runs at a time and every request that needs it
//! waits for the same result. If the DNS server gives no answer, the last known
//! records stay in use, as RFC 8767 describes. An answer that the name does not
//! exist or has no records is an answer, and replaces them.
//!
//! This sits on top of Hickory's internal moka cache, avoiding per-request
//! lock contention and skipping record parsing for hot hostnames.

use std::hash::Hash;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use dashmap::DashMap;
use hickory_proto::op::ResponseCode;
use hickory_resolver::net::{DnsError, NetError};
use tokio::sync::watch;
use tokio::time::Instant;

const MAX_CACHE_ENTRIES: usize = 10_000;

/// How long records are kept after their TTL, for when the DNS server gives no
/// answer. RFC 8767 section 5 suggests one to three days.
const MAX_STALE: Duration = Duration::from_hours(24);
/// How long expired records are used before the next lookup is tried (RFC 8767
/// section 5, "failure recheck timer").
const STALE_RECHECK: Duration = Duration::from_secs(30);
/// How long a lookup without records or answer holds off the next one.
const EMPTY_RECHECK: Duration = Duration::from_secs(5);
/// How long requests wait for the DNS server before they get expired records
/// (RFC 8767 section 5, "client response timer").
const STALE_AFTER: Duration = Duration::from_millis(1_800);

type StrictDnsKey = (String, u16, Vec<IpAddr>);
type SrvKey = (String, Vec<IpAddr>);

/// The DNS records that all requests and health checks share.
#[derive(Default)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct DnsCaches {
    /// The addresses of hostnames, by `(hostname, port, dns_servers)`.
    pub(super) strict_dns: Arc<LookupCache<StrictDnsKey, IpAddr>>,
    /// The targets of SRV records, by `(srv_name, dns_servers)`.
    pub(super) srv: Arc<LookupCache<SrvKey, SrvTarget>>,
}

/// How often the caches had usable records, and how often they had none.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct CacheUse {
    pub hits: u64,
    pub misses: u64,
}

/// A backend that an SRV record names.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct SrvTarget {
    /// Hostname, without the trailing dot.
    pub host: String,
    pub port: u16,
    pub priority: u16,
    pub weight: u16,
}

/// The result of one lookup.
#[derive(Debug)]
pub(super) enum LookupOutcome<T> {
    /// The records, and how long they may be cached.
    Found {
        records: Vec<T>,
        ttl: Duration,
        /// Matches the records that a failed query would have given. The last
        /// known ones stay in use.
        unanswered: Vec<fn(&T) -> bool>,
    },
    /// The DNS server says that there are no such records.
    NoRecords,
    /// The DNS server could not be reached or could not answer.
    Failed,
}

/// Whether `error` is an answer that there are no such records.
pub(super) const fn is_no_records(error: &NetError) -> bool {
    // The resolver also reports SERVFAIL and similar codes as no records.
    matches!(
        error,
        NetError::Dns(DnsError::NoRecordsFound(no_records))
            if matches!(
                no_records.response_code,
                ResponseCode::NoError | ResponseCode::NXDomain
            )
    )
}

struct Entry<T> {
    records: Vec<T>,
    /// The end of the TTL of `records`.
    expires_at: Instant,
    /// Until then, requests get `records` without a lookup. This is after
    /// `expires_at` only while the DNS server does not answer.
    use_until: Instant,
    /// The result of the running lookup, for the requests that wait for it.
    lookup: Option<watch::Receiver<Option<Vec<T>>>>,
}

impl<T: Clone> Entry<T> {
    const fn empty(now: Instant) -> Self {
        Self {
            records: Vec::new(),
            expires_at: now,
            use_until: now,
            lookup: None,
        }
    }

    /// The running lookup. One that ended without a result does not count.
    fn running_lookup(&self) -> Option<&watch::Receiver<Option<Vec<T>>>> {
        self.lookup
            .as_ref()
            .filter(|lookup| lookup.has_changed().is_ok())
    }

    /// Keeps expired records in use until the next try, if there are any.
    fn use_stale(&mut self, now: Instant) -> Option<Vec<T>> {
        if self.records.is_empty() || now >= self.expires_at + MAX_STALE {
            return None;
        }
        self.use_until = now + STALE_RECHECK;
        Some(self.records.clone())
    }
}

/// Records by name, with at most one running lookup for each.
pub(super) struct LookupCache<K: Eq + Hash, T> {
    entries: DashMap<K, Entry<T>, ahash::RandomState>,
    hits: AtomicU64,
    misses: AtomicU64,
}

impl<K: Eq + Hash, T> Default for LookupCache<K, T> {
    fn default() -> Self {
        Self {
            entries: DashMap::with_capacity_and_hasher(64, ahash::RandomState::default()),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
        }
    }
}

impl<K, T> LookupCache<K, T>
where
    K: Clone + Eq + Hash + Send + Sync + 'static,
    T: Clone + Ord + Send + Sync + 'static,
{
    /// The records for `key`, unless they need a lookup.
    pub(super) fn cached(&self, key: &K) -> Option<Vec<T>> {
        let records = self
            .entries
            .get(key)
            .filter(|entry| Instant::now() < entry.use_until)
            .map(|entry| entry.records.clone());
        let counter = if records.is_some() {
            &self.hits
        } else {
            &self.misses
        };
        counter.fetch_add(1, Ordering::Relaxed);
        records
    }

    /// Runs `lookup` on `runtime`, or waits for the one that already runs for
    /// `key`, and returns the records.
    ///
    /// The lookup goes on if the caller gives up, so that a request that times
    /// out does not take the result from the others.
    pub(super) async fn look_up<F>(
        self: &Arc<Self>,
        runtime: &tokio::runtime::Handle,
        key: K,
        lookup: F,
    ) -> Vec<T>
    where
        F: Future<Output = LookupOutcome<T>> + Send + 'static,
    {
        let mut result = self.join_or_start(runtime, key, lookup);
        // Without a result, the runtime is shutting down.
        result
            .wait_for(Option::is_some)
            .await
            .ok()
            .and_then(|records| records.clone())
            .unwrap_or_default()
    }

    fn join_or_start<F>(
        self: &Arc<Self>,
        runtime: &tokio::runtime::Handle,
        key: K,
        lookup: F,
    ) -> watch::Receiver<Option<Vec<T>>>
    where
        F: Future<Output = LookupOutcome<T>> + Send + 'static,
    {
        self.make_room(&key);
        let now = Instant::now();
        let mut entry = self
            .entries
            .entry(key.clone())
            .or_insert_with(|| Entry::empty(now));
        if now < entry.use_until {
            // Another request got the records in the meantime.
            return watch::channel(Some(entry.records.clone())).1;
        }
        if let Some(lookup) = entry.running_lookup() {
            return lookup.clone();
        }
        let (sender, receiver) = watch::channel(None);
        entry.lookup = Some(receiver.clone());
        drop(entry);
        let cache = Arc::clone(self);
        runtime.spawn(async move { cache.run(key, sender, lookup).await });
        receiver
    }

    async fn run<F>(&self, key: K, sender: watch::Sender<Option<Vec<T>>>, lookup: F)
    where
        F: Future<Output = LookupOutcome<T>>,
    {
        let mut lookup = std::pin::pin!(lookup);
        let outcome = if let Ok(outcome) = tokio::time::timeout(STALE_AFTER, &mut lookup).await {
            outcome
        } else {
            let stale = self
                .entries
                .get_mut(&key)
                .and_then(|mut entry| entry.use_stale(Instant::now()));
            if stale.is_some() {
                sender.send_replace(stale);
            }
            lookup.await
        };
        sender.send_replace(Some(self.finish(key, outcome)));
    }

    /// Stores the outcome of a lookup and returns the records to use.
    fn finish(&self, key: K, outcome: LookupOutcome<T>) -> Vec<T> {
        let now = Instant::now();
        let mut entry = self.entries.entry(key).or_insert_with(|| Entry::empty(now));
        entry.lookup = None;
        match outcome {
            LookupOutcome::Found {
                mut records,
                ttl,
                unanswered,
            } => {
                let mut kept = entry.use_stale(now).unwrap_or_default();
                kept.retain(|record| unanswered.iter().any(|matches| matches(record)));
                entry.use_until = now + ttl;
                if kept.is_empty() {
                    entry.expires_at = entry.use_until;
                } else {
                    // `expires_at` stays, since it limits how long the last
                    // known records can be used.
                    entry.use_until = entry.use_until.min(now + STALE_RECHECK);
                    records.append(&mut kept);
                }
                // DNS servers rotate their answers. With a fixed order, the load
                // balancer sees a change only if the backends did change.
                records.sort_unstable();
                entry.records = records;
            }
            LookupOutcome::Failed if entry.use_stale(now).is_some() => {}
            LookupOutcome::NoRecords | LookupOutcome::Failed => {
                entry.records.clear();
                entry.expires_at = now;
                entry.use_until = now + EMPTY_RECHECK;
            }
        }
        entry.records.clone()
    }

    /// Makes sure that a new entry for `key` stays within the size limit.
    fn make_room(&self, key: &K) {
        if self.entries.len() < MAX_CACHE_ENTRIES || self.entries.contains_key(key) {
            return;
        }
        // Expired records are only a fallback, so they go first.
        let now = Instant::now();
        self.entries
            .retain(|_, entry| now < entry.use_until || entry.running_lookup().is_some());
        if self.entries.len() < MAX_CACHE_ENTRIES {
            return;
        }
        let oldest = self
            .entries
            .iter()
            .min_by_key(|entry| entry.use_until)
            .map(|entry| entry.key().clone());
        if let Some(oldest) = oldest {
            self.entries.remove(&oldest);
        }
    }

    /// Removes the entries that no request can use any more.
    fn remove_unusable(&self) {
        let now = Instant::now();
        self.entries.retain(|_, entry| {
            now < entry.use_until
                || entry.running_lookup().is_some()
                || (!entry.records.is_empty() && now < entry.expires_at + MAX_STALE)
        });
    }

    /// Stores an answer without a lookup.
    #[cfg(test)]
    pub(super) fn insert(&self, key: K, records: Vec<T>, ttl: Duration) {
        let unanswered = Vec::new();
        self.finish(
            key,
            LookupOutcome::Found {
                records,
                ttl,
                unanswered,
            },
        );
    }
}

/// Aggregated TTL statistics for the strict DNS cache.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct DnsCacheTtlStats {
    pub min_remaining_secs: f64,
    pub max_remaining_secs: f64,
    pub avg_remaining_secs: f64,
    pub entry_count: usize,
}

impl DnsCaches {
    /// The use of both caches since the last call.
    pub(crate) fn take_use(&self) -> CacheUse {
        let Self { strict_dns, srv } = self;
        CacheUse {
            hits: strict_dns.hits.swap(0, Ordering::Relaxed) + srv.hits.swap(0, Ordering::Relaxed),
            misses: strict_dns.misses.swap(0, Ordering::Relaxed)
                + srv.misses.swap(0, Ordering::Relaxed),
        }
    }

    /// Covers the strict DNS answers that have not expired. `None` if there
    /// are none.
    #[must_use]
    pub(crate) fn strict_dns_ttl_stats(&self) -> Option<DnsCacheTtlStats> {
        let now = Instant::now();
        let mut min = f64::MAX;
        let mut max = 0.0f64;
        let mut sum = 0.0f64;
        let mut count = 0usize;

        for entry in &self.strict_dns.entries {
            let remaining = entry.expires_at.saturating_duration_since(now);
            if remaining.is_zero() {
                continue;
            }
            let remaining = remaining.as_secs_f64();
            min = min.min(remaining);
            max = max.max(remaining);
            sum += remaining;
            count += 1;
        }

        if count == 0 {
            return None;
        }

        Some(DnsCacheTtlStats {
            min_remaining_secs: min,
            max_remaining_secs: max,
            avg_remaining_secs: sum / ferron_core::cast::usize_to_f64(count),
            entry_count: count,
        })
    }

    /// Removes the entries that no request can use any more.
    pub(crate) fn remove_unusable(&self) {
        self.strict_dns.remove_unusable();
        self.srv.remove_unusable();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    type TestCache = LookupCache<&'static str, u8>;

    const TTL: Duration = Duration::from_mins(1);
    const NOTHING: [u8; 0] = [];

    fn found(record: u8) -> LookupOutcome<u8> {
        LookupOutcome::Found {
            records: vec![record],
            ttl: TTL,
            unanswered: Vec::new(),
        }
    }

    /// What a request gets when a lookup would end with `outcome` after `delay`.
    async fn request(
        cache: &Arc<TestCache>,
        delay: Duration,
        outcome: LookupOutcome<u8>,
    ) -> Vec<u8> {
        if let Some(records) = cache.cached(&"name") {
            return records;
        }
        let runtime = tokio::runtime::Handle::current();
        cache
            .look_up(&runtime, "name", async move {
                tokio::time::sleep(delay).await;
                outcome
            })
            .await
    }

    #[tokio::test(start_paused = true)]
    async fn an_answer_is_used_for_its_ttl_and_no_longer() {
        let cache = Arc::<TestCache>::default();
        assert_eq!(request(&cache, Duration::ZERO, found(1)).await, [1]);
        for _ in 0..3 {
            tokio::time::advance(TTL / 4).await;
            assert_eq!(request(&cache, Duration::ZERO, found(2)).await, [1]);
        }
        tokio::time::advance(TTL / 4).await;
        assert_eq!(request(&cache, Duration::ZERO, found(2)).await, [2]);
    }

    // Requirement: each request counts once, whichever cache it reads, and the
    // metrics report it once.
    #[test]
    fn the_use_of_both_caches_is_counted_and_taken_once() {
        let caches = DnsCaches::default();
        let host = ("backend.example".to_owned(), 80, Vec::new());
        assert_eq!(caches.strict_dns.cached(&host), None);
        let address = IpAddr::from([192, 0, 2, 1]);
        caches.strict_dns.insert(host.clone(), vec![address], TTL);
        assert_eq!(caches.strict_dns.cached(&host), Some(vec![address]));
        let service = ("_http._tcp.backend.example".to_owned(), Vec::new());
        assert_eq!(caches.srv.cached(&service), None);

        let CacheUse { hits, misses } = caches.take_use();
        assert_eq!((hits, misses), (1, 2));
        let CacheUse { hits, misses } = caches.take_use();
        assert_eq!((hits, misses), (0, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_lookup_does_not_block_later_requests() {
        for outcome in [LookupOutcome::Failed, LookupOutcome::NoRecords] {
            let cache = Arc::<TestCache>::default();
            assert_eq!(request(&cache, Duration::ZERO, outcome).await, NOTHING);
            // The next requests fail at once, without a lookup for each.
            let start = Instant::now();
            assert_eq!(request(&cache, Duration::ZERO, found(1)).await, NOTHING);
            assert_eq!(start.elapsed(), Duration::ZERO);
            tokio::time::advance(EMPTY_RECHECK).await;
            assert_eq!(request(&cache, Duration::ZERO, found(1)).await, [1]);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn requests_share_one_lookup() {
        let cache = Arc::<TestCache>::default();
        let lookups = Arc::new(AtomicUsize::new(0));
        let runtime = tokio::runtime::Handle::current();
        for round in 1..=2 {
            let requests = (0..50).map(|_| {
                let lookups = Arc::clone(&lookups);
                cache.look_up(&runtime, "name", async move {
                    lookups.fetch_add(1, Ordering::Relaxed);
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    found(round)
                })
            });
            for records in futures_util::future::join_all(requests).await {
                assert_eq!(records, [round]);
            }
            assert_eq!(lookups.load(Ordering::Relaxed), usize::from(round));
            tokio::time::advance(TTL).await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_request_that_gives_up_leaves_the_lookup_to_the_others() {
        let cache = Arc::<TestCache>::default();
        let delay = Duration::from_secs(4);
        let gone = tokio::time::timeout(Duration::from_secs(1), request(&cache, delay, found(1)));
        assert!(gone.await.is_err());
        let start = Instant::now();
        assert_eq!(request(&cache, delay, found(2)).await, [1]);
        assert_eq!(start.elapsed(), Duration::from_secs(3));
    }

    #[tokio::test(start_paused = true)]
    async fn expired_records_are_used_only_while_the_dns_server_fails() {
        let cache = Arc::<TestCache>::default();
        cache.insert("name", vec![1], TTL);
        tokio::time::advance(TTL).await;
        assert_eq!(
            request(&cache, Duration::ZERO, LookupOutcome::Failed).await,
            [1]
        );
        assert_eq!(request(&cache, Duration::ZERO, found(2)).await, [1]);
        // The next try finds the server again.
        tokio::time::advance(STALE_RECHECK).await;
        assert_eq!(request(&cache, Duration::ZERO, found(2)).await, [2]);
        // The server says that the name is gone.
        tokio::time::advance(TTL).await;
        let gone = request(&cache, Duration::ZERO, LookupOutcome::NoRecords).await;
        assert_eq!(gone, NOTHING);
        tokio::time::advance(EMPTY_RECHECK).await;
        let failed = request(&cache, Duration::ZERO, LookupOutcome::Failed).await;
        assert_eq!(failed, NOTHING);
    }

    #[tokio::test(start_paused = true)]
    async fn rotated_answers_give_the_records_in_the_same_order() {
        let cache = Arc::<TestCache>::default();
        for records in [vec![1, 2, 3], vec![2, 3, 1], vec![3, 1, 2]] {
            let rotated = LookupOutcome::Found {
                records,
                ttl: TTL,
                unanswered: Vec::new(),
            };
            assert_eq!(request(&cache, Duration::ZERO, rotated).await, [1, 2, 3]);
            tokio::time::advance(TTL).await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn only_the_records_of_a_failed_query_stay_in_use() {
        let cache = Arc::<TestCache>::default();
        cache.insert("name", vec![1, 2, 100], TTL);
        let partly_found = || LookupOutcome::Found {
            records: vec![3],
            ttl: 10 * TTL,
            unanswered: vec![|record| *record >= 100],
        };
        tokio::time::advance(TTL).await;
        assert_eq!(
            request(&cache, Duration::ZERO, partly_found()).await,
            [3, 100]
        );
        // The failed query is tried again before the TTL of the other ends.
        tokio::time::advance(STALE_RECHECK).await;
        assert_eq!(request(&cache, Duration::ZERO, found(4)).await, [4]);

        cache.insert("name", vec![1, 100], TTL);
        tokio::time::advance(MAX_STALE + TTL).await;
        assert_eq!(request(&cache, Duration::ZERO, partly_found()).await, [3]);
        tokio::time::advance(STALE_RECHECK).await;
        assert_eq!(request(&cache, Duration::ZERO, found(4)).await, [3]);
    }

    #[tokio::test(start_paused = true)]
    async fn expired_records_are_dropped_after_a_day() {
        let cache = Arc::<TestCache>::default();
        cache.insert("name", vec![1], TTL);
        tokio::time::advance(MAX_STALE).await;
        cache.remove_unusable();
        assert_eq!(cache.entries.len(), 1);
        tokio::time::advance(TTL).await;
        assert_eq!(
            request(&cache, Duration::ZERO, LookupOutcome::Failed).await,
            NOTHING
        );
        tokio::time::advance(EMPTY_RECHECK).await;
        cache.remove_unusable();
        assert_eq!(cache.entries.len(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_dns_server_delays_requests_only_briefly() {
        let cache = Arc::<TestCache>::default();
        cache.insert("name", vec![1], TTL);
        tokio::time::advance(TTL).await;
        let slow = Duration::from_secs(20);
        let start = Instant::now();
        assert_eq!(request(&cache, slow, found(2)).await, [1]);
        assert_eq!(start.elapsed(), STALE_AFTER);
        // While the lookup goes on, no other request waits for it.
        assert_eq!(request(&cache, slow, found(3)).await, [1]);
        assert_eq!(start.elapsed(), STALE_AFTER);
        tokio::time::sleep(slow).await;
        assert_eq!(request(&cache, slow, found(3)).await, [2]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_lookup_that_is_lost_is_started_again() {
        let cache = Arc::<TestCache>::default();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let handle = runtime.handle().clone();
        let lost = cache.look_up(&handle, "name", async { found(1) });
        let mut lost = std::pin::pin!(lost);
        assert!(futures_util::poll!(&mut lost).is_pending());
        runtime.shutdown_background();
        assert_eq!(lost.await, NOTHING);
        assert_eq!(request(&cache, Duration::ZERO, found(2)).await, [2]);
    }

    #[test]
    fn the_cache_does_not_grow_without_limit() {
        let cache = LookupCache::<usize, u8>::default();
        for key in 0..MAX_CACHE_ENTRIES {
            cache.insert(key, vec![1], TTL + Duration::from_secs(key as u64));
        }
        cache.make_room(&5);
        assert_eq!(cache.entries.len(), MAX_CACHE_ENTRIES);
        cache.make_room(&MAX_CACHE_ENTRIES);
        assert_eq!(cache.entries.len(), MAX_CACHE_ENTRIES - 1);
        assert!(!cache.entries.contains_key(&0));
    }

    #[test]
    fn only_an_answer_from_the_dns_server_counts_as_no_records() {
        let no_records = |code| {
            let mut error =
                hickory_resolver::net::NoRecords::new(hickory_proto::op::Query::default(), code);
            error.negative_ttl = Some(60);
            is_no_records(&NetError::from(DnsError::NoRecordsFound(error)))
        };
        for code in [ResponseCode::NXDomain, ResponseCode::NoError] {
            assert!(no_records(code), "{code}");
        }
        for code in [ResponseCode::ServFail, ResponseCode::Refused] {
            assert!(!no_records(code), "{code}");
        }
        assert!(!is_no_records(&NetError::Timeout));
    }
}
