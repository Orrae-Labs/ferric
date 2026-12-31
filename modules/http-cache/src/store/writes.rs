//! When the URLs of a zone were last written to.

use std::time::Instant;

use ahash::RandomState;
use parking_lot::Mutex;
use rustc_hash::FxHashMap;

use crate::search::split_query;

/// How many URLs and paths are remembered, so that writes to many URLs can't fill the
/// memory.
const MAX_URLS: usize = 8192;

/// The recent writes, so that the answer to an earlier request is not stored
/// after the write removed the entries of its URL.
#[derive(Default)]
pub(super) struct RecentWrites {
    hasher: RandomState,
    times: Mutex<WriteTimes>,
}

/// Tells the key of a path from that of a URL without a query.
#[derive(Hash)]
struct AnyQuery;

#[derive(Default)]
struct WriteTimes {
    /// By the hash of host and URL, and of host and path. Two URLs with the same hash only make a
    /// response go unstored once.
    by_url: FxHashMap<u64, Instant>,
    /// A write that `by_url` no longer has was at this time at the latest.
    forgotten: Option<Instant>,
}

impl RecentWrites {
    pub(super) fn record(&self, host: &str, url: &str) {
        self.record_key(self.hasher.hash_one((host, url)));
        self.record_key(self.hasher.hash_one((host, split_query(url).0, AnyQuery)));
    }

    fn record_key(&self, key: u64) {
        let mut times = self.times.lock();
        // Under the lock, so that the times of one URL never go back.
        let now = Instant::now();
        if times.by_url.len() >= MAX_URLS && !times.by_url.contains_key(&key) {
            times.by_url.clear();
            times.forgotten = Some(now);
        }
        times.by_url.insert(key, now);
    }

    /// Whether the URL was, or may have been, written to at `time` or later.
    pub(super) fn any_since(&self, host: &str, url: &str, time: Instant) -> bool {
        self.has_key_since(self.hasher.hash_one((host, url)), time)
    }

    /// Like [`Self::any_since`] for any query with the path of the URL.
    pub(super) fn any_to_path_since(&self, host: &str, url: &str, time: Instant) -> bool {
        let key = self.hasher.hash_one((host, split_query(url).0, AnyQuery));
        self.has_key_since(key, time)
    }

    fn has_key_since(&self, key: u64, time: Instant) -> bool {
        let times = self.times.lock();
        times.by_url.get(&key).copied().max(times.forgotten) >= Some(time)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_write_counts_for_its_url_and_for_earlier_requests() {
        let writes = RecentWrites::default();
        let before = Instant::now();
        writes.record("example.com", "/page");
        let after = Instant::now() + std::time::Duration::from_nanos(1);
        assert!(writes.any_since("example.com", "/page", before));
        assert!(!writes.any_since("example.com", "/page", after));
        assert!(!writes.any_since("example.com", "/other", before));
        assert!(!writes.any_since("example.org", "/page", before));
    }

    // Requirement: a write is remembered as at least as late as every write
    // before it, also when it had to wait for them.
    #[test]
    fn a_write_that_waited_has_the_time_after_the_wait() {
        let writes = RecentWrites::default();
        std::thread::scope(|scope| {
            let times = writes.times.lock();
            let waiting = scope.spawn(|| writes.record("example.com", "/page"));
            // Long enough for the thread to get to the lock.
            std::thread::sleep(std::time::Duration::from_millis(100));
            let request = Instant::now();
            drop(times);
            waiting.join().unwrap();
            assert!(writes.any_since("example.com", "/page", request));
        });
    }

    #[test]
    fn writes_to_many_urls_are_bounded_and_none_is_missed() {
        let writes = RecentWrites::default();
        let before = Instant::now();
        for number in 0..=MAX_URLS {
            writes.record("example.com", &format!("/{number}"));
        }
        assert_eq!(writes.times.lock().by_url.len(), 1);
        for number in [0, 1, MAX_URLS] {
            assert!(writes.any_since("example.com", &format!("/{number}"), before));
        }
        let after = Instant::now() + std::time::Duration::from_nanos(1);
        assert!(!writes.any_since("example.com", "/0", after));
    }
}
