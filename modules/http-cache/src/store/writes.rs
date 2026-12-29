//! When the URLs of a zone were last written to.

use std::time::Instant;

use ahash::RandomState;
use parking_lot::Mutex;
use rustc_hash::FxHashMap;

/// How many URLs are remembered, so that writes to many URLs can't fill the
/// memory.
const MAX_URLS: usize = 4096;

/// The recent writes, so that the answer to an earlier request is not stored
/// after the write removed the entries of its URL.
#[derive(Default)]
pub(super) struct RecentWrites {
    hasher: RandomState,
    times: Mutex<WriteTimes>,
}

#[derive(Default)]
struct WriteTimes {
    /// By the hash of host and URL. Two URLs with the same hash only make a
    /// response go unstored once.
    by_url: FxHashMap<u64, Instant>,
    /// A write that `by_url` no longer has was at this time at the latest.
    forgotten: Option<Instant>,
}

impl RecentWrites {
    pub(super) fn record(&self, host: &str, url: &str) {
        let key = self.hasher.hash_one((host, url));
        let now = Instant::now();
        let mut times = self.times.lock();
        if times.by_url.len() >= MAX_URLS && !times.by_url.contains_key(&key) {
            times.by_url.clear();
            times.forgotten = Some(now);
        }
        times.by_url.insert(key, now);
    }

    /// Whether the URL was, or may have been, written to at `time` or later.
    pub(super) fn any_since(&self, host: &str, url: &str, time: Instant) -> bool {
        let key = self.hasher.hash_one((host, url));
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
