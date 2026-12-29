//! A cache for what requests name, with a limit, so that clients cannot fill the
//! memory.

use std::collections::HashMap;
use std::hash::Hash;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

/// How many values a [`RecentCache`] keeps.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) const MAX_RECENT: usize = 1024;

/// The most recently used values, up to [`MAX_RECENT`].
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct RecentCache<K, V> {
    entries: HashMap<K, Recent<V>>,
    /// Counts the uses of `entries`.
    uses: AtomicU64,
}

struct Recent<V> {
    value: Arc<V>,
    /// The value of [`RecentCache::uses`] at the last use.
    last_use: AtomicU64,
}

impl<K, V> Default for RecentCache<K, V> {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            uses: AtomicU64::new(0),
        }
    }
}

impl<K: Eq + Hash + Clone, V> RecentCache<K, V> {
    pub(crate) fn get(&self, key: &K) -> Option<Arc<V>> {
        let recent = self.entries.get(key)?;
        recent.last_use.store(self.next_use(), Ordering::Relaxed);
        Some(Arc::clone(&recent.value))
    }

    /// Keeps `value`, in place of the least recently used one if there are too
    /// many.
    pub(crate) fn remember(&mut self, key: K, value: Arc<V>) {
        if self.entries.len() >= MAX_RECENT
            && !self.entries.contains_key(&key)
            && let Some(unused) = self
                .entries
                .iter()
                .min_by_key(|(_, recent)| recent.last_use.load(Ordering::Relaxed))
                .map(|(key, _)| key.clone())
        {
            self.entries.remove(&unused);
        }
        let last_use = AtomicU64::new(self.next_use());
        self.entries.insert(key, Recent { value, last_use });
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    fn next_use(&self) -> u64 {
        self.uses.fetch_add(1, Ordering::Relaxed)
    }
}
