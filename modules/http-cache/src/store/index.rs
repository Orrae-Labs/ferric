//! Which entries and variants are stored for a base key, and which base keys
//! belong to a URL.

use std::sync::Arc;

use ahash::RandomState;
use dashmap::Entry;
use rustc_hash::{FxBuildHasher, FxHashSet};

use super::key::requested_url;
use super::types::{StoredEntry, StoredVariant};

/// Maximum number of variants tracked per base key. Bounds the variant list so
/// arbitrary `Vary` combinations cannot grow it without limit.
pub(super) const MAX_VARIANTS_PER_BASE: usize = 64;

#[derive(Default)]
struct BaseKey {
    entry_keys: FxHashSet<String>,
    /// In insertion order.
    variants: Arc<Vec<StoredVariant>>,
}

impl BaseKey {
    /// Records the entry's scope and vary rule. The oldest variant is dropped
    /// for a new one when there are too many.
    fn remember_variant(&mut self, entry: &StoredEntry) {
        let variant = StoredVariant {
            scope: entry.scope,
            vary: entry.vary.clone(),
        };
        if self.variants.contains(&variant) {
            return;
        }
        let variants = Arc::make_mut(&mut self.variants);
        if variants.len() >= MAX_VARIANTS_PER_BASE {
            variants.remove(0);
        }
        variants.push(variant);
    }
}

/// The index of the entries of a store.
///
/// A key is added, together with its entry, and forgotten under the lock of its
/// base key. A lock of the store is only taken inside of that one, never around
/// it: evictions, which the store reports under its own lock, are forgotten
/// afterwards.
pub(super) struct KeyIndex {
    base_keys: dashmap::DashMap<String, BaseKey, RandomState>,
    /// The keys of `base_keys` by requested path and query, whatever their host.
    /// Changed only while the entry of `base_keys` is locked.
    by_url: dashmap::DashMap<String, FxHashSet<String>, FxBuildHasher>,
}

impl KeyIndex {
    pub(super) fn new() -> Self {
        Self {
            base_keys: dashmap::DashMap::with_hasher(RandomState::new()),
            by_url: dashmap::DashMap::with_hasher(FxBuildHasher),
        }
    }

    /// Adds the key of `entry`, and stores the entry with `store`.
    pub(super) fn add(
        &self,
        key: String,
        entry: StoredEntry,
        store: impl FnOnce(String, StoredEntry),
    ) {
        let mut base_key = self
            .base_keys
            .entry(entry.base_key.clone())
            .or_insert_with(|| {
                self.by_url
                    .entry(requested_url(&entry.base_key).to_owned())
                    .or_default()
                    .insert(entry.base_key.clone());
                BaseKey::default()
            });
        base_key.remember_variant(&entry);
        base_key.entry_keys.insert(key.clone());
        store(key, entry);
        drop(base_key);
    }

    /// Forgets the key of an entry that was removed, unless `is_stored` says that
    /// there is another one by now. A base key without entries is forgotten too.
    pub(super) fn forget(&self, base_key: &str, key: &str, is_stored: impl FnOnce(&str) -> bool) {
        let Entry::Occupied(mut found) = self.base_keys.entry(base_key.to_owned()) else {
            return;
        };
        if is_stored(key) {
            return;
        }
        let entry_keys = &mut found.get_mut().entry_keys;
        entry_keys.remove(key);
        if entry_keys.is_empty() {
            self.forget_url(base_key);
            found.remove();
        }
    }

    /// Forgets every key without a stored entry.
    pub(super) fn retain(&self, is_stored: impl Fn(&str) -> bool) {
        self.base_keys.retain(|base_key, found| {
            found.entry_keys.retain(|key| is_stored(key));
            let has_entries = !found.entry_keys.is_empty();
            if !has_entries {
                self.forget_url(base_key);
            }
            has_entries
        });
    }

    fn forget_url(&self, base_key: &str) {
        let url = requested_url(base_key);
        if let Some(mut base_keys) = self.by_url.get_mut(url) {
            base_keys.remove(base_key);
        }
        self.by_url
            .remove_if(url, |_, base_keys| base_keys.is_empty());
    }

    pub(super) fn variants(&self, base_key: &str) -> Option<Arc<Vec<StoredVariant>>> {
        self.base_keys
            .get(base_key)
            .map(|found| Arc::clone(&found.variants))
    }

    /// The keys of the entries for a path and query.
    pub(super) fn entry_keys_of_url(&self, url: &str) -> Vec<String> {
        let base_keys: Vec<String> = self
            .by_url
            .get(url)
            .map_or_default(|base_keys| base_keys.iter().cloned().collect());
        base_keys
            .iter()
            .filter_map(|base_key| self.base_keys.get(base_key))
            .flat_map(|found| found.entry_keys.iter().cloned().collect::<Vec<_>>())
            .collect()
    }

    /// How many base keys have entries.
    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.base_keys.len()
    }

    /// How many base keys have entries for a path and query.
    #[cfg(test)]
    pub(super) fn base_keys_of_url(&self, url: &str) -> usize {
        self.by_url.get(url).map_or(0, |base_keys| base_keys.len())
    }
}
