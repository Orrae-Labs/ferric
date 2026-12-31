//! Which entries and variants are stored for a base key, and which base keys
//! belong to a URL.

use std::sync::Arc;

use ahash::RandomState;
use dashmap::Entry;
use rustc_hash::{FxBuildHasher, FxHashMap, FxHashSet};

use crate::search::{SearchVariation, split_query};

use super::key::{requested_url, simplified_base_key};
use super::types::{StoredEntry, StoredVariant};

/// Maximum number of variants tracked per base key. Bounds the variant list so
/// arbitrary `Vary` combinations cannot grow it without limit.
pub(super) const MAX_VARIANTS_PER_BASE: usize = 64;

/// How many of the latest search variations of a path a lookup tries. A path normally has
/// one, and more after its application changed.
const MAX_TRIED_VARIATIONS: usize = 4;

/// A search variation, and how many entries have it.
struct UsedVariation {
    variation: Arc<SearchVariation>,
    entries: usize,
}

#[derive(Default)]
struct BaseKey {
    entry_keys: FxHashMap<String, Option<Arc<SearchVariation>>>,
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
    /// The search variations of the entries by requested path, whatever their host, the
    /// latest at the end. Changed like `by_url`.
    variations: dashmap::DashMap<String, Vec<UsedVariation>, FxBuildHasher>,
}

impl KeyIndex {
    pub(super) fn new() -> Self {
        Self {
            base_keys: dashmap::DashMap::with_hasher(RandomState::new()),
            by_url: dashmap::DashMap::with_hasher(FxBuildHasher),
            variations: dashmap::DashMap::with_hasher(FxBuildHasher),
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
        let variation = SearchVariation::of(&entry.headers)
            .map(|variation| self.count_variation(&entry.base_key, variation));
        let replaced = base_key.entry_keys.insert(key.clone(), variation);
        self.discount_variation(&entry.base_key, replaced.flatten().as_ref());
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
        let removed = entry_keys.remove(key);
        self.discount_variation(base_key, removed.flatten().as_ref());
        if entry_keys.is_empty() {
            self.forget_url(base_key);
            found.remove();
        }
    }

    /// Forgets every key without a stored entry.
    pub(super) fn retain(&self, is_stored: impl Fn(&str) -> bool) {
        self.base_keys.retain(|base_key, found| {
            found.entry_keys.retain(|key, variation| {
                let is_stored = is_stored(key);
                if !is_stored {
                    self.discount_variation(base_key, variation.as_ref());
                }
                is_stored
            });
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

    /// Counts a new entry with the variation, which is then the latest one of its path.
    fn count_variation(&self, base_key: &str, variation: SearchVariation) -> Arc<SearchVariation> {
        let (path, _) = split_query(requested_url(base_key));
        let mut used = self.variations.entry(path.to_owned()).or_default();
        let known = used
            .iter()
            .position(|known| *known.variation == variation)
            .map(|index| used.remove(index));
        let known = known.unwrap_or_else(|| UsedVariation {
            variation: Arc::new(variation),
            entries: 0,
        });
        let variation = Arc::clone(&known.variation);
        used.push(UsedVariation {
            entries: known.entries + 1,
            ..known
        });
        variation
    }

    fn discount_variation(&self, base_key: &str, variation: Option<&Arc<SearchVariation>>) {
        let Some(variation) = variation else {
            return;
        };
        let (path, _) = split_query(requested_url(base_key));
        let Entry::Occupied(mut used) = self.variations.entry(path.to_owned()) else {
            return;
        };
        for known in used.get_mut() {
            if known.variation == *variation {
                known.entries = known.entries.saturating_sub(1);
            }
        }
        used.get_mut().retain(|known| known.entries > 0);
        if used.get().is_empty() {
            used.remove();
        }
    }

    /// The search variations of the entries for the path of a base key, the latest first.
    fn variations(&self, base_key: &str) -> Vec<Arc<SearchVariation>> {
        let (path, _) = split_query(requested_url(base_key));
        self.variations.get(path).map_or_default(|used| {
            used.iter()
                .rev()
                .map(|known| Arc::clone(&known.variation))
                .collect()
        })
    }

    /// The base keys whose entries are for the same URL if they have the variation.
    pub(super) fn equivalents(&self, base_key: &str) -> Vec<(String, Arc<SearchVariation>)> {
        self.variations(base_key)
            .into_iter()
            .take(MAX_TRIED_VARIATIONS)
            .map(|variation| (simplified_base_key(base_key, &variation), variation))
            .collect()
    }

    pub(super) fn variants(&self, base_key: &str) -> Option<Arc<Vec<StoredVariant>>> {
        self.base_keys
            .get(base_key)
            .map(|found| Arc::clone(&found.variants))
    }

    /// The keys of the entries for a path and query, also of those that are for it because
    /// of their search variation.
    pub(super) fn entry_keys_of_url(&self, url: &str) -> Vec<String> {
        let mut entry_keys = self.keys_of_url(url, None);
        for variation in self.variations(url) {
            entry_keys.extend(self.keys_of_url(&variation.simplify(url), Some(&variation)));
        }
        entry_keys
    }

    /// The keys of the entries for a path and query with this variation, or with any.
    fn keys_of_url(&self, url: &str, variation: Option<&Arc<SearchVariation>>) -> Vec<String> {
        let base_keys: Vec<String> = self
            .by_url
            .get(url)
            .map_or_default(|base_keys| base_keys.iter().cloned().collect());
        base_keys
            .iter()
            .filter_map(|base_key| self.base_keys.get(base_key))
            .flat_map(|found| {
                found
                    .entry_keys
                    .iter()
                    .filter(|(_, other)| variation.is_none() || other.as_ref() == variation)
                    .map(|(key, _)| key.clone())
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    /// How many paths have entries with a search variation.
    #[cfg(test)]
    pub(super) fn varied_paths(&self) -> usize {
        self.variations.len()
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
