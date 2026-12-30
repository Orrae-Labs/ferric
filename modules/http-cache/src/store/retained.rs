//! The entries that a full store gives up first.

use parking_lot::Mutex;

/// The keys of the entries that are only kept to be revalidated, by the part of
/// the entry cache that they are in.
///
/// The scan for expired entries fills it, so an entry can have changed since. Who
/// takes a key has to look at the entry again.
#[derive(Default)]
pub(super) struct RetainedKeys {
    /// In each part, the key of the entry that expired first is the last one.
    by_shard: Mutex<Vec<Vec<String>>>,
}

impl RetainedKeys {
    pub(super) fn replace(&self, by_shard: Vec<Vec<String>>) {
        *self.by_shard.lock() = by_shard;
    }

    /// Takes the key of the entry that expired first in the part `shard`.
    pub(super) fn take(&self, shard: usize) -> Option<String> {
        self.by_shard.lock().get_mut(shard)?.pop()
    }
}
