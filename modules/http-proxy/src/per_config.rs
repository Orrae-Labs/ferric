//! Per-configuration caches and the spawned-task registry.
//!
//! State that must be shared across requests for one configuration
//! generation is keyed by the byte representation of the configuration
//! layer Arc pointers (see `stage.rs` for how the key is built). A config
//! reload allocates new Arc pointers, so reloaded configs arrive under
//! fresh keys. The old generation is discarded by `ProxyState::on_reload()`:
//! `PerConfigCache` entries are cleared and `TaskRegistry` tasks are aborted.

use dashmap::DashMap;
use rustc_hash::FxBuildHasher;

/// A cache keyed by configuration pointer identity.
///
/// Values are shared across requests for one configuration generation and
/// invalidated wholesale on reload via [`clear`](PerConfigCache::clear).
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct PerConfigCache<T> {
    inner: DashMap<Vec<usize>, T, FxBuildHasher>,
}

impl<T> Default for PerConfigCache<T> {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl<T> PerConfigCache<T> {
    #[inline]
    #[must_use]
    pub(crate) fn new() -> Self {
        Self {
            inner: DashMap::with_hasher(FxBuildHasher),
        }
    }

    /// Get the entry for `key`, or insert it from `init`.
    ///
    /// `init` runs at most once per key; concurrent callers receive the
    /// same value.
    #[inline]
    pub(crate) fn get_or_insert_with(&self, key: &[usize], init: impl FnOnce() -> T) -> T
    where
        T: Clone,
    {
        self.inner.entry(key.to_vec()).or_insert_with(init).clone()
    }

    #[inline]
    pub(crate) fn clear(&self) {
        self.inner.clear();
    }
}

/// Registry of spawned per-config tasks, aborted on reload.
///
/// Health check probe loops (and any future per-config background task)
/// are registered here so that a config reload cancels the old generation
/// instead of leaking one infinite loop per reload.
///
/// Each task has a `T` that requests can reach it with.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct TaskRegistry<T> {
    inner: DashMap<Vec<usize>, (tokio::task::AbortHandle, T), FxBuildHasher>,
}

impl<T: Clone> TaskRegistry<T> {
    #[inline]
    #[must_use]
    pub(crate) fn new() -> Self {
        Self {
            inner: DashMap::with_hasher(FxBuildHasher),
        }
    }

    /// The value of the running task for `key`, which `spawn` starts if there is
    /// none.
    #[inline]
    pub(crate) fn get_or_spawn(
        &self,
        key: &[usize],
        spawn: impl FnOnce() -> (tokio::task::AbortHandle, T),
    ) -> T {
        match self.inner.entry(key.to_vec()) {
            dashmap::Entry::Occupied(entry) if !entry.get().0.is_finished() => {
                entry.get().1.clone()
            }
            entry @ (dashmap::Entry::Occupied(_) | dashmap::Entry::Vacant(_)) => {
                entry.insert(spawn()).1.clone()
            }
        }
    }

    /// The value of the task for `key`, unless it has ended.
    #[inline]
    #[must_use]
    pub(crate) fn running(&self, key: &[usize]) -> Option<T> {
        self.inner
            .get(key)
            .filter(|task| !task.0.is_finished())
            .map(|task| task.1.clone())
    }

    /// Aborts every registered task and removes it from the registry.
    #[inline]
    pub(crate) fn abort_all(&self) {
        // In one step for each task. One that a request adds meanwhile either
        // stays registered or is aborted too.
        self.inner.retain(|_, (task, _)| {
            task.abort();
            false
        });
    }

    #[cfg(test)]
    #[inline]
    fn len(&self) -> usize {
        self.inner.len()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use super::TaskRegistry;

    #[tokio::test]
    async fn a_key_has_one_task_that_all_requests_reach() {
        let registry = TaskRegistry::new();
        let task = tokio::spawn(std::future::pending::<()>());
        let first = registry.get_or_spawn(&[1, 2, 3], || (task.abort_handle(), "first"));
        assert_eq!(first, "first");
        let second = registry.get_or_spawn(&[1, 2, 3], || panic!("a task is running"));
        assert_eq!(second, "first");
        assert_eq!(registry.running(&[1, 2, 3]), Some("first"));
        assert_eq!(registry.running(&[1]), None);
        assert_eq!(registry.len(), 1);
    }

    // A task of a replaced configuration ends by itself. It must not keep the
    // next request from starting one.
    #[tokio::test]
    async fn task_registry_replaces_a_task_that_ended() {
        let registry = TaskRegistry::new();
        registry.get_or_spawn(&[1], || (tokio::spawn(async {}).abort_handle(), 1));
        while registry.running(&[1]).is_some() {
            tokio::task::yield_now().await;
        }
        let task = tokio::spawn(std::future::pending::<()>());
        registry.get_or_spawn(&[1], || (task.abort_handle(), 2));
        assert_eq!(registry.running(&[1]), Some(2));
    }

    #[tokio::test]
    async fn task_registry_abort_all_stops_tasks() {
        let registry = TaskRegistry::new();
        let key_a = vec![1usize, 2, 3];
        let key_b = vec![4usize, 5, 6];
        let count = Arc::new(AtomicUsize::new(0));

        let spawn = || {
            let counter = Arc::clone(&count);
            let task = tokio::spawn(async move {
                loop {
                    counter.fetch_add(1, Ordering::Relaxed);
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            });
            (task.abort_handle(), ())
        };
        registry.get_or_spawn(&key_a, spawn);
        registry.get_or_spawn(&key_b, spawn);

        tokio::time::sleep(Duration::from_millis(5)).await;
        registry.abort_all();
        assert_eq!(registry.len(), 0);

        let before = count.load(Ordering::Relaxed);
        assert!(before > 0, "the tasks must have run before the abort");
        tokio::time::sleep(Duration::from_millis(20)).await;
        let after = count.load(Ordering::Relaxed);
        assert_eq!(
            before, after,
            "aborted task must stop incrementing the counter"
        );
    }
}
