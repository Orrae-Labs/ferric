//! Single-threaded connection pool.
//!
//! The pool is not synchronized. It is designed for thread-per-core runtimes,
//! where each thread owns its pool exclusively.
//!
//! A request holds a slot for as long as it uses a connection. Idle connections
//! count toward the capacity too, but they never keep a request from getting a
//! slot: the pool closes the least recently used one instead. A request only
//! waits while other requests hold every slot.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, VecDeque};
use std::hash::Hash;
use std::rc::Rc;
use std::task::{Context, Poll, Waker};

use rustc_hash::FxHashMap;

/// How many of the oldest idle connections are searched for one that is closed
/// or expired before a usable one is closed.
const EVICTION_SCAN: usize = 16;

/// How many closed or expired connections each pull removes at most. A return
/// adds one connection, so that they do not pile up.
const REMOVED_PER_PULL: usize = 2;

/// Connections that the pool gives up, with their keys. The caller drops them,
/// so that this does not happen while the pool is borrowed.
pub(super) type Evicted<K, I> = Vec<(K, I)>;

/// A slot from the pool, and the connections that made way for it.
pub(super) type Pulled<K, I> = (PoolItem<K, I>, Evicted<K, I>);

/// An idle connection, if there is one, and the unusable ones found on the way.
pub(super) type PulledIdle<K, I> = (Option<PoolItem<K, I>>, Evicted<K, I>);

/// What a pooled connection can be used for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum Readiness {
    /// It can send a request.
    Ready,
    /// It is alive, but busy with the end of its last response.
    Busy,
    /// It is alive, but the backend allows no more streams on it. Nobody waits
    /// for one to end, because that can take days.
    Full,
    /// It is closed, or was idle for too long.
    Dead,
}

/// How many connections a pool may hold, idle and in use together.
#[derive(Clone, Copy)]
enum Capacity {
    Bounded(usize),
    #[cfg_attr(
        not(any(unix, test)),
        expect(dead_code, reason = "only the pool of Unix sockets is unbounded")
    )]
    Unbounded,
}

impl Capacity {
    const fn is_exceeded_by(self, connections: usize) -> bool {
        match self {
            Self::Bounded(limit) => connections > limit,
            Self::Unbounded => false,
        }
    }

    /// Whether one more fits next to this many connections.
    const fn has_room_beside(self, connections: usize) -> bool {
        match self {
            Self::Bounded(limit) => connections < limit,
            Self::Unbounded => true,
        }
    }
}

/// Wakes one task on the same thread.
#[derive(Default)]
struct Signal {
    fired: Cell<bool>,
    waker: Cell<Option<Waker>>,
}

impl Signal {
    /// Marks the signal, and returns the waker of the task that waits for it.
    fn fire(&self) -> Option<Waker> {
        self.fired.set(true);
        self.waker.take()
    }

    fn poll(&self, cx: &Context<'_>) -> Poll<()> {
        if self.fired.get() {
            return Poll::Ready(());
        }
        self.waker.set(Some(cx.waker().clone()));
        Poll::Pending
    }
}

/// The idle connections, by key and by age.
struct IdleConnections<K, I> {
    /// The connections of each key with their ages, oldest first.
    by_key: FxHashMap<K, Vec<(u64, I)>>,
    /// The key of each connection. A lower age means that it was used earlier.
    by_age: BTreeMap<u64, K>,
    next_age: u64,
}

/// What a search for a connection found, as ages.
struct UsableSearch {
    usable: Option<u64>,
    /// The dead connections that the search passed.
    dead: Vec<u64>,
}

impl<K, I> Default for IdleConnections<K, I> {
    fn default() -> Self {
        Self {
            by_key: FxHashMap::default(),
            by_age: BTreeMap::new(),
            next_age: 0,
        }
    }
}

impl<K: Eq + Hash + Clone, I> IdleConnections<K, I> {
    fn len(&self) -> usize {
        self.by_age.len()
    }

    fn push(&mut self, key: K, connection: I) {
        let age = self.next_age;
        self.next_age += 1;
        // Equal keys share their contents, whichever request returns the
        // connection.
        let entry = self.by_key.entry(key);
        self.by_age.insert(age, entry.key().clone());
        entry.or_default().push((age, connection));
    }

    /// Takes the most recently used connection of `key` that is ready, or else
    /// one that is alive but not ready if `accept_busy` is set. Moves the
    /// unusable ones that it finds to `evicted`.
    fn take(
        &mut self,
        key: &K,
        accept_busy: bool,
        readiness_fn: &impl Fn(&K, &I) -> Readiness,
        evicted: &mut Evicted<K, I>,
    ) -> Option<I> {
        let UsableSearch { usable, dead } = self.find_usable(key, accept_busy, readiness_fn);
        evicted.extend(dead.into_iter().filter_map(|age| self.remove(age)));
        let (_, connection) = self.remove(usable?)?;
        Some(connection)
    }

    /// Finds the most recently used connection of `key` that is ready, or else
    /// the least recently used busy one if `accept_busy` is set.
    fn find_usable(
        &self,
        key: &K,
        accept_busy: bool,
        readiness_fn: &impl Fn(&K, &I) -> Readiness,
    ) -> UsableSearch {
        let mut dead = Vec::new();
        let mut oldest_busy = None;
        for (age, connection) in self.by_key.get(key).into_iter().flatten().rev() {
            match readiness_fn(key, connection) {
                Readiness::Ready => {
                    return UsableSearch {
                        usable: Some(*age),
                        dead,
                    };
                }
                Readiness::Busy => oldest_busy = Some(*age),
                Readiness::Full => {}
                Readiness::Dead => dead.push(*age),
            }
        }
        UsableSearch {
            usable: oldest_busy.filter(|_| accept_busy),
            dead,
        }
    }

    /// Removes the connection with the given age.
    fn remove(&mut self, age: u64) -> Option<(K, I)> {
        let key = self.by_age.remove(&age)?;
        let connections = self.by_key.get_mut(&key)?;
        let index = connections
            .binary_search_by_key(&age, |(age, _)| *age)
            .ok()?;
        let (_, connection) = connections.remove(index);
        if connections.is_empty() {
            self.by_key.remove(&key);
        }
        Some((key, connection))
    }

    /// Removes the least recently used connection.
    fn remove_oldest(&mut self) -> Option<(K, I)> {
        let age = *self.by_age.first_key_value()?.0;
        self.remove(age)
    }

    /// Removes the first closed or expired connection among the `scan` oldest.
    fn remove_unusable(
        &mut self,
        scan: usize,
        readiness_fn: &impl Fn(&K, &I) -> Readiness,
    ) -> Option<(K, I)> {
        let age = self.by_age.iter().take(scan).find_map(|(age, key)| {
            let connections = self.by_key.get(key)?;
            let index = connections
                .binary_search_by_key(age, |(age, _)| *age)
                .ok()?;
            let (_, connection) = connections.get(index)?;
            match readiness_fn(key, connection) {
                Readiness::Dead => Some(*age),
                Readiness::Ready | Readiness::Busy | Readiness::Full => None,
            }
        })?;
        self.remove(age)
    }

    fn remove_all_unusable(
        &mut self,
        readiness_fn: &impl Fn(&K, &I) -> Readiness,
    ) -> Evicted<K, I> {
        let dead: Vec<u64> = self
            .by_key
            .iter()
            .flat_map(|(key, connections)| connections.iter().map(move |entry| (key, entry)))
            .filter(|(key, (_, connection))| readiness_fn(key, connection) == Readiness::Dead)
            .map(|(_, (age, _))| *age)
            .collect();
        dead.into_iter()
            .filter_map(|age| self.remove(age))
            .collect()
    }

    fn drain(&mut self) -> Evicted<K, I> {
        self.by_age.clear();
        std::mem::take(&mut self.by_key)
            .into_iter()
            .flat_map(|(key, connections)| {
                connections
                    .into_iter()
                    .map(move |(_, connection)| (key.clone(), connection))
            })
            .collect()
    }
}

struct SingleThreadPoolInner<K, I> {
    /// Number of slots in use.
    outstanding: usize,
    capacity: Capacity,
    idle: IdleConnections<K, I>,
    /// Requests that wait for a slot, in the order of arrival.
    slot_waiters: VecDeque<Rc<Signal>>,
    /// Requests that wait for an idle connection with a certain key.
    idle_waiters: FxHashMap<K, VecDeque<Rc<Signal>>>,
}

impl<K, I> SingleThreadPoolInner<K, I>
where
    K: Eq + Hash + Clone,
{
    /// The connections that count toward the capacity.
    fn total_count(&self) -> usize {
        self.outstanding.saturating_add(self.idle.len())
    }

    fn is_over_capacity(&self) -> bool {
        self.capacity.is_exceeded_by(self.total_count())
    }

    const fn is_at_capacity(&self) -> bool {
        !self.capacity.has_room_beside(self.outstanding)
    }

    /// Takes a slot if the capacity allows it.
    const fn try_take_slot(&mut self) -> bool {
        if self.is_at_capacity() {
            return false;
        }
        self.outstanding += 1;
        true
    }

    /// Gives free slots to the requests that wait for them, in the order of
    /// arrival. The caller wakes the tasks after the borrow has ended.
    fn grant_slots(&mut self) -> Vec<Waker> {
        let mut wakers = Vec::new();
        while !self.is_at_capacity()
            && let Some(signal) = self.slot_waiters.pop_front()
        {
            self.outstanding += 1;
            wakers.extend(signal.fire());
        }
        wakers
    }

    /// Stores a connection if there is room for it, and wakes a request that
    /// waits for one. Gives the connection back if there is no room.
    fn store(&mut self, key: K, connection: I) -> Result<Option<Waker>, I> {
        if !self.capacity.has_room_beside(self.total_count()) {
            return Err(connection);
        }
        let waker = self.idle_waiters.get(&key).and_then(|waiters| {
            waiters
                .iter()
                .find(|w| !w.fired.get())
                .and_then(|w| w.fire())
        });
        self.idle.push(key, connection);
        Ok(waker)
    }

    /// Evicts idle connections until idle plus outstanding fits the capacity.
    fn evict_excess_idle(&mut self) -> Evicted<K, I> {
        let mut evicted = Vec::new();
        while self.is_over_capacity()
            && let Some(connection) = self.idle.remove_oldest()
        {
            evicted.push(connection);
        }
        evicted
    }
}

/// A single-threaded connection pool.
///
/// # Thread Safety
///
/// The state sits in a `RefCell`, so the pool is `!Sync`. The
/// `PhantomData<*mut ()>` marker also makes it `!Send`, keeping each pool on
/// the thread that created it. No method holds the borrow across a call that
/// can reach the pool again.
pub(super) struct SingleThreadPool<K, I> {
    inner: RefCell<SingleThreadPoolInner<K, I>>,
    _marker: std::marker::PhantomData<*mut ()>,
}

impl<K, I> SingleThreadPool<K, I>
where
    K: Eq + Hash + Clone,
{
    #[inline]
    #[must_use]
    pub(super) fn new(capacity: usize) -> Self {
        Self::with_capacity(Capacity::Bounded(capacity))
    }

    #[inline]
    #[must_use]
    #[cfg(any(unix, test))]
    pub(super) fn new_unbounded() -> Self {
        Self::with_capacity(Capacity::Unbounded)
    }

    fn with_capacity(capacity: Capacity) -> Self {
        Self {
            inner: RefCell::new(SingleThreadPoolInner {
                outstanding: 0,
                capacity,
                idle: IdleConnections::default(),
                slot_waiters: VecDeque::new(),
                idle_waiters: FxHashMap::default(),
            }),
            _marker: std::marker::PhantomData,
        }
    }

    /// Bounds the pool to a maximum capacity, and returns the idle connections
    /// that no longer fit.
    ///
    /// Outstanding (in-flight) connections are not affected (they are allowed to complete normally).
    pub(super) fn update_capacity(&self, new_capacity: usize) -> Evicted<K, I> {
        let mut state = self.inner.borrow_mut();
        state.capacity = Capacity::Bounded(new_capacity);
        let evicted = state.evict_excess_idle();
        let wakers = state.grant_slots();
        drop(state);
        wakers.into_iter().for_each(Waker::wake);
        evicted
    }

    pub(super) fn take_idle(&self) -> Evicted<K, I> {
        self.inner.borrow_mut().idle.drain()
    }

    /// Whether it has no connections, neither idle ones nor ones in use.
    pub(super) fn is_empty(&self) -> bool {
        self.inner.borrow().total_count() == 0
    }

    /// Takes the idle connections that are closed or expired.
    ///
    /// `readiness_fn` must not call back into this pool.
    pub(super) fn take_unusable(
        &self,
        readiness_fn: impl Fn(&K, &I) -> Readiness,
    ) -> Evicted<K, I> {
        self.inner
            .borrow_mut()
            .idle
            .remove_all_unusable(&readiness_fn)
    }

    #[cfg(test)]
    #[inline]
    fn idle_count(&self, key: &K) -> usize {
        self.inner.borrow().idle.by_key.get(key).map_or(0, Vec::len)
    }

    #[cfg(test)]
    #[inline]
    fn total_idle_count(&self) -> usize {
        self.inner.borrow().idle.len()
    }

    #[cfg(test)]
    #[inline]
    fn outstanding_count(&self) -> usize {
        self.inner.borrow().outstanding
    }

    #[cfg(test)]
    #[inline]
    fn max_size(&self) -> Option<usize> {
        match self.inner.borrow().capacity {
            Capacity::Bounded(limit) => Some(limit),
            Capacity::Unbounded => None,
        }
    }

    /// Gives a slot back, with its connection if that can be used again.
    ///
    /// Returns `true` if the connection was stored in the pool, or `false` if
    /// there is none or no room for it.
    pub(super) fn release(&self, connection: Option<(K, I)>) -> bool {
        let mut state = self.inner.borrow_mut();
        state.outstanding = state.outstanding.saturating_sub(1);
        let mut wakers = Vec::new();
        let mut rejected = None;
        let mut stored = false;
        if let Some((key, connection)) = connection {
            match state.store(key, connection) {
                Ok(waker) => {
                    wakers.extend(waker);
                    stored = true;
                }
                Err(connection) => rejected = Some(connection),
            }
        }
        wakers.extend(state.grant_slots());
        drop(state);
        drop(rejected);
        wakers.into_iter().for_each(Waker::wake);
        stored
    }

    /// Stores a connection for other requests, while its slot stays in use.
    /// Returns `false` if there is no room for it.
    fn share(&self, key: K, connection: I) -> bool {
        let stored = self.inner.borrow_mut().store(key, connection);
        match stored {
            Ok(waker) => {
                waker.into_iter().for_each(Waker::wake);
                true
            }
            Err(_rejected) => false,
        }
    }

    /// Pulls an item from the pool, or returns `None` if the capacity is
    /// reached.
    ///
    /// `readiness_fn` runs while the pool state is borrowed, so it must not
    /// call back into this pool.
    #[cfg(test)]
    fn pull(
        self: &Rc<Self>,
        key: K,
        readiness_fn: impl Fn(&K, &I) -> Readiness,
    ) -> Option<Pulled<K, I>> {
        let has_slot = self.inner.borrow_mut().try_take_slot();
        has_slot.then(|| self.fill_slot(key, readiness_fn))
    }

    /// Pulls an item from the pool, and waits while the capacity is reached.
    #[expect(
        clippy::future_not_send,
        reason = "each pool stays on the thread that created it, and so do the requests that use it"
    )]
    pub(super) async fn wait_and_pull(
        self: &Rc<Self>,
        key: K,
        readiness_fn: impl Fn(&K, &I) -> Readiness,
    ) -> Pulled<K, I> {
        if !self.inner.borrow_mut().try_take_slot() {
            SlotRequest::new(self).granted().await;
        }
        self.fill_slot(key, readiness_fn)
    }

    /// Makes an item from a slot that was taken, with an idle connection if
    /// there is one, and brings the pool back to its capacity.
    fn fill_slot(
        self: &Rc<Self>,
        key: K,
        readiness_fn: impl Fn(&K, &I) -> Readiness,
    ) -> Pulled<K, I> {
        let mut state = self.inner.borrow_mut();
        let mut evicted = Vec::new();
        // Waiting for a busy connection is better than closing another one.
        let accept_busy = state.is_over_capacity();
        let inner = state
            .idle
            .take(&key, accept_busy, &readiness_fn, &mut evicted);
        for _ in 0..REMOVED_PER_PULL {
            let Some(connection) = state.idle.remove_unusable(1, &readiness_fn) else {
                break;
            };
            evicted.push(connection);
        }
        while state.is_over_capacity()
            && let Some(connection) = state
                .idle
                .remove_unusable(EVICTION_SCAN, &readiness_fn)
                .or_else(|| state.idle.remove_oldest())
        {
            evicted.push(connection);
        }
        drop(state);
        let item = PoolItem {
            pool: Rc::clone(self),
            key: Some(key),
            inner,
        };
        (item, evicted)
    }

    /// Takes an idle connection with the given key, if there is one.
    ///
    /// The connection may still be busy with the end of its last response. It
    /// brings its own slot from the capacity.
    pub(super) fn pull_returned(
        self: &Rc<Self>,
        key: &K,
        readiness_fn: impl Fn(&K, &I) -> Readiness,
    ) -> PulledIdle<K, I> {
        let mut state = self.inner.borrow_mut();
        let mut evicted = Vec::new();
        let connection = state.idle.take(key, true, &readiness_fn, &mut evicted);
        if connection.is_some() {
            state.outstanding += 1;
        }
        drop(state);
        let item = connection.map(|connection| PoolItem {
            pool: Rc::clone(self),
            key: Some(key.clone()),
            inner: Some(connection),
        });
        (item, evicted)
    }

    /// Waits until a request returns a connection with the given key.
    #[expect(
        clippy::future_not_send,
        reason = "each pool stays on the thread that created it, and so do the requests that use it"
    )]
    pub(super) async fn returned(&self, key: &K) {
        IdleRequest::new(self, key.clone()).returned().await;
    }
}

/// A place in the queue for a slot. Dropping it gives up the place, or the slot
/// if it was granted in the meantime.
struct SlotRequest<'a, K: Eq + Hash + Clone, I> {
    pool: &'a SingleThreadPool<K, I>,
    signal: Rc<Signal>,
    /// Whether the caller has taken over the slot.
    is_taken: bool,
}

impl<'a, K: Eq + Hash + Clone, I> SlotRequest<'a, K, I> {
    fn new(pool: &'a SingleThreadPool<K, I>) -> Self {
        let signal = Rc::new(Signal::default());
        pool.inner
            .borrow_mut()
            .slot_waiters
            .push_back(Rc::clone(&signal));
        Self {
            pool,
            signal,
            is_taken: false,
        }
    }

    /// Waits for the slot, which then belongs to the caller.
    #[expect(
        clippy::future_not_send,
        reason = "each pool stays on the thread that created it, and so do the requests that use it"
    )]
    async fn granted(mut self) {
        std::future::poll_fn(|cx| self.signal.poll(cx)).await;
        self.is_taken = true;
    }
}

impl<K: Eq + Hash + Clone, I> Drop for SlotRequest<'_, K, I> {
    fn drop(&mut self) {
        if self.is_taken {
            return;
        }
        if self.signal.fired.get() {
            self.pool.release(None);
            return;
        }
        let mut state = self.pool.inner.borrow_mut();
        state
            .slot_waiters
            .retain(|signal| !Rc::ptr_eq(signal, &self.signal));
    }
}

/// A registration for the next idle connection with a certain key.
struct IdleRequest<'a, K: Eq + Hash + Clone, I> {
    pool: &'a SingleThreadPool<K, I>,
    key: K,
    signal: Rc<Signal>,
}

impl<'a, K: Eq + Hash + Clone, I> IdleRequest<'a, K, I> {
    fn new(pool: &'a SingleThreadPool<K, I>, key: K) -> Self {
        let signal = Rc::new(Signal::default());
        pool.inner
            .borrow_mut()
            .idle_waiters
            .entry(key.clone())
            .or_default()
            .push_back(Rc::clone(&signal));
        Self { pool, key, signal }
    }

    #[expect(
        clippy::future_not_send,
        reason = "each pool stays on the thread that created it, and so do the requests that use it"
    )]
    async fn returned(self) {
        std::future::poll_fn(|cx| self.signal.poll(cx)).await;
    }
}

impl<K: Eq + Hash + Clone, I> Drop for IdleRequest<'_, K, I> {
    fn drop(&mut self) {
        let mut state = self.pool.inner.borrow_mut();
        if let Some(waiters) = state.idle_waiters.get_mut(&self.key) {
            waiters.retain(|signal| !Rc::ptr_eq(signal, &self.signal));
            if waiters.is_empty() {
                state.idle_waiters.remove(&self.key);
            }
        }
    }
}

/// A slot of the pool, with its connection if it has one.
///
/// Dropping it gives the slot back, and the connection with it, unless
/// [`Self::disarm`] was called.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct PoolItem<K: Eq + Hash + Clone, I> {
    pool: Rc<SingleThreadPool<K, I>>,
    /// `None` once the slot was given back or disarmed.
    key: Option<K>,
    /// `None` if the pool had no idle connection for the key, or if the
    /// connection was taken out.
    inner: Option<I>,
}

impl<K: Eq + Hash + Clone, I> PoolItem<K, I> {
    #[inline]
    pub(crate) const fn inner(&self) -> Option<&I> {
        self.inner.as_ref()
    }

    #[inline]
    pub(crate) const fn inner_mut(&mut self) -> &mut Option<I> {
        &mut self.inner
    }

    #[inline]
    pub(crate) const fn key(&self) -> Option<&K> {
        self.key.as_ref()
    }

    /// Takes the pool key, disarming pool accounting.
    ///
    /// After this call the item's key is `None`, so dropping the item is a
    /// no-op for the `outstanding` accounting (the caller becomes responsible
    /// for returning the connection manually). Unlike wrapping the item in
    /// `ManuallyDrop`, the item itself is still dropped normally, so its `Rc`
    /// pool reference and any remaining fields are freed instead of leaked.
    #[inline]
    pub(super) const fn disarm(&mut self) -> Option<K> {
        self.key.take()
    }
}

impl<K: Eq + Hash + Clone, I> PoolItem<K, I> {
    /// Lets other requests use `connection`, and keeps the slot.
    ///
    /// Returns `true` if the connection was stored in the pool.
    pub(super) fn share(&self, connection: I) -> bool {
        self.key
            .as_ref()
            .is_some_and(|key| self.pool.share(key.clone(), connection))
    }

    /// Gives the slot back, with the connection if the item still has one.
    ///
    /// Returns `true` if the connection was stored in the pool.
    pub(super) fn release(&mut self) -> bool {
        self.key.take().is_some_and(|key| {
            let connection = self.inner.take().map(|connection| (key, connection));
            self.pool.release(connection)
        })
    }
}

impl<K: Eq + Hash + Clone, I> Drop for PoolItem<K, I> {
    #[inline]
    fn drop(&mut self) {
        self.release();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pull_and_return() {
        let pool = Rc::new(SingleThreadPool::<String, u32>::new(10));

        // Pull an item (will be None since no connections stored)
        let (item, _) = pool
            .pull("key1".to_string(), |_, _| Readiness::Ready)
            .unwrap();
        assert!(item.inner().is_none());
        assert_eq!(pool.outstanding_count(), 1);

        // Item is dropped, should return to pool (but no inner value, so nothing stored)
        drop(item);
        assert_eq!(pool.outstanding_count(), 0);
    }

    #[test]
    fn test_pull_with_inner_value() {
        let pool = Rc::new(SingleThreadPool::<String, u32>::new(10));

        // Manually return a connection
        pool.release(Some(("key1".to_string(), 42)));
        assert_eq!(pool.idle_count(&"key1".to_string()), 1);

        // Pull it back
        let (item, _) = pool
            .pull("key1".to_string(), |_, _| Readiness::Ready)
            .unwrap();
        assert_eq!(item.inner(), Some(&42));
        assert_eq!(pool.outstanding_count(), 1);
        assert_eq!(pool.idle_count(&"key1".to_string()), 0);
    }

    #[test]
    fn taking_the_idle_connections_keeps_the_others() {
        let pool = Rc::new(SingleThreadPool::<String, u32>::new(2));
        let (item, _) = pool
            .pull("key1".to_string(), |_, _| Readiness::Ready)
            .unwrap();
        pool.release(Some(("key2".to_string(), 42)));
        let (other, _) = pool
            .pull("key1".to_string(), |_, _| Readiness::Ready)
            .unwrap();

        let idle = pool.take_idle();
        assert_eq!(idle, [("key2".to_string(), 42)]);
        assert_eq!(pool.total_idle_count(), 0);
        assert_eq!(pool.outstanding_count(), 1);
        drop((item, other));
        assert_eq!(pool.outstanding_count(), 0);
    }

    // Requirement: only what no request can use is closed. A connection that is busy for
    // now stays.
    #[test]
    fn taking_the_unusable_connections_keeps_the_others() {
        let pool = Rc::new(SingleThreadPool::<&str, u32>::new(10));
        for (key, connection) in [("a", 1), ("a", 2), ("b", 3), ("c", 4)] {
            pool.release(Some((key, connection)));
        }
        let taken = pool.take_unusable(|_, connection| match connection {
            2 | 3 => Readiness::Dead,
            4 => Readiness::Busy,
            _ => Readiness::Ready,
        });
        assert_eq!(taken, [("a", 2), ("b", 3)]);
        assert_eq!(pool.total_idle_count(), 2);
        assert!(!pool.is_empty());
        pool.take_unusable(|_, _| Readiness::Dead);
        assert!(pool.is_empty());
    }

    #[test]
    fn test_global_limit() {
        let pool = Rc::new(SingleThreadPool::<String, u32>::new(2));
        assert_eq!(pool.max_size(), Some(2));
        assert_eq!(pool.outstanding_count(), 0);

        // Fill the pool
        let first_item = pool
            .pull("key1".to_string(), |_, _| Readiness::Ready)
            .unwrap();
        let second_item = pool
            .pull("key2".to_string(), |_, _| Readiness::Ready)
            .unwrap();

        assert_eq!(pool.outstanding_count(), 2);

        // Should be at limit for new connections.
        let third_item = pool.pull("key3".to_string(), |_, _| Readiness::Ready);
        assert!(third_item.is_none());

        drop(first_item);
        drop(second_item);

        assert_eq!(pool.outstanding_count(), 0);
    }

    #[test]
    fn test_take_prevents_return() {
        let pool = Rc::new(SingleThreadPool::<String, u32>::new(10));

        pool.release(Some(("key1".to_string(), 42)));

        let (mut item, _) = pool
            .pull("key1".to_string(), |_, _| Readiness::Ready)
            .unwrap();
        assert_eq!(item.inner_mut().take(), Some(42));
        drop(item);

        // Item was taken, should not be in pool
        assert_eq!(pool.idle_count(&"key1".to_string()), 0);
    }

    #[test]
    fn test_unbounded_pool() {
        let pool = Rc::new(SingleThreadPool::<String, u32>::new_unbounded());
        assert_eq!(pool.max_size(), None);

        // Can pull many items without hitting limit
        let mut items = Vec::new();
        for i in 0..100 {
            let item = pool
                .pull(format!("key{i}"), |_, _| Readiness::Ready)
                .unwrap();
            items.push(item);
        }

        assert_eq!(items.len(), 100);
        assert_eq!(pool.outstanding_count(), 100);
    }

    #[test]
    fn test_update_capacity_increase() {
        let pool = Rc::new(SingleThreadPool::<String, u32>::new(2));
        assert_eq!(pool.max_size(), Some(2));

        // Fill the pool
        let first_item = pool
            .pull("key1".to_string(), |_, _| Readiness::Ready)
            .unwrap();
        let second_item = pool
            .pull("key2".to_string(), |_, _| Readiness::Ready)
            .unwrap();
        assert!(
            pool.pull("key3".to_string(), |_, _| Readiness::Ready)
                .is_none()
        ); // At limit

        // Increase capacity
        pool.update_capacity(5);
        assert_eq!(pool.max_size(), Some(5));

        // Should now be able to pull more
        let third_item = pool
            .pull("key3".to_string(), |_, _| Readiness::Ready)
            .unwrap();
        drop(first_item);
        drop(second_item);
        drop(third_item);
    }

    #[test]
    fn test_update_capacity_decrease_evicts_idle() {
        let pool = SingleThreadPool::<String, u32>::new(10);

        // Add idle connections
        pool.release(Some(("key1".to_string(), 1)));
        pool.release(Some(("key2".to_string(), 2)));
        pool.release(Some(("key3".to_string(), 3)));
        assert_eq!(pool.total_idle_count(), 3);

        // Decrease capacity to 1
        pool.update_capacity(1);
        assert_eq!(pool.max_size(), Some(1));

        // Should have evicted 2 idle connections (only 1 can fit)
        assert_eq!(pool.total_idle_count(), 1);
    }

    #[test]
    fn test_update_capacity_decrease_no_evict_when_outstanding() {
        let pool = Rc::new(SingleThreadPool::<String, u32>::new(10));

        // Pull 5 connections (all outstanding, no idle)
        let _items: Vec<_> = (0..5)
            .map(|i| {
                pool.pull(format!("key{i}"), |_, _| Readiness::Ready)
                    .unwrap()
            })
            .collect();
        assert_eq!(pool.outstanding_count(), 5);
        assert_eq!(pool.total_idle_count(), 0);

        // Decrease capacity below outstanding
        pool.update_capacity(3);
        assert_eq!(pool.max_size(), Some(3));

        // No idle to evict, outstanding stays at 5
        assert_eq!(pool.outstanding_count(), 5);
    }

    #[test]
    fn test_global_limit_allows_idle_reuse() {
        let pool = Rc::new(SingleThreadPool::<String, u32>::new(1));

        pool.release(Some(("key1".to_string(), 7)));
        assert_eq!(pool.total_idle_count(), 1);

        // Reusing the idle connection is allowed even though the pool is at capacity.
        let (item, _) = pool
            .pull("key1".to_string(), |_, _| Readiness::Ready)
            .unwrap();
        assert_eq!(item.inner(), Some(&7));
        assert_eq!(pool.total_idle_count(), 0);

        // But a brand-new connection is still blocked at capacity.
        assert!(
            pool.pull("key2".to_string(), |_, _| Readiness::Ready)
                .is_none()
        );

        drop(item);
        assert_eq!(pool.total_idle_count(), 1);
    }

    #[test]
    fn test_global_limit_evicts_idle_of_other_keys() {
        let pool = Rc::new(SingleThreadPool::<&str, u32>::new(3));
        for (key, connection) in [("a", 1), ("b", 2), ("c", 3)] {
            assert!(pool.release(Some((key, connection))));
        }

        // The least recently used connection makes room.
        let (first, evicted) = pool.pull("d", |_, _| Readiness::Ready).unwrap();
        assert!(first.inner().is_none());
        assert_eq!(evicted, [("a", 1)]);

        // A closed connection goes before a usable one that is older.
        let (_second, evicted) = pool
            .pull("e", |_, connection| match connection {
                3 => Readiness::Dead,
                _ => Readiness::Ready,
            })
            .unwrap();
        assert_eq!(evicted, [("c", 3)]);
        assert_eq!(pool.idle_count(&"b"), 1);

        // Its own idle connection counts already.
        let (third, evicted) = pool.pull("b", |_, _| Readiness::Ready).unwrap();
        assert_eq!(third.inner(), Some(&2));
        assert_eq!(evicted, []);
        assert!(pool.pull("b", |_, _| Readiness::Ready).is_none());
    }

    #[test]
    fn a_busy_connection_is_taken_only_if_none_is_ready() {
        let mut idle = IdleConnections::default();
        for connection in [1, 2, 3, 4] {
            idle.push("a", connection);
        }
        let mut evicted = Vec::new();
        let mut take = |accept_busy, readiness: [Readiness; 4]| {
            let readiness_fn = |_: &&str, connection: &usize| readiness[*connection - 1];
            let taken = idle.take(&"a", accept_busy, &readiness_fn, &mut evicted);
            (taken, std::mem::take(&mut evicted))
        };
        let (ready, busy, dead) = (Readiness::Ready, Readiness::Busy, Readiness::Dead);

        // The search stops at the ready connection.
        assert_eq!(
            take(true, [dead, ready, busy, dead]),
            (Some(2), vec![("a", 4)])
        );
        assert_eq!(take(false, [busy, dead, busy, dead]), (None, vec![]));
        assert_eq!(take(true, [busy, dead, busy, dead]), (Some(1), vec![]));
        assert_eq!(take(true, [dead, dead, dead, dead]), (None, vec![("a", 3)]));
        assert!(idle.by_key.is_empty());
        assert!(idle.by_age.is_empty());
    }

    #[test]
    fn test_pull_drops_closed_idle_of_other_keys() {
        let pool = Rc::new(SingleThreadPool::<&str, u32>::new(10));
        for (key, connection) in [("a", 1), ("b", 2), ("c", 3)] {
            pool.release(Some((key, connection)));
        }
        let (_item, evicted) = pool.pull("d", |_, _| Readiness::Dead).unwrap();
        assert_eq!(evicted, [("a", 1), ("b", 2)]);
        assert_eq!(pool.total_idle_count(), 1);
    }

    // Requirement: a request never gets or waits for a connection that has all
    // of its streams open, and the connection stays in the pool.
    #[test]
    fn a_full_connection_stays_in_the_pool() {
        let pool = Rc::new(SingleThreadPool::<&str, u32>::new(2));
        assert!(!pool.release(None));
        assert!(pool.release(Some(("a", 1))));
        let full = |_: &&str, _: &u32| Readiness::Full;
        let (item, evicted) = pool.pull("a", full).unwrap();
        assert_eq!((item.inner(), evicted.len()), (None, 0));
        let (returned, evicted) = pool.pull_returned(&"a", full);
        assert!(returned.is_none() && evicted.is_empty());
        assert_eq!(pool.idle_count(&"a"), 1);

        let (item, _) = pool.pull("a", |_, _| Readiness::Ready).unwrap();
        assert_eq!(item.inner(), Some(&1));
    }

    // Requirement: a connection that is shared can be used by the next request,
    // while the slot of the first one still counts.
    #[test]
    fn a_shared_connection_leaves_the_slot_in_use() {
        let pool = Rc::new(SingleThreadPool::<&str, u32>::new(2));
        let pull = || pool.pull("a", |_, _| Readiness::Ready);
        let (tunnel, _) = pull().unwrap();
        assert!(tunnel.share(1));
        assert_eq!((pool.outstanding_count(), pool.total_idle_count()), (1, 1));

        let (request, _) = pull().unwrap();
        assert_eq!(request.inner(), Some(&1));
        assert!(pull().is_none());
        drop(tunnel);
        assert_eq!((pool.outstanding_count(), pool.total_idle_count()), (1, 0));
        assert!(pull().is_some());

        // There is no room next to slots that are all in use.
        pool.update_capacity(1);
        assert!(!request.share(2));
    }

    /// Polls `future` once.
    fn poll<F: Future>(future: std::pin::Pin<&mut F>) -> Poll<F::Output> {
        future.poll(&mut Context::from_waker(Waker::noop()))
    }

    #[test]
    fn test_waiters_get_free_slots_in_order() {
        let pool = Rc::new(SingleThreadPool::<&str, u32>::new(1));
        let (held, _) = pool.pull("a", |_, _| Readiness::Ready).unwrap();
        let [mut canceled, mut first, mut second] =
            ["b", "c", "c"].map(|key| Box::pin(pool.wait_and_pull(key, |_, _| Readiness::Ready)));
        for waiting in [&mut canceled, &mut first, &mut second] {
            assert!(poll(waiting.as_mut()).is_pending());
        }

        // The first request goes away after it got the slot.
        drop(held);
        assert!(poll(first.as_mut()).is_pending());
        drop(canceled);
        assert!(poll(second.as_mut()).is_pending());
        let Poll::Ready((item, _)) = poll(first.as_mut()) else {
            panic!("the slot of the canceled request is lost");
        };

        // A slot that is dropped without a connection is free as well.
        drop(item);
        assert!(poll(second.as_mut()).is_ready());
        drop(second);
        assert_eq!(pool.outstanding_count(), 0);
        assert!(pool.inner.borrow().slot_waiters.is_empty());
    }

    #[test]
    fn a_request_can_wait_for_a_returned_connection() {
        let pool = Rc::new(SingleThreadPool::<&str, u32>::new(5));
        let (mut held, _) = pool.pull("a", |_, _| Readiness::Ready).unwrap();
        let pull_returned = || pool.pull_returned(&"a", |_, _| Readiness::Ready).0;
        assert!(pull_returned().is_none());
        let mut returned = Box::pin(pool.returned(&"a"));
        assert!(poll(returned.as_mut()).is_pending());

        *held.inner_mut() = Some(1);
        drop(held);
        assert!(poll(returned.as_mut()).is_ready());
        let item = pull_returned().unwrap();
        assert_eq!(item.inner(), Some(&1));
        assert_eq!(pool.outstanding_count(), 1);
        drop(returned);
        assert!(pool.inner.borrow().idle_waiters.is_empty());
    }

    #[test]
    fn test_discard_slot_releases_outstanding_without_growing_idle() {
        let pool = Rc::new(SingleThreadPool::<String, u32>::new(10));

        // Two outstanding pulls.
        let _first = pool
            .pull("key1".to_string(), |_, _| Readiness::Ready)
            .unwrap();
        let _second = pool
            .pull("key2".to_string(), |_, _| Readiness::Ready)
            .unwrap();
        assert_eq!(pool.outstanding_count(), 2);
        assert_eq!(pool.total_idle_count(), 0);

        // Discarding a poisoned slot (truncated body) must release
        // its slot without parking anything as idle.
        pool.release(None);
        assert_eq!(pool.outstanding_count(), 1);
        assert_eq!(pool.total_idle_count(), 0);

        // A fresh pull still fits within the freed capacity.
        let _third = pool
            .pull("key3".to_string(), |_, _| Readiness::Ready)
            .unwrap();
        assert_eq!(pool.outstanding_count(), 2);
    }

    #[test]
    fn test_disarm_moves_the_key_without_leaking_or_accounting() {
        use std::net::IpAddr;
        use std::sync::Arc;

        type Key = (Arc<String>, Option<IpAddr>);
        let pool = Rc::new(SingleThreadPool::<Key, u32>::new(10));
        let inner = Arc::new("key1".to_string());

        let pool_rc_before = Rc::strong_count(&pool);

        // Pull an empty slot (inner is None, outstanding becomes 1).
        let (mut item, _) = pool
            .pull((Arc::clone(&inner), None), |_, _| Readiness::Ready)
            .unwrap();
        assert!(item.inner().is_none());
        assert_eq!(pool.outstanding_count(), 1);
        // Pool key holds one clone of `inner`.
        assert_eq!(Arc::strong_count(&inner), 2);

        // Disarm moves (not clones) the key out; accounting is deferred.
        let taken_key = item.disarm();
        assert!(taken_key.is_some());
        // Disarm itself must not clone (counts unchanged from after pull).
        assert_eq!(Arc::strong_count(&inner), 2);

        // Dropping the disarmed item must NOT touch outstanding counts,
        // but must still drop its `Rc` pool reference (no leak).
        drop(item);
        assert_eq!(pool.outstanding_count(), 1);
        assert_eq!(Rc::strong_count(&pool), pool_rc_before);

        // Simulate manual return via PoolReturnInfo::drop.
        let key = taken_key.unwrap();
        pool.release(Some((key, 42)));
        assert_eq!(pool.outstanding_count(), 0);

        // Pool `Rc` did not accumulate beyond the single live handle.
        assert_eq!(Rc::strong_count(&pool), pool_rc_before);
    }

    #[test]
    fn a_returned_connection_is_reused_and_a_dead_one_is_evicted() {
        let pool = Rc::new(SingleThreadPool::<String, u32>::new(10));

        {
            let (mut item, evictions) = pool
                .pull("key1".to_string(), |_, _| Readiness::Ready)
                .unwrap();
            assert!(item.inner().is_none());
            assert_eq!(evictions.len(), 0);
            assert_eq!(pool.total_idle_count(), 0);
            assert_eq!(pool.outstanding_count(), 1);
            *item.inner_mut() = Some(42);
        }

        assert_eq!(pool.total_idle_count(), 1);
        assert_eq!(pool.outstanding_count(), 0);

        {
            let (item, evictions) = pool
                .pull("key1".to_string(), |_, _| Readiness::Ready)
                .unwrap();
            assert_eq!(item.inner(), Some(&42));
            assert_eq!(evictions.len(), 0);
            assert_eq!(pool.total_idle_count(), 0);
            assert_eq!(pool.outstanding_count(), 1);
        }
        {
            let evict = std::cell::RefCell::new(true);
            let (item, evictions) = pool
                .pull("key1".to_string(), |_, _| {
                    let mut evict = evict.borrow_mut();
                    if *evict {
                        *evict = false;
                        Readiness::Dead
                    } else {
                        Readiness::Ready
                    }
                })
                .unwrap();
            assert!(item.inner().is_none());
            assert_eq!(pool.total_idle_count(), 0);
            assert_eq!(pool.outstanding_count(), 1);
            // The only item stored would be evicted
            assert_eq!(evictions.len(), 1);
        }
    }

    #[test]
    fn test_disarm_repeated_cycles_do_not_accumulate() {
        use std::net::IpAddr;
        use std::sync::Arc;

        type Key = (Arc<String>, Option<IpAddr>);
        // Capacity 1000 so every return is stored; proves per-iteration
        // allocations are freed rather than leaked via ManuallyDrop.
        let pool = Rc::new(SingleThreadPool::<Key, u32>::new(1000));
        let pool_rc_before = Rc::strong_count(&pool);

        let mut previous = std::sync::Weak::new();
        for _ in 0..1000 {
            let inner = Arc::new("key".to_string());
            let weak = Arc::downgrade(&inner);
            let (mut item, _) = pool
                .pull((Arc::clone(&inner), None), |_, _| Readiness::Ready)
                .unwrap();
            // Per-request key clone is moved out, like PoolReturnInfo::from_item.
            let taken_key = item.disarm();
            drop(item);
            // Manual return consumes the moved key.
            pool.release(Some((taken_key.unwrap(), 1)));
            drop(inner);
            // Only the pool holds the key, and only for the idle connection.
            assert!(weak.upgrade().is_some());
            assert!(previous.upgrade().is_none());
            previous = weak;
        }

        assert_eq!(pool.outstanding_count(), 0);
        assert_eq!(Rc::strong_count(&pool), pool_rc_before);
    }
}
