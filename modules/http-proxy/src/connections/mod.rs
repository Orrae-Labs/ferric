//! Connection pool using thread-local storage.
//!
//! This is a simple, single-threaded pool stored in thread-local storage.
//! Each thread owns its own pool exclusively, eliminating synchronization
//! overhead entirely.

use std::cell::{Cell, OnceCell};
use std::net::IpAddr;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::thread::ThreadId;

use rustc_hash::FxHashMap;

mod pool;
mod stats;

use self::pool::{Evicted, PoolItem, SingleThreadPool};
use crate::send_request::SendRequestWrapper;
use crate::types::upstream::ResolvedUpstream;

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) use stats::*;

/// What a pooled connection was opened for. A connection is only used again for
/// an equal key.
#[derive(Clone, PartialEq, Eq, Hash)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct PoolKey {
    /// The backend, with how connections to it are set up.
    pub upstream: Arc<ResolvedUpstream>,
    /// The client address in the PROXY protocol header, if one is sent.
    pub client_ip: Option<IpAddr>,
    /// The configuration load that the connection belongs to.
    pub generation: u64,
}

/// The pool of one thread.
type Pool = SingleThreadPool<PoolKey, Arc<ResolvedUpstream>, SendRequestWrapper>;

/// What the pool of a thread hands out.
type Item = PoolItem<PoolKey, Arc<ResolvedUpstream>, SendRequestWrapper>;

/// Thread-local pool storage.
///
/// Since we use a thread-per-core runtime, each thread gets its own pool.
/// The pools are created once per thread (`OnceCell`); the pools and the
/// capacity marker use their own interior mutability.
struct ThreadLocalPools {
    /// TCP connection pool.
    tcp_pool: Rc<Pool>,
    /// Unix socket pool (unbounded, separate from TCP pools).
    #[cfg(unix)]
    unix_pool: Rc<Pool>,
    /// Last per-thread TCP capacity that was synced into this TLS pool.
    last_global_limit: Cell<usize>,
    /// The configuration load that the idle connections belong to.
    last_generation: Cell<u64>,
    /// Cached thread ID for this thread, computed once at pool initialization.
    thread_id: ThreadId,
}

// Thread-local storage for connection pools.
thread_local! {
    static TLS_POOLS: OnceCell<ThreadLocalPools> = const { OnceCell::new() };
}

impl ThreadLocalPools {
    /// Creates the pools for the current thread with the given TCP capacity.
    fn new(per_thread: usize) -> Self {
        Self {
            tcp_pool: Rc::new(SingleThreadPool::new(per_thread)),
            #[cfg(unix)]
            unix_pool: Rc::new(SingleThreadPool::new_unbounded()),
            last_global_limit: Cell::new(per_thread),
            last_generation: Cell::new(current_generation()),
            thread_id: std::thread::current().id(),
        }
    }

    /// Applies a changed per-thread TCP capacity, if it changed since the last call.
    fn sync_capacity(&self, per_thread: usize) {
        if self.last_global_limit.get() != per_thread {
            record_evictions(self.thread_id, self.tcp_pool.update_capacity(per_thread));
            self.last_global_limit.set(per_thread);
        }
    }

    /// Closes the idle connections from before the last configuration load.
    fn close_retired(&self) {
        let generation = current_generation();
        if self.last_generation.replace(generation) == generation {
            return;
        }
        record_evictions(self.thread_id, self.tcp_pool.take_idle());
        #[cfg(unix)]
        record_evictions(self.thread_id, self.unix_pool.take_idle());
    }

    /// The pool for an upstream: the Unix socket pool for `unix:` upstreams,
    /// the TCP pool otherwise.
    #[cfg(unix)]
    const fn pool_for(&self, upstream: &ResolvedUpstream) -> &Rc<Pool> {
        if upstream.proxy_unix.is_some() {
            &self.unix_pool
        } else {
            &self.tcp_pool
        }
    }

    /// The pool for an upstream. Without Unix sockets every upstream uses the TCP pool.
    #[cfg(not(unix))]
    const fn pool_for(&self, _upstream: &ResolvedUpstream) -> &Rc<Pool> {
        &self.tcp_pool
    }
}

/// Closes connections that a pool gave up, and takes them out of the statistics.
fn record_evictions(thread_id: ThreadId, evicted: Evicted<PoolKey, SendRequestWrapper>) {
    for (key, _connection) in evicted {
        POOL_STATS.record_idle_eviction(thread_id, &key.upstream, 1);
    }
}

/// Whether a pooled connection is ready, and whether it is worth keeping.
fn check_ready(key: &PoolKey, connection: &SendRequestWrapper) -> (bool, bool) {
    connection.check_ready(Some(key.upstream.idle_timeout))
}

/// Counts the configuration loads. Connections from before the last one are not
/// used again.
static GENERATION: AtomicU64 = AtomicU64::new(0);

/// The current configuration load, for [`ProxyConfig::generation`].
#[inline]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn current_generation() -> u64 {
    GENERATION.load(Ordering::Acquire)
}

/// Retires every pooled connection, so that new requests use the certificate
/// files and trusted authorities that are configured now.
///
/// Requests in progress finish on their connection. Each thread closes its
/// idle connections when it next uses its pool, since the pools are local to
/// their threads.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn retire_pooled_connections() {
    GENERATION.fetch_add(1, Ordering::Release);
}

/// Concrete pool item type used throughout the proxy.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct PooledConnection {
    inner: Option<Item>,
}

impl PooledConnection {
    /// Creates a pooled connection from pool item
    const fn new(inner: Item) -> Self {
        Self { inner: Some(inner) }
    }

    /// Takes the inner value from the item, preventing it from being returned to the pool.
    ///
    /// The pool slot is released when the emptied item drops, and the
    /// connection is recorded as returned without being stored.
    #[inline]
    pub(crate) fn take(mut self) -> Option<SendRequestWrapper> {
        let item = self.inner.take()?;
        if let Some(key) = item.key() {
            POOL_STATS.record_return(get_tls_thread_id(), &key.upstream, false);
        }
        item.take()
    }
}

impl std::ops::Deref for PooledConnection {
    type Target = Item;

    #[inline]
    #[expect(
        clippy::expect_used,
        reason = "`inner` is `None` only inside `take` and `drop`, which consume or end the value, so `deref` never sees `None`"
    )]
    fn deref(&self) -> &Self::Target {
        self.inner
            .as_ref()
            .expect("invalid pooled connection state")
    }
}

impl std::ops::DerefMut for PooledConnection {
    #[inline]
    #[expect(
        clippy::expect_used,
        reason = "`inner` is `None` only inside `take` and `drop`, which consume or end the value, so `deref_mut` never sees `None`"
    )]
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.inner
            .as_mut()
            .expect("invalid pooled connection state")
    }
}

impl Drop for PooledConnection {
    #[inline]
    fn drop(&mut self) {
        if let Some(item) = &mut self.inner
            && item
                .key()
                .is_some_and(|key| key.generation != current_generation())
        {
            *item.inner_mut() = None;
        }
        if let Some(item) = &mut self.inner
            && let Some(upstream) = item.key().map(|key| Arc::clone(&key.upstream))
        {
            let stored = item.release();
            POOL_STATS.record_return(get_tls_thread_id(), &upstream, stored);
        }
    }
}

/// Connection pool manager for the reverse proxy.
///
/// This manager coordinates thread-local pools with a global concurrent limit.
/// Each thread owns its own pool instance, eliminating cross-thread contention.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ConnectionManager {
    /// Pre-thread global limit. Uses `AtomicUsize` for thread-safe interior mutability.
    global_limit_per_thread: AtomicUsize,
    /// Per-upstream limits as configured. Each thread applies them on its own.
    local_limits: parking_lot::RwLock<FxHashMap<Arc<ResolvedUpstream>, usize>>,
    /// Available parallelism for thread-local pool sizing.
    available_parallelism: usize,
}

impl ConnectionManager {
    /// Creates a new `ConnectionManager` with the given global limit.
    #[inline]
    #[must_use]
    pub(crate) fn with_global_limit(global_limit: usize) -> Self {
        let available_parallelism = std::thread::available_parallelism()
            .ok()
            .map_or(1, std::num::NonZero::get);
        let per_thread = if available_parallelism > 0 {
            global_limit.div_ceil(available_parallelism)
        } else {
            global_limit
        };
        Self {
            global_limit_per_thread: AtomicUsize::new(per_thread),
            local_limits: parking_lot::RwLock::new(FxHashMap::default()),
            available_parallelism,
        }
    }

    /// Set or update a per-upstream local connection limit.
    #[inline]
    pub(crate) fn set_local_limit(&self, upstream: Arc<ResolvedUpstream>, limit: usize) -> usize {
        POOL_STATS.record_local_limit(&upstream, limit);
        self.local_limits.write().insert(upstream, limit);
        limit
    }

    /// Get the local limit value for an upstream.
    #[inline]
    pub(crate) fn get_local_limit(&self, upstream: &Arc<ResolvedUpstream>) -> Option<usize> {
        self.local_limits.read().get(upstream).copied()
    }

    /// Updates the global concurrent connections limit.
    ///
    /// Existing thread-local pools observe the new capacity on their next access.
    #[inline]
    pub(crate) fn update_global_limit(&self, new_limit: usize) {
        let available_parallelism = self.available_parallelism;
        let per_thread = if available_parallelism > 0 {
            new_limit.div_ceil(available_parallelism)
        } else {
            new_limit
        };

        self.global_limit_per_thread
            .store(per_thread, Ordering::Relaxed);
    }

    /// The pool of this thread for an upstream, brought up to date with the
    /// configuration.
    fn pool(&self, upstream: &ResolvedUpstream) -> Rc<Pool> {
        let per_thread = self.global_limit_per_thread.load(Ordering::Relaxed);
        TLS_POOLS.with(|c| {
            let pools = c.get_or_init(|| ThreadLocalPools::new(per_thread));
            pools.sync_capacity(per_thread);
            pools.close_retired();
            Rc::clone(pools.pool_for(upstream))
        })
    }

    /// Pulls a slot from the pool, with an idle connection if there is one.
    ///
    /// Waits while other requests use every connection that the global limit or
    /// `local_limit` allows.
    #[expect(
        clippy::future_not_send,
        reason = "the pools belong to one thread, and so do the requests that use them"
    )]
    pub(crate) async fn pull(&self, key: PoolKey, local_limit: Option<usize>) -> PooledConnection {
        let upstream = Arc::clone(&key.upstream);
        let local_limit = local_limit.map(|limit| (Arc::clone(&upstream), limit));
        let (item, evicted) = self
            .pool(&upstream)
            .wait_and_pull(key, local_limit, check_ready)
            .await;
        record_evictions(get_tls_thread_id(), evicted);
        Self::record_pull(&upstream, item)
    }

    /// Waits until another request returns a connection with the given key.
    ///
    /// The connection may still be busy with the end of its last response, and
    /// does not count toward the limit of its upstream.
    #[expect(
        clippy::future_not_send,
        reason = "the pools belong to one thread, and so do the requests that use them"
    )]
    pub(crate) async fn pull_returned(&self, key: &PoolKey) -> PooledConnection {
        let pool = self.pool(&key.upstream);
        loop {
            let (item, evicted) = pool.pull_returned(key, check_ready);
            record_evictions(get_tls_thread_id(), evicted);
            if let Some(item) = item {
                return Self::record_pull(&key.upstream, item);
            }
            pool.returned(key).await;
        }
    }

    fn record_pull(upstream: &Arc<ResolvedUpstream>, item: Item) -> PooledConnection {
        POOL_STATS.record_pull(get_tls_thread_id(), upstream, item.inner().is_some());
        PooledConnection::new(item)
    }
}

/// Return a connection to the thread-local pool.
///
/// This is used by `TrackedBody` to return connections after the response body
/// is fully consumed.
#[inline]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn return_connection_to_pool(
    key: &PoolKey,
    wrapper: SendRequestWrapper,
    local_limit_key: Option<&Arc<ResolvedUpstream>>,
    is_unix: bool,
) {
    if key.generation != current_generation() {
        drop(wrapper);
        return discard_connection_to_pool(key, local_limit_key, is_unix);
    }
    let stored = release_slot(local_limit_key, is_unix, Some((key.clone(), wrapper)));
    POOL_STATS.record_return(get_tls_thread_id(), &key.upstream, stored);
}

/// Discard a pulled pool slot without returning a connection.
///
/// Used when a proxied response body was truncated or abandoned mid-stream:
/// an HTTP/1 connection with unread bytes cannot be safely reused, so the
/// slot is released (outstanding is decremented, waiters are woken) and the
/// connection is dropped instead of parked as idle.
#[inline]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn discard_connection_to_pool(
    key: &PoolKey,
    local_limit_key: Option<&Arc<ResolvedUpstream>>,
    is_unix: bool,
) {
    release_slot(local_limit_key, is_unix, None);
    POOL_STATS.record_return(get_tls_thread_id(), &key.upstream, false);
}

/// Gives a slot back to the pool of this thread, with its connection if that
/// can be used again. Returns whether the connection was stored.
fn release_slot(
    local_limit_key: Option<&Arc<ResolvedUpstream>>,
    #[cfg_attr(
        not(unix),
        expect(unused_variables, reason = "only Unix has a pool for Unix sockets")
    )]
    is_unix: bool,
    connection: Option<(PoolKey, SendRequestWrapper)>,
) -> bool {
    let pool = TLS_POOLS.with(|tls| {
        let pools = tls.get()?;
        #[cfg(unix)]
        if is_unix {
            return Some(Rc::clone(&pools.unix_pool));
        }
        Some(Rc::clone(&pools.tcp_pool))
    });
    pool.is_some_and(|pool| pool.release(local_limit_key, connection))
}

/// Get the cached thread ID from thread-local pool storage.
///
/// Returns the thread ID that was captured when the pool was first initialized,
/// avoiding repeated `std::thread::current().id()` calls.
#[inline]
fn get_tls_thread_id() -> ThreadId {
    TLS_POOLS.with(|c| {
        c.get()
            .map_or_else(|| std::thread::current().id(), |p| p.thread_id)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::Arc;

    fn key(upstream: &Arc<ResolvedUpstream>) -> PoolKey {
        PoolKey {
            upstream: Arc::clone(upstream),
            client_ip: None,
            generation: current_generation(),
        }
    }

    /// Pulls from a pool that has a free slot.
    fn pull_now(cm: &ConnectionManager, key: PoolKey) -> PooledConnection {
        let pull = std::pin::pin!(cm.pull(key, None));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        match pull.poll(&mut cx) {
            std::task::Poll::Ready(connection) => connection,
            std::task::Poll::Pending => panic!("the pool has no free slot"),
        }
    }

    fn obtain_test_connection() -> (PooledConnection, ConnectionManager, Arc<ResolvedUpstream>) {
        let upstream = Arc::new(crate::types::upstream::ResolvedUpstream {
            proxy_to: "http://backend".to_string(),
            connect_to: None,
            proxy_unix: None,
            inner: crate::types::upstream::UpstreamInner {
                weight: 1,
                mtls: None,
                priority: 0,
                connection_timeout: None,
                idle_timeout: std::time::Duration::from_secs(60),
                limit: None,
                settings: Arc::default(),
            },
            dns_status: crate::types::upstream::DnsResolutionStatus::default(),
        });
        let item = crate::send_request::SendRequestWrapper::empty();

        let cm = ConnectionManager::with_global_limit(2);
        let mut conn = pull_now(&cm, key(&upstream));

        *conn.inner_mut() = Some(item);

        (conn, cm, upstream)
    }

    fn get_stats_snapshot(upstream: &Arc<ResolvedUpstream>) -> (usize, usize) {
        let snapshot = POOL_STATS.snapshot();
        let snapshot_for_upstream = snapshot
            .iter()
            .find(|p| Arc::ptr_eq(&p.0.1, upstream))
            .expect("snapshot for tested upstream not found");
        snapshot_for_upstream.1
    }

    #[test]
    fn test_pooled_connection_lifecycle_drop() {
        let (conn, _cm, up) = obtain_test_connection();

        // There should be one outstanding connection that's just pulled
        assert_eq!(get_stats_snapshot(&up), (0, 1)); // stats: (idle, outstanding)

        drop(conn);

        // There should be one idle connection that's just returned to the pool
        assert_eq!(get_stats_snapshot(&up), (1, 0));
    }

    #[test]
    fn test_pooled_connection_lifecycle_take() {
        let (conn, _cm, up) = obtain_test_connection();
        assert_eq!(get_stats_snapshot(&up), (0, 1)); // stats: (idle, outstanding)

        let wrapper = conn.take();
        assert!(wrapper.is_some());

        // The taken connection is no longer outstanding and was not stored.
        assert_eq!(get_stats_snapshot(&up), (0, 0));
    }

    #[test]
    fn test_pooled_connection_lifecycle_returninfo() {
        let (mut conn, _cm, up) = obtain_test_connection();

        // There should be one outstanding connection that's just pulled
        assert_eq!(get_stats_snapshot(&up), (0, 1)); // stats: (idle, outstanding)

        let wrapper = conn.inner_mut().take().expect("invalid connection state");
        let ret_info = crate::send_request::PoolReturnInfo::from_item(conn, wrapper, false);
        drop(ret_info);

        // There should be one idle connection that's just returned to the pool
        assert_eq!(get_stats_snapshot(&up), (1, 0));
    }

    #[test]
    fn test_pooled_connection_lifecycle_returninfo_discard() {
        let (mut conn, _cm, up) = obtain_test_connection();

        // There should be one outstanding connection that's just pulled
        assert_eq!(get_stats_snapshot(&up), (0, 1)); // stats: (idle, outstanding)

        let wrapper = conn.inner_mut().take().expect("invalid connection state");
        let ret_info = crate::send_request::PoolReturnInfo::from_item(conn, wrapper, false);
        ret_info.discard();

        // There should be zero idle connections (the connection is discarded earlier)
        assert_eq!(get_stats_snapshot(&up), (0, 0));
    }
}
