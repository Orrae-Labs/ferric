//! Connection pool using thread-local storage.
//!
//! This is a simple, single-threaded pool stored in thread-local storage.
//! Each thread owns its own pool exclusively, eliminating synchronization
//! overhead entirely.

use std::cell::{Cell, OnceCell};
use std::num::NonZeroUsize;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::thread::ThreadId;
use std::time::Duration;

mod limit;
mod pool;
mod stats;

use self::pool::{Evicted, PoolItem, SingleThreadPool};
use crate::proxy::ProxiedConnection;
use crate::send_request::SendRequestWrapper;
use crate::types::upstream::ResolvedUpstream;

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) use stats::*;

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) use self::pool::Readiness;

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) use self::limit::LimitPermit;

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
    /// The client connection in the PROXY protocol header, if one is sent.
    pub proxied: Option<ProxiedConnection>,
    /// Whether the connection is only for HTTP/1.1, whatever the backend
    /// prefers. Upgrades need that if it cannot do them over HTTP/2.
    pub http1_only: bool,
    /// The configuration load that the connection belongs to.
    pub generation: u64,
}

/// The pool of one thread.
type Pool = SingleThreadPool<PoolKey, SendRequestWrapper>;

/// What the pool of a thread hands out.
type Item = PoolItem<PoolKey, SendRequestWrapper>;

/// Thread-local pool storage.
///
/// Since we use a thread-per-core runtime, each thread gets its own pool.
/// The pools are created once per thread (`OnceCell`); the pools and the
/// capacity marker use their own interior mutability.
struct ThreadLocalPools {
    tcp_pool: Rc<Pool>,
    #[cfg(unix)]
    unix_pool: Rc<Pool>,
    /// Last per-thread TCP capacity that was synced into this TLS pool.
    last_global_limit: Cell<usize>,
    /// The configuration load that the idle connections belong to.
    last_generation: Cell<u64>,
    /// Whether [`close_idle_connections`] runs.
    is_watched: Cell<bool>,
    /// Cached thread ID for this thread, computed once at pool initialization.
    thread_id: ThreadId,
}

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
            is_watched: Cell::new(false),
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

    /// Closes the idle connections that nothing can use again. Returns whether there are
    /// any others, idle or in use.
    fn close_unusable(&self) -> bool {
        self.close_retired();
        record_evictions(self.thread_id, self.tcp_pool.take_unusable(check_ready));
        #[cfg(unix)]
        record_evictions(self.thread_id, self.unix_pool.take_unusable(check_ready));
        #[cfg(unix)]
        if !self.unix_pool.is_empty() {
            return true;
        }
        !self.tcp_pool.is_empty()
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

fn check_ready(key: &PoolKey, connection: &SendRequestWrapper) -> Readiness {
    connection.check_ready(Some(key.upstream.inner.idle_timeout))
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
/// idle connections within [`IDLE_CHECK`], since the pools are local to their
/// threads.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn retire_pooled_connections() {
    GENERATION.fetch_add(1, Ordering::Release);
}

/// How often a thread looks for idle connections to close.
const IDLE_CHECK: Duration = Duration::from_secs(1);

/// Closes the idle connections of this thread in time, also while no request comes.
/// Call it for each new connection, from a task of the runtime.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn watch_idle_connections() {
    let has_to_start = TLS_POOLS.with(|pools| {
        pools
            .get()
            .is_some_and(|pools| !pools.is_watched.replace(true))
    });
    if has_to_start {
        zincio::spawn_detached(close_idle_connections());
    }
}

/// Ends when the thread has no connections left.
#[expect(
    clippy::future_not_send,
    reason = "zincio timers belong to one thread-per-core runtime and never move between threads"
)]
async fn close_idle_connections() {
    loop {
        zincio::time::sleep(IDLE_CHECK).await;
        let has_ended = TLS_POOLS.with(|pools| {
            pools.get().is_none_or(|pools| {
                let has_ended = !pools.close_unusable();
                pools.is_watched.set(!has_ended);
                has_ended
            })
        });
        if has_ended {
            return;
        }
    }
}

/// A slot of a pool that is counted in the statistics.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct PooledConnection {
    inner: Item,
    /// What the connection counts toward if its upstream has a `limit`.
    ///
    /// It is dropped after the connection went back to the pool, so that the
    /// next request can use that.
    limit_permit: Option<LimitPermit>,
}

impl PooledConnection {
    /// Takes the connection out, so that it does not go back to the pool.
    ///
    /// The slot is released, and recorded as returned without a stored
    /// connection.
    #[inline]
    pub(crate) fn take(mut self) -> Option<SendRequestWrapper> {
        self.inner.inner_mut().take()
    }

    /// Lets other requests use `connection`, and keeps the slot. Returns `false` if
    /// the pool has no room for it.
    pub(crate) fn share(&self, connection: SendRequestWrapper) -> bool {
        let Some(key) = self.inner.key() else {
            return false;
        };
        let is_shared = key.generation == current_generation() && self.inner.share(connection);
        if is_shared {
            POOL_STATS.record_share(get_tls_thread_id(), &key.upstream);
        }
        is_shared
    }

    /// Counts this connection toward the `limit` instead of `other`.
    pub(crate) const fn take_over_limit(&mut self, other: &mut Self) {
        std::mem::swap(&mut self.limit_permit, &mut other.limit_permit);
    }

    /// Leaves it to the caller to give the slot back.
    pub(crate) const fn disarm(&mut self) -> (Option<PoolKey>, Option<LimitPermit>) {
        (self.inner.disarm(), self.limit_permit.take())
    }
}

impl std::ops::Deref for PooledConnection {
    type Target = Item;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl std::ops::DerefMut for PooledConnection {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
}

impl Drop for PooledConnection {
    #[inline]
    fn drop(&mut self) {
        let Some(key) = self.inner.key() else {
            return;
        };
        let upstream = Arc::clone(&key.upstream);
        if key.generation != current_generation() {
            *self.inner.inner_mut() = None;
        }
        let stored = self.inner.release();
        POOL_STATS.record_return(get_tls_thread_id(), &upstream, stored);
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
    /// The share of the global limit that each thread gets.
    global_limit_per_thread: AtomicUsize,
    available_parallelism: NonZeroUsize,
}

impl ConnectionManager {
    #[inline]
    #[must_use]
    pub(crate) fn with_global_limit(global_limit: usize) -> Self {
        let manager = Self {
            global_limit_per_thread: AtomicUsize::default(),
            available_parallelism: std::thread::available_parallelism()
                .unwrap_or(NonZeroUsize::MIN),
        };
        manager.update_global_limit(global_limit);
        manager
    }

    /// Updates the global concurrent connections limit.
    ///
    /// Existing thread-local pools observe the new capacity on their next access.
    #[inline]
    pub(crate) fn update_global_limit(&self, new_limit: usize) {
        let per_thread = new_limit.div_ceil(self.available_parallelism.get());
        self.global_limit_per_thread
            .store(per_thread, Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(crate) fn limit_per_thread(&self) -> usize {
        self.global_limit_per_thread.load(Ordering::Relaxed)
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
    /// Waits while other requests use every connection that the limit of the
    /// upstream or the share of this thread in the global limit allows.
    #[expect(
        clippy::future_not_send,
        reason = "the pools belong to one thread, and so do the requests that use them"
    )]
    pub(crate) async fn pull(&self, key: PoolKey) -> PooledConnection {
        let upstream = Arc::clone(&key.upstream);
        // First, so that no slot is kept from requests to other upstreams.
        let limit_permit = limit::acquire(&upstream).await;
        let (item, evicted) = self.pool(&upstream).wait_and_pull(key, check_ready).await;
        record_evictions(get_tls_thread_id(), evicted);
        Self::record_pull(&upstream, item, limit_permit)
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
                return Self::record_pull(&key.upstream, item, None);
            }
            pool.returned(key).await;
        }
    }

    fn record_pull(
        upstream: &Arc<ResolvedUpstream>,
        item: Item,
        limit_permit: Option<LimitPermit>,
    ) -> PooledConnection {
        POOL_STATS.record_pull(get_tls_thread_id(), upstream, item.inner().is_some());
        PooledConnection {
            inner: item,
            limit_permit,
        }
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
pub(crate) fn return_connection_to_pool(key: &PoolKey, wrapper: SendRequestWrapper) {
    if key.generation != current_generation() {
        drop(wrapper);
        return discard_connection_to_pool(key);
    }
    let stored = release_slot(&key.upstream, Some((key.clone(), wrapper)));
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
pub(crate) fn discard_connection_to_pool(key: &PoolKey) {
    release_slot(&key.upstream, None);
    POOL_STATS.record_return(get_tls_thread_id(), &key.upstream, false);
}

/// Gives a slot back to the pool of this thread, with its connection if that
/// can be used again. Returns whether the connection was stored.
fn release_slot(
    upstream: &ResolvedUpstream,
    connection: Option<(PoolKey, SendRequestWrapper)>,
) -> bool {
    let pool = TLS_POOLS.with(|tls| tls.get().map(|pools| Rc::clone(pools.pool_for(upstream))));
    pool.is_some_and(|pool| pool.release(connection))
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
            proxied: None,
            http1_only: false,
            generation: current_generation(),
        }
    }

    /// Pulls from a pool that has a free slot.
    fn pull_now(cm: &ConnectionManager, key: PoolKey) -> PooledConnection {
        let pull = std::pin::pin!(cm.pull(key));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        match pull.poll(&mut cx) {
            std::task::Poll::Ready(connection) => connection,
            std::task::Poll::Pending => panic!("the pool has no free slot"),
        }
    }

    pub(super) fn upstream(url: &str, limit: Option<usize>) -> Arc<ResolvedUpstream> {
        Arc::new(ResolvedUpstream {
            proxy_to: url.to_string(),
            connect_to: None,
            proxy_unix: None,
            inner: crate::types::upstream::UpstreamInner {
                weight: 1,
                mtls: None,
                priority: 0,
                connection_timeout: None,
                idle_timeout: std::time::Duration::from_secs(60),
                limit,
                settings: Arc::default(),
            },
            dns_status: crate::types::upstream::DnsResolutionStatus::default(),
        })
    }

    #[test]
    fn a_request_waits_at_the_limit_of_its_upstream() {
        let cm = ConnectionManager::with_global_limit(usize::MAX);
        let limited = upstream("http://limited", Some(1));
        let mut held = pull_now(&cm, key(&limited));

        let mut waiting = Box::pin(cm.pull(key(&limited)));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(waiting.as_mut().poll(&mut cx).is_pending());
        // Another upstream is not held back.
        drop(pull_now(&cm, key(&upstream("http://backend", None))));

        // The request still counts once it uses a returned connection.
        let mut returned = pull_now(&cm, key(&upstream("http://backend", None)));
        returned.take_over_limit(&mut held);
        drop(held);
        assert!(waiting.as_mut().poll(&mut cx).is_pending());

        drop(returned);
        assert!(waiting.as_mut().poll(&mut cx).is_ready());
    }

    fn obtain_test_connection() -> (PooledConnection, ConnectionManager, Arc<ResolvedUpstream>) {
        let upstream = upstream("http://backend", None);
        let item = crate::send_request::SendRequestWrapper::empty();

        let cm = ConnectionManager::with_global_limit(2);
        let mut conn = pull_now(&cm, key(&upstream));

        *conn.inner_mut() = Some(item);

        (conn, cm, upstream)
    }

    fn get_stats_snapshot(upstream: &Arc<ResolvedUpstream>) -> PoolDepth {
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
        assert_eq!(
            get_stats_snapshot(&up),
            PoolDepth {
                idle: 0,
                outstanding: 1
            }
        );

        drop(conn);

        // There should be one idle connection that's just returned to the pool
        assert_eq!(
            get_stats_snapshot(&up),
            PoolDepth {
                idle: 1,
                outstanding: 0
            }
        );
    }

    #[test]
    fn test_pooled_connection_lifecycle_take() {
        let (conn, _cm, up) = obtain_test_connection();
        assert_eq!(
            get_stats_snapshot(&up),
            PoolDepth {
                idle: 0,
                outstanding: 1
            }
        );

        let wrapper = conn.take();
        assert!(wrapper.is_some());

        // The taken connection is no longer outstanding and was not stored.
        assert_eq!(
            get_stats_snapshot(&up),
            PoolDepth {
                idle: 0,
                outstanding: 0
            }
        );
    }

    #[test]
    fn test_pooled_connection_lifecycle_returninfo() {
        let (mut conn, _cm, up) = obtain_test_connection();

        // There should be one outstanding connection that's just pulled
        assert_eq!(
            get_stats_snapshot(&up),
            PoolDepth {
                idle: 0,
                outstanding: 1
            }
        );

        let wrapper = conn.inner_mut().take().expect("invalid connection state");
        let ret_info = crate::send_request::PoolReturnInfo::from_item(conn, wrapper);
        drop(ret_info);

        // The wrapper of this test has no connection, so nothing is returned
        // to the pool, but the slot is free
        assert_eq!(
            get_stats_snapshot(&up),
            PoolDepth {
                idle: 0,
                outstanding: 0
            }
        );
    }

    #[test]
    fn test_pooled_connection_lifecycle_returninfo_discard() {
        let (mut conn, _cm, up) = obtain_test_connection();

        // There should be one outstanding connection that's just pulled
        assert_eq!(
            get_stats_snapshot(&up),
            PoolDepth {
                idle: 0,
                outstanding: 1
            }
        );

        let wrapper = conn.inner_mut().take().expect("invalid connection state");
        crate::send_request::PoolReturnInfo::from_item(conn, wrapper).discard();

        // There should be zero idle connections (the connection is discarded earlier)
        assert_eq!(
            get_stats_snapshot(&up),
            PoolDepth {
                idle: 0,
                outstanding: 0
            }
        );
    }
}
