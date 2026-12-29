//! The `limit` of an upstream, which all worker threads share.

use std::sync::{Arc, LazyLock};

use dashmap::DashMap;
use rustc_hash::FxBuildHasher;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::types::upstream::ResolvedUpstream;

/// The upstreams that requests use or wait for, with their free connections.
///
/// Their number is bounded by that of the requests, although a request can
/// influence the URL of an upstream.
static UPSTREAM_LIMITS: LazyLock<DashMap<Arc<ResolvedUpstream>, Arc<Semaphore>, FxBuildHasher>> =
    LazyLock::new(DashMap::default);

/// One of the connections that the `limit` of an upstream allows.
///
/// Dropping it lets the request go on that has waited the longest, on whichever
/// thread it runs.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct LimitPermit {
    // The order matters: `_user` looks for users that are left.
    _permit: OwnedSemaphorePermit,
    _user: LimitUser,
}

/// A request that uses the limit of an upstream or waits for it. The last one
/// removes the entry of the upstream.
struct LimitUser {
    upstream: Arc<ResolvedUpstream>,
}

impl Drop for LimitUser {
    fn drop(&mut self) {
        // Each user has a reference of its own until then, which it got under
        // the lock of the entry.
        UPSTREAM_LIMITS.remove_if(&self.upstream, |_, connections| {
            Arc::strong_count(connections) == 1
        });
    }
}

/// Waits until the `limit` of the upstream allows one more connection. Returns
/// `None` at once if it has no limit.
pub(super) async fn acquire(upstream: &Arc<ResolvedUpstream>) -> Option<LimitPermit> {
    // `Semaphore::new` panics above `MAX_PERMITS`.
    let limit = upstream.inner.limit?.min(Semaphore::MAX_PERMITS);
    // Before the reference, so that it is dropped after it.
    let user = LimitUser {
        upstream: Arc::clone(upstream),
    };
    let connections = Arc::clone(
        UPSTREAM_LIMITS
            .entry(Arc::clone(upstream))
            .or_insert_with(|| Arc::new(Semaphore::new(limit)))
            .value(),
    );
    // It fails only for a closed semaphore, and nothing closes this one.
    let permit = connections.acquire_owned().await.ok()?;
    Some(LimitPermit {
        _permit: permit,
        _user: user,
    })
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Waker};
    use std::time::Duration;

    use super::*;
    use crate::connections::tests::upstream;

    fn is_known(upstream: &Arc<ResolvedUpstream>) -> bool {
        UPSTREAM_LIMITS.contains_key(upstream)
    }

    // Requirement: all threads together have at most `limit` connections, and
    // each request gets one in the end.
    #[test]
    fn threads_share_the_limit() {
        const LIMIT: usize = 3;
        let (used, most) = (AtomicUsize::new(0), AtomicUsize::new(0));
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    // Equal upstreams share the limit, as after a reload.
                    let upstream = upstream("http://shared", Some(LIMIT));
                    let runtime = tokio::runtime::Builder::new_current_thread()
                        .enable_time()
                        .build()
                        .unwrap();
                    runtime.block_on(async {
                        for _ in 0..20 {
                            let permit = acquire(&upstream).await;
                            assert!(permit.is_some());
                            let now = used.fetch_add(1, Ordering::SeqCst) + 1;
                            most.fetch_max(now, Ordering::SeqCst);
                            tokio::time::sleep(Duration::from_millis(1)).await;
                            used.fetch_sub(1, Ordering::SeqCst);
                            drop(permit);
                        }
                    });
                });
            }
        });
        assert_eq!(most.into_inner(), LIMIT);
        assert!(!is_known(&upstream("http://shared", Some(LIMIT))));
    }

    // Requirement: a request that gives up while it waits, or right after it
    // got its turn, takes no connection with it and leaves nothing behind.
    #[test]
    fn a_canceled_request_leaves_nothing_behind() {
        let upstream = upstream("http://canceled", Some(1));
        let mut cx = Context::from_waker(Waker::noop());
        let mut start = || {
            let mut acquired = Box::pin(acquire(&upstream));
            let poll = acquired.as_mut().poll(&mut cx);
            (acquired, poll)
        };
        let (_, held) = start();
        assert!(held.is_ready());
        let (waiting, poll) = start();
        assert!(poll.is_pending());
        let (granted, poll) = start();
        assert!(poll.is_pending());

        drop(waiting);
        drop(held);
        assert!(is_known(&upstream));
        drop(granted);
        assert!(!is_known(&upstream));
        assert!(start().1.is_ready());
    }
}
