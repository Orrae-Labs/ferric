static LISTENER_MUTEX: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[derive(Clone)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ListenerMutexGuard {
    _guard: std::sync::Arc<tokio::sync::MutexGuard<'static, ()>>,
}

impl ListenerMutexGuard {
    pub(crate) async fn acquire() -> Self {
        Self {
            _guard: std::sync::Arc::new(LISTENER_MUTEX.lock().await),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::pin::Pin;
    use std::task::Poll;

    use super::*;

    async fn is_pending(mut future: Pin<&mut impl Future>) -> bool {
        std::future::poll_fn(|cx| Poll::Ready(future.as_mut().poll(cx).is_pending())).await
    }

    #[tokio::test]
    async fn test_listener_mutex_guard() {
        // Requirement: while any clone of a guard is alive, nobody else can
        // take the listener lock; once the last clone drops, the lock is free.
        // Other tests take the lock as well, so this one waits for it.
        let guard = ListenerMutexGuard::acquire().await;
        let guard_clone = guard.clone();
        let mut next_acquire = std::pin::pin!(ListenerMutexGuard::acquire());
        assert!(is_pending(next_acquire.as_mut()).await);

        drop(guard);
        assert!(is_pending(next_acquire.as_mut()).await);

        drop(guard_clone);
        next_acquire.await;
    }
}
