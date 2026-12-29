//! Timeout future that races an inner future against a duration.

use std::{
    fmt,
    future::Future,
    pin::Pin,
    task::{ready, Context, Poll},
    time::Duration,
};

use super::sleep::Sleep;

/// Error returned when a `timeout` expires.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeoutError;

impl fmt::Display for TimeoutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "operation timed out")
    }
}

impl std::error::Error for TimeoutError {}

/// Timeout future that races the provided future against a timeout duration.
///
/// If the inner future completes first, `Timeout` yields `Ok(T)`.
/// If the timeout elapses first, `Timeout` yields `Err(TimeoutError)` and the
/// inner future is dropped.
pub struct Timeout<F> {
    future: F,
    sleep: Sleep,
    /// If true, the timeout has already fired (and future should be treated as timed out).
    timed_out: bool,
}

impl<F> Timeout<F> {
    /// Create a new `Timeout` future.
    #[inline]
    pub fn new(future: F, duration: Duration) -> Self {
        Self {
            future,
            sleep: Sleep::new(duration),
            timed_out: false,
        }
    }
}

impl<F> Future for Timeout<F>
where
    F: Future,
{
    type Output = Result<F::Output, TimeoutError>;

    #[expect(
        unsafe_code,
        reason = "projection of the pin to `future`; no crate for it is a dependency"
    )]
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        // SAFETY: nothing here moves `future` out of `self`.
        let this = unsafe { self.get_unchecked_mut() };

        if this.timed_out {
            return Poll::Ready(Err(TimeoutError));
        }

        // SAFETY: `future` is pinned together with `self`.
        let future = unsafe { Pin::new_unchecked(&mut this.future) };
        if let Poll::Ready(output) = future.poll(cx) {
            return Poll::Ready(Ok(output));
        }

        ready!(Pin::new(&mut this.sleep).poll(cx));
        this.timed_out = true;
        Poll::Ready(Err(TimeoutError))
    }
}

/// Convenience async function that awaits `future` but returns an error if it
/// does not complete within `duration`.
///
/// Example:
/// ```ignore
/// let res = timeout(Duration::from_secs(1), some_future).await;
/// match res {
///     Ok(v) => { /* completed in time */ }
///     Err(_) => { /* timed out */ }
/// }
/// ```
///
/// # Errors
/// Returns an error if `future` does not complete within `duration`.
#[inline]
#[expect(
    clippy::future_not_send,
    reason = "the runtime polls each future on the thread that spawned it, so it never moves between threads"
)]
pub async fn timeout<T>(
    duration: Duration,
    future: impl Future<Output = T>,
) -> Result<T, TimeoutError> {
    Timeout::new(future, duration).await
}
