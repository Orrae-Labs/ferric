//! Windows signal handling implementation for `zincio`.
//!
//! This module provides Ctrl-C support for Windows systems using
//! `SetConsoleCtrlHandler`.
//!
//! # Implementation details
//! - Ctrl-C events are handled via the Windows console control handler.
//! - The handler updates a counter and wakes registered wakers.
//! - Only Ctrl-C is supported on Windows (no arbitrary signals).

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use once_cell::sync::OnceCell;
use parking_lot::Mutex;
use windows_sys::Win32::System::Console::{SetConsoleCtrlHandler, CTRL_C_EVENT};

struct CtrlCState {
    counter: AtomicUsize,
    wakers: Mutex<Vec<Waker>>,
}

static CTRL_C_STATE: OnceCell<Arc<CtrlCState>> = OnceCell::new();

/// Cross-platform Ctrl-C future (Windows implementation).
///
/// This type provides a future that resolves when Ctrl-C is received.
/// On Windows, this is implemented via `SetConsoleCtrlHandler`.
pub struct CtrlC {
    state: Arc<CtrlCState>,
    last_seen: usize,
}

impl CtrlC {
    /// Create a new Ctrl-C listener.
    ///
    /// # Errors
    ///
    /// Returns an error if the console handler cannot be installed.
    pub fn new() -> io::Result<Self> {
        let state = ctrl_c_state()?.clone();
        let last_seen = state.counter.load(Ordering::Acquire);
        Ok(Self { state, last_seen })
    }

    fn poll_recv(&mut self, cx: &Context<'_>) -> Poll<io::Result<()>> {
        if self.take_received() {
            return Poll::Ready(Ok(()));
        }
        register_waker(&self.state, cx.waker());
        // The event can have arrived before the waker was there to be woken.
        if self.take_received() {
            return Poll::Ready(Ok(()));
        }
        Poll::Pending
    }

    /// Returns whether the event has arrived since the last time.
    #[inline]
    fn take_received(&mut self) -> bool {
        let current = self.state.counter.load(Ordering::Acquire);
        std::mem::replace(&mut self.last_seen, current) != current
    }
}

impl Future for CtrlC {
    type Output = io::Result<()>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        this.poll_recv(cx)
    }
}

/// Cross-platform Ctrl-C support.
///
/// Returns a future that resolves when Ctrl-C is received.
///
/// # Errors
///
/// Returns an error if the console handler cannot be installed.
#[inline]
pub fn ctrl_c() -> io::Result<CtrlC> {
    CtrlC::new()
}

fn register_waker(state: &CtrlCState, waker: &Waker) {
    let mut wakers = state.wakers.lock();
    if let Some(existing) = wakers.iter_mut().find(|existing| existing.will_wake(waker)) {
        existing.clone_from(waker);
    } else {
        wakers.push(waker.clone());
    }
}

fn ctrl_c_state() -> io::Result<&'static Arc<CtrlCState>> {
    CTRL_C_STATE.get_or_try_init(|| {
        let state = Arc::new(CtrlCState {
            counter: AtomicUsize::new(0),
            wakers: Mutex::new(Vec::new()),
        });

        // SAFETY: the handler is a function, so it stays valid for the whole process.
        #[expect(unsafe_code, reason = "Win32 FFI call; no safe wrapper exists")]
        let ok = unsafe { SetConsoleCtrlHandler(Some(ctrl_c_handler), 1) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }

        Ok(state)
    })
}

extern "system" fn ctrl_c_handler(ctrl_type: u32) -> i32 {
    if ctrl_type == CTRL_C_EVENT {
        if let Some(state) = CTRL_C_STATE.get() {
            state.counter.fetch_add(1, Ordering::Release);
            let wakers = {
                let mut wakers = state.wakers.lock();
                std::mem::take(&mut *wakers)
            };
            for waker in wakers {
                waker.wake();
            }
        }
        return 1;
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::driver::AnyDriver;
    use std::time::Duration;

    #[cfg(feature = "time")]
    #[expect(
        clippy::future_not_send,
        reason = "the runtime polls each future on the thread that spawned it, so it never moves between threads"
    )]
    async fn await_ctrl_c_with_timeout(
        fut: impl Future<Output = io::Result<()>>,
    ) -> io::Result<()> {
        crate::time::timeout(Duration::from_secs(1), fut)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "ctrl-c timeout"))?
    }

    #[cfg(not(feature = "time"))]
    async fn await_ctrl_c_with_timeout(
        fut: impl Future<Output = io::Result<()>>,
    ) -> io::Result<()> {
        fut.await
    }

    #[cfg_attr(miri, ignore)]
    #[test]
    fn ctrl_c_unblocks_on_handler() {
        let rt = crate::executor::Runtime::new(AnyDriver::new_mock());
        let result = rt.block_on(async {
            let ctrlc = ctrl_c()?;
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(10));
                assert_eq!(ctrl_c_handler(CTRL_C_EVENT), 1);
            });
            await_ctrl_c_with_timeout(ctrlc).await
        });
        assert!(result.is_ok());
    }
}
