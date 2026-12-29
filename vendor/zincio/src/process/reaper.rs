use std::io;
use std::process::ExitStatus;
use std::task::{Context, Poll, Waker};

use futures_util::FutureExt;
#[cfg(windows)]
use windows_sys::Win32::{
    Foundation::{HANDLE, INVALID_HANDLE_VALUE},
    System::Threading::{
        RegisterWaitForSingleObject, UnregisterWaitEx, INFINITE, WT_EXECUTEONLYONCE,
    },
};

#[cfg(windows)]
use std::os::windows::io::AsRawHandle;

use crate::current_zombie_reaper;

/// Gets the exit status of a child.
type StatusSender = oneshot::Sender<io::Result<ExitStatus>>;

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) type ZombieReaperMessage = (std::process::Child, Option<StatusSender>);

fn report(sender: Option<StatusSender>, result: io::Result<ExitStatus>) {
    if let Some(sender) = sender {
        let _nobody_may_wait_any_more = sender.send(result);
    }
}

/// Reports the status of a child that has exited, and returns the message if it still runs.
#[cfg(any(windows, target_os = "linux", feature = "signal"))]
fn report_if_exited((mut child, sender): ZombieReaperMessage) -> Option<ZombieReaperMessage> {
    match child.try_wait() {
        Ok(None) => return Some((child, sender)),
        Ok(Some(status)) => report(sender, Ok(status)),
        Err(error) => report(sender, Err(error)),
    }
    None
}

/// Waits for `child` on a thread of its own, which needs no descriptor.
fn wait_on_thread((mut child, sender): ZombieReaperMessage) {
    let _the_waiting_task_sees_a_dropped_sender =
        std::thread::Builder::new().spawn(move || report(sender, child.wait()));
}

/// Waits on a child process asynchronously using a zombie reaper.
#[inline]
#[expect(
    clippy::future_not_send,
    reason = "the runtime polls each future on the thread that spawned it, so it never moves between threads"
)]
pub(super) async fn zombie_wait(mut child: std::process::Child) -> io::Result<ExitStatus> {
    if let Some(reaper_send) = current_zombie_reaper().await {
        let (sender, receiver) = oneshot::async_channel();
        let _the_receiver_sees_a_dropped_sender = reaper_send.send((child, Some(sender))).await;
        receiver
            .await
            .map_err(|_| io::Error::other("zombie reaper error"))?
    } else {
        child.wait()
    }
}

/// Reaps a child process on drop, waiting asynchronously if possible.
#[inline]
pub(super) fn zombie_reap_on_drop(mut child: std::process::Child) {
    if let Ok(Some(_)) = child.try_wait() {
        return;
    }
    if let Poll::Ready(Some(reaper_send)) =
        Box::pin(current_zombie_reaper()).poll_unpin(&mut Context::from_waker(Waker::noop()))
    {
        let _a_reaper_that_is_gone_reaps_nothing = reaper_send.try_send((child, None));
    } else {
        wait_on_thread((child, None));
    }
}

#[inline]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) async fn start_zombie_reaper() -> async_channel::Sender<ZombieReaperMessage> {
    let (tx, rx) = async_channel::unbounded();
    crate::spawn(zombie_reaper_fn(rx));
    tx
}

/// Tells the task that waits for a child about its exit. `None` once this has happened.
#[cfg(windows)]
type ExitSender = Option<oneshot::Sender<()>>;

/// A child whose exit a thread of the system waits for.
///
/// The system uses the handle of the child and the context until the wait is unregistered, which
/// this does before they go.
#[cfg(windows)]
struct RegisteredWait {
    child: std::process::Child,
    wait_handle: HANDLE,
    /// From `Box::into_raw`.
    context: *mut ExitSender,
}

#[cfg(windows)]
impl RegisteredWait {
    /// Sends to `exited` once the child has exited. Gives the child back if the system refuses.
    fn new(
        child: std::process::Child,
        exited: oneshot::Sender<()>,
    ) -> Result<Self, std::process::Child> {
        let mut wait_handle: HANDLE = std::ptr::null_mut();
        let context = Box::into_raw(Box::new(Some(exited)));
        // SAFETY: the process handle and the context stay valid until `drop` has unregistered the
        // wait. The system stores the wait handle before the call returns.
        #[expect(unsafe_code, reason = "Win32 FFI call; no safe wrapper exists")]
        let is_registered = unsafe {
            RegisterWaitForSingleObject(
                &raw mut wait_handle,
                child.as_raw_handle(),
                Some(report_exit),
                context.cast(),
                INFINITE,
                WT_EXECUTEONLYONCE,
            )
        } != 0;
        if !is_registered {
            // SAFETY: the callback is not registered, so nothing else has the context.
            #[expect(
                unsafe_code,
                reason = "the context was given away as a raw pointer, and has to be freed"
            )]
            drop(unsafe { Box::from_raw(context) });
            return Err(child);
        }
        Ok(Self {
            child,
            wait_handle,
            context,
        })
    }
}

#[cfg(windows)]
impl Drop for RegisteredWait {
    fn drop(&mut self) {
        // SAFETY: the wait is registered, and this is not its callback. The call returns once the
        // callback has ended or cannot start any more.
        #[expect(unsafe_code, reason = "Win32 FFI call; no safe wrapper exists")]
        let is_unregistered =
            unsafe { UnregisterWaitEx(self.wait_handle, INVALID_HANDLE_VALUE) } != 0;
        // The callback could still use the context otherwise.
        if is_unregistered {
            // SAFETY: the context comes from `Box::into_raw`, and the callback is done with it.
            #[expect(
                unsafe_code,
                reason = "the context was given away as a raw pointer, and has to be freed"
            )]
            drop(unsafe { Box::from_raw(self.context) });
        }
    }
}

/// # Safety
///
/// `context` must be that of a [`RegisteredWait`], and nothing else may use it during this call.
#[cfg(windows)]
#[expect(
    unsafe_code,
    reason = "the system calls this function with a raw pointer"
)]
unsafe extern "system" fn report_exit(context: *mut std::ffi::c_void, _timed_out: bool) {
    if let Some(exited) = (*context.cast::<ExitSender>()).take() {
        let _the_task_may_be_gone = exited.send(());
    }
}

#[inline]
#[cfg(windows)]
async fn zombie_reaper_fn(rx: async_channel::Receiver<ZombieReaperMessage>) {
    while let Ok(message) = rx.recv().await {
        let Some((child, sender)) = report_if_exited(message) else {
            continue;
        };

        let (exited, has_exited) = oneshot::async_channel();
        match RegisteredWait::new(child, exited) {
            Ok(mut wait) => {
                // A task per child lets the reaper go on with the next one.
                crate::spawn(async move {
                    let _the_callback_always_sends = has_exited.await;
                    report(sender, wait.child.wait());
                });
            }
            Err(child) => wait_on_thread((child, sender)),
        }
    }
}

#[inline]
#[cfg(unix)]
async fn zombie_reaper_fn(rx: async_channel::Receiver<ZombieReaperMessage>) {
    // On Linux, prefer the pidfd-based reaper (no signals needed, works with
    // both mio/epoll and io_uring drivers).  Fall back to the generic Unix
    // implementation if pidfd_open is unavailable (kernel < 5.3).
    #[cfg(target_os = "linux")]
    {
        if pidfd_available() {
            return zombie_reaper_fn_linux_pidfd(rx).await;
        }
    }

    zombie_reaper_fn_unix(rx).await;
}

/// Probe whether `pidfd_open` is supported on this kernel.
#[cfg(target_os = "linux")]
#[inline]
fn pidfd_available() -> bool {
    // Any other error means that the call is there, but failed for another reason.
    crate::op::WaitPidOp::open_pidfd(std::process::id().cast_signed())
        .map_or_else(|error| error.raw_os_error() != Some(libc::ENOSYS), |_| true)
}

/// Convert a raw `waitpid` status into a `std::process::ExitStatus`.
#[cfg(target_os = "linux")]
#[inline]
fn exit_status_from_raw(raw: i32) -> ExitStatus {
    use std::os::unix::process::ExitStatusExt;
    ExitStatus::from_raw(raw)
}

#[cfg(target_os = "linux")]
#[inline]
async fn zombie_reaper_fn_linux_pidfd(rx: async_channel::Receiver<ZombieReaperMessage>) {
    use std::future::poll_fn;

    use crate::op::{Op, WaitPidOp};

    while let Ok(message) = rx.recv().await {
        let Some((child, sender)) = report_if_exited(message) else {
            continue;
        };

        // A task per child lets the reaper go on with the next one.
        crate::spawn(async move {
            let mut op = WaitPidOp::new(child.id());
            let result = poll_fn(|cx| {
                let Some(driver) = crate::executor::current_driver() else {
                    return Poll::Ready(Err(io::Error::other("the runtime is gone")));
                };
                op.poll(cx, &driver)
            })
            .await;

            match result {
                Ok(status) => report(sender, Ok(exit_status_from_raw(status))),
                // There may be no descriptor left for the pidfd.
                Err(_) => wait_on_thread((child, sender)),
            }
        });
    }
}

#[inline]
#[cfg(all(unix, feature = "signal"))]
async fn zombie_reaper_fn_unix(rx: async_channel::Receiver<ZombieReaperMessage>) {
    use futures_util::future::{select, Either};

    use crate::signal::{Signal, SignalKind};

    if let Ok(mut signal) = Signal::new(SignalKind::child()) {
        let mut running = Vec::new();
        loop {
            match select(Box::pin(rx.recv()), Box::pin(signal.recv())).await {
                Either::Left((Ok(message), _)) => running.extend(report_if_exited(message)),
                Either::Right((Ok(()), _)) => {
                    running = running.into_iter().filter_map(report_if_exited).collect();
                }
                Either::Left((Err(_), _)) => return,
                Either::Right((Err(_), _)) => break,
            }
        }
        running.into_iter().for_each(wait_on_thread);
    }
    // No signal tells about the end of a child.
    while let Ok(message) = rx.recv().await {
        wait_on_thread(message);
    }
}

#[inline]
#[cfg(all(unix, not(feature = "signal")))]
async fn zombie_reaper_fn_unix(rx: async_channel::Receiver<ZombieReaperMessage>) {
    while let Ok((mut child, sender)) = rx.recv().await {
        crate::spawn(
            async move { crate::spawn_blocking(move || report(sender, child.wait())).await },
        );
    }
}
