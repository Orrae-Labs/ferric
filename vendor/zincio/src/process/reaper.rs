use std::io;
use std::process::ExitStatus;
use std::task::{Context, Poll, Waker};

use futures_util::FutureExt;
#[cfg(windows)]
use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;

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
#[cfg(any(target_os = "linux", all(unix, feature = "signal")))]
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
        std::thread::spawn(move || {
            let _nobody_wants_the_status = child.wait();
        });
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

#[cfg(windows)]
struct WaitContext {
    child: std::process::Child,
    sender: Option<StatusSender>,
    wait_handle: windows_sys::Win32::Foundation::HANDLE,
}

// SAFETY: `wait_handle` is the only field that is not `Send`, and nothing reads it: Windows only
// needs a place for it.
#[cfg(windows)]
#[expect(
    unsafe_code,
    reason = "a raw handle is not `Send`, but any thread may use it"
)]
unsafe impl Send for WaitContext {}

/// # Safety
///
/// `ctx` must come from `Box::into_raw` of a box with a [`WaitContext`], which this call takes.
#[cfg(windows)]
#[expect(
    unsafe_code,
    reason = "the system calls this function with a raw pointer"
)]
unsafe extern "system" fn wait_callback(ctx: *mut std::ffi::c_void, _timed_out: bool) {
    let WaitContext {
        mut child, sender, ..
    } = *Box::from_raw(ctx.cast::<WaitContext>());
    report(sender, child.wait());
}

#[inline]
#[cfg(windows)]
async fn zombie_reaper_fn(rx: async_channel::Receiver<ZombieReaperMessage>) {
    use windows_sys::Win32::System::Threading::{
        RegisterWaitForSingleObject, INFINITE, WT_EXECUTEONLYONCE,
    };

    while let Ok(message) = rx.recv().await {
        let Some((child, sender)) = report_if_exited(message) else {
            continue;
        };

        let process_handle = child.as_raw_handle();
        let ctx_ptr = Box::into_raw(Box::new(WaitContext {
            child,
            sender,
            wait_handle: INVALID_HANDLE_VALUE,
        }));

        // FIXME: the callback frees the context, also while this call may still have to store the
        // handle in it. Nothing passes the handle to `UnregisterWait` either, which Windows asks
        // for even with `WT_EXECUTEONLYONCE`.
        // SAFETY: the context has the process handle, which stays open until the callback has
        // waited for the process, and it goes to the callback, which runs once.
        #[expect(unsafe_code, reason = "Win32 FFI call; no safe wrapper exists")]
        let ok = unsafe {
            RegisterWaitForSingleObject(
                &raw mut (*ctx_ptr).wait_handle,
                process_handle,
                Some(wait_callback),
                ctx_ptr.cast::<std::ffi::c_void>(),
                INFINITE,
                WT_EXECUTEONLYONCE,
            )
        };

        if ok == 0 {
            // SAFETY: the callback is not registered, so the context is still that of this function.
            #[expect(
                unsafe_code,
                reason = "the context was given away as a raw pointer, and has to be freed"
            )]
            let mut ctx = unsafe { Box::from_raw(ctx_ptr) };
            std::thread::spawn(move || report(ctx.sender.take(), ctx.child.wait()));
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
