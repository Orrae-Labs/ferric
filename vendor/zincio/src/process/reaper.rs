use std::future::poll_fn;
use std::io;
#[cfg(target_os = "linux")]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::process::ExitStatus;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use futures_util::FutureExt;
#[cfg(target_os = "linux")]
use mio::Interest;
use parking_lot::Mutex;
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
#[cfg(target_os = "linux")]
use crate::{driver::RegistrationMode, fd_inner::InnerRawHandle, op::ReadinessOp};

/// A child that its owner and the reaper use.
///
/// Only the methods of the standard library reap it, each under the lock. They store the status, so
/// that nobody signals the ID of the process after that, which can belong to another one.
pub(super) type SharedChild = Arc<Mutex<std::process::Child>>;

/// Gets the exit status of a child.
type StatusSender = oneshot::Sender<io::Result<ExitStatus>>;
pub(super) type StatusReceiver = oneshot::AsyncReceiver<io::Result<ExitStatus>>;

/// A child that has to be reaped.
///
/// The drop reports the status if the child has exited. Otherwise, a thread looks after the child,
/// for example if the runtime goes before it.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct UnreapedChild {
    child: SharedChild,
    sender: Option<StatusSender>,
}

impl UnreapedChild {
    /// Reaps the child if it has exited.
    fn try_status(&self) -> Option<io::Result<ExitStatus>> {
        self.child.lock().try_wait().transpose()
    }

    fn has_exited(&self) -> bool {
        self.try_status().is_some()
    }
}

impl Drop for UnreapedChild {
    fn drop(&mut self) {
        let status = self.try_status();
        let sender = self.sender.take();
        if let Some(status) = status {
            if let Some(sender) = sender {
                let _nobody_may_wait_any_more = sender.send(status);
            }
        } else {
            let _it_is_kept_without_a_thread = watch(Self {
                child: Arc::clone(&self.child),
                sender,
            });
        }
    }
}

/// Children that a thread looks after, because nothing tells about their end.
struct Watched {
    children: Vec<UnreapedChild>,
    has_thread: bool,
}

static WATCHED: Mutex<Watched> = Mutex::new(Watched {
    children: Vec::new(),
    has_thread: false,
});

impl Watched {
    /// Starts the thread if it is needed, and returns whether one runs or none is needed.
    fn start_thread(&mut self) -> bool {
        if !self.has_thread && !self.children.is_empty() {
            self.has_thread = std::thread::Builder::new().spawn(watch_children).is_ok();
        }
        self.has_thread || self.children.is_empty()
    }
}

/// Looks after a child on a thread, which needs no descriptor. All children share it.
///
/// Returns `false` if the thread cannot start. The child is then kept for the next call.
fn watch(child: UnreapedChild) -> bool {
    let mut watched = WATCHED.lock();
    watched.children.push(child);
    watched.start_thread()
}

/// The task of a runtime that looks after children until the thread can start.
#[derive(Clone, Default)]
struct FallbackTask {
    is_running: Arc<AtomicBool>,
}

impl FallbackTask {
    /// Looks after a child on a thread, or in this task. All children share the task, as it can
    /// hold up the others of the runtime.
    fn watch(&self, child: UnreapedChild) {
        if child.has_exited() || watch(child) || self.is_running.swap(true, Ordering::Relaxed) {
            return;
        }
        let is_running = Arc::clone(&self.is_running);
        crate::spawn_detached(async move {
            loop {
                pause_task().await;
                check_watched();
                if WATCHED.lock().start_thread() {
                    is_running.store(false, Ordering::Relaxed);
                    return;
                }
            }
        });
    }
}

/// Lets other tasks run for a while.
///
/// A runtime without a timer sleeps for a moment itself, so that the task does not keep it busy.
#[cfg_attr(
    feature = "time",
    expect(
        clippy::future_not_send,
        reason = "the runtime polls each future on the thread that spawned it, so it never moves between threads"
    )
)]
async fn pause_task() {
    const PAUSE: Duration = Duration::from_millis(10);
    #[cfg(feature = "time")]
    if crate::executor::current_timer().is_some() {
        return crate::time::sleep(PAUSE).await;
    }
    let mut has_slept = false;
    poll_fn(|cx| {
        if has_slept {
            return Poll::Ready(());
        }
        std::thread::sleep(PAUSE);
        has_slept = true;
        cx.waker().wake_by_ref();
        Poll::Pending
    })
    .await;
}

/// Reaps the children that have exited.
fn check_watched() {
    let exited: Vec<_> = WATCHED
        .lock()
        .children
        .extract_if(.., |watched| {
            // An owner without a runtime keeps the lock until the child exits.
            let child = watched.child.try_lock();
            child.is_some_and(|mut child| !matches!(child.try_wait(), Ok(None)))
        })
        .collect();
    // The report can run any code, so this holds no lock any more.
    drop(exited);
}

fn watch_children() {
    const SHORTEST_PAUSE: Duration = Duration::from_millis(1);
    const LONGEST_PAUSE: Duration = Duration::from_millis(50);
    let mut pause = SHORTEST_PAUSE;
    loop {
        check_watched();
        let is_needed = {
            let mut watched = WATCHED.lock();
            watched.has_thread = !watched.children.is_empty();
            watched.has_thread
        };
        if !is_needed {
            return;
        }
        std::thread::sleep(pause);
        pause = (pause * 2).min(LONGEST_PAUSE);
    }
}

/// Waits on a child process asynchronously using a zombie reaper.
///
/// `requested` is what the reaper answers to. It stays there if this future is dropped, and the next
/// wait goes on with it.
#[inline]
#[expect(
    clippy::future_not_send,
    reason = "the runtime polls each future on the thread that spawned it, so it never moves between threads"
)]
pub(super) async fn zombie_wait(
    child: &SharedChild,
    requested: &mut Option<StatusReceiver>,
) -> io::Result<ExitStatus> {
    loop {
        let status = child.lock().try_wait()?;
        if let Some(status) = status {
            return Ok(status);
        }
        let receiver = if let Some(receiver) = requested {
            receiver
        } else {
            let Some(reaper_send) = current_zombie_reaper().await else {
                return child.lock().wait();
            };
            let (sender, receiver) = oneshot::async_channel();
            reaper_send
                .try_send(UnreapedChild {
                    child: Arc::clone(child),
                    sender: Some(sender),
                })
                .map_err(|_| io::Error::other("the runtime is shutting down"))?;
            requested.insert(receiver)
        };
        let answer = receiver.await;
        *requested = None;
        // There is no answer if the runtime of an earlier wait is gone.
        if let Ok(result) = answer {
            return result;
        }
    }
}

/// Reaps a child process on drop, waiting asynchronously if possible.
#[inline]
pub(super) fn zombie_reap_on_drop(child: SharedChild) {
    let child = UnreapedChild {
        child,
        sender: None,
    };
    if child.has_exited() {
        return;
    }
    if let Poll::Ready(Some(reaper_send)) =
        Box::pin(current_zombie_reaper()).poll_unpin(&mut Context::from_waker(Waker::noop()))
    {
        let _a_thread_watches_a_refused_child = reaper_send.try_send(child);
    }
}

#[inline]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) async fn start_zombie_reaper() -> async_channel::Sender<UnreapedChild> {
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
    #[expect(dead_code, reason = "this keeps the handle of the process open")]
    child: SharedChild,
    wait_handle: HANDLE,
    /// From `Box::into_raw`.
    context: *mut ExitSender,
}

#[cfg(windows)]
impl RegisteredWait {
    /// Sends to `exited` once the child has exited. Returns `None` if the system refuses.
    fn new(child: &SharedChild, exited: oneshot::Sender<()>) -> Option<Self> {
        let mut wait_handle: HANDLE = std::ptr::null_mut();
        let process = child.lock().as_raw_handle();
        let context = Box::into_raw(Box::new(Some(exited)));
        // SAFETY: the process handle and the context stay valid until `drop` has unregistered the
        // wait. The system stores the wait handle before the call returns.
        #[expect(unsafe_code, reason = "Win32 FFI call; no safe wrapper exists")]
        let is_registered = unsafe {
            RegisterWaitForSingleObject(
                &raw mut wait_handle,
                process,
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
            return None;
        }
        Some(Self {
            child: Arc::clone(child),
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
async fn zombie_reaper_fn(rx: async_channel::Receiver<UnreapedChild>) {
    let fallback = FallbackTask::default();
    while let Ok(child) = rx.recv().await {
        if child.has_exited() {
            continue;
        }

        let (exited, has_exited) = oneshot::async_channel();
        let Some(wait) = RegisteredWait::new(&child.child, exited) else {
            fallback.watch(child);
            continue;
        };
        let fallback = fallback.clone();
        // A task per child lets the reaper go on with the next one.
        crate::spawn(async move {
            let _the_callback_always_sends = has_exited.await;
            drop(wait);
            fallback.watch(child);
        });
    }
}

#[inline]
#[cfg(unix)]
async fn zombie_reaper_fn(rx: async_channel::Receiver<UnreapedChild>) {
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
    open_pidfd(std::process::id())
        .map_or_else(|error| error.raw_os_error() != Some(libc::ENOSYS), |_| true)
}

/// Opens a pidfd, which is close-on-exec, with the `pidfd_open` syscall (Linux 5.3+).
#[cfg(target_os = "linux")]
#[expect(
    unsafe_code,
    reason = "each call goes to the system, with raw descriptors and pointers"
)]
fn open_pidfd(id: u32) -> io::Result<OwnedFd> {
    // SAFETY: `pidfd_open` takes a process ID and flags, and no pointer.
    let result =
        unsafe { libc::syscall(libc::SYS_pidfd_open, id.cast_signed(), 0 as libc::c_uint) };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    let descriptor = RawFd::try_from(result).map_err(io::Error::other)?;
    // SAFETY: the kernel has just opened this descriptor for the caller, and nothing else
    // knows it.
    Ok(unsafe { OwnedFd::from_raw_fd(descriptor) })
}

/// Waits until the child has exited, and reaps it.
#[cfg(target_os = "linux")]
#[expect(
    clippy::future_not_send,
    reason = "the runtime polls each future on the thread that spawned it, so it never moves between threads"
)]
async fn wait_with_pidfd(child: &SharedChild) -> io::Result<()> {
    let pidfd = {
        // The owner of the child cannot reap it meanwhile, so the ID is still that of the child.
        let mut child = child.lock();
        if child.try_wait()?.is_some() {
            return Ok(());
        }
        open_pidfd(child.id())?
    };
    // A pidfd can only be polled, also with io_uring.
    let handle = InnerRawHandle::new_with_mode(
        pidfd.as_raw_fd(),
        Interest::READABLE,
        RegistrationMode::Poll,
    )?;
    poll_fn(|cx| {
        // The task registers for the exit before it looks for it, so an exit in between still
        // wakes it.
        let polled = handle.poll_op(cx, &mut ReadinessOp::new_readable(&handle));
        if let Poll::Ready(Err(error)) = polled {
            return Poll::Ready(Err(error));
        }
        let exited = child.lock().try_wait().transpose();
        exited.map_or(Poll::Pending, |result| Poll::Ready(result.map(drop)))
    })
    .await
}

#[cfg(target_os = "linux")]
#[inline]
async fn zombie_reaper_fn_linux_pidfd(rx: async_channel::Receiver<UnreapedChild>) {
    let fallback = FallbackTask::default();
    while let Ok(child) = rx.recv().await {
        let fallback = fallback.clone();
        // A task per child lets the reaper go on with the next one.
        crate::spawn(async move {
            let _the_child_is_watched_after_a_failure = wait_with_pidfd(&child.child).await;
            // There may be no descriptor left for the pidfd.
            fallback.watch(child);
        });
    }
}

#[inline]
#[cfg(all(unix, feature = "signal"))]
async fn zombie_reaper_fn_unix(rx: async_channel::Receiver<UnreapedChild>) {
    use futures_util::future::{select, Either};

    use crate::signal::{Signal, SignalKind};

    let fallback = FallbackTask::default();
    if let Ok(mut signal) = Signal::new(SignalKind::child()) {
        let mut running = Vec::new();
        loop {
            match select(Box::pin(rx.recv()), Box::pin(signal.recv())).await {
                Either::Left((Ok(child), _)) => {
                    if !child.has_exited() {
                        running.push(child);
                    }
                }
                Either::Right((Ok(()), _)) => running.retain(|child| !child.has_exited()),
                Either::Left((Err(_), _)) => return,
                Either::Right((Err(_), _)) => break,
            }
        }
        for child in running {
            fallback.watch(child);
        }
    }
    // No signal tells about the end of a child.
    while let Ok(child) = rx.recv().await {
        fallback.watch(child);
    }
}

#[inline]
#[cfg(all(unix, not(feature = "signal")))]
async fn zombie_reaper_fn_unix(rx: async_channel::Receiver<UnreapedChild>) {
    let fallback = FallbackTask::default();
    while let Ok(child) = rx.recv().await {
        fallback.watch(child);
    }
}
