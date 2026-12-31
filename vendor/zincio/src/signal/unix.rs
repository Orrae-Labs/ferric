//! Unix signal handling implementation for `zincio`.
//!
//! This module provides async signal handling for Unix systems using a
//! dedicated dispatch thread and pipe-based communication.
//!
//! # Implementation details
//! - A background thread reads from a pipe connected to signal handlers.
//! - Signal handlers write the signal number to the pipe.
//! - The dispatch thread wakes registered wakers for received signals.
//! - Multiple listeners for the same signal share the same handler.

use std::collections::hash_map::Entry;
use std::future::Future;
use std::io::{self, PipeReader, PipeWriter, Read};
use std::os::fd::{AsFd, IntoRawFd, RawFd};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use futures_util::future::poll_fn;
use once_cell::sync::OnceCell;
use parking_lot::Mutex;
use rustc_hash::FxHashMap;

use crate::sys::{set_nonblocking, syscall_result};

/// Unix signal kind wrapper.
///
/// Represents a Unix signal number. Common signal kinds are provided as
/// convenience methods:
/// - `SignalKind::interrupt()` - SIGINT (Ctrl-C)
/// - `SignalKind::terminate()` - SIGTERM
/// - `SignalKind::hangup()` - SIGHUP
/// - `SignalKind::quit()` - SIGQUIT
/// - `SignalKind::user_defined1()` - SIGUSR1
/// - `SignalKind::user_defined2()` - SIGUSR2
/// - `SignalKind::child()` - SIGCHLD
/// - `SignalKind::alarm()` - SIGALRM
/// - `SignalKind::pipe()` - SIGPIPE
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct SignalKind(libc::c_int);

impl SignalKind {
    /// Create a new `SignalKind` from a raw signal number.
    #[inline]
    #[must_use]
    pub const fn new(raw: libc::c_int) -> Self {
        Self(raw)
    }

    /// Return the raw signal number.
    #[inline]
    #[must_use]
    pub const fn as_raw(self) -> libc::c_int {
        self.0
    }

    /// SIGINT - interrupt signal (Ctrl-C).
    #[inline]
    #[must_use]
    pub const fn interrupt() -> Self {
        Self(libc::SIGINT)
    }

    /// SIGTERM - termination signal.
    #[inline]
    #[must_use]
    pub const fn terminate() -> Self {
        Self(libc::SIGTERM)
    }

    /// SIGHUP - hangup signal.
    #[inline]
    #[must_use]
    pub const fn hangup() -> Self {
        Self(libc::SIGHUP)
    }

    /// SIGQUIT - quit signal.
    #[inline]
    #[must_use]
    pub const fn quit() -> Self {
        Self(libc::SIGQUIT)
    }

    /// SIGUSR1 - user-defined signal 1.
    #[inline]
    #[must_use]
    pub const fn user_defined1() -> Self {
        Self(libc::SIGUSR1)
    }

    /// SIGUSR2 - user-defined signal 2.
    #[inline]
    #[must_use]
    pub const fn user_defined2() -> Self {
        Self(libc::SIGUSR2)
    }

    /// SIGCHLD - child process terminated or stopped.
    #[inline]
    #[must_use]
    pub const fn child() -> Self {
        Self(libc::SIGCHLD)
    }

    /// SIGALRM - alarm clock signal.
    #[inline]
    #[must_use]
    pub const fn alarm() -> Self {
        Self(libc::SIGALRM)
    }

    /// SIGPIPE - write to pipe with no readers.
    #[inline]
    #[must_use]
    pub const fn pipe() -> Self {
        Self(libc::SIGPIPE)
    }
}

impl From<SignalKind> for libc::c_int {
    #[inline]
    fn from(kind: SignalKind) -> Self {
        kind.0
    }
}

struct SignalState {
    counter: AtomicUsize,
    /// Whether the dispatch thread has ended, so that no signal arrives any more.
    is_ended: AtomicBool,
    wakers: Mutex<Vec<Waker>>,
}

struct RegisteredSignal {
    state: Arc<SignalState>,
    refs: usize,
    prev_action: libc::sigaction,
}

struct Registry {
    /// `None` once the dispatch thread has ended.
    signals: Mutex<Option<FxHashMap<libc::c_int, RegisteredSignal>>>,
}

static REGISTRY: OnceCell<Arc<Registry>> = OnceCell::new();
static SIGNAL_WRITE_FD: AtomicI32 = AtomicI32::new(-1);

/// Async signal listener for a specific Unix signal.
///
/// This type listens for occurrences of a specific signal. Multiple `Signal`
/// instances can be created for the same signal kind; all will be woken when
/// the signal is received.
///
/// # Examples
/// ```ignore
/// let mut sig = Signal::new(SignalKind::terminate())?;
/// sig.recv().await?;  // Wait for SIGTERM
/// ```
pub struct Signal {
    kind: SignalKind,
    state: Arc<SignalState>,
    last_seen: usize,
}

impl Signal {
    /// Register for a Unix signal.
    ///
    /// Creates a new signal listener for the given signal kind. If this is the
    /// first listener for this signal, the signal handler will be installed.
    ///
    /// # Errors
    ///
    /// Returns an error if the signal handler cannot be installed or the signal
    /// listener cannot be registered.
    pub fn new(kind: SignalKind) -> io::Result<Self> {
        let state = register_signal(kind)?;
        let last_seen = state.counter.load(Ordering::Acquire);
        Ok(Self {
            kind,
            state,
            last_seen,
        })
    }

    /// Returns the signal kind being listened to.
    #[inline]
    #[must_use]
    pub const fn kind(&self) -> SignalKind {
        self.kind
    }

    /// Wait for the next occurrence of the signal.
    ///
    /// This method returns a future that resolves when the signal is received.
    /// Multiple listeners for the same signal will all be woken on each signal.
    ///
    /// # Errors
    ///
    /// Returns an error if the underlying signal listener cannot be polled.
    pub async fn recv(&mut self) -> io::Result<()> {
        poll_fn(|cx| self.poll_recv(cx)).await
    }

    fn poll_recv(&mut self, cx: &Context<'_>) -> Poll<io::Result<()>> {
        if self.take_received() {
            return Poll::Ready(Ok(()));
        }
        register_waker(&self.state, cx.waker());
        // The signal can have arrived before the waker was there to be woken.
        if self.take_received() {
            return Poll::Ready(Ok(()));
        }
        if self.state.is_ended.load(Ordering::Acquire) {
            return Poll::Ready(Err(dispatch_ended()));
        }
        Poll::Pending
    }

    /// Returns whether the signal has arrived since the last time.
    #[inline]
    fn take_received(&mut self) -> bool {
        let current = self.state.counter.load(Ordering::Acquire);
        std::mem::replace(&mut self.last_seen, current) != current
    }
}

impl Drop for Signal {
    fn drop(&mut self) {
        unregister_signal(self.kind);
    }
}

/// Convenience builder for Unix signals.
///
/// This is a wrapper around `Signal::new()` that provides a more ergonomic API.
///
/// # Errors
///
/// Returns an error if the signal handler cannot be installed or the signal
/// listener cannot be registered.
#[inline]
pub fn signal(kind: SignalKind) -> io::Result<Signal> {
    Signal::new(kind)
}

/// Cross-platform Ctrl-C future (Unix implementation uses SIGINT).
///
/// This type provides a future that resolves when Ctrl-C (SIGINT) is received.
/// On Unix, this is implemented as a `Signal` for `SignalKind::interrupt()`.
pub struct CtrlC {
    signal: Signal,
}

impl CtrlC {
    /// Create a new Ctrl-C listener.
    ///
    /// # Errors
    ///
    /// Returns an error if the `SIGINT` signal handler cannot be installed or
    /// the signal listener cannot be registered.
    pub fn new() -> io::Result<Self> {
        Ok(Self {
            signal: Signal::new(SignalKind::interrupt())?,
        })
    }
}

impl Future for CtrlC {
    type Output = io::Result<()>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        this.signal.poll_recv(cx)
    }
}

/// Cross-platform Ctrl-C support.
///
/// Returns a future that resolves when Ctrl-C is received.
///
/// # Errors
///
/// Returns an error if the `SIGINT` signal handler cannot be installed or
/// the signal listener cannot be registered.
#[inline]
pub fn ctrl_c() -> io::Result<CtrlC> {
    CtrlC::new()
}

fn register_waker(state: &SignalState, waker: &Waker) {
    let mut wakers = state.wakers.lock();
    if let Some(existing) = wakers.iter_mut().find(|existing| existing.will_wake(waker)) {
        existing.clone_from(waker);
    } else {
        wakers.push(waker.clone());
    }
}

#[expect(
    clippy::significant_drop_tightening,
    reason = "a second listener has to wait until the handler is installed and in the map"
)]
fn register_signal(kind: SignalKind) -> io::Result<Arc<SignalState>> {
    let registry = registry()?;
    let mut registered = registry.signals.lock();
    let signals = registered.as_mut().ok_or_else(dispatch_ended)?;
    if let Some(entry) = signals.get_mut(&kind.0) {
        entry.refs += 1;
        return Ok(entry.state.clone());
    }

    let prev_action = install_handler(kind.0)?;
    let state = Arc::new(SignalState {
        counter: AtomicUsize::new(0),
        is_ended: AtomicBool::new(false),
        wakers: Mutex::new(Vec::new()),
    });

    signals.insert(
        kind.0,
        RegisteredSignal {
            state: state.clone(),
            refs: 1,
            prev_action,
        },
    );

    Ok(state)
}

#[expect(
    clippy::significant_drop_tightening,
    reason = "a new listener has to wait until the action of before is back, which its own handler replaces"
)]
fn unregister_signal(kind: SignalKind) {
    let Ok(registry) = registry() else {
        return;
    };

    let mut registered = registry.signals.lock();
    let Some(signals) = registered.as_mut() else {
        return;
    };
    let Entry::Occupied(mut entry) = signals.entry(kind.0) else {
        return;
    };
    if entry.get().refs > 1 {
        entry.get_mut().refs -= 1;
        return;
    }
    let prev_action = entry.remove().prev_action;

    #[expect(
        unsafe_code,
        reason = "only the caller knows that the action came from the system"
    )]
    // SAFETY: `install_handler` got the action from the system for this signal.
    let _a_listener_cannot_fail_to_drop = unsafe { restore_handler(kind.0, &prev_action) };
}

fn registry() -> io::Result<&'static Arc<Registry>> {
    REGISTRY.get_or_try_init(init_registry)
}

fn init_registry() -> io::Result<Arc<Registry>> {
    let (reader, writer) = create_pipe()?;
    let registry = Arc::new(Registry {
        signals: Mutex::new(Some(FxHashMap::default())),
    });

    start_dispatch_thread(reader, Arc::clone(&registry))?;
    // The handler, which is installed after this, uses the descriptor for the rest of the process.
    SIGNAL_WRITE_FD.store(writer.into_raw_fd(), Ordering::Release);
    Ok(registry)
}

fn dispatch_ended() -> io::Error {
    io::Error::other("the thread that passes signals on has ended")
}

fn start_dispatch_thread(mut reader: PipeReader, registry: Arc<Registry>) -> io::Result<()> {
    std::thread::Builder::new()
        .name("zincio-signal-dispatch".to_string())
        .spawn(move || {
            dispatch_loop(&mut reader, &registry);
            end_dispatch(&registry);
        })
        .map_err(io::Error::other)?;
    Ok(())
}

/// Passes signals on until the pipe fails.
fn dispatch_loop(reader: &mut impl Read, registry: &Registry) {
    let mut buf = [0u8; 128];
    let mut pending = Vec::with_capacity(4);
    loop {
        let count = match reader.read(&mut buf) {
            Ok(0) => return,
            Ok(count) => count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return,
        };
        for byte in buf.iter().take(count) {
            pending.push(*byte);
            if let Ok(signum) = pending.as_slice().try_into() {
                pending.clear();
                dispatch_signal(registry, libc::c_int::from_ne_bytes(signum));
            }
        }
    }
}

/// Gives the signals back to the actions of before, and tells the listeners.
fn end_dispatch(registry: &Registry) {
    let mut registered = registry.signals.lock();
    let signals = registered.take().unwrap_or_default();
    for (signum, signal) in &signals {
        #[expect(
            unsafe_code,
            reason = "only the caller knows that the action came from the system"
        )]
        // SAFETY: `install_handler` got the action from the system for this signal.
        let _there_is_nobody_to_tell = unsafe { restore_handler(*signum, &signal.prev_action) };
    }
    drop(registered);

    for signal in signals.into_values() {
        signal.state.is_ended.store(true, Ordering::Release);
        wake_all(&signal.state);
    }
}

fn wake_all(state: &SignalState) {
    let wakers = std::mem::take(&mut *state.wakers.lock());
    for waker in wakers {
        waker.wake();
    }
}

fn dispatch_signal(registry: &Registry, signum: libc::c_int) {
    let state = {
        let signals = registry.signals.lock();
        signals
            .as_ref()
            .and_then(|signals| signals.get(&signum))
            .map(|entry| entry.state.clone())
    };

    if let Some(state) = state {
        state.counter.fetch_add(1, Ordering::Release);
        wake_all(&state);
    }
}

extern "C" fn signal_handler(signum: libc::c_int) {
    let fd = SIGNAL_WRITE_FD.load(Ordering::Relaxed);
    if fd >= 0 {
        send_signal(fd, signum);
    }
}

/// Tells the dispatch thread about the signal.
///
/// The interrupted code can be between a system call and its look at `errno`, so this leaves
/// `errno` as it was.
fn send_signal(fd: RawFd, signum: libc::c_int) {
    let interrupted = errno::errno();
    let bytes = signum.to_ne_bytes();
    #[expect(
        unsafe_code,
        reason = "system call through libc, which has no safe wrapper"
    )]
    // SAFETY: `write` may be called in a signal handler, and `bytes` outlives the call.
    let _a_full_pipe_already_wakes_the_thread =
        unsafe { libc::write(fd, bytes.as_ptr().cast::<libc::c_void>(), bytes.len()) };
    errno::set_errno(interrupted);
}

#[expect(
    unsafe_code,
    reason = "each call goes to the system, with raw descriptors and pointers"
)]
fn install_handler(signum: libc::c_int) -> io::Result<libc::sigaction> {
    // SAFETY: `sigaction` has only numbers, a signal set and an optional function, which can all
    // be zero.
    let (mut action, mut prev): (libc::sigaction, libc::sigaction) = unsafe { std::mem::zeroed() };
    action.sa_sigaction = signal_handler as extern "C" fn(libc::c_int) as usize;
    action.sa_flags = libc::SA_RESTART;
    // SAFETY: `sa_mask` is a signal set of this function.
    unsafe { libc::sigemptyset(&raw mut action.sa_mask) };

    // SAFETY: both actions outlive the call, and the handler only does what is allowed in a
    // signal handler.
    syscall_result(unsafe { libc::sigaction(signum, &raw const action, &raw mut prev) })?;
    Ok(prev)
}

/// # Safety
///
/// `prev` must be an action that the system returned for this signal.
#[expect(unsafe_code, reason = "the action must come from the system")]
unsafe fn restore_handler(signum: libc::c_int, prev: &libc::sigaction) -> io::Result<()> {
    // SAFETY: the caller promises that `prev` is an action of the system for this signal. The
    // system does not write to a null pointer.
    syscall_result(unsafe { libc::sigaction(signum, prev, std::ptr::null_mut()) }).map(drop)
}

/// Opens the pipe between the signal handler and the dispatch thread. The handler interrupts any
/// code of the process, so its end must not block.
fn create_pipe() -> io::Result<(PipeReader, PipeWriter)> {
    let (read, write) = io::pipe()?;
    set_nonblocking(write.as_fd(), true)?;
    Ok((read, write))
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsRawFd;

    use super::*;
    use crate::driver::AnyDriver;
    use std::time::Duration;

    #[cfg(feature = "time")]
    #[expect(
        clippy::future_not_send,
        reason = "the runtime polls each future on the thread that spawned it, so it never moves between threads"
    )]
    async fn await_signal_with_timeout(
        fut: impl Future<Output = io::Result<()>>,
    ) -> io::Result<()> {
        crate::time::timeout(Duration::from_secs(1), fut)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "signal timeout"))?
    }

    #[cfg(not(feature = "time"))]
    async fn await_signal_with_timeout(
        fut: impl Future<Output = io::Result<()>>,
    ) -> io::Result<()> {
        fut.await
    }

    #[expect(
        unsafe_code,
        reason = "system call through libc, which has no safe wrapper"
    )]
    fn spawn_signal_after_delay(signum: libc::c_int) {
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(10));
            let process = libc::pid_t::try_from(std::process::id()).unwrap();
            // SAFETY: the test has a handler for the signal, which goes to this process alone.
            assert_eq!(unsafe { libc::kill(process, signum) }, 0);
        });
    }

    // Requirement: a signal that arrives while a task begins to wait for it is not missed.
    #[test]
    fn a_signal_during_the_registration_is_seen() {
        use std::task::{RawWaker, RawWakerVTable};

        fn clone(counter: *const ()) -> RawWaker {
            #[expect(
                unsafe_code,
                reason = "the test has to act inside of the clone of a waker"
            )]
            // SAFETY: `counter` is the one of `state` below, which outlives the waker.
            let counter = unsafe { &*counter.cast::<AtomicUsize>() };
            counter.fetch_add(1, Ordering::AcqRel);
            RawWaker::new(std::ptr::from_ref(counter).cast(), &ARRIVES_ON_CLONE)
        }
        fn ignore(_counter: *const ()) {}
        static ARRIVES_ON_CLONE: RawWakerVTable =
            RawWakerVTable::new(clone, ignore, ignore, ignore);

        let state = Arc::new(SignalState {
            counter: AtomicUsize::new(0),
            is_ended: AtomicBool::new(false),
            wakers: Mutex::new(Vec::new()),
        });
        // Dropping it would unregister a signal that was never registered.
        let mut signal = std::mem::ManuallyDrop::new(Signal {
            kind: SignalKind::user_defined2(),
            state: Arc::clone(&state),
            last_seen: 0,
        });
        #[expect(
            unsafe_code,
            reason = "the test has to act inside of the clone of a waker"
        )]
        // SAFETY: the functions of the table uphold what `RawWakerVTable` asks for, since the
        // data is a shared reference to an atomic.
        let waker =
            unsafe { Waker::new(std::ptr::from_ref(&state.counter).cast(), &ARRIVES_ON_CLONE) };
        let polled = signal.poll_recv(&Context::from_waker(&waker));
        assert!(matches!(polled, Poll::Ready(Ok(()))));
        state.wakers.lock().clear();
    }

    // Requirement: the code that a signal interrupts still sees the error of its last call.
    #[cfg_attr(miri, ignore)]
    #[test]
    fn the_handler_keeps_errno() {
        let unwritable = std::fs::File::open("/dev/null").unwrap();
        errno::set_errno(errno::Errno(libc::ENOENT));
        send_signal(unwritable.as_raw_fd(), libc::SIGWINCH);
        assert_eq!(errno::errno().0, libc::ENOENT);
    }

    /// Whether the handler of this module is installed for the signal.
    fn is_handled(signum: libc::c_int) -> bool {
        #[expect(
            unsafe_code,
            reason = "system call through libc, which has no safe wrapper"
        )]
        // SAFETY: as in `install_handler`.
        let mut current: libc::sigaction = unsafe { std::mem::zeroed() };
        #[expect(
            unsafe_code,
            reason = "system call through libc, which has no safe wrapper"
        )]
        // SAFETY: without a new action, the call only writes the current one to `current`.
        let result = unsafe { libc::sigaction(signum, std::ptr::null(), &raw mut current) };
        assert_eq!(result, 0);
        current.sa_sigaction == signal_handler as extern "C" fn(libc::c_int) as usize
    }

    // Requirement: a listener gets its signal, also if it is created while the last one before
    // it is dropped. The default action comes back after the last one.
    #[cfg_attr(miri, ignore)]
    #[test]
    fn a_listener_keeps_its_handler_while_another_is_dropped() {
        const KIND: SignalKind = SignalKind::new(libc::SIGWINCH);
        let threads: Vec<_> = (0..2)
            .map(|_| {
                std::thread::spawn(|| {
                    for _ in 0..20_000 {
                        let _listener = Signal::new(KIND).unwrap();
                        assert!(is_handled(KIND.as_raw()));
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
        assert!(!is_handled(KIND.as_raw()));
    }

    /// Lets the calls to `read` end as listed, and fails after that.
    struct FailingReader<'a>(std::slice::Iter<'a, io::ErrorKind>);

    impl Read for FailingReader<'_> {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Err((*self.0.next().expect("the reads should have ended")).into())
        }
    }

    // Requirement: once signals cannot arrive any more, the thread ends, a waiting listener gets
    // an error instead of waiting for ever, and the signal has the action of before.
    #[cfg_attr(miri, ignore)]
    #[test]
    fn a_broken_pipe_ends_the_listeners() {
        const SIGNUM: libc::c_int = libc::SIGURG;
        let state = Arc::new(SignalState {
            counter: AtomicUsize::new(0),
            is_ended: AtomicBool::new(false),
            wakers: Mutex::new(Vec::new()),
        });
        let registry = Registry {
            signals: Mutex::new(Some(FxHashMap::from_iter([(
                SIGNUM,
                RegisteredSignal {
                    state: Arc::clone(&state),
                    refs: 1,
                    prev_action: install_handler(SIGNUM).unwrap(),
                },
            )]))),
        };
        // Dropping it would unregister a signal from the registry of the process.
        let mut signal = std::mem::ManuallyDrop::new(Signal {
            kind: SignalKind::new(SIGNUM),
            state,
            last_seen: 0,
        });
        let context = Context::from_waker(Waker::noop());
        assert!(signal.poll_recv(&context).is_pending());

        let results = [io::ErrorKind::Interrupted, io::ErrorKind::Other];
        dispatch_loop(&mut FailingReader(results.iter()), &registry);
        dispatch_loop(&mut io::empty(), &registry);
        end_dispatch(&registry);

        assert!(!is_handled(SIGNUM));
        assert!(matches!(signal.poll_recv(&context), Poll::Ready(Err(_))));
        assert!(registry.signals.lock().is_none());
    }

    #[cfg_attr(miri, ignore)]
    #[test]
    fn signal_recv_unblocks() {
        let rt = crate::executor::Runtime::new(AnyDriver::new_mock());
        let result = rt.block_on(async {
            let mut sig = signal(SignalKind::user_defined1())?;
            spawn_signal_after_delay(SignalKind::user_defined1().as_raw());
            await_signal_with_timeout(sig.recv()).await
        });
        assert!(result.is_ok());
    }

    #[cfg_attr(miri, ignore)]
    #[test]
    fn ctrl_c_unblocks_on_sigint() {
        let rt = crate::executor::Runtime::new(AnyDriver::new_mock());
        let result = rt.block_on(async {
            let ctrlc = ctrl_c()?;

            spawn_signal_after_delay(SignalKind::interrupt().as_raw());
            await_signal_with_timeout(ctrlc).await
        });
        assert!(result.is_ok());
    }
}
