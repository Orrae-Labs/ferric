#[cfg(windows)]
mod iocp;
#[cfg(unix)]
mod mio;
mod mock;
#[cfg(target_os = "linux")]
mod uring;

use std::any::Any;
use std::task::{Poll, Waker};
use std::{io, time::Duration};

use ::mio::{Interest, Token};

#[cfg(windows)]
use crate::driver::iocp::{IocpDriver, IocpInterruptor};
#[cfg(unix)]
use crate::driver::mio::{MioDriver, MioInterruptor};
use crate::driver::mock::MockInterruptor;
#[cfg(target_os = "linux")]
use crate::driver::uring::{UringDriver, UringInterruptor};
use crate::op::Op;
use crate::{driver::mock::MockDriver, fd_inner::InnerRawHandle};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum RegistrationMode {
    Poll,
    Completion,
}

/// The number of bytes of a completed operation, or the negated code of its error.
#[cfg(not(windows))]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) type CompletionCode = i32;
/// The number of bytes of a completed operation, or the negated code of its error.
///
/// Windows transfers up to `u32::MAX` bytes at once.
#[cfg(windows)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) type CompletionCode = i64;

/// What to do with the result of an operation that was dropped before its result was taken.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum LateResult {
    /// The result says only how the operation ended.
    Nothing,
    /// The result is a descriptor that nobody knows yet. It is closed.
    #[cfg(all(target_os = "linux", feature = "fs"))]
    Descriptor,
    /// The result is a connection for a listener. It is closed if the listener is gone.
    #[cfg(target_os = "linux")]
    Accepted(std::rc::Weak<crate::op::LateAccepts>),
}

#[cfg(target_os = "linux")]
impl LateResult {
    /// Takes care of `result`, the late result of the operation that this was given for.
    fn settle(self, result: i32) {
        use std::os::fd::{FromRawFd, OwnedFd};

        let listener = match self {
            Self::Nothing => return,
            #[cfg(feature = "fs")]
            Self::Descriptor => None,
            Self::Accepted(listener) => listener.upgrade(),
        };
        if result < 0 {
            return;
        }
        // SAFETY: the operating system has opened this descriptor for the operation, which is
        // gone. The driver settles each result once, so nobody else has it.
        #[expect(
            unsafe_code,
            reason = "the system returns a bare descriptor, and only the caller knows that it owns it"
        )]
        let descriptor = unsafe { OwnedFd::from_raw_fd(result) };
        if let Some(listener) = listener {
            listener.push(descriptor);
        }
    }
}

/// Makes `current` wake the same task as `waker`, and returns the waker that this replaces.
///
/// To drop a waker can run any code, so the caller drops it once nothing is borrowed.
#[cfg(target_os = "linux")]
#[inline]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn replace_waker(current: &mut Waker, waker: &Waker) -> Option<Waker> {
    (!current.will_wake(waker)).then(|| std::mem::replace(current, waker.clone()))
}

#[inline]
fn unsupported_completion_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "driver does not support completion-based I/O submission",
    )
}

#[inline]
fn unsupported_poll_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "driver does not support poll-based I/O submission",
    )
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) trait Interruptor {
    /// Interrupts a waiting I/O operation.
    fn interrupt(&self);
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum AnyInterruptor {
    Mock(MockInterruptor),
    #[cfg(windows)]
    Iocp(IocpInterruptor),
    #[cfg(unix)]
    Mio(MioInterruptor),
    #[cfg(target_os = "linux")]
    IoUring(UringInterruptor),
}

impl AnyInterruptor {
    pub(crate) fn interrupt(&self) {
        match self {
            Self::Mock(interruptor) => interruptor.interrupt(),
            #[cfg(windows)]
            Self::Iocp(interruptor) => interruptor.interrupt(),
            #[cfg(unix)]
            Self::Mio(interruptor) => interruptor.interrupt(),
            #[cfg(target_os = "linux")]
            Self::IoUring(interruptor) => interruptor.interrupt(),
        }
    }
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) trait Driver {
    type Interruptor: Interruptor;

    /// Flushes the driver's I/O.
    #[inline]
    fn flush(&self) {}

    /// Returns whether the executor should call `flush` after polling a task batch.
    #[inline]
    fn should_flush(&self) -> bool {
        true
    }

    /// Waits for the I/O.
    fn wait(&self, timeout: Option<Duration>);

    /// Registers an I/O source with the requested mode.
    fn register_handle_with_mode(
        &self,
        handle: &InnerRawHandle,
        interest: Interest,
        mode: RegistrationMode,
    ) -> Result<Token, io::Error>;

    /// Removes an I/O source from the poller.
    fn deregister_handle(&self, handle: &InnerRawHandle) -> Result<(), std::io::Error>;

    /// Returns whether the driver supports completion-based I/O operations.
    #[inline]
    fn supports_completion(&self) -> bool {
        false
    }

    /// Submits a completion-based I/O operation, and returns its token.
    #[inline]
    fn submit_completion<O>(&self, _op: &mut O, _waker: Waker) -> Result<usize, io::Error>
    where
        O: Op,
    {
        Err(unsupported_completion_error())
    }

    /// Re-registers interest and submits a waker for poll-based I/O.
    #[inline]
    fn submit_poll(
        &self,
        _handle: &InnerRawHandle,
        _waker: Waker,
        _interest: Interest,
    ) -> Result<(), io::Error> {
        Err(unsupported_poll_error())
    }

    /// Takes the result of a completion-based I/O operation, or remembers the waker for it.
    /// The token is invalid after the result.
    #[inline]
    #[expect(
        clippy::unreachable,
        reason = "only `submit_completion` makes tokens, and the default one makes none"
    )]
    fn poll_completion(&self, _token: usize, _waker: &Waker) -> Poll<CompletionCode> {
        unreachable!("a driver that accepts no operation has none in flight")
    }

    /// Cancels a completion-based I/O operation and keeps `state`, which has everything that the
    /// operating system may still use, until it is done. The token is invalid after this.
    #[inline]
    fn abandon_completion(&self, _token: usize, _late: LateResult, _state: Box<dyn Any>) {}

    /// Interrupts a waiting I/O operation.
    fn get_interruptor(&self) -> Self::Interruptor;
}

#[cfg_attr(
    unix,
    expect(
        clippy::large_enum_variant,
        reason = "a runtime has one driver, and only the mock for tests is small"
    )
)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum AnyDriver {
    Mock(MockDriver),
    #[cfg(windows)]
    Iocp(IocpDriver),
    #[cfg(unix)]
    Mio(MioDriver),
    #[cfg(target_os = "linux")]
    IoUring(UringDriver),
}

impl AnyDriver {
    #[cfg(unix)]
    #[inline]
    pub(crate) fn new_mio() -> Result<Self, std::io::Error> {
        Ok(Self::Mio(MioDriver::new()?))
    }

    #[inline]
    pub(crate) const fn new_mock() -> Self {
        Self::Mock(MockDriver::new())
    }

    #[cfg(windows)]
    #[inline]
    pub(crate) fn new_iocp() -> Result<Self, io::Error> {
        Ok(Self::Iocp(IocpDriver::new()?))
    }

    #[cfg(target_os = "linux")]
    #[inline]
    pub(crate) fn new_uring_custom(builder: &io_uring::Builder) -> Result<Self, io::Error> {
        Self::new_uring_custom_with_entries(4096, builder)
    }

    #[cfg(target_os = "linux")]
    #[inline]
    pub(crate) fn new_uring_custom_with_entries(
        entries: u32,
        builder: &io_uring::Builder,
    ) -> Result<Self, io::Error> {
        Ok(Self::IoUring(UringDriver::new(entries, builder)?))
    }

    #[cfg(target_os = "linux")]
    #[inline]
    pub(crate) fn new_uring() -> Result<Self, io::Error> {
        Self::new_uring_with_entries(4096)
    }

    #[cfg(target_os = "linux")]
    #[inline]
    pub(crate) fn new_uring_with_entries(entries: u32) -> Result<Self, io::Error> {
        let mut builder = io_uring::IoUring::builder();
        builder
            .setup_single_issuer()
            .setup_coop_taskrun()
            .setup_taskrun_flag()
            .setup_submit_all();
        if let Ok(driver) = Self::new_uring_custom_with_entries(entries, &builder) {
            return Ok(driver);
        }

        // Fallback for older kernels: retry without the newer flags
        Self::new_uring_custom_with_entries(entries, &io_uring::IoUring::builder())
    }

    #[inline]
    pub(crate) fn new_best() -> Result<Self, io::Error> {
        #[cfg(target_os = "linux")]
        if let Ok(driver) = Self::new_uring() {
            return Ok(driver);
        }

        #[cfg(unix)]
        let driver = Self::new_mio()?;
        #[cfg(windows)]
        let driver = Self::new_iocp()?;

        Ok(driver)
    }

    #[inline]
    pub(crate) fn flush(&self) {
        match self {
            #[cfg(windows)]
            Self::Iocp(driver) => driver.flush(),
            #[cfg(unix)]
            Self::Mio(driver) => driver.flush(),
            Self::Mock(driver) => driver.flush(),
            #[cfg(target_os = "linux")]
            Self::IoUring(driver) => driver.flush(),
        }
    }

    #[inline]
    pub(crate) fn should_flush(&self) -> bool {
        match self {
            #[cfg(windows)]
            Self::Iocp(driver) => driver.should_flush(),
            #[cfg(unix)]
            Self::Mio(driver) => driver.should_flush(),
            Self::Mock(driver) => driver.should_flush(),
            #[cfg(target_os = "linux")]
            Self::IoUring(driver) => driver.should_flush(),
        }
    }

    #[inline]
    pub(crate) fn wait(&self, timeout: Option<Duration>) {
        match self {
            #[cfg(windows)]
            Self::Iocp(driver) => driver.wait(timeout),
            #[cfg(unix)]
            Self::Mio(driver) => driver.wait(timeout),
            Self::Mock(driver) => driver.wait(timeout),
            #[cfg(target_os = "linux")]
            Self::IoUring(driver) => driver.wait(timeout),
        }
    }

    #[inline]
    pub(crate) fn register_handle_with_mode(
        &self,
        handle: &InnerRawHandle,
        interest: Interest,
        mode: RegistrationMode,
    ) -> Result<Token, io::Error> {
        match self {
            #[cfg(windows)]
            Self::Iocp(driver) => driver.register_handle_with_mode(handle, interest, mode),
            #[cfg(unix)]
            Self::Mio(driver) => driver.register_handle_with_mode(handle, interest, mode),
            Self::Mock(driver) => driver.register_handle_with_mode(handle, interest, mode),
            #[cfg(target_os = "linux")]
            Self::IoUring(driver) => driver.register_handle_with_mode(handle, interest, mode),
        }
    }

    #[inline]
    pub(crate) fn deregister_handle(&self, handle: &InnerRawHandle) -> Result<(), std::io::Error> {
        match self {
            #[cfg(windows)]
            Self::Iocp(driver) => driver.deregister_handle(handle),
            #[cfg(unix)]
            Self::Mio(driver) => driver.deregister_handle(handle),
            Self::Mock(driver) => driver.deregister_handle(handle),
            #[cfg(target_os = "linux")]
            Self::IoUring(driver) => driver.deregister_handle(handle),
        }
    }

    #[inline]
    pub(crate) fn supports_completion(&self) -> bool {
        match self {
            #[cfg(windows)]
            Self::Iocp(driver) => driver.supports_completion(),
            #[cfg(unix)]
            Self::Mio(driver) => driver.supports_completion(),
            Self::Mock(driver) => driver.supports_completion(),
            #[cfg(target_os = "linux")]
            Self::IoUring(driver) => driver.supports_completion(),
        }
    }

    #[inline]
    pub(crate) fn submit_completion<O>(&self, op: &mut O, waker: Waker) -> Result<usize, io::Error>
    where
        O: Op,
    {
        match self {
            #[cfg(windows)]
            Self::Iocp(driver) => driver.submit_completion(op, waker),
            #[cfg(unix)]
            Self::Mio(driver) => driver.submit_completion(op, waker),
            Self::Mock(driver) => driver.submit_completion(op, waker),
            #[cfg(target_os = "linux")]
            Self::IoUring(driver) => driver.submit_completion(op, waker),
        }
    }

    #[inline]
    pub(crate) fn submit_poll(
        &self,
        handle: &InnerRawHandle,
        waker: Waker,
        interest: Interest,
    ) -> Result<(), io::Error> {
        match self {
            #[cfg(windows)]
            Self::Iocp(driver) => driver.submit_poll(handle, waker, interest),
            #[cfg(unix)]
            Self::Mio(driver) => driver.submit_poll(handle, waker, interest),
            Self::Mock(driver) => driver.submit_poll(handle, waker, interest),
            #[cfg(target_os = "linux")]
            Self::IoUring(driver) => driver.submit_poll(handle, waker, interest),
        }
    }

    #[inline]
    pub(crate) fn poll_completion(&self, token: usize, waker: &Waker) -> Poll<CompletionCode> {
        match self {
            #[cfg(windows)]
            Self::Iocp(driver) => driver.poll_completion(token, waker),
            #[cfg(unix)]
            Self::Mio(driver) => driver.poll_completion(token, waker),
            Self::Mock(driver) => driver.poll_completion(token, waker),
            #[cfg(target_os = "linux")]
            Self::IoUring(driver) => driver.poll_completion(token, waker),
        }
    }

    #[inline]
    pub(crate) fn abandon_completion(&self, token: usize, late: LateResult, state: Box<dyn Any>) {
        match self {
            #[cfg(windows)]
            Self::Iocp(driver) => driver.abandon_completion(token, late, state),
            #[cfg(unix)]
            Self::Mio(driver) => driver.abandon_completion(token, late, state),
            Self::Mock(driver) => driver.abandon_completion(token, late, state),
            #[cfg(target_os = "linux")]
            Self::IoUring(driver) => driver.abandon_completion(token, late, state),
        }
    }

    #[inline]
    pub(crate) fn get_interruptor(&self) -> AnyInterruptor {
        match self {
            #[cfg(windows)]
            Self::Iocp(driver) => AnyInterruptor::Iocp(driver.get_interruptor()),
            #[cfg(unix)]
            Self::Mio(driver) => AnyInterruptor::Mio(driver.get_interruptor()),
            Self::Mock(driver) => AnyInterruptor::Mock(driver.get_interruptor()),
            #[cfg(target_os = "linux")]
            Self::IoUring(driver) => AnyInterruptor::IoUring(driver.get_interruptor()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::AnyDriver;
    use std::{
        future::poll_fn,
        task::{Poll, Waker},
    };

    /// Microseconds this process's cgroup has spent with a task waiting on I/O ("some"),
    /// or `None` without cgroup v2 pressure files.
    #[cfg(target_os = "linux")]
    fn cgroup_io_wait_us() -> Option<u64> {
        let cgroup = std::fs::read_to_string("/proc/self/cgroup").ok()?;
        let path = cgroup.lines().find_map(|line| line.strip_prefix("0::"))?;
        let pressure =
            std::fs::read_to_string(format!("/sys/fs/cgroup{}/io.pressure", path.trim())).ok()?;
        pressure
            .lines()
            .find(|line| line.starts_with("some"))?
            .split_whitespace()
            .find_map(|field| field.strip_prefix("total="))?
            .parse()
            .ok()
    }

    /// A ring waiting with a request in flight (here the interrupt eventfd's read) is
    /// idle, not waiting on I/O: on kernels with `IORING_FEAT_NO_IOWAIT` the wait must
    /// not show as I/O pressure.
    #[cfg(io_uring_no_iowait)]
    #[cfg_attr(miri, ignore)]
    #[test]
    fn test_uring_driver_idle_wait_is_not_io_wait() {
        let Ok(ring) = io_uring::IoUring::new(8) else {
            return;
        };
        if !ring.params().is_feature_no_iowait() {
            return;
        }
        drop(ring);
        let Some(before) = cgroup_io_wait_us() else {
            return;
        };
        let driver = AnyDriver::new_uring().expect("Failed to create UringDriver");
        let idle = std::time::Duration::from_millis(500);
        driver.wait(Some(idle));
        let after = cgroup_io_wait_us().expect("io.pressure was readable before");
        // Other processes in the cgroup may wait on I/O meanwhile; this wait alone
        // would add the whole 500 ms.
        assert!(
            after - before < 250_000,
            "an idle wait counted {} ms of I/O wait",
            (after - before) / 1000
        );
    }

    #[cfg(unix)]
    #[cfg_attr(miri, ignore)]
    #[test]
    fn test_interrupt_mio() {
        let runtime = crate::executor::Runtime::new(
            AnyDriver::new_mio().expect("Failed to create MioDriver"),
        );

        let (tx, rx) = std::sync::mpsc::channel();

        std::thread::spawn(move || {
            let waker: Waker = rx.recv().unwrap();
            drop(rx); // Drop the receiver before waking the task
            waker.wake();
        });

        runtime.block_on(poll_fn(move |cx| {
            if tx.send(cx.waker().clone()).is_ok() {
                Poll::Pending
            } else {
                Poll::Ready(())
            }
        }));
    }

    #[cfg(target_os = "linux")]
    #[cfg_attr(miri, ignore)]
    #[test]
    fn test_interruptor_uring() {
        let runtime = crate::executor::Runtime::new(
            AnyDriver::new_uring().expect("Failed to create UringDriver"),
        );

        let (tx, rx) = std::sync::mpsc::channel();

        std::thread::spawn(move || {
            let waker: Waker = rx.recv().unwrap();
            drop(rx); // Drop the receiver before waking the task
            waker.wake();
        });

        runtime.block_on(poll_fn(move |cx| {
            if tx.send(cx.waker().clone()).is_ok() {
                Poll::Pending
            } else {
                Poll::Ready(())
            }
        }));
    }

    #[cfg(windows)]
    #[cfg_attr(miri, ignore)]
    #[test]
    fn test_interrupt_iocp() {
        let runtime = crate::executor::Runtime::new(
            AnyDriver::new_iocp().expect("Failed to create IocpDriver"),
        );

        let (tx, rx) = std::sync::mpsc::channel();

        std::thread::spawn(move || {
            let waker: Waker = rx.recv().unwrap();
            drop(rx); // Drop the receiver before waking the task
            waker.wake();
        });

        runtime.block_on(poll_fn(move |cx| {
            if tx.send(cx.waker().clone()).is_ok() {
                Poll::Pending
            } else {
                Poll::Ready(())
            }
        }));
    }
}
