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
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) use crate::driver::iocp::PortAssociation;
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
        #[expect(
            unsafe_code,
            reason = "the system returns a bare descriptor, and only the caller knows that it owns it"
        )]
        // SAFETY: the operating system has opened this descriptor for the operation, which is
        // gone. The driver settles each result once, so nobody else has it.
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
    use super::{AnyDriver, RegistrationMode};
    use crate::fd_inner::InnerRawHandle;
    #[cfg(any(windows, target_os = "linux"))]
    use crate::io::{IoBuf, IoBufMut};
    use crate::op::{Op, RecvOp};
    use mio::Interest;
    use std::{
        cell::{Cell, RefCell},
        future::poll_fn,
        net::UdpSocket,
        rc::Rc,
        sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        },
        task::{Context, Poll, Waker},
        time::Duration,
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

    /// The driver that wakers use, and a socket to register there.
    type Entered = (Rc<AnyDriver>, UdpSocket);

    thread_local! {
        static ENTERED: RefCell<Option<Entered>> = const { RefCell::new(None) };
        static ENTRIES: Cell<usize> = const { Cell::new(0) };
    }

    fn register(
        driver: &Rc<AnyDriver>,
        socket: &UdpSocket,
        mode: RegistrationMode,
    ) -> InnerRawHandle {
        #[cfg(unix)]
        let handle = std::os::fd::AsRawFd::as_raw_fd(socket);
        #[cfg(windows)]
        let handle = crate::fd_inner::RawOsHandle::Socket(
            std::os::windows::io::AsRawSocket::as_raw_socket(socket),
        );
        InnerRawHandle::new_with_driver_and_mode(driver, handle, Interest::READABLE, mode)
            .expect("the driver takes sockets")
    }

    /// A waker that uses the driver when it is woken or dropped, as a task does that closes a
    /// connection then.
    struct EnteringWaker;

    impl EnteringWaker {
        fn enter() {
            ENTERED.with_borrow(|entered| {
                if let Some((driver, socket)) = entered {
                    drop(register(driver, socket, RegistrationMode::Poll));
                    ENTRIES.set(ENTRIES.get() + 1);
                }
            });
        }
    }

    impl std::task::Wake for EnteringWaker {
        fn wake(self: Arc<Self>) {
            Self::enter();
        }
    }

    impl Drop for EnteringWaker {
        fn drop(&mut self) {
            Self::enter();
        }
    }

    /// Runs `step`, during which wakers use the driver `entries` times.
    fn expect_entries(entries: usize, step: impl FnOnce()) {
        let before = ENTRIES.get();
        step();
        assert_eq!(ENTRIES.get() - before, entries);
    }

    /// Lets wakers use the driver when they are replaced, woken and dropped.
    fn enter_from_wakers(driver: AnyDriver) {
        const SOON: Duration = Duration::from_secs(5);
        let waker = || Waker::from(Arc::new(EnteringWaker));
        let bind = || UdpSocket::bind("127.0.0.1:0").expect("a socket");
        let driver = Rc::new(driver);
        let (receiver, sender) = (bind(), bind());
        let send = || {
            let address = receiver.local_addr().expect("an address");
            sender.send_to(b"ping", address).expect("a datagram");
        };
        ENTERED.set(Some((Rc::clone(&driver), bind())));

        let handle = register(&driver, &receiver, RegistrationMode::Poll);
        let wait_with = |waker| {
            driver
                .submit_poll(&handle, waker, Interest::READABLE)
                .expect("a poll");
        };
        expect_entries(0, || wait_with(waker()));
        expect_entries(1, || wait_with(waker()));
        send();
        // To wake a waker also drops it.
        expect_entries(2, || driver.wait(Some(SOON)));
        receiver.recv(&mut [0; 4]).expect("the datagram");
        expect_entries(0, || wait_with(waker()));
        expect_entries(1, || drop(handle));

        if driver.supports_completion() {
            let handle = register(&driver, &receiver, RegistrationMode::Completion);
            let mut operation = RecvOp::new(&handle, vec![0; 4]);
            let mut poll_with = |waker: Waker| {
                operation
                    .poll_completion(&mut Context::from_waker(&waker), &driver)
                    .map(|received| received.expect("the datagram"))
            };
            expect_entries(0, || assert_eq!(poll_with(waker()), Poll::Pending));
            expect_entries(1, || assert_eq!(poll_with(waker()), Poll::Pending));
            send();
            expect_entries(2, || driver.wait(Some(SOON)));
            assert_eq!(poll_with(Waker::noop().clone()), Poll::Ready(4));

            let mut operation = RecvOp::new(&handle, vec![0; 4]);
            let started = operation.poll_completion(&mut Context::from_waker(&waker()), &driver);
            assert!(started.is_pending());
            expect_entries(1, || drop(operation));
        }
        ENTERED.set(None);
    }

    // Requirement: a waker can run any code when it is woken or dropped, also code that uses the
    // driver.
    #[cfg(unix)]
    #[cfg_attr(miri, ignore)]
    #[test]
    fn wakers_can_use_the_mio_driver() {
        enter_from_wakers(AnyDriver::new_mio().expect("a driver"));
    }

    #[cfg(target_os = "linux")]
    #[cfg_attr(miri, ignore)]
    #[test]
    fn wakers_can_use_the_uring_driver() {
        enter_from_wakers(AnyDriver::new_uring().expect("a driver"));
    }

    #[cfg(windows)]
    #[test]
    fn wakers_can_use_the_iocp_driver() {
        enter_from_wakers(AnyDriver::new_iocp().expect("a driver"));
    }

    struct CountingWaker(AtomicUsize);

    impl std::task::Wake for CountingWaker {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Requirement: one task can wait to read from a socket while another waits to write to it.
    /// Each is woken for its own direction, whichever began to wait first.
    fn wait_in_both_directions(driver: AnyDriver) {
        const SOON: Duration = Duration::from_secs(5);
        let driver = Rc::new(driver);
        let sender = UdpSocket::bind("127.0.0.1:0").expect("a socket");
        for read_first in [true, false] {
            let socket = UdpSocket::bind("127.0.0.1:0").expect("a socket");
            let handle = register(&driver, &socket, RegistrationMode::Poll);
            let [reader, writer] = [(); 2].map(|()| Arc::new(CountingWaker(AtomicUsize::new(0))));
            let mut waits = [(&reader, Interest::READABLE), (&writer, Interest::WRITABLE)];
            if !read_first {
                waits.reverse();
            }
            for (waker, interest) in waits {
                driver
                    .submit_poll(&handle, Waker::from(Arc::clone(waker)), interest)
                    .expect("a poll");
            }
            let wait_for = |waker: &CountingWaker| {
                let start = std::time::Instant::now();
                while waker.0.load(Ordering::Relaxed) == 0 && start.elapsed() < SOON {
                    driver.wait(Some(Duration::from_millis(50)));
                }
                waker.0.load(Ordering::Relaxed)
            };

            assert_eq!(wait_for(&writer), 1);
            assert_eq!(reader.0.load(Ordering::Relaxed), 0);
            let address = socket.local_addr().expect("an address");
            sender.send_to(b"ping", address).expect("a datagram");
            assert_eq!(wait_for(&reader), 1);
            assert_eq!(writer.0.load(Ordering::Relaxed), 1);
        }
    }

    #[cfg(unix)]
    #[cfg_attr(miri, ignore)]
    #[test]
    fn both_directions_can_wait_on_mio() {
        wait_in_both_directions(AnyDriver::new_mio().expect("a driver"));
    }

    #[cfg(target_os = "linux")]
    #[cfg_attr(miri, ignore)]
    #[test]
    fn both_directions_can_wait_on_uring() {
        wait_in_both_directions(AnyDriver::new_uring().expect("a driver"));
    }

    #[cfg(windows)]
    #[test]
    fn both_directions_can_wait_on_iocp() {
        wait_in_both_directions(AnyDriver::new_iocp().expect("a driver"));
    }

    /// A buffer that tells whether it is still there.
    #[cfg(any(windows, target_os = "linux"))]
    struct CountedBuffer(Vec<u8>, #[expect(unused, reason = "it is counted")] Arc<()>);

    #[cfg(any(windows, target_os = "linux"))]
    #[expect(unsafe_code, reason = "the test has to see when a buffer is freed")]
    // SAFETY: the memory is that of the `Vec`.
    unsafe impl IoBuf for CountedBuffer {
        fn as_buf_ptr(&self) -> *const u8 {
            self.0.as_buf_ptr()
        }

        fn buf_len(&self) -> usize {
            self.0.buf_len()
        }

        fn buf_capacity(&self) -> usize {
            self.0.buf_capacity()
        }
    }

    #[cfg(any(windows, target_os = "linux"))]
    #[expect(unsafe_code, reason = "the test has to see when a buffer is freed")]
    // SAFETY: as for `IoBuf`.
    unsafe impl IoBufMut for CountedBuffer {
        fn as_buf_mut_ptr(&mut self) -> *mut u8 {
            self.0.as_buf_mut_ptr()
        }

        unsafe fn set_buf_init(&mut self, len: usize) {
            // SAFETY: the caller promises the same for this buffer.
            unsafe { self.0.set_buf_init(len) };
        }
    }

    /// A waker that runs the driver when it is dropped, and counts an entry if the operation with
    /// the buffer has ended then.
    #[cfg(windows)]
    struct DrivingWaker(std::sync::Weak<()>);

    #[cfg(windows)]
    impl std::task::Wake for DrivingWaker {
        fn wake(self: Arc<Self>) {
            drop(self);
        }
    }

    #[cfg(windows)]
    impl Drop for DrivingWaker {
        fn drop(&mut self) {
            ENTERED.with_borrow(|entered| {
                let (driver, _) = entered.as_ref().expect("the test has set a driver");
                driver.wait(Some(Duration::from_secs(5)));
            });
            ENTRIES.set(ENTRIES.get() + usize::from(self.0.strong_count() == 0));
        }
    }

    // Requirement: a dropped operation is canceled before any other code runs, which could end it
    // and start another one at the same address.
    #[cfg(windows)]
    #[test]
    fn a_dropped_operation_is_canceled_before_its_waker_goes() {
        let driver = Rc::new(AnyDriver::new_iocp().expect("a driver"));
        let bind = || UdpSocket::bind("127.0.0.1:0").expect("a socket");
        let receiver = bind();
        ENTERED.set(Some((Rc::clone(&driver), bind())));
        let handle = register(&driver, &receiver, RegistrationMode::Completion);
        let held = Arc::new(());
        let waker = Waker::from(Arc::new(DrivingWaker(Arc::downgrade(&held))));
        let mut operation = RecvOp::new(&handle, CountedBuffer(vec![0; 4], held));
        let started = operation.poll_completion(&mut Context::from_waker(&waker), &driver);
        assert!(started.is_pending());
        // The driver has the last one now.
        drop(waker);
        expect_entries(1, || drop(operation));
        drop(handle);
        ENTERED.set(None);
    }

    /// Requirement: an operation that is dropped ends. It takes nothing that arrives later, and
    /// what it held is freed when the driver goes, also if its socket stays open.
    #[cfg(any(windows, target_os = "linux"))]
    fn drop_a_running_operation(driver: AnyDriver) {
        let driver = Rc::new(driver);
        let receiver = UdpSocket::bind("127.0.0.1:0").expect("a socket");
        let polled = UdpSocket::bind("127.0.0.1:0").expect("a socket");
        let sender = UdpSocket::bind("127.0.0.1:0").expect("a socket");
        let held = Arc::new(());

        let handle = register(&driver, &receiver, RegistrationMode::Completion);
        let polled_handle = register(&driver, &polled, RegistrationMode::Poll);
        driver
            .submit_poll(&polled_handle, Waker::noop().clone(), Interest::READABLE)
            .expect("a poll");
        for _ in 0..3 {
            let buffer = CountedBuffer(vec![0; 4], Arc::clone(&held));
            let mut operation = RecvOp::new(&handle, buffer);
            let started =
                operation.poll_completion(&mut Context::from_waker(Waker::noop()), &driver);
            assert!(started.is_pending());
        }
        drop((handle, polled_handle));
        let start = std::time::Instant::now();
        drop(driver);
        assert!(start.elapsed() < Duration::from_millis(500));
        assert_eq!(Arc::strong_count(&held), 1);

        let address = receiver.local_addr().expect("an address");
        sender.send_to(b"ping", address).expect("a datagram");
        receiver
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("a timeout");
        assert_eq!(receiver.recv(&mut [0; 8]).expect("the datagram"), 4);
    }

    #[cfg(target_os = "linux")]
    #[cfg_attr(miri, ignore)]
    #[test]
    fn a_dropped_operation_ends_on_uring() {
        drop_a_running_operation(AnyDriver::new_uring().expect("a driver"));
    }

    #[cfg(windows)]
    #[test]
    fn a_dropped_operation_ends_on_iocp() {
        drop_a_running_operation(AnyDriver::new_iocp().expect("a driver"));
    }

    // Requirement: what a dropped operation held is freed once it has ended, also if its handle was
    // closed or changed its mode before that. A handle that has changed its mode still works.
    #[cfg(windows)]
    #[test]
    fn a_dropped_operation_is_freed_after_its_handle_on_iocp() {
        const SOON: Duration = Duration::from_secs(5);
        let driver = Rc::new(AnyDriver::new_iocp().expect("a driver"));
        let bind = || UdpSocket::bind("127.0.0.1:0").expect("a socket");
        let held = Arc::new(());
        let start_and_drop = |handle: &InnerRawHandle| {
            let buffer = CountedBuffer(vec![0; 4], Arc::clone(&held));
            let started = RecvOp::new(handle, buffer)
                .poll_completion(&mut Context::from_waker(Waker::noop()), &driver);
            assert!(started.is_pending());
        };
        let wait_until_freed = || {
            let start = std::time::Instant::now();
            while Arc::strong_count(&held) > 1 {
                assert!(start.elapsed() < SOON, "the buffer is still there");
                driver.wait(Some(Duration::from_millis(10)));
            }
        };

        let closed = bind();
        let handle = register(&driver, &closed, RegistrationMode::Completion);
        start_and_drop(&handle);
        drop((handle, closed));
        wait_until_freed();

        let receiver = bind();
        let mut handle = register(&driver, &receiver, RegistrationMode::Completion);
        start_and_drop(&handle);
        for mode in [RegistrationMode::Poll, RegistrationMode::Completion] {
            handle.rebind_mode(mode).expect("the driver has both modes");
        }
        wait_until_freed();
        let mut operation = RecvOp::new(&handle, vec![0; 4]);
        let mut poll =
            || operation.poll_completion(&mut Context::from_waker(Waker::noop()), &driver);
        assert!(poll().is_pending());
        let address = receiver.local_addr().expect("an address");
        bind().send_to(b"ping", address).expect("a datagram");
        driver.wait(Some(SOON));
        assert!(matches!(poll(), Poll::Ready(Ok(4))));
    }
}
