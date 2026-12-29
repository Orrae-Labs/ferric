use std::any::Any;
use std::cell::{Cell, RefCell};
use std::io::{self, ErrorKind};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::Arc;
use std::task::{Poll, Waker};
use std::time::{Duration, Instant};

use io_uring::types::{SubmitArgs, Timespec};
use io_uring::{opcode, squeue, types, IoUring};
use mio::{Interest, Token};
use slab::Slab;
use smallvec::SmallVec;

use crate::driver::{replace_waker, Interruptor, LateResult};
use crate::{
    driver::{Driver, RegistrationMode},
    fd_inner::InnerRawHandle,
};

const KEY_KIND_BITS: u64 = 2;
const KEY_KIND_MASK: u64 = (1u64 << KEY_KIND_BITS) - 1;
// A handle can have a read poll and a write poll in flight at once, so the
// key says which one completed.
const POLL_READ_KEY_KIND: u64 = 0;
const COMPLETION_KEY_KIND: u64 = 1;
const POLL_WRITE_KEY_KIND: u64 = 2;

// No token is this large.
const INTERRUPT_KEY: u64 = u64::MAX;
const TIMEOUT_KEY: u64 = u64::MAX - 1;
const CANCEL_KEY: u64 = u64::MAX - 2;

/// The size of the counter that an event descriptor gives.
const INTERRUPT_LEN: u32 = u64::BITS / 8;

/// How long a driver that goes waits for the operations that it has canceled. They end at once,
/// except for access to a file that has begun already.
const TEARDOWN_LIMIT: Duration = Duration::from_secs(1);

/// Holds the event descriptor open, because another thread can use it while the runtime goes.
#[expect(
    clippy::redundant_pub_crate,
    reason = "a variant of a `pub(crate)` enum holds it, so it cannot be less visible; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct UringInterruptor {
    eventfd: Arc<OwnedFd>,
}

impl Interruptor for UringInterruptor {
    #[inline]
    fn interrupt(&self) {
        let value: u64 = 1;
        // SAFETY: `value` is valid for reads of its size, and the descriptor is open.
        #[expect(
            unsafe_code,
            reason = "system call through libc, which has no safe wrapper"
        )]
        let _woken_already = unsafe {
            libc::write(
                self.eventfd.as_raw_fd(),
                (&raw const value).cast::<std::ffi::c_void>(),
                std::mem::size_of::<u64>(),
            )
        };
    }
}

/// One direction of a handle that is polled for readiness.
enum PollSide {
    Idle,
    /// The kernel polls the descriptor, and wakes this when it is ready.
    Armed(Waker),
}

struct PollRegistration {
    fd: RawFd,
    read: PollSide,
    write: PollSide,
}

impl PollRegistration {
    #[inline]
    const fn side(&mut self, is_write: bool) -> &mut PollSide {
        if is_write {
            &mut self.write
        } else {
            &mut self.read
        }
    }
}

enum HandleRegistration {
    Completion,
    Poll(PollRegistration),
    /// The handle is gone, but this many canceled polls have not ended yet. Their keys have its
    /// token, so no other handle can have it until then.
    Closing(usize),
}

/// An operation that the kernel has accepted.
///
/// The kernel uses the memory of the operation until its completion arrives. If the operation is
/// dropped before, the driver owns this memory (`state`).
enum Completion {
    Waiting(Waker),
    Done(i32),
    Abandoned {
        late: LateResult,
        state: Box<dyn Any>,
    },
}

struct DriverState {
    registrations: Slab<HandleRegistration>,
    completions: Slab<Completion>,
}

/// What a batch of completions leaves to do once the driver is free for other calls: a waker or an
/// abandoned state can run any code when it is woken or dropped.
#[derive(Default)]
struct Finished {
    // Up to 16 completions stay on the stack. A larger burst, for example of a thousand
    // connections, allocates once.
    wakers: SmallVec<[Waker; 16]>,
    abandoned: Vec<(LateResult, i32, Box<dyn Any>)>,
    is_interrupted: bool,
}

impl Finished {
    fn settle(self) {
        for waker in self.wakers {
            waker.wake();
        }
        for (late, result, state) in self.abandoned {
            late.settle(result);
            drop(state);
        }
    }
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "a variant of a `pub(crate)` enum holds it, so it cannot be less visible; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct UringDriver {
    ring: RefCell<IoUring>,
    state: RefCell<DriverState>,
    /// Completions, as key and result, that had to make room in the completion queue before
    /// their turn.
    early: RefCell<Vec<(u64, i32)>>,
    interrupt_eventfd: Arc<OwnedFd>,
    interrupt_buffer: RefCell<Box<[u8; INTERRUPT_LEN as usize]>>,
    /// Whether the kernel can write to `interrupt_buffer`.
    is_interrupt_armed: Cell<bool>,
    /// Whether the driver is being dropped.
    is_closing: Cell<bool>,
    ext_arg: bool,
    #[cfg(io_uring_no_iowait)]
    no_iowait: bool,
    timespec: RefCell<Box<Timespec>>,
}

impl Drop for UringDriver {
    /// Waits until the kernel uses none of the memory that the driver owns.
    ///
    /// Each operation and each handle holds the driver, so only abandoned operations and canceled
    /// polls are left.
    fn drop(&mut self) {
        self.is_closing.set(true);
        let deadline = Instant::now() + TEARDOWN_LIMIT;
        let mut is_working = self.cancel(INTERRUPT_KEY).is_ok();
        while is_working && !self.is_unused() {
            let left = deadline.saturating_duration_since(Instant::now());
            is_working = !left.is_zero()
                && match self.collect_completions(true, Some(left)) {
                    Ok(()) => true,
                    Err(error) => error.kind() == ErrorKind::Interrupted,
                };
        }
        if !self.is_unused() {
            let completions = std::mem::take(&mut self.state.get_mut().completions);
            let interrupt_buffer = std::mem::take(self.interrupt_buffer.get_mut());
            #[expect(
                clippy::mem_forget,
                reason = "the kernel can still write to this memory"
            )]
            std::mem::forget((completions, interrupt_buffer));
        }
    }
}

impl UringDriver {
    #[inline]
    pub(crate) fn new(entries: u32, builder: &io_uring::Builder) -> Result<Self, io::Error> {
        // SAFETY: `eventfd` takes no pointers and no descriptors.
        #[expect(
            unsafe_code,
            reason = "system call through libc, which has no safe wrapper"
        )]
        let eventfd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        if eventfd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the kernel has just opened this descriptor for the caller, and nothing else
        // knows it.
        #[expect(
            unsafe_code,
            reason = "the system returns a bare descriptor, and only the caller knows that it owns it"
        )]
        let eventfd = unsafe { OwnedFd::from_raw_fd(eventfd) };

        let ring = builder.build(entries)?;
        if !ring.params().is_feature_nodrop() {
            return Err(io::Error::new(
                ErrorKind::Unsupported,
                "io_uring loses completions on this kernel (older than Linux 5.5)",
            ));
        }
        let ext_arg = ring.params().is_feature_ext_arg();
        // Linux 6.15+; under SQPOLL the kernel thread submits, and waits are not entered.
        #[cfg(io_uring_no_iowait)]
        let no_iowait = ring.params().is_feature_no_iowait() && !ring.params().is_setup_sqpoll();
        let driver = Self {
            ring: RefCell::new(ring),
            state: RefCell::new(DriverState {
                registrations: Slab::with_capacity(entries as usize),
                completions: Slab::with_capacity(entries as usize),
            }),
            early: RefCell::default(),
            interrupt_eventfd: Arc::new(eventfd),
            interrupt_buffer: RefCell::new(Box::new([0; INTERRUPT_LEN as usize])),
            is_interrupt_armed: Cell::new(false),
            is_closing: Cell::new(false),
            ext_arg,
            #[cfg(io_uring_no_iowait)]
            no_iowait,
            timespec: RefCell::new(Box::new(Timespec::new())),
        };

        driver.submit_interrupt();

        Ok(driver)
    }

    /// Whether the kernel uses no memory of the driver.
    fn is_unused(&self) -> bool {
        self.state.borrow().completions.is_empty() && !self.is_interrupt_armed.get()
    }

    #[inline]
    const fn encode_completion_key(token: usize) -> u64 {
        ((token as u64) << KEY_KIND_BITS) | COMPLETION_KEY_KIND
    }

    #[inline]
    const fn encode_poll_key(token: Token, is_write: bool) -> u64 {
        let kind = if is_write {
            POLL_WRITE_KEY_KIND
        } else {
            POLL_READ_KEY_KIND
        };
        ((token.0 as u64) << KEY_KIND_BITS) | kind
    }

    #[inline]
    #[expect(
        clippy::expect_used,
        reason = "the key was made from a token, which is a `usize`"
    )]
    fn decode_token(key: u64) -> usize {
        usize::try_from(key >> KEY_KIND_BITS).expect("a token fits in usize")
    }

    #[inline]
    const fn interest_to_poll_mask(interest: Interest) -> u32 {
        let mut mask = 0;
        if interest.is_readable() {
            mask |= libc::POLLIN as u32;
        }
        if interest.is_writable() {
            mask |= libc::POLLOUT as u32;
        }
        mask
    }

    /// Hands everything in the submission queue to the kernel.
    ///
    /// After this, the kernel holds the files of the submitted operations itself, so their
    /// descriptors can be closed.
    fn submit_queued(&self) -> Result<(), io::Error> {
        loop {
            let mut ring = self.ring.borrow_mut();
            if let Err(error) = ring.submit() {
                match error.raw_os_error() {
                    // The kernel lacks memory or room for completions.
                    Some(libc::EBUSY | libc::EAGAIN) => {
                        let mut early = self.early.borrow_mut();
                        early.extend(ring.completion().map(|cqe| (cqe.user_data(), cqe.result())));
                        // Memory does not come back sooner if this thread keeps a CPU busy.
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    Some(libc::EINTR) => {}
                    _ => return Err(error),
                }
            }
            if ring.submission().is_empty() {
                return Ok(());
            }
            // Something is left: the kernel is busy, or its polling thread submits by itself.
            std::thread::yield_now();
        }
    }

    #[inline]
    #[expect(
        unsafe_code,
        reason = "the kernel uses the pointers of an entry after this call"
    )]
    fn push_entry(&self, entry: &squeue::Entry) -> Result<(), io::Error> {
        if self.ring.borrow_mut().submission().is_full() {
            self.submit_queued()?;
        }
        let mut ring = self.ring.borrow_mut();
        let mut submission = ring.submission();
        // SAFETY: what the entry points to stays valid until its completion arrives: the
        // operation keeps it, or gives it to the driver with `abandon_completion`.
        unsafe { submission.push(entry) }
            .map_err(|_| io::Error::other("io_uring submission queue is full"))
    }

    /// Cancels the operation or poll with `key`, before anything that it uses goes away.
    fn cancel(&self, key: u64) -> Result<(), io::Error> {
        let entry = opcode::AsyncCancel::new(key).build().user_data(CANCEL_KEY);
        self.push_entry(&entry)?;
        self.submit_queued()
    }

    /// Submits what is queued, and waits for a completion for at most `timeout`.
    fn submit_and_wait(&self, timeout: Option<Duration>) -> Result<(), io::Error> {
        let mut ring = self.ring.borrow_mut();
        let result = match timeout {
            #[cfg(io_uring_no_iowait)]
            _ if self.no_iowait => {
                let timeout = timeout.map(Timespec::from);
                let mut args = SubmitArgs::new();
                if let Some(timeout) = &timeout {
                    args = args.timespec(timeout);
                }
                ring.submitter().submit_with_args_and_flags(
                    1,
                    &args,
                    io_uring::EnterFlags::NO_IOWAIT,
                )
            }
            None => ring.submit_and_wait(1),
            // Linux 5.11+
            Some(timeout) if self.ext_arg => ring
                .submitter()
                .submit_with_args(1, &SubmitArgs::new().timespec(&timeout.into())),
            Some(timeout) => {
                drop(ring);
                let mut timespec = self.timespec.borrow_mut();
                **timespec = timeout.into();
                let entry = opcode::Timeout::new(&raw const **timespec)
                    .build()
                    .user_data(TIMEOUT_KEY);
                self.push_entry(&entry)?;
                ring = self.ring.borrow_mut();
                ring.submit_and_wait(1)
            }
        };
        match result {
            Ok(_) => Ok(()),
            // The kernel lacks room for completions or memory, or the time is over.
            Err(error)
                if matches!(
                    error.raw_os_error(),
                    Some(libc::EBUSY | libc::EAGAIN | libc::ETIME)
                ) =>
            {
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    #[inline]
    fn collect_completions(
        &self,
        wait_for_one: bool,
        timeout: Option<Duration>,
    ) -> Result<(), io::Error> {
        if wait_for_one && self.early.borrow().is_empty() {
            self.submit_and_wait(timeout)?;
        } else {
            let mut ring = self.ring.borrow_mut();
            let submission = ring.submission();
            // The kernel only adds completions that it holds back during a call.
            let must_enter =
                !submission.is_empty() || submission.taskrun() || submission.cq_overflow();
            drop(submission);
            if must_enter {
                match ring.submit() {
                    Ok(_) => {}
                    Err(error)
                        if matches!(error.raw_os_error(), Some(libc::EBUSY | libc::EAGAIN)) => {}
                    Err(error) => return Err(error),
                }
            }
        }

        let mut finished = Finished::default();
        {
            let mut state = self.state.borrow_mut();
            for (key, result) in self.early.borrow_mut().drain(..) {
                state.finish(key, result, &mut finished);
            }
            for cqe in self.ring.borrow_mut().completion() {
                state.finish(cqe.user_data(), cqe.result(), &mut finished);
            }
        }
        if finished.is_interrupted {
            self.is_interrupt_armed.set(false);
        }
        let must_rearm = finished.is_interrupted;
        finished.settle();
        if must_rearm && !self.is_closing.get() {
            self.submit_interrupt();
        }
        Ok(())
    }

    #[inline]
    #[expect(
        clippy::panic,
        reason = "without this read, no other thread could wake the runtime any more"
    )]
    fn submit_interrupt(&self) {
        let mut buffer = self.interrupt_buffer.borrow_mut();
        let entry = opcode::Read::new(
            types::Fd(self.interrupt_eventfd.as_raw_fd()),
            buffer.as_mut_ptr(),
            INTERRUPT_LEN,
        )
        .build()
        .user_data(INTERRUPT_KEY);

        if let Err(err) = self.push_entry(&entry) {
            panic!("io_uring: failed to submit interrupt task: {err}");
        }
        self.is_interrupt_armed.set(true);
    }
}

impl DriverState {
    /// Records the completion with `key`.
    #[inline]
    fn finish(&mut self, key: u64, result: i32, finished: &mut Finished) {
        match key {
            INTERRUPT_KEY => {
                finished.is_interrupted = true;
                return;
            }
            TIMEOUT_KEY | CANCEL_KEY => return,
            _ => {}
        }

        let token = UringDriver::decode_token(key);
        let kind = key & KEY_KIND_MASK;
        if kind != COMPLETION_KEY_KIND {
            // Wake the side whose poll this was: the registration's other
            // poll, if armed, is still in flight.
            match self.registrations.get_mut(token) {
                Some(HandleRegistration::Poll(registration)) => {
                    let side = registration.side(kind == POLL_WRITE_KEY_KIND);
                    if let PollSide::Armed(waker) = std::mem::replace(side, PollSide::Idle) {
                        finished.wakers.push(waker);
                    }
                }
                Some(HandleRegistration::Closing(polls @ 2..)) => *polls -= 1,
                Some(HandleRegistration::Closing(_)) => {
                    self.registrations.remove(token);
                }
                Some(HandleRegistration::Completion) | None => {}
            }
            return;
        }

        let Some(completion) = self.completions.get_mut(token) else {
            return;
        };
        match std::mem::replace(completion, Completion::Done(result)) {
            Completion::Waiting(waker) => finished.wakers.push(waker),
            Completion::Done(_) => {}
            Completion::Abandoned { late, state } => {
                self.completions.remove(token);
                finished.abandoned.push((late, result, state));
            }
        }
    }
}

impl Driver for UringDriver {
    type Interruptor = UringInterruptor;

    #[inline]
    #[expect(
        clippy::panic,
        reason = "a ring that takes no operations is broken, and `flush` returns no error"
    )]
    fn flush(&self) {
        match self.collect_completions(false, None) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => panic!("io_uring submit failed while processing I/O completions: {err}"),
        }
    }

    #[inline]
    #[expect(
        clippy::panic,
        reason = "a runtime whose driver cannot wait can only spin, and `wait` returns no error"
    )]
    fn wait(&self, timeout: Option<Duration>) {
        match self.collect_completions(true, timeout) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => panic!("io_uring submit_and_wait failed while waiting for I/O: {err}"),
        }
    }

    #[inline]
    fn get_interruptor(&self) -> Self::Interruptor {
        UringInterruptor {
            eventfd: Arc::clone(&self.interrupt_eventfd),
        }
    }

    #[inline]
    fn register_handle_with_mode(
        &self,
        handle: &InnerRawHandle,
        // Each poll says what it waits for (`submit_poll`).
        _interest: Interest,
        mode: RegistrationMode,
    ) -> Result<Token, io::Error> {
        let mut state = self.state.borrow_mut();
        let entry = state.registrations.vacant_entry();
        let token = Token(entry.key());

        match mode {
            RegistrationMode::Completion => {
                entry.insert(HandleRegistration::Completion);
            }
            RegistrationMode::Poll => {
                entry.insert(HandleRegistration::Poll(PollRegistration {
                    fd: handle.handle,
                    read: PollSide::Idle,
                    write: PollSide::Idle,
                }));
            }
        }

        Ok(token)
    }

    #[inline]
    fn deregister_handle(&self, handle: &InnerRawHandle) -> Result<(), io::Error> {
        let token = handle.token;
        let removed = {
            let mut state = self.state.borrow_mut();
            let Some(registration) = state.registrations.get_mut(token.0) else {
                return Err(unregistered(token));
            };
            let armed = match registration {
                HandleRegistration::Poll(registration) => [&registration.read, &registration.write]
                    .into_iter()
                    .filter(|side| matches!(side, PollSide::Armed(_)))
                    .count(),
                // Every operation holds the handle, so they have all ended or are abandoned.
                HandleRegistration::Completion | HandleRegistration::Closing(_) => 0,
            };
            if armed == 0 {
                state.registrations.remove(token.0)
            } else {
                std::mem::replace(registration, HandleRegistration::Closing(armed))
            }
        };

        let mut result = Ok(());
        // A poll holds the file, and with it the connection, open.
        if let HandleRegistration::Poll(PollRegistration { read, write, .. }) = removed {
            for (side, is_write) in [(read, false), (write, true)] {
                if let PollSide::Armed(_waker) = side {
                    // The other poll has to end also if this fails.
                    let canceled = self.cancel(Self::encode_poll_key(token, is_write));
                    result = result.and(canceled);
                }
            }
        }
        result
    }

    #[inline]
    fn supports_completion(&self) -> bool {
        true
    }

    #[inline]
    fn submit_poll(
        &self,
        handle: &InnerRawHandle,
        waker: Waker,
        interest: Interest,
    ) -> Result<(), io::Error> {
        let token = handle.token;
        let is_write = interest.is_writable();
        let fd = {
            let mut state = self.state.borrow_mut();
            let registration = match state.registrations.get_mut(token.0) {
                Some(HandleRegistration::Poll(registration)) => registration,
                Some(HandleRegistration::Completion) => {
                    return Err(io::Error::new(
                        ErrorKind::Unsupported,
                        format!(
                            "I/O token {} is registered for completion mode, not poll mode",
                            token.0
                        ),
                    ));
                }
                Some(HandleRegistration::Closing(_)) | None => return Err(unregistered(token)),
            };
            if let PollSide::Armed(armed) = registration.side(is_write) {
                let replaced = replace_waker(armed, &waker);
                drop(state);
                drop(replaced);
                return Ok(());
            }
            registration.fd
        };

        let entry = opcode::PollAdd::new(types::Fd(fd), Self::interest_to_poll_mask(interest))
            .build()
            .user_data(Self::encode_poll_key(token, is_write));
        self.push_entry(&entry)?;
        if let Some(HandleRegistration::Poll(registration)) =
            self.state.borrow_mut().registrations.get_mut(token.0)
        {
            *registration.side(is_write) = PollSide::Armed(waker);
        }
        Ok(())
    }

    #[inline]
    fn submit_completion<O>(&self, op: &mut O, waker: Waker) -> Result<usize, io::Error>
    where
        O: crate::op::Op,
    {
        let token = self
            .state
            .borrow_mut()
            .completions
            .insert(Completion::Waiting(waker));
        let pushed = op
            .build_completion_entry(Self::encode_completion_key(token))
            .and_then(|entry| self.push_entry(&entry));
        if let Err(error) = pushed {
            let _unused = self.state.borrow_mut().completions.remove(token);
            return Err(error);
        }
        Ok(token)
    }

    #[inline]
    #[expect(
        clippy::unreachable,
        reason = "another result would let the caller use memory that the kernel still writes to"
    )]
    fn poll_completion(&self, token: usize, waker: &Waker) -> Poll<i32> {
        let mut state = self.state.borrow_mut();
        match state.completions.get_mut(token) {
            Some(Completion::Done(result)) => {
                let result = *result;
                state.completions.remove(token);
                Poll::Ready(result)
            }
            Some(Completion::Waiting(waiting)) => {
                let replaced = replace_waker(waiting, waker);
                drop(state);
                drop(replaced);
                Poll::Pending
            }
            Some(Completion::Abandoned { .. }) | None => {
                unreachable!("nobody waits for a dropped operation")
            }
        }
    }

    #[inline]
    #[expect(
        clippy::indexing_slicing,
        clippy::panic,
        reason = "a drop returns no error, and the kernel could use the memory of the operation for ever"
    )]
    fn abandon_completion(&self, token: usize, late: LateResult, state: Box<dyn Any>) {
        let mut driver_state = self.state.borrow_mut();
        let completion = &mut driver_state.completions[token];
        if let Completion::Done(result) = *completion {
            driver_state.completions.remove(token);
            drop(driver_state);
            late.settle(result);
            drop(state);
            return;
        }
        let _waiting = std::mem::replace(completion, Completion::Abandoned { late, state });
        drop(driver_state);
        if let Err(error) = self.cancel(Self::encode_completion_key(token)) {
            panic!("io_uring: failed to cancel an operation: {error}");
        }
    }
}

fn unregistered(token: Token) -> io::Error {
    io::Error::new(
        ErrorKind::NotFound,
        format!("I/O token {} is not registered with this driver", token.0),
    )
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::os::fd::AsRawFd;

    use crate::driver::{AnyDriver, AnyInterruptor};

    fn driver() -> AnyDriver {
        AnyDriver::new_uring().expect("io_uring should be available")
    }

    // Requirement: a thread that wakes a runtime while it goes must not write to a file or a
    // connection that was opened meanwhile and got the number of the closed descriptor.
    #[cfg_attr(miri, ignore)]
    #[test]
    fn the_wakeup_descriptor_outlives_the_driver() {
        let driver = driver();
        let interruptor = driver.get_interruptor();
        let AnyInterruptor::IoUring(uring) = &interruptor else {
            panic!("the driver should be io_uring");
        };
        let used = uring.eventfd.as_raw_fd();
        drop(driver);
        let opened: Vec<File> = (0..8).map(|_| File::open("/dev/null").unwrap()).collect();
        assert!(opened.iter().all(|file| file.as_raw_fd() != used));
        interruptor.interrupt();
    }

    #[cfg_attr(miri, ignore)]
    #[test]
    fn a_ring_that_cannot_be_created_leaves_no_descriptor() {
        let count = || {
            std::fs::read_dir("/proc/self/fd")
                .unwrap()
                .filter_map(|entry| std::fs::read_link(entry.ok()?.path()).ok())
                .filter(|target| target.to_string_lossy().contains("eventfd"))
                .count()
        };
        let before = count();
        for _ in 0..100 {
            assert!(AnyDriver::new_uring_with_entries(u32::MAX).is_err());
        }
        assert!(count() < before + 100);
    }
}
