//! The `io_uring` driver.
//!
//! These parts of `io_uring` are not used, for the reasons given. The times are from Linux 6.18
//! over the loopback device, where a new HTTP/1.1 connection with one small response takes about
//! 60 us of the processor.
//!
//! - Multishot accept: see `AcceptOp`.
//! - Multishot receive: the kernel would go on to receive data that nobody has asked for yet, so
//!   a slow reader could no longer slow down its peer. It is also no faster than one receive at a
//!   time into a buffer that the kernel picks, as here. Both cost as much as a buffer for each
//!   connection as long as the shared buffers fit into the cache of the processor: with 1 MiB of
//!   them there is no clear difference, and with 8 MiB or more a message took 10% to 50% longer.
//! - Waiting for data before the first try to receive (`IORING_RECVSEND_POLL_FIRST`): a request
//!   took as much of the processor with it on 64 connections, and about 5% more on 1,000.
//! - Sends through the ring: the kernel needs the data until the send is over, so it has to be
//!   copied first. For 850 bytes on 64 connections at once, a send takes 4.2 us either way. For
//!   16 KiB, it takes 7.0 us instead of 4.9 us.
//! - Zero-copy sends (`IORING_OP_SENDMSG_ZC`): tried for TLS responses, in sends of 64 KiB, with a
//!   packet filter that confirmed the data in place of a client. The kernel no longer copied the
//!   data, which had taken 4% to 8% of the time. But an encrypted record keeps its memory until
//!   the client has confirmed it, so the next one goes to memory that is not in the cache. With 1
//!   connection there was no clear difference. With 32, a response took 1.2 times as much of the
//!   processor, with 200 1.5 times. Files without TLS go out with `sendfile`. Others saw a gain
//!   without encryption, on network cards of 400 Gbit/s (<https://arxiv.org/abs/2512.04859>).
//! - Registered descriptors: the sends above did not get faster with them.
//! - A registered ring descriptor: the `io-uring` crate cannot use one through
//!   `IoUring::submitter`.
//! - Receiving UDP through the ring: `recvmmsg` with generic receive offload already takes many
//!   packets at once. It makes up less than 2% of the time that a server spends on HTTP/3.
//! - Polling by a kernel thread (`IORING_SETUP_SQPOLL`) and busy polling of the network card
//!   (`IORING_REGISTER_NAPI`): they keep a processor busy while there is nothing to do.
//! - Messages between rings (`IORING_OP_MSG_RING`): a wakeup has to work from threads that have no
//!   ring, which an event descriptor does.

mod buffers;

use std::any::Any;
use std::cell::{Cell, RefCell};
use std::io::{self, ErrorKind};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::rc::Rc;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use io_uring::types::{SubmitArgs, Timespec};
use io_uring::{cqueue, opcode, squeue, types, IoUring};
use mio::{Interest, Token};
use slab::Slab;
use smallvec::SmallVec;
use tokio::io::ReadBuf;

use self::buffers::{ReceiveBuffers, Received};
use crate::driver::{replace_waker, Interruptor, LateResult};
use crate::sys::syscall_result;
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
const RECEIVE_KEY_KIND: u64 = 3;

// No token is this large.
const INTERRUPT_KEY: u64 = u64::MAX;
const CANCEL_KEY: u64 = u64::MAX - 1;

/// The size of the counter that an event descriptor gives.
const INTERRUPT_LEN: u32 = u64::BITS / 8;

/// How long a driver that goes waits for the operations that it has canceled. They end at once,
/// except for access to a file that has begun already.
const TEARDOWN_LIMIT: Duration = Duration::from_secs(1);

/// Sets up a ring that one thread uses.
///
/// This needs Linux 6.1. Completions wait there until this thread asks for them, all at once, and
/// do not interrupt it. Without that, epoll is faster.
pub(super) fn build_ring(entries: u32) -> io::Result<IoUring> {
    let mut linux_6_1 = IoUring::builder();
    linux_6_1
        .setup_single_issuer()
        .setup_defer_taskrun()
        .setup_taskrun_flag()
        .setup_submit_all();
    #[cfg(io_uring_0_7)]
    {
        let mut linux_6_6 = linux_6_1.clone();
        linux_6_6.setup_no_sqarray();
        if let Ok(ring) = linux_6_6.build(entries) {
            return Ok(ring);
        }
    }
    linux_6_1.build(entries)
}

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
        #[expect(
            unsafe_code,
            reason = "system call through libc, which has no safe wrapper"
        )]
        // SAFETY: `value` is valid for reads of its size, and the descriptor is open.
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

/// What the last read of a socket has left. See [`UringDriver::poll_receive`].
enum Receive {
    Idle {
        /// Whether a read is likely to find data at once.
        has_more: bool,
    },
    /// The kernel waits for data, and wakes this when it has some.
    Waiting(Waker),
    /// There is data that the task has not read yet.
    Data { received: Received, has_more: bool },
    /// The peer sends nothing more (zero), or the read failed (a negated error code).
    Ended(i32),
}

struct PollRegistration {
    fd: RawFd,
    read: PollSide,
    write: PollSide,
    receive: Receive,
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

/// A completion, copied out of the queue.
#[derive(Clone, Copy)]
struct Outcome {
    key: u64,
    result: i32,
    flags: u32,
}

impl Outcome {
    #[inline]
    fn new(cqe: &cqueue::Entry) -> Self {
        Self {
            key: cqe.user_data(),
            result: cqe.result(),
            flags: cqe.flags(),
        }
    }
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
    /// Shared only to keep them if the kernel still needs them after the driver is gone.
    buffers: Rc<ReceiveBuffers>,
    /// How many reads can get one of the buffers.
    receiving: usize,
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
    /// Completions that had to make room in the completion queue before their turn.
    early: RefCell<Vec<Outcome>>,
    interrupt_eventfd: Arc<OwnedFd>,
    interrupt_buffer: RefCell<Box<[u8; INTERRUPT_LEN as usize]>>,
    /// Whether the kernel can write to `interrupt_buffer`.
    is_interrupt_armed: Cell<bool>,
    /// Whether the driver is being dropped.
    is_closing: Cell<bool>,
    #[cfg(io_uring_0_7)]
    no_iowait: bool,
}

impl Drop for UringDriver {
    /// Waits until the kernel uses none of the memory that the driver owns.
    ///
    /// Each operation and each handle holds the driver, so only abandoned operations, and canceled
    /// polls and reads, are left.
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
            let state = self.state.get_mut();
            let completions = std::mem::take(&mut state.completions);
            let buffers = Rc::clone(&state.buffers);
            let interrupt_buffer = std::mem::take(self.interrupt_buffer.get_mut());
            #[expect(
                clippy::mem_forget,
                reason = "the kernel can still write to this memory"
            )]
            std::mem::forget((completions, buffers, interrupt_buffer));
        }
    }
}

impl UringDriver {
    #[inline]
    pub(crate) fn new(entries: u32) -> Result<Self, io::Error> {
        #[expect(
            unsafe_code,
            reason = "system call through libc, which has no safe wrapper"
        )]
        // SAFETY: `eventfd` takes no pointers and no descriptors.
        let eventfd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        if eventfd < 0 {
            return Err(io::Error::last_os_error());
        }
        #[expect(
            unsafe_code,
            reason = "the system returns a bare descriptor, and only the caller knows that it owns it"
        )]
        // SAFETY: the kernel has just opened this descriptor for the caller, and nothing else
        // knows it.
        let eventfd = unsafe { OwnedFd::from_raw_fd(eventfd) };

        let ring = build_ring(entries)?;
        // Linux 6.15+
        #[cfg(io_uring_0_7)]
        let no_iowait = ring.params().is_feature_no_iowait();
        #[expect(
            unsafe_code,
            reason = "the kernel writes to the buffers for as long as it needs them"
        )]
        // SAFETY: the state that has the buffers is declared after the ring, so the ring is closed
        // first. `drop` leaks the buffers if a read is still in flight.
        let buffers = unsafe { ReceiveBuffers::register(&ring) }?;
        let driver = Self {
            ring: RefCell::new(ring),
            state: RefCell::new(DriverState {
                registrations: Slab::with_capacity(entries as usize),
                completions: Slab::with_capacity(entries as usize),
                buffers: Rc::new(buffers),
                receiving: 0,
            }),
            early: RefCell::default(),
            interrupt_eventfd: Arc::new(eventfd),
            interrupt_buffer: RefCell::new(Box::new([0; INTERRUPT_LEN as usize])),
            is_interrupt_armed: Cell::new(false),
            is_closing: Cell::new(false),
            #[cfg(io_uring_0_7)]
            no_iowait,
        };

        driver.submit_interrupt();

        Ok(driver)
    }

    /// Whether the kernel uses no memory of the driver.
    fn is_unused(&self) -> bool {
        let state = self.state.borrow();
        state.completions.is_empty() && state.receiving == 0 && !self.is_interrupt_armed.get()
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
    const fn encode_receive_key(token: Token) -> u64 {
        ((token.0 as u64) << KEY_KIND_BITS) | RECEIVE_KEY_KIND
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
                        early.extend(ring.completion().map(|cqe| Outcome::new(&cqe)));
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
        let ring = self.ring.borrow();
        let result = match timeout {
            #[cfg(io_uring_0_7)]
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
            Some(timeout) => ring
                .submitter()
                .submit_with_args(1, &SubmitArgs::new().timespec(&timeout.into())),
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
            for outcome in self.early.borrow_mut().drain(..) {
                state.finish(outcome, &mut finished);
            }
            for cqe in self.ring.borrow_mut().completion() {
                state.finish(Outcome::new(&cqe), &mut finished);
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
    /// Records a completion.
    #[inline]
    fn finish(&mut self, outcome: Outcome, finished: &mut Finished) {
        let Outcome { key, result, .. } = outcome;
        match key {
            INTERRUPT_KEY => {
                finished.is_interrupted = true;
                return;
            }
            CANCEL_KEY => return,
            _ => {}
        }

        let token = UringDriver::decode_token(key);
        let kind = key & KEY_KIND_MASK;
        if kind == RECEIVE_KEY_KIND {
            self.finish_receive(token, outcome, finished);
            return;
        }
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

impl DriverState {
    /// Records the completion of a read of the handle with `token`.
    fn finish_receive(&mut self, token: usize, outcome: Outcome, finished: &mut Finished) {
        let Outcome { result, flags, .. } = outcome;
        self.receiving -= 1;
        let received = cqueue::buffer_select(flags).map(|buffer| {
            let len = usize::try_from(result).unwrap_or(0);
            #[expect(
                unsafe_code,
                reason = "only this knows that the numbers come from the kernel"
            )]
            // SAFETY: the kernel gives the buffer and the length of this completion, which is
            // recorded once.
            unsafe {
                ReceiveBuffers::received(buffer, len)
            }
        });
        let outcome = match received {
            Some(received) if result > 0 => Receive::Data {
                received,
                has_more: cqueue::sock_nonempty(flags),
            },
            unused => {
                if let Some(received) = unused {
                    self.buffers.give_back(received);
                }
                Receive::Ended(result)
            }
        };
        let unread = match self.registrations.get_mut(token) {
            Some(HandleRegistration::Poll(registration)) => {
                let waiting = std::mem::replace(&mut registration.receive, outcome);
                if let Receive::Waiting(waker) = waiting {
                    finished.wakers.push(waker);
                }
                return;
            }
            Some(HandleRegistration::Closing(polls @ 2..)) => {
                *polls -= 1;
                outcome
            }
            Some(HandleRegistration::Closing(_)) => {
                self.registrations.remove(token);
                outcome
            }
            Some(HandleRegistration::Completion) | None => outcome,
        };
        self.discard(unread);
    }

    /// Drops what a handle has not read.
    fn discard(&self, receive: Receive) {
        if let Receive::Data { received, .. } = receive {
            self.buffers.give_back(received);
        }
    }
}

impl UringDriver {
    /// Reads from a socket that is registered for readiness.
    ///
    /// If a read would have to wait, the kernel puts the data into one of the shared buffers when
    /// it comes. That needs one system call for all sockets, where a poll needs another one for
    /// each read. There is never more than one read in flight, so a peer cannot send more than the
    /// task reads. While there is more data than one read takes, reads go to the socket directly,
    /// which saves the copy.
    pub(crate) fn poll_receive(
        &self,
        handle: &InnerRawHandle,
        cx: &Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let token = handle.token;
        loop {
            let mut state = self.state.borrow_mut();
            let DriverState {
                registrations,
                buffers,
                ..
            } = &mut *state;
            let Some(HandleRegistration::Poll(registration)) = registrations.get_mut(token.0)
            else {
                return Poll::Ready(Err(unregistered(token)));
            };
            let fd = registration.fd;
            match &mut registration.receive {
                Receive::Waiting(waiting) => {
                    let replaced = replace_waker(waiting, cx.waker());
                    drop(state);
                    drop(replaced);
                    return Poll::Pending;
                }
                Receive::Data { received, has_more } => {
                    buf.put_slice(buffers.take(received, buf.remaining()));
                    if received.is_empty() {
                        let idle = Receive::Idle {
                            has_more: *has_more,
                        };
                        let empty = std::mem::replace(&mut registration.receive, idle);
                        state.discard(empty);
                    }
                    return Poll::Ready(Ok(()));
                }
                Receive::Ended(result) => {
                    let result = *result;
                    // A later read gets the same from the socket.
                    registration.receive = Receive::Idle { has_more: true };
                    match -result {
                        0 => return Poll::Ready(Ok(())),
                        // All buffers are in use, so this waits for readiness instead.
                        libc::ENOBUFS => {
                            drop(state);
                            self.submit_poll(handle, cx.waker().clone(), Interest::READABLE)?;
                            return Poll::Pending;
                        }
                        libc::EINTR | libc::EAGAIN => {}
                        code => return Poll::Ready(Err(io::Error::from_raw_os_error(code))),
                    }
                }
                Receive::Idle { has_more: true } => {
                    let room = buf.remaining();
                    match receive_now(fd, buf) {
                        Ok(read) => {
                            registration.receive = Receive::Idle {
                                // The end of the data is there for every later read.
                                has_more: read == room || read == 0,
                            };
                            return Poll::Ready(Ok(()));
                        }
                        Err(error) if error.kind() == ErrorKind::WouldBlock => {
                            registration.receive = Receive::Idle { has_more: false };
                        }
                        Err(error) if error.kind() == ErrorKind::Interrupted => {}
                        Err(error) => return Poll::Ready(Err(error)),
                    }
                }
                Receive::Idle { has_more: false } => {
                    drop(state);
                    self.submit_receive(token, fd, cx.waker())?;
                    return Poll::Pending;
                }
            }
        }
    }

    /// Has the kernel wait for data on a socket.
    fn submit_receive(&self, token: Token, fd: RawFd, waker: &Waker) -> io::Result<()> {
        let entry = opcode::Recv::new(types::Fd(fd), std::ptr::null_mut(), 0)
            .buf_group(ReceiveBuffers::GROUP)
            .build()
            .flags(squeue::Flags::BUFFER_SELECT)
            .user_data(Self::encode_receive_key(token));
        self.push_entry(&entry)?;
        let mut state = self.state.borrow_mut();
        state.receiving += 1;
        if let Some(HandleRegistration::Poll(registration)) = state.registrations.get_mut(token.0) {
            registration.receive = Receive::Waiting(waker.clone());
        }
        Ok(())
    }
}

/// Reads what a socket that does not block has.
#[expect(
    unsafe_code,
    reason = "the system works on a raw descriptor, and writes to memory that is not initialized yet"
)]
fn receive_now(fd: RawFd, buf: &mut ReadBuf<'_>) -> io::Result<usize> {
    // SAFETY: only the system writes to the free part, and it writes initialized bytes.
    let free = unsafe { buf.unfilled_mut() };
    // SAFETY: `free` is valid for writes of its length.
    let read = unsafe { libc::recv(fd, free.as_mut_ptr().cast(), free.len(), 0) };
    let read = syscall_result(read)?;
    // SAFETY: the system has written this many bytes to the start of the free part.
    unsafe { buf.assume_init(read) };
    buf.advance(read);
    Ok(read)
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
                    receive: Receive::Idle { has_more: false },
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
                HandleRegistration::Poll(PollRegistration {
                    read,
                    write,
                    receive,
                    ..
                }) => [
                    matches!(read, PollSide::Armed(_)),
                    matches!(write, PollSide::Armed(_)),
                    matches!(receive, Receive::Waiting(_)),
                ]
                .into_iter()
                .filter(|is_armed| *is_armed)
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
        // A poll or read holds the file, and with it the connection, open.
        if let HandleRegistration::Poll(PollRegistration {
            read,
            write,
            receive,
            ..
        }) = removed
        {
            if let Receive::Waiting(_waker) = receive {
                result = self.cancel(Self::encode_receive_key(token));
            } else {
                self.state.borrow().discard(receive);
            }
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
            if !is_write {
                match &mut registration.receive {
                    Receive::Idle { .. } => {}
                    Receive::Waiting(waiting) => {
                        let replaced = replace_waker(waiting, &waker);
                        drop(state);
                        drop(replaced);
                        return Ok(());
                    }
                    Receive::Data { .. } | Receive::Ended(_) => {
                        drop(state);
                        waker.wake();
                        return Ok(());
                    }
                }
            }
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
