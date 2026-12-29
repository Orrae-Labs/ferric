use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::rc::Rc;
use std::task::{Context, Poll};

use mio::Interest;

use crate::driver::{AnyDriver, RegistrationMode};
use crate::fd_inner::InnerRawHandle;
use crate::op::Op;

/// State machine for the pidfd-based waitpid operation.
enum WaitPidState {
    /// The pidfd is not open yet.
    Init,
    /// The pidfd is registered with the driver, which needs it open until `handle` is dropped.
    Waiting {
        handle: InnerRawHandle,
        #[expect(dead_code, reason = "this closes the pidfd, after `handle` is dropped")]
        pidfd: OwnedFd,
    },
    /// The result has been returned.
    Done,
}

/// An async operation that waits for a child process to exit using Linux's
/// `pidfd_open(2)`. The pidfd is registered with the I/O driver so the
/// executor is woken only when the child actually terminates, no signals
/// nor busy-polling.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct WaitPidOp {
    pid: libc::pid_t,
    state: WaitPidState,
}

impl WaitPidOp {
    /// Create a new `WaitPidOp` for the given child PID.
    #[inline]
    pub(crate) const fn new(pid: u32) -> Self {
        Self {
            pid: pid.cast_signed(),
            state: WaitPidState::Init,
        }
    }

    /// Opens a pidfd, which is close-on-exec, with the `pidfd_open` syscall (Linux 5.3+).
    #[inline]
    #[expect(
        unsafe_code,
        reason = "each call goes to the system, with raw descriptors and pointers"
    )]
    pub(crate) fn open_pidfd(pid: libc::pid_t) -> io::Result<OwnedFd> {
        // SAFETY: `pidfd_open` takes a process ID and flags, and no pointer.
        let result = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0 as libc::c_uint) };
        if result < 0 {
            return Err(io::Error::last_os_error());
        }
        let descriptor = RawFd::try_from(result).map_err(io::Error::other)?;
        // SAFETY: the kernel has just opened this descriptor for the caller, and nothing else
        // knows it.
        Ok(unsafe { OwnedFd::from_raw_fd(descriptor) })
    }

    /// Takes the exit status of the child, or returns `None` while it runs.
    #[inline]
    fn reap(pid: libc::pid_t) -> io::Result<Option<i32>> {
        let mut status: libc::c_int = 0;
        // SAFETY: `status` is valid for writes during the call.
        #[expect(
            unsafe_code,
            reason = "system call through libc, which has no safe wrapper"
        )]
        let reaped = unsafe { libc::waitpid(pid, &raw mut status, libc::WNOHANG) };
        match reaped {
            0 => Ok(None),
            _ if reaped < 0 => Err(io::Error::last_os_error()),
            _ => Ok(Some(status)),
        }
    }

    /// Registers for the exit of the child before it looks whether the child has exited, so an
    /// exit in between still wakes the task.
    fn poll_exit(&mut self, cx: &Context<'_>, driver: &AnyDriver) -> Poll<io::Result<i32>> {
        if matches!(self.state, WaitPidState::Done) {
            return Poll::Ready(Err(io::Error::other("WaitPidOp already completed")));
        }
        if matches!(self.state, WaitPidState::Init) {
            let pidfd = Self::open_pidfd(self.pid)?;
            // A pidfd can only be polled, also with io_uring.
            let handle = InnerRawHandle::new_with_mode(
                pidfd.as_raw_fd(),
                Interest::READABLE,
                RegistrationMode::Poll,
            )?;
            self.state = WaitPidState::Waiting { handle, pidfd };
        }
        if let WaitPidState::Waiting { handle, .. } = &self.state {
            driver.submit_poll(handle, cx.waker().clone(), Interest::READABLE)?;
        }
        let Some(status) = Self::reap(self.pid).transpose() else {
            return Poll::Pending;
        };
        self.state = WaitPidState::Done;
        Poll::Ready(status)
    }
}

impl Op for WaitPidOp {
    type Output = i32; // raw waitpid status

    #[inline]
    fn poll_poll(
        &mut self,
        cx: &mut Context<'_>,
        driver: &AnyDriver,
    ) -> Poll<io::Result<Self::Output>> {
        self.poll_exit(cx, driver)
    }

    #[inline]
    fn poll_completion(
        &mut self,
        cx: &mut Context<'_>,
        driver: &Rc<AnyDriver>,
    ) -> Poll<io::Result<Self::Output>> {
        self.poll_exit(cx, driver)
    }
}
