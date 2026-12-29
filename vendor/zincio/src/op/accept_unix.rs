use std::io;
use std::os::fd::{AsFd, FromRawFd, OwnedFd};
use std::rc::Rc;
use std::task::{ready, Context, Poll};

use mio::Interest;

use crate::driver::AnyDriver;
use crate::fd_inner::InnerRawHandle;
use crate::op::in_flight::{poll_submitted, InFlight, SubmitOp};
#[cfg(target_os = "linux")]
use crate::op::late_accept::LateAcceptWaiter;
use crate::op::Op;
use crate::sys::set_cloexec;

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct AcceptUnixOp<'a> {
    handle: &'a InnerRawHandle,
    in_flight: Option<InFlight>,
    #[cfg(target_os = "linux")]
    late: LateAcceptWaiter<'a>,
}

impl<'a> AcceptUnixOp<'a> {
    #[inline]
    pub(crate) fn new(handle: &'a InnerRawHandle) -> Self {
        Self {
            handle,
            in_flight: None,
            #[cfg(target_os = "linux")]
            late: LateAcceptWaiter::new(handle),
        }
    }
}

impl Op for AcceptUnixOp<'_> {
    type Output = OwnedFd;

    #[inline]
    fn poll_poll(
        &mut self,
        cx: &mut Context<'_>,
        driver: &AnyDriver,
    ) -> Poll<io::Result<Self::Output>> {
        #[cfg(syscall_accept4)]
        // SAFETY: the call may leave out the address of the peer.
        #[expect(
            unsafe_code,
            reason = "system call through libc, which has no safe wrapper"
        )]
        let accepted_fd = unsafe {
            libc::accept4(
                self.handle.handle,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            )
        };
        #[cfg(not(syscall_accept4))]
        // SAFETY: the call may leave out the address of the peer.
        #[expect(
            unsafe_code,
            reason = "system call through libc, which has no safe wrapper"
        )]
        let accepted_fd = unsafe {
            libc::accept(
                self.handle.handle,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if accepted_fd == -1 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::WouldBlock {
                if let Err(err) =
                    driver.submit_poll(self.handle, cx.waker().clone(), Interest::READABLE)
                {
                    return Poll::Ready(Err(err));
                }
                return Poll::Pending;
            }
            return Poll::Ready(Err(error));
        }

        // SAFETY: `accept` has just returned this descriptor, and nothing else has it.
        #[expect(
            unsafe_code,
            reason = "the system returns a bare descriptor, and only the caller knows that it owns it"
        )]
        let socket = unsafe { OwnedFd::from_raw_fd(accepted_fd) };
        // `accept4` has set close-on-exec already.
        #[cfg(not(syscall_accept4))]
        set_cloexec(socket.as_fd())?;

        Poll::Ready(Ok(socket))
    }

    #[inline]
    fn poll_completion(
        &mut self,
        cx: &mut Context<'_>,
        driver: &Rc<AnyDriver>,
    ) -> Poll<io::Result<Self::Output>> {
        #[cfg(target_os = "linux")]
        if let Some(socket) = self.late.take(cx) {
            return Poll::Ready(Ok(socket));
        }
        let result = ready!(poll_submitted(self, cx, driver))?;

        if result < 0 {
            return Poll::Ready(Err(io::Error::from_raw_os_error(-result)));
        }

        // SAFETY: the completion of the accept has just returned this descriptor,
        // and nothing else has it.
        #[expect(
            unsafe_code,
            reason = "the system returns a bare descriptor, and only the caller knows that it owns it"
        )]
        let socket = unsafe { OwnedFd::from_raw_fd(result) };
        set_cloexec(socket.as_fd())?;

        Poll::Ready(Ok(socket))
    }

    #[cfg(target_os = "linux")]
    #[inline]
    fn build_completion_entry(
        &mut self,
        user_data: u64,
    ) -> Result<io_uring::squeue::Entry, io::Error> {
        use io_uring::{opcode, types};

        let entry = opcode::Accept::new(
            types::Fd(self.handle.handle),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
        .flags(libc::SOCK_CLOEXEC)
        .build()
        .user_data(user_data);
        Ok(entry)
    }
}

impl SubmitOp for AcceptUnixOp<'_> {
    #[inline]
    fn in_flight(&mut self) -> &mut Option<InFlight> {
        &mut self.in_flight
    }
}

impl Drop for AcceptUnixOp<'_> {
    #[inline]
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        if let Some(in_flight) = self.in_flight.take() {
            in_flight.abandon(self.late.late_result(), ());
        }
    }
}
