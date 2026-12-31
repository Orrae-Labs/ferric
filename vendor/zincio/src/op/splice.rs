use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd};
use std::rc::Rc;
use std::task::{ready, Context, Poll};

use mio::Interest;

use crate::driver::{AnyDriver, LateResult};
use crate::fd_inner::InnerRawHandle;
use crate::op::in_flight::{poll_submitted, InFlight, SubmitOp};
use crate::op::io_util::poll_result_or_wait;
use crate::op::Op;
use crate::sys::{completion_result, syscall_result};

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct SpliceOp<'a> {
    fd_in: BorrowedFd<'a>,
    fd_out: &'a InnerRawHandle,
    len: usize,
    /// Copies of both descriptors. The system looks them up in a thread of its own, and by then the
    /// original ones can be closed and their numbers in use for something else.
    submitted: Option<(OwnedFd, OwnedFd)>,
    in_flight: Option<InFlight>,
}

impl<'a> SpliceOp<'a> {
    #[inline]
    pub(crate) const fn new(fd_in: BorrowedFd<'a>, fd_out: &'a InnerRawHandle, len: usize) -> Self {
        Self {
            fd_in,
            fd_out,
            len,
            submitted: None,
            in_flight: None,
        }
    }
}

impl Op for SpliceOp<'_> {
    type Output = usize;

    #[inline]
    fn poll_poll(
        &mut self,
        cx: &mut Context<'_>,
        driver: &AnyDriver,
    ) -> Poll<io::Result<Self::Output>> {
        let result = {
            #[expect(
                unsafe_code,
                reason = "system call through libc, which has no safe wrapper"
            )]
            // SAFETY: the system takes null pointers, and looks the descriptors up itself.
            let returned = unsafe {
                libc::splice(
                    self.fd_in.as_raw_fd(),
                    std::ptr::null_mut(),
                    self.fd_out.handle,
                    std::ptr::null_mut(),
                    self.len,
                    libc::SPLICE_F_NONBLOCK,
                )
            };
            syscall_result(returned)
        };

        poll_result_or_wait(result, self.fd_out, cx, driver, Interest::WRITABLE)
    }

    #[inline]
    fn poll_completion(
        &mut self,
        cx: &mut Context<'_>,
        driver: &Rc<AnyDriver>,
    ) -> Poll<io::Result<Self::Output>> {
        let result = ready!(poll_submitted(self, cx, driver))?;
        Poll::Ready(completion_result(result))
    }

    #[inline]
    fn build_completion_entry(
        &mut self,
        user_data: u64,
    ) -> Result<io_uring::squeue::Entry, io::Error> {
        use io_uring::{opcode, types};

        #[expect(unsafe_code, reason = "the handle holds a bare descriptor")]
        // SAFETY: the owner of a registered handle keeps its descriptor open, and the operation
        // borrows the handle.
        let fd_out = unsafe { BorrowedFd::borrow_raw(self.fd_out.handle) };
        let (fd_in, fd_out) = self.submitted.insert((
            self.fd_in.try_clone_to_owned()?,
            fd_out.try_clone_to_owned()?,
        ));

        let entry = opcode::Splice::new(
            types::Fd(fd_in.as_raw_fd()),
            -1,
            types::Fd(fd_out.as_raw_fd()),
            -1,
            u32::try_from(self.len).map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "integer conversion out of range",
                )
            })?,
        )
        .build()
        .user_data(user_data);

        Ok(entry)
    }
}

impl SubmitOp for SpliceOp<'_> {
    #[inline]
    fn in_flight(&mut self) -> &mut Option<InFlight> {
        &mut self.in_flight
    }
}

impl Drop for SpliceOp<'_> {
    #[inline]
    fn drop(&mut self) {
        if let Some(in_flight) = self.in_flight.take() {
            in_flight.abandon(LateResult::Nothing, self.submitted.take());
        }
    }
}
