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
            if returned == -1 {
                Err(io::Error::last_os_error())
            } else {
                Ok(usize::try_from(returned).expect("bytes transferred fit in usize"))
            }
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

        if result < 0 {
            Poll::Ready(Err(io::Error::from_raw_os_error(-result)))
        } else {
            Poll::Ready(Ok(
                usize::try_from(result).expect("bytes transferred fit in usize")
            ))
        }
    }

    #[inline]
    fn build_completion_entry(
        &mut self,
        user_data: u64,
    ) -> Result<io_uring::squeue::Entry, io::Error> {
        use io_uring::{opcode, types};

        // SAFETY: the descriptor of a handle stays open while the handle is borrowed.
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
