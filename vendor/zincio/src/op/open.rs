use std::ffi::CString;
use std::io;
use std::os::fd::RawFd;
use std::rc::Rc;
use std::task::{ready, Context, Poll};

use crate::driver::{AnyDriver, LateResult};
use crate::op::in_flight::{poll_submitted, InFlight, SubmitOp};
use crate::op::Op;

pub(super) type OpenRawHandle = RawFd;

pub(crate) struct OpenOp {
    path: CString,
    flags: i32,
    mode: libc::mode_t,
    in_flight: Option<InFlight>,
}

impl OpenOp {
    #[inline]
    pub(crate) const fn new(path: CString, flags: i32, mode: libc::mode_t) -> Self {
        Self {
            path,
            flags,
            mode,
            in_flight: None,
        }
    }
}

impl Op for OpenOp {
    type Output = OpenRawHandle;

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
            Poll::Ready(Ok(result as RawFd))
        }
    }

    #[inline]
    fn build_completion_entry(
        &mut self,
        user_data: u64,
    ) -> Result<io_uring::squeue::Entry, io::Error> {
        use io_uring::{opcode, types};

        let entry = opcode::OpenAt::new(types::Fd(libc::AT_FDCWD), self.path.as_ptr())
            .flags(self.flags)
            .mode(self.mode)
            .build()
            .user_data(user_data);

        Ok(entry)
    }
}

impl SubmitOp for OpenOp {
    #[inline]
    fn in_flight(&mut self) -> &mut Option<InFlight> {
        &mut self.in_flight
    }
}

impl Drop for OpenOp {
    #[inline]
    fn drop(&mut self) {
        if let Some(in_flight) = self.in_flight.take() {
            in_flight.abandon(LateResult::Descriptor, std::mem::take(&mut self.path));
        }
    }
}
