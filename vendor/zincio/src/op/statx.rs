use std::ffi::CString;
use std::io;
use std::mem::MaybeUninit;
use std::rc::Rc;
use std::task::{ready, Context, Poll};

use crate::driver::{AnyDriver, LateResult};
use crate::op::in_flight::{poll_submitted, InFlight, SubmitOp};
use crate::op::Op;
use crate::sys::completion_result;

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct StatxOp {
    dirfd: libc::c_int,
    pathname: CString,
    flags: libc::c_int,
    mask: libc::c_uint,
    statxbuf: Option<Box<MaybeUninit<libc::statx>>>,
    in_flight: Option<InFlight>,
}

impl StatxOp {
    #[inline]
    pub(crate) const fn new(
        dirfd: libc::c_int,
        pathname: CString,
        flags: libc::c_int,
        mask: libc::c_uint,
    ) -> Self {
        Self {
            dirfd,
            pathname,
            flags,
            mask,
            statxbuf: None,
            in_flight: None,
        }
    }
}

impl Op for StatxOp {
    type Output = libc::statx;

    #[inline]
    fn poll_completion(
        &mut self,
        cx: &mut Context<'_>,
        driver: &Rc<AnyDriver>,
    ) -> Poll<io::Result<Self::Output>> {
        let result = ready!(poll_submitted(self, cx, driver))?;

        completion_result(result)?;
        let statxbuf = self
            .statxbuf
            .take()
            .ok_or_else(|| io::Error::other("statx completion missing its buffer"))?;
        // SAFETY: the kernel has filled the whole structure, because the operation has succeeded.
        #[expect(unsafe_code, reason = "the kernel fills the result")]
        let statx = unsafe { *statxbuf.assume_init() };
        Poll::Ready(Ok(statx))
    }

    #[inline]
    fn build_completion_entry(
        &mut self,
        user_data: u64,
    ) -> Result<io_uring::squeue::Entry, io::Error> {
        use io_uring::{opcode, types};

        let statxbuf = self.statxbuf.get_or_insert_with(Box::new_uninit);

        let entry = opcode::Statx::new(
            types::Fd(self.dirfd),
            self.pathname.as_ptr(),
            statxbuf.as_mut_ptr().cast::<types::statx>(),
        )
        .flags(self.flags as _)
        .mask(self.mask)
        .build()
        .user_data(user_data);

        Ok(entry)
    }
}

impl SubmitOp for StatxOp {
    #[inline]
    fn in_flight(&mut self) -> &mut Option<InFlight> {
        &mut self.in_flight
    }
}

impl Drop for StatxOp {
    #[inline]
    fn drop(&mut self) {
        if let Some(in_flight) = self.in_flight.take() {
            let state = (std::mem::take(&mut self.pathname), self.statxbuf.take());
            in_flight.abandon(LateResult::Nothing, state);
        }
    }
}
