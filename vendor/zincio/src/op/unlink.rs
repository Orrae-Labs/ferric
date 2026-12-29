use std::ffi::CString;
use std::io;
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
pub(crate) struct UnlinkOp {
    path: CString,
    in_flight: Option<InFlight>,
    is_dir: bool,
}

impl UnlinkOp {
    #[inline]
    pub(crate) const fn new(path: CString, is_dir: bool) -> Self {
        Self {
            path,
            in_flight: None,
            is_dir,
        }
    }
}

impl Op for UnlinkOp {
    type Output = ();

    #[inline]
    fn poll_completion(
        &mut self,
        cx: &mut Context<'_>,
        driver: &Rc<AnyDriver>,
    ) -> Poll<io::Result<Self::Output>> {
        let result = ready!(poll_submitted(self, cx, driver))?;
        Poll::Ready(completion_result(result).map(drop))
    }

    #[inline]
    fn build_completion_entry(
        &mut self,
        user_data: u64,
    ) -> Result<io_uring::squeue::Entry, io::Error> {
        use io_uring::{opcode, types};

        // AT_Unlink flag is passed as the flags parameter to unlinkat
        let entry = opcode::UnlinkAt::new(types::Fd(libc::AT_FDCWD), self.path.as_ptr())
            .flags(if self.is_dir { libc::AT_REMOVEDIR } else { 0 })
            .build()
            .user_data(user_data);

        Ok(entry)
    }
}

impl SubmitOp for UnlinkOp {
    #[inline]
    fn in_flight(&mut self) -> &mut Option<InFlight> {
        &mut self.in_flight
    }
}

impl Drop for UnlinkOp {
    #[inline]
    fn drop(&mut self) {
        if let Some(in_flight) = self.in_flight.take() {
            in_flight.abandon(LateResult::Nothing, std::mem::take(&mut self.path));
        }
    }
}
