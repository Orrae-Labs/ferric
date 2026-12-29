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
pub(crate) struct HardLinkOp {
    old_path: CString,
    new_path: CString,
    in_flight: Option<InFlight>,
}

impl HardLinkOp {
    #[inline]
    pub(crate) const fn new(old_path: CString, new_path: CString) -> Self {
        Self {
            old_path,
            new_path,
            in_flight: None,
        }
    }
}

impl Op for HardLinkOp {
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

        let entry = opcode::LinkAt::new(
            types::Fd(libc::AT_FDCWD),
            self.old_path.as_ptr(),
            types::Fd(libc::AT_FDCWD),
            self.new_path.as_ptr(),
        )
        .build()
        .user_data(user_data);

        Ok(entry)
    }
}

impl SubmitOp for HardLinkOp {
    #[inline]
    fn in_flight(&mut self) -> &mut Option<InFlight> {
        &mut self.in_flight
    }
}

impl Drop for HardLinkOp {
    #[inline]
    fn drop(&mut self) {
        if let Some(in_flight) = self.in_flight.take() {
            in_flight.abandon(
                LateResult::Nothing,
                (
                    std::mem::take(&mut self.old_path),
                    std::mem::take(&mut self.new_path),
                ),
            );
        }
    }
}
