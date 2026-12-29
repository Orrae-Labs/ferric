use std::io;
use std::rc::Rc;
use std::task::{ready, Context, Poll};

use crate::driver::{AnyDriver, LateResult};
use crate::fd_inner::InnerRawHandle;
use crate::op::in_flight::{poll_submitted, InFlight, SubmitOp};
use crate::op::Op;
use crate::sys::completion_result;

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct FsyncOp<'a> {
    handle: &'a InnerRawHandle,
    data_only: bool,
    in_flight: Option<InFlight>,
}

impl<'a> FsyncOp<'a> {
    #[inline]
    pub(crate) const fn new(handle: &'a InnerRawHandle, data_only: bool) -> Self {
        Self {
            handle,
            data_only,
            in_flight: None,
        }
    }
}

impl Op for FsyncOp<'_> {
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

        let mut entry_builder = opcode::Fsync::new(types::Fd(self.handle.handle));
        if self.data_only {
            entry_builder = entry_builder.flags(types::FsyncFlags::DATASYNC);
        }
        let entry = entry_builder.build().user_data(user_data);

        Ok(entry)
    }
}

impl SubmitOp for FsyncOp<'_> {
    #[inline]
    fn in_flight(&mut self) -> &mut Option<InFlight> {
        &mut self.in_flight
    }
}

impl Drop for FsyncOp<'_> {
    #[inline]
    fn drop(&mut self) {
        if let Some(in_flight) = self.in_flight.take() {
            in_flight.abandon(LateResult::Nothing, ());
        }
    }
}
