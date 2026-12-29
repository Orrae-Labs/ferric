use std::any::Any;
use std::io;
use std::rc::Rc;
use std::task::{ready, Context, Poll};

use crate::driver::{AnyDriver, CompletionCode, LateResult};
use crate::op::Op;

/// An operation that the operating system works on, from the submission until its result is taken.
///
/// During this time, the operating system uses the buffer, the address and the descriptor of the
/// operation. The operation keeps them while it lives. If it is dropped before, [`abandon`] gives
/// them to the driver that it was submitted to, which keeps them until the system is done.
///
/// [`abandon`]: Self::abandon
pub(super) struct InFlight {
    driver: Rc<AnyDriver>,
    token: usize,
}

impl InFlight {
    /// Gives up the result, and gives everything that the operating system may still use to the
    /// driver. A descriptor of the operation can be closed after this.
    ///
    /// `late` says what to do with a result that comes nevertheless.
    #[inline]
    pub(crate) fn abandon(self, late: LateResult, state: impl Any) {
        self.driver
            .abandon_completion(self.token, late, Box::new(state));
    }
}

/// An operation that can be submitted. If it is dropped with something [in flight], it must
/// [abandon] it.
///
/// [in flight]: Self::in_flight
/// [abandon]: InFlight::abandon
pub(super) trait SubmitOp: Op {
    fn in_flight(&mut self) -> &mut Option<InFlight>;
}

/// Submits the operation at the first call, and returns its result once it is there. A negative
/// result is an error code.
#[inline]
pub(super) fn poll_submitted<O: SubmitOp>(
    op: &mut O,
    cx: &Context<'_>,
    driver: &Rc<AnyDriver>,
) -> Poll<io::Result<CompletionCode>> {
    let Some(in_flight) = op.in_flight() else {
        let token = driver.submit_completion(op, cx.waker().clone())?;
        *op.in_flight() = Some(InFlight {
            driver: Rc::clone(driver),
            token,
        });
        return Poll::Pending;
    };
    let result = ready!(in_flight
        .driver
        .poll_completion(in_flight.token, cx.waker()));
    *op.in_flight() = None;
    Poll::Ready(Ok(result))
}
