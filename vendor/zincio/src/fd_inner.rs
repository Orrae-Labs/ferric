#[cfg(target_os = "linux")]
use std::cell::OnceCell;
use std::io::{self, IoSlice};
use std::rc::Rc;
use std::task::{ready, Context, Poll};

use mio::{Interest, Token};
use tokio::io::ReadBuf;

#[cfg(windows)]
use crate::driver::PortAssociation;
#[cfg(target_os = "linux")]
use crate::op::LateAccepts;
use crate::{
    driver::{AnyDriver, RegistrationMode},
    executor::current_driver,
    io::{IoBufTemporaryPoll, IoVectoredBufTemporaryPoll},
    op::{Op, ReadOp, WritevOp},
};

#[cfg(unix)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) type RawOsHandle = std::os::fd::RawFd;
#[cfg(windows)]
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum RawOsHandle {
    Socket(std::os::windows::io::RawSocket),
    #[cfg_attr(
        not(feature = "fs"),
        expect(dead_code, reason = "only files have such a handle")
    )]
    Handle(std::os::windows::io::RawHandle),
}

/// The token of a handle that is not registered. No registration has it.
const UNREGISTERED: Token = Token(usize::MAX);

pub struct InnerRawHandle {
    pub(crate) handle: RawOsHandle,
    pub(crate) token: Token,
    interest: Interest,
    mode: RegistrationMode,
    driver: Rc<AnyDriver>,
    #[cfg(target_os = "linux")]
    late_accepts: OnceCell<Rc<LateAccepts>>,
    #[cfg(windows)]
    pub(crate) association: PortAssociation,
}

impl InnerRawHandle {
    #[inline]
    pub(crate) fn new(handle: RawOsHandle, interest: Interest) -> Result<Self, io::Error> {
        let default_mode = if current_driver()
            .as_ref()
            .is_some_and(|driver| driver.supports_completion())
        {
            RegistrationMode::Completion
        } else {
            RegistrationMode::Poll
        };

        Self::new_with_mode(handle, interest, default_mode)
    }

    #[inline]
    pub(crate) fn new_with_mode(
        handle: RawOsHandle,
        interest: Interest,
        mode: RegistrationMode,
    ) -> Result<Self, io::Error> {
        let driver = current_driver().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotConnected,
                "can't register I/O handle outside runtime",
            )
        })?;
        Self::new_with_driver_and_mode(&driver, handle, interest, mode)
    }

    #[inline]
    pub(crate) fn new_with_driver_and_mode(
        driver: &Rc<AnyDriver>,
        handle: RawOsHandle,
        interest: Interest,
        mode: RegistrationMode,
    ) -> Result<Self, io::Error> {
        let mode = if matches!(mode, RegistrationMode::Completion) && !driver.supports_completion()
        {
            RegistrationMode::Poll
        } else {
            mode
        };
        let mut inner = Self {
            handle,
            token: UNREGISTERED,
            interest,
            mode,
            driver: driver.clone(),
            #[cfg(target_os = "linux")]
            late_accepts: OnceCell::new(),
            #[cfg(windows)]
            association: PortAssociation::default(),
        };

        inner.token = driver.register_handle_with_mode(&inner, interest, mode)?;
        Ok(inner)
    }

    /// The late connections of a listener.
    #[cfg(target_os = "linux")]
    #[inline]
    pub(crate) fn late_accepts(&self) -> &Rc<LateAccepts> {
        self.late_accepts.get_or_init(Rc::default)
    }

    #[inline]
    pub(crate) fn supports_completion(&self) -> bool {
        self.driver.supports_completion()
    }

    #[inline]
    pub(crate) fn uses_completion(&self) -> bool {
        self.supports_completion() && matches!(self.mode, RegistrationMode::Completion)
    }

    #[cfg(windows)]
    #[inline]
    pub(crate) const fn mode(&self) -> RegistrationMode {
        self.mode
    }

    #[inline]
    pub(crate) fn rebind_mode(
        &mut self,
        requested_mode: RegistrationMode,
    ) -> Result<(), io::Error> {
        let mode = if matches!(requested_mode, RegistrationMode::Completion)
            && !self.driver.supports_completion()
        {
            RegistrationMode::Poll
        } else {
            requested_mode
        };

        if self.mode == mode {
            return Ok(());
        }

        self.driver.deregister_handle(self)?;
        // Another handle can get the old token if the registration fails.
        self.token = UNREGISTERED;
        self.token = self
            .driver
            .register_handle_with_mode(self, self.interest, mode)?;
        self.mode = mode;
        Ok(())
    }

    #[inline]
    pub(crate) fn poll_op<O, R>(
        &self,
        cx: &mut Context<'_>,
        op: &mut O,
    ) -> Poll<Result<R, io::Error>>
    where
        O: Op<Output = R>,
    {
        if self.uses_completion() {
            op.poll_completion(cx, &self.driver)
        } else {
            op.poll_poll(cx, &self.driver)
        }
    }

    #[inline]
    pub(crate) fn poll_op_poll<O, R>(
        &self,
        cx: &mut Context<'_>,
        op: &mut O,
    ) -> Poll<Result<R, io::Error>>
    where
        O: Op<Output = R>,
    {
        if self.uses_completion() {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "poll-based I/O operation called on a completion-based I/O handle",
            )));
        }
        op.poll_poll(cx, &self.driver)
    }

    /// Polls the operation that `make_op` creates to read into `buf`.
    ///
    /// Nothing of it runs in the background, so it may borrow the buffer.
    #[inline]
    pub(crate) fn poll_read_into<'a, O: Op>(
        &'a self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
        make_op: impl FnOnce(&'a Self, IoBufTemporaryPoll) -> O,
    ) -> Poll<io::Result<O::Output>> {
        #[expect(
            unsafe_code,
            reason = "the operations take owned buffers, and this one is lent for one poll"
        )]
        // SAFETY: the operation is dropped at the end of this call, while `buf` is borrowed.
        // `poll_op_poll` leaves nothing behind that uses the buffer.
        let buf = unsafe { IoBufTemporaryPoll::new(buf.as_mut_ptr(), buf.len()) };
        self.poll_op_poll(cx, &mut make_op(self, buf))
    }

    /// Polls the operation that `make_op` creates to write from `buf`.
    ///
    /// Nothing of it runs in the background, so it may borrow the buffer.
    #[inline]
    pub(crate) fn poll_write_from<'a, O: Op>(
        &'a self,
        cx: &mut Context<'_>,
        buf: &[u8],
        make_op: impl FnOnce(&'a Self, IoBufTemporaryPoll) -> O,
    ) -> Poll<io::Result<O::Output>> {
        #[expect(
            unsafe_code,
            reason = "the operations take owned buffers, and this one is lent for one poll"
        )]
        // SAFETY: as in `poll_read_into`. The operation only reads the buffer.
        let buf = unsafe { IoBufTemporaryPoll::new(buf.as_ptr().cast_mut(), buf.len()) };
        self.poll_op_poll(cx, &mut make_op(self, buf))
    }

    /// Polls a read of a stream socket into the free part of `buf`.
    ///
    /// All reads of the socket have to go through this, because the driver can have data that no
    /// read has taken yet.
    #[inline]
    pub(crate) fn poll_receive_buf(
        &self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        #[cfg(target_os = "linux")]
        if let Some(polled) = self.driver.poll_receive(self, cx, buf) {
            return polled;
        }
        self.poll_read_buf(cx, buf)
    }

    /// Polls a read into the free part of `buf`.
    #[expect(
        unsafe_code,
        reason = "the system writes to memory that is not initialized yet"
    )]
    pub(crate) fn poll_read_buf(
        &self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        // SAFETY: only the operation writes to the free part, and it writes initialized bytes.
        let unfilled = unsafe { buf.unfilled_mut() };
        // SAFETY: as in `poll_read_into`. Only the pointer reaches the system: there is no
        // `&mut [u8]` over memory that is not initialized yet.
        let unfilled =
            unsafe { IoBufTemporaryPoll::new(unfilled.as_mut_ptr().cast::<u8>(), unfilled.len()) };
        let read = ready!(self.poll_op_poll(cx, &mut ReadOp::new(self, unfilled)))?;
        // SAFETY: the system has written this many bytes to the start of the free part.
        unsafe { buf.assume_init(read) };
        buf.advance(read);
        Poll::Ready(Ok(()))
    }

    /// Polls a write of several buffers.
    pub(crate) fn poll_write_vectored(
        &self,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        if bufs.is_empty() {
            return Poll::Ready(Ok(0));
        }
        #[expect(
            unsafe_code,
            reason = "the operations take owned buffers, and this one is lent for one poll"
        )]
        // SAFETY: as in `poll_write_from`.
        let bufs = unsafe { IoVectoredBufTemporaryPoll::new(bufs) };
        self.poll_op_poll(cx, &mut WritevOp::new(self, bufs))
    }
}

impl Drop for InnerRawHandle {
    #[inline]
    fn drop(&mut self) {
        let _the_registration_ends_with_the_descriptor = self.driver.deregister_handle(self);
    }
}
