use std::io;
use std::rc::Rc;
use std::task::{ready, Context, Poll};

#[cfg(windows)]
use windows_sys::Win32::{
    Foundation::HANDLE, Storage::FileSystem::ReadFile, System::IO::OVERLAPPED,
};

use crate::driver::{AnyDriver, LateResult};
use crate::fd_inner::InnerRawHandle;
#[cfg(windows)]
use crate::fd_inner::RawOsHandle;
use crate::io::IoBufMut;
use crate::op::held::Held;
use crate::op::in_flight::{poll_submitted, InFlight, SubmitOp};
use crate::op::io_util::CompletionBuffer;
use crate::op::Op;
use crate::sys::read_completion_result;
#[cfg(windows)]
use crate::sys::{read_submitted, set_offset};

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ReadAtOp<'a, B: IoBufMut> {
    handle: &'a InnerRawHandle,
    buf: Held<CompletionBuffer<B>>,
    offset: u64,
    in_flight: Option<InFlight>,
}

impl<'a, B: IoBufMut> ReadAtOp<'a, B> {
    #[inline]
    pub(crate) fn new(handle: &'a InnerRawHandle, buf: B, offset: u64) -> Self {
        Self {
            handle,
            buf: Held::new(CompletionBuffer::new(buf, handle.uses_completion())),
            offset,
            in_flight: None,
        }
    }

    #[inline]
    pub(crate) fn take_bufs(mut self) -> B {
        self.buf.take().into_inner()
    }
}

impl<B: IoBufMut> Op for ReadAtOp<'_, B> {
    type Output = usize;

    #[cfg(any(unix, windows))]
    #[inline]
    fn poll_completion(
        &mut self,
        cx: &mut Context<'_>,
        driver: &Rc<AnyDriver>,
    ) -> Poll<io::Result<Self::Output>> {
        let read = read_completion_result(ready!(poll_submitted(self, cx, driver))?)?;
        let buf = self.buf.get_mut().as_mut();
        #[expect(
            unsafe_code,
            reason = "only the caller knows how many bytes the system has written"
        )]
        // SAFETY: the system has written `read` bytes, and it was told the capacity.
        unsafe {
            buf.set_buf_init(read);
        }
        Poll::Ready(Ok(read))
    }

    #[cfg(windows)]
    #[inline]
    fn handle(&self) -> &InnerRawHandle {
        self.handle
    }

    #[cfg(windows)]
    #[inline]
    #[expect(unsafe_code, reason = "Win32 FFI call; no safe wrapper exists")]
    fn submit_windows(&mut self, overlapped: *mut OVERLAPPED) -> Result<(), io::Error> {
        let buf = self.buf.get_mut().as_mut();
        let RawOsHandle::Handle(handle) = self.handle.handle else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ReadAtOp expects a file handle, not a socket",
            ));
        };

        let read_len = u32::try_from(buf.buf_capacity()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "read buffer is too large for Windows file I/O",
            )
        })?;

        // SAFETY: the driver has made `overlapped` for this operation, which has not started yet.
        unsafe { set_offset(overlapped, self.offset) };
        // SAFETY: an `IoBufMut` is valid for writes of its capacity. This operation, or the
        // driver after `abandon`, keeps the buffer until the system is done, and the driver has
        // made `overlapped` for this operation.
        read_submitted(unsafe {
            ReadFile(
                handle as HANDLE,
                buf.as_buf_mut_ptr().cast(),
                read_len,
                std::ptr::null_mut(),
                overlapped,
            )
        })
    }

    #[cfg(target_os = "linux")]
    #[inline]
    fn build_completion_entry(
        &mut self,
        user_data: u64,
    ) -> Result<io_uring::squeue::Entry, io::Error> {
        use io_uring::{opcode, types};

        let buf = self.buf.get_mut().as_mut();
        let read_len = u32::try_from(buf.buf_capacity()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "read buffer is too large for io_uring",
            )
        })?;

        let entry = opcode::Read::new(
            types::Fd(self.handle.handle),
            buf.as_buf_mut_ptr(),
            read_len,
        )
        .offset(self.offset)
        .build()
        .user_data(user_data);

        Ok(entry)
    }
}

impl<B: IoBufMut> SubmitOp for ReadAtOp<'_, B> {
    #[inline]
    fn in_flight(&mut self) -> &mut Option<InFlight> {
        &mut self.in_flight
    }
}

impl<B: IoBufMut> Drop for ReadAtOp<'_, B> {
    #[inline]
    fn drop(&mut self) {
        if let Some(in_flight) = self.in_flight.take() {
            in_flight.abandon(LateResult::Nothing, self.buf.release());
        }
    }
}
