use std::io;
use std::rc::Rc;
use std::task::{ready, Context, Poll};

#[cfg(windows)]
use windows_sys::Win32::{
    Foundation::HANDLE, Storage::FileSystem::WriteFile, System::IO::OVERLAPPED,
};

use crate::driver::{AnyDriver, LateResult};
use crate::fd_inner::InnerRawHandle;
#[cfg(windows)]
use crate::fd_inner::RawOsHandle;
use crate::io::IoBuf;
use crate::op::held::Held;
use crate::op::in_flight::{poll_submitted, InFlight, SubmitOp};
use crate::op::io_util::CompletionBuffer;
use crate::op::Op;
use crate::sys::completion_result;
#[cfg(windows)]
use crate::sys::{file_submitted, set_offset};

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct WriteAtOp<'a, B: IoBuf> {
    handle: &'a InnerRawHandle,
    buf: Held<CompletionBuffer<B>>,
    offset: u64,
    in_flight: Option<InFlight>,
}

impl<'a, B: IoBuf> WriteAtOp<'a, B> {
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

impl<B: IoBuf> Op for WriteAtOp<'_, B> {
    type Output = usize;

    #[cfg(any(unix, windows))]
    #[inline]
    fn poll_completion(
        &mut self,
        cx: &mut Context<'_>,
        driver: &Rc<AnyDriver>,
    ) -> Poll<io::Result<Self::Output>> {
        let result = ready!(poll_submitted(self, cx, driver))?;
        Poll::Ready(completion_result(result))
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
        let RawOsHandle::Handle(handle) = self.handle.handle else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "WriteAtOp expects a file handle, not a socket",
            ));
        };

        let buf = self.buf.get().as_ref();
        let write_len = u32::try_from(buf.buf_len()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "write buffer is too large for Windows file I/O",
            )
        })?;

        // SAFETY: the driver has made `overlapped` for this operation, which has not started yet.
        unsafe { set_offset(overlapped, self.offset) };
        // SAFETY: an `IoBuf` is valid for reads of its length. This operation, or the driver
        // after `abandon`, keeps the buffer until the system is done, and the driver has made
        // `overlapped` for this operation.
        file_submitted(unsafe {
            WriteFile(
                handle as HANDLE,
                buf.as_buf_ptr().cast(),
                write_len,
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

        let buf = self.buf.get().as_ref();
        let write_len = u32::try_from(buf.buf_len()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "write buffer is too large for io_uring",
            )
        })?;

        let entry = opcode::Write::new(types::Fd(self.handle.handle), buf.as_buf_ptr(), write_len)
            .offset(self.offset)
            .build()
            .user_data(user_data);

        Ok(entry)
    }
}

impl<B: IoBuf> SubmitOp for WriteAtOp<'_, B> {
    #[inline]
    fn in_flight(&mut self) -> &mut Option<InFlight> {
        &mut self.in_flight
    }
}

impl<B: IoBuf> Drop for WriteAtOp<'_, B> {
    #[inline]
    fn drop(&mut self) {
        if let Some(in_flight) = self.in_flight.take() {
            in_flight.abandon(LateResult::Nothing, self.buf.release());
        }
    }
}
