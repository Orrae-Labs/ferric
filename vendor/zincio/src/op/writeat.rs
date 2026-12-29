use std::io;
use std::rc::Rc;
use std::task::{ready, Context, Poll};

#[cfg(windows)]
use windows_sys::Win32::{
    Foundation::{ERROR_IO_PENDING, HANDLE},
    Storage::FileSystem::WriteFile,
    System::IO::OVERLAPPED,
};

use crate::driver::{AnyDriver, LateResult};
use crate::fd_inner::InnerRawHandle;
#[cfg(windows)]
use crate::fd_inner::RawOsHandle;
use crate::io::IoBuf;
use crate::op::in_flight::{poll_submitted, InFlight, SubmitOp};
use crate::op::io_util::CompletionBuffer;
use crate::op::Op;

pub(crate) struct WriteAtOp<'a, B: IoBuf> {
    handle: &'a InnerRawHandle,
    buf: Option<CompletionBuffer<B>>,
    offset: u64,
    in_flight: Option<InFlight>,
}

impl<'a, B: IoBuf> WriteAtOp<'a, B> {
    #[inline]
    pub(crate) fn new(handle: &'a InnerRawHandle, buf: B, offset: u64) -> Self {
        Self {
            handle,
            buf: Some(CompletionBuffer::new(buf, handle.uses_completion())),
            offset,
            in_flight: None,
        }
    }

    #[inline]
    pub(crate) fn take_bufs(mut self) -> B {
        self.buf
            .take()
            .expect("writeat op buffer must be present to take")
            .into_inner()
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
        if result < 0 {
            return Poll::Ready(Err(io::Error::from_raw_os_error(-result)));
        }
        let written = usize::try_from(result).expect("bytes written fits in usize");
        Poll::Ready(Ok(written))
    }

    #[cfg(windows)]
    #[inline]
    fn submit_windows(&mut self, overlapped: *mut OVERLAPPED) -> Result<(), io::Error> {
        let RawOsHandle::Handle(handle) = self.handle.handle else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "WriteAtOp expects a file handle, not a socket",
            ));
        };

        let buf = self
            .buf
            .as_ref()
            .expect("writeat op buffer must be present while polling")
            .as_ref();
        let write_len = u32::try_from(buf.buf_len()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "write buffer is too large for Windows file I/O",
            )
        })?;

        unsafe {
            (*overlapped).Anonymous.Anonymous.Offset = self.offset as u32;
            (*overlapped).Anonymous.Anonymous.OffsetHigh = (self.offset >> 32) as u32;
        }

        let write_result = unsafe {
            WriteFile(
                handle as HANDLE,
                buf.as_buf_ptr().cast(),
                write_len,
                std::ptr::null_mut(),
                overlapped,
            )
        };

        if write_result != 0 {
            return Ok(());
        }

        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(ERROR_IO_PENDING as i32) {
            Ok(())
        } else {
            Err(err)
        }
    }

    #[cfg(target_os = "linux")]
    #[inline]
    fn build_completion_entry(
        &mut self,
        user_data: u64,
    ) -> Result<io_uring::squeue::Entry, io::Error> {
        use io_uring::{opcode, types};

        let buf = self
            .buf
            .as_ref()
            .expect("writeat op buffer must be present while polling")
            .as_ref();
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
            in_flight.abandon(LateResult::Nothing, self.buf.take());
        }
    }
}
