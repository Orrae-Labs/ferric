use std::io;
use std::rc::Rc;
use std::task::{ready, Context, Poll};

use mio::Interest;
#[cfg(windows)]
use windows_sys::Win32::{
    Foundation::HANDLE, Networking::WinSock::WSABUF, Storage::FileSystem::WriteFile,
    System::IO::OVERLAPPED,
};

use crate::driver::{AnyDriver, LateResult};
use crate::fd_inner::InnerRawHandle;
#[cfg(windows)]
use crate::fd_inner::RawOsHandle;
use crate::op::held::Held;
use crate::op::in_flight::{poll_submitted, InFlight, SubmitOp};
use crate::op::io_util::{poll_result_or_wait, CompletionBuffer};
use crate::op::Op;
use crate::sys::completion_result;
#[cfg(unix)]
use crate::sys::syscall_result;
#[cfg(windows)]
use crate::sys::{file_submitted, socket_buffer, socket_send, start_socket_send, to_socket};

use crate::io::IoBuf;

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct WriteOp<'a, B: IoBuf> {
    handle: &'a InnerRawHandle,
    buf: Held<CompletionBuffer<B>>,
    in_flight: Option<InFlight>,
    #[cfg(windows)]
    socket_buf: Option<Box<WSABUF>>,
}

impl<'a, B: IoBuf> WriteOp<'a, B> {
    #[inline]
    pub(crate) fn new(handle: &'a InnerRawHandle, buf: B) -> Self {
        Self {
            handle,
            buf: Held::new(CompletionBuffer::new(buf, handle.uses_completion())),
            in_flight: None,
            #[cfg(windows)]
            socket_buf: None,
        }
    }

    #[inline]
    pub(crate) fn take_bufs(mut self) -> B {
        self.buf.take().into_inner()
    }
}

impl<B: IoBuf> Op for WriteOp<'_, B> {
    type Output = usize;

    #[cfg(any(unix, windows))]
    #[inline]
    #[expect(
        unsafe_code,
        reason = "the system works on a raw descriptor, and on memory that the buffer gives as a pointer"
    )]
    fn poll_poll(
        &mut self,
        cx: &mut Context<'_>,
        driver: &AnyDriver,
    ) -> Poll<io::Result<Self::Output>> {
        let buf = self.buf.get().as_ref();

        #[cfg(unix)]
        let result = {
            // SAFETY: an `IoBuf` is valid for reads of its length.
            let written = unsafe {
                libc::write(
                    self.handle.handle,
                    buf.as_buf_ptr().cast::<libc::c_void>(),
                    buf.buf_len(),
                )
            };
            syscall_result(written)
        };

        #[cfg(windows)]
        let result = match self.handle.handle {
            RawOsHandle::Socket(socket) => {
                let buffer = socket_buffer(
                    buf.as_buf_ptr(),
                    buf.buf_len(),
                    "write buffer is too large for Windows socket I/O",
                )?;
                // SAFETY: an `IoBuf` is valid for reads of its length.
                unsafe { socket_send(to_socket(socket), &[buffer]) }
            }
            RawOsHandle::Handle(_) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "poll-based write currently supports sockets only on Windows",
            )),
        };

        match poll_result_or_wait(result, self.handle, cx, driver, Interest::WRITABLE) {
            Poll::Ready(Ok(written)) => Poll::Ready(Ok(written)),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }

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
    fn raw_handle(&self) -> RawOsHandle {
        self.handle.handle
    }

    #[cfg(windows)]
    #[inline]
    #[expect(unsafe_code, reason = "Win32 FFI call; no safe wrapper exists")]
    fn submit_windows(&mut self, overlapped: *mut OVERLAPPED) -> Result<(), io::Error> {
        let buf = self.buf.get().as_ref();
        match self.handle.handle {
            RawOsHandle::Socket(socket) => {
                let buffer = self.socket_buf.insert(Box::new(socket_buffer(
                    buf.as_buf_ptr(),
                    buf.buf_len(),
                    "write buffer is too large for Windows socket I/O",
                )?));
                // SAFETY: an `IoBuf` is valid for reads of its length. This operation, or the driver
                // after `abandon`, keeps both buffers until the system is done.
                unsafe {
                    start_socket_send(
                        to_socket(socket),
                        std::slice::from_ref(buffer.as_ref()),
                        overlapped,
                    )
                }
            }
            RawOsHandle::Handle(handle) => {
                let write_len = u32::try_from(buf.buf_len()).map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "write buffer is too large for Windows file I/O",
                    )
                })?;

                // SAFETY: see above; `write_len` is the length.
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
        }
    }

    #[cfg(target_os = "linux")]
    #[inline]
    fn build_completion_entry(
        &mut self,
        user_data: u64,
    ) -> Result<io_uring::squeue::Entry, io::Error> {
        use io_uring::{opcode, types};

        let buf = self.buf.get().as_ref();
        let entry = opcode::Write::new(
            types::Fd(self.handle.handle),
            buf.as_buf_ptr(),
            u32::try_from(buf.buf_len()).map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "integer conversion out of range",
                )
            })?,
        )
        .build()
        .user_data(user_data);

        Ok(entry)
    }
}

impl<B: IoBuf> SubmitOp for WriteOp<'_, B> {
    #[inline]
    fn in_flight(&mut self) -> &mut Option<InFlight> {
        &mut self.in_flight
    }
}

impl<B: IoBuf> Drop for WriteOp<'_, B> {
    #[inline]
    fn drop(&mut self) {
        if let Some(in_flight) = self.in_flight.take() {
            #[cfg(windows)]
            let state = self.socket_buf.take();
            #[cfg(not(windows))]
            let state = ();
            in_flight.abandon(LateResult::Nothing, (state, self.buf.release()));
        }
    }
}
