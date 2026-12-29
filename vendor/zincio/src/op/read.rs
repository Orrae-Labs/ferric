use std::io;
use std::rc::Rc;
use std::task::{ready, Context, Poll};

use mio::Interest;
#[cfg(windows)]
use windows_sys::Win32::{
    Foundation::HANDLE, Networking::WinSock::WSABUF, Storage::FileSystem::ReadFile,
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
use crate::sys::read_completion_result;
#[cfg(unix)]
use crate::sys::syscall_result;
#[cfg(windows)]
use crate::sys::{read_submitted, socket_buffer, socket_recv, start_socket_recv, to_socket};

use crate::io::IoBufMut;

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ReadOp<'a, B: IoBufMut> {
    handle: &'a InnerRawHandle,
    buf: Held<CompletionBuffer<B>>,
    in_flight: Option<InFlight>,
    #[cfg(windows)]
    socket_buf: Option<Box<WSABUF>>,
}

impl<'a, B: IoBufMut> ReadOp<'a, B> {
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

impl<B: IoBufMut> Op for ReadOp<'_, B> {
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
        let buf = self.buf.get_mut().as_mut();

        #[cfg(unix)]
        let result = {
            // SAFETY: an `IoBufMut` is valid for writes of its capacity.
            let read = unsafe {
                libc::read(
                    self.handle.handle,
                    buf.as_buf_mut_ptr().cast::<libc::c_void>(),
                    buf.buf_capacity(),
                )
            };
            syscall_result(read)
        };

        #[cfg(windows)]
        let result = match self.handle.handle {
            RawOsHandle::Socket(socket) => {
                let buffer = socket_buffer(
                    buf.as_buf_mut_ptr(),
                    buf.buf_capacity(),
                    "read buffer is too large for Windows socket I/O",
                )?;
                // SAFETY: an `IoBufMut` is valid for writes of its capacity.
                unsafe { socket_recv(to_socket(socket), &[buffer], 0) }
            }
            RawOsHandle::Handle(_) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "poll-based read currently supports sockets only on Windows",
            )),
        };

        match poll_result_or_wait(result, self.handle, cx, driver, Interest::READABLE) {
            Poll::Ready(Ok(read)) => {
                // SAFETY: the system has written `read` bytes, and it was told the capacity.
                unsafe { buf.set_buf_init(read) };
                Poll::Ready(Ok(read))
            }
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
        let read = read_completion_result(ready!(poll_submitted(self, cx, driver))?)?;
        let buf = self.buf.get_mut().as_mut();
        // SAFETY: the system has written `read` bytes, and it was told the capacity.
        #[expect(
            unsafe_code,
            reason = "only the caller knows how many bytes the system has written"
        )]
        unsafe {
            buf.set_buf_init(read);
        }
        Poll::Ready(Ok(read))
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
        let buf = self.buf.get_mut().as_mut();
        match self.handle.handle {
            RawOsHandle::Socket(socket) => {
                let buffer = self.socket_buf.insert(Box::new(socket_buffer(
                    buf.as_buf_mut_ptr(),
                    buf.buf_capacity(),
                    "read buffer is too large for Windows socket I/O",
                )?));
                // SAFETY: an `IoBufMut` is valid for writes of its capacity. This operation, or
                // the driver after `abandon`, keeps both buffers until the system is done.
                unsafe {
                    start_socket_recv(
                        to_socket(socket),
                        std::slice::from_ref(buffer.as_ref()),
                        0,
                        overlapped,
                    )
                }
            }
            RawOsHandle::Handle(handle) => {
                let read_len = u32::try_from(buf.buf_capacity()).map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "read buffer is too large for Windows file I/O",
                    )
                })?;

                // SAFETY: see above; `read_len` is the capacity.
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
        }
    }

    #[cfg(target_os = "linux")]
    #[inline]
    fn build_completion_entry(
        &mut self,
        user_data: u64,
    ) -> Result<io_uring::squeue::Entry, io::Error> {
        use io_uring::{opcode, types};

        let buf = self.buf.get_mut().as_mut();
        let entry = opcode::Read::new(
            types::Fd(self.handle.handle),
            buf.as_buf_mut_ptr(),
            u32::try_from(buf.buf_capacity()).map_err(|_| {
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

impl<B: IoBufMut> SubmitOp for ReadOp<'_, B> {
    #[inline]
    fn in_flight(&mut self) -> &mut Option<InFlight> {
        &mut self.in_flight
    }
}

impl<B: IoBufMut> Drop for ReadOp<'_, B> {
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
