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
use crate::io::IoVectoredBuf;
use crate::op::held::Held;
use crate::op::in_flight::{poll_submitted, InFlight, SubmitOp};
use crate::op::io_util::poll_result_or_wait;
#[cfg(unix)]
use crate::op::io_util::{iovec_count, system_iovecs};
#[cfg(windows)]
use crate::op::io_util::{socket_buffers, total_len};
use crate::op::Op;
use crate::sys::completion_result;
#[cfg(unix)]
use crate::sys::syscall_result;
#[cfg(windows)]
use crate::sys::{file_submitted, socket_send, start_socket_send, to_socket};

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct WritevOp<'a, B: IoVectoredBuf> {
    handle: &'a InnerRawHandle,
    bufs: Held<B>,
    in_flight: Option<InFlight>,
    #[cfg(windows)]
    completion_wsabufs: Option<Box<[WSABUF]>>,
    #[cfg(windows)]
    completion_staging: Option<Vec<u8>>,
    /// The system reads this list until the operation is done.
    #[cfg(target_os = "linux")]
    completion_system_iovecs: Option<Box<[libc::iovec]>>,
}

impl<'a, B: IoVectoredBuf> WritevOp<'a, B> {
    #[inline]
    pub(crate) const fn new(handle: &'a InnerRawHandle, bufs: B) -> Self {
        Self {
            handle,
            bufs: Held::new(bufs),
            in_flight: None,
            #[cfg(windows)]
            completion_wsabufs: None,
            #[cfg(windows)]
            completion_staging: None,
            #[cfg(target_os = "linux")]
            completion_system_iovecs: None,
        }
    }

    #[inline]
    pub(crate) fn take_bufs(mut self) -> B {
        self.bufs.take()
    }
}

impl<B: IoVectoredBuf> Op for WritevOp<'_, B> {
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
        let bufs = self.bufs.get();

        #[cfg(unix)]
        let result = {
            let iovecs = system_iovecs(&bufs.as_iovecs());
            // SAFETY: the entries of `as_iovecs` are valid for reads of their length.
            let written =
                unsafe { libc::writev(self.handle.handle, iovecs.as_ptr(), iovec_count(&iovecs)?) };
            syscall_result(written)
        };

        #[cfg(windows)]
        let result = match self.handle.handle {
            RawOsHandle::Socket(socket) => {
                let buffers = socket_buffers(&bufs.as_iovecs())?;
                // SAFETY: the entries of `as_iovecs` are valid for reads of their length.
                unsafe { socket_send(to_socket(socket), &buffers) }
            }
            RawOsHandle::Handle(_) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "poll-based writev currently supports sockets only on Windows",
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

        #[cfg(windows)]
        {
            self.completion_wsabufs = None;
            self.completion_staging = None;
        }

        Poll::Ready(completion_result(result))
    }

    #[cfg(windows)]
    #[inline]
    fn raw_handle(&self) -> RawOsHandle {
        self.handle.handle
    }

    #[cfg(windows)]
    #[inline]
    #[expect(
        unsafe_code,
        reason = "each call goes to the system, with raw descriptors and pointers"
    )]
    fn submit_windows(&mut self, overlapped: *mut OVERLAPPED) -> Result<(), io::Error> {
        let bufs = self.bufs.get();
        match self.handle.handle {
            RawOsHandle::Socket(socket) => {
                let buffers = socket_buffers(&bufs.as_iovecs())?;
                // SAFETY: the entries of `as_iovecs` are valid for reads of their length. This
                // operation, or the driver after `abandon`, keeps `bufs` and `buffers` until the
                // system is done.
                let result = unsafe { start_socket_send(to_socket(socket), &buffers, overlapped) };
                self.completion_wsabufs = result.is_ok().then_some(buffers);
                self.completion_staging = None;
                result
            }
            RawOsHandle::Handle(handle) => {
                let iovecs = bufs.as_iovecs();
                let total_len = total_len(
                    &iovecs,
                    "writev total length is too large for Windows file I/O",
                )?;
                let mut staging = Vec::with_capacity(total_len as usize);
                for iovec in iovecs {
                    // SAFETY: the entries of `as_iovecs` are valid for reads of their length.
                    let bytes = unsafe { std::slice::from_raw_parts(iovec.ptr, iovec.len) };
                    staging.extend_from_slice(bytes);
                }

                // SAFETY: `staging` has `total_len` bytes. This operation, or the driver after
                // `abandon`, keeps it until the system is done.
                let result = file_submitted(unsafe {
                    WriteFile(
                        handle as HANDLE,
                        staging.as_ptr().cast(),
                        total_len,
                        std::ptr::null_mut(),
                        overlapped,
                    )
                });
                self.completion_wsabufs = None;
                self.completion_staging = result.is_ok().then_some(staging);
                result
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

        let bufs = self.bufs.get();

        let iovecs = self
            .completion_system_iovecs
            .get_or_insert_with(|| system_iovecs(&bufs.as_iovecs()));

        let entry = opcode::Writev::new(
            types::Fd(self.handle.handle),
            iovecs.as_ptr(),
            u32::try_from(iovecs.len()).map_err(|_| {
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

impl<B: IoVectoredBuf> SubmitOp for WritevOp<'_, B> {
    #[inline]
    fn in_flight(&mut self) -> &mut Option<InFlight> {
        &mut self.in_flight
    }
}

impl<B: IoVectoredBuf> Drop for WritevOp<'_, B> {
    #[inline]
    fn drop(&mut self) {
        if let Some(in_flight) = self.in_flight.take() {
            #[cfg(target_os = "linux")]
            let state = self.completion_system_iovecs.take();
            #[cfg(windows)]
            let state = (
                self.completion_wsabufs.take(),
                self.completion_staging.take(),
            );
            #[cfg(not(any(target_os = "linux", windows)))]
            let state = ();
            in_flight.abandon(LateResult::Nothing, (state, self.bufs.release()));
        }
    }
}
