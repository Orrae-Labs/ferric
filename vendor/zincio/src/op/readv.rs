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
use crate::io::IoVectoredBufMut;
use crate::op::held::Held;
use crate::op::in_flight::{poll_submitted, InFlight, SubmitOp};
use crate::op::io_util::poll_result_or_wait;
#[cfg(unix)]
use crate::op::io_util::{iovec_count, system_iovecs};
#[cfg(windows)]
use crate::op::io_util::{socket_buffers, total_len};
use crate::op::Op;
use crate::sys::read_completion_result;
#[cfg(unix)]
use crate::sys::syscall_result;
#[cfg(windows)]
use crate::sys::{read_submitted, socket_recv, start_socket_recv, to_socket};

/// Copies `bytes` into the buffers, one after the other.
#[cfg(windows)]
fn fill_buffers<B: IoVectoredBufMut>(bufs: &mut B, bytes: &[u8]) {
    let mut rest = bytes;
    for buffer in bufs.as_iovecs_mut() {
        let (chunk, tail) = rest.split_at(rest.len().min(buffer.len));
        // SAFETY: the buffer has room for `buffer.len` bytes, and `bytes` are in a buffer of the
        // operation, not in one of the caller.
        #[expect(unsafe_code, reason = "a buffer gives its memory as a pointer")]
        unsafe {
            std::ptr::copy_nonoverlapping(chunk.as_ptr(), buffer.ptr, chunk.len());
        }
        rest = tail;
    }
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ReadvOp<'a, B: IoVectoredBufMut> {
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

impl<'a, B: IoVectoredBufMut> ReadvOp<'a, B> {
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

impl<B: IoVectoredBufMut> Op for ReadvOp<'_, B> {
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
        let bufs = self.bufs.get_mut();
        #[cfg(unix)]
        let result = {
            let mut iovecs = system_iovecs(&bufs.as_iovecs_mut());
            // SAFETY: the entries of `as_iovecs_mut` are valid for writes of their length.
            let read = unsafe {
                libc::readv(
                    self.handle.handle,
                    iovecs.as_mut_ptr(),
                    iovec_count(&iovecs)?,
                )
            };
            syscall_result(read)
        };

        #[cfg(windows)]
        let result = match self.handle.handle {
            RawOsHandle::Socket(socket) => {
                let buffers = socket_buffers(&bufs.as_iovecs_mut())?;
                // SAFETY: the entries of `as_iovecs_mut` are valid for writes of their length.
                unsafe { socket_recv(to_socket(socket), &buffers, 0) }
            }
            RawOsHandle::Handle(_) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "poll-based readv currently supports sockets only on Windows",
            )),
        };

        poll_result_or_wait(result, self.handle, cx, driver, Interest::READABLE)
    }

    #[cfg(any(unix, windows))]
    #[inline]
    fn poll_completion(
        &mut self,
        cx: &mut Context<'_>,
        driver: &Rc<AnyDriver>,
    ) -> Poll<io::Result<Self::Output>> {
        let result = read_completion_result(ready!(poll_submitted(self, cx, driver))?);

        #[cfg(windows)]
        {
            self.completion_wsabufs = None;
            let staging = self.completion_staging.take();
            if let (Ok(read), Some(mut staging)) = (&result, staging) {
                staging.truncate(*read);
                fill_buffers(self.bufs.get_mut(), &staging);
            }
        }

        Poll::Ready(result)
    }

    #[cfg(windows)]
    #[inline]
    fn raw_handle(&self) -> RawOsHandle {
        self.handle.handle
    }

    #[cfg(windows)]
    #[inline]
    fn submit_windows(&mut self, overlapped: *mut OVERLAPPED) -> Result<(), io::Error> {
        let bufs = self.bufs.get_mut();
        match self.handle.handle {
            RawOsHandle::Socket(socket) => {
                let buffers = socket_buffers(&bufs.as_iovecs_mut())?;
                // SAFETY: the entries of `as_iovecs_mut` are valid for writes of their length.
                // This operation, or the driver after `abandon`, keeps `bufs` and `buffers` until
                // the system is done.
                #[expect(unsafe_code, reason = "Win32 FFI call; no safe wrapper exists")]
                let result =
                    unsafe { start_socket_recv(to_socket(socket), &buffers, 0, overlapped) };
                self.completion_wsabufs = result.is_ok().then_some(buffers);
                self.completion_staging = None;
                result
            }
            RawOsHandle::Handle(handle) => {
                let total_len = total_len(
                    &bufs.as_iovecs_mut(),
                    "readv total length is too large for Windows file I/O",
                )?;
                let mut staging = vec![0u8; total_len as usize];
                // SAFETY: `staging` has `total_len` bytes. This operation, or the driver after
                // `abandon`, keeps it until the system is done.
                #[expect(unsafe_code, reason = "Win32 FFI call; no safe wrapper exists")]
                let result = read_submitted(unsafe {
                    ReadFile(
                        handle as HANDLE,
                        staging.as_mut_ptr().cast(),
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

        let bufs = self.bufs.get_mut();

        let iovecs = self
            .completion_system_iovecs
            .get_or_insert_with(|| system_iovecs(&bufs.as_iovecs_mut()));

        let entry = opcode::Readv::new(
            types::Fd(self.handle.handle),
            iovecs.as_mut_ptr(),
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

impl<B: IoVectoredBufMut> SubmitOp for ReadvOp<'_, B> {
    #[inline]
    fn in_flight(&mut self) -> &mut Option<InFlight> {
        &mut self.in_flight
    }
}

impl<B: IoVectoredBufMut> Drop for ReadvOp<'_, B> {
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
