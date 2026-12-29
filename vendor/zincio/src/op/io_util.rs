use std::io;
use std::task::{Context, Poll};

use mio::Interest;
#[cfg(windows)]
use windows_sys::Win32::Networking::WinSock::WSABUF;

use crate::driver::AnyDriver;
use crate::fd_inner::InnerRawHandle;
use crate::io::IoVec;
#[cfg(windows)]
use crate::sys::socket_buffer;

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum CompletionBuffer<B> {
    Inline(B),
    Boxed(Box<B>),
}

impl<B: crate::io::IoBuf> CompletionBuffer<B> {
    #[inline]
    pub(crate) fn new(buf: B, stable: bool) -> Self {
        if stable && buf.would_box() {
            Self::Boxed(Box::new(buf))
        } else {
            Self::Inline(buf)
        }
    }

    #[inline]
    pub(crate) fn as_ref(&self) -> &B {
        match self {
            Self::Inline(buf) => buf,
            Self::Boxed(buf) => buf.as_ref(),
        }
    }

    #[inline]
    pub(crate) fn as_mut(&mut self) -> &mut B {
        match self {
            Self::Inline(buf) => buf,
            Self::Boxed(buf) => buf.as_mut(),
        }
    }

    #[inline]
    pub(crate) fn into_inner(self) -> B {
        match self {
            Self::Inline(buf) => buf,
            Self::Boxed(buf) => *buf,
        }
    }
}

#[inline]
pub(super) fn poll_result_or_wait(
    result: io::Result<usize>,
    handle: &InnerRawHandle,
    cx: &Context<'_>,
    driver: &AnyDriver,
    interest: Interest,
) -> Poll<io::Result<usize>> {
    match result {
        Ok(value) => Poll::Ready(Ok(value)),
        Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
            if let Err(submit_err) = driver.submit_poll(handle, cx.waker().clone(), interest) {
                Poll::Ready(Err(submit_err))
            } else {
                Poll::Pending
            }
        }
        Err(err) => Poll::Ready(Err(err)),
    }
}

/// The buffers in the form that the system takes them.
#[cfg(unix)]
#[inline]
pub(super) fn system_iovecs(bufs: &[IoVec]) -> Box<[libc::iovec]> {
    bufs.iter()
        .map(|buf| libc::iovec {
            iov_base: buf.ptr.cast(),
            iov_len: buf.len,
        })
        .collect()
}

/// A message without address, buffers and control data.
#[cfg(target_os = "linux")]
#[expect(
    unsafe_code,
    reason = "this C type has no safe way to make a zero value"
)]
pub(super) const fn empty_message() -> libc::msghdr {
    // SAFETY: `msghdr` consists of integers and raw pointers, and zero is valid for them.
    unsafe { std::mem::zeroed() }
}

/// The number of buffers in the type that `readv` and `writev` take it in.
#[cfg(unix)]
#[inline]
pub(super) fn iovec_count(iovecs: &[libc::iovec]) -> io::Result<libc::c_int> {
    libc::c_int::try_from(iovecs.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "too many buffers"))
}

/// The buffers in the form that Winsock takes them.
#[cfg(windows)]
#[inline]
pub(super) fn socket_buffers(bufs: &[IoVec]) -> io::Result<Box<[WSABUF]>> {
    bufs.iter()
        .map(|buf| {
            socket_buffer(
                buf.ptr,
                buf.len,
                "writev buffer is too large for Windows socket I/O",
            )
        })
        .collect()
}

/// The sum of the lengths, for a file call that takes one buffer. `error` is the message if it is
/// too large.
#[cfg(windows)]
pub(super) fn total_len(bufs: &[IoVec], error: &'static str) -> io::Result<u32> {
    let total = bufs
        .iter()
        .try_fold(0usize, |total, buf| total.checked_add(buf.len))
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "writev buffer length overflow")
        })?;
    u32::try_from(total).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, error))
}
