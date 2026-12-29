use std::io;
#[cfg(target_os = "freebsd")]
use std::os::fd::RawFd;
use std::os::fd::{AsRawFd, BorrowedFd};
use std::task::{Context, Poll};

use mio::Interest;

use crate::driver::AnyDriver;
use crate::fd_inner::InnerRawHandle;
use crate::op::io_util::poll_result_or_wait;
use crate::op::Op;
use crate::sys::syscall_result;

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct SendfileOp<'a> {
    fd_in: BorrowedFd<'a>,
    fd_out: &'a InnerRawHandle,
    len: usize,
}

impl<'a> SendfileOp<'a> {
    #[inline]
    pub(crate) const fn new(fd_in: BorrowedFd<'a>, fd_out: &'a InnerRawHandle, len: usize) -> Self {
        Self { fd_in, fd_out, len }
    }
}

impl Op for SendfileOp<'_> {
    type Output = usize;

    #[inline]
    fn poll_poll(
        &mut self,
        cx: &mut Context<'_>,
        driver: &AnyDriver,
    ) -> Poll<io::Result<Self::Output>> {
        #[cfg(target_os = "linux")]
        let result = {
            // SAFETY: the system takes a null pointer, and looks the descriptors up itself.
            #[expect(
                unsafe_code,
                reason = "system call through libc, which has no safe wrapper"
            )]
            let returned = unsafe {
                libc::sendfile(
                    self.fd_out.handle,
                    self.fd_in.as_raw_fd(),
                    std::ptr::null_mut(),
                    self.len,
                )
            };
            syscall_result(returned)
        };
        #[cfg(target_os = "freebsd")]
        let result = send_from_position(self.fd_in, self.fd_out.handle, self.len);

        poll_result_or_wait(result, self.fd_out, cx, driver, Interest::WRITABLE)
    }
}

/// Sends from the position of the file and moves it, as `sendfile` does by itself on Linux.
///
/// On `FreeBSD`, the call takes an offset instead of the position, and tells the number of bytes
/// that it has sent apart from its result.
#[cfg(target_os = "freebsd")]
#[expect(
    unsafe_code,
    reason = "system calls through libc, which have no safe wrapper"
)]
fn send_from_position(file: BorrowedFd<'_>, socket: RawFd, len: usize) -> io::Result<usize> {
    // SAFETY: the call takes no pointer, and looks the descriptor up itself.
    let position = unsafe { libc::lseek(file.as_raw_fd(), 0, libc::SEEK_CUR) };
    if position == -1 {
        return Err(io::Error::last_os_error());
    }
    let mut sent: libc::off_t = 0;
    // SAFETY: `sent` is valid for writes, and the system takes a null header.
    let result = unsafe {
        libc::sendfile(
            file.as_raw_fd(),
            socket,
            position,
            len,
            std::ptr::null_mut(),
            &raw mut sent,
            0,
        )
    };
    // A socket that is full, or a signal, fails the call also after a part has been sent.
    if result == -1 && sent == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the call takes no pointer, and looks the descriptor up itself.
    if unsafe { libc::lseek(file.as_raw_fd(), sent, libc::SEEK_CUR) } == -1 {
        return Err(io::Error::last_os_error());
    }
    syscall_result(sent)
}
