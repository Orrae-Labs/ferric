use std::io;
use std::os::fd::RawFd;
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
    /// What the caller of the public function has given. It does not promise that this is open, so
    /// only the system looks at it.
    fd_in: RawFd,
    fd_out: &'a InnerRawHandle,
    len: usize,
}

impl<'a> SendfileOp<'a> {
    #[inline]
    pub(crate) const fn new(fd_in: RawFd, fd_out: &'a InnerRawHandle, len: usize) -> Self {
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
        let result = {
            #[cfg(target_os = "linux")]
            // SAFETY: the system takes a null pointer, and looks the descriptors up itself.
            #[expect(
                unsafe_code,
                reason = "system call through libc, which has no safe wrapper"
            )]
            let returned = unsafe {
                libc::sendfile(
                    self.fd_out.handle,
                    self.fd_in,
                    std::ptr::null_mut(),
                    self.len,
                )
            };
            #[cfg(target_os = "freebsd")]
            let returned = {
                let mut sbytes = 0;
                // On FreeBSD, sendfile returns 0 on success, and bytes sent inside `sbytes`,
                // unlike on Linux, where it returns the number of bytes sent directly.
                // SAFETY: `sbytes` is valid for writes, and the system takes a null header.
                #[expect(
                    unsafe_code,
                    reason = "system call through libc, which has no safe wrapper"
                )]
                let result = unsafe {
                    libc::sendfile(
                        self.fd_in,
                        self.fd_out.handle,
                        0,
                        self.len,
                        std::ptr::null_mut(),
                        &raw mut sbytes,
                        0,
                    )
                };
                if result < 0 {
                    i64::from(result)
                } else {
                    sbytes
                }
            };

            syscall_result(returned)
        };

        poll_result_or_wait(result, self.fd_out, cx, driver, Interest::WRITABLE)
    }
}
