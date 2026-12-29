mod accept;
#[cfg(unix)]
mod accept_unix;
mod connect;
#[cfg(all(target_os = "linux", feature = "fs"))]
mod fsync;
#[cfg(all(target_os = "linux", feature = "fs"))]
mod hard_link;
mod in_flight;
mod io_util;
#[cfg(target_os = "linux")]
mod late_accept;
#[cfg(all(target_os = "linux", feature = "fs"))]
mod mkdir;
#[cfg(all(target_os = "linux", feature = "fs"))]
mod open;
mod read;
#[cfg(feature = "fs")]
mod readat;
mod readiness;
mod readv;
mod recv;
mod recvfrom;
#[cfg(all(target_os = "linux", feature = "fs"))]
mod rename;
mod send;
// Windows "TransmitFile" could be supported, but it isn't because of
// Windows client edition concurrency limits on "TransmitFile" (max 2 operations)
#[cfg(all(any(target_os = "linux", target_os = "freebsd"), feature = "splice"))]
mod sendfile;
mod sendto;
#[cfg(all(target_os = "linux", feature = "splice"))]
mod splice;
#[cfg(all(
    target_os = "linux",
    any(target_env = "gnu", musl_v1_2_3),
    feature = "fs"
))]
mod statx; // musl libc 1.1.x doesn't support statx
#[cfg(all(target_os = "linux", feature = "fs"))]
mod symlink;
#[cfg(all(target_os = "linux", feature = "fs"))]
mod unlink;
#[cfg(all(target_os = "linux", feature = "process"))]
mod waitpid;
mod write;
#[cfg(feature = "fs")]
mod writeat;
mod writev;

use std::io;
use std::rc::Rc;
use std::task::Context;
use std::task::Poll;

#[cfg(target_os = "linux")]
pub(crate) use late_accept::LateAccepts;

pub(crate) use accept::AcceptOp;
#[cfg(unix)]
pub(crate) use accept_unix::AcceptUnixOp;
pub(crate) use connect::ConnectOp;
#[cfg(all(target_os = "linux", feature = "fs"))]
pub(crate) use fsync::FsyncOp;
#[cfg(all(target_os = "linux", feature = "fs"))]
pub(crate) use hard_link::HardLinkOp;
#[cfg(all(target_os = "linux", feature = "fs"))]
pub(crate) use mkdir::MkDirOp;
#[cfg(all(target_os = "linux", feature = "fs"))]
pub(crate) use open::OpenOp;
pub(crate) use read::ReadOp;
#[cfg(feature = "fs")]
pub(crate) use readat::ReadAtOp;
pub(crate) use readiness::ReadinessOp;
pub(crate) use readv::ReadvOp;
pub(crate) use recv::RecvOp;
pub(crate) use recvfrom::RecvfromOp;
#[cfg(all(target_os = "linux", feature = "fs"))]
pub(crate) use rename::RenameOp;
pub(crate) use send::SendOp;
#[cfg(all(any(target_os = "linux", target_os = "freebsd"), feature = "splice"))]
pub(crate) use sendfile::SendfileOp;
pub(crate) use sendto::SendtoOp;
#[cfg(all(target_os = "linux", feature = "splice"))]
pub(crate) use splice::SpliceOp;
#[cfg(all(
    target_os = "linux",
    any(target_env = "gnu", musl_v1_2_3),
    feature = "fs"
))]
pub(crate) use statx::StatxOp;
#[cfg(all(target_os = "linux", feature = "fs"))]
pub(crate) use symlink::SymlinkOp;
#[cfg(all(target_os = "linux", feature = "fs"))]
pub(crate) use unlink::UnlinkOp;
#[cfg(all(target_os = "linux", feature = "process"))]
pub(crate) use waitpid::WaitPidOp;
pub(crate) use write::WriteOp;
#[cfg(feature = "fs")]
pub(crate) use writeat::WriteAtOp;
pub(crate) use writev::WritevOp;

use crate::driver::AnyDriver;

pub(crate) trait Op {
    /// I/O operation return type
    type Output;

    /// Polls the operation for readiness (poll-based I/O).
    #[inline]
    fn poll_poll(
        &mut self,
        _cx: &mut Context<'_>,
        _driver: &AnyDriver,
    ) -> Poll<io::Result<Self::Output>> {
        Poll::Ready(Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "operation does not support poll-based submission",
        )))
    }

    /// Polls the operation for readiness (completion-based I/O).
    #[inline]
    fn poll_completion(
        &mut self,
        _cx: &mut Context<'_>,
        _driver: &Rc<AnyDriver>,
    ) -> Poll<io::Result<Self::Output>> {
        Poll::Ready(Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "operation does not support completion-based submission",
        )))
    }

    /// Polls the operation for readiness (automatically determined I/O).
    #[allow(unused)]
    #[inline]
    fn poll(
        &mut self,
        cx: &mut Context<'_>,
        driver: &Rc<AnyDriver>,
    ) -> Poll<io::Result<Self::Output>> {
        if driver.supports_completion() {
            self.poll_completion(cx, driver)
        } else {
            self.poll_poll(cx, driver)
        }
    }

    /// Builds an `io_uring` submission entry for this operation. Returns the
    /// constructed SQE.
    #[cfg(target_os = "linux")]
    #[inline]
    fn build_completion_entry(
        &mut self,
        _user_data: u64,
    ) -> Result<io_uring::squeue::Entry, io::Error> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "operation does not support completion-based submission",
        ))
    }

    /// Submits a Windows overlapped I/O operation for this operation.
    #[cfg(windows)]
    #[inline]
    fn submit_windows(
        &mut self,
        _overlapped: *mut windows_sys::Win32::System::IO::OVERLAPPED,
    ) -> Result<(), io::Error> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "operation does not support completion-based submission",
        ))
    }
}

#[cfg(all(test, target_os = "linux"))]
mod vectored_uring_tests {
    use std::future::poll_fn;

    use mio::Interest;

    use crate::op::{ReadvOp, WritevOp};
    use crate::{driver::AnyDriver, fd_inner::InnerRawHandle};

    #[cfg_attr(miri, ignore)]
    #[test]
    fn io_uring_vectored_read_write_pipe() {
        // Create a runtime with an io_uring driver and run the test inside it so
        // current_driver() is available for InnerRawHandle::new.
        let driver = AnyDriver::new_uring().expect("failed to create uring driver");
        let runtime = crate::executor::Runtime::new(driver);

        runtime.block_on(async {
            let mut fds: [libc::c_int; 2] = [0, 0];
            #[cfg(syscall_pipe2)]
            let res =
                unsafe { libc::pipe2(fds.as_mut_ptr().cast::<libc::c_int>(), libc::O_NONBLOCK) };
            #[cfg(not(syscall_pipe2))]
            let res = unsafe { libc::pipe(fds.as_mut_ptr() as *mut libc::c_int) };
            assert_eq!(res, 0, "pipe() failed");

            let rfd = fds[0];
            let wfd = fds[1];

            let rhandle = InnerRawHandle::new(rfd, Interest::READABLE)
                .expect("failed to create reader InnerRawHandle");
            let whandle = InnerRawHandle::new(wfd, Interest::WRITABLE)
                .expect("failed to create writer InnerRawHandle");

            let a = b"hello ";
            let b = b"world!";
            let bufs = vec![a.to_vec(), b.to_vec()];
            let total_len = a.len() + b.len();

            // poll_writev will choose completion-path (io_uring)
            // for this handle because the driver supports completions.
            let whandle_ref = &whandle;
            let mut writev_op = WritevOp::new(whandle_ref, bufs);
            let write_res = poll_fn(move |cx| whandle_ref.poll_op(cx, &mut writev_op)).await;
            let written = write_res.expect("writev failed");
            assert!(
                written > 0,
                "expected writev to write at least one byte (wrote 0)"
            );

            let read_buffers = vec![vec![0u8; 3], vec![0u8; total_len - 3]];

            // poll_readv will choose completion-path when available.
            let rhandle_ref = &rhandle;
            let mut readv_op = ReadvOp::new(rhandle_ref, read_buffers);
            let read_res = poll_fn(|cx| rhandle_ref.poll_op(cx, &mut readv_op)).await;
            let read = read_res.expect("readv failed");

            // It's possible for writev to be partial, so just check we read some data and
            // that the bytes we did read match the written prefix.
            assert!(read > 0, "expected to read at least one byte");

            let mut received = readv_op.take_bufs().concat();
            received.truncate(read);

            let expected = [a.as_slice(), b.as_slice()].concat();
            assert_eq!(
                received,
                expected[..received.len()],
                "received bytes don't match expected prefix"
            );

            // Close fds to avoid leaking
            unsafe {
                let _ = libc::close(rfd);
                let _ = libc::close(wfd);
            }
        });
    }
}
