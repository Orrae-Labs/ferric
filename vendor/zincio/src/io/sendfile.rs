//! Sendfile operations for Linux and FreeBSD.

use std::os::fd::AsRawFd;
#[cfg(target_os = "linux")]
use std::os::fd::{AsFd, OwnedFd};

#[cfg(target_os = "linux")]
use mio::Interest;

#[cfg(target_os = "linux")]
use crate::fd_inner::InnerRawHandle;
use crate::io::AsInnerRawHandle;
#[cfg(target_os = "linux")]
use crate::sys::set_nonblocking;

#[cfg(target_os = "linux")]
use super::splice::splice;

#[cfg(target_os = "linux")]
#[expect(
    clippy::future_not_send,
    reason = "the runtime polls each future on the thread that spawned it, so it never moves between threads"
)]
async fn sendfile_exact_completion<'a, 'b>(
    from: &'a impl AsRawFd,
    to: &'b impl AsInnerRawHandle<'b>,
    len: u64,
) -> Result<u64, std::io::Error> {
    // splice() requires at least one of the file descriptors to be a pipe.
    // Therefore, we need to create a pipe and use it as the destination.
    let (pipe_reader, pipe_writer) = std::io::pipe()?;

    // We only need to poll the pipe writer for writability.
    let pipe_writer_handle = WriteOwnedFd::new(pipe_writer.into())?;

    let mut total_from_file = 0;
    let mut total_to_socket = 0;
    let mut file_eof = false;
    while (total_from_file < len && !file_eof) || total_to_socket < total_from_file {
        let splice_from_file_len = usize::try_from((len - total_from_file).min(usize::MAX as u64))
            .map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "integer conversion out of range",
                )
            })?;
        if !file_eof && splice_from_file_len > 0 {
            let n = splice(from, &pipe_writer_handle, splice_from_file_len).await?;
            if n == 0 {
                file_eof = true;
            } else {
                total_from_file += n as u64;
            }
        }

        let splice_to_socket_len = usize::try_from(
            (total_from_file - total_to_socket).min(usize::MAX as u64),
        )
        .map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "integer conversion out of range",
            )
        })?;
        if splice_to_socket_len > 0 {
            let n = splice(&pipe_reader, to, splice_to_socket_len).await?;
            if n == 0 {
                break;
            }
            total_to_socket += n as u64;
        }
    }

    drop(pipe_reader);
    drop(pipe_writer_handle);

    Ok(total_to_socket)
}

#[expect(
    clippy::future_not_send,
    reason = "the runtime polls each future on the thread that spawned it, so it never moves between threads"
)]
async fn sendfile_exact_poll<'a, 'b>(
    from: &'a impl AsRawFd,
    to: &'b impl AsInnerRawHandle<'b>,
    len: u64,
) -> Result<u64, std::io::Error> {
    let mut total = 0;
    while total < len {
        let len_to_copy = usize::try_from((len - total).min(usize::MAX as u64)).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "integer conversion out of range",
            )
        })?;
        let n = {
            let to_handle = to.as_inner_raw_handle();

            let mut op = crate::op::SendfileOp::new(from.as_raw_fd(), to_handle, len_to_copy);
            std::future::poll_fn(move |cx| to_handle.poll_op(cx, &mut op)).await?
        };
        if n == 0 {
            break;
        }
        total += n as u64;
    }

    Ok(total)
}

/// Transfer data from a file to a socket using `sendfile` semantics.
///
/// - **Linux with `io_uring`** - uses `splice` with an intermediate pipe to transfer data.
/// - **Linux with `epoll`, FreeBSD** - uses `sendfile` syscall.
///
/// This function isn't supported on Windows, due to concurrency limits on client versions
/// of Windows regarding `TransmitFile`.
///
/// # Errors
/// Returns an error if the underlying data transfer fails.
#[expect(
    clippy::future_not_send,
    reason = "the runtime polls each future on the thread that spawned it, so it never moves between threads"
)]
pub async fn sendfile_exact<'a, 'b>(
    from: &'a impl AsRawFd,
    to: &'b impl AsInnerRawHandle<'b>,
    len: u64,
) -> std::io::Result<u64> {
    #[cfg(target_os = "linux")]
    if to.as_inner_raw_handle().uses_completion() {
        return sendfile_exact_completion(from, to, len).await;
    }

    sendfile_exact_poll(from, to, len).await
}

#[cfg(target_os = "linux")]
struct WriteOwnedFd {
    /// Declared first: the registration ends before the descriptor is closed.
    handle: InnerRawHandle,
    _writer: OwnedFd,
}

#[cfg(target_os = "linux")]
impl WriteOwnedFd {
    fn new(writer: OwnedFd) -> std::io::Result<Self> {
        let handle = InnerRawHandle::new(writer.as_raw_fd(), Interest::WRITABLE)?;
        if !handle.uses_completion() {
            let _open_descriptors_take_their_flags = set_nonblocking(writer.as_fd(), true);
        }
        Ok(Self {
            _writer: writer,
            handle,
        })
    }
}

#[cfg(target_os = "linux")]
impl<'a> AsInnerRawHandle<'a> for WriteOwnedFd {
    #[inline]
    fn as_inner_raw_handle(&'a self) -> &'a InnerRawHandle {
        &self.handle
    }
}
