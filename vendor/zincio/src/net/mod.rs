//! A networking module for `zincio`.
//!
//! This module provides async versions of common networking operations:
//! - TCP: [`TcpListener`], [`TcpStream`], [`PollTcpStream`]
//! - UDP: [`UdpSocket`]
//! - Unix domain sockets: [`UnixListener`], [`UnixStream`], [`PollUnixStream`]
//!
//! Implementation notes:
//! - On Linux with `io_uring` support, some operations use native async syscalls (e.g. `accept4`, `sendto`)
//!   via the async driver. When `io_uring` completion is available, operations complete directly.
//! - For platforms without native async support, operations either offload to a blocking thread pool
//!   or fall back to synchronous `std::net` calls.
//! - The runtime must be active when calling these functions; otherwise they will panic.
//!
//! # Examples
//!
//! ## TCP Server
//!
//! ```ignore
//! use zincio::net::TcpListener;
//!
//! let listener = TcpListener::bind("127.0.0.1:8080").await?;
//! loop {
//!     let (stream, addr) = listener.accept().await?;
//!     println!("Connection from: {}", addr);
//! }
//! ```
//!
//! ## UDP Client
//!
//! ```ignore
//! use zincio::net::UdpSocket;
//!
//! let socket = UdpSocket::bind("127.0.0.1:0").await?;
//! socket.connect("127.0.0.1:9000").await?;
//! socket.send(b"hello").await?;
//! ```
//!
//! ## Unix Domain Socket
//!
//! ```ignore
//! use zincio::net::UnixStream;
//!
//! let stream = UnixStream::connect("/tmp/mysocket").await?;
//! ```

#[cfg(target_os = "linux")]
pub mod kernel_tls;
#[macro_use]
mod macros;
mod tcp;
mod udp;
#[cfg(unix)]
mod unix;

pub use tcp::*;
pub use udp::*;
#[cfg(unix)]
pub use unix::*;

#[cfg(all(unix, not(syscall_accept4)))]
use std::os::fd::AsFd;
#[cfg(unix)]
use std::os::fd::{FromRawFd, OwnedFd};

/// Opens a stream socket that is closed on `exec`, as accepted sockets are: a child
/// process must not inherit it, or the peer sees no close while the child lives.
#[cfg(unix)]
fn new_stream_socket(domain: libc::c_int) -> Result<OwnedFd, std::io::Error> {
    #[cfg(syscall_accept4)]
    #[expect(
        unsafe_code,
        reason = "system call through libc, which has no safe wrapper"
    )]
    // `SOCK_CLOEXEC` came with `accept4`: the systems without `accept4` do not take the flag
    // in `socket` either, so they set `FD_CLOEXEC` afterwards, as `accept` does there.
    // SAFETY: `socket` takes no pointer.
    let socket_fd = unsafe { libc::socket(domain, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    #[cfg(not(syscall_accept4))]
    #[expect(
        unsafe_code,
        reason = "system call through libc, which has no safe wrapper"
    )]
    // SAFETY: `socket` takes no pointer.
    let socket_fd = unsafe { libc::socket(domain, libc::SOCK_STREAM, 0) };
    if socket_fd == -1 {
        return Err(std::io::Error::last_os_error());
    }
    #[expect(
        unsafe_code,
        reason = "the system returns a bare descriptor, and only the caller knows that it owns it"
    )]
    // SAFETY: `socket` has just returned this descriptor, and nothing else has it.
    let socket = unsafe { OwnedFd::from_raw_fd(socket_fd) };
    // Without `SOCK_CLOEXEC`, a child started between `socket` and `fcntl` still inherits it.
    #[cfg(not(syscall_accept4))]
    crate::sys::set_cloexec(socket.as_fd())?;
    Ok(socket)
}

#[cfg(target_os = "linux")]
fn unsent_bytes(socket: std::os::fd::BorrowedFd<'_>) -> Result<usize, std::io::Error> {
    use std::os::fd::AsRawFd as _;

    let mut unsent: libc::c_int = 0;
    #[expect(
        unsafe_code,
        reason = "system call through libc, which has no safe wrapper"
    )]
    // SAFETY: the socket is open, and `SIOCOUTQ`, which has the same number as `TIOCOUTQ`, writes
    // one `int`.
    let result = unsafe { libc::ioctl(socket.as_raw_fd(), libc::TIOCOUTQ, &raw mut unsent) };
    if result == -1 {
        return Err(std::io::Error::last_os_error());
    }
    usize::try_from(unsent).map_err(std::io::Error::other)
}
