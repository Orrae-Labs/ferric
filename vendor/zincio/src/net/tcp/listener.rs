//! TCP listener types for async I/O.
//!
//! This module provides:
//! - [`TcpListener`]: An async TCP listener that can use either completion-based or poll-based I/O.
//!
//! # Implementation details
//!
//! - On Linux with `io_uring` support, TCP operations use native async syscalls via the async driver.
//! - When `io_uring` completion is available, operations complete directly.
//! - For platforms without native async support, operations fall back to synchronous `std::net` calls.
//! - The runtime must be active when calling these types' methods; otherwise they will panic.

use std::future::poll_fn;
use std::io;
use std::net::{SocketAddr, TcpListener as StdTcpListener, ToSocketAddrs};
#[cfg(unix)]
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};
#[cfg(windows)]
use std::os::windows::io::AsRawSocket;

use mio::Interest;
#[cfg(windows)]
use windows_sys::Win32::Networking::WinSock::{
    self as WinSock, AF_INET6, IPPROTO_IPV6, IPV6_V6ONLY, SOCKADDR, SOMAXCONN,
};

use crate::op::AcceptOp;
use crate::sys::{address_len, socket_addr_to_raw};
#[cfg(windows)]
use crate::sys::{new_stream_socket, socket_result, to_socket};
use crate::{fd_inner::InnerRawHandle, net::TcpStream};

#[cfg(unix)]
#[expect(
    unsafe_code,
    reason = "system call through libc, which has no safe wrapper"
)]
fn bind_one(address: SocketAddr) -> Result<StdTcpListener, io::Error> {
    let (domain, raw_addr, raw_addr_len) = socket_addr_to_raw(address);
    let listener = StdTcpListener::from(crate::net::new_stream_socket(domain)?);

    set_option(listener.as_fd(), libc::SOL_SOCKET, libc::SO_REUSEADDR, 1)?;
    if domain == libc::AF_INET6 {
        set_option(listener.as_fd(), libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, 0)?;
    }

    // SAFETY: the first `raw_addr_len` bytes of `raw_addr` are a socket address.
    let bind_result = unsafe {
        libc::bind(
            listener.as_raw_fd(),
            (&raw const raw_addr).cast::<libc::sockaddr>(),
            raw_addr_len,
        )
    };
    if bind_result == -1 {
        return Err(io::Error::last_os_error());
    }

    // SAFETY: the socket is open, and `listen` takes no pointer.
    if unsafe { libc::listen(listener.as_raw_fd(), libc::SOMAXCONN) } == -1 {
        return Err(io::Error::last_os_error());
    }

    Ok(listener)
}

/// Sets a socket option that is one integer.
#[cfg(unix)]
fn set_option(
    socket: BorrowedFd<'_>,
    level: libc::c_int,
    name: libc::c_int,
    value: libc::c_int,
) -> io::Result<()> {
    // SAFETY: the system reads `value`, which has the length that is given.
    #[expect(
        unsafe_code,
        reason = "system call through libc, which has no safe wrapper"
    )]
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            level,
            name,
            (&raw const value).cast(),
            address_len::<libc::c_int>(),
        )
    };
    if result == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(windows)]
#[expect(unsafe_code, reason = "Win32 FFI call; no safe wrapper exists")]
fn bind_one(address: SocketAddr) -> Result<StdTcpListener, io::Error> {
    const BACKLOG: i32 = SOMAXCONN.cast_signed();
    let (domain, raw_addr, raw_addr_len) = socket_addr_to_raw(address);
    let listener = StdTcpListener::from(new_stream_socket(domain)?);
    let socket = to_socket(listener.as_raw_socket());

    if domain == i32::from(AF_INET6) {
        let ipv6_only: i32 = 0;
        // SAFETY: the system reads `ipv6_only`, which has the length that is given.
        socket_result(unsafe {
            WinSock::setsockopt(
                socket,
                IPPROTO_IPV6,
                IPV6_V6ONLY,
                (&raw const ipv6_only).cast(),
                address_len::<i32>(),
            )
        })?;
    }

    // SAFETY: the first `raw_addr_len` bytes of `raw_addr` are a socket address.
    socket_result(unsafe {
        WinSock::bind(
            socket,
            (&raw const raw_addr).cast::<SOCKADDR>(),
            raw_addr_len,
        )
    })?;

    // SAFETY: the socket is open, and `listen` takes no pointer.
    socket_result(unsafe { WinSock::listen(socket, BACKLOG) })?;

    Ok(listener)
}

/// An async TCP listener that can use either completion-based or poll-based I/O.
///
/// This is the async version of [`std::net::TcpListener`].
///
/// # Implementation details
///
/// - On Linux with `io_uring` support, TCP operations use native async syscalls via the async driver.
/// - When `io_uring` completion is available, operations complete directly.
/// - For platforms without native async support, operations fall back to synchronous `std::net` calls.
/// - The runtime must be active when calling these methods; otherwise they will panic.
///
/// # Examples
///
/// ```ignore
/// use zincio::net::TcpListener;
///
/// let listener = TcpListener::bind("127.0.0.1:8080").await?;
/// loop {
///     let (stream, addr) = listener.accept().await?;
///     println!("Connection from: {}", addr);
/// }
/// ```
pub struct TcpListener {
    /// Declared first: the registration ends before the descriptor is closed.
    handle: InnerRawHandle,
    inner: StdTcpListener,
}

impl TcpListener {
    /// Creates a new `TcpListener` which will be bound to the specified address.
    ///
    /// This is the async version of [`std::net::TcpListener::bind`].
    ///
    /// # Errors
    ///
    /// This function will return an error in the following situations:
    /// - DNS resolution fails
    /// - The address is already in use
    /// - The process lacks permissions to bind to the address
    /// - The runtime is not active
    #[inline]
    pub fn bind(address: impl ToSocketAddrs) -> Result<Self, io::Error> {
        let addresses = address.to_socket_addrs()?;
        let mut last_error = None;
        for address in addresses {
            match bind_one(address) {
                Ok(inner) => return Self::from_std(inner),
                Err(err) => last_error = Some(err),
            }
        }

        Err(last_error
            .unwrap_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no addresses")))
    }

    /// Creates a new `TcpListener` from a standard library `TcpListener`.
    ///
    /// # Errors
    ///
    /// This function will return an error if registration with the async driver fails.
    #[inline]
    pub fn from_std(inner: std::net::TcpListener) -> Result<Self, io::Error> {
        #[cfg(unix)]
        let handle = InnerRawHandle::new(inner.as_raw_fd(), Interest::READABLE)?;
        #[cfg(windows)]
        let handle = InnerRawHandle::new(
            crate::fd_inner::RawOsHandle::Socket(inner.as_raw_socket()),
            Interest::READABLE,
        )?;
        inner.set_nonblocking(!handle.uses_completion())?;
        Ok(Self { handle, inner })
    }

    /// Creates a new `TcpListener` from a standard library `TcpListener` in poll mode.
    ///
    /// This could be useful when using cloned `TcpListener` on Windows.
    ///
    /// # Errors
    ///
    /// This function will return an error if registration with the async driver fails.
    #[cfg(windows)]
    #[inline]
    pub fn from_std_poll(inner: std::net::TcpListener) -> Result<Self, io::Error> {
        let handle = InnerRawHandle::new_with_mode(
            crate::fd_inner::RawOsHandle::Socket(inner.as_raw_socket()),
            Interest::READABLE,
            crate::driver::RegistrationMode::Poll,
        )?;
        inner.set_nonblocking(!handle.uses_completion())?;
        Ok(Self { handle, inner })
    }

    /// Returns the local address of this listener.
    ///
    /// # Errors
    ///
    /// This function will return an error if the underlying socket is not bound.
    #[inline]
    pub fn local_addr(&self) -> Result<SocketAddr, io::Error> {
        self.inner.local_addr()
    }

    /// Accepts a new incoming connection from this listener.
    ///
    /// This is the async version of [`std::net::TcpListener::accept`].
    ///
    /// # Errors
    ///
    /// This function will return an error in the following situations:
    /// - The listener is not bound to an address
    /// - The runtime is not active
    #[inline]
    #[expect(
        clippy::future_not_send,
        reason = "the runtime polls each future on the thread that spawned it, so it never moves between threads"
    )]
    pub async fn accept(&self) -> Result<(TcpStream, SocketAddr), io::Error> {
        let mut op = AcceptOp::new(&self.handle);
        let (socket, address) = poll_fn(move |cx| self.handle.poll_op(cx, &mut op)).await?;
        // If the registration fails, dropping the std stream closes the socket.
        let std_stream = std::net::TcpStream::from(socket);
        Ok((TcpStream::from_std(std_stream)?, address))
    }
}

impl_handle_traits!(TcpListener);
impl_handle_windows_traits!(TcpListener);
