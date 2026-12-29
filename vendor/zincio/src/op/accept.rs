#[cfg(windows)]
use std::ffi::c_void;
use std::io;
use std::net::SocketAddr;
#[cfg(unix)]
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
#[cfg(windows)]
use std::os::windows::io::{FromRawSocket, OwnedSocket, RawSocket};
#[cfg(windows)]
use std::ptr;
use std::rc::Rc;
use std::task::{ready, Context, Poll};

use mio::Interest;
#[cfg(windows)]
use windows_sys::Win32::{
    Networking::WinSock::{
        self as WinSock, AF_INET, AF_INET6, INVALID_SOCKET, IPPROTO_TCP, SOCKADDR, SOCKADDR_IN6,
        SOCKET, SOCK_STREAM, SOL_SOCKET, SO_UPDATE_ACCEPT_CONTEXT, WSAID_ACCEPTEX,
        WSAID_GETACCEPTEXSOCKADDRS, WSA_FLAG_OVERLAPPED, WSA_IO_PENDING,
    },
    System::IO::OVERLAPPED,
};

use crate::driver::AnyDriver;
#[cfg(windows)]
use crate::driver::LateResult;
use crate::fd_inner::InnerRawHandle;
#[cfg(windows)]
use crate::fd_inner::RawOsHandle;
use crate::op::in_flight::{poll_submitted, InFlight, SubmitOp};
#[cfg(target_os = "linux")]
use crate::op::late_accept::LateAcceptWaiter;
use crate::op::Op;
#[cfg(unix)]
use crate::sys::set_cloexec;
#[cfg(windows)]
use crate::sys::AddressStorage;
#[cfg(windows)]
use crate::sys::{
    address_len, extension_function, last_socket_error, size_u32, socket_result, to_socket,
};
use crate::sys::{empty_address, socket_addr_from_raw, ADDRESS_STORAGE_LEN};

#[cfg(windows)]
fn listener_socket_family(listener_socket: SOCKET) -> Result<i32, io::Error> {
    let mut addr = SOCKADDR_IN6::default();
    let mut addr_len = address_len::<SOCKADDR_IN6>();
    // SAFETY: `addr` has room for `addr_len` bytes.
    #[expect(unsafe_code, reason = "Win32 FFI call; no safe wrapper exists")]
    socket_result(unsafe {
        WinSock::getsockname(
            listener_socket,
            (&raw mut addr).cast::<SOCKADDR>(),
            &raw mut addr_len,
        )
    })?;

    Ok(i32::from(addr.sin6_family))
}

#[cfg(windows)]
fn create_accept_socket(listener_socket: SOCKET) -> Result<SOCKET, io::Error> {
    let family = listener_socket_family(listener_socket)?;
    if family != i32::from(AF_INET) && family != i32::from(AF_INET6) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unsupported listening socket family for AcceptEx",
        ));
    }

    // SAFETY: the call takes no protocol information, which is its only pointer.
    #[expect(unsafe_code, reason = "Win32 FFI call; no safe wrapper exists")]
    let accept_socket = unsafe {
        WinSock::WSASocketW(
            family,
            SOCK_STREAM,
            IPPROTO_TCP,
            ptr::null_mut(),
            0,
            WSA_FLAG_OVERLAPPED,
        )
    };
    if accept_socket == INVALID_SOCKET {
        return Err(last_socket_error());
    }

    Ok(accept_socket)
}

#[cfg(windows)]
#[expect(unsafe_code, reason = "Win32 FFI call; no safe wrapper exists")]
fn set_accept_context(listener_socket: SOCKET, accepted_socket: SOCKET) -> Result<(), io::Error> {
    // SAFETY: the option is a socket, and the call reads it from `listener_socket`.
    socket_result(unsafe {
        WinSock::setsockopt(
            accepted_socket,
            SOL_SOCKET,
            SO_UPDATE_ACCEPT_CONTEXT,
            (&raw const listener_socket).cast(),
            address_len::<SOCKET>(),
        )
    })
}

/// Closes a socket that is not going to be used.
///
/// # Safety
///
/// `socket` must be open, and nothing may use it afterwards.
#[cfg(windows)]
#[expect(unsafe_code, reason = "the socket must not be used after this call")]
unsafe fn close_socket(socket: SOCKET) {
    let _there_is_nobody_to_tell_about_a_failed_close = WinSock::closesocket(socket);
}

#[cfg(windows)]
const ACCEPTEX_ADDR_LEN: u32 = size_u32::<AddressStorage>() + 16;

#[cfg(unix)]
type AcceptedSocket = OwnedFd;
#[cfg(windows)]
type AcceptedSocket = OwnedSocket;

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct AcceptOp<'a> {
    handle: &'a InnerRawHandle,
    #[cfg(windows)]
    accept_ex: WinSock::LPFN_ACCEPTEX,
    #[cfg(windows)]
    get_accept_ex_sockaddrs: WinSock::LPFN_GETACCEPTEXSOCKADDRS,
    #[cfg(windows)]
    accept_socket: Option<SOCKET>,
    #[cfg(windows)]
    bytes_received: u32,
    #[cfg(windows)]
    accept_output_buffer: Option<Box<[u8]>>,
    in_flight: Option<InFlight>,
    #[cfg(target_os = "linux")]
    late: LateAcceptWaiter<'a>,
}

impl<'a> AcceptOp<'a> {
    #[inline]
    pub(crate) fn new(handle: &'a InnerRawHandle) -> Self {
        Self {
            handle,
            #[cfg(windows)]
            accept_ex: None,
            #[cfg(windows)]
            get_accept_ex_sockaddrs: None,
            #[cfg(windows)]
            accept_socket: None,
            #[cfg(windows)]
            bytes_received: 0,
            #[cfg(windows)]
            accept_output_buffer: None,
            in_flight: None,
            #[cfg(target_os = "linux")]
            late: LateAcceptWaiter::new(handle),
        }
    }
}

#[cfg(unix)]
fn accept_poll_unix(
    fd: RawFd,
    handle: &InnerRawHandle,
    driver: &AnyDriver,
    cx: &Context<'_>,
) -> Poll<io::Result<(AcceptedSocket, SocketAddr)>> {
    #[cfg(syscall_accept4)]
    // SAFETY: the call may leave out the address of the peer.
    #[expect(
        unsafe_code,
        reason = "system call through libc, which has no safe wrapper"
    )]
    let accepted_fd = unsafe {
        libc::accept4(
            fd,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
        )
    };
    #[cfg(not(syscall_accept4))]
    // SAFETY: the call may leave out the address of the peer.
    #[expect(
        unsafe_code,
        reason = "system call through libc, which has no safe wrapper"
    )]
    let accepted_fd = unsafe { libc::accept(fd, std::ptr::null_mut(), std::ptr::null_mut()) };
    if accepted_fd == -1 {
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::WouldBlock {
            if let Err(err) = driver.submit_poll(handle, cx.waker().clone(), Interest::READABLE) {
                return Poll::Ready(Err(err));
            }
            return Poll::Pending;
        }
        return Poll::Ready(Err(error));
    }

    // SAFETY: `accept` has just returned this descriptor, and nothing else has it.
    #[expect(
        unsafe_code,
        reason = "the system returns a bare descriptor, and only the caller knows that it owns it"
    )]
    let socket = unsafe { OwnedFd::from_raw_fd(accepted_fd) };

    // `accept4` has set close-on-exec and non-blocking already.
    #[cfg(not(syscall_accept4))]
    set_cloexec(socket.as_fd())?;

    Poll::Ready(with_peer_address(socket))
}

#[cfg(windows)]
#[expect(
    unsafe_code,
    reason = "each call goes to the system, with raw descriptors and pointers"
)]
fn accept_poll_windows(
    handle: &InnerRawHandle,
    driver: &AnyDriver,
    cx: &Context<'_>,
) -> Poll<io::Result<(AcceptedSocket, SocketAddr)>> {
    let RawOsHandle::Socket(listener_socket) = handle.handle else {
        return Poll::Ready(Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid raw handle",
        )));
    };

    // SAFETY: the call may leave out the address of the peer.
    let accepted_socket =
        unsafe { WinSock::accept(to_socket(listener_socket), ptr::null_mut(), ptr::null_mut()) };
    if accepted_socket == INVALID_SOCKET {
        let error = last_socket_error();
        if error.kind() == io::ErrorKind::WouldBlock {
            if let Err(err) = driver.submit_poll(handle, cx.waker().clone(), Interest::READABLE) {
                return Poll::Ready(Err(err));
            }
            return Poll::Pending;
        }
        return Poll::Ready(Err(error));
    }

    let mut peer = empty_address();
    let mut peer_len = ADDRESS_STORAGE_LEN;
    // SAFETY: `peer` has room for `peer_len` bytes.
    let named = socket_result(unsafe {
        WinSock::getpeername(
            accepted_socket,
            (&raw mut peer).cast::<SOCKADDR>(),
            &raw mut peer_len,
        )
    });
    let address = match named.and_then(|()| socket_addr_from_raw(&peer)) {
        Ok(address) => address,
        Err(err) => {
            // SAFETY: `accept` has returned this socket, and nothing else has it.
            unsafe { close_socket(accepted_socket) };
            return Poll::Ready(Err(err));
        }
    };

    // SAFETY: `accept` has returned this socket, and nothing else has it.
    let socket = unsafe { OwnedSocket::from_raw_socket(accepted_socket as RawSocket) };
    Poll::Ready(Ok((socket, address)))
}

impl Op for AcceptOp<'_> {
    type Output = (AcceptedSocket, SocketAddr);

    #[cfg(any(unix, windows))]
    #[inline]
    fn poll_poll(
        &mut self,
        cx: &mut Context<'_>,
        driver: &AnyDriver,
    ) -> Poll<io::Result<Self::Output>> {
        #[cfg(unix)]
        {
            accept_poll_unix(self.handle.handle, self.handle, driver, cx)
        }

        #[cfg(windows)]
        {
            accept_poll_windows(self.handle, driver, cx)
        }
    }

    #[cfg(any(unix, windows))]
    #[inline]
    fn poll_completion(
        &mut self,
        cx: &mut Context<'_>,
        driver: &Rc<AnyDriver>,
    ) -> Poll<io::Result<Self::Output>> {
        #[cfg(target_os = "linux")]
        if let Some(socket) = self.late.take(cx) {
            return Poll::Ready(with_peer_address(socket));
        }
        let result = ready!(poll_submitted(self, cx, driver))?;
        if result < 0 {
            #[cfg(windows)]
            if let Some(accept_socket) = self.accept_socket.take() {
                // SAFETY: the operation has opened this socket, and has just given it up.
                #[expect(
                    unsafe_code,
                    reason = "the socket is a bare handle, which only its owner may close"
                )]
                unsafe {
                    close_socket(accept_socket);
                }
            }
            return Poll::Ready(Err(io::Error::from_raw_os_error(-result)));
        }

        #[cfg(unix)]
        {
            poll_completion_unix(result)
        }

        #[cfg(windows)]
        {
            poll_completion_windows(self, result)
        }
    }

    #[cfg(windows)]
    #[inline]
    #[expect(
        unsafe_code,
        reason = "each call goes to the system, with raw descriptors and pointers"
    )]
    fn submit_windows(&mut self, overlapped: *mut OVERLAPPED) -> Result<(), io::Error> {
        let RawOsHandle::Socket(listener_socket) = self.handle.handle else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "AcceptEx can be used only with listening sockets",
            ));
        };
        let listener_socket = to_socket(listener_socket);

        let accept_ex = if let Some(accept_ex) = self.accept_ex {
            accept_ex
        } else {
            // SAFETY: the field has the type of the function that the GUID stands for.
            let loaded =
                unsafe { extension_function(listener_socket, WSAID_ACCEPTEX, "AcceptEx")? };
            *self.accept_ex.insert(loaded)
        };
        if self.get_accept_ex_sockaddrs.is_none() {
            // SAFETY: the field has the type of the function that the GUID stands for.
            self.get_accept_ex_sockaddrs = Some(unsafe {
                extension_function(
                    listener_socket,
                    WSAID_GETACCEPTEXSOCKADDRS,
                    "GetAcceptExSockaddrs",
                )?
            });
        }

        let accept_socket = match self.accept_socket {
            Some(accept_socket) => accept_socket,
            None => *self
                .accept_socket
                .insert(create_accept_socket(listener_socket)?),
        };
        let accept_output_buffer = self
            .accept_output_buffer
            .get_or_insert_with(|| vec![0u8; ACCEPTEX_ADDR_LEN as usize].into_boxed_slice());

        // SAFETY: the output buffer has room for no data, no local address and a peer address of
        // `ACCEPTEX_ADDR_LEN` bytes. This operation, or the driver after `abandon`, keeps the
        // buffer until the system is done.
        let accepted = unsafe {
            accept_ex(
                listener_socket,
                accept_socket,
                accept_output_buffer.as_mut_ptr().cast::<c_void>(),
                0,
                0,
                ACCEPTEX_ADDR_LEN,
                &raw mut self.bytes_received,
                overlapped,
            )
        };
        if accepted != 0 {
            return Ok(());
        }

        let error = last_socket_error();
        if error.raw_os_error() == Some(WSA_IO_PENDING) {
            return Ok(());
        }
        if let Some(socket) = self.accept_socket.take() {
            // SAFETY: the operation has opened this socket, and has just given it up.
            unsafe { close_socket(socket) };
        }
        Err(error)
    }

    #[cfg(target_os = "linux")]
    #[inline]
    fn build_completion_entry(
        &mut self,
        user_data: u64,
    ) -> Result<io_uring::squeue::Entry, io::Error> {
        use io_uring::{opcode, types};

        let entry = opcode::Accept::new(
            types::Fd(self.handle.handle),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
        .flags(libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC)
        .build()
        .user_data(user_data);

        Ok(entry)
    }
}

#[cfg(unix)]
#[inline]
fn poll_completion_unix(result: i32) -> Poll<io::Result<(AcceptedSocket, SocketAddr)>> {
    // SAFETY: the completion of the accept has just returned this descriptor, and
    // nothing else has it.
    #[expect(
        unsafe_code,
        reason = "the system returns a bare descriptor, and only the caller knows that it owns it"
    )]
    let socket = unsafe { OwnedFd::from_raw_fd(result) };
    set_cloexec(socket.as_fd())?;

    Poll::Ready(with_peer_address(socket))
}

/// Adds the address of the client to an accepted `socket`.
///
/// This fails if the client has already reset the connection. The socket is
/// closed then: nobody else knows its descriptor.
#[cfg(unix)]
fn with_peer_address(socket: OwnedFd) -> io::Result<(AcceptedSocket, SocketAddr)> {
    let mut peer = empty_address();
    let mut peer_len = ADDRESS_STORAGE_LEN;
    // SAFETY: `socket` is open, and `peer` has room for `peer_len` bytes.
    #[expect(
        unsafe_code,
        reason = "system call through libc, which has no safe wrapper"
    )]
    let result = unsafe {
        libc::getpeername(
            socket.as_raw_fd(),
            (&raw mut peer).cast::<libc::sockaddr>(),
            &raw mut peer_len,
        )
    };
    if result == -1 {
        return Err(io::Error::last_os_error());
    }

    let address = socket_addr_from_raw(&peer)?;
    Ok((socket, address))
}

#[cfg(windows)]
#[inline]
#[expect(
    unsafe_code,
    reason = "each call goes to the system, with raw descriptors and pointers"
)]
fn poll_completion_windows(
    op: &mut AcceptOp<'_>,
    _result: i32,
) -> Poll<io::Result<(AcceptedSocket, SocketAddr)>> {
    let RawOsHandle::Socket(listener_socket) = op.handle.handle else {
        return Poll::Ready(Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "AcceptEx can be used only with listening sockets",
        )));
    };

    let Some(accept_socket) = op.accept_socket.take() else {
        return Poll::Ready(Err(io::Error::other(
            "AcceptEx completion missing accepted socket",
        )));
    };

    if let Err(err) = set_accept_context(to_socket(listener_socket), accept_socket) {
        // SAFETY: the operation has opened this socket, and has just given it up.
        unsafe { close_socket(accept_socket) };
        return Poll::Ready(Err(err));
    }

    let Some(peer) = op.accept_output_buffer.take() else {
        return Poll::Ready(Err(io::Error::other(
            "AcceptEx completion missing peer address",
        )));
    };

    let mut local_sockaddr: *mut SOCKADDR = ptr::null_mut();
    let mut local_sockaddr_len: i32 = 0;
    let mut remote_sockaddr: *mut SOCKADDR = ptr::null_mut();
    let mut remote_sockaddr_len: i32 = 0;

    let Some(get_accept_ex_sockaddrs) = op.get_accept_ex_sockaddrs else {
        return Poll::Ready(Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "GetAcceptExSockaddrs extension function is unavailable",
        )));
    };

    // SAFETY: `AcceptEx` has filled `peer`, and the lengths are those that it was called with.
    unsafe {
        get_accept_ex_sockaddrs(
            peer.as_ptr().cast::<c_void>(),
            0,
            0,
            ACCEPTEX_ADDR_LEN,
            &raw mut local_sockaddr,
            &raw mut local_sockaddr_len,
            &raw mut remote_sockaddr,
            &raw mut remote_sockaddr_len,
        );
    };

    if remote_sockaddr.is_null() {
        return Poll::Ready(Err(io::Error::other("can't obtain remote socket address")));
    }

    let mut remote = empty_address();
    let remote_len = usize::try_from(remote_sockaddr_len)
        .unwrap_or(0)
        .min(size_of::<AddressStorage>());
    // SAFETY: the call has found an address of this length in `peer`, and `remote` has room for it.
    unsafe {
        ptr::copy_nonoverlapping(
            remote_sockaddr.cast::<u8>(),
            (&raw mut remote).cast::<u8>(),
            remote_len,
        );
    };
    let address = match socket_addr_from_raw(&remote) {
        Ok(address) => address,
        Err(err) => {
            // SAFETY: the operation has opened this socket, and has just given it up.
            unsafe { close_socket(accept_socket) };
            return Poll::Ready(Err(err));
        }
    };

    // SAFETY: the operation has opened this socket, and has just given it up.
    let socket = unsafe { OwnedSocket::from_raw_socket(accept_socket as RawSocket) };
    Poll::Ready(Ok((socket, address)))
}

impl SubmitOp for AcceptOp<'_> {
    #[inline]
    fn in_flight(&mut self) -> &mut Option<InFlight> {
        &mut self.in_flight
    }
}

impl Drop for AcceptOp<'_> {
    #[inline]
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        if let Some(in_flight) = self.in_flight.take() {
            in_flight.abandon(self.late.late_result(), ());
        }
        #[cfg(windows)]
        if let Some(in_flight) = self.in_flight.take() {
            in_flight.abandon(LateResult::Nothing, self.accept_output_buffer.take());
        }
        #[cfg(windows)]
        if let Some(socket) = self.accept_socket.take() {
            // SAFETY: the socket is open, and only this operation has it.
            #[expect(
                unsafe_code,
                reason = "the socket is a bare handle, which only its owner may close"
            )]
            unsafe {
                close_socket(socket);
            }
        }
    }
}
