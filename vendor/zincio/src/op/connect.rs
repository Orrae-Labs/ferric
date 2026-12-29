use std::io;
use std::mem;
#[cfg(windows)]
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
#[cfg(unix)]
use std::os::fd::RawFd;
use std::rc::Rc;
use std::task::{ready, Context, Poll};

use mio::Interest;
#[cfg(windows)]
use windows_sys::Win32::Networking::WinSock::{
    self as WinSock, ADDRESS_FAMILY, AF_INET, AF_INET6, SOCKADDR, SOCKET, SOL_SOCKET, SO_ERROR,
    SO_UPDATE_CONNECT_CONTEXT, WSAEADDRINUSE, WSAEALREADY, WSAEINPROGRESS, WSAEINVAL,
    WSAEWOULDBLOCK, WSAID_CONNECTEX, WSA_IO_PENDING,
};
#[cfg(windows)]
use windows_sys::Win32::System::IO::OVERLAPPED;

use crate::driver::{AnyDriver, LateResult};
use crate::fd_inner::InnerRawHandle;
#[cfg(windows)]
use crate::fd_inner::RawOsHandle;
use crate::op::held::Held;
use crate::op::in_flight::{poll_submitted, InFlight, SubmitOp};
use crate::op::Op;
use crate::sys::{address_len, completion_result, AddressLen};
#[cfg(unix)]
use crate::sys::{empty_address, ADDRESS_STORAGE_LEN};
#[cfg(windows)]
use crate::sys::{
    extension_function, last_socket_error, socket_addr_to_raw, socket_result, to_socket,
};

#[cfg(unix)]
type Sockaddr = libc::sockaddr;
#[cfg(windows)]
type Sockaddr = SOCKADDR;

/// `true` if the code says that the socket is still connecting.
#[cfg(unix)]
const fn is_connecting(code: i32) -> bool {
    matches!(code, libc::EINPROGRESS | libc::EALREADY | libc::EWOULDBLOCK)
}

/// `true` if the code says that the socket is still connecting.
#[cfg(windows)]
const fn is_connecting(code: i32) -> bool {
    matches!(code, WSAEINPROGRESS | WSAEALREADY | WSAEWOULDBLOCK)
}

/// Takes the error of the connection off the socket. It is 0 if there is none.
#[cfg(unix)]
fn take_socket_error(socket: RawFd) -> io::Result<i32> {
    let mut code: libc::c_int = 0;
    let mut code_len = address_len::<libc::c_int>();
    // SAFETY: `code` has room for `code_len` bytes, which the call writes at most.
    #[expect(
        unsafe_code,
        reason = "system call through libc, which has no safe wrapper"
    )]
    let result = unsafe {
        libc::getsockopt(
            socket,
            libc::SOL_SOCKET,
            libc::SO_ERROR,
            (&raw mut code).cast(),
            &raw mut code_len,
        )
    };
    if result == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(code)
}

/// Takes the error of the connection off the socket. It is 0 if there is none.
#[cfg(windows)]
fn take_socket_error(socket: SOCKET) -> io::Result<i32> {
    let mut code: i32 = 0;
    let mut code_len = address_len::<i32>();
    // SAFETY: `code` has room for `code_len` bytes, which the call writes at most.
    #[expect(unsafe_code, reason = "Win32 FFI call; no safe wrapper exists")]
    socket_result(unsafe {
        WinSock::getsockopt(
            socket,
            SOL_SOCKET,
            SO_ERROR,
            (&raw mut code).cast(),
            &raw mut code_len,
        )
    })?;
    Ok(code)
}

#[cfg(windows)]
fn ensure_connectex_bound(socket: SOCKET, family: ADDRESS_FAMILY) -> Result<(), io::Error> {
    let unspecified = match family {
        AF_INET => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        AF_INET6 => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unsupported socket family for ConnectEx",
            ))
        }
    };
    let (_, local, local_len) = socket_addr_to_raw(SocketAddr::new(unspecified, 0));
    // SAFETY: the first `local_len` bytes of `local` are a socket address.
    #[expect(unsafe_code, reason = "Win32 FFI call; no safe wrapper exists")]
    let bound = socket_result(unsafe {
        WinSock::bind(socket, (&raw const local).cast::<SOCKADDR>(), local_len)
    });
    match bound {
        Err(error) if !matches!(error.raw_os_error(), Some(WSAEINVAL | WSAEADDRINUSE)) => {
            Err(error)
        }
        _ => Ok(()),
    }
}

/// Returns whether the handshake is over, without a wait.
///
/// `getpeername` cannot tell: it already succeeds while the socket is in `SYN_SENT`, with the
/// peer that `connect` has recorded, and the first `WSARecv` on such a socket fails with
/// `WSAENOTCONN`. The socket is writable once the handshake has completed or failed.
#[cfg(windows)]
fn is_writable(socket: SOCKET) -> io::Result<bool> {
    let mut write_set = WinSock::FD_SET {
        fd_count: 1,
        ..Default::default()
    };
    write_set.fd_array[0] = socket;
    let timeout = WinSock::TIMEVAL {
        tv_sec: 0,
        tv_usec: 0,
    };
    // SAFETY: the set names one socket, and both pointers are valid for the call.
    #[expect(unsafe_code, reason = "Win32 FFI call; no safe wrapper exists")]
    let writable = unsafe {
        WinSock::select(
            0,
            std::ptr::null_mut(),
            &raw mut write_set,
            std::ptr::null_mut(),
            &raw const timeout,
        )
    };
    socket_result(writable)?;
    Ok(writable != 0)
}

#[cfg(windows)]
#[expect(unsafe_code, reason = "Win32 FFI call; no safe wrapper exists")]
fn set_connect_context(socket: SOCKET) -> Result<(), io::Error> {
    // SAFETY: the option takes no value.
    socket_result(unsafe {
        WinSock::setsockopt(
            socket,
            SOL_SOCKET,
            SO_UPDATE_CONNECT_CONTEXT,
            std::ptr::null(),
            0,
        )
    })
}

/// `A` is the type of the address.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ConnectOp<'a, A: 'static> {
    handle: &'a InnerRawHandle,
    /// The first `addr_len` bytes are a socket address.
    addr: Held<Box<A>>,
    addr_len: AddressLen,
    #[cfg(windows)]
    connect_ex: WinSock::LPFN_CONNECTEX,
    #[cfg(windows)]
    completion_bound: bool,
    in_flight: Option<InFlight>,
    #[cfg(any(unix, windows))]
    poll_connect_started: bool,
}

impl<'a, A: 'static> ConnectOp<'a, A> {
    /// Connects to the socket address in the first `addr_len` bytes of `addr`, which is one of
    /// the address types of the system.
    ///
    /// # Panics
    /// Panics if `addr` is shorter.
    #[inline]
    pub(crate) fn new(handle: &'a InnerRawHandle, addr: A, addr_len: AddressLen) -> Self {
        assert!(usize::try_from(addr_len).is_ok_and(|length| length <= mem::size_of::<A>()));
        Self {
            handle,
            addr: Held::new(Box::new(addr)),
            addr_len,
            in_flight: None,
            #[cfg(windows)]
            connect_ex: None,
            #[cfg(windows)]
            completion_bound: false,
            poll_connect_started: false,
        }
    }

    #[inline]
    fn addr(&self) -> *const Sockaddr {
        std::ptr::from_ref::<A>(self.addr.get()).cast()
    }

    /// Starts to connect in the background.
    #[cfg(unix)]
    fn start(&self) -> io::Result<()> {
        // SAFETY: the first `addr_len` bytes of the address are initialized, see `new`.
        #[expect(
            unsafe_code,
            reason = "system call through libc, which has no safe wrapper"
        )]
        let result = unsafe { libc::connect(self.handle.handle, self.addr(), self.addr_len) };
        if result != -1 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error().is_some_and(is_connecting) {
            return Ok(());
        }
        Err(error)
    }

    /// Starts to connect in the background.
    #[cfg(windows)]
    fn start(&self) -> io::Result<()> {
        let socket = self.socket("invalid raw handle")?;
        // SAFETY: the first `addr_len` bytes of the address are initialized, see `new`.
        #[expect(unsafe_code, reason = "Win32 FFI call; no safe wrapper exists")]
        let started =
            socket_result(unsafe { WinSock::connect(socket, self.addr(), self.addr_len) });
        match started {
            Err(error) if !error.raw_os_error().is_some_and(is_connecting) => Err(error),
            _ => Ok(()),
        }
    }

    /// Returns the socket, or an error with this message if the handle is another one.
    #[cfg(windows)]
    fn socket(&self, error: &'static str) -> io::Result<SOCKET> {
        match self.handle.handle {
            RawOsHandle::Socket(socket) => Ok(to_socket(socket)),
            RawOsHandle::Handle(_) => Err(io::Error::new(io::ErrorKind::InvalidInput, error)),
        }
    }

    fn wait_writable(&self, driver: &AnyDriver, cx: &Context<'_>) -> Poll<io::Result<()>> {
        match driver.submit_poll(self.handle, cx.waker().clone(), Interest::WRITABLE) {
            Ok(()) => Poll::Pending,
            Err(error) => Poll::Ready(Err(error)),
        }
    }

    #[cfg(unix)]
    #[inline]
    fn poll_connected(&self, driver: &AnyDriver, cx: &Context<'_>) -> Poll<io::Result<()>> {
        match take_socket_error(self.handle.handle) {
            Ok(0) => {}
            Ok(code) if is_connecting(code) => return self.wait_writable(driver, cx),
            Ok(code) => return Poll::Ready(Err(io::Error::from_raw_os_error(code))),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                return self.wait_writable(driver, cx)
            }
            Err(error) => return Poll::Ready(Err(error)),
        }

        let mut peer = empty_address();
        let mut peer_len = ADDRESS_STORAGE_LEN;
        // SAFETY: `peer` has room for `peer_len` bytes.
        #[expect(
            unsafe_code,
            reason = "system call through libc, which has no safe wrapper"
        )]
        let result = unsafe {
            libc::getpeername(
                self.handle.handle,
                (&raw mut peer).cast::<libc::sockaddr>(),
                &raw mut peer_len,
            )
        };
        if result != -1 {
            return Poll::Ready(Ok(()));
        }

        let error = io::Error::last_os_error();
        let is_connecting = error
            .raw_os_error()
            .is_some_and(|code| code == libc::ENOTCONN || is_connecting(code));
        if is_connecting {
            return self.wait_writable(driver, cx);
        }
        Poll::Ready(Err(error))
    }

    #[cfg(windows)]
    #[inline]
    fn poll_connected(&self, driver: &AnyDriver, cx: &Context<'_>) -> Poll<io::Result<()>> {
        let socket = self.socket("invalid raw handle")?;

        match take_socket_error(socket) {
            Ok(0) => {}
            Ok(code) if is_connecting(code) => return self.wait_writable(driver, cx),
            Ok(code) => return Poll::Ready(Err(io::Error::from_raw_os_error(code))),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                return self.wait_writable(driver, cx)
            }
            Err(error) => return Poll::Ready(Err(error)),
        }

        match is_writable(socket) {
            Ok(true) => {}
            Ok(false) => return self.wait_writable(driver, cx),
            Err(error) if error.raw_os_error().is_some_and(is_connecting) => {
                return self.wait_writable(driver, cx)
            }
            Err(error) => return Poll::Ready(Err(error)),
        }

        // A socket whose handshake has failed is writable too.
        match take_socket_error(socket) {
            Ok(0) => Poll::Ready(Ok(())),
            Ok(code) => Poll::Ready(Err(io::Error::from_raw_os_error(code))),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                self.wait_writable(driver, cx)
            }
            Err(error) => Poll::Ready(Err(error)),
        }
    }
}

impl<A: 'static> Op for ConnectOp<'_, A> {
    type Output = ();

    #[cfg(any(unix, windows))]
    #[inline]
    fn poll_poll(
        &mut self,
        cx: &mut Context<'_>,
        driver: &AnyDriver,
    ) -> Poll<io::Result<Self::Output>> {
        if !self.poll_connect_started {
            self.start()?;
            self.poll_connect_started = true;
        }
        self.poll_connected(driver, cx)
    }

    #[cfg(any(unix, windows))]
    #[inline]
    fn poll_completion(
        &mut self,
        cx: &mut Context<'_>,
        driver: &Rc<AnyDriver>,
    ) -> Poll<io::Result<Self::Output>> {
        completion_result(ready!(poll_submitted(self, cx, driver))?)?;

        #[cfg(windows)]
        set_connect_context(self.socket("ConnectEx can be used only with socket handles")?)?;

        Poll::Ready(Ok(()))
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
        let socket = self.socket("ConnectEx can be used only with socket handles")?;

        if !self.completion_bound {
            // SAFETY: the type of the address is one of the system, see `new`. All of them start
            // with the family.
            let family = unsafe { (*self.addr()).sa_family };
            ensure_connectex_bound(socket, family)?;
            self.completion_bound = true;
        }

        let connect_ex = if let Some(connect_ex) = self.connect_ex {
            connect_ex
        } else {
            // SAFETY: the field has the type of the function that the GUID stands for.
            let loaded = unsafe { extension_function(socket, WSAID_CONNECTEX, "ConnectEx")? };
            *self.connect_ex.insert(loaded)
        };

        // SAFETY: the first `addr_len` bytes of the address are initialized, see `new`. This
        // operation, or the driver after `abandon`, keeps them until the system is done.
        let connected = unsafe {
            connect_ex(
                socket,
                self.addr(),
                self.addr_len,
                std::ptr::null(),
                0,
                std::ptr::null_mut(),
                overlapped,
            )
        };
        if connected != 0 {
            return Ok(());
        }

        let error = last_socket_error();
        if error.raw_os_error() == Some(WSA_IO_PENDING) {
            return Ok(());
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

        let entry = opcode::Connect::new(types::Fd(self.handle.handle), self.addr(), self.addr_len)
            .build()
            .user_data(user_data);

        Ok(entry)
    }
}

impl<A: 'static> SubmitOp for ConnectOp<'_, A> {
    #[inline]
    fn in_flight(&mut self) -> &mut Option<InFlight> {
        &mut self.in_flight
    }
}

impl<A: 'static> Drop for ConnectOp<'_, A> {
    #[inline]
    fn drop(&mut self) {
        if let Some(in_flight) = self.in_flight.take() {
            in_flight.abandon(LateResult::Nothing, self.addr.release());
        }
    }
}
