#[cfg(windows)]
use std::ffi::c_void;
use std::io;
use std::mem;
#[cfg(unix)]
use std::mem::MaybeUninit;
use std::rc::Rc;
use std::task::{ready, Context, Poll};

use mio::Interest;
#[cfg(windows)]
use windows_sys::Win32::Networking::WinSock::{
    self as WinSock, AF_INET, AF_INET6, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6, SOCKET, SOCKET_ERROR,
    SOL_SOCKET, SO_UPDATE_CONNECT_CONTEXT, WSAEADDRINUSE, WSAEALREADY, WSAEINPROGRESS, WSAEINVAL,
    WSAEWOULDBLOCK, WSAID_CONNECTEX, WSA_IO_PENDING,
};
#[cfg(windows)]
use windows_sys::Win32::System::IO::OVERLAPPED;

use crate::driver::{AnyDriver, LateResult};
use crate::fd_inner::InnerRawHandle;
#[cfg(windows)]
use crate::fd_inner::RawOsHandle;
use crate::op::in_flight::{poll_submitted, InFlight, SubmitOp};
use crate::op::Op;

#[cfg(unix)]
type Sockaddr = libc::sockaddr;
#[cfg(unix)]
type SockaddrLen = libc::socklen_t;
#[cfg(windows)]
type Sockaddr = SOCKADDR;
#[cfg(windows)]
type SockaddrLen = i32;

#[cfg(unix)]
fn start_nonblocking_connect(
    fd: std::os::fd::RawFd,
    raw_addr: *const libc::sockaddr,
    raw_addr_len: libc::socklen_t,
) -> Result<(), io::Error> {
    let connect_result = unsafe { libc::connect(fd, raw_addr, raw_addr_len) };

    if connect_result == -1 {
        let err = io::Error::last_os_error();
        if !matches!(
            err.raw_os_error(),
            Some(libc::EINPROGRESS | libc::EWOULDBLOCK | libc::EALREADY)
        ) {
            return Err(err);
        }
    }

    Ok(())
}

#[cfg(windows)]
fn start_nonblocking_connect(
    socket: std::os::windows::io::RawSocket,
    raw_addr: *const SOCKADDR,
    raw_addr_len: i32,
) -> Result<(), io::Error> {
    let connect_result = unsafe { WinSock::connect(socket as SOCKET, raw_addr, raw_addr_len) };

    if connect_result == WinSock::SOCKET_ERROR {
        let err_code = unsafe { WinSock::WSAGetLastError() };
        if !matches!(err_code, WSAEINPROGRESS | WSAEWOULDBLOCK | WSAEALREADY) {
            return Err(io::Error::from_raw_os_error(err_code));
        }
    }

    Ok(())
}

#[cfg(windows)]
fn ensure_connectex_bound(socket: SOCKET, addr: *const SOCKADDR) -> Result<(), io::Error> {
    let family = unsafe { i32::from((*addr).sa_family) };
    let bind_result = match family {
        x if x == i32::from(AF_INET) => {
            let local = SOCKADDR_IN {
                sin_family: AF_INET,
                ..Default::default()
            };
            unsafe {
                WinSock::bind(
                    socket,
                    (&raw const local).cast::<SOCKADDR>(),
                    std::mem::size_of::<SOCKADDR_IN>() as i32,
                )
            }
        }
        x if x == i32::from(AF_INET6) => {
            let local = SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                ..Default::default()
            };
            unsafe {
                WinSock::bind(
                    socket,
                    (&raw const local).cast::<SOCKADDR>(),
                    std::mem::size_of::<SOCKADDR_IN6>() as i32,
                )
            }
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unsupported socket family for ConnectEx",
            ))
        }
    };

    if bind_result == WinSock::SOCKET_ERROR {
        let err_code = unsafe { WinSock::WSAGetLastError() };
        if !matches!(err_code, WSAEINVAL | WSAEADDRINUSE) {
            return Err(io::Error::from_raw_os_error(err_code));
        }
    }

    Ok(())
}

#[cfg(windows)]
fn load_connect_ex(socket: SOCKET) -> Result<WinSock::LPFN_CONNECTEX, io::Error> {
    let mut bytes_returned: u32 = 0;
    let mut connect_ex: WinSock::LPFN_CONNECTEX = None;
    let mut guid = WSAID_CONNECTEX;

    let ioctl_result = unsafe {
        WinSock::WSAIoctl(
            socket,
            WinSock::SIO_GET_EXTENSION_FUNCTION_POINTER,
            (&raw mut guid).cast::<c_void>(),
            std::mem::size_of_val(&guid) as u32,
            (&raw mut connect_ex).cast::<c_void>(),
            std::mem::size_of_val(&connect_ex) as u32,
            &raw mut bytes_returned,
            std::ptr::null_mut(),
            None,
        )
    };

    if ioctl_result == WinSock::SOCKET_ERROR {
        let err_code = unsafe { WinSock::WSAGetLastError() };
        return Err(io::Error::from_raw_os_error(err_code));
    }

    if connect_ex.is_none() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "ConnectEx extension function is unavailable",
        ));
    }

    Ok(connect_ex)
}

#[cfg(windows)]
fn set_connect_context(socket: SOCKET) -> Result<(), io::Error> {
    let result = unsafe {
        WinSock::setsockopt(
            socket,
            SOL_SOCKET,
            SO_UPDATE_CONNECT_CONTEXT,
            std::ptr::null(),
            0,
        )
    };
    if result == WinSock::SOCKET_ERROR {
        let err_code = unsafe { WinSock::WSAGetLastError() };
        return Err(io::Error::from_raw_os_error(err_code));
    }
    Ok(())
}

/// `A` is the type of the address.
pub(crate) struct ConnectOp<'a, A: 'static> {
    handle: &'a InnerRawHandle,
    /// The first `addr_len` bytes are a socket address. `None` once the operation is dropped.
    addr: Option<Box<A>>,
    addr_len: SockaddrLen,
    #[cfg(windows)]
    connect_ex: Option<WinSock::LPFN_CONNECTEX>,
    #[cfg(windows)]
    completion_bound: bool,
    in_flight: Option<InFlight>,
    #[cfg(any(unix, windows))]
    poll_connect_started: bool,
}

impl<'a, A: 'static> ConnectOp<'a, A> {
    /// Connects to the socket address in the first `addr_len` bytes of `addr`.
    ///
    /// # Panics
    /// Panics if `addr` is shorter.
    #[inline]
    pub(crate) fn new(handle: &'a InnerRawHandle, addr: A, addr_len: SockaddrLen) -> Self {
        assert!(usize::try_from(addr_len).is_ok_and(|length| length <= mem::size_of::<A>()));
        Self {
            handle,
            addr: Some(Box::new(addr)),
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
        let addr = self.addr.as_deref().expect("only `drop` takes the address");
        std::ptr::from_ref(addr).cast()
    }

    #[cfg(unix)]
    #[inline]
    fn connect_poll_unix(&self, driver: &AnyDriver, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut socket_error: libc::c_int = 0;
        let mut socket_error_len =
            u32::try_from(mem::size_of::<libc::c_int>()).expect("c_int size fits in u32");
        let getsockopt_result = unsafe {
            libc::getsockopt(
                self.handle.handle,
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                (&raw mut socket_error).cast(),
                &raw mut socket_error_len,
            )
        };
        if getsockopt_result == -1 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::WouldBlock {
                if let Err(err) =
                    driver.submit_poll(self.handle, cx.waker().clone(), Interest::WRITABLE)
                {
                    return Poll::Ready(Err(err));
                }
                return Poll::Pending;
            }
            return Poll::Ready(Err(error));
        }

        if socket_error != 0 {
            if matches!(
                socket_error,
                libc::EINPROGRESS | libc::EALREADY | libc::EWOULDBLOCK
            ) {
                if let Err(err) =
                    driver.submit_poll(self.handle, cx.waker().clone(), Interest::WRITABLE)
                {
                    return Poll::Ready(Err(err));
                }
                return Poll::Pending;
            }
            return Poll::Ready(Err(io::Error::from_raw_os_error(socket_error)));
        }

        let mut peer = MaybeUninit::<libc::sockaddr_storage>::zeroed();
        let mut peer_len = u32::try_from(mem::size_of::<libc::sockaddr_storage>())
            .expect("sockaddr_storage size fits in u32");
        let getpeername_result = unsafe {
            libc::getpeername(
                self.handle.handle,
                peer.as_mut_ptr().cast::<libc::sockaddr>(),
                &raw mut peer_len,
            )
        };

        if getpeername_result == -1 {
            let err = io::Error::last_os_error();
            if matches!(
                err.raw_os_error(),
                Some(libc::EINPROGRESS | libc::EALREADY | libc::EWOULDBLOCK | libc::ENOTCONN)
            ) {
                if let Err(err) =
                    driver.submit_poll(self.handle, cx.waker().clone(), Interest::WRITABLE)
                {
                    return Poll::Ready(Err(err));
                }
                return Poll::Pending;
            }

            return Poll::Ready(Err(err));
        }

        Poll::Ready(Ok(()))
    }

    #[cfg(windows)]
    #[inline]
    fn connect_poll_windows(
        &self,
        driver: &AnyDriver,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let RawOsHandle::Socket(socket) = self.handle.handle else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid raw handle",
            )));
        };
        let socket = socket as SOCKET;

        let mut socket_error: i32 = 0;
        let mut socket_error_len = std::mem::size_of::<i32>() as i32;
        let getsockopt_result = unsafe {
            WinSock::getsockopt(
                socket,
                SOL_SOCKET,
                WinSock::SO_ERROR,
                (&raw mut socket_error).cast(),
                &raw mut socket_error_len,
            )
        };
        if getsockopt_result == SOCKET_ERROR {
            let error = io::Error::from_raw_os_error(unsafe { WinSock::WSAGetLastError() });
            if error.kind() == io::ErrorKind::WouldBlock {
                if let Err(err) =
                    driver.submit_poll(self.handle, cx.waker().clone(), Interest::WRITABLE)
                {
                    return Poll::Ready(Err(err));
                }
                return Poll::Pending;
            }
            return Poll::Ready(Err(error));
        }

        if socket_error != 0 {
            if matches!(socket_error, WSAEINPROGRESS | WSAEALREADY | WSAEWOULDBLOCK) {
                if let Err(err) =
                    driver.submit_poll(self.handle, cx.waker().clone(), Interest::WRITABLE)
                {
                    return Poll::Ready(Err(err));
                }
                return Poll::Pending;
            }
            return Poll::Ready(Err(io::Error::from_raw_os_error(socket_error)));
        }

        // On Windows, getpeername() succeeds even while the socket is still
        // in SYN_SENT (it reports the peer recorded by connect()), so it
        // cannot serve as the connect-completion signal: a socket treated as
        // connected this early fails its first WSARecv with WSAENOTCONN
        // (10057). Use select() writability instead - it fires when the
        // handshake completes or fails - confirmed by a final SO_ERROR read.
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
        let select_result = unsafe {
            WinSock::select(
                0,
                std::ptr::null_mut(),
                &raw mut write_set,
                std::ptr::null_mut(),
                &raw const timeout,
            )
        };

        if select_result == SOCKET_ERROR {
            let err_code = unsafe { WinSock::WSAGetLastError() };
            if matches!(err_code, WSAEINPROGRESS | WSAEALREADY | WSAEWOULDBLOCK) {
                if let Err(err) =
                    driver.submit_poll(self.handle, cx.waker().clone(), Interest::WRITABLE)
                {
                    return Poll::Ready(Err(err));
                }
                return Poll::Pending;
            }

            return Poll::Ready(Err(io::Error::from_raw_os_error(err_code)));
        }

        if select_result == 0 {
            // Still not writable: the handshake is in progress. Wait for the
            // AFD driver to report writability, then re-check.
            if let Err(err) =
                driver.submit_poll(self.handle, cx.waker().clone(), Interest::WRITABLE)
            {
                return Poll::Ready(Err(err));
            }
            return Poll::Pending;
        }

        // Writable: the handshake completed or failed. A failed connect also
        // makes the socket writable, so confirm the outcome via SO_ERROR.
        let mut socket_error: i32 = 0;
        let mut socket_error_len = std::mem::size_of::<i32>() as i32;
        // SAFETY: `SO_ERROR` writes one `i32`, and the pointers are valid for the call.
        let getsockopt_result = unsafe {
            WinSock::getsockopt(
                socket,
                SOL_SOCKET,
                WinSock::SO_ERROR,
                (&raw mut socket_error).cast(),
                &raw mut socket_error_len,
            )
        };
        if getsockopt_result == SOCKET_ERROR {
            let error = io::Error::from_raw_os_error(unsafe { WinSock::WSAGetLastError() });
            if error.kind() == io::ErrorKind::WouldBlock {
                if let Err(err) =
                    driver.submit_poll(self.handle, cx.waker().clone(), Interest::WRITABLE)
                {
                    return Poll::Ready(Err(err));
                }
                return Poll::Pending;
            }
            return Poll::Ready(Err(error));
        }
        if socket_error != 0 {
            return Poll::Ready(Err(io::Error::from_raw_os_error(socket_error)));
        }

        Poll::Ready(Ok(()))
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
            #[cfg(unix)]
            let handle = self.handle.handle;
            #[cfg(windows)]
            let crate::fd_inner::RawOsHandle::Socket(handle) = self.handle.handle
            else {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid raw handle",
                )));
            };

            if let Err(err) = start_nonblocking_connect(handle, self.addr(), self.addr_len) {
                return Poll::Ready(Err(err));
            }

            self.poll_connect_started = true;
        }

        #[cfg(unix)]
        {
            self.connect_poll_unix(driver, cx)
        }

        #[cfg(windows)]
        {
            self.connect_poll_windows(driver, cx)
        }
    }

    #[cfg(any(unix, windows))]
    #[inline]
    fn poll_completion(
        &mut self,
        cx: &mut Context<'_>,
        driver: &Rc<AnyDriver>,
    ) -> Poll<io::Result<Self::Output>> {
        let result = ready!(poll_submitted(self, cx, driver))?;
        if result < 0 {
            return Poll::Ready(Err(io::Error::from_raw_os_error(-result)));
        }

        #[cfg(windows)]
        {
            let RawOsHandle::Socket(socket) = self.handle.handle else {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "ConnectEx can be used only with socket handles",
                )));
            };

            if let Err(err) = set_connect_context(socket as SOCKET) {
                return Poll::Ready(Err(err));
            }
        }

        Poll::Ready(Ok(()))
    }

    #[cfg(windows)]
    #[inline]
    fn submit_windows(&mut self, overlapped: *mut OVERLAPPED) -> Result<(), io::Error> {
        let RawOsHandle::Socket(socket) = self.handle.handle else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ConnectEx can be used only with socket handles",
            ));
        };

        let socket = socket as SOCKET;

        if !self.completion_bound {
            ensure_connectex_bound(socket, self.addr())?;
            self.completion_bound = true;
        }

        let connect_ex = if let Some(connect_ex) = self.connect_ex {
            connect_ex
        } else {
            let connect_ex = load_connect_ex(socket)?;
            self.connect_ex = Some(connect_ex);
            connect_ex
        };

        let Some(connect_ex_fn) = connect_ex else {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "ConnectEx extension function is unavailable",
            ));
        };

        let connect_result = unsafe {
            connect_ex_fn(
                socket,
                self.addr(),
                self.addr_len,
                std::ptr::null(),
                0,
                std::ptr::null_mut(),
                overlapped,
            )
        };

        if connect_result != 0 {
            return Ok(());
        }

        let err = unsafe { WinSock::WSAGetLastError() };
        if err == WSA_IO_PENDING {
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(err))
        }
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
            in_flight.abandon(LateResult::Nothing, self.addr.take());
        }
    }
}
