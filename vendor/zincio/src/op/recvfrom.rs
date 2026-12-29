use std::io;
use std::net::SocketAddr;
use std::rc::Rc;
use std::task::{ready, Context, Poll};

use mio::Interest;
#[cfg(windows)]
use windows_sys::Win32::{
    Networking::WinSock::{self as WinSock, MSG_PEEK, SOCKADDR, SOCKET, WSABUF, WSA_IO_PENDING},
    System::IO::OVERLAPPED,
};

use crate::driver::{AnyDriver, LateResult};
use crate::fd_inner::InnerRawHandle;
#[cfg(windows)]
use crate::fd_inner::RawOsHandle;
use crate::io::IoBufMut;
use crate::op::in_flight::{poll_submitted, InFlight, SubmitOp};
use crate::op::io_util::CompletionBuffer;
use crate::op::Op;
#[cfg(windows)]
use crate::sys::AddressLen;
#[cfg(any(windows, target_os = "linux"))]
use crate::sys::AddressStorage;
use crate::sys::{empty_address, socket_addr_from_raw, ADDRESS_STORAGE_LEN};

#[cfg(windows)]
#[inline]
fn socket_recvfrom(socket: SOCKET, buf: &mut [u8], peek: bool) -> io::Result<(usize, SocketAddr)> {
    use windows_sys::Win32::Networking::WinSock::{
        self as WinSock, MSG_PEEK, SOCKADDR, SOCKET_ERROR, WSABUF,
    };

    let len = u32::try_from(buf.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "read buffer is too large for Windows socket I/O",
        )
    })?;

    let wsabuf = WSABUF {
        len,
        buf: buf.as_mut_ptr().cast(),
    };
    let mut bytes: u32 = 0;
    let mut flags: u32 = if peek { MSG_PEEK as u32 } else { 0 };
    let mut addr = empty_address();
    let mut addr_len = ADDRESS_STORAGE_LEN;

    let recv_result = unsafe {
        WinSock::WSARecvFrom(
            socket,
            &raw const wsabuf,
            1,
            &raw mut bytes,
            &raw mut flags,
            (&raw mut addr).cast::<SOCKADDR>(),
            &raw mut addr_len,
            std::ptr::null_mut(),
            None,
        )
    };
    if recv_result == SOCKET_ERROR {
        return Err(io::Error::from_raw_os_error(unsafe {
            WinSock::WSAGetLastError()
        }));
    }

    let address = socket_addr_from_raw(&addr)?;
    Ok((bytes as usize, address))
}

#[cfg(windows)]
struct RecvfromWindowsCompletion {
    socket_buf: WSABUF,
    addr: AddressStorage,
    addr_len: AddressLen,
    flags: u32,
}

#[cfg(target_os = "linux")]
struct RecvfromLinuxCompletion {
    addr: AddressStorage,
    iovec: libc::iovec,
    msghdr: libc::msghdr,
}

pub(crate) struct RecvfromOp<'a, B: IoBufMut> {
    handle: &'a InnerRawHandle,
    buf: Option<CompletionBuffer<B>>,
    in_flight: Option<InFlight>,
    #[cfg(windows)]
    completion_state: Option<Box<RecvfromWindowsCompletion>>,
    #[cfg(target_os = "linux")]
    completion_state: Option<Box<RecvfromLinuxCompletion>>,
    peek: bool,
}

impl<'a, B: IoBufMut> RecvfromOp<'a, B> {
    #[inline]
    pub(crate) fn new(handle: &'a InnerRawHandle, buf: B) -> Self {
        Self {
            handle,
            buf: Some(CompletionBuffer::new(buf, handle.uses_completion())),
            in_flight: None,
            #[cfg(windows)]
            completion_state: None,
            #[cfg(target_os = "linux")]
            completion_state: None,
            peek: false,
        }
    }

    #[inline]
    pub(crate) fn new_peek(handle: &'a InnerRawHandle, buf: B) -> Self {
        Self {
            handle,
            buf: Some(CompletionBuffer::new(buf, handle.uses_completion())),
            in_flight: None,
            #[cfg(windows)]
            completion_state: None,
            #[cfg(target_os = "linux")]
            completion_state: None,
            peek: true,
        }
    }

    #[inline]
    pub(crate) fn take_bufs(mut self) -> B {
        self.buf
            .take()
            .expect("recvfrom op buffer must be present to take")
            .into_inner()
    }
}

impl<B: IoBufMut> Op for RecvfromOp<'_, B> {
    type Output = (usize, SocketAddr);

    #[cfg(any(unix, windows))]
    #[inline]
    fn poll_poll(
        &mut self,
        cx: &mut Context<'_>,
        driver: &AnyDriver,
    ) -> Poll<io::Result<Self::Output>> {
        let buf = self
            .buf
            .as_mut()
            .expect("recvfrom op buffer must be present while polling")
            .as_mut();

        #[cfg(unix)]
        let result = {
            let mut addr = empty_address();
            let mut addr_len = ADDRESS_STORAGE_LEN;
            let read = unsafe {
                libc::recvfrom(
                    self.handle.handle,
                    buf.as_buf_mut_ptr().cast::<libc::c_void>(),
                    buf.buf_capacity(),
                    if self.peek { libc::MSG_PEEK } else { 0 },
                    (&raw mut addr).cast::<libc::sockaddr>(),
                    &raw mut addr_len,
                )
            };

            if read == -1 {
                Err(io::Error::last_os_error())
            } else {
                let address = socket_addr_from_raw(&addr)?;
                Ok((
                    usize::try_from(read).expect("bytes received fits in usize"),
                    address,
                ))
            }
        };

        #[cfg(windows)]
        let result = match self.handle.handle {
            RawOsHandle::Socket(socket) => {
                let slice = unsafe {
                    std::slice::from_raw_parts_mut(buf.as_buf_mut_ptr(), buf.buf_capacity())
                };
                socket_recvfrom(socket as SOCKET, slice, self.peek)
            }
            RawOsHandle::Handle(_) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "poll-based recvfrom currently supports sockets only on Windows",
            )),
        };

        match result {
            Ok((read, address)) => {
                unsafe { buf.set_buf_init(read) };
                Poll::Ready(Ok((read, address)))
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                match driver.submit_poll(self.handle, cx.waker().clone(), Interest::READABLE) {
                    Ok(()) => Poll::Pending,
                    Err(err) => Poll::Ready(Err(err)),
                }
            }
            Err(err) => Poll::Ready(Err(err)),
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
        let read = usize::try_from(result).expect("bytes received fits in usize");

        #[cfg(target_os = "linux")]
        {
            let address = self
                .completion_state
                .as_ref()
                .ok_or_else(|| io::Error::other("recvfrom completion missing source address"))
                .and_then(|state| socket_addr_from_raw(&state.addr));
            let buf = self
                .buf
                .as_mut()
                .expect("recvfrom op buffer must be present while polling")
                .as_mut();
            unsafe { buf.set_buf_init(read) };
            Poll::Ready(address.map(|address| (read, address)))
        }

        #[cfg(all(unix, not(target_os = "linux")))]
        {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "completion-based recvfrom is unsupported on this Unix platform",
            )));
        }

        #[cfg(windows)]
        {
            let address = self
                .completion_state
                .as_ref()
                .ok_or_else(|| io::Error::other("recvfrom completion missing source address"))
                .and_then(|state| socket_addr_from_raw(&state.addr));
            let buf = self
                .buf
                .as_mut()
                .expect("recvfrom op buffer must be present while polling")
                .as_mut();
            unsafe { buf.set_buf_init(read) };
            Poll::Ready(address.map(|address| (read, address)))
        }
    }

    #[cfg(windows)]
    #[inline]
    fn submit_windows(&mut self, overlapped: *mut OVERLAPPED) -> Result<(), io::Error> {
        let buf = self
            .buf
            .as_mut()
            .expect("recvfrom op buffer must be present while polling")
            .as_mut();
        let RawOsHandle::Socket(socket) = self.handle.handle else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "WSARecvFrom can be used only with sockets",
            ));
        };

        let read_len = u32::try_from(buf.buf_capacity()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "read buffer is too large for Windows socket I/O",
            )
        })?;

        let completion = self.completion_state.get_or_insert_with(|| {
            Box::new(RecvfromWindowsCompletion {
                socket_buf: WSABUF {
                    len: 0,
                    buf: std::ptr::null_mut(),
                },
                addr: empty_address(),
                addr_len: 0,
                flags: 0,
            })
        });
        completion.socket_buf.len = read_len;
        completion.socket_buf.buf = buf.as_buf_mut_ptr().cast();
        completion.addr_len = ADDRESS_STORAGE_LEN;
        completion.flags = if self.peek { MSG_PEEK as u32 } else { 0 };

        let recv_result = unsafe {
            WinSock::WSARecvFrom(
                socket as SOCKET,
                &raw mut completion.socket_buf,
                1,
                std::ptr::null_mut(),
                &raw mut completion.flags,
                (&raw mut completion.addr).cast::<SOCKADDR>(),
                &raw mut completion.addr_len,
                overlapped,
                None,
            )
        };

        if recv_result == 0 {
            return Ok(());
        }

        let err = unsafe { WinSock::WSAGetLastError() };
        if err == WSA_IO_PENDING {
            Ok(())
        } else {
            self.completion_state = None;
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

        let buf = self
            .buf
            .as_mut()
            .expect("recvfrom op buffer must be present while polling")
            .as_mut();
        let completion = self.completion_state.get_or_insert_with(|| {
            Box::new(RecvfromLinuxCompletion {
                addr: empty_address(),
                iovec: libc::iovec {
                    iov_base: std::ptr::null_mut(),
                    iov_len: 0,
                },
                msghdr: unsafe { std::mem::zeroed() },
            })
        });
        completion.addr = empty_address();
        completion.iovec = libc::iovec {
            iov_base: buf.as_buf_mut_ptr().cast::<libc::c_void>(),
            iov_len: buf.buf_capacity(),
        };
        completion.msghdr = unsafe { std::mem::zeroed::<libc::msghdr>() };
        completion.msghdr.msg_name = (&raw mut completion.addr).cast::<libc::c_void>();
        completion.msghdr.msg_namelen = ADDRESS_STORAGE_LEN;
        completion.msghdr.msg_iov = &raw mut completion.iovec;
        completion.msghdr.msg_iovlen = 1;
        completion.msghdr.msg_control = std::ptr::null_mut();
        completion.msghdr.msg_controllen = 0;
        completion.msghdr.msg_flags = 0;

        let entry = opcode::RecvMsg::new(types::Fd(self.handle.handle), &raw mut completion.msghdr)
            .flags(if self.peek { libc::MSG_PEEK as u32 } else { 0 })
            .build()
            .user_data(user_data);

        Ok(entry)
    }
}

impl<B: IoBufMut> SubmitOp for RecvfromOp<'_, B> {
    #[inline]
    fn in_flight(&mut self) -> &mut Option<InFlight> {
        &mut self.in_flight
    }
}

impl<B: IoBufMut> Drop for RecvfromOp<'_, B> {
    #[inline]
    fn drop(&mut self) {
        if let Some(in_flight) = self.in_flight.take() {
            #[cfg(any(windows, target_os = "linux"))]
            let state = self.completion_state.take();
            #[cfg(not(any(windows, target_os = "linux")))]
            let state = ();
            in_flight.abandon(LateResult::Nothing, (state, self.buf.take()));
        }
    }
}
