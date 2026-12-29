use std::io;
use std::net::SocketAddr;
use std::rc::Rc;
use std::task::{ready, Context, Poll};

use mio::Interest;
#[cfg(windows)]
use windows_sys::Win32::{
    Networking::WinSock::{self as WinSock, SOCKADDR, SOCKET, WSABUF, WSA_IO_PENDING},
    System::IO::OVERLAPPED,
};

use crate::driver::{AnyDriver, LateResult};
use crate::fd_inner::InnerRawHandle;
#[cfg(windows)]
use crate::fd_inner::RawOsHandle;
use crate::io::IoBuf;
use crate::op::in_flight::{poll_submitted, InFlight, SubmitOp};
use crate::op::io_util::{poll_result_or_wait, CompletionBuffer};
use crate::op::Op;
use crate::sys::socket_addr_to_raw;
#[cfg(any(windows, target_os = "linux"))]
use crate::sys::{empty_address, AddressLen, AddressStorage};

#[cfg(windows)]
#[inline]
fn socket_sendto<B: IoBuf>(socket: SOCKET, buf: &B, addr: SocketAddr) -> io::Result<usize> {
    use windows_sys::Win32::Networking::WinSock::{self as WinSock, SOCKET_ERROR, WSABUF};

    let len = u32::try_from(buf.buf_len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "write buffer is too large for Windows socket I/O",
        )
    })?;

    let wsabuf = WSABUF {
        len,
        buf: buf.as_buf_ptr().cast_mut().cast(),
    };
    let (_, raw_addr, raw_addr_len) = socket_addr_to_raw(addr);
    let mut bytes: u32 = 0;

    let send_result = unsafe {
        WinSock::WSASendTo(
            socket,
            &raw const wsabuf,
            1,
            &raw mut bytes,
            0,
            (&raw const raw_addr).cast::<SOCKADDR>(),
            raw_addr_len,
            std::ptr::null_mut(),
            None,
        )
    };
    if send_result == SOCKET_ERROR {
        return Err(io::Error::from_raw_os_error(unsafe {
            WinSock::WSAGetLastError()
        }));
    }

    Ok(bytes as usize)
}

#[cfg(windows)]
struct SendtoWindowsCompletion {
    socket_buf: WSABUF,
    addr: AddressStorage,
    addr_len: AddressLen,
}

#[cfg(target_os = "linux")]
struct SendtoLinuxCompletion {
    addr: AddressStorage,
    addr_len: AddressLen,
    iovec: libc::iovec,
    msghdr: libc::msghdr,
}

pub(crate) struct SendtoOp<'a, B: IoBuf> {
    handle: &'a InnerRawHandle,
    buf: Option<CompletionBuffer<B>>,
    addr: SocketAddr,
    in_flight: Option<InFlight>,
    #[cfg(windows)]
    completion_state: Option<Box<SendtoWindowsCompletion>>,
    #[cfg(target_os = "linux")]
    completion_state: Option<Box<SendtoLinuxCompletion>>,
}

impl<'a, B: IoBuf> SendtoOp<'a, B> {
    #[inline]
    pub(crate) fn new(handle: &'a InnerRawHandle, buf: B, addr: SocketAddr) -> Self {
        Self {
            handle,
            buf: Some(CompletionBuffer::new(buf, handle.uses_completion())),
            addr,
            in_flight: None,
            #[cfg(windows)]
            completion_state: None,
            #[cfg(target_os = "linux")]
            completion_state: None,
        }
    }

    #[inline]
    pub(crate) fn take_bufs(mut self) -> B {
        self.buf
            .take()
            .expect("sendto op buffer must be present to take")
            .into_inner()
    }
}

impl<B: IoBuf> Op for SendtoOp<'_, B> {
    type Output = usize;

    #[cfg(any(unix, windows))]
    #[inline]
    fn poll_poll(
        &mut self,
        cx: &mut Context<'_>,
        driver: &AnyDriver,
    ) -> Poll<io::Result<Self::Output>> {
        let buf = self
            .buf
            .as_ref()
            .expect("sendto op buffer must be present while polling")
            .as_ref();

        #[cfg(unix)]
        let result = {
            let (_, raw_addr, raw_addr_len) = socket_addr_to_raw(self.addr);
            let written = unsafe {
                libc::sendto(
                    self.handle.handle,
                    buf.as_buf_ptr().cast::<libc::c_void>(),
                    buf.buf_len(),
                    0,
                    (&raw const raw_addr).cast::<libc::sockaddr>(),
                    raw_addr_len,
                )
            };
            if written == -1 {
                Err(io::Error::last_os_error())
            } else {
                Ok(usize::try_from(written).expect("bytes written fits in usize"))
            }
        };

        #[cfg(windows)]
        let result = match self.handle.handle {
            RawOsHandle::Socket(socket) => socket_sendto(socket as SOCKET, buf, self.addr),
            RawOsHandle::Handle(_) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "poll-based sendto currently supports sockets only on Windows",
            )),
        };

        match poll_result_or_wait(result, self.handle, cx, driver, Interest::WRITABLE) {
            Poll::Ready(Ok(written)) => Poll::Ready(Ok(written)),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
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
        let written = usize::try_from(result).expect("bytes written fits in usize");
        Poll::Ready(Ok(written))
    }

    #[cfg(windows)]
    #[inline]
    fn submit_windows(&mut self, overlapped: *mut OVERLAPPED) -> Result<(), io::Error> {
        let buf = self
            .buf
            .as_ref()
            .expect("sendto op buffer must be present while polling")
            .as_ref();
        let RawOsHandle::Socket(socket) = self.handle.handle else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "WSASendTo can be used only with sockets",
            ));
        };

        let write_len = u32::try_from(buf.buf_len()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "write buffer is too large for Windows socket I/O",
            )
        })?;

        let (_, raw_addr, raw_addr_len) = socket_addr_to_raw(self.addr);
        let completion = self.completion_state.get_or_insert_with(|| {
            Box::new(SendtoWindowsCompletion {
                socket_buf: WSABUF {
                    len: 0,
                    buf: std::ptr::null_mut(),
                },
                addr: empty_address(),
                addr_len: 0,
            })
        });
        completion.socket_buf.len = write_len;
        completion.socket_buf.buf = buf.as_buf_ptr().cast_mut().cast();
        completion.addr = raw_addr;
        completion.addr_len = raw_addr_len;

        let send_result = unsafe {
            WinSock::WSASendTo(
                socket as SOCKET,
                &raw mut completion.socket_buf,
                1,
                std::ptr::null_mut(),
                0,
                (&raw const completion.addr).cast::<SOCKADDR>(),
                completion.addr_len,
                overlapped,
                None,
            )
        };

        if send_result == 0 {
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

        let (_, raw_addr, raw_addr_len) = socket_addr_to_raw(self.addr);
        let buf = self
            .buf
            .as_ref()
            .expect("sendto op buffer must be present while polling")
            .as_ref();
        let completion = self.completion_state.get_or_insert_with(|| {
            Box::new(SendtoLinuxCompletion {
                addr: empty_address(),
                addr_len: 0,
                iovec: libc::iovec {
                    iov_base: std::ptr::null_mut(),
                    iov_len: 0,
                },
                msghdr: unsafe { std::mem::zeroed() },
            })
        });
        completion.addr = raw_addr;
        completion.addr_len = raw_addr_len;
        completion.iovec = libc::iovec {
            iov_base: buf.as_buf_ptr().cast_mut().cast::<libc::c_void>(),
            iov_len: buf.buf_len(),
        };

        completion.msghdr = unsafe { std::mem::zeroed::<libc::msghdr>() };
        completion.msghdr.msg_name = (&raw mut completion.addr).cast::<libc::c_void>();
        completion.msghdr.msg_namelen = completion.addr_len;
        completion.msghdr.msg_iov = &raw mut completion.iovec;
        completion.msghdr.msg_iovlen = 1;
        completion.msghdr.msg_control = std::ptr::null_mut();
        completion.msghdr.msg_controllen = 0;
        completion.msghdr.msg_flags = 0;

        let entry =
            opcode::SendMsg::new(types::Fd(self.handle.handle), &raw const completion.msghdr)
                .build()
                .user_data(user_data);

        Ok(entry)
    }
}

impl<B: IoBuf> SubmitOp for SendtoOp<'_, B> {
    #[inline]
    fn in_flight(&mut self) -> &mut Option<InFlight> {
        &mut self.in_flight
    }
}

impl<B: IoBuf> Drop for SendtoOp<'_, B> {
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
