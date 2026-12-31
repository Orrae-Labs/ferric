use std::io;
use std::net::SocketAddr;
use std::rc::Rc;
use std::task::{ready, Context, Poll};

use mio::Interest;
#[cfg(windows)]
use windows_sys::Win32::{
    Networking::WinSock::{self as WinSock, SOCKADDR, SOCKET, WSABUF},
    System::IO::OVERLAPPED,
};

use crate::driver::{AnyDriver, LateResult};
use crate::fd_inner::InnerRawHandle;
#[cfg(windows)]
use crate::fd_inner::RawOsHandle;
use crate::io::IoBuf;
use crate::op::held::Held;
use crate::op::in_flight::{poll_submitted, InFlight, SubmitOp};
#[cfg(target_os = "linux")]
use crate::op::io_util::empty_message;
use crate::op::io_util::{poll_result_or_wait, CompletionBuffer};
use crate::op::Op;
use crate::sys::completion_result;
#[cfg(target_os = "linux")]
use crate::sys::empty_address;
use crate::sys::socket_addr_to_raw;
#[cfg(unix)]
use crate::sys::syscall_result;
#[cfg(windows)]
use crate::sys::{socket_buffer, socket_result, socket_submitted, to_socket};
#[cfg(any(windows, target_os = "linux"))]
use crate::sys::{AddressLen, AddressStorage};

/// # Safety
///
/// `buffer` must be valid for reads of its length.
#[cfg(windows)]
#[inline]
#[expect(
    unsafe_code,
    reason = "the caller must keep a promise about the pointers"
)]
unsafe fn socket_sendto(socket: SOCKET, buffer: &WSABUF, addr: SocketAddr) -> io::Result<usize> {
    let (_, raw_addr, raw_addr_len) = socket_addr_to_raw(addr);
    let mut sent: u32 = 0;

    // SAFETY: the caller promises that the buffer is valid. The other pointers are to locals, which
    // outlive the call, since it does not overlap.
    socket_result(unsafe {
        WinSock::WSASendTo(
            socket,
            std::ptr::from_ref(buffer),
            1,
            &raw mut sent,
            0,
            (&raw const raw_addr).cast::<SOCKADDR>(),
            raw_addr_len,
            std::ptr::null_mut(),
            None,
        )
    })?;

    Ok(sent as usize)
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

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct SendtoOp<'a, B: IoBuf> {
    handle: &'a InnerRawHandle,
    buf: Held<CompletionBuffer<B>>,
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
            buf: Held::new(CompletionBuffer::new(buf, handle.uses_completion())),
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
        self.buf.take().into_inner()
    }
}

impl<B: IoBuf> Op for SendtoOp<'_, B> {
    type Output = usize;

    #[cfg(any(unix, windows))]
    #[inline]
    #[expect(
        unsafe_code,
        reason = "the system works on a raw descriptor, and on memory that the buffer gives as a pointer"
    )]
    fn poll_poll(
        &mut self,
        cx: &mut Context<'_>,
        driver: &AnyDriver,
    ) -> Poll<io::Result<Self::Output>> {
        let buf = self.buf.get().as_ref();

        #[cfg(unix)]
        let result = {
            let (_, raw_addr, raw_addr_len) = socket_addr_to_raw(self.addr);
            // SAFETY: an `IoBuf` is valid for reads of its length, and so is `raw_addr`.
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
            syscall_result(written)
        };

        #[cfg(windows)]
        let result = match self.handle.handle {
            RawOsHandle::Socket(socket) => {
                let buffer = socket_buffer(
                    buf.as_buf_ptr(),
                    buf.buf_len(),
                    "write buffer is too large for Windows socket I/O",
                )?;
                // SAFETY: an `IoBuf` is valid for reads of its length.
                unsafe { socket_sendto(to_socket(socket), &buffer, self.addr) }
            }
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
        Poll::Ready(completion_result(result))
    }

    #[cfg(windows)]
    #[inline]
    fn handle(&self) -> &InnerRawHandle {
        self.handle
    }

    #[cfg(windows)]
    #[inline]
    fn submit_windows(&mut self, overlapped: *mut OVERLAPPED) -> Result<(), io::Error> {
        let buf = self.buf.get().as_ref();
        let RawOsHandle::Socket(socket) = self.handle.handle else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "WSASendTo can be used only with sockets",
            ));
        };

        let (_, addr, addr_len) = socket_addr_to_raw(self.addr);
        let completion = self
            .completion_state
            .insert(Box::new(SendtoWindowsCompletion {
                socket_buf: socket_buffer(
                    buf.as_buf_ptr(),
                    buf.buf_len(),
                    "write buffer is too large for Windows socket I/O",
                )?,
                addr,
                addr_len,
            }));

        #[expect(unsafe_code, reason = "Win32 FFI call; no safe wrapper exists")]
        // SAFETY: an `IoBuf` is valid for reads of its length. This operation, or the driver
        // after `abandon`, keeps the buffer and `completion` until the system is done.
        let result = socket_submitted(unsafe {
            WinSock::WSASendTo(
                to_socket(socket),
                &raw const completion.socket_buf,
                1,
                std::ptr::null_mut(),
                0,
                (&raw const completion.addr).cast::<SOCKADDR>(),
                completion.addr_len,
                overlapped,
                None,
            )
        });
        if result.is_err() {
            self.completion_state = None;
        }
        result
    }

    #[cfg(target_os = "linux")]
    #[inline]
    fn build_completion_entry(
        &mut self,
        user_data: u64,
    ) -> Result<io_uring::squeue::Entry, io::Error> {
        use io_uring::{opcode, types};

        let (_, raw_addr, raw_addr_len) = socket_addr_to_raw(self.addr);
        let buf = self.buf.get().as_ref();
        let completion = self.completion_state.get_or_insert_with(|| {
            Box::new(SendtoLinuxCompletion {
                addr: empty_address(),
                addr_len: 0,
                iovec: libc::iovec {
                    iov_base: std::ptr::null_mut(),
                    iov_len: 0,
                },
                msghdr: empty_message(),
            })
        });
        completion.addr = raw_addr;
        completion.addr_len = raw_addr_len;
        completion.iovec = libc::iovec {
            iov_base: buf.as_buf_ptr().cast_mut().cast::<libc::c_void>(),
            iov_len: buf.buf_len(),
        };

        completion.msghdr = empty_message();
        completion.msghdr.msg_name = (&raw mut completion.addr).cast::<libc::c_void>();
        completion.msghdr.msg_namelen = completion.addr_len;
        completion.msghdr.msg_iov = &raw mut completion.iovec;
        completion.msghdr.msg_iovlen = 1;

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
            in_flight.abandon(LateResult::Nothing, (state, self.buf.release()));
        }
    }
}
