use std::io;
use std::net::SocketAddr;
use std::rc::Rc;
use std::task::{ready, Context, Poll};

use mio::Interest;
#[cfg(windows)]
use windows_sys::Win32::{
    Networking::WinSock::{self as WinSock, MSG_PEEK, SOCKADDR, SOCKET, WSABUF},
    System::IO::OVERLAPPED,
};

use crate::driver::{AnyDriver, LateResult};
use crate::fd_inner::InnerRawHandle;
#[cfg(windows)]
use crate::fd_inner::RawOsHandle;
use crate::io::IoBufMut;
use crate::op::held::Held;
use crate::op::in_flight::{poll_submitted, InFlight, SubmitOp};
#[cfg(target_os = "linux")]
use crate::op::io_util::empty_message;
use crate::op::io_util::CompletionBuffer;
use crate::op::Op;
use crate::sys::completion_result;
#[cfg(unix)]
use crate::sys::syscall_result;
#[cfg(windows)]
use crate::sys::AddressLen;
#[cfg(any(windows, target_os = "linux"))]
use crate::sys::AddressStorage;
use crate::sys::{empty_address, socket_addr_from_raw, ADDRESS_STORAGE_LEN};
#[cfg(windows)]
use crate::sys::{socket_buffer, socket_result, socket_submitted, to_socket};

/// # Safety
///
/// `buffer` must be valid for writes of its length.
#[cfg(windows)]
#[inline]
#[expect(
    unsafe_code,
    reason = "the caller must keep a promise about the pointers"
)]
unsafe fn socket_recvfrom(
    socket: SOCKET,
    buffer: &WSABUF,
    flags: i32,
) -> io::Result<(usize, SocketAddr)> {
    let mut received: u32 = 0;
    let mut flags = flags.cast_unsigned();
    let mut addr = empty_address();
    let mut addr_len = ADDRESS_STORAGE_LEN;

    // SAFETY: the caller promises that the buffer is valid. The other pointers are to locals, which
    // outlive the call, since it does not overlap.
    socket_result(unsafe {
        WinSock::WSARecvFrom(
            socket,
            std::ptr::from_ref(buffer),
            1,
            &raw mut received,
            &raw mut flags,
            (&raw mut addr).cast::<SOCKADDR>(),
            &raw mut addr_len,
            std::ptr::null_mut(),
            None,
        )
    })?;

    Ok((received as usize, socket_addr_from_raw(&addr)?))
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

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct RecvfromOp<'a, B: IoBufMut> {
    handle: &'a InnerRawHandle,
    buf: Held<CompletionBuffer<B>>,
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
            buf: Held::new(CompletionBuffer::new(buf, handle.uses_completion())),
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
            buf: Held::new(CompletionBuffer::new(buf, handle.uses_completion())),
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
        self.buf.take().into_inner()
    }
}

impl<B: IoBufMut> Op for RecvfromOp<'_, B> {
    type Output = (usize, SocketAddr);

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
        let buf = self.buf.get_mut().as_mut();

        #[cfg(unix)]
        let result = {
            let mut addr = empty_address();
            let mut addr_len = ADDRESS_STORAGE_LEN;
            // SAFETY: an `IoBufMut` is valid for writes of its capacity, and the length of `addr`
            // is that of its storage.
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

            match syscall_result(read) {
                Ok(read) => Ok((read, socket_addr_from_raw(&addr)?)),
                Err(error) => Err(error),
            }
        };

        #[cfg(windows)]
        let result = match self.handle.handle {
            RawOsHandle::Socket(socket) => {
                let buffer = socket_buffer(
                    buf.as_buf_mut_ptr(),
                    buf.buf_capacity(),
                    "read buffer is too large for Windows socket I/O",
                )?;
                // SAFETY: an `IoBufMut` is valid for writes of its capacity.
                unsafe {
                    socket_recvfrom(
                        to_socket(socket),
                        &buffer,
                        if self.peek { MSG_PEEK } else { 0 },
                    )
                }
            }
            RawOsHandle::Handle(_) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "poll-based recvfrom currently supports sockets only on Windows",
            )),
        };

        match result {
            Ok((read, address)) => {
                // SAFETY: the system has written `read` bytes, and it was told the capacity.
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
        let read = completion_result(ready!(poll_submitted(self, cx, driver))?)?;

        #[cfg(any(windows, target_os = "linux"))]
        {
            let address = self
                .completion_state
                .as_ref()
                .ok_or_else(|| io::Error::other("recvfrom completion missing source address"))
                .and_then(|state| socket_addr_from_raw(&state.addr));
            let buf = self.buf.get_mut().as_mut();
            #[expect(
                unsafe_code,
                reason = "only the caller knows how many bytes the system has written"
            )]
            // SAFETY: the system has written `read` bytes, and it was told the capacity.
            unsafe {
                buf.set_buf_init(read);
            }
            Poll::Ready(address.map(|address| (read, address)))
        }

        #[cfg(all(unix, not(target_os = "linux")))]
        {
            let _no_buffer_was_filled = read;
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "completion-based recvfrom is unsupported on this Unix platform",
            )))
        }
    }

    #[cfg(windows)]
    #[inline]
    fn handle(&self) -> &InnerRawHandle {
        self.handle
    }

    #[cfg(windows)]
    #[inline]
    fn submit_windows(&mut self, overlapped: *mut OVERLAPPED) -> Result<(), io::Error> {
        let buf = self.buf.get_mut().as_mut();
        let RawOsHandle::Socket(socket) = self.handle.handle else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "WSARecvFrom can be used only with sockets",
            ));
        };

        let flags = if self.peek { MSG_PEEK } else { 0 };
        let completion = self
            .completion_state
            .insert(Box::new(RecvfromWindowsCompletion {
                socket_buf: socket_buffer(
                    buf.as_buf_mut_ptr(),
                    buf.buf_capacity(),
                    "read buffer is too large for Windows socket I/O",
                )?,
                addr: empty_address(),
                addr_len: ADDRESS_STORAGE_LEN,
                flags: flags.cast_unsigned(),
            }));

        #[expect(unsafe_code, reason = "Win32 FFI call; no safe wrapper exists")]
        // SAFETY: an `IoBufMut` is valid for writes of its capacity. This operation, or the
        // driver after `abandon`, keeps the buffer and `completion` until the system is done.
        let result = socket_submitted(unsafe {
            WinSock::WSARecvFrom(
                to_socket(socket),
                &raw const completion.socket_buf,
                1,
                std::ptr::null_mut(),
                &raw mut completion.flags,
                (&raw mut completion.addr).cast::<SOCKADDR>(),
                &raw mut completion.addr_len,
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

        let buf = self.buf.get_mut().as_mut();
        let completion = self.completion_state.get_or_insert_with(|| {
            Box::new(RecvfromLinuxCompletion {
                addr: empty_address(),
                iovec: libc::iovec {
                    iov_base: std::ptr::null_mut(),
                    iov_len: 0,
                },
                msghdr: empty_message(),
            })
        });
        completion.addr = empty_address();
        completion.iovec = libc::iovec {
            iov_base: buf.as_buf_mut_ptr().cast::<libc::c_void>(),
            iov_len: buf.buf_capacity(),
        };
        completion.msghdr = empty_message();
        completion.msghdr.msg_name = (&raw mut completion.addr).cast::<libc::c_void>();
        completion.msghdr.msg_namelen = ADDRESS_STORAGE_LEN;
        completion.msghdr.msg_iov = &raw mut completion.iovec;
        completion.msghdr.msg_iovlen = 1;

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
            in_flight.abandon(LateResult::Nothing, (state, self.buf.release()));
        }
    }
}
