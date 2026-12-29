use std::io;
use std::rc::Rc;
use std::task::{ready, Context, Poll};

use mio::Interest;
#[cfg(windows)]
use windows_sys::Win32::{
    Foundation::{ERROR_HANDLE_EOF, ERROR_IO_PENDING, HANDLE},
    Networking::WinSock::{self, SOCKET, WSABUF, WSA_IO_PENDING},
    Storage::FileSystem::ReadFile,
    System::IO::OVERLAPPED,
};

use crate::driver::{AnyDriver, LateResult};
use crate::fd_inner::InnerRawHandle;
#[cfg(windows)]
use crate::fd_inner::RawOsHandle;
use crate::op::in_flight::{poll_submitted, InFlight, SubmitOp};
use crate::op::io_util::{poll_result_or_wait, CompletionBuffer};
use crate::op::Op;

#[cfg(windows)]
#[inline]
fn socket_read(socket: SOCKET, buf: &mut [u8]) -> io::Result<usize> {
    use windows_sys::Win32::Networking::WinSock::{self as WinSock, SOCKET_ERROR, WSABUF};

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
    let mut flags: u32 = 0;

    let recv_result = unsafe {
        WinSock::WSARecv(
            socket,
            &raw const wsabuf,
            1,
            &raw mut bytes,
            &raw mut flags,
            std::ptr::null_mut(),
            None,
        )
    };
    if recv_result == SOCKET_ERROR {
        return Err(io::Error::from_raw_os_error(unsafe {
            WinSock::WSAGetLastError()
        }));
    }

    Ok(bytes as usize)
}

use crate::io::IoBufMut;

pub(crate) struct ReadOp<'a, B: IoBufMut> {
    handle: &'a InnerRawHandle,
    buf: Option<CompletionBuffer<B>>,
    in_flight: Option<InFlight>,
    #[cfg(windows)]
    socket_buf: Option<Box<WSABUF>>,
}

impl<'a, B: IoBufMut> ReadOp<'a, B> {
    #[inline]
    pub(crate) fn new(handle: &'a InnerRawHandle, buf: B) -> Self {
        Self {
            handle,
            buf: Some(CompletionBuffer::new(buf, handle.uses_completion())),
            in_flight: None,
            #[cfg(windows)]
            socket_buf: None,
        }
    }

    #[inline]
    pub(crate) fn take_bufs(mut self) -> B {
        self.buf
            .take()
            .expect("read op buffer must be present to take")
            .into_inner()
    }
}

impl<B: IoBufMut> Op for ReadOp<'_, B> {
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
            .as_mut()
            .expect("read op buffer must be present while polling")
            .as_mut();

        #[cfg(unix)]
        let result = {
            let read = unsafe {
                libc::read(
                    self.handle.handle,
                    buf.as_buf_mut_ptr().cast::<libc::c_void>(),
                    buf.buf_capacity(),
                )
            };
            if read == -1 {
                Err(io::Error::last_os_error())
            } else {
                Ok(usize::try_from(read).expect("bytes read fits in usize"))
            }
        };

        #[cfg(windows)]
        let result = match self.handle.handle {
            RawOsHandle::Socket(socket) => {
                let slice = unsafe {
                    std::slice::from_raw_parts_mut(buf.as_buf_mut_ptr(), buf.buf_capacity())
                };
                socket_read(socket as SOCKET, slice)
            }
            RawOsHandle::Handle(_) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "poll-based read currently supports sockets only on Windows",
            )),
        };

        match poll_result_or_wait(result, self.handle, cx, driver, Interest::READABLE) {
            Poll::Ready(Ok(read)) => {
                unsafe { buf.set_buf_init(read) };
                Poll::Ready(Ok(read))
            }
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
        #[allow(unused_mut)] // Has to be for Windows
        let mut result = ready!(poll_submitted(self, cx, driver))?;
        #[cfg(windows)]
        if -result == ERROR_HANDLE_EOF as i32 {
            result = 0; // Treat it as nothing read
        }
        if result < 0 {
            return Poll::Ready(Err(io::Error::from_raw_os_error(-result)));
        }
        let read = usize::try_from(result).expect("bytes read fits in usize");
        let buf = self
            .buf
            .as_mut()
            .expect("read op buffer must be present while polling")
            .as_mut();
        unsafe { buf.set_buf_init(read) };
        Poll::Ready(Ok(read))
    }

    #[cfg(windows)]
    #[inline]
    fn submit_windows(&mut self, overlapped: *mut OVERLAPPED) -> Result<(), io::Error> {
        let buf = self
            .buf
            .as_mut()
            .expect("read op buffer must be present while polling")
            .as_mut();
        match self.handle.handle {
            RawOsHandle::Socket(socket) => {
                let read_len = u32::try_from(buf.buf_capacity()).map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "read buffer is too large for Windows socket I/O",
                    )
                })?;

                let wsabuf = self.socket_buf.get_or_insert_with(|| {
                    Box::new(WSABUF {
                        len: 0,
                        buf: std::ptr::null_mut(),
                    })
                });
                wsabuf.len = read_len;
                wsabuf.buf = buf.as_buf_mut_ptr().cast();

                let mut flags: u32 = 0;
                let recv_result = unsafe {
                    WinSock::WSARecv(
                        socket as SOCKET,
                        std::ptr::from_mut::<WSABUF>(wsabuf.as_mut()),
                        1,
                        std::ptr::null_mut(),
                        &raw mut flags,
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
                    Err(io::Error::from_raw_os_error(err))
                }
            }
            RawOsHandle::Handle(handle) => {
                let read_len = u32::try_from(buf.buf_capacity()).map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "read buffer is too large for Windows file I/O",
                    )
                })?;

                let read_result = unsafe {
                    ReadFile(
                        handle as HANDLE,
                        buf.as_buf_mut_ptr().cast(),
                        read_len,
                        std::ptr::null_mut(),
                        overlapped,
                    )
                };

                if read_result != 0 {
                    return Ok(());
                }

                let err = io::Error::last_os_error();
                // On Windows, read beyond EOF is an error unlike on Unix-like systems,
                // which would just do nothing.
                if err.raw_os_error() == Some(ERROR_IO_PENDING as i32)
                    || err.raw_os_error() == Some(ERROR_HANDLE_EOF as i32)
                {
                    Ok(())
                } else {
                    Err(err)
                }
            }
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
            .expect("read op buffer must be present while polling")
            .as_mut();
        let entry = opcode::Read::new(
            types::Fd(self.handle.handle),
            buf.as_buf_mut_ptr(),
            u32::try_from(buf.buf_capacity()).map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "integer conversion out of range",
                )
            })?,
        )
        .build()
        .user_data(user_data);

        Ok(entry)
    }
}

impl<B: IoBufMut> SubmitOp for ReadOp<'_, B> {
    #[inline]
    fn in_flight(&mut self) -> &mut Option<InFlight> {
        &mut self.in_flight
    }
}

impl<B: IoBufMut> Drop for ReadOp<'_, B> {
    #[inline]
    fn drop(&mut self) {
        if let Some(in_flight) = self.in_flight.take() {
            #[cfg(windows)]
            let state = self.socket_buf.take();
            #[cfg(not(windows))]
            let state = ();
            in_flight.abandon(LateResult::Nothing, (state, self.buf.take()));
        }
    }
}
