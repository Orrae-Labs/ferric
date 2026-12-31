//! Calls of Windows that the operations share.

use std::ffi::c_void;
use std::io;
use std::os::windows::io::RawSocket;
use std::os::windows::io::{FromRawSocket, OwnedSocket};

use windows_sys::core::{BOOL, GUID};
use windows_sys::Win32::Foundation::{ERROR_HANDLE_EOF, ERROR_IO_PENDING, WIN32_ERROR};
use windows_sys::Win32::Networking::WinSock::{
    self as WinSock, WSACleanup, WSAStartup, INVALID_SOCKET, SOCK_STREAM, WSADATA,
};
use windows_sys::Win32::Networking::WinSock::{
    WSAGetLastError, WSAIoctl, WSARecv, WSASend, SIO_GET_EXTENSION_FUNCTION_POINTER, SOCKET,
    SOCKET_ERROR, WSABUF, WSA_IO_PENDING,
};
use windows_sys::Win32::System::IO::OVERLAPPED;
#[cfg(feature = "fs")]
use windows_sys::Win32::System::IO::{OVERLAPPED_0, OVERLAPPED_0_0};

/// An error code in the type that `io::Error` has it in.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) const fn os_error_code(code: WIN32_ERROR) -> i32 {
    code.cast_signed()
}

/// A socket of the standard library in the type that Winsock takes it in.
#[inline]
#[cfg_attr(
    target_pointer_width = "64",
    expect(
        clippy::cast_possible_truncation,
        reason = "a `RawSocket` has as many bits as a pointer on every Windows target"
    )
)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) const fn to_socket(raw: RawSocket) -> SOCKET {
    raw as SOCKET
}

/// The size of an argument, in the type that Windows calls take it in.
#[expect(clippy::cast_possible_truncation, reason = "checked at compile time")]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) const fn size_u32<T>() -> u32 {
    const { assert!(size_of::<T>() <= u32::MAX as usize) };
    size_of::<T>() as u32
}

/// The error of the Winsock call that has just failed on this thread.
#[inline]
#[expect(unsafe_code, reason = "Win32 FFI call; no safe wrapper exists")]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn last_socket_error() -> io::Error {
    // SAFETY: the call takes nothing and only reads a value of this thread.
    io::Error::from_raw_os_error(unsafe { WSAGetLastError() })
}

/// The outcome of a Winsock call that returns `SOCKET_ERROR` if it fails.
#[inline]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn socket_result(result: i32) -> io::Result<()> {
    if result == SOCKET_ERROR {
        return Err(last_socket_error());
    }
    Ok(())
}

/// The outcome of the start of an overlapped Winsock call, which returns 0 if it is done already.
#[inline]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn socket_submitted(result: i32) -> io::Result<()> {
    if result == 0 {
        return Ok(());
    }
    let error = last_socket_error();
    if error.raw_os_error() == Some(WSA_IO_PENDING) {
        return Ok(());
    }
    Err(error)
}

/// The outcome of the start of an overlapped file call, which returns 0 if it is not done yet.
#[inline]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn file_submitted(result: BOOL) -> io::Result<()> {
    if result != 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(os_error_code(ERROR_IO_PENDING)) {
        return Ok(());
    }
    Err(error)
}

/// Like [`file_submitted`], for a read.
///
/// A read that starts at the end of the file is an error on Windows, and not elsewhere.
#[inline]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn read_submitted(result: BOOL) -> io::Result<()> {
    file_submitted(result).or_else(|error| {
        if error.raw_os_error() == Some(os_error_code(ERROR_HANDLE_EOF)) {
            Ok(())
        } else {
            Err(error)
        }
    })
}

/// Opens a TCP socket of the family.
#[expect(
    unsafe_code,
    reason = "each call goes to the system, with raw descriptors and pointers"
)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn new_stream_socket(family: i32) -> io::Result<OwnedSocket> {
    const VERSION_2_2: u16 = 0x0202;
    let mut data = WSADATA::default();
    // SAFETY: `data` is valid for writes.
    let started = unsafe { WSAStartup(VERSION_2_2, &raw mut data) };
    if started != 0 {
        // Unlike other calls of Winsock, this one returns its error.
        return Err(io::Error::from_raw_os_error(started));
    }

    // SAFETY: the call takes no pointer.
    let socket = unsafe { WinSock::socket(family, SOCK_STREAM, 0) };
    if socket == INVALID_SOCKET {
        let error = last_socket_error();
        // SAFETY: this ends what the call above has started, and there is no socket of it.
        let _the_error_of_the_socket_says_more = unsafe { WSACleanup() };
        return Err(error);
    }
    // SAFETY: `socket` has just opened this socket, and nothing else has it.
    Ok(unsafe { OwnedSocket::from_raw_socket(socket as RawSocket) })
}

/// Sets the offset in the file at which an operation starts.
///
/// # Safety
///
/// `overlapped` must be valid for writes, and must not be in use by an operation yet.
#[cfg(feature = "fs")]
#[inline]
#[expect(
    unsafe_code,
    reason = "the caller must keep a promise about the pointers"
)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) unsafe fn set_offset(overlapped: *mut OVERLAPPED, offset: u64) {
    let [b0, b1, b2, b3, b4, b5, b6, b7] = offset.to_le_bytes();
    let offset = OVERLAPPED_0 {
        Anonymous: OVERLAPPED_0_0 {
            Offset: u32::from_le_bytes([b0, b1, b2, b3]),
            OffsetHigh: u32::from_le_bytes([b4, b5, b6, b7]),
        },
    };
    // SAFETY: the caller promises that `overlapped` is valid for writes and not in use.
    unsafe { (*overlapped).Anonymous = offset };
}

/// Describes a buffer to Winsock. `error` is the message if it is too large.
#[inline]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn socket_buffer(
    pointer: *const u8,
    length: usize,
    error: &'static str,
) -> io::Result<WSABUF> {
    let len =
        u32::try_from(length).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    Ok(WSABUF {
        len,
        buf: pointer.cast_mut(),
    })
}

/// The number of buffers in the type that Winsock takes it in.
#[inline]
fn buffer_count(buffers: &[WSABUF]) -> io::Result<u32> {
    u32::try_from(buffers.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "too many buffers"))
}

/// Receives what is there, without waiting for more on a nonblocking socket.
///
/// # Safety
///
/// Every buffer must be valid for writes of its length.
#[inline]
#[expect(
    unsafe_code,
    reason = "the caller must keep a promise about the pointers"
)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) unsafe fn socket_recv(
    socket: SOCKET,
    buffers: &[WSABUF],
    flags: i32,
) -> io::Result<usize> {
    let mut received: u32 = 0;
    let mut flags = flags.cast_unsigned();
    let count = buffer_count(buffers)?;
    // SAFETY: the caller promises that the buffers are valid, and `count` is their number. The other
    // pointers are to locals, which outlive the call, since it does not overlap.
    socket_result(unsafe {
        WSARecv(
            socket,
            buffers.as_ptr(),
            count,
            &raw mut received,
            &raw mut flags,
            std::ptr::null_mut(),
            None,
        )
    })?;
    Ok(received as usize)
}

/// Starts to receive.
///
/// # Safety
///
/// Every buffer must be valid for writes of its length. The buffers, `buffers` itself and
/// `overlapped` must stay valid until the operation is complete.
#[inline]
#[expect(
    unsafe_code,
    reason = "the caller must keep a promise about the pointers"
)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) unsafe fn start_socket_recv(
    socket: SOCKET,
    buffers: &[WSABUF],
    flags: i32,
    overlapped: *mut OVERLAPPED,
) -> io::Result<()> {
    let mut flags = flags.cast_unsigned();
    let count = buffer_count(buffers)?;
    // SAFETY: the caller promises that the buffers and `overlapped` stay valid until the end of the
    // operation, and `count` is the number of buffers.
    // `flags` is only used during the call.
    socket_submitted(unsafe {
        WSARecv(
            socket,
            buffers.as_ptr(),
            count,
            std::ptr::null_mut(),
            &raw mut flags,
            overlapped,
            None,
        )
    })
}

/// Sends what the socket has room for, without waiting for more on a nonblocking socket.
///
/// # Safety
///
/// Every buffer must be valid for reads of its length.
#[inline]
#[expect(
    unsafe_code,
    reason = "the caller must keep a promise about the pointers"
)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) unsafe fn socket_send(socket: SOCKET, buffers: &[WSABUF]) -> io::Result<usize> {
    let mut sent: u32 = 0;
    let count = buffer_count(buffers)?;
    // SAFETY: the caller promises that the buffers are valid, and `count` is their number. The other
    // pointers are to locals, which outlive the call, since it does not overlap.
    socket_result(unsafe {
        WSASend(
            socket,
            buffers.as_ptr(),
            count,
            &raw mut sent,
            0,
            std::ptr::null_mut(),
            None,
        )
    })?;
    Ok(sent as usize)
}

/// Starts to send.
///
/// # Safety
///
/// Every buffer must be valid for reads of its length. The buffers, `buffers` itself and
/// `overlapped` must stay valid until the operation is complete.
#[inline]
#[expect(
    unsafe_code,
    reason = "the caller must keep a promise about the pointers"
)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) unsafe fn start_socket_send(
    socket: SOCKET,
    buffers: &[WSABUF],
    overlapped: *mut OVERLAPPED,
) -> io::Result<()> {
    let count = buffer_count(buffers)?;
    // SAFETY: the caller promises that the buffers and `overlapped` stay valid until the end of the
    // operation, and `count` is the number of buffers.
    socket_submitted(unsafe {
        WSASend(
            socket,
            buffers.as_ptr(),
            count,
            std::ptr::null_mut(),
            0,
            overlapped,
            None,
        )
    })
}

/// Looks up a function that Winsock does not export, `name`.
///
/// # Safety
///
/// `F` must be the type of the function that `guid` stands for.
#[expect(
    unsafe_code,
    reason = "the caller must keep a promise about the pointers"
)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) unsafe fn extension_function<F>(
    socket: SOCKET,
    guid: GUID,
    name: &str,
) -> io::Result<F> {
    let mut function: Option<F> = None;
    let mut written: u32 = 0;
    // SAFETY: the pointers are to locals of the sizes beside them, which outlive the call. The system
    // writes the function of `guid`, which the caller promises to be an `F`.
    socket_result(unsafe {
        WSAIoctl(
            socket,
            SIO_GET_EXTENSION_FUNCTION_POINTER,
            (&raw const guid).cast::<c_void>(),
            size_u32::<GUID>(),
            (&raw mut function).cast::<c_void>(),
            size_u32::<Option<F>>(),
            &raw mut written,
            std::ptr::null_mut(),
            None,
        )
    })?;
    function.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::Unsupported,
            format!("{name} extension function is unavailable"),
        )
    })
}
