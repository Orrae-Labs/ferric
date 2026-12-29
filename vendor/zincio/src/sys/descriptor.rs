//! The flags of a descriptor.

use std::io;
use std::os::fd::{AsRawFd, BorrowedFd};
#[cfg(all(target_os = "linux", feature = "splice"))]
use std::os::fd::{FromRawFd, OwnedFd, RawFd};

/// Sets the flags to what `change` makes of the current ones.
///
/// # Safety
///
/// `get` and `set` must be `fcntl` commands for a set of flags, which take no pointer.
#[expect(unsafe_code, reason = "the command must fit the flags")]
unsafe fn update_flags(
    descriptor: BorrowedFd<'_>,
    get: libc::c_int,
    set: libc::c_int,
    change: impl FnOnce(libc::c_int) -> libc::c_int,
) -> io::Result<()> {
    let flags = libc::fcntl(descriptor.as_raw_fd(), get);
    if flags == -1 {
        return Err(io::Error::last_os_error());
    }
    let changed = change(flags);
    if changed != flags && libc::fcntl(descriptor.as_raw_fd(), set, changed) == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Closes the descriptor when this process starts another program.
#[expect(
    unsafe_code,
    reason = "system call through libc, which has no safe wrapper"
)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn set_cloexec(descriptor: BorrowedFd<'_>) -> io::Result<()> {
    // SAFETY: these commands are for the flags of the descriptor.
    unsafe {
        update_flags(descriptor, libc::F_GETFD, libc::F_SETFD, |flags| {
            flags | libc::FD_CLOEXEC
        })
    }
}

/// Sets whether a call fails with `WouldBlock` instead of waiting.
#[cfg(any(
    feature = "pipe",
    feature = "process",
    feature = "signal",
    all(target_os = "linux", any(feature = "splice", test))
))]
#[expect(
    unsafe_code,
    reason = "system call through libc, which has no safe wrapper"
)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn set_nonblocking(descriptor: BorrowedFd<'_>, nonblocking: bool) -> io::Result<()> {
    // SAFETY: these commands are for the flags of the open file.
    unsafe {
        update_flags(descriptor, libc::F_GETFL, libc::F_SETFL, |flags| {
            if nonblocking {
                flags | libc::O_NONBLOCK
            } else {
                flags & !libc::O_NONBLOCK
            }
        })
    }
}

/// Makes a second descriptor of the same file, which is closed on `exec`.
#[cfg(all(target_os = "linux", feature = "splice"))]
#[expect(
    unsafe_code,
    reason = "each call goes to the system, with raw descriptors and pointers"
)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn duplicate(descriptor: RawFd) -> io::Result<OwnedFd> {
    /// Leaves the numbers of the standard streams alone.
    const LOWEST: libc::c_int = 3;
    // SAFETY: the call takes no pointer, and looks the descriptor up itself.
    let copy = unsafe { libc::fcntl(descriptor, libc::F_DUPFD_CLOEXEC, LOWEST) };
    if copy == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the call has just returned this descriptor, and nothing else has it.
    Ok(unsafe { OwnedFd::from_raw_fd(copy) })
}
