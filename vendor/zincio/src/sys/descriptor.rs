//! The flags of a descriptor.

use std::io;
use std::os::fd::{AsRawFd, BorrowedFd};

/// Sets the flags to what `change` makes of the current ones.
///
/// # Safety
///
/// `get` and `set` must be `fcntl` commands for a set of flags, which take no pointer.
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
