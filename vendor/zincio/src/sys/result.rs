//! Results of system calls and of completions.

use std::io;

use crate::driver::CompletionCode;

/// The number of bytes that a system call returns, which is negative if it failed.
#[cfg(unix)]
#[inline]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn syscall_result(returned: impl TryInto<usize>) -> io::Result<usize> {
    returned
        .try_into()
        .map_err(|_negative| io::Error::last_os_error())
}

/// The number of bytes of a completed operation, or its error, which is the negated code.
#[inline]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn completion_result(result: CompletionCode) -> io::Result<usize> {
    usize::try_from(result).map_err(|_negative| {
        #[cfg(windows)]
        let code = i32::try_from(-result).unwrap_or(i32::MAX);
        #[cfg(not(windows))]
        let code = -result;
        io::Error::from_raw_os_error(code)
    })
}

/// Like [`completion_result`], for a read.
///
/// On Windows, a read that starts at the end of the file fails, which is `Ok(0)` elsewhere.
#[inline]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn read_completion_result(result: CompletionCode) -> io::Result<usize> {
    #[cfg(windows)]
    if -result == CompletionCode::from(windows_sys::Win32::Foundation::ERROR_HANDLE_EOF) {
        return Ok(0);
    }
    completion_result(result)
}
