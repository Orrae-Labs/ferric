//! Utility types and functions for `zincio`.
//!
//! This module provides supporting infrastructure for the library:
//! - `AsyncWrap`: a wrapper that adapts `AsyncRead`/`AsyncWrite` implementations
//!   to the `tokio::io` traits, enabling interoperability with tokio-based code.
//! - `ThreadBound`: keeps a value to the thread that made it, for libraries that want `Send` types.
//! - `supports_completion`: check if the current driver supports completion-based I/O.
//! - `supports_io_uring`: check if the system supports `io_uring` as the runtime needs it.

mod async_wrap;
mod thread_bound;

pub use async_wrap::*;
pub use thread_bound::ThreadBound;

use crate::current_driver;
#[cfg(target_os = "linux")]
use crate::driver::AnyDriver;
#[cfg(target_os = "linux")]
use std::sync::OnceLock;

/// Check if the current driver supports completion-based I/O operations.
///
/// This function returns `true` when the runtime is using a driver that can
/// handle completion-based operations (e.g., `io_uring` with completion queues).
#[inline]
#[must_use]
pub fn supports_completion() -> bool {
    current_driver().is_some_and(|driver| driver.supports_completion())
}

/// Check if the system supports `io_uring` as the runtime needs it.
///
/// That takes Linux 6.1, and a system that allows `io_uring`. Many container runtimes do not.
///
/// The result is cached for the lifetime of the program.
#[inline]
#[must_use]
#[cfg(target_os = "linux")]
pub fn supports_io_uring() -> bool {
    static SUPPORTED: OnceLock<bool> = OnceLock::new();
    *SUPPORTED.get_or_init(|| AnyDriver::new_uring_with_entries(2).is_ok())
}

/// Check if the system supports `io_uring` as the runtime needs it.
///
/// This is always `false`, because only Linux has it.
#[inline]
#[must_use]
#[cfg(not(target_os = "linux"))]
pub const fn supports_io_uring() -> bool {
    false
}
