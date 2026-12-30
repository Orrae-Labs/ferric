//! Process utilities for spawning and managing child processes.
//!
//! This module provides async-aware wrappers around `std::process::Command` and
//! `std::process::Child`, allowing you to spawn and interact with child processes
//! without blocking the executor.
//!
//! Key types:
//! - `Command`: an async-aware builder for spawning child processes.
//! - `Child`: represents a running child process with async `wait()`, `kill()`, etc.
//! - `ChildStdin`, `ChildStdout`, `ChildStderr`: async-aware stdio streams.
//!
//! Implementation notes:
//! - On Unix, the module uses `mio`/`io_uring` drivers to register child process
//!   file descriptors for async I/O when possible. Falls back to a blocking pool
//!   when the driver is unavailable or registration fails.
//! - A background `ZombieReaper` task runs per runtime to reap exited child processes
//!   and avoid leaving zombies. This is started automatically when the runtime is
//!   created.
//! - Calling any process API outside a runtime will panic (matching the library's
//!   general behavior for runtime-only APIs).

mod reaper;

pub(crate) use reaper::{reap_zombies, UnreapedChild};
use reaper::{SharedChild, StatusReceiver};

use std::ffi::OsStr;
#[cfg(unix)]
use std::future::poll_fn;
use std::io::{self, Read, Write};
use std::sync::Arc;

#[cfg(unix)]
use mio::Interest;
use parking_lot::Mutex;

#[cfg(unix)]
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, IntoRawFd, RawFd};
#[cfg(windows)]
use std::os::windows::io::{AsRawHandle, IntoRawHandle, RawHandle};

#[cfg(unix)]
use crate::driver::RegistrationMode;
use crate::executor::current_driver;
#[cfg(unix)]
use crate::fd_inner::InnerRawHandle;
use crate::io::{iobuf_to_slice, iobufmut_to_slice, AsyncRead, AsyncWrite, IoBuf, IoBufMut};
#[cfg(unix)]
use crate::op::{ReadOp, WriteOp};
#[cfg(unix)]
use crate::sys::set_nonblocking;

pub use std::process::{ExitStatus, Output, Stdio};

#[cfg(unix)]
enum ChildIo {
    Async(InnerRawHandle),
    Blocking,
}

#[cfg(windows)]
enum ChildIo {
    Blocking,
}

#[inline]
fn stdio_closed_error() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "child stdio is closed")
}

#[inline]
fn command_consumed_error() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "command has been consumed")
}

#[inline]
fn blocking_pool_io_error() -> io::Error {
    io::Error::other("can't spawn blocking task for process I/O")
}

#[cfg(unix)]
#[inline]
fn make_child_io(descriptor: BorrowedFd<'_>, interest: Interest) -> ChildIo {
    current_driver()
        .and_then(|driver| {
            InnerRawHandle::new_with_driver_and_mode(
                &driver,
                descriptor.as_raw_fd(),
                interest,
                RegistrationMode::Completion,
            )
            .ok()
        })
        .map_or(ChildIo::Blocking, |handle| {
            let _open_descriptors_take_their_flags =
                set_nonblocking(descriptor, !handle.uses_completion());
            ChildIo::Async(handle)
        })
}

/// Async-aware child process stdin stream.
///
/// This type wraps `std::process::ChildStdin` and implements `AsyncWrite`
/// to allow writing to a child process's standard input without blocking
/// the executor.
///
/// # Examples
/// ```ignore
/// let mut child = Command::new("cat").stdin(Stdio::piped()).spawn()?;
/// child.stdin.as_mut().unwrap().write_all(b"hello\n").await?;
/// ```
pub struct ChildStdin {
    /// Declared first: the registration ends before the descriptor is closed.
    #[cfg_attr(
        windows,
        expect(dead_code, reason = "the pipes of a child always block on Windows")
    )]
    io: ChildIo,
    inner: Option<std::process::ChildStdin>,
}

/// Async-aware child process stdout stream.
///
/// This type wraps `std::process::ChildStdout` and implements `AsyncRead`
/// to allow reading from a child process's standard output without blocking
/// the executor.
///
/// # Examples
/// ```ignore
/// let mut child = Command::new("echo").stdout(Stdio::piped()).spawn()?;
/// let mut buf = vec![0u8; 64];
/// let (result, buf) = child.stdout.as_mut().unwrap().read(buf).await;
/// ```
pub struct ChildStdout {
    /// Declared first: the registration ends before the descriptor is closed.
    #[cfg_attr(
        windows,
        expect(dead_code, reason = "the pipes of a child always block on Windows")
    )]
    io: ChildIo,
    inner: Option<std::process::ChildStdout>,
}

/// Async-aware child process stderr stream.
///
/// This type wraps `std::process::ChildStderr` and implements `AsyncRead`
/// to allow reading from a child process's standard error without blocking
/// the executor.
///
/// # Examples
/// ```ignore
/// let mut child = Command::new("sh").stderr(Stdio::piped()).spawn()?;
/// let mut buf = vec![0u8; 64];
/// let (result, buf) = child.stderr.as_mut().unwrap().read(buf).await;
/// ```
pub struct ChildStderr {
    /// Declared first: the registration ends before the descriptor is closed.
    #[cfg_attr(
        windows,
        expect(dead_code, reason = "the pipes of a child always block on Windows")
    )]
    io: ChildIo,
    inner: Option<std::process::ChildStderr>,
}

impl ChildStdin {
    /// Create a new `ChildStdin` from a standard library `ChildStdin`.
    #[inline]
    #[cfg_attr(
        windows,
        expect(
            clippy::missing_const_for_fn,
            reason = "it registers the descriptor on Unix"
        )
    )]
    pub(crate) fn from_std(inner: std::process::ChildStdin) -> Self {
        #[cfg(unix)]
        let io = make_child_io(inner.as_fd(), Interest::WRITABLE);
        #[cfg(windows)]
        let io = ChildIo::Blocking;

        Self {
            io,
            inner: Some(inner),
        }
    }

    /// Consume this `ChildStdin` and return the underlying `std::process::ChildStdin`.
    ///
    /// # Panics
    ///
    /// Panics if the child stdin has already been consumed.
    #[inline]
    #[must_use]
    #[expect(
        clippy::expect_used,
        reason = "a documented panic, after an operation that was dropped and took the value along"
    )]
    pub fn into_std(self) -> std::process::ChildStdin {
        self.inner.expect("child stdin is already taken")
    }
}

impl ChildStdout {
    /// Create a new `ChildStdout` from a standard library `ChildStdout`.
    #[inline]
    #[cfg_attr(
        windows,
        expect(
            clippy::missing_const_for_fn,
            reason = "it registers the descriptor on Unix"
        )
    )]
    pub(crate) fn from_std(inner: std::process::ChildStdout) -> Self {
        #[cfg(unix)]
        let io = make_child_io(inner.as_fd(), Interest::READABLE);
        #[cfg(windows)]
        let io = ChildIo::Blocking;

        Self {
            io,
            inner: Some(inner),
        }
    }

    /// Consume this `ChildStdout` and return the underlying `std::process::ChildStdout`.
    ///
    /// # Panics
    ///
    /// Panics if the child stdout has already been consumed.
    #[inline]
    #[must_use]
    #[expect(
        clippy::expect_used,
        reason = "a documented panic, after an operation that was dropped and took the value along"
    )]
    pub fn into_std(self) -> std::process::ChildStdout {
        self.inner.expect("child stdout is already taken")
    }
}

impl ChildStderr {
    /// Create a new `ChildStderr` from a standard library `ChildStderr`.
    #[inline]
    #[cfg_attr(
        windows,
        expect(
            clippy::missing_const_for_fn,
            reason = "it registers the descriptor on Unix"
        )
    )]
    pub(crate) fn from_std(inner: std::process::ChildStderr) -> Self {
        #[cfg(unix)]
        let io = make_child_io(inner.as_fd(), Interest::READABLE);
        #[cfg(windows)]
        let io = ChildIo::Blocking;

        Self {
            io,
            inner: Some(inner),
        }
    }

    /// Consume this `ChildStderr` and return the underlying `std::process::ChildStderr`.
    ///
    /// # Panics
    ///
    /// Panics if the child stderr has already been consumed.
    #[inline]
    #[must_use]
    #[expect(
        clippy::expect_used,
        reason = "a documented panic, after an operation that was dropped and took the value along"
    )]
    pub fn into_std(self) -> std::process::ChildStderr {
        self.inner.expect("child stderr is already taken")
    }
}

impl AsyncWrite for ChildStdin {
    #[inline]
    #[expect(
        clippy::future_not_send,
        reason = "the runtime polls each future on the thread that spawned it, so it never moves between threads"
    )]
    async fn write<B: IoBuf>(&mut self, buf: B) -> (Result<usize, io::Error>, B) {
        if buf.buf_len() == 0 {
            return (Ok(0), buf);
        }

        #[cfg(unix)]
        if let ChildIo::Async(handle) = &self.io {
            let mut op = WriteOp::new(handle, buf);
            let result = poll_fn(|cx| handle.poll_op(cx, &mut op)).await;
            return (result, op.take_bufs());
        }

        if current_driver().is_some() {
            let Some(inner) = self.inner.take() else {
                return (Err(stdio_closed_error()), buf);
            };
            let (result, (buf, inner)) =
                crate::io::run_blocking_with_state((buf, inner), |(buf, inner)| {
                    let temp_slice = iobuf_to_slice(buf);
                    inner.write(temp_slice)
                })
                .await;
            self.inner = Some(inner);
            (
                result
                    .map_err(|_| io::Error::other("can't spawn blocking task for stdio I/O"))
                    .flatten(),
                buf,
            )
        } else {
            let Some(inner) = self.inner.as_mut() else {
                return (Err(stdio_closed_error()), buf);
            };
            let temp_slice = iobuf_to_slice(&buf);
            (inner.write(temp_slice), buf)
        }
    }

    #[inline]
    #[expect(
        clippy::future_not_send,
        reason = "the runtime polls each future on the thread that spawned it, so it never moves between threads"
    )]
    async fn flush(&mut self) -> Result<(), io::Error> {
        #[cfg(unix)]
        if let ChildIo::Async(_) = &self.io {
            return Ok(());
        }

        if current_driver().is_some() {
            let Some(inner) = self.inner.take() else {
                return Err(stdio_closed_error());
            };
            let (result, inner) = crate::io::run_blocking_with_state(inner, Write::flush).await;
            self.inner = Some(inner);
            result
                .map_err(|_| io::Error::other("can't spawn blocking task for stdio I/O"))
                .flatten()
        } else {
            let inner = self.inner.as_mut().ok_or_else(stdio_closed_error)?;
            inner.flush()
        }
    }
}

impl AsyncRead for ChildStdout {
    #[inline]
    #[expect(
        clippy::future_not_send,
        reason = "the runtime polls each future on the thread that spawned it, so it never moves between threads"
    )]
    async fn read<B: IoBufMut>(&mut self, buf: B) -> (Result<usize, io::Error>, B) {
        if buf.buf_len() == 0 {
            return (Ok(0), buf);
        }

        #[cfg(unix)]
        if let ChildIo::Async(handle) = &self.io {
            let mut op = ReadOp::new(handle, buf);
            let result = poll_fn(|cx| handle.poll_op(cx, &mut op)).await;
            return (result, op.take_bufs());
        }

        if current_driver().is_some() {
            let Some(inner) = self.inner.take() else {
                return (Err(stdio_closed_error()), buf);
            };
            let (result, (buf, inner)) =
                crate::io::run_blocking_with_state((buf, inner), |(buf, inner)| {
                    let temp_slice = iobufmut_to_slice(buf);
                    inner.read(temp_slice)
                })
                .await;
            self.inner = Some(inner);
            (
                result
                    .map_err(|_| io::Error::other("can't spawn blocking task for stdio I/O"))
                    .flatten(),
                buf,
            )
        } else {
            let Some(inner) = self.inner.as_mut() else {
                return (Err(stdio_closed_error()), buf);
            };
            let mut buf = buf;
            let temp_slice = iobufmut_to_slice(&mut buf);
            (inner.read(temp_slice), buf)
        }
    }
}

impl AsyncRead for ChildStderr {
    #[inline]
    #[expect(
        clippy::future_not_send,
        reason = "the runtime polls each future on the thread that spawned it, so it never moves between threads"
    )]
    async fn read<B: IoBufMut>(&mut self, buf: B) -> (Result<usize, io::Error>, B) {
        if buf.buf_len() == 0 {
            return (Ok(0), buf);
        }

        #[cfg(unix)]
        if let ChildIo::Async(handle) = &self.io {
            let mut op = ReadOp::new(handle, buf);
            let result = poll_fn(|cx| handle.poll_op(cx, &mut op)).await;
            return (result, op.take_bufs());
        }

        if current_driver().is_some() {
            let Some(inner) = self.inner.take() else {
                return (Err(stdio_closed_error()), buf);
            };
            let (result, (buf, inner)) =
                crate::io::run_blocking_with_state((buf, inner), |(buf, inner)| {
                    let temp_slice = iobufmut_to_slice(buf);
                    inner.read(temp_slice)
                })
                .await;
            self.inner = Some(inner);
            (
                result
                    .map_err(|_| io::Error::other("can't spawn blocking task for stdio I/O"))
                    .flatten(),
                buf,
            )
        } else {
            let Some(inner) = self.inner.as_mut() else {
                return (Err(stdio_closed_error()), buf);
            };
            let mut buf = buf;
            let temp_slice = iobufmut_to_slice(&mut buf);
            (inner.read(temp_slice), buf)
        }
    }
}

#[cfg(unix)]
impl AsRawFd for ChildStdin {
    #[inline]
    #[expect(
        clippy::expect_used,
        reason = "a dropped operation took the stream along, and the trait has no error to return"
    )]
    fn as_raw_fd(&self) -> RawFd {
        self.inner
            .as_ref()
            .expect("child stdin is already taken")
            .as_raw_fd()
    }
}

#[cfg(unix)]
impl IntoRawFd for ChildStdin {
    #[inline]
    fn into_raw_fd(self) -> RawFd {
        self.into_std().into_raw_fd()
    }
}

#[cfg(unix)]
impl AsRawFd for ChildStdout {
    #[inline]
    #[expect(
        clippy::expect_used,
        reason = "a dropped operation took the stream along, and the trait has no error to return"
    )]
    fn as_raw_fd(&self) -> RawFd {
        self.inner
            .as_ref()
            .expect("child stdout is already taken")
            .as_raw_fd()
    }
}

#[cfg(unix)]
impl IntoRawFd for ChildStdout {
    #[inline]
    fn into_raw_fd(self) -> RawFd {
        self.into_std().into_raw_fd()
    }
}

#[cfg(unix)]
impl AsRawFd for ChildStderr {
    #[inline]
    #[expect(
        clippy::expect_used,
        reason = "a dropped operation took the stream along, and the trait has no error to return"
    )]
    fn as_raw_fd(&self) -> RawFd {
        self.inner
            .as_ref()
            .expect("child stderr is already taken")
            .as_raw_fd()
    }
}

#[cfg(unix)]
impl IntoRawFd for ChildStderr {
    #[inline]
    fn into_raw_fd(self) -> RawFd {
        self.into_std().into_raw_fd()
    }
}

#[cfg(windows)]
impl AsRawHandle for ChildStdin {
    #[inline]
    #[expect(
        clippy::expect_used,
        reason = "a dropped operation took the stream along, and the trait has no error to return"
    )]
    fn as_raw_handle(&self) -> RawHandle {
        self.inner
            .as_ref()
            .expect("child stdin is already taken")
            .as_raw_handle()
    }
}

#[cfg(windows)]
impl IntoRawHandle for ChildStdin {
    #[inline]
    fn into_raw_handle(self) -> RawHandle {
        self.into_std().into_raw_handle()
    }
}

#[cfg(windows)]
impl AsRawHandle for ChildStdout {
    #[inline]
    #[expect(
        clippy::expect_used,
        reason = "a dropped operation took the stream along, and the trait has no error to return"
    )]
    fn as_raw_handle(&self) -> RawHandle {
        self.inner
            .as_ref()
            .expect("child stdout is already taken")
            .as_raw_handle()
    }
}

#[cfg(windows)]
impl IntoRawHandle for ChildStdout {
    #[inline]
    fn into_raw_handle(self) -> RawHandle {
        self.into_std().into_raw_handle()
    }
}

#[cfg(windows)]
impl AsRawHandle for ChildStderr {
    #[inline]
    #[expect(
        clippy::expect_used,
        reason = "a dropped operation took the stream along, and the trait has no error to return"
    )]
    fn as_raw_handle(&self) -> RawHandle {
        self.inner
            .as_ref()
            .expect("child stderr is already taken")
            .as_raw_handle()
    }
}

#[cfg(windows)]
impl IntoRawHandle for ChildStderr {
    #[inline]
    fn into_raw_handle(self) -> RawHandle {
        self.into_std().into_raw_handle()
    }
}

/// Async-aware wrapper around `std::process::Child`.
///
/// This type provides async methods to interact with a running child process:
/// - `wait()`: asynchronously wait for the process to exit.
/// - `kill()`: kill the process.
/// - `try_wait()`: non-blocking check if the process has exited.
/// - `stdin`, `stdout`, `stderr`: async streams for stdio.
///
/// # Examples
/// ```ignore
/// let mut child = Command::new("echo").arg("hello").spawn()?;
/// let status = child.wait().await?;
/// println!("exit status: {}", status);
/// ```
pub struct Child {
    inner: SharedChild,
    /// What the reaper answers to, if a `wait` has asked it and has not got the answer yet.
    requested: Option<StatusReceiver>,
    id: u32,
    pub stdin: Option<ChildStdin>,
    pub stdout: Option<ChildStdout>,
    pub stderr: Option<ChildStderr>,
}

impl Child {
    /// Create a new `Child` from a standard library `Child`.
    #[inline]
    pub(crate) fn from_std(mut child: std::process::Child) -> Self {
        let stdin = child.stdin.take().map(ChildStdin::from_std);
        let stdout = child.stdout.take().map(ChildStdout::from_std);
        let stderr = child.stderr.take().map(ChildStderr::from_std);
        let id = child.id();

        Self {
            inner: Arc::new(Mutex::new(child)),
            requested: None,
            id,
            stdin,
            stdout,
            stderr,
        }
    }

    /// Returns the OS-assigned process identifier.
    #[inline]
    #[must_use]
    pub const fn id(&self) -> u32 {
        self.id
    }

    /// Force kill the process.
    ///
    /// This does nothing if a wait has already returned the exit status.
    ///
    /// # Errors
    ///
    /// Returns an error if the underlying child process cannot be killed.
    #[inline]
    pub fn kill(&mut self) -> io::Result<()> {
        self.inner.lock().kill()
    }

    /// Asynchronously wait for the process to exit.
    ///
    /// This method returns a future that resolves to the process's exit status.
    /// The future completes when the process has fully exited and been reaped.
    /// Later calls return the same status.
    ///
    /// The standard input is closed first, so that the process cannot wait for it.
    ///
    /// # Cancel safety
    ///
    /// The future can be dropped before it completes. The process then goes on, and the other
    /// methods work as before, `wait` included.
    ///
    /// # Errors
    ///
    /// Returns an error if waiting for the process to exit fails.
    #[inline]
    #[cfg_attr(
        unix,
        expect(
            clippy::future_not_send,
            reason = "the runtime polls each future on the thread that spawned it, so it never moves between threads"
        )
    )]
    pub async fn wait(&mut self) -> io::Result<ExitStatus> {
        let _ = self.stdin.take(); // Similarly to std::process::Child::wait
        self::reaper::zombie_wait(&self.inner, &mut self.requested).await
    }

    /// Check if the process has exited without blocking.
    ///
    /// Returns `Ok(Some(status))` if the process has exited, `Ok(None)` if it
    /// is still running, or an error if checking the status fails.
    ///
    /// # Errors
    ///
    /// Returns an error if checking the process status fails.
    #[inline]
    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        self.inner.lock().try_wait()
    }
}

impl Drop for Child {
    #[inline]
    fn drop(&mut self) {
        let _ = self.stdin.take(); // Similarly to std::process::Child::wait
        let has_reaper = self
            .requested
            .as_ref()
            .is_some_and(|requested| !requested.is_closed());
        if !has_reaper {
            self::reaper::zombie_reap_on_drop(Arc::clone(&self.inner));
        }
    }
}

/// Async-aware builder for spawning child processes.
///
/// This type wraps `std::process::Command` and provides async versions of
/// the spawn methods:
/// - `spawn()`: spawn the process and return a `Child`.
/// - `status()`: run the process to completion and return its exit status.
/// - `output()`: run the process to completion and return its output.
///
/// # Examples
/// ```ignore
/// let status = Command::new("echo")
///     .arg("hello")
///     .status()
///     .await?;
/// println!("exit status: {}", status);
/// ```
///
/// # Panics
///
/// A `status` or `output` that is dropped before it ends takes the command with it. The methods
/// that configure the command panic after this.
pub struct Command {
    inner: Option<std::process::Command>,
}

impl Command {
    /// Create a new `Command` for the given program.
    #[inline]
    pub fn new(program: impl AsRef<OsStr>) -> Self {
        Self {
            inner: Some(std::process::Command::new(program)),
        }
    }

    #[inline]
    #[expect(
        clippy::expect_used,
        reason = "a documented panic: the methods of the builder return no error"
    )]
    const fn inner_mut(&mut self) -> &mut std::process::Command {
        self.inner.as_mut().expect("command has been consumed")
    }

    /// Add an argument to pass to the program.
    #[inline]
    pub fn arg(&mut self, arg: impl AsRef<OsStr>) -> &mut Self {
        self.inner_mut().arg(arg);
        self
    }

    /// Add multiple arguments to pass to the program.
    #[inline]
    pub fn args<I, S>(&mut self, args: I) -> &mut Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        self.inner_mut().args(args);
        self
    }

    /// Set an environment variable for the process.
    #[inline]
    pub fn env<K, V>(&mut self, key: K, value: V) -> &mut Self
    where
        K: AsRef<OsStr>,
        V: AsRef<OsStr>,
    {
        self.inner_mut().env(key, value);
        self
    }

    /// Set multiple environment variables for the process.
    #[inline]
    pub fn envs<I, K, V>(&mut self, vars: I) -> &mut Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<OsStr>,
        V: AsRef<OsStr>,
    {
        self.inner_mut().envs(vars);
        self
    }

    /// Remove an environment variable for the process.
    #[inline]
    pub fn env_remove<K: AsRef<OsStr>>(&mut self, key: K) -> &mut Self {
        self.inner_mut().env_remove(key);
        self
    }

    /// Clear all environment variables for the process.
    #[inline]
    pub fn env_clear(&mut self) -> &mut Self {
        self.inner_mut().env_clear();
        self
    }

    /// Set the working directory for the process.
    #[inline]
    pub fn current_dir(&mut self, dir: impl AsRef<std::path::Path>) -> &mut Self {
        self.inner_mut().current_dir(dir);
        self
    }

    /// Configure the standard input for the process.
    #[inline]
    pub fn stdin(&mut self, cfg: Stdio) -> &mut Self {
        self.inner_mut().stdin(cfg);
        self
    }

    /// Configure the standard output for the process.
    #[inline]
    pub fn stdout(&mut self, cfg: Stdio) -> &mut Self {
        self.inner_mut().stdout(cfg);
        self
    }

    /// Configure the standard error for the process.
    #[inline]
    pub fn stderr(&mut self, cfg: Stdio) -> &mut Self {
        self.inner_mut().stderr(cfg);
        self
    }

    /// Spawn the process and return a `Child` handle.
    ///
    /// # Errors
    ///
    /// Returns an error if the underlying `std::process::Command` cannot be
    /// spawned or has already been consumed.
    #[inline]
    pub fn spawn(&mut self) -> io::Result<Child> {
        let child = self
            .inner
            .as_mut()
            .ok_or_else(command_consumed_error)?
            .spawn()?;
        Ok(Child::from_std(child))
    }

    /// Run the process to completion and return its exit status.
    ///
    /// This is an async version of `std::process::Command::status`.
    ///
    /// # Errors
    ///
    /// Returns an error if the process cannot be spawned or its status cannot
    /// be retrieved.
    #[inline]
    #[expect(
        clippy::future_not_send,
        reason = "the runtime polls each future on the thread that spawned it, so it never moves between threads"
    )]
    pub async fn status(&mut self) -> io::Result<ExitStatus> {
        if current_driver().is_none() {
            let command = self.inner.as_mut().ok_or_else(command_consumed_error)?;
            return command.status();
        }
        let command = self.inner.take().ok_or_else(command_consumed_error)?;
        let (result, command) =
            crate::io::run_blocking_with_state(command, std::process::Command::status).await;
        self.inner = Some(command);
        result.map_err(|_| blocking_pool_io_error()).flatten()
    }

    /// Run the process to completion and return its output.
    ///
    /// This is an async version of `std::process::Command::output`.
    ///
    /// # Errors
    ///
    /// Returns an error if the process cannot be spawned or its output cannot
    /// be retrieved.
    #[inline]
    #[expect(
        clippy::future_not_send,
        reason = "the runtime polls each future on the thread that spawned it, so it never moves between threads"
    )]
    pub async fn output(&mut self) -> io::Result<Output> {
        if current_driver().is_none() {
            let command = self.inner.as_mut().ok_or_else(command_consumed_error)?;
            return command.output();
        }
        let command = self.inner.take().ok_or_else(command_consumed_error)?;
        let (result, command) =
            crate::io::run_blocking_with_state(command, std::process::Command::output).await;
        self.inner = Some(command);
        result.map_err(|_| blocking_pool_io_error()).flatten()
    }

    /// Get a mutable reference to the underlying `std::process::Command`.
    #[inline]
    pub const fn as_std(&mut self) -> &mut std::process::Command {
        self.inner_mut()
    }

    /// Consume this `Command` and return the underlying `std::process::Command`.
    ///
    /// # Panics
    ///
    /// Panics if the command has already been consumed.
    #[inline]
    #[must_use]
    #[expect(
        clippy::expect_used,
        reason = "a documented panic, after an operation that was dropped and took the value along"
    )]
    pub fn into_std(mut self) -> std::process::Command {
        self.inner.take().expect("command has been consumed")
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;

    use super::*;
    use crate::driver::AnyDriver;
    use crate::executor::Runtime;
    use crate::io::{AsyncRead, AsyncWrite, IoBufWithCursor};

    fn make_runtime() -> Runtime {
        Runtime::new(AnyDriver::new_best().expect("driver should initialize"))
    }

    async fn write_all<W: AsyncWrite>(writer: &mut W, buf: &[u8]) -> io::Result<()> {
        let mut cursor = IoBufWithCursor::new(buf.to_vec());
        while cursor.buf_len() > 0 {
            let (result, mut next) = writer.write(cursor).await;
            let written = result?;
            if written == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write whole buffer",
                ));
            }
            next.advance(written);
            cursor = next;
        }
        Ok(())
    }

    async fn read_line<R: AsyncRead>(reader: &mut R) -> io::Result<String> {
        let mut output = Vec::new();
        loop {
            let (result, buf) = reader.read(vec![0u8; 64]).await;
            let read = result?;
            if read == 0 {
                break;
            }
            output.extend_from_slice(&buf[..read]);
            if output.contains(&b'\n') {
                break;
            }
        }
        Ok(String::from_utf8_lossy(&output)
            .trim_end_matches(&['\r', '\n'][..])
            .to_string())
    }

    // Requirement: `wait` returns when the child exits and not before, and a child that is
    // dropped leaves no zombie, with each driver.
    #[cfg(target_os = "linux")]
    #[cfg_attr(miri, ignore)]
    #[test]
    fn a_child_that_exits_later_is_reaped() {
        use std::time::{Duration, Instant};

        const RUN_TIME: Duration = Duration::from_millis(200);

        for driver in [AnyDriver::new_mio(), AnyDriver::new_uring()] {
            let runtime = Runtime::new(driver.expect("driver should initialize"));
            runtime.block_on(async {
                let mut command = Command::new("sleep");
                command.arg("0.2");
                let start = Instant::now();
                let mut waited = command.spawn().unwrap();
                let dropped = command.spawn().unwrap();
                let dropped_pid = dropped.id();
                drop(dropped);
                assert!(waited.wait().await.unwrap().success());
                assert!(start.elapsed() >= RUN_TIME);

                let is_left = || std::path::Path::new(&format!("/proc/{dropped_pid}")).exists();
                while is_left() {
                    assert!(
                        start.elapsed() < Duration::from_secs(10),
                        "a zombie is left"
                    );
                    let mut other = Command::new("true").spawn().unwrap();
                    assert!(other.wait().await.unwrap().success());
                }
            });
        }
    }

    /// Lets the other tasks run once.
    async fn yield_once() {
        let mut has_yielded = false;
        std::future::poll_fn(|cx| {
            if std::mem::replace(&mut has_yielded, true) {
                return std::task::Poll::Ready(());
            }
            cx.waker().wake_by_ref();
            std::task::Poll::Pending
        })
        .await;
    }

    /// Starts a program that exits with 7 once its input ends.
    fn spawn_until_end_of_input() -> (super::Child, super::ChildStdin) {
        let mut command = if cfg!(windows) {
            let mut command = Command::new("cmd");
            command.args(["/C", "set /p line= & exit 7"]);
            command
        } else {
            let mut command = Command::new("sh");
            command.args(["-c", "read line; exit 7"]);
            command
        };
        let mut child = command
            .stdin(Stdio::piped())
            .spawn()
            .expect("spawn should succeed");
        let stdin = child.stdin.take().expect("stdin should be piped");
        (child, stdin)
    }

    // Requirement: `wait` returns the status of a child that exits during the wait.
    #[cfg_attr(miri, ignore)]
    #[test]
    fn wait_returns_the_status_of_a_child_that_still_runs() {
        make_runtime().block_on(async {
            for _ in 0..5 {
                let (mut child, stdin) = spawn_until_end_of_input();
                let mut status = std::pin::pin!(child.wait());
                let mut stdin = Some(stdin);
                let mut polls = 0;
                let status = std::future::poll_fn(|cx| {
                    let polled = status.as_mut().poll(cx);
                    polls += 1;
                    if polls < 10 {
                        assert!(polled.is_pending());
                        cx.waker().wake_by_ref();
                    } else {
                        // The reaper has the child by now.
                        drop(stdin.take());
                    }
                    polled
                })
                .await
                .expect("wait succeeds");
                assert_eq!(status.code(), Some(7));
            }
        });
    }

    // Requirement: a `wait` that is dropped changes nothing. The child can be asked for its status,
    // killed and waited for after it, and the status stays the same.
    #[cfg_attr(miri, ignore)]
    #[test]
    fn a_wait_can_be_canceled() {
        make_runtime().block_on(async {
            let (mut child, _stdin) = spawn_until_end_of_input();
            for _ in 0..3 {
                let mut status = std::pin::pin!(child.wait());
                let mut polls = 0;
                std::future::poll_fn(|cx| {
                    assert!(status.as_mut().poll(cx).is_pending());
                    polls += 1;
                    if polls == 10 {
                        // The reaper has been asked by now.
                        return std::task::Poll::Ready(());
                    }
                    cx.waker().wake_by_ref();
                    std::task::Poll::Pending
                })
                .await;
            }
            assert!(child.try_wait().expect("the child is there").is_none());
            child.kill().expect("the child runs");
            let status = child.wait().await.expect("wait succeeds");
            assert!(!status.success());
            assert_ne!(status.code(), Some(7));
            assert_eq!(child.wait().await.expect("wait succeeds"), status);
            assert_eq!(child.try_wait().expect("the status stays"), Some(status));
            child.kill().expect("there is nothing left to kill");
        });
    }

    // Requirement: a runtime can go while a task of it waits for a child.
    #[cfg_attr(miri, ignore)]
    #[test]
    fn a_runtime_goes_while_a_child_runs() {
        let runtime = make_runtime();
        let stdin = runtime.block_on(async {
            let (mut child, stdin) = spawn_until_end_of_input();
            crate::spawn(async move { child.wait().await });
            for _ in 0..10 {
                yield_once().await;
            }
            stdin
        });
        drop(runtime);
        drop(stdin);
    }

    // Requirement: a child leaves no zombie if it exits after its runtime has gone, with each
    // driver. It was dropped or waited for, and the reaper has got it before that or not.
    #[cfg(target_os = "linux")]
    #[cfg_attr(miri, ignore)]
    #[test]
    fn a_child_that_outlives_its_runtime_is_reaped() {
        use std::time::{Duration, Instant};

        for (new_driver, polls) in [
            (AnyDriver::new_mio as fn() -> io::Result<AnyDriver>, 1),
            (AnyDriver::new_mio, 10),
            (AnyDriver::new_uring, 1),
            (AnyDriver::new_uring, 10),
        ] {
            let runtime = Runtime::new(new_driver().expect("driver should initialize"));
            let children = runtime.block_on(async move {
                // Starts the reaper.
                assert!(Command::new("true")
                    .spawn()
                    .unwrap()
                    .wait()
                    .await
                    .unwrap()
                    .success());
                let (dropped, dropped_stdin) = spawn_until_end_of_input();
                let (mut waited, waited_stdin) = spawn_until_end_of_input();
                let ids = [dropped.id(), waited.id()];
                drop(dropped);
                crate::spawn(async move { waited.wait().await });
                for _ in 0..polls {
                    yield_once().await;
                }
                (ids, [dropped_stdin, waited_stdin])
            });
            drop(runtime);
            let (ids, inputs) = children;
            drop(inputs);
            let start = Instant::now();
            for id in ids {
                while std::path::Path::new(&format!("/proc/{id}")).exists() {
                    assert!(
                        start.elapsed() < Duration::from_secs(5),
                        "a zombie is left after {polls} polls"
                    );
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        }
    }

    #[cfg_attr(miri, ignore)]
    #[test]
    fn command_spawn_stdio_roundtrip() {
        make_runtime().block_on(async {
            let mut cmd = if cfg!(windows) {
                let mut cmd = Command::new("cmd");
                cmd.args([
                    "/V:ON",
                    "/C",
                    "set /p line= & echo out:!line!& echo err:!line!>&2",
                ]);
                cmd
            } else {
                let mut cmd = Command::new("sh");
                cmd.args(["-c", "read line; echo out:$line; echo err:$line 1>&2"]);
                cmd
            };

            cmd.stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());

            let mut child = cmd.spawn().expect("spawn should succeed");
            let mut stdin = child.stdin.take().expect("stdin should be piped");
            let mut stdout = child.stdout.take().expect("stdout should be piped");
            let mut stderr = child.stderr.take().expect("stderr should be piped");

            write_all(&mut stdin, b"hello\n")
                .await
                .expect("write to stdin");
            drop(stdin);

            let out_line = read_line(&mut stdout).await.expect("read stdout");
            let err_line = read_line(&mut stderr).await.expect("read stderr");

            assert_eq!(out_line, "out:hello");
            assert_eq!(err_line, "err:hello");

            let status = child.wait().await.expect("wait succeeds");
            assert!(status.success());
        });
    }
}
