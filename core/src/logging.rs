//! Lightweight logging module with stdio and Windows Event Log backends.
//!
//! This module provides a simple, low-overhead logging interface. On all
//! platforms logs go to stdout/stderr. On Windows, when running as a
//! service, logs are routed to the Windows Event Log instead.
//!
//! # Usage
//!
//! ```ignore
//! // Initialize once at startup
//! ferric_core::logging::init_stdio_logger(ferric_core::logging::LogLevel::Info)?;
//!
//! // Log messages via macros
//! ferric_core::log_info!("Server started on port {}", 8080);
//! ferric_core::log_error!("Failed to bind: {}", err);
//! ```
//!
//! # A log that nobody reads
//!
//! A pipe that is full blocks whoever writes to it. A server therefore calls
//! [`write_in_background`], and only one thread writes from then on. The others wait
//! only while there is no room for their lines, and hardly at all once the server
//! stops: then it is better to lose lines than to never end.
//!
//! # Log levels
//!
//! | Level | Macro | Purpose |
//! |---|---|---|
//! | [`Error`](LogLevel::Error) | [`log_error!`](crate::log_error) | Fatal or recoverable errors |
//! | [`Warn`](LogLevel::Warn) | [`log_warn!`](crate::log_warn) | Unexpected but non-fatal conditions |
//! | [`Info`](LogLevel::Info) | [`log_info!`](crate::log_info) | Startup, shutdown, and lifecycle events |
//! | [`Debug`](LogLevel::Debug) | [`log_debug!`](crate::log_debug) | Detailed diagnostic information |

use std::collections::VecDeque;
use std::io::{IsTerminal, Write};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::{Duration, Instant};

use parking_lot::{Condvar, Mutex, MutexGuard};

use crate::shutdown::is_shutdown_requested;

/// Log severity levels, ordered from most to least severe.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
#[repr(u8)]
pub enum LogLevel {
    /// Fatal or recoverable errors.
    Error = 0,
    /// Unexpected but non-fatal conditions.
    Warn = 1,
    /// Startup, shutdown, and lifecycle events.
    Info = 2,
    /// Detailed diagnostic information.
    Debug = 3,
}

impl LogLevel {
    /// The discriminant, which grows with verbosity like the derived order.
    #[inline]
    const fn as_repr(self) -> u8 {
        self as u8
    }

    #[inline]
    const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "ERROR",
            Self::Warn => "WARN",
            Self::Info => "INFO",
            Self::Debug => "DEBUG",
        }
    }

    #[inline]
    const fn color_code(self) -> &'static str {
        match self {
            Self::Error => "\x1b[31m", // Red
            Self::Warn => "\x1b[33m",  // Yellow
            Self::Info => "\x1b[36m",  // Cyan
            Self::Debug => "\x1b[35m", // Magenta
        }
    }
}

/// Where log lines go.
enum LoggerSink {
    /// Standard error for errors, standard output for every other level.
    /// Lines are colored when standard output is a terminal.
    Stdio { is_tty: bool },
    /// The Windows Event Log, through a registered event source.
    #[cfg(windows)]
    EventLog(Mutex<WindowsEventSource>),
}

impl LoggerSink {
    fn write(&self, level: LogLevel, line: &str) {
        match self {
            Self::Stdio { .. } => {
                // The server goes on when nobody reads its log.
                let _write_failure_has_nowhere_to_go = if level == LogLevel::Error {
                    writeln!(std::io::stderr(), "{line}")
                } else {
                    writeln!(std::io::stdout(), "{line}")
                };
            }
            #[cfg(windows)]
            Self::EventLog(source) => source.lock().log(level, line),
        }
    }
}

#[cfg(windows)]
struct WindowsEventSource {
    handle: windows::Win32::Foundation::HANDLE,
}

#[cfg(windows)]
impl WindowsEventSource {
    fn new(source_name: &str) -> anyhow::Result<Self> {
        use windows::Win32::Foundation::INVALID_HANDLE_VALUE;
        use windows::Win32::System::EventLog::RegisterEventSourceW;
        use windows::core::PCWSTR;

        let source_name_wide: Vec<u16> = source_name.encode_utf16().chain(Some(0)).collect();
        #[expect(unsafe_code, reason = "Win32 FFI call; no safe wrapper exists")]
        // SAFETY: both arguments are null or NUL-terminated UTF-16 buffers that
        // outlive the call.
        let handle =
            unsafe { RegisterEventSourceW(PCWSTR::null(), PCWSTR(source_name_wide.as_ptr())) }?;

        if handle == INVALID_HANDLE_VALUE {
            anyhow::bail!("Failed to register event source");
        }

        Ok(Self { handle })
    }

    fn log(&self, level: LogLevel, message: &str) {
        use windows::Win32::System::EventLog::{
            EVENTLOG_AUDIT_SUCCESS, EVENTLOG_ERROR_TYPE, EVENTLOG_INFORMATION_TYPE,
            EVENTLOG_WARNING_TYPE, ReportEventW,
        };
        use windows::core::PCWSTR;

        let event_type = match level {
            LogLevel::Error => EVENTLOG_ERROR_TYPE,
            LogLevel::Warn => EVENTLOG_WARNING_TYPE,
            LogLevel::Info => EVENTLOG_INFORMATION_TYPE,
            LogLevel::Debug => EVENTLOG_AUDIT_SUCCESS,
        };

        let message_wide: Vec<u16> = message.encode_utf16().chain(Some(0)).collect();
        let strings = [PCWSTR(message_wide.as_ptr())];

        #[expect(unsafe_code, reason = "Win32 FFI call; no safe wrapper exists")]
        // SAFETY: `handle` is a live event source and `strings` points at a
        // NUL-terminated buffer that outlives the call.
        let _logging_cannot_report_its_own_failure = unsafe {
            ReportEventW(
                self.handle,
                event_type,
                0,
                1000, // This will cause Windows Event Viewer to display fallback string.
                None,
                0,
                Some(&strings),
                None,
            )
        };
    }
}

#[cfg(windows)]
impl Drop for WindowsEventSource {
    fn drop(&mut self) {
        use windows::Win32::System::EventLog::DeregisterEventSource;
        #[expect(unsafe_code, reason = "Win32 FFI call; no safe wrapper exists")]
        // SAFETY: `handle` came from RegisterEventSourceW and is released once, here.
        let _nothing_to_do_on_failure_during_drop = unsafe { DeregisterEventSource(self.handle) };
    }
}

/// How many lines wait for the thread that writes them.
const QUEUE_LENGTH: usize = 1024;

/// How long a thread waits for a line to be written, once the server stops, before it
/// takes the log for stalled.
const STALL_TIMEOUT: Duration = Duration::from_millis(200);

/// How long [`flush`] waits in total.
const FLUSH_TIMEOUT: Duration = Duration::from_millis(500);

/// How often a thread that waits for room looks whether the server stops.
const STOP_CHECK_INTERVAL: Duration = Duration::from_millis(100);

/// What a thread does if there is no room for its line.
#[derive(Clone, Copy)]
enum FullQueue {
    /// It waits. Once the server stops, it waits only for a log that is not stalled.
    Wait,
    DropLine,
}

struct Line {
    level: LogLevel,
    text: String,
}

/// The lines for the thread of [`write_in_background`].
struct LineQueue {
    state: Mutex<LineQueueState>,
    queued: Condvar,
    written: Condvar,
}

struct LineQueueState {
    /// The first one is being written.
    lines: VecDeque<Line>,
    /// How many lines have been written.
    written: u64,
    /// The value of `written` at which a thread gave up. Nobody waits again before the
    /// log goes on.
    stalled_at: Option<u64>,
}

impl LineQueue {
    const fn new() -> Self {
        Self {
            state: Mutex::new(LineQueueState {
                lines: VecDeque::new(),
                written: 0,
                stalled_at: None,
            }),
            queued: Condvar::new(),
            written: Condvar::new(),
        }
    }

    fn push(&self, line: Line, full_queue: FullQueue) {
        let mut state = self.state.lock();
        while state.lines.len() >= QUEUE_LENGTH {
            match full_queue {
                FullQueue::DropLine => return,
                FullQueue::Wait if is_shutdown_requested() => {
                    if !self.wait_until_written(&mut state, Instant::now() + STALL_TIMEOUT) {
                        return;
                    }
                }
                FullQueue::Wait => {
                    // The queue and the stop are looked at in any case.
                    let _is_timed_out = self.written.wait_for(&mut state, STOP_CHECK_INTERVAL);
                }
            }
        }
        state.lines.push_back(line);
        drop(state);
        self.queued.notify_one();
    }

    /// Waits for the next line to be written. Returns `false` if the log is stalled.
    fn wait_until_written(
        &self,
        state: &mut MutexGuard<'_, LineQueueState>,
        deadline: Instant,
    ) -> bool {
        let written = state.written;
        if state.stalled_at == Some(written) {
            return false;
        }
        while state.written == written {
            if self.written.wait_until(state, deadline).timed_out() {
                state.stalled_at = Some(written);
                return false;
            }
        }
        true
    }

    fn flush(&self) {
        let end = Instant::now() + FLUSH_TIMEOUT;
        let mut state = self.state.lock();
        while !state.lines.is_empty() {
            let deadline = end.min(Instant::now() + STALL_TIMEOUT);
            if !self.wait_until_written(&mut state, deadline) {
                return;
            }
        }
    }

    fn write_lines(&self, sink: &LoggerSink) -> ! {
        loop {
            let line = self.next_line();
            sink.write(line.level, &line.text);
            let mut state = self.state.lock();
            state.lines.pop_front();
            state.written = state.written.wrapping_add(1);
            drop(state);
            self.written.notify_all();
        }
    }

    /// Waits for a line, and leaves an empty one at its place while it is written.
    #[expect(
        clippy::significant_drop_tightening,
        reason = "the wait gives the lock back meanwhile, and the line is taken under it"
    )]
    fn next_line(&self) -> Line {
        let mut state = self.state.lock();
        loop {
            if let Some(line) = state.lines.front_mut() {
                return Line {
                    level: line.level,
                    text: std::mem::take(&mut line.text),
                };
            }
            self.queued.wait(&mut state);
        }
    }
}

/// The queue after [`write_in_background`].
static BACKGROUND: OnceLock<&LineQueue> = OnceLock::new();

/// Leaves the writing to a thread of its own from now on.
///
/// A log that nobody reads cannot keep the server from ending then. A process that forks has to
/// do that before. Call [`flush`] before the process ends.
///
/// # Errors
///
/// Returns an error if there can be no such thread.
pub fn write_in_background() -> std::io::Result<()> {
    static QUEUE: LineQueue = LineQueue::new();
    let Some(logger) = get_logger() else {
        return Ok(());
    };
    if BACKGROUND.get().is_some() {
        return Ok(());
    }
    std::thread::Builder::new()
        .name("Log".to_owned())
        .spawn(|| QUEUE.write_lines(&logger.sink))?;
    BACKGROUND.get_or_init(|| &QUEUE);
    Ok(())
}

/// Global logger instance.
///
/// There is one logger per process, initialized once via
/// [`init_stdio_logger`] or (on Windows) `init_service_logger`. All
/// subsequent log calls go through this instance.
pub struct AppLogger {
    sink: LoggerSink,
    max_level: AtomicU8,
}

#[cfg(windows)]
#[expect(
    unsafe_code,
    reason = "HANDLE is a raw pointer, so the compiler cannot see that the event source may move between threads"
)]
// SAFETY: the event-source HANDLE is a process-wide token from
// RegisterEventSourceW. ReportEventW and DeregisterEventSource accept it from
// any thread, and the Mutex in LoggerSink::EventLog serializes every use.
unsafe impl Send for WindowsEventSource {}

static GLOBAL_LOGGER: OnceLock<AppLogger> = OnceLock::new();

fn get_logger() -> Option<&'static AppLogger> {
    GLOBAL_LOGGER.get()
}

/// Check whether the global logger has been initialized.
#[inline]
#[must_use]
pub fn is_init() -> bool {
    get_logger().is_some()
}

fn install(logger: AppLogger) -> anyhow::Result<()> {
    GLOBAL_LOGGER
        .set(logger)
        .map_err(|_| anyhow::anyhow!("Logger already initialized"))
}

/// Initialize logger for Windows service (uses Event Log).
///
/// # Errors
///
/// Returns an error if the event source cannot be registered or the logger
/// has already been initialized.
#[cfg(windows)]
pub fn init_service_logger(service_name: &str, level: LogLevel) -> anyhow::Result<()> {
    install(AppLogger {
        sink: LoggerSink::EventLog(Mutex::new(WindowsEventSource::new(service_name)?)),
        max_level: AtomicU8::new(level.as_repr()),
    })
}

/// Initialize logger for console application (uses stdout/stderr).
///
/// # Errors
///
/// Returns an error if the logger has already been initialized.
#[inline]
pub fn init_stdio_logger(level: LogLevel) -> anyhow::Result<()> {
    install(AppLogger {
        sink: LoggerSink::Stdio {
            is_tty: std::io::stdout().is_terminal(),
        },
        max_level: AtomicU8::new(level.as_repr()),
    })
}

impl AppLogger {
    fn log(&self, level: LogLevel, message: &str, full_queue: FullQueue) {
        if !self.enables(level) {
            return;
        }

        let timestamp = chrono::Local::now().format("%Y-%m-%d %H:%M:%S%.3f");

        let message = message.replace('\n', "\n  ");

        let is_tty = match &self.sink {
            LoggerSink::Stdio { is_tty } => *is_tty,
            #[cfg(windows)]
            LoggerSink::EventLog(_) => false,
        };
        let formatted = if is_tty {
            let color = level.color_code();
            let reset = "\x1b[0m";
            format!(
                "{}[{} {}]{} {}",
                color,
                timestamp,
                level.as_str(),
                reset,
                message.trim()
            )
        } else {
            format!("[{} {}] {}", timestamp, level.as_str(), message.trim())
        };

        match BACKGROUND.get() {
            Some(queue) => queue.push(
                Line {
                    level,
                    text: formatted,
                },
                full_queue,
            ),
            None => self.sink.write(level, &formatted),
        }
    }

    #[inline]
    fn enables(&self, level: LogLevel) -> bool {
        level.as_repr() <= self.max_level.load(Ordering::Relaxed)
    }

    #[inline]
    fn set_max_level(&self, level: LogLevel) {
        self.max_level.store(level.as_repr(), Ordering::Relaxed);
    }
}

/// Set the maximum log level at runtime.
///
/// Messages above this level are silently dropped.
pub fn set_max_level(level: LogLevel) {
    if let Some(logger) = get_logger() {
        logger.set_max_level(level);
    }
}

/// Check if a log level is currently enabled.
///
/// Before the logger is initialized, only [`LogLevel::Error`] is enabled.
#[inline]
#[must_use]
pub fn enabled(level: LogLevel) -> bool {
    get_logger().map_or(level == LogLevel::Error, |logger| logger.enables(level))
}

/// Internal log function used by the logging macros.
#[inline]
pub fn log(level: LogLevel, message: &str) {
    if let Some(logger) = get_logger() {
        logger.log(level, message, FullQueue::Wait);
    }
}

/// Logs a message unless too many are waiting. For threads that must never wait, such as the
/// one that handles the signals.
pub fn log_unless_full(level: LogLevel, message: &str) {
    if let Some(logger) = get_logger() {
        logger.log(level, message, FullQueue::DropLine);
    }
}

/// Waits until the log is written, but not for long, and not for one that is stalled.
pub fn flush() {
    if let Some(queue) = BACKGROUND.get() {
        queue.flush();
    }
}

#[macro_export]
macro_rules! log_info {
    ($($arg:tt)*) => {
        if $crate::logging::enabled($crate::logging::LogLevel::Info) {
            $crate::logging::log($crate::logging::LogLevel::Info, &format!($($arg)*));
        }
    };
}

#[macro_export]
macro_rules! log_error {
    ($($arg:tt)*) => {
        if $crate::logging::enabled($crate::logging::LogLevel::Error) {
            $crate::logging::log($crate::logging::LogLevel::Error, &format!($($arg)*));
        }
    };
}

#[macro_export]
macro_rules! log_debug {
    ($($arg:tt)*) => {
        if $crate::logging::enabled($crate::logging::LogLevel::Debug) {
            $crate::logging::log($crate::logging::LogLevel::Debug, &format!($($arg)*));
        }
    };
}

#[macro_export]
macro_rules! log_warn {
    ($($arg:tt)*) => {
        if $crate::logging::enabled($crate::logging::LogLevel::Warn) {
            $crate::logging::log($crate::logging::LogLevel::Warn, &format!($($arg)*));
        }
    };
}
