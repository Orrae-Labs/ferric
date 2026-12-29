//! CGI processes that end when nobody waits for their response any more, or when their upload
//! breaks off.

use std::cell::{Cell, RefCell};
use std::ffi::OsStr;
use std::path::PathBuf;
use std::pin::Pin;
use std::process::{ExitStatus, Stdio};
use std::rc::Rc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use cegla_cgi::client::StartedProgram;
use tokio::io::AsyncWrite;
use tokio::sync::oneshot;
use zincio::process::{ChildStderr, ChildStdin, ChildStdout, Command};
use zincio::util::AsyncWrap;

use crate::output_timeout::Activity;
#[cfg(unix)]
use crate::process_group::{ProcessGroup, Upload};

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) const TERMINATION_GRACE: Duration = Duration::from_secs(3);

/// How long to wait at most until a program that has to stop is gone. Processes that nobody
/// reaps, as in a container without an init process, never go away.
const STOP_LIMIT: Duration = TERMINATION_GRACE.saturating_mul(2);

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) const EXIT_CHECK_INTERVAL: Duration = Duration::from_millis(50);

/// The variables of the server that a program gets, the same ones as from Apache httpd: where to
/// find programs and libraries, the time zone, and what Windows needs to start a program.
/// Everything else can be a secret of the server.
const INHERITED_VARIABLES: &[&str] = if cfg!(windows) {
    &["PATH", "TZ", "SystemRoot", "COMSPEC", "PATHEXT", "WINDIR"]
} else if cfg!(target_vendor = "apple") {
    &["PATH", "TZ", "DYLD_LIBRARY_PATH"]
} else if cfg!(target_os = "aix") {
    &["PATH", "TZ", "LIBPATH"]
} else {
    &["PATH", "TZ", "LD_LIBRARY_PATH"]
};

/// Stops the program when dropped, unless [`ResponseGuard::finish`] was called.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ResponseGuard {
    finished: Option<oneshot::Sender<()>>,
}

impl ResponseGuard {
    /// Leaves the program alone, because its response is complete.
    pub(crate) fn finish(&mut self) {
        if let Some(finished) = self.finished.take() {
            // Fails only when no program was started.
            finished.send(()).ok();
        }
    }
}

const CLIENT_CHECK_INTERVAL: Duration = Duration::from_secs(1);

/// Wakes the task of the request from time to time while the program is quiet.
///
/// `zincio-http` looks for a reset HTTP/2 stream when it polls the request, but a reset does
/// not wake it, so the response of a quiet program would never be dropped.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ClientCheck {
    timer: Pin<Box<zincio::time::Sleep>>,
}

impl ClientCheck {
    pub(crate) fn new() -> Self {
        Self {
            timer: Box::pin(zincio::time::sleep(CLIENT_CHECK_INTERVAL)),
        }
    }

    /// Makes sure that the task is woken after the interval.
    pub(crate) fn schedule(&mut self, cx: &mut Context<'_>) {
        while self.timer.as_mut().poll(cx).is_ready() {
            self.timer = Box::pin(zincio::time::sleep(CLIENT_CHECK_INTERVAL));
        }
    }
}

/// The program was inactive for longer than its limit.
#[derive(Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct TimedOut;

/// Waits for a program until its time limit, with a [`ClientCheck`], which also makes sure
/// that the limit is looked at.
///
/// # Errors
///
/// Returns an error when the program was inactive for too long.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
#[expect(
    clippy::future_not_send,
    reason = "zincio timers belong to one thread-per-core runtime and never move between threads"
)]
pub(crate) async fn with_client_check<F: Future + Unpin>(
    mut future: F,
    activity: &Activity,
) -> Result<F::Output, TimedOut> {
    let mut check = ClientCheck::new();
    std::future::poll_fn(|cx| {
        let polled = Pin::new(&mut future).poll(cx).map(Ok);
        if polled.is_pending() {
            if activity.has_timed_out() {
                return Poll::Ready(Err(TimedOut));
            }
            check.schedule(cx);
        }
        polled
    })
    .await
}

/// Runtime for one CGI program, which a [`ResponseGuard`] can stop.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct CgiRuntime {
    finished: Cell<Option<oneshot::Receiver<()>>>,
}

impl CgiRuntime {
    pub(crate) fn new() -> (Self, ResponseGuard) {
        let (sender, receiver) = oneshot::channel();
        (
            Self {
                finished: Cell::new(Some(receiver)),
            },
            ResponseGuard {
                finished: Some(sender),
            },
        )
    }
}

impl cegla_cgi::client::Runtime for CgiRuntime {
    type Child = CgiChild;

    fn spawn(&self, future: impl Future + 'static) {
        zincio::spawn_detached(async move {
            future.await;
        });
    }

    fn start_child(
        &self,
        cmd: &OsStr,
        args: &[&OsStr],
        env: cegla_cgi::CgiEnvironment,
        cwd: Option<PathBuf>,
    ) -> Result<StartedProgram<Self::Child>, std::io::Error> {
        let inherited = INHERITED_VARIABLES
            .iter()
            .filter_map(|name| Some((name, std::env::var_os(name)?)));
        let mut command = Command::new(cmd);
        command
            .env_clear()
            .envs(inherited)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .envs(env)
            .args(args);
        if let Some(cwd) = cwd {
            command.current_dir(cwd);
        }
        // Signals then reach the processes that the program starts, too.
        #[cfg(unix)]
        std::os::unix::process::CommandExt::process_group(command.as_std(), 0);
        let process = command.spawn()?;
        let program = Rc::new(Program {
            #[cfg(unix)]
            group: ProcessGroup::of(&process),
            process: RefCell::new(process),
            phase: Cell::new(Phase::Running),
        });
        if let Some(finished) = self.finished.take() {
            let program = Rc::clone(&program);
            zincio::spawn_detached(async move {
                if finished.await.is_err() {
                    program.stop_and_wait().await;
                }
            });
        }
        // An error drops the guard of the request, which stops the program.
        let (stdin, stdout, stderr) = take_pipes(&mut program.process.borrow_mut())?;
        Ok(StartedProgram {
            stdin: CgiStdin {
                pipe: AsyncWrap::new(stdin),
                #[cfg(unix)]
                _upload: Upload::new(program.group),
                program: Rc::clone(&program),
            },
            stdout: AsyncWrap::new(stdout),
            stderr: AsyncWrap::new(stderr),
            child: CgiChild { program },
        })
    }
}

/// # Errors
///
/// Returns an error when a stream of the process is not a pipe.
fn take_pipes(
    process: &mut zincio::process::Child,
) -> std::io::Result<(ChildStdin, ChildStdout, ChildStderr)> {
    let missing = |stream| std::io::Error::other(format!("Failed to take {stream}"));
    Ok((
        process.stdin.take().ok_or_else(|| missing("stdin"))?,
        process.stdout.take().ok_or_else(|| missing("stdout"))?,
        process.stderr.take().ok_or_else(|| missing("stderr"))?,
    ))
}

/// The processes of a CGI program, which can be stopped from more than one place. On Windows,
/// this is only the program itself, not the processes that it has started.
struct Program {
    process: RefCell<zincio::process::Child>,
    #[cfg(unix)]
    group: ProcessGroup,
    phase: Cell<Phase>,
}

#[derive(Clone, Copy)]
enum Phase {
    Running,
    /// Somebody has called [`Program::stop_and_wait`].
    Stopping,
    /// The program is reaped and its group is empty.
    Ended,
}

/// Whether the answer of `try_wait` means that the program has exited.
///
/// # Errors
///
/// Returns the error of an answer that does not tell.
fn has_exited(answer: std::io::Result<Option<ExitStatus>>) -> std::io::Result<bool> {
    match answer {
        // The end of the server reaps programs, too.
        #[cfg(unix)]
        Err(error) if error.raw_os_error() == Some(nix::libc::ECHILD) => Ok(true),
        answer => answer.map(|status| status.is_some()),
    }
}

fn log_unknown_end(error: &std::io::Error) {
    ferric_core::log_warn!("Cannot tell whether a CGI program has ended: {error}");
}

impl Program {
    /// Enters `next` if that is a later phase, and returns whether it was.
    fn advance_to(&self, next: Phase) -> bool {
        let is_later = match (self.phase.get(), next) {
            (Phase::Running, Phase::Stopping | Phase::Ended) | (Phase::Stopping, Phase::Ended) => {
                true
            }
            (Phase::Running, Phase::Running)
            | (Phase::Stopping, Phase::Running | Phase::Stopping)
            | (Phase::Ended, Phase::Running | Phase::Stopping | Phase::Ended) => false,
        };
        if is_later {
            self.phase.set(next);
        }
        is_later
    }

    #[expect(
        clippy::future_not_send,
        reason = "zincio processes belong to one thread-per-core runtime and never move between threads"
    )]
    async fn stop_and_wait(&self) {
        // Only the first caller sends signals, so that nothing interrupts a program that
        // cleans up.
        if !self.advance_to(Phase::Stopping) {
            self.wait_for_end(STOP_LIMIT).await;
            return;
        }
        match self.check_has_ended() {
            Ok(true) => return,
            Ok(false) => {}
            Err(error) => log_unknown_end(&error),
        }
        #[cfg(unix)]
        {
            self.group.request_exit();
            self.wait_for_end(TERMINATION_GRACE).await;
        }
        match self.phase.get() {
            Phase::Running | Phase::Stopping => self.kill(),
            Phase::Ended => {}
        }
        self.wait_for_end(TERMINATION_GRACE).await;
    }

    fn kill(&self) {
        #[cfg(unix)]
        self.group.kill();
        #[cfg(not(unix))]
        if let Err(error) = self.process.borrow_mut().kill() {
            ferric_core::log_warn!("Cannot stop a CGI program: {error}");
        }
    }

    /// # Errors
    ///
    /// Returns an error when the system does not tell. The program can still run then.
    fn check_has_ended(&self) -> std::io::Result<bool> {
        match self.phase.get() {
            Phase::Ended => return Ok(true),
            Phase::Running | Phase::Stopping => {}
        }
        if !has_exited(self.process.borrow_mut().try_wait())? {
            return Ok(false);
        }
        #[cfg(unix)]
        {
            if self.group.exists() {
                return Ok(false);
            }
            self.group.forget();
        }
        self.advance_to(Phase::Ended);
        Ok(true)
    }

    /// Waits for the end of the program. `Child::wait` would keep others from using the process.
    #[expect(
        clippy::future_not_send,
        reason = "zincio timers belong to one thread-per-core runtime and never move between threads"
    )]
    async fn wait_for_end(&self, limit: Duration) {
        let start = Instant::now();
        loop {
            let has_ended = self.check_has_ended();
            if matches!(has_ended, Ok(true)) {
                return;
            }
            if start.elapsed() >= limit {
                if let Err(error) = has_ended {
                    log_unknown_end(&error);
                }
                return;
            }
            zincio::time::sleep(EXIT_CHECK_INTERVAL).await;
        }
    }

    /// The exit status of the program itself, if it has exited.
    ///
    /// # Errors
    ///
    /// Returns an error when the status is not available.
    fn status(self: &Rc<Self>) -> std::io::Result<Option<ExitStatus>> {
        let status = self.process.borrow_mut().try_wait()?;
        if status.is_some() && !self.check_has_ended()? {
            // Nothing else notices when the last process ends, and the ID of the group can
            // belong to another one after that.
            let program = Rc::downgrade(self);
            zincio::spawn_detached(async move {
                while program
                    .upgrade()
                    .is_some_and(|program| matches!(program.check_has_ended(), Ok(false)))
                {
                    zincio::time::sleep(EXIT_CHECK_INTERVAL).await;
                }
            });
        }
        Ok(status)
    }
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct CgiStdin {
    pipe: AsyncWrap<ChildStdin>,
    program: Rc<Program>,
    #[cfg(unix)]
    _upload: Upload,
}

impl cegla_cgi::client::Stdin for CgiStdin {
    #[expect(
        clippy::future_not_send,
        reason = "zincio processes belong to one thread-per-core runtime and never move between threads"
    )]
    async fn stop_program(self) {
        self.program.stop_and_wait().await;
    }
}

impl AsyncWrite for CgiStdin {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.pipe).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.pipe).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.pipe).poll_shutdown(cx)
    }
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct CgiChild {
    program: Rc<Program>,
}

impl cegla_cgi::client::Child for CgiChild {
    type Stdin = CgiStdin;
    type Stdout = AsyncWrap<ChildStdout>;
    type Stderr = AsyncWrap<ChildStderr>;

    fn try_status(&mut self) -> std::io::Result<Option<ExitStatus>> {
        self.program.status()
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use super::has_exited;

    // Requirement: only an exit counts as one. After an error, the program can still run and has
    // to be stopped.
    #[test]
    fn an_error_is_not_an_exit() {
        let error = has_exited(Err(io::ErrorKind::PermissionDenied.into())).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(!has_exited(Ok(None)).unwrap());
        assert!(has_exited(Ok(Some(std::process::ExitStatus::default()))).unwrap());
    }

    // Requirement: a program that somebody else has reaped has exited.
    #[cfg(unix)]
    #[test]
    fn a_reaped_program_has_exited() {
        let error = io::Error::from_raw_os_error(nix::libc::ECHILD);
        assert!(has_exited(Err(error)).unwrap());
    }
}
