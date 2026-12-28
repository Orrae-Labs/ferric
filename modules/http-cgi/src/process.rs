//! CGI processes that end when nobody waits for their response any more, or when their upload
//! breaks off.

use std::cell::{Cell, RefCell};
use std::ffi::OsStr;
use std::path::PathBuf;
use std::pin::Pin;
use std::process::{ExitStatus, Stdio};
use std::rc::Rc;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::AsyncWrite;
use tokio::sync::oneshot;
use zincio::process::{ChildStderr, ChildStdin, ChildStdout, Command};
use zincio::util::AsyncWrap;

use crate::output_timeout::Activity;

/// Time that a program has to exit after the request to do so.
#[cfg(unix)]
const TERMINATION_GRACE: Duration = Duration::from_secs(3);

/// How often to look whether a program that has to stop is gone.
const EXIT_CHECK_INTERVAL: Duration = Duration::from_millis(50);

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

/// How often the server gets to check whether the client is still there.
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
    ) -> Result<Self::Child, std::io::Error> {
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
        let program = Rc::new(Program {
            process: RefCell::new(command.spawn()?),
            is_stopping: Cell::new(false),
        });
        if let Some(finished) = self.finished.take() {
            let program = Rc::clone(&program);
            zincio::spawn_detached(async move {
                if finished.await.is_err() {
                    program.stop().await;
                }
            });
        }
        Ok(CgiChild { program })
    }
}

/// The process of a CGI program, which can be stopped from more than one place.
struct Program {
    process: RefCell<zincio::process::Child>,
    is_stopping: Cell<bool>,
}

impl Program {
    /// Stops the program and waits until it is gone.
    #[expect(
        clippy::future_not_send,
        reason = "zincio processes belong to one thread-per-core runtime and never move between threads"
    )]
    async fn stop(&self) {
        // Only the first caller sends signals, so that nothing interrupts a program that
        // cleans up.
        if !self.is_stopping.replace(true) && self.is_running() {
            #[cfg(unix)]
            {
                self.request_exit();
                tokio::select! {
                    () = self.wait() => return,
                    () = zincio::time::sleep(TERMINATION_GRACE) => {}
                }
            }
            if let Err(error) = self.process.borrow_mut().kill() {
                ferron_core::log_warn!("Cannot stop a CGI program: {error}");
                return;
            }
        }
        self.wait().await;
    }

    /// Whether the program still runs. Its process ID can't belong to another process then.
    fn is_running(&self) -> bool {
        matches!(self.process.borrow_mut().try_wait(), Ok(None))
    }

    /// Waits for the end of the program. `Child::wait` would keep others from using the process.
    #[expect(
        clippy::future_not_send,
        reason = "zincio timers belong to one thread-per-core runtime and never move between threads"
    )]
    async fn wait(&self) {
        while self.is_running() {
            zincio::time::sleep(EXIT_CHECK_INTERVAL).await;
        }
    }

    /// Sends `SIGTERM`, so that the program can clean up.
    #[cfg(unix)]
    fn request_exit(&self) {
        use nix::sys::signal::{Signal, kill};
        use nix::unistd::Pid;

        let Ok(id) = i32::try_from(self.process.borrow().id()) else {
            return;
        };
        if let Err(error) = kill(Pid::from_raw(id), Signal::SIGTERM) {
            ferron_core::log_warn!("Cannot ask a CGI program to exit: {error}");
        }
    }
}

/// The standard input of a CGI program.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct CgiStdin {
    pipe: AsyncWrap<ChildStdin>,
    program: Rc<Program>,
}

impl cegla_cgi::client::Stdin for CgiStdin {
    #[expect(
        clippy::future_not_send,
        reason = "zincio processes belong to one thread-per-core runtime and never move between threads"
    )]
    async fn stop_program(self) {
        self.program.stop().await;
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

/// A running CGI program.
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

    fn stdin(&mut self) -> Option<Self::Stdin> {
        let stdin = self.program.process.borrow_mut().stdin.take()?;
        Some(CgiStdin {
            pipe: AsyncWrap::new(stdin),
            program: Rc::clone(&self.program),
        })
    }

    fn stdout(&mut self) -> Option<Self::Stdout> {
        self.program
            .process
            .borrow_mut()
            .stdout
            .take()
            .map(AsyncWrap::new)
    }

    fn stderr(&mut self) -> Option<Self::Stderr> {
        self.program
            .process
            .borrow_mut()
            .stderr
            .take()
            .map(AsyncWrap::new)
    }

    fn try_status(&mut self) -> std::io::Result<Option<ExitStatus>> {
        self.program.process.borrow_mut().try_wait()
    }
}
