//! Signals for a CGI program together with the processes that it has started.

use std::collections::HashSet;
use std::sync::LazyLock;
use std::time::Instant;

use nix::errno::Errno;
use nix::sys::signal::{Signal, killpg};
use nix::sys::wait::{WaitPidFlag, waitpid};
use nix::unistd::Pid;
use parking_lot::Mutex;

use crate::process::{EXIT_CHECK_INTERVAL, TERMINATION_GRACE};

/// The groups whose programs still get an upload.
///
/// The end of the server closes their standard input, and they would take that for the end of
/// the upload. They have to stop before that.
static UPLOADS: LazyLock<Mutex<HashSet<ProcessGroup>>> = LazyLock::new(|| {
    ferron_core::shutdown::before_exit(stop_uploads);
    Mutex::default()
});

/// The process group of a CGI program, which has the process ID of the program as its ID.
///
/// The ID can belong to another group as soon as the program is reaped and no other process of
/// the group is left, so signals are only allowed before that.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ProcessGroup(Pid);

impl ProcessGroup {
    /// The group of a program that was started as the leader of one.
    ///
    /// # Errors
    ///
    /// Returns an error when the process ID is not valid.
    pub(crate) fn of(program: &zincio::process::Child) -> std::io::Result<Self> {
        let id = i32::try_from(program.id()).map_err(std::io::Error::other)?;
        Ok(Self(Pid::from_raw(id)))
    }

    /// Whether a process of the group is left. A process that was not reaped counts.
    pub(crate) fn exists(self) -> bool {
        killpg(self.0, None) != Err(Errno::ESRCH)
    }

    /// Asks the processes to exit, so that they can clean up.
    pub(crate) fn request_exit(self) {
        self.signal(Signal::SIGTERM);
    }

    /// Ends the processes at once.
    pub(crate) fn kill(self) {
        self.signal(Signal::SIGKILL);
    }

    fn signal(self, signal: Signal) {
        match killpg(self.0, signal) {
            Ok(()) | Err(Errno::ESRCH) => {}
            Err(error) => {
                ferron_core::log_warn!("Cannot send {signal} to a CGI program: {error}");
            }
        }
    }

    /// Reaps the processes that have exited. Only for the end of the server, because nobody else
    /// gets their exit status after that.
    fn reap(self) {
        let children = Pid::from_raw(self.0.as_raw().saturating_neg());
        while waitpid(children, Some(WaitPidFlag::WNOHANG))
            .is_ok_and(|status| status.pid().is_some())
        {}
    }

    /// Leaves the group alone at the end of the server, because it has ended.
    pub(crate) fn forget(self) {
        UPLOADS.lock().remove(&self);
    }
}

/// An upload to the program of a group. The end of the server stops the group until this is
/// dropped.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct Upload(ProcessGroup);

impl Upload {
    pub(crate) fn new(group: ProcessGroup) -> Self {
        UPLOADS.lock().insert(group);
        Self(group)
    }
}

impl Drop for Upload {
    fn drop(&mut self) {
        self.0.forget();
    }
}

/// Stops the programs that still get an upload, in the same way as when a client disconnects.
fn stop_uploads() {
    let start = Instant::now();
    let mut asked = HashSet::new();
    loop {
        let mut uploads = UPLOADS.lock();
        uploads.retain(|group| {
            if asked.insert(*group) {
                group.request_exit();
            }
            group.reap();
            group.exists()
        });
        if uploads.is_empty() {
            return;
        }
        if start.elapsed() >= TERMINATION_GRACE {
            for group in uploads.iter() {
                group.kill();
            }
            return;
        }
        drop(uploads);
        std::thread::sleep(EXIT_CHECK_INTERVAL);
    }
}
