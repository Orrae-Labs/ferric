//! Signals for a CGI program together with the processes that it has started.

use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use ferric_core::shutdown::is_hurry_requested;
use nix::errno::Errno;
use nix::sys::signal::{Signal, killpg};
use nix::sys::wait::{WaitPidFlag, waitpid};
use nix::unistd::Pid;
use parking_lot::Mutex;

use crate::process::{EXIT_CHECK_INTERVAL, TERMINATION_GRACE};

/// The groups that the end of the server has to stop, with the number of their [`Supervised`].
///
/// Nobody waits for their response after that. It also closes their standard input, which they
/// would take for the end of an upload, so they have to stop before.
static SUPERVISED: LazyLock<Mutex<HashMap<ProcessGroup, usize>>> = LazyLock::new(|| {
    ferric_core::shutdown::before_exit(stop_supervised);
    Mutex::default()
});

/// The groups in [`SUPERVISED`] that were asked to exit. Another signal could interrupt a program
/// that cleans up.
static ASKED_TO_EXIT: LazyLock<Mutex<HashSet<ProcessGroup>>> = LazyLock::new(Mutex::default);

/// The process group of a CGI program, which has the process ID of the program as its ID.
///
/// The ID can belong to another group as soon as the program is reaped and no other process of
/// the group is left, so signals are only allowed before that.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ProcessGroup {
    id: Pid,
    /// Tells it from a later group with the same ID.
    serial: u64,
}

impl ProcessGroup {
    /// The group of a program that was started as the leader of one.
    pub(crate) fn of(program: &zincio::process::Child) -> Self {
        static NEXT_SERIAL: AtomicU64 = AtomicU64::new(0);
        Self {
            // `id` is the `pid_t` of the system, cast to `u32`.
            id: Pid::from_raw(program.id().cast_signed()),
            serial: NEXT_SERIAL.fetch_add(1, Ordering::Relaxed),
        }
    }

    /// Whether a process of the group is left. A process that was not reaped counts.
    pub(crate) fn exists(self) -> bool {
        killpg(self.id, None) != Err(Errno::ESRCH)
    }

    /// Asks the group to exit, unless somebody has done so.
    pub(crate) fn request_exit(self) {
        if ASKED_TO_EXIT.lock().insert(self) {
            self.signal(Signal::SIGTERM);
        }
    }

    pub(crate) fn kill(self) {
        self.signal(Signal::SIGKILL);
    }

    fn signal(self, signal: Signal) {
        match killpg(self.id, signal) {
            Ok(()) | Err(Errno::ESRCH) => {}
            Err(error) => {
                ferric_core::log_warn!("Cannot send {signal} to a CGI program: {error}");
            }
        }
    }

    /// Reaps the processes that have exited. Only for the end of the server, because nobody else
    /// gets their exit status after that.
    fn reap(self) {
        let children = Pid::from_raw(self.id.as_raw().saturating_neg());
        while waitpid(children, Some(WaitPidFlag::WNOHANG))
            .is_ok_and(|status| status.pid().is_some())
        {}
    }

    /// Leaves the group alone at the end of the server, because it has ended.
    pub(crate) fn forget(self) {
        SUPERVISED.lock().remove(&self);
        ASKED_TO_EXIT.lock().remove(&self);
    }
}

/// A reason why a group may not outlive the server. The end of the server stops the group unless
/// all of them are dropped before.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct Supervised(ProcessGroup);

impl Supervised {
    pub(crate) fn new(group: ProcessGroup) -> Self {
        *SUPERVISED.lock().entry(group).or_default() += 1;
        Self(group)
    }
}

impl Drop for Supervised {
    fn drop(&mut self) {
        let mut supervised = SUPERVISED.lock();
        // A group that has ended is not there any more.
        let is_last = supervised.get_mut(&self.0).is_some_and(|reasons| {
            *reasons -= 1;
            *reasons == 0
        });
        if is_last {
            supervised.remove(&self.0);
        }
        drop(supervised);
        if is_last {
            ASKED_TO_EXIT.lock().remove(&self.0);
        }
    }
}

/// Stops the programs whose response or upload is not complete, in the same way as when a client
/// disconnects. A stop that has to hurry gives them no time.
fn stop_supervised() {
    let start = Instant::now();
    loop {
        let mut supervised = SUPERVISED.lock();
        supervised.retain(|group, _| {
            group.request_exit();
            group.reap();
            group.exists()
        });
        if supervised.is_empty() {
            return;
        }
        if start.elapsed() >= TERMINATION_GRACE || is_hurry_requested() {
            for group in supervised.keys() {
                group.kill();
            }
            return;
        }
        drop(supervised);
        std::thread::sleep(EXIT_CHECK_INTERVAL);
    }
}
