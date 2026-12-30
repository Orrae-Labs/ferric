//! The Unix signals that stop the server, reload its configuration and reopen its log files.

use std::sync::Arc;

use anyhow::{Context as _, Result};
use ferric_core::logging::{LogLevel, log_unless_full};
use ferric_core::shutdown::{StopTime, request_reload, request_shutdown};
use nix::sys::signal::{SigSet, Signal};
use signal_hook::consts::signal::{SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGUSR1};
use signal_hook::iterator::Signals;

use crate::daemon::PidFile;
use crate::stop::start_watchdog;
use crate::supervisor::Supervisor;

const HANDLED_SIGNALS: [Signal; 5] = [
    Signal::SIGTERM,
    Signal::SIGINT,
    Signal::SIGQUIT,
    Signal::SIGHUP,
    Signal::SIGUSR1,
];

/// The signals that arrive from now on. None is lost before [`listen`](Self::listen).
#[must_use]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ReceivedSignals {
    signals: Signals,
}

impl ReceivedSignals {
    /// Takes the signals over from the system, also those that the parent process has blocked.
    /// This has to come before the first thread, because threads inherit what is blocked.
    ///
    /// # Errors
    ///
    /// Returns an error if the system refuses this.
    pub(crate) fn begin() -> Result<Self> {
        let signals = Signals::new(HANDLED_SIGNALS.map(|signal| signal as i32))
            .context("Failed to set up the signal handlers")?;
        HANDLED_SIGNALS
            .into_iter()
            .collect::<SigSet>()
            .thread_unblock()
            .context("Failed to unblock signals")?;
        Ok(Self { signals })
    }

    /// Acts on the signals on a thread of its own. Tells `supervisor` about a stop. If the process
    /// has to exit although the server does not end, this removes `pid_file`.
    ///
    /// # Errors
    ///
    /// Returns an error if the threads for this cannot start.
    pub(crate) fn listen(
        mut self,
        supervisor: Arc<dyn Supervisor>,
        pid_file: Option<Arc<PidFile>>,
    ) -> Result<()> {
        start_watchdog(supervisor, move || {
            if let Some(pid_file) = pid_file {
                pid_file.remove();
            }
        })?;
        std::thread::Builder::new()
            .name("Signals".to_owned())
            .spawn(move || {
                for signal in self.signals.forever() {
                    act_on(signal);
                }
            })
            .context("Failed to start the thread for signals")?;
        Ok(())
    }
}

/// Nothing in here may block. Otherwise no further signal would have an effect.
fn act_on(signal: i32) {
    let name = Signal::try_from(signal).map_or("an unknown signal", Signal::as_str);
    match signal {
        SIGTERM | SIGINT | SIGQUIT => {
            request_shutdown(StopTime::Configured);
            log_unless_full(LogLevel::Info, &format!("Received {name}, stopping"));
        }
        SIGHUP => {
            request_reload();
            log_unless_full(
                LogLevel::Info,
                &format!("Received {name}, reloading the configuration"),
            );
        }
        SIGUSR1 => {
            ferric_core::log_files::request_reopen();
            log_unless_full(
                LogLevel::Info,
                &format!("Received {name}, reopening the log files"),
            );
        }
        _ => {}
    }
}
