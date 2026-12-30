//! The Unix signals that stop the server, reload its configuration and reopen its log files.

use std::sync::Arc;

use anyhow::{Context as _, Result};
use ferric_core::log_info;
use ferric_core::shutdown::{StopTime, request_reload};
use nix::sys::signal::{SigSet, Signal};
use signal_hook::consts::signal::{SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGUSR1};
use signal_hook::iterator::Signals;

use crate::daemon::PidFile;
use crate::stop::stop_or_exit;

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

    /// Acts on the signals on a thread of its own. If the process has to exit although the server
    /// does not end, this removes `pid_file`.
    ///
    /// # Errors
    ///
    /// Returns an error if there can be no such thread.
    pub(crate) fn listen(mut self, pid_file: Option<Arc<PidFile>>) -> Result<()> {
        std::thread::Builder::new()
            .name("Signals".to_owned())
            .spawn(move || {
                for signal in self.signals.forever() {
                    act_on(signal, pid_file.as_deref());
                }
            })
            .context("Failed to start the thread for signals")?;
        Ok(())
    }
}

fn act_on(signal: i32, pid_file: Option<&PidFile>) {
    let name = Signal::try_from(signal).map_or("an unknown signal", Signal::as_str);
    match signal {
        SIGTERM | SIGINT | SIGQUIT => stop_or_exit(name, StopTime::Configured, || {
            if let Some(pid_file) = pid_file {
                pid_file.remove();
            }
        }),
        SIGHUP => {
            request_reload();
            log_info!("Received {name}, reloading the configuration");
        }
        SIGUSR1 => {
            ferric_core::log_files::request_reopen();
            log_info!("Received {name}, reopening the log files");
        }
        _ => {}
    }
}
