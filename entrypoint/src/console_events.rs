//! The events of a Windows console that stop the server.

use std::time::Duration;

use anyhow::{Context as _, Result};
use ferric_core::shutdown::StopTime;
use tokio::signal::windows::{
    CtrlBreak, CtrlC, CtrlClose, CtrlLogoff, CtrlShutdown, ctrl_break, ctrl_c, ctrl_close,
    ctrl_logoff, ctrl_shutdown,
};

use crate::stop::stop_or_exit;

/// Windows ends the process 5 seconds after the console closes, or after the user or the system
/// logs off. The rest of the stop needs the most of that.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) const STOP_TIME_BEFORE_KILL: StopTime = StopTime::AtMost(Duration::from_secs(1));

/// The events from now on. None is lost before [`listen`](Self::listen).
#[must_use]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ConsoleEvents {
    runtime: tokio::runtime::Runtime,
    ctrl_c: CtrlC,
    ctrl_break: CtrlBreak,
    close: CtrlClose,
    logoff: CtrlLogoff,
    shutdown: CtrlShutdown,
}

impl ConsoleEvents {
    /// # Errors
    ///
    /// Returns an error if the system refuses the handlers.
    pub(crate) fn begin() -> Result<Self> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .context("Failed to start the runtime for console events")?;
        let failure = "Failed to set up the handlers for console events";
        Ok(Self {
            runtime,
            ctrl_c: ctrl_c().context(failure)?,
            ctrl_break: ctrl_break().context(failure)?,
            close: ctrl_close().context(failure)?,
            logoff: ctrl_logoff().context(failure)?,
            shutdown: ctrl_shutdown().context(failure)?,
        })
    }

    /// Acts on the events on a thread of its own.
    ///
    /// # Errors
    ///
    /// Returns an error if there can be no such thread.
    pub(crate) fn listen(self) -> Result<()> {
        std::thread::Builder::new()
            .name("Console events".to_owned())
            .spawn(move || self.act())
            .context("Failed to start the thread for console events")?;
        Ok(())
    }

    fn act(mut self) {
        loop {
            let (cause, time) = self.runtime.block_on(async {
                tokio::select! {
                    _ = self.ctrl_c.recv() => ("Ctrl+C", StopTime::Configured),
                    _ = self.ctrl_break.recv() => ("Ctrl+Break", StopTime::Configured),
                    _ = self.close.recv() => ("the end of the console", STOP_TIME_BEFORE_KILL),
                    _ = self.logoff.recv() => ("the logoff of the user", STOP_TIME_BEFORE_KILL),
                    _ = self.shutdown.recv() => {
                        ("the shutdown of the system", STOP_TIME_BEFORE_KILL)
                    }
                }
            });
            stop_or_exit(cause, time, || {});
        }
    }
}
