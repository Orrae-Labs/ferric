//! The end of the server, once it was asked to stop.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result};
use ferric_core::config::{ServerConfiguration, ServerConfigurationValue};
use ferric_core::logging::{LogLevel, log_unless_full};
use ferric_core::runtime::Runtime;
use ferric_core::{log_info, log_warn, logging, shutdown};
use parking_lot::Mutex;

use crate::supervisor::Supervisor;

/// With what follows it, this fits into the 10 seconds after which Docker kills a container.
const DEFAULT_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

/// How long clients that are left at the end may take to be told so.
const ABORT_TIMEOUT: Duration = Duration::from_millis(500);

/// How long the threads of the runtime may take to end.
const RUNTIME_TIMEOUT: Duration = Duration::from_millis(500);

/// How long everything after the wait for the clients may take, with some reserve.
const END_LIMIT: Duration = Duration::from_secs(5);

/// How long the server has to end after a second request to stop, before the process exits anyway.
const FORCED_EXIT_DELAY: Duration = Duration::from_secs(2);

/// How often the watchdog looks whether its limit has changed.
const WATCH_INTERVAL: Duration = Duration::from_millis(100);

/// What the main thread does. Each stage has the `shutdown_timeout` of the configuration in use.
enum Stage {
    /// It serves clients, and maybe loads a configuration.
    Running(Duration),
    /// It is in [`stop`].
    Stopping(Duration),
}

static STAGE: Mutex<Stage> = Mutex::new(Stage::Running(DEFAULT_SHUTDOWN_TIMEOUT));

/// Uses the `shutdown_timeout` of a configuration that is now in use.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn use_timeout_of(config: &ServerConfiguration) {
    let timeout = config
        .global_config
        .get_value("shutdown_timeout")
        .and_then(ServerConfigurationValue::as_duration)
        .unwrap_or(DEFAULT_SHUTDOWN_TIMEOUT);
    *STAGE.lock() = Stage::Running(timeout);
}

/// The time from the request to stop to the point where the main thread is stuck.
fn watchdog_limit() -> Duration {
    match *STAGE.lock() {
        // The load of a configuration can be stuck. The clients get their time meanwhile, and the
        // load gets some.
        Stage::Running(timeout) => shutdown::drain_time(timeout.max(DEFAULT_SHUTDOWN_TIMEOUT)),
        Stage::Stopping(timeout) => shutdown::drain_time(timeout).saturating_add(END_LIMIT),
    }
}

/// Watches the stop of the server from now on. Tells `supervisor` about it at once. If the main
/// thread is stuck, or too slow after a second request to stop, this does what must not be left
/// out, calls `before_exit` and exits with 1.
///
/// # Errors
///
/// Returns an error if there can be no thread for this.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
#[expect(
    clippy::exit,
    reason = "a server that is stuck cannot return from `main`, and nothing is left to do for it"
)]
pub(crate) fn start_watchdog(
    supervisor: Arc<dyn Supervisor>,
    before_exit: impl FnOnce() + Send + 'static,
) -> Result<()> {
    let failure = "Failed to start the thread that watches the stop";
    // Not the runtime of the server, which can be stuck as well.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .context(failure)?;
    std::thread::Builder::new()
        .name("Stop watchdog".to_owned())
        .spawn(move || {
            runtime.block_on(async {
                shutdown::shutdown_requested().await;
                announce_stop(&*supervisor);
                tokio::select! {
                    () = watchdog_limit_reached() => {}
                    () = async {
                        shutdown::hurry_requested().await;
                        tokio::time::sleep(FORCED_EXIT_DELAY).await;
                    } => {}
                }
            });
            log_unless_full(
                LogLevel::Error,
                "The server does not end by itself, so the process exits",
            );
            let _is_finished = runtime.block_on(abort_clients());
            shutdown::run_exit_hooks();
            before_exit();
            logging::flush();
            std::process::exit(1);
        })
        .context(failure)?;
    Ok(())
}

/// Breaks off what is left for clients. Returns whether all of it ended in time.
async fn abort_clients() -> bool {
    shutdown::abort_client_work();
    tokio::time::timeout(ABORT_TIMEOUT, shutdown::client_work_finished())
        .await
        .is_ok()
}

/// Tells `supervisor` about the stop, unless [`stop`] does.
fn announce_stop(supervisor: &dyn Supervisor) {
    let stage = STAGE.lock();
    match *stage {
        Stage::Running(timeout) => {
            supervisor.stopping(shutdown::drain_time(timeout).saturating_add(END_LIMIT));
        }
        Stage::Stopping(_) => {}
    }
    drop(stage);
}

async fn watchdog_limit_reached() {
    while shutdown::time_since_request() < watchdog_limit() {
        tokio::time::sleep(WATCH_INTERVAL).await;
    }
}

/// Why the wait for the clients is over.
enum DrainEnd {
    Finished,
    TimedOut,
    Hurried,
}

/// Lets the clients finish until the `shutdown_timeout` after the request to stop is over, breaks
/// off what is left, runs the exit hooks and ends the threads of `runtime`. A second request to
/// stop skips the waiting.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn stop(runtime: Runtime, supervisor: &dyn Supervisor) {
    let mut stage = STAGE.lock();
    let (Stage::Running(timeout) | Stage::Stopping(timeout)) = *stage;
    *stage = Stage::Stopping(timeout);
    let timeout = shutdown::drain_time(timeout);
    // Under the lock, so that this is the last message.
    supervisor.stopping(timeout.saturating_add(END_LIMIT));
    drop(stage);
    log_info!("Shutting down the server...");
    let time_left = timeout.saturating_sub(shutdown::time_since_request());
    let drain_end = runtime.block_on(async move {
        tokio::select! {
            biased;
            () = shutdown::client_work_finished() => DrainEnd::Finished,
            () = shutdown::hurry_requested() => DrainEnd::Hurried,
            () = tokio::time::sleep(time_left) => DrainEnd::TimedOut,
        }
    });
    match drain_end {
        DrainEnd::Finished => {}
        DrainEnd::TimedOut => log_warn!(
            "Aborting the connections that are still open after {} seconds",
            timeout.as_secs_f64()
        ),
        DrainEnd::Hurried => {
            log_warn!("Aborting the open connections, because of another request to stop");
        }
    }
    if !runtime.block_on(abort_clients()) {
        log_warn!("Some connections did not end in time");
    }
    shutdown::run_exit_hooks();
    runtime.shutdown(RUNTIME_TIMEOUT);
}
