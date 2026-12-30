//! The end of the server, once it was asked to stop.

use std::time::Duration;

use ferric_core::config::{ServerConfiguration, ServerConfigurationValue};
use ferric_core::runtime::Runtime;
use ferric_core::shutdown;
use ferric_core::{log_info, log_warn};

/// With what follows it, this fits into the 10 seconds after which Docker kills a container.
const DEFAULT_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

/// How long clients that are left at the end may take to be told so.
const ABORT_TIMEOUT: Duration = Duration::from_millis(500);

/// How long the threads of the runtime may take to end.
const RUNTIME_TIMEOUT: Duration = Duration::from_millis(500);

/// How long a stop waits for clients that are being served.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn shutdown_timeout(config: &ServerConfiguration) -> Duration {
    config
        .global_config
        .get_value("shutdown_timeout")
        .and_then(ServerConfigurationValue::as_duration)
        .unwrap_or(DEFAULT_SHUTDOWN_TIMEOUT)
}

/// Why the wait for the clients is over.
enum DrainEnd {
    Finished,
    TimedOut,
    Hurried,
}

/// Lets the clients finish for at most `timeout`, breaks off what is left, runs the exit hooks
/// and ends the threads of `runtime`. A second request to stop skips the waiting.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn stop(runtime: Runtime, timeout: Duration) {
    log_info!("Shutting down the server...");
    let timeout = shutdown::drain_time(timeout);
    let drain_end = runtime.block_on(async move {
        tokio::select! {
            biased;
            () = shutdown::client_work_finished() => DrainEnd::Finished,
            () = shutdown::hurry_requested() => DrainEnd::Hurried,
            () = tokio::time::sleep(timeout) => DrainEnd::TimedOut,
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
    shutdown::abort_client_work();
    let is_aborted = runtime.block_on(async {
        tokio::time::timeout(ABORT_TIMEOUT, shutdown::client_work_finished())
            .await
            .is_ok()
    });
    if !is_aborted {
        log_warn!("Some connections did not end in time");
    }
    shutdown::run_exit_hooks();
    runtime.shutdown(RUNTIME_TIMEOUT);
}
