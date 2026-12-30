//! Batching pipelines: buffered, batched export of OTLP signals.
//!
//! Each pipeline owns a bounded buffer of finished items and a background
//! task that flushes the buffer on batch size or interval and drains it on
//! shutdown. Signals are wired in one pipeline per step (traces first, logs
//! second).

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) mod logs;
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) mod metrics;
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) mod traces;

use std::future::Future;
use std::time::Duration;

use ferric_observability::log_output::FailureLog;
use tokio::task::JoinHandle;

use crate::transport::client::ExportResult;

/// Default number of finished items that trigger an export.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) const DEFAULT_BATCH_SIZE: usize = 512;
/// Default upper bound on buffered finished items. New items are dropped
/// when the buffer is full (mirrors the SDK batch processor default queue).
const DEFAULT_QUEUE_CAPACITY: usize = 2048;
/// Default interval at which a partially full buffer is flushed.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) const DEFAULT_FLUSH_INTERVAL: Duration = Duration::from_secs(5);
/// Default upper bound on one export round (including transport retries).
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) const DEFAULT_EXPORT_TIMEOUT: Duration = Duration::from_secs(30);
/// Default interval at which the metric reader collects and exports all
/// series (parity with the SDK `PeriodicReader`).
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) const DEFAULT_READ_INTERVAL: Duration = Duration::from_secs(30);

/// Batching parameters for the exporters.
#[derive(Debug, Clone, Copy)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct BatchConfig {
    /// Number of finished items that trigger a flush.
    pub batch_size: usize,
    /// Upper bound on buffered finished items.
    pub queue_capacity: usize,
    /// Interval at which a partially full buffer is flushed.
    pub interval: Duration,
    /// Upper bound on one export round (including transport retries).
    pub export_timeout: Duration,
}

impl Default for BatchConfig {
    #[inline]
    fn default() -> Self {
        Self {
            batch_size: DEFAULT_BATCH_SIZE,
            queue_capacity: DEFAULT_QUEUE_CAPACITY,
            interval: DEFAULT_FLUSH_INTERVAL,
            export_timeout: DEFAULT_EXPORT_TIMEOUT,
        }
    }
}

/// Runs the exports of one pipeline, and logs why one failed.
struct ExportRunner {
    /// What a failed export means for the data, with the name of the signal.
    consequence: &'static str,
    /// The upper bound on one export, including transport retries.
    timeout: Duration,
    failures: FailureLog,
}

impl ExportRunner {
    fn new(consequence: &'static str, timeout: Duration) -> Self {
        Self {
            consequence,
            timeout,
            failures: FailureLog::new(),
        }
    }

    /// Returns whether the receiver accepted the data.
    async fn run(&mut self, export: impl Future<Output = ExportResult>) -> bool {
        let Some(failure) = self.failure(export).await else {
            return true;
        };
        self.failures.report(&failure);
        false
    }

    async fn failure(&self, export: impl Future<Output = ExportResult>) -> Option<String> {
        let consequence = self.consequence;
        match tokio::time::timeout(self.timeout, export).await {
            Ok(ExportResult::Success | ExportResult::PartialSuccess { .. }) => None,
            Ok(ExportResult::Failure(failure)) => Some(format!(
                "OTLP export failed, {consequence}: {}",
                failure.reason()
            )),
            Err(_) => Some(format!(
                "OTLP export failed, {consequence}: no attempt succeeded within {:?}",
                self.timeout
            )),
        }
    }
}

/// Waits until the task of a pipeline has exported what was left.
async fn wait_for_task(task: JoinHandle<()>) {
    if let Err(error) = task.await {
        ferric_core::log_error!("An OTLP exporter ended early, so data is lost: {error}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::client::{ExportFailure, FailureReason, TransportFailure};

    // Requirement: the log says why an export failed and what happens to the data.
    #[tokio::test(start_paused = true)]
    async fn a_failed_export_has_a_reason() {
        let runner = ExportRunner::new("so logs are lost", Duration::from_secs(30));
        let reason = FailureReason::Transport(TransportFailure::Request {
            detail: "connection refused".to_owned(),
        });
        let failed = ExportResult::Failure(ExportFailure::Retryable {
            retry_after: None,
            reason,
        });
        assert_eq!(
            runner.failure(std::future::ready(failed)).await.as_deref(),
            Some("OTLP export failed, so logs are lost: the request failed: connection refused")
        );
        assert_eq!(
            runner.failure(std::future::pending()).await.as_deref(),
            Some("OTLP export failed, so logs are lost: no attempt succeeded within 30s")
        );
        let partial = ExportResult::PartialSuccess {
            rejected: 1,
            message: String::new(),
        };
        for accepted in [ExportResult::Success, partial] {
            assert_eq!(runner.failure(std::future::ready(accepted)).await, None);
        }
    }
}
