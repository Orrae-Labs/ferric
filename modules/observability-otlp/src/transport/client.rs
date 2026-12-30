use std::error::Error;
use std::fmt;
use std::sync::Once;
use std::time::Duration;

use ferric_core::cast::{f64_to_u64_saturating, u64_to_f64};

use crate::config::{OtlpBackendConfig, Protocol, SignalConfig};
use crate::proto::opentelemetry::proto::collector::{
    logs::v1::{ExportLogsServiceRequest, ExportLogsServiceResponse},
    metrics::v1::{ExportMetricsServiceRequest, ExportMetricsServiceResponse},
    trace::v1::{ExportTraceServiceRequest, ExportTraceServiceResponse},
};

use super::grpc::GrpcSignal;
use super::http::{HttpEncoding, HttpSignal};
use super::signal::{LogsSignal, MetricsSignal, Signal, TracesSignal};

/// Default cap on the exponential backoff delay between retries.
const DEFAULT_MAX_BACKOFF: Duration = Duration::from_secs(5);
/// Max size of a request body sent to the OTLP receiver (spec recommendation),
/// before compression. A larger request is discarded.
pub(super) const MAX_REQUEST_SIZE: usize = 64 * 1024 * 1024;
/// Max size of a response body accepted from the OTLP receiver (spec
/// recommendation). Responses larger than this are discarded.
pub(super) const MAX_RESPONSE_SIZE: usize = 4 * 1024 * 1024;

/// Compression applied to OTLP request bodies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RequestCompression {
    Identity,
    Gzip,
}

/// Outcome of an OTLP export after all retries.
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum ExportResult {
    /// The receiver accepted the whole request.
    Success,
    /// The receiver rejected some items, or accepted all and sent a warning.
    /// Per the OTLP specification, partial success is never retried.
    PartialSuccess { rejected: u64, message: String },
    /// The request failed (the export loop already exhausted its retries).
    Failure(ExportFailure),
}

/// A failed OTLP export, split by whether a later attempt may succeed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum ExportFailure {
    /// A later attempt cannot succeed; the export is not retried.
    Permanent(FailureReason),
    /// A later attempt may succeed. `retry_after` is a server-provided retry
    /// hint (`Retry-After` for HTTP, `RetryInfo.retry_delay` for gRPC).
    Retryable {
        retry_after: Option<Duration>,
        reason: FailureReason,
    },
}

impl ExportFailure {
    pub(crate) const fn reason(&self) -> &FailureReason {
        match self {
            Self::Permanent(reason) | Self::Retryable { reason, .. } => reason,
        }
    }
}

/// Why an OTLP export failed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum FailureReason {
    /// No transport is configured for the signal.
    NotConfigured { signal: &'static str },
    /// The encoded request exceeds `MAX_REQUEST_SIZE`, so it was not sent.
    RequestTooLarge,
    /// The request could not be encoded.
    Encode { detail: String },
    /// No response arrived, or its body could not be read.
    Transport(TransportFailure),
    /// The TLS client does not trust the certificate of the receiver.
    CertificateRefused { detail: String },
    /// The response body exceeded `MAX_RESPONSE_SIZE`.
    ResponseTooLarge,
    /// The receiver answered with an HTTP status other than 200.
    HttpStatus {
        status: http::StatusCode,
        body_excerpt: String,
    },
    /// The HTTP 200 response body could not be decoded.
    ResponseDecode { detail: String },
    /// The receiver answered with a gRPC error status.
    Grpc { code: tonic::Code, message: String },
    /// The export ended before an attempt succeeded.
    OutOfTime {
        limit: Duration,
        /// Why the last attempt that ended has failed.
        last: Option<Box<Self>>,
    },
}

impl fmt::Display for FailureReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotConfigured { signal } => write!(f, "there is no endpoint for {signal}"),
            Self::RequestTooLarge => write!(
                f,
                "the batch has more than {} MiB; a lower `export_batch_size` makes batches smaller",
                MAX_REQUEST_SIZE / 1024 / 1024
            ),
            Self::Encode { detail } => write!(f, "the request could not be encoded: {detail}"),
            Self::Transport(failure) => failure.fmt(f),
            Self::CertificateRefused { detail } => {
                write!(f, "the certificate of the receiver was refused: {detail}")
            }
            Self::ResponseTooLarge => write!(
                f,
                "the response has more than {} MiB",
                MAX_RESPONSE_SIZE / 1024 / 1024
            ),
            Self::HttpStatus {
                status,
                body_excerpt,
            } => {
                write!(f, "the receiver answered with the status {status}")?;
                if body_excerpt.is_empty() {
                    Ok(())
                } else {
                    write!(f, ": {body_excerpt:?}")
                }
            }
            Self::OutOfTime { limit, last } => {
                write!(f, "no attempt succeeded within {limit:?}")?;
                last.as_ref()
                    .map_or(Ok(()), |reason| write!(f, ", the last failure: {reason}"))
            }
            Self::ResponseDecode { detail } => {
                write!(f, "the response could not be decoded: {detail}")
            }
            Self::Grpc { code, message } => {
                write!(f, "the call ended with the gRPC status {code:?}")?;
                if message.is_empty() {
                    Ok(())
                } else {
                    write!(f, ": {message:?}")
                }
            }
        }
    }
}

/// Why no usable response arrived.
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum TransportFailure {
    /// No response arrived within the client timeout.
    Timeout,
    /// The request failed before a response arrived (connect, TLS, protocol).
    Request { detail: String },
    /// The response body could not be read.
    ResponseBody { detail: String },
}

impl fmt::Display for TransportFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Timeout => f.write_str("the receiver did not answer in time"),
            Self::Request { detail } => write!(f, "the request failed: {detail}"),
            Self::ResponseBody { detail } => write!(f, "the response could not be read: {detail}"),
        }
    }
}

/// Classification of a successful OTLP export response, shared by the HTTP
/// and gRPC transports.
pub(super) trait ExportResponse {
    fn into_export_result(self) -> ExportResult;
}

/// A `partial_success` with a positive rejected count is a partial success.
/// A zero count means the whole request was accepted, and a message is then a
/// warning. A negative count is invalid and counts as nothing rejected.
#[inline]
fn partial_success_result(rejected: i64, message: String) -> ExportResult {
    let rejected = u64::try_from(rejected).unwrap_or(0);
    if rejected == 0 && message.is_empty() {
        ExportResult::Success
    } else {
        ExportResult::PartialSuccess { rejected, message }
    }
}

impl ExportResponse for ExportLogsServiceResponse {
    #[inline]
    fn into_export_result(self) -> ExportResult {
        self.partial_success
            .map_or(ExportResult::Success, |partial| {
                partial_success_result(partial.rejected_log_records, partial.error_message)
            })
    }
}

impl ExportResponse for ExportMetricsServiceResponse {
    #[inline]
    fn into_export_result(self) -> ExportResult {
        self.partial_success
            .map_or(ExportResult::Success, |partial| {
                partial_success_result(partial.rejected_data_points, partial.error_message)
            })
    }
}

impl ExportResponse for ExportTraceServiceResponse {
    #[inline]
    fn into_export_result(self) -> ExportResult {
        self.partial_success
            .map_or(ExportResult::Success, |partial| {
                partial_success_result(partial.rejected_spans, partial.error_message)
            })
    }
}

/// Retry/backoff parameters for OTLP exports (see the OTLP specification,
/// "Retry" section).
#[derive(Debug, Clone)]
pub(super) struct RetryConfig {
    /// Most time for one export, with all attempts and the waits between them.
    pub export_timeout: Duration,
    /// Total number of attempts, including the first one.
    pub max_attempts: u32,
    /// Backoff delay before the first retry.
    pub initial_backoff: Duration,
    /// Upper bound for the exponential backoff delay.
    pub max_backoff: Duration,
}

impl Default for RetryConfig {
    #[inline]
    fn default() -> Self {
        Self {
            export_timeout: Duration::from_secs(30),
            max_attempts: 3,
            initial_backoff: Duration::from_secs(1),
            max_backoff: DEFAULT_MAX_BACKOFF,
        }
    }
}

/// Run a single export attempt up to `max_attempts` times, and no longer than
/// `export_timeout`.
///
/// Attempts are spaced according to the backoff policy. `attempt` returns the outcome of
/// one try; a server-provided retry hint (`Retry-After` for HTTP,
/// `RetryInfo.retry_delay` for gRPC) overrides the exponential backoff for
/// that attempt, however long it is, because an attempt before the hint has
/// passed would add to the overload.
#[inline]
pub(super) async fn retry_with_backoff<F, Fut>(config: &RetryConfig, attempt: F) -> ExportResult
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = ExportResult>,
{
    let mut last_failure = None;
    let attempts = attempts(config, attempt, &mut last_failure);
    if let Ok(result) = tokio::time::timeout(config.export_timeout, attempts).await {
        return result;
    }
    ExportResult::Failure(ExportFailure::Permanent(FailureReason::OutOfTime {
        limit: config.export_timeout,
        last: last_failure.map(Box::new),
    }))
}

/// The attempts of [`retry_with_backoff`] without a limit for their time. Stores
/// why the last one failed before it waits for the next.
async fn attempts<F, Fut>(
    config: &RetryConfig,
    mut attempt: F,
    last_failure: &mut Option<FailureReason>,
) -> ExportResult
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = ExportResult>,
{
    let mut backoff = config.initial_backoff;
    let mut attempt_number = 0;
    loop {
        attempt_number += 1;
        match attempt().await {
            ExportResult::Failure(ExportFailure::Retryable {
                retry_after,
                reason,
            }) if attempt_number < config.max_attempts => {
                *last_failure = Some(reason);
                let delay =
                    retry_after.unwrap_or_else(|| jittered(backoff).min(config.max_backoff));
                tokio::time::sleep(delay).await;
                backoff = (backoff * 2).min(config.max_backoff);
            }
            result @ (ExportResult::Success
            | ExportResult::PartialSuccess { .. }
            | ExportResult::Failure(_)) => return result,
        }
    }
}

/// Add a pseudo-random factor in the [0.5, 1.5) range to the base delay, to
/// avoid thundering-herd retries from many clients at once.
#[inline]
fn jittered(base: Duration) -> Duration {
    let nanos = u64::try_from(base.as_nanos()).unwrap_or(u64::MAX);
    if nanos == 0 {
        return base;
    }
    let seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(nanos, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX));
    let mut x = seed ^ nanos.rotate_left(17);
    // xorshift64 pass
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    let factor = 0.5 + u64_to_f64(x % 1000) / 1000.0;
    Duration::from_nanos(f64_to_u64_saturating(u64_to_f64(nanos) * factor))
}

/// One transport instance for all three configured OTLP signals. Each signal
/// selects its own protocol (`grpc`, `http/protobuf`, or `http/json`), so the
/// three signals may use different transports.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct OtlpTransport {
    logs: Option<SignalTransport<LogsSignal>>,
    metrics: Option<SignalTransport<MetricsSignal>>,
    traces: Option<SignalTransport<TracesSignal>>,
    retry: RetryConfig,
    /// Whether a message of the receiver is in the log. Only the first one is,
    /// because a log record can lead to an export that has the next one.
    receiver_warning: Once,
}

enum SignalTransport<S: Signal> {
    Grpc(GrpcSignal<S>),
    Http(Box<HttpSignal<S>>),
}

impl OtlpTransport {
    /// Build transports for every configured signal from the OTLP backend
    /// configuration.
    ///
    /// # Errors
    ///
    /// Returns an error when a gRPC channel or HTTP client cannot be built (for
    /// example with an invalid authorization header or TLS setup).
    #[inline]
    pub(crate) fn from_config(
        config: &OtlpBackendConfig,
    ) -> Result<Self, Box<dyn Error + Send + Sync>> {
        let retry = RetryConfig::default();
        Ok(Self {
            logs: build_signal(
                config.logs.as_ref(),
                config.no_verify,
                config.authorization.as_deref(),
            )?,
            metrics: build_signal(
                config.metrics.as_ref(),
                config.no_verify,
                config.authorization.as_deref(),
            )?,
            traces: build_signal(
                config.traces.as_ref(),
                config.no_verify,
                config.authorization.as_deref(),
            )?,
            retry,
            receiver_warning: Once::new(),
        })
    }

    #[inline]
    pub(crate) async fn export_logs(&self, request: &ExportLogsServiceRequest) -> ExportResult {
        self.export(self.logs.as_ref(), request).await
    }

    #[inline]
    pub(crate) async fn export_metrics(
        &self,
        request: &ExportMetricsServiceRequest,
    ) -> ExportResult {
        self.export(self.metrics.as_ref(), request).await
    }

    #[inline]
    pub(crate) async fn export_traces(&self, request: &ExportTraceServiceRequest) -> ExportResult {
        self.export(self.traces.as_ref(), request).await
    }

    async fn export<S: Signal>(
        &self,
        transport: Option<&SignalTransport<S>>,
        request: &S::Request,
    ) -> ExportResult {
        let result = export_signal(transport, request, &self.retry).await;
        if let ExportResult::PartialSuccess { rejected, message } = &result {
            self.receiver_warning.call_once(|| {
                let excerpt: String = message.chars().take(200).collect();
                ferric_core::log_warn!(
                    "The OTLP receiver did not accept all {} (`otlp` observability backend). \
                     Rejected items: {rejected}. Message: {excerpt:?}",
                    S::NAME
                );
            });
        }
        result
    }
}

#[inline]
async fn export_signal<S: Signal>(
    transport: Option<&SignalTransport<S>>,
    request: &S::Request,
    retry: &RetryConfig,
) -> ExportResult {
    match transport {
        Some(SignalTransport::Grpc(t)) => t.export(request, retry).await,
        Some(SignalTransport::Http(t)) => t.export(request, retry).await,
        None => ExportResult::Failure(ExportFailure::Permanent(FailureReason::NotConfigured {
            signal: S::NAME,
        })),
    }
}

#[inline]
fn build_signal<S: Signal>(
    sig: Option<&SignalConfig>,
    no_verify: bool,
    fallback_authorization: Option<&str>,
) -> Result<Option<SignalTransport<S>>, Box<dyn Error + Send + Sync>> {
    let Some(sig) = sig else {
        return Ok(None);
    };
    let authorization = sig.authorization.as_deref().or(fallback_authorization);
    let compression = if sig.gzip {
        RequestCompression::Gzip
    } else {
        RequestCompression::Identity
    };
    let transport = match sig.protocol {
        Protocol::Grpc => SignalTransport::Grpc(GrpcSignal::new(
            sig.endpoint.clone(),
            no_verify,
            authorization,
            compression,
        )?),
        Protocol::HttpProtobuf => SignalTransport::Http(Box::new(HttpSignal::new(
            sig.endpoint.clone(),
            HttpEncoding::Protobuf,
            no_verify,
            authorization,
            compression,
        )?)),
        Protocol::HttpJson => SignalTransport::Http(Box::new(HttpSignal::new(
            sig.endpoint.clone(),
            HttpEncoding::Json,
            no_verify,
            authorization,
            compression,
        )?)),
    };
    Ok(Some(transport))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};

    use crate::proto::opentelemetry::proto::collector::{
        logs::v1::ExportLogsPartialSuccess, metrics::v1::ExportMetricsPartialSuccess,
        trace::v1::ExportTracePartialSuccess,
    };

    use super::*;

    // Requirement (OTLP specification, "Partial Success"): a response whose
    // `partial_success` rejects a positive number of items is a partial
    // success; a zero count with a message is a warning. A missing or empty
    // `partial_success` is full success. A negative count is invalid and
    // counts as nothing rejected.
    #[test]
    fn export_responses_classify_partial_success_by_rejected_count() {
        let partial = |rejected, message: &str| ExportResult::PartialSuccess {
            rejected,
            message: message.to_string(),
        };
        for (rejected, message, expected) in [
            (3, "nope", partial(3, "nope")),
            (3, "", partial(3, "")),
            (0, "slow", partial(0, "slow")),
            (-1, "slow", partial(0, "slow")),
            (0, "", ExportResult::Success),
            (-1, "", ExportResult::Success),
        ] {
            let logs = ExportLogsServiceResponse {
                partial_success: Some(ExportLogsPartialSuccess {
                    rejected_log_records: rejected,
                    error_message: message.to_string(),
                }),
            };
            let metrics = ExportMetricsServiceResponse {
                partial_success: Some(ExportMetricsPartialSuccess {
                    rejected_data_points: rejected,
                    error_message: message.to_string(),
                }),
            };
            let traces = ExportTraceServiceResponse {
                partial_success: Some(ExportTracePartialSuccess {
                    rejected_spans: rejected,
                    error_message: message.to_string(),
                }),
            };
            assert_eq!(logs.into_export_result(), expected, "logs, {rejected}");
            assert_eq!(
                metrics.into_export_result(),
                expected,
                "metrics, {rejected}"
            );
            assert_eq!(traces.into_export_result(), expected, "traces, {rejected}");
        }

        assert_eq!(
            ExportLogsServiceResponse::default().into_export_result(),
            ExportResult::Success
        );
        assert_eq!(
            ExportMetricsServiceResponse::default().into_export_result(),
            ExportResult::Success
        );
        assert_eq!(
            ExportTraceServiceResponse::default().into_export_result(),
            ExportResult::Success
        );
    }

    // Requirement: OTLP specification, "OTLP/HTTP Throttling" and "OTLP/gRPC Throttling": no
    // attempt comes before the time that the receiver gave, also when the export ends first.
    #[tokio::test(start_paused = true)]
    async fn a_long_retry_hint_is_not_cut_short() {
        for (export_timeout, attempts) in [(30, 1), (299, 1), (301, 2)] {
            let config = RetryConfig {
                export_timeout: Duration::from_secs(export_timeout),
                ..RetryConfig::default()
            };
            let attempted = AtomicU32::new(0);
            let result = retry_with_backoff(&config, || async {
                if attempted.fetch_add(1, Ordering::Relaxed) > 0 {
                    return ExportResult::Success;
                }
                ExportResult::Failure(ExportFailure::Retryable {
                    retry_after: Some(Duration::from_mins(5)),
                    reason: FailureReason::Transport(TransportFailure::Timeout),
                })
            })
            .await;
            assert_eq!(
                result == ExportResult::Success,
                attempts == 2,
                "{export_timeout}"
            );
            assert_eq!(attempted.load(Ordering::Relaxed), attempts);
        }
    }

    // Requirement: an export that never ends is given up, and its reason names the
    // last failure if there was one.
    #[tokio::test(start_paused = true)]
    async fn an_export_out_of_time_names_the_last_failure() {
        let config = RetryConfig::default();
        let reason = async |failures: u32| {
            let attempted = AtomicU32::new(0);
            let result = retry_with_backoff(&config, || async {
                let number = attempted.fetch_add(1, Ordering::Relaxed);
                if number == failures {
                    return std::future::pending().await;
                }
                ExportResult::Failure(ExportFailure::Retryable {
                    retry_after: None,
                    reason: FailureReason::Transport(TransportFailure::Request {
                        detail: format!("refused {number}"),
                    }),
                })
            })
            .await;
            match result {
                ExportResult::Failure(failure) => failure.reason().to_string(),
                ExportResult::Success | ExportResult::PartialSuccess { .. } => {
                    panic!("no failure")
                }
            }
        };
        assert_eq!(reason(0).await, "no attempt succeeded within 30s");
        assert_eq!(
            reason(2).await,
            "no attempt succeeded within 30s, the last failure: the request failed: refused 1"
        );
    }
}
