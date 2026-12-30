use std::error::Error;
use std::marker::PhantomData;
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use ferric_observability::log_output::with_causes;
use http::{HeaderValue, StatusCode, Uri};
use http_body_util::Full;
use prost::Message;

use super::client::{
    ExportFailure, ExportResponse, ExportResult, FailureReason, MAX_REQUEST_SIZE,
    MAX_RESPONSE_SIZE, RequestCompression, RetryConfig, TransportFailure, retry_with_backoff,
};
use super::http_client::{ClientError, HyperOtelClient, refused_certificate};
use super::json::request_to_json;
use super::signal::Signal;

const CONTENT_TYPE_PROTOBUF: &str = "application/x-protobuf";
const CONTENT_TYPE_JSON: &str = "application/json";

/// Wire encoding of OTLP/HTTP request and response bodies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum HttpEncoding {
    /// Binary protobuf (`http/protobuf`).
    Protobuf,
    /// OTLP JSON, with hex-encoded trace and span IDs (`http/json`).
    Json,
}

impl HttpEncoding {
    #[inline]
    const fn content_type(self) -> &'static str {
        match self {
            Self::Protobuf => CONTENT_TYPE_PROTOBUF,
            Self::Json => CONTENT_TYPE_JSON,
        }
    }

    #[inline]
    fn encode<T>(self, request: &T) -> Result<Vec<u8>, Box<dyn Error + Send + Sync>>
    where
        T: Message + serde::Serialize,
    {
        match self {
            Self::Protobuf => Ok(request.encode_to_vec()),
            Self::Json => Ok(serde_json::to_vec(&request_to_json(request)?)?),
        }
    }

    #[inline]
    fn decode<T>(self, body: &[u8]) -> Result<T, String>
    where
        T: Message + Default + serde::de::DeserializeOwned,
    {
        match self {
            Self::Protobuf => T::decode(body).map_err(|err| err.to_string()),
            Self::Json => serde_json::from_slice(body).map_err(|err| err.to_string()),
        }
    }
}

const USER_AGENT: &str = concat!("Ferric/", env!("CARGO_PKG_VERSION"));

#[inline]
fn gzip_compress(body: &[u8]) -> std::io::Result<Bytes> {
    use std::io::Write;

    use flate2::Compression;
    use flate2::write::GzEncoder;

    let mut encoder = GzEncoder::new(Vec::with_capacity(body.len() / 2), Compression::default());
    // Writing into a `Vec` does not fail, so neither call returns an error
    // in practice.
    encoder.write_all(body)?;
    Ok(encoder.finish()?.into())
}

/// HTTP statuses that are retryable per the OTLP specification.
const RETRYABLE_STATUSES: [StatusCode; 5] = [
    StatusCode::REQUEST_TIMEOUT,
    StatusCode::TOO_MANY_REQUESTS,
    StatusCode::BAD_GATEWAY,
    StatusCode::SERVICE_UNAVAILABLE,
    StatusCode::GATEWAY_TIMEOUT,
];

/// HTTP transport for one OTLP signal: POSTs the encoded request to the
/// configured endpoint (which includes the `/v1/<signal>` path) with
/// `Content-Type: application/x-protobuf` or `application/json`.
pub(super) struct HttpSignal<S: Signal> {
    client: HyperOtelClient,
    endpoint: Uri,
    encoding: HttpEncoding,
    compression: RequestCompression,
    authorization: Option<HeaderValue>,
    signal: PhantomData<fn() -> S>,
}

impl<S: Signal> HttpSignal<S> {
    /// Build an HTTP transport for one signal.
    ///
    /// # Errors
    ///
    /// Returns an error when the TLS client configuration cannot be built or
    /// `authorization` is not a valid header value.
    #[inline]
    pub(super) fn new(
        endpoint: Uri,
        encoding: HttpEncoding,
        no_verify: bool,
        authorization: Option<&str>,
        compression: RequestCompression,
    ) -> Result<Self, Box<dyn Error + Send + Sync>> {
        Ok(Self {
            client: HyperOtelClient::new(no_verify)?,
            endpoint,
            encoding,
            compression,
            authorization: authorization.map(HeaderValue::from_str).transpose()?,
            signal: PhantomData,
        })
    }

    /// Encode and export a request with retry/backoff, decoding the response
    /// and surfacing `partial_success`.
    #[inline]
    pub(super) async fn export(&self, request: &S::Request, retry: &RetryConfig) -> ExportResult {
        let body = match self.encode(request) {
            Ok(body) => body,
            Err(reason) => return ExportResult::Failure(ExportFailure::Permanent(reason)),
        };
        retry_with_backoff(retry, || self.single_attempt(&body)).await
    }

    /// Encode the request body: OTLP JSON (pbjson + hex-ID handling) or
    /// binary protobuf, optionally gzip-compressed.
    ///
    /// # Errors
    ///
    /// Returns an error when the request is larger than `MAX_REQUEST_SIZE`
    /// before compression, or cannot be encoded.
    #[inline]
    fn encode(&self, request: &S::Request) -> Result<Bytes, FailureReason> {
        let body = self
            .encoding
            .encode(request)
            .map_err(|error| FailureReason::Encode {
                detail: error.to_string(),
            })?;
        if body.len() > MAX_REQUEST_SIZE {
            return Err(FailureReason::RequestTooLarge);
        }
        match self.compression {
            RequestCompression::Identity => Ok(body.into()),
            RequestCompression::Gzip => {
                gzip_compress(&body).map_err(|error| FailureReason::Encode {
                    detail: error.to_string(),
                })
            }
        }
    }

    /// One POST attempt: encode-free, sends the pre-built body, classifies
    /// the response, and decodes the response body on HTTP 200.
    #[inline]
    async fn single_attempt(&self, body: &Bytes) -> ExportResult {
        let mut request = hyper::Request::new(Full::new(body.clone()));
        *request.method_mut() = http::Method::POST;
        *request.uri_mut() = self.endpoint.clone();
        let content_type = HeaderValue::from_static(self.encoding.content_type());
        let user_agent = HeaderValue::from_static(USER_AGENT);
        let headers = request.headers_mut();
        headers.insert(http::header::CONTENT_TYPE, content_type.clone());
        headers.insert(http::header::ACCEPT, content_type);
        headers.insert(http::header::USER_AGENT, user_agent);
        match self.compression {
            RequestCompression::Identity => {}
            RequestCompression::Gzip => {
                request.headers_mut().insert(
                    http::header::CONTENT_ENCODING,
                    HeaderValue::from_static("gzip"),
                );
            }
        }
        if let Some(authorization) = &self.authorization {
            request
                .headers_mut()
                .insert(http::header::AUTHORIZATION, authorization.clone());
        }

        let response = match self.client.send(request, MAX_RESPONSE_SIZE).await {
            Ok(response) => response,
            Err(err) => {
                let transport = match err {
                    ClientError::TooLargeResponse => {
                        return ExportResult::Failure(ExportFailure::Permanent(
                            FailureReason::ResponseTooLarge,
                        ));
                    }
                    ClientError::Timeout => TransportFailure::Timeout,
                    ClientError::Request(error) => {
                        if let Some(detail) = refused_certificate(&error) {
                            return ExportResult::Failure(ExportFailure::Permanent(
                                FailureReason::CertificateRefused { detail },
                            ));
                        }
                        TransportFailure::Request {
                            detail: with_causes(&error),
                        }
                    }
                    ClientError::Body(error) => TransportFailure::ResponseBody {
                        detail: with_causes(&*error),
                    },
                };
                return ExportResult::Failure(ExportFailure::Retryable {
                    retry_after: None,
                    reason: FailureReason::Transport(transport),
                });
            }
        };

        let status = response.status();
        if status == StatusCode::OK {
            return self.parse_success_response(&response);
        }

        let reason = FailureReason::HttpStatus {
            status,
            body_excerpt: String::from_utf8_lossy(response.body())
                .chars()
                .take(200)
                .collect(),
        };
        let failure = if RETRYABLE_STATUSES.contains(&status) {
            ExportFailure::Retryable {
                retry_after: parse_retry_after(response.headers(), SystemTime::now()),
                reason,
            }
        } else {
            ExportFailure::Permanent(reason)
        };
        ExportResult::Failure(failure)
    }

    /// Decode the response body (protobuf or JSON) and report partial success.
    #[inline]
    fn parse_success_response(&self, response: &http::Response<Bytes>) -> ExportResult {
        let decoded: Result<S::Response, String> = self.encoding.decode(response.body());
        match decoded {
            Ok(parsed) => parsed.into_export_result(),
            Err(detail) => {
                ExportResult::Failure(ExportFailure::Permanent(FailureReason::ResponseDecode {
                    detail,
                }))
            }
        }
    }
}

/// Parse the `Retry-After` header, which has a number of seconds or a date. A date in the past
/// means no delay.
#[inline]
fn parse_retry_after(headers: &http::HeaderMap, now: SystemTime) -> Option<Duration> {
    let value = headers
        .get(http::header::RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim();
    if let Ok(seconds) = value.parse::<u64>() {
        return Some(Duration::from_secs(seconds));
    }
    let date = httpdate::parse_http_date(value).ok()?;
    Some(date.duration_since(now).unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use bytes::Bytes;
    use prost::Message;

    use crate::proto::opentelemetry::proto::collector::trace::v1::{
        ExportTracePartialSuccess, ExportTraceServiceRequest, ExportTraceServiceResponse,
    };
    use crate::proto::opentelemetry::proto::resource::v1::Resource;
    use crate::proto::opentelemetry::proto::trace::v1::{ResourceSpans, ScopeSpans, Span};

    use super::super::grpc::GrpcSignal;
    use super::super::signal::TracesSignal;
    use super::*;

    type Handler = Arc<dyn Fn(http::Request<Bytes>) -> http::Response<Full<Bytes>> + Send + Sync>;

    /// A captured request: body bytes plus the content-type, content-encoding
    /// and authorization headers the transport sent.
    #[derive(Default)]
    struct CapturedRequest {
        body: Bytes,
        content_type: Option<String>,
        content_encoding: Option<String>,
        authorization: Option<String>,
    }

    #[inline]
    async fn spawn_http_server(handler: Handler) -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let handler = handler.clone();
                let service = hyper::service::service_fn(
                    move |req: hyper::Request<hyper::body::Incoming>| {
                        let handler = handler.clone();
                        async move {
                            let (parts, body) = req.into_parts();
                            let bytes = http_body_util::BodyExt::collect(body)
                                .await
                                .map_err(|err| std::io::Error::other(err.to_string()))?
                                .to_bytes();
                            Ok::<_, std::io::Error>(handler(http::Request::from_parts(
                                parts, bytes,
                            )))
                        }
                    },
                );
                tokio::spawn(async move {
                    let _connection_result = hyper::server::conn::http1::Builder::new()
                        .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        addr
    }

    /// A small but realistic trace request.
    #[inline]
    fn sample_trace_request() -> ExportTraceServiceRequest {
        ExportTraceServiceRequest {
            resource_spans: vec![ResourceSpans {
                resource: Some(Resource {
                    attributes: vec![crate::proto::opentelemetry::proto::common::v1::KeyValue {
                        key: "service.name".to_string(),
                        value: Some(crate::proto::opentelemetry::proto::common::v1::AnyValue {
                            value: Some(
                                crate::proto::opentelemetry::proto::common::v1::any_value::Value::StringValue("test".to_string()),
                            ),
                        }),
                        ..Default::default()
                    }],
                    ..Default::default()
                }),
                scope_spans: vec![ScopeSpans {
                    spans: vec![Span {
                        name: "http GET /".to_string(),
                        trace_id: vec![0x5B, 0x8E],
                        span_id: vec![0xEE, 0xE1],
                        ..Default::default()
                    }],
                    ..Default::default()
                }],
                ..Default::default()
            }],
        }
    }

    /// Small backoffs so the retry tests run fast.
    #[inline]
    fn test_retry() -> RetryConfig {
        RetryConfig {
            export_timeout: Duration::from_secs(30),
            max_attempts: 3,
            initial_backoff: Duration::from_millis(10),
            max_backoff: Duration::from_millis(200),
        }
    }

    #[tokio::test]
    async fn http_protobuf_traces_roundtrip_with_content_type() {
        let (captured_tx, captured_rx) = std::sync::mpsc::channel::<CapturedRequest>();
        let handler = {
            let captured_tx = captured_tx.clone();
            move |req: http::Request<Bytes>| {
                captured_tx
                    .send(CapturedRequest {
                        content_type: req
                            .headers()
                            .get(http::header::CONTENT_TYPE)
                            .map(|v| v.to_str().unwrap().to_string()),
                        content_encoding: req
                            .headers()
                            .get(http::header::CONTENT_ENCODING)
                            .map(|v| v.to_str().unwrap().to_string()),
                        authorization: req
                            .headers()
                            .get(http::header::AUTHORIZATION)
                            .map(|v| v.to_str().unwrap().to_string()),
                        body: req.into_body(),
                    })
                    .unwrap();
                http::Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new(Bytes::new()))
                    .unwrap()
            }
        };
        let addr = spawn_http_server(Arc::new(handler)).await;
        let signal = HttpSignal::<TracesSignal>::new(
            format!("http://{addr}/v1/traces").parse().unwrap(),
            HttpEncoding::Protobuf,
            false,
            Some("Bearer token"),
            RequestCompression::Identity,
        )
        .unwrap();

        let request = sample_trace_request();
        let result = signal.export(&request, &test_retry()).await;

        assert_eq!(result, ExportResult::Success);
        let captured = captured_rx.try_recv().unwrap();
        assert_eq!(
            captured.content_type.as_deref(),
            Some(CONTENT_TYPE_PROTOBUF)
        );
        assert_eq!(captured.authorization.as_deref(), Some("Bearer token"));
        assert_eq!(captured.content_encoding, None, "no compression configured");
        let decoded = ExportTraceServiceRequest::decode(captured.body.as_ref()).unwrap();
        assert_eq!(decoded, request);
    }

    #[tokio::test]
    async fn http_gzip_compresses_body_and_sets_content_encoding() {
        use std::io::Read;

        let (captured_tx, captured_rx) = std::sync::mpsc::channel::<CapturedRequest>();
        let handler = {
            let captured_tx = captured_tx.clone();
            move |req: http::Request<Bytes>| {
                captured_tx
                    .send(CapturedRequest {
                        content_type: req
                            .headers()
                            .get(http::header::CONTENT_TYPE)
                            .map(|v| v.to_str().unwrap().to_string()),
                        content_encoding: req
                            .headers()
                            .get(http::header::CONTENT_ENCODING)
                            .map(|v| v.to_str().unwrap().to_string()),
                        authorization: None,
                        body: req.into_body(),
                    })
                    .unwrap();
                http::Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new(Bytes::new()))
                    .unwrap()
            }
        };
        let addr = spawn_http_server(Arc::new(handler)).await;
        let signal = HttpSignal::<TracesSignal>::new(
            format!("http://{addr}/v1/traces").parse().unwrap(),
            HttpEncoding::Protobuf,
            false,
            None,
            RequestCompression::Gzip,
        )
        .unwrap();

        let request = sample_trace_request();
        let result = signal.export(&request, &test_retry()).await;

        assert_eq!(result, ExportResult::Success);
        let captured = captured_rx.try_recv().unwrap();
        assert_eq!(captured.content_encoding.as_deref(), Some("gzip"));
        assert_eq!(&captured.body[..2], &[0x1F, 0x8B], "gzip magic bytes");
        let mut gzip_reader = flate2::read::GzDecoder::new(captured.body.as_ref());
        let mut decompressed = Vec::new();
        gzip_reader.read_to_end(&mut decompressed).unwrap();
        let decoded = ExportTraceServiceRequest::decode(decompressed.as_ref()).unwrap();
        assert_eq!(decoded, request);
    }

    #[tokio::test]
    async fn http_json_roundtrip_with_hex_ids_and_partial_success() {
        let (captured_tx, captured_rx) = std::sync::mpsc::channel::<CapturedRequest>();
        let handler = {
            let captured_tx = captured_tx.clone();
            move |req: http::Request<Bytes>| {
                captured_tx
                    .send(CapturedRequest {
                        content_type: req
                            .headers()
                            .get(http::header::CONTENT_TYPE)
                            .map(|v| v.to_str().unwrap().to_string()),
                        content_encoding: None,
                        authorization: None,
                        body: req.into_body(),
                    })
                    .unwrap();
                http::Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new(Bytes::from_static(
                        br#"{"partialSuccess":{"rejectedSpans":2,"errorMessage":"nope"}}"#,
                    )))
                    .unwrap()
            }
        };
        let addr = spawn_http_server(Arc::new(handler)).await;
        let signal = HttpSignal::<TracesSignal>::new(
            format!("http://{addr}/v1/traces").parse().unwrap(),
            HttpEncoding::Json,
            false,
            None,
            RequestCompression::Identity,
        )
        .unwrap();

        let result = signal.export(&sample_trace_request(), &test_retry()).await;

        assert_eq!(
            result,
            ExportResult::PartialSuccess {
                rejected: 2,
                message: "nope".to_string()
            }
        );
        let captured = captured_rx.try_recv().unwrap();
        assert_eq!(captured.content_type.as_deref(), Some(CONTENT_TYPE_JSON));
        let json: serde_json::Value = serde_json::from_slice(&captured.body).unwrap();
        // OTLP JSON deviations: hex IDs and integer enums.
        assert_eq!(
            json["resourceSpans"][0]["scopeSpans"][0]["spans"][0]["traceId"],
            "5B8E"
        );
        assert_eq!(
            json["resourceSpans"][0]["scopeSpans"][0]["spans"][0]["spanId"],
            "EEE1"
        );
        assert_eq!(
            json["resourceSpans"][0]["resource"]["attributes"][0]["key"],
            "service.name"
        );
    }

    #[tokio::test]
    async fn http_json_invalid_enum_returns_encoding_failure() {
        let signal = HttpSignal::<TracesSignal>::new(
            Uri::from_static("http://127.0.0.1:1/v1/traces"),
            HttpEncoding::Json,
            false,
            None,
            RequestCompression::Identity,
        )
        .unwrap();
        let mut request = sample_trace_request();
        request.resource_spans[0].scope_spans[0].spans[0].kind = 80;

        let result = signal.export(&request, &test_retry()).await;

        std::assert_matches!(
            result,
            ExportResult::Failure(ExportFailure::Permanent(FailureReason::Encode { .. }))
        );
    }

    #[tokio::test]
    async fn http_retries_retryable_status_then_succeeds() {
        let requests = Arc::new(AtomicUsize::new(0));
        let handler = {
            let requests = requests.clone();
            move |_req: http::Request<Bytes>| {
                let count = requests.fetch_add(1, Ordering::SeqCst);
                let status = if count < 2 {
                    StatusCode::SERVICE_UNAVAILABLE
                } else {
                    StatusCode::OK
                };
                http::Response::builder()
                    .status(status)
                    .body(Full::new(Bytes::new()))
                    .unwrap()
            }
        };
        let addr = spawn_http_server(Arc::new(handler)).await;
        let signal = HttpSignal::<TracesSignal>::new(
            format!("http://{addr}/v1/traces").parse().unwrap(),
            HttpEncoding::Protobuf,
            false,
            None,
            RequestCompression::Identity,
        )
        .unwrap();

        let result = signal.export(&sample_trace_request(), &test_retry()).await;

        assert_eq!(result, ExportResult::Success);
        assert_eq!(requests.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn http_retry_after_zero_retries_immediately() {
        let requests = Arc::new(AtomicUsize::new(0));
        let handler = {
            let requests = requests.clone();
            move |_req: http::Request<Bytes>| {
                let count = requests.fetch_add(1, Ordering::SeqCst);
                if count == 0 {
                    http::Response::builder()
                        .status(StatusCode::SERVICE_UNAVAILABLE)
                        .header(http::header::RETRY_AFTER, "0")
                        .body(Full::new(Bytes::new()))
                        .unwrap()
                } else {
                    http::Response::builder()
                        .status(StatusCode::OK)
                        .body(Full::new(Bytes::new()))
                        .unwrap()
                }
            }
        };
        let addr = spawn_http_server(Arc::new(handler)).await;
        let signal = HttpSignal::<TracesSignal>::new(
            format!("http://{addr}/v1/traces").parse().unwrap(),
            HttpEncoding::Protobuf,
            false,
            None,
            RequestCompression::Identity,
        )
        .unwrap();

        // The backoff alone would wait at least 15 s (30 s with jitter in
        // [0.5, 1.5)), so finishing within 5 s shows the zero hint replaced it.
        let slow_backoff = RetryConfig {
            export_timeout: Duration::from_mins(2),
            max_attempts: 2,
            initial_backoff: Duration::from_secs(30),
            max_backoff: Duration::from_secs(30),
        };
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            signal.export(&sample_trace_request(), &slow_backoff),
        )
        .await
        .expect("a zero Retry-After must not delay the retry");

        assert_eq!(result, ExportResult::Success);
        assert_eq!(requests.load(Ordering::SeqCst), 2);
    }

    // Requirement: OTLP specification, "OTLP/HTTP Throttling": `Retry-After` is an HTTP-date or a
    // number of seconds.
    #[test]
    fn retry_after_is_a_number_of_seconds_or_a_date() {
        let now = httpdate::parse_http_date("Tue, 29 Dec 2026 23:59:50 GMT").unwrap();
        for (value, seconds) in [
            ("120", Some(120)),
            ("Wed, 30 Dec 2026 00:00:20 GMT", Some(30)),
            ("Tue, 29 Dec 2026 23:59:49 GMT", Some(0)),
            ("not-a-number", None),
        ] {
            let retry_after = http::HeaderValue::from_static(value);
            let headers = http::HeaderMap::from_iter([(http::header::RETRY_AFTER, retry_after)]);
            let expected = seconds.map(Duration::from_secs);
            assert_eq!(parse_retry_after(&headers, now), expected, "{value}");
        }
    }

    // Requirement: OTLP specification, "Retryable Response Codes": these statuses, and no other
    // 4xx or 5xx, are retried.
    #[tokio::test]
    async fn only_the_listed_statuses_are_retried() {
        for (status, attempts) in [
            (408, 2),
            (429, 2),
            (502, 2),
            (503, 2),
            (504, 2),
            (400, 1),
            (413, 1),
            (500, 1),
        ] {
            let requests = Arc::new(AtomicUsize::new(0));
            let handler = {
                let requests = requests.clone();
                move |_req: http::Request<Bytes>| {
                    let is_first = requests.fetch_add(1, Ordering::SeqCst) == 0;
                    http::Response::builder()
                        .status(if is_first { status } else { 200 })
                        .body(Full::default())
                        .unwrap()
                }
            };
            let addr = spawn_http_server(Arc::new(handler)).await;
            let signal = HttpSignal::<TracesSignal>::new(
                format!("http://{addr}/v1/traces").parse().unwrap(),
                HttpEncoding::Protobuf,
                false,
                None,
                RequestCompression::Identity,
            )
            .unwrap();

            signal.export(&sample_trace_request(), &test_retry()).await;

            assert_eq!(requests.load(Ordering::SeqCst), attempts, "{status}");
        }
    }

    #[tokio::test]
    async fn http_non_retryable_status_is_not_retried() {
        let requests = Arc::new(AtomicUsize::new(0));
        let handler = {
            let requests = requests.clone();
            move |_req: http::Request<Bytes>| {
                requests.fetch_add(1, Ordering::SeqCst);
                http::Response::builder()
                    .status(StatusCode::BAD_REQUEST)
                    .body(Full::new(Bytes::from_static(b"bad request")))
                    .unwrap()
            }
        };
        let addr = spawn_http_server(Arc::new(handler)).await;
        let signal = HttpSignal::<TracesSignal>::new(
            format!("http://{addr}/v1/traces").parse().unwrap(),
            HttpEncoding::Protobuf,
            false,
            None,
            RequestCompression::Identity,
        )
        .unwrap();

        let result = signal.export(&sample_trace_request(), &test_retry()).await;

        std::assert_matches!(
            result,
            ExportResult::Failure(ExportFailure::Permanent(FailureReason::HttpStatus {
                status: StatusCode::BAD_REQUEST,
                ..
            }))
        );
        assert_eq!(requests.load(Ordering::SeqCst), 1);
    }

    // Requirement: the reason of a failure names its cause, for each protocol.
    #[tokio::test]
    async fn a_failure_names_its_cause() {
        let reason = |result| match result {
            ExportResult::Failure(failure) => failure.reason().to_string(),
            ExportResult::Success | ExportResult::PartialSuccess { .. } => panic!("no failure"),
        };
        let request = sample_trace_request();
        let retry = RetryConfig {
            max_attempts: 1,
            ..test_retry()
        };
        let compression = RequestCompression::Identity;
        let http = |address| {
            let endpoint = format!("http://{address}").parse().unwrap();
            let encoding = HttpEncoding::Protobuf;
            HttpSignal::<TracesSignal>::new(endpoint, encoding, false, None, compression).unwrap()
        };

        let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = closed.local_addr().unwrap();
        drop(closed);
        let endpoint = format!("http://{address}").parse().unwrap();
        let grpc = GrpcSignal::<TracesSignal>::new(endpoint, false, None, compression).unwrap();
        for result in [
            http(address).export(&request, &retry).await,
            grpc.export(&request, &retry).await,
        ] {
            let reason = reason(result);
            assert!(reason.contains("refused"), "{reason}");
        }

        let address = spawn_http_server(Arc::new(|_| {
            let mut response = http::Response::new(Full::new(Bytes::from("bad\ntoken")));
            *response.status_mut() = StatusCode::UNAUTHORIZED;
            response
        }))
        .await;
        assert_eq!(
            reason(http(address).export(&request, &retry).await),
            r#"the receiver answered with the status 401 Unauthorized: "bad\ntoken""#
        );
    }

    // Requirement: OTLP specification, "OTLP/HTTP Response" and "OTLP/gRPC Response": only
    // transient errors are retried. A certificate that the client does not trust is none.
    #[tokio::test]
    async fn a_refused_certificate_is_not_retried() {
        let certified = rcgen::generate_simple_self_signed(["localhost".to_owned()]).unwrap();
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let tls = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![certified.cert.der().clone()],
                certified.signing_key.into(),
            )
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let connections = Arc::new(AtomicUsize::new(0));
        let accepted = Arc::clone(&connections);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                accepted.fetch_add(1, Ordering::SeqCst);
                let _refused_by_the_client = acceptor.accept(stream).await;
            }
        });

        let endpoint: Uri = format!("https://localhost:{port}").parse().unwrap();
        let compression = RequestCompression::Identity;
        let http = HttpSignal::<TracesSignal>::new(
            endpoint.clone(),
            HttpEncoding::Protobuf,
            false,
            None,
            compression,
        )
        .unwrap();
        let grpc = GrpcSignal::<TracesSignal>::new(endpoint, false, None, compression).unwrap();
        let request = sample_trace_request();
        let refused = ExportResult::Failure(ExportFailure::Permanent(
            FailureReason::CertificateRefused {
                detail: "invalid peer certificate: UnknownIssuer".to_owned(),
            },
        ));
        assert_eq!(http.export(&request, &test_retry()).await, refused);
        assert_eq!(connections.load(Ordering::SeqCst), 1);
        assert_eq!(grpc.export(&request, &test_retry()).await, refused);
        assert_eq!(connections.load(Ordering::SeqCst), 2);
    }

    // Requirement: OTLP specification, "OTLP/HTTP Request": a request over the limit before
    // compression is not made.
    #[tokio::test]
    async fn http_request_larger_than_cap_is_not_sent() {
        for (encoding, compression) in [
            (HttpEncoding::Protobuf, RequestCompression::Identity),
            (HttpEncoding::Protobuf, RequestCompression::Gzip),
            (HttpEncoding::Json, RequestCompression::Identity),
        ] {
            let requests = Arc::new(AtomicUsize::new(0));
            let handler = {
                let requests = requests.clone();
                move |_req: http::Request<Bytes>| {
                    requests.fetch_add(1, Ordering::SeqCst);
                    http::Response::new(Full::default())
                }
            };
            let addr = spawn_http_server(Arc::new(handler)).await;
            let signal = HttpSignal::<TracesSignal>::new(
                format!("http://{addr}/v1/traces").parse().unwrap(),
                encoding,
                false,
                None,
                compression,
            )
            .unwrap();
            let mut request = sample_trace_request();
            request.resource_spans[0].schema_url = "x".repeat(MAX_REQUEST_SIZE);

            let result = signal.export(&request, &test_retry()).await;

            assert_eq!(
                result,
                ExportResult::Failure(ExportFailure::Permanent(FailureReason::RequestTooLarge))
            );
            assert_eq!(requests.load(Ordering::SeqCst), 0);
        }
    }

    #[tokio::test]
    async fn http_response_larger_than_cap_is_dropped() {
        let handler = {
            move |_req: http::Request<Bytes>| {
                http::Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new(Bytes::from(vec![0u8; MAX_RESPONSE_SIZE + 1])))
                    .unwrap()
            }
        };
        let addr = spawn_http_server(Arc::new(handler)).await;
        let signal = HttpSignal::<TracesSignal>::new(
            format!("http://{addr}/v1/traces").parse().unwrap(),
            HttpEncoding::Protobuf,
            false,
            None,
            RequestCompression::Identity,
        )
        .unwrap();

        let result = signal.export(&sample_trace_request(), &test_retry()).await;

        std::assert_matches!(
            result,
            ExportResult::Failure(ExportFailure::Permanent(FailureReason::ResponseTooLarge))
        );
    }

    #[tokio::test]
    async fn http_protobuf_partial_success_is_reported_not_retried() {
        let requests = Arc::new(AtomicUsize::new(0));
        let handler = {
            let requests = requests.clone();
            move |_req: http::Request<Bytes>| {
                requests.fetch_add(1, Ordering::SeqCst);
                let response = ExportTraceServiceResponse {
                    partial_success: Some(ExportTracePartialSuccess {
                        rejected_spans: 3,
                        error_message: "too many spans".to_string(),
                    }),
                };
                http::Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new(Bytes::from(response.encode_to_vec())))
                    .unwrap()
            }
        };
        let addr = spawn_http_server(Arc::new(handler)).await;
        let signal = HttpSignal::<TracesSignal>::new(
            format!("http://{addr}/v1/traces").parse().unwrap(),
            HttpEncoding::Protobuf,
            false,
            None,
            RequestCompression::Identity,
        )
        .unwrap();

        let result = signal.export(&sample_trace_request(), &test_retry()).await;

        assert_eq!(
            result,
            ExportResult::PartialSuccess {
                rejected: 3,
                message: "too many spans".to_string()
            }
        );
        assert_eq!(requests.load(Ordering::SeqCst), 1);
    }
}
