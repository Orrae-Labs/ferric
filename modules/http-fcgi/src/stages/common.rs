//! Steps shared by the `FastCGI` pass and file stages.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::time::Instant;

use cegla_fcgi::client::{
    FcgiResponse, InvalidResponse, PreparedRequest, SendError, read_error_output,
};
use ferric_core::pipeline::{PipelineError, StageOutcome};
use ferric_http::access_log::{CustomAccessLogField, custom_access_log_fields};
use ferric_http::span::HttpContextSpanExt;
use ferric_http::{HttpContext, HttpRequest, HttpResponse};
use ferric_observability::{
    CompositeEventSink, Event, LogAttributeValue, LogEvent, Measurement, MetricAttributeValue,
    MetricEvent, TraceAttributeValue, UnsignedOrFloat,
};
use http::Response;
use http_body_util::BodyExt;
use tokio::io::AsyncRead;

use crate::client::{ClientError, FcgiClient, TakenConnection, reconnect};
use crate::util::TrackedBody;
use crate::{ConnpoolItem, ProxyBody};

/// Unit of the request counters, kept out of the stages because a literal `{request}` next to a
/// `request` binding looks like a missed format argument.
const REQUEST_UNIT: &str = "{request}";

/// Where and how to reach the `FastCGI` backend.
pub(super) struct Backend<'a> {
    pub(super) url: &'a str,
    pub(super) keepalive: bool,
    pub(super) local_limit: Option<usize>,
    /// Script path recorded as `ferric.fcgi.script_filename` on success (file mode only).
    pub(super) script_filename: Option<String>,
}

/// Starts the `FastCGI` environment with the auth, admin, HTTPS and host variables.
pub(super) fn base_environment(
    http: &HttpContext,
    request: &HttpRequest,
) -> cegla_fcgi::client::CgiBuilder {
    let mut env_builder = cegla_fcgi::client::CgiBuilder::new();

    if let Some(auth_user) = http.auth_user.as_deref() {
        let authorization_type = request
            .headers()
            .get(http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|authorization_value| {
                let mut authorization_value_split = authorization_value.split_whitespace();
                authorization_value_split
                    .next()
                    .map(std::string::ToString::to_string)
            });
        env_builder = env_builder.auth(authorization_type, auth_user.to_string());
    }

    if let Some(server_administrator_email) = http
        .configuration
        .get_value("admin_email", true)
        .and_then(|v| v.as_string_with_interpolations(http))
    {
        env_builder = env_builder.server_admin(server_administrator_email);
    }

    if http.encrypted {
        env_builder = env_builder.https();
    }

    if let Some(name) = ferric_http::cgi::server_name(http, request.headers()) {
        env_builder = env_builder.hostname(name);
    }

    env_builder
}

/// Adds the address variables, then the configured extra variables.
pub(super) fn finish_environment(
    mut env_builder: cegla_fcgi::client::CgiBuilder,
    http: &HttpContext,
    environment: &BTreeMap<String, String>,
) -> cegla_fcgi::client::CgiBuilder {
    if let Some(addr) = http.local_address {
        env_builder = env_builder.server_address(std::net::SocketAddr::new(
            addr.ip().to_canonical(),
            addr.port(),
        ));
    }
    if let Some(addr) = http.remote_address {
        env_builder = env_builder.client_address(std::net::SocketAddr::new(
            addr.ip().to_canonical(),
            addr.port(),
        ));
    }

    for (env_var_key, env_var_value) in environment {
        env_builder = env_builder.var(env_var_key, env_var_value.clone());
    }

    env_builder
}

/// Sends the request to the `FastCGI` backend and stores its response in `http.res`.
///
/// Returns `Ok(StageOutcome::Stop)` once a response is set: the backend's, a 503 when the backend is down, or a 502 when its response is invalid.
///
/// # Errors
///
/// Returns an error when the backend URL is invalid, the connection fails for another reason
/// than the backend being down, or sending the request fails.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime and never move between threads"
)]
pub(super) async fn execute(
    client: &FcgiClient,
    http: &mut HttpContext,
    request: HttpRequest,
    env_builder: cegla_fcgi::client::CgiBuilder,
    backend: Backend<'_>,
) -> Result<StageOutcome, PipelineError> {
    // hyper::Uri fails to parse a string if there is an empty authority, so add an "ignore" authority to Unix socket URLs
    let backend_url: Cow<'_, str> = backend
        .url
        .strip_prefix("unix:///")
        .map_or(Cow::Borrowed(backend.url), |stripped| {
            Cow::Owned(format!("unix://ignore/{stripped}"))
        });
    let backend_url: &str = &backend_url;

    let request_start = Instant::now();

    http.waits_for_backend = true;
    let sent = send_request(client, http, backend_url, &backend, request, env_builder).await;
    http.waits_for_backend = false;
    let Some(response) = sent? else {
        // An error response is already set.
        return Ok(StageOutcome::Stop);
    };

    let status_code = response.status().as_u16();
    http.res = Some(HttpResponse::Custom(response));

    record_success(
        http,
        status_code,
        request_start.elapsed().as_secs_f64(),
        backend_url,
        backend.script_filename,
    );

    Ok(StageOutcome::Stop)
}

/// Why there is no response of the application.
enum NoResponse {
    Connect(ClientError),
    /// The application sent something, but not a response.
    Invalid(std::io::Error),
    Send(String),
}

impl From<std::io::Error> for NoResponse {
    fn from(error: std::io::Error) -> Self {
        if InvalidResponse::is_reason_of(&error) {
            Self::Invalid(error)
        } else {
            Self::Send(error.to_string())
        }
    }
}

/// Takes a pooled connection, sends the request on it and wraps the response body so the
/// connection goes back to the pool (or is closed, without keepalive) when the body ends.
///
/// Returns `Ok(None)` after answering with a 503 when the backend is down, or with a 502 when its
/// response is invalid.
///
/// # Errors
///
/// Returns an error when connecting fails for another reason than the backend being down, the
/// pooled item holds no connection, or sending the request fails.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime and never move between threads"
)]
async fn send_request(
    client: &FcgiClient,
    http: &mut HttpContext,
    backend_url: &str,
    backend: &Backend<'_>,
    request: HttpRequest,
    env_builder: cegla_fcgi::client::CgiBuilder,
) -> Result<Option<Response<ProxyBody>>, PipelineError> {
    let is_head = request.method() == http::Method::HEAD;
    let request = PreparedRequest::new(request, env_builder)
        .map_err(|error| PipelineError::custom(error.to_string()))?;
    let result = send_with_retry(client, &http.events, backend_url, backend, request).await;
    let (mut conn_item, FcgiResponse { response, guard }) = match result {
        Ok(answered) => answered,
        Err(NoResponse::Connect(ClientError::ServiceUnavailable(err))) => {
            respond_with_failure(http, &Failure::ServiceUnavailable(&err), backend_url);
            return Ok(None);
        }
        Err(NoResponse::Invalid(err)) => {
            respond_with_failure(http, &Failure::InvalidResponse(&err), backend_url);
            return Ok(None);
        }
        Err(NoResponse::Connect(
            err @ (ClientError::InvalidUrl(_)
            | ClientError::MissingHost
            | ClientError::MissingPort
            | ClientError::UnsupportedScheme
            | ClientError::Connect(_)),
        )) => return Err(PipelineError::custom(err.to_string())),
        Err(NoResponse::Send(message)) => return Err(PipelineError::custom(message)),
    };
    if !backend.keepalive {
        conn_item.inner_mut().take();
    }

    let (parts, body) = response.into_parts();
    let length = sent_length(&parts, is_head);
    Ok(Some(Response::from_parts(
        parts,
        TrackedBody::new(body, guard, length, conn_item).boxed_unsync(),
    )))
}

/// Sends the request on a pooled connection. An application may close an idle connection at any
/// time, so the request goes to a new connection once if a used one gives it back.
///
/// # Errors
///
/// Returns an error when connecting fails, and when the application sends no valid response.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime and never move between threads"
)]
#[expect(
    clippy::significant_drop_tightening,
    reason = "the connection goes to the caller with the response; the lint does not see the move"
)]
async fn send_with_retry(
    client: &FcgiClient,
    events: &CompositeEventSink,
    backend_url: &str,
    backend: &Backend<'_>,
    request: PreparedRequest<ProxyBody>,
) -> Result<(ConnpoolItem, FcgiResponse), NoResponse> {
    let taken = client
        .get_connection(backend_url, backend.keepalive, backend.local_limit)
        .await
        .map_err(NoResponse::Connect)?;
    let (mut item, request) = match taken {
        TakenConnection::New(item) => (item, request),
        TakenConnection::Reused(mut item) => match send_once(&mut item, events, request).await {
            Ok(response) => return Ok((item, response)),
            Err(SendError::Failed(error)) => return Err(error.into()),
            Err(SendError::Unanswered(request)) => {
                reconnect(&mut item, backend_url, backend.keepalive)
                    .await
                    .map_err(NoResponse::Connect)?;
                (item, request)
            }
        },
    };
    match send_once(&mut item, events, request).await {
        Ok(response) => Ok((item, response)),
        Err(SendError::Failed(error)) => Err(error.into()),
        Err(SendError::Unanswered(_request)) => {
            item.inner_mut().take();
            Err(NoResponse::Send(
                "the application closed a new connection without an answer".to_string(),
            ))
        }
    }
}

/// Sends the request on the connection of the pool item, and logs the error output.
///
/// # Errors
///
/// Returns an error when the application sends no valid response.
async fn send_once(
    item: &mut ConnpoolItem,
    events: &CompositeEventSink,
    request: PreparedRequest<ProxyBody>,
) -> Result<FcgiResponse, SendError<ProxyBody>> {
    let Some(connection) = item.inner_mut() else {
        return Err(SendError::Unanswered(request));
    };
    connection
        .send_request(request, |stderr| {
            spawn_stderr_logger(events.clone(), stderr);
        })
        .await
}

/// How much of a response body the server reads, or `None` if it reads to the end.
fn sent_length(parts: &http::response::Parts, is_head: bool) -> Option<u64> {
    if is_head
        || matches!(
            parts.status,
            http::StatusCode::NO_CONTENT | http::StatusCode::NOT_MODIFIED
        )
    {
        return Some(0);
    }
    parts
        .headers
        .get(http::header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse().ok())
}

/// Why a request got no response that the client can have.
enum Failure<'a> {
    ServiceUnavailable(&'a std::io::Error),
    InvalidResponse(&'a std::io::Error),
}

impl Failure<'_> {
    /// The status for the client (RFC 9110 sections 15.6.3 and 15.6.4).
    const fn status(&self) -> u16 {
        match self {
            Self::ServiceUnavailable(_) => 503,
            Self::InvalidResponse(_) => 502,
        }
    }

    const fn error_type(&self) -> &'static str {
        match self {
            Self::ServiceUnavailable(_) => "service_unavailable",
            Self::InvalidResponse(_) => "invalid_response",
        }
    }

    const fn summary(&self) -> &'static str {
        match self {
            Self::ServiceUnavailable(_) => "FastCGI service unavailable",
            Self::InvalidResponse(_) => "FastCGI response invalid",
        }
    }

    fn message(&self) -> String {
        match self {
            Self::ServiceUnavailable(error) => format!("Service unavailable: {error}"),
            Self::InvalidResponse(error) => format!("Bad gateway: {error}"),
        }
    }
}

/// Logs and counts a failed request, and answers it with an error.
fn respond_with_failure(http: &mut HttpContext, failure: &Failure<'_>, backend_url: &str) {
    http.events.emit(Event::Log(LogEvent {
        level: ferric_observability::LogLevel::Error,
        message: failure.message(),
        summary: failure.summary().into(),
        target: "ferric-http-fcgi",
        attributes: vec![(
            "upstream.address",
            LogAttributeValue::String(backend_url.to_string()),
        )],
        trace_context: ferric_http::trace_context::current_event_trace_context(http),
    }));
    http.events.emit(Event::Metric(MetricEvent {
        name: "ferric.fcgi.failures",
        attributes: vec![
            (
                "error.type",
                MetricAttributeValue::StaticStr(failure.error_type()),
            ),
            (
                "ferric.fcgi.backend_url",
                MetricAttributeValue::String(backend_url.to_string()),
            ),
        ],
        measurement: Measurement::Counter(UnsignedOrFloat::U64(1)),
        unit: Some(REQUEST_UNIT),
        description: Some(
            "Number of FastCGI requests that failed before a backend response was returned.",
        ),
        trace_context: ferric_http::trace_context::current_event_trace_context(http),
    }));
    http.res = Some(HttpResponse::BuiltinError(failure.status(), None));
    http.get_span_attributes().insert(
        "error.type",
        TraceAttributeValue::StaticStr(failure.error_type()),
    );
    http.get_span_attributes().insert(
        "http.response.status_code",
        TraceAttributeValue::I64(i64::from(failure.status())),
    );
    http.get_span_attributes().insert(
        "ferric.fcgi.backend_url",
        TraceAttributeValue::String(backend_url.to_string()),
    );
    custom_access_log_fields(http).insert(
        "ferric.fcgi.backend_url".into(),
        CustomAccessLogField::String(backend_url.to_string()),
    );
}

/// Reads the backend's stderr in the background and logs and counts it if it is not blank.
fn spawn_stderr_logger<S>(events: CompositeEventSink, stderr: S)
where
    S: AsyncRead + Unpin + 'static,
{
    zincio::spawn_detached(async move {
        let stderr_string = read_error_output(stderr).await;
        let stderr_string_trimmed = stderr_string.trim();
        if !stderr_string_trimmed.is_empty() {
            events.emit(Event::Log(LogEvent {
                level: ferric_observability::LogLevel::Warn,
                message: format!("There were FastCGI errors: {stderr_string_trimmed}"),
                summary: "FastCGI errors on stderr".into(),
                target: "ferric-http-fcgi",
                attributes: vec![(
                    "error.message",
                    LogAttributeValue::String(stderr_string_trimmed.to_string()),
                )],
                trace_context: None,
            }));
            events.emit(Event::Metric(MetricEvent {
                name: "ferric.fcgi.stderr_errors",
                attributes: vec![],
                measurement: Measurement::Counter(UnsignedOrFloat::U64(1)),
                unit: Some("{error}"),
                description: Some(
                    "Number of FastCGI requests that produced non-empty stderr output.",
                ),
                trace_context: None,
            }));
        }
    });
}

/// Emits the duration and request metrics and records the response on the span and access log.
fn record_success(
    http: &mut HttpContext,
    status_code: u16,
    upstream_duration: f64,
    backend_url: &str,
    script_filename: Option<String>,
) {
    http.events.emit(Event::Metric(MetricEvent {
        name: "ferric.fcgi.upstream.duration",
        attributes: vec![(
            "ferric.fcgi.backend_url",
            MetricAttributeValue::String(backend_url.to_string()),
        )],
        measurement: Measurement::Histogram {
            buckets: None,
            sample: UnsignedOrFloat::F64(upstream_duration),
        },
        unit: Some("s"),
        description: Some("Duration of FastCGI upstream request processing."),
        trace_context: ferric_http::trace_context::current_event_trace_context(http),
    }));
    http.events.emit(Event::Metric(MetricEvent {
        name: "ferric.fcgi.requests",
        attributes: vec![],
        measurement: Measurement::Counter(UnsignedOrFloat::U64(1)),
        unit: Some(REQUEST_UNIT),
        description: Some("Number of FastCGI requests processed."),
        trace_context: ferric_http::trace_context::current_event_trace_context(http),
    }));

    http.get_span_attributes().insert(
        "http.response.status_code",
        TraceAttributeValue::I64(i64::from(status_code)),
    );
    http.get_span_attributes().insert(
        "ferric.fcgi.backend_url",
        TraceAttributeValue::String(backend_url.to_string()),
    );
    if let Some(script_filename) = &script_filename {
        http.get_span_attributes().insert(
            "ferric.fcgi.script_filename",
            TraceAttributeValue::String(script_filename.clone()),
        );
    }
    let log_fields = custom_access_log_fields(http);
    log_fields.insert(
        "ferric.fcgi.backend_url".into(),
        CustomAccessLogField::String(backend_url.to_string()),
    );
    if let Some(script_filename) = script_filename {
        log_fields.insert(
            "ferric.fcgi.script_filename".into(),
            CustomAccessLogField::String(script_filename),
        );
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::sync::Arc;

    use ferric_core::config::{
        ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationValue,
    };
    use ferric_core::pipeline::Stage;
    use ferric_http::HttpFileContext;
    use http_body_util::Empty;

    use super::super::{FcgiFileStage, FcgiPassStage};
    use super::*;

    #[derive(Clone, Copy)]
    enum Route {
        Pass,
        File,
    }

    /// Runs a stage against a local backend and returns the start of the request, up to the
    /// variables, as text.
    fn sent(route: Route, headers: &[(&'static str, &str)]) -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let backend = format!("tcp://{}", listener.local_addr().unwrap());
        let received = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut received = Vec::new();
            let mut chunk = [0; 4096];
            // `cegla` writes this variable last.
            while !String::from_utf8_lossy(&received).contains("GATEWAY_INTERFACE") {
                let read = socket.read(&mut chunk).unwrap();
                assert_ne!(read, 0, "the request ended early");
                received.extend_from_slice(&chunk[..read]);
            }
            let id = [received[2], received[3]];
            let record = |kind: u8, content: &[u8]| {
                let length = u8::try_from(content.len()).unwrap();
                [&[1, kind, id[0], id[1], 0, length, 0, 0], content].concat()
            };
            // FCGI_STDOUT with the response, its end, and FCGI_END_REQUEST.
            let answer = [
                record(6, b"Status: 200 OK\r\n\r\n"),
                record(6, b""),
                record(3, &[0; 8]),
            ];
            socket.write_all(&answer.concat()).unwrap();
            String::from_utf8_lossy(&received).into_owned()
        });

        let mut request = http::Request::new(
            Empty::new()
                .map_err(|never: std::convert::Infallible| match never {})
                .boxed_unsync(),
        );
        for (name, value) in headers {
            request.headers_mut().append(*name, value.parse().unwrap());
        }
        let directive = match route {
            Route::Pass => "fcgi",
            Route::File => "fcgi_php",
        };
        let mut http = HttpContext::default();
        http.req = Some(request);
        http.hostname = Some("*.example.com".to_string());
        http.configuration
            .add_layer(Arc::new(ServerConfigurationBlock {
                directives: Arc::new(
                    std::iter::once((
                        directive.to_string(),
                        vec![ServerConfigurationDirectiveEntry {
                            args: vec![ServerConfigurationValue::String(backend, None)],
                            children: Some(ServerConfigurationBlock {
                                directives: Arc::new(
                                    std::iter::once((
                                        "environment".to_string(),
                                        vec![ServerConfigurationDirectiveEntry {
                                            args: ["HTTP_X_FOO", "operator"]
                                                .map(|arg| {
                                                    ServerConfigurationValue::String(
                                                        arg.to_string(),
                                                        None,
                                                    )
                                                })
                                                .to_vec(),
                                            children: None,
                                            span: None,
                                        }],
                                    ))
                                    .collect(),
                                ),
                                ..Default::default()
                            }),
                            span: None,
                        }],
                    ))
                    .collect(),
                ),
                ..Default::default()
            }));
        let client = Arc::new(FcgiClient::new(Some(1)));
        zincio::RuntimeBuilder::new()
            .build()
            .unwrap()
            .block_on(async move {
                match route {
                    Route::Pass => FcgiPassStage::new(client).run(&mut http).await,
                    Route::File => {
                        let mut file = HttpFileContext::default();
                        file.http = http;
                        file.file_root = "/srv".into();
                        file.file_path = "/srv/index.php".into();
                        FcgiFileStage::new(client).run(&mut file).await
                    }
                }
                .unwrap();
            });
        received.join().unwrap()
    }

    #[test]
    fn a_header_with_an_underscore_does_not_reach_the_backend() {
        for route in [Route::Pass, Route::File] {
            let variables = sent(
                route,
                &[
                    ("remote-user", "alice"),
                    ("remote_user", "admin"),
                    ("proxy", "http://attacker.example"),
                ],
            );
            assert!(variables.contains("HTTP_REMOTE_USERalice"));
            assert!(!variables.contains("admin"));
            assert!(!variables.contains("HTTP_PROXY"));
        }
    }

    #[test]
    fn the_server_name_is_the_requested_host() {
        for route in [Route::Pass, Route::File] {
            let variables = sent(route, &[("host", "a.example.com:8080")]);
            assert!(variables.contains("SERVER_NAMEa.example.com"));
            assert!(!variables.contains("SERVER_NAMEa.example.com:8080"));
            assert!(variables.contains("SERVER_SOFTWAREFerric"));
        }
    }

    #[test]
    fn a_client_cannot_change_a_configured_variable() {
        for route in [Route::Pass, Route::File] {
            let variables = sent(route, &[("x-foo", "client")]);
            assert!(variables.contains("HTTP_X_FOOoperator"));
            assert!(!variables.contains("client"));
        }
    }
}
