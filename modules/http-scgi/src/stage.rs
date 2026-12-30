use std::collections::BTreeMap;
use std::time::Instant;

use cegla_scgi::client::InvalidResponse;
use ferric_core::pipeline::{PipelineError, Stage, StageOutcome};
use ferric_http::access_log::{CustomAccessLogField, custom_access_log_fields};
use ferric_http::span::HttpContextSpanExt;
use ferric_http::{HttpContext, HttpResponse};
use ferric_observability::{
    Event, LogAttributeValue, LogEvent, Measurement, MetricAttributeValue, MetricEvent,
    TraceAttributeValue, UnsignedOrFloat,
};
use http::Response;
use http_body_util::BodyExt;

use crate::config::ScgiConfiguration;
use crate::util::{ConnectedSocket, SendWrapBody};

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ScgiStage;

#[async_trait::async_trait(?Send)]
impl Stage<HttpContext> for ScgiStage {
    fn name(&self) -> &'static str {
        "scgi"
    }

    fn constraints(&self) -> Vec<ferric_core::registry::StageConstraint> {
        vec![
            ferric_core::registry::StageConstraint::Before("reverse_proxy".to_string()),
            ferric_core::registry::StageConstraint::After("forward_proxy".to_string()),
            // Without the forward proxy in the build, nothing else orders these.
            ferric_core::registry::StageConstraint::After("client_ip_from_header".to_string()),
            ferric_core::registry::StageConstraint::After("https_redirect".to_string()),
            ferric_core::registry::StageConstraint::After("http_response".to_string()),
            ferric_core::registry::StageConstraint::After("abuse_protection".to_string()),
            ferric_core::registry::StageConstraint::After("rate_limit".to_string()),
            ferric_core::registry::StageConstraint::After("basicauth".to_string()),
            ferric_core::registry::StageConstraint::After("forwarded_auth".to_string()),
        ]
    }

    fn is_applicable(
        &self,
        config: Option<&ferric_core::config::ServerConfigurationBlock>,
    ) -> bool {
        config.is_some_and(|b| b.has_directive("scgi"))
    }

    async fn run(&self, ctx: &mut HttpContext) -> Result<StageOutcome, PipelineError> {
        let Some(config) = ScgiConfiguration::from_http_ctx(ctx) else {
            return Ok(StageOutcome::Continue);
        };

        let Some(request) = ctx.req.take() else {
            return Ok(StageOutcome::Continue);
        };

        let Some(mut request) =
            ferric_http::cgi::with_content_length(ctx, request, config.request_buffer).await
        else {
            return Ok(StageOutcome::Stop);
        };
        ferric_http::connection::remove_connection_headers(request.headers_mut());
        ferric_http::cgi::remove_ambiguous_headers(request.headers_mut());

        if let Some(tc) = ctx.get::<ferric_http::trace_context::TraceContextKey>() {
            ferric_http::trace_context::inject_trace_headers(request.headers_mut(), tc);
        }

        let env_builder = build_environment(ctx, &request, &config.environment);
        ferric_http::cgi::remove_overridden_headers(
            request.headers_mut(),
            config.environment.keys(),
        );
        ferric_http::cgi::remove_credentials(
            ctx,
            request.headers_mut(),
            config.passes_authorization,
        );

        let scgi_to_fixed = if let Some(stripped) = config.backend_server.strip_prefix("unix:///") {
            // hyper::Uri fails to parse a string if there is an empty authority, so add an "ignore" authority to Unix socket URLs
            &format!("unix://ignore/{stripped}")
        } else {
            &config.backend_server
        };

        let request_start = Instant::now();

        let scgi_to_url = scgi_to_fixed
            .parse::<http::Uri>()
            .map_err(|e| PipelineError::custom(e.to_string()))?;
        let scheme_str = scgi_to_url.scheme_str();

        let (connect_result, upstream_address) = match scheme_str {
            Some("tcp") => {
                let Some(host) = scgi_to_url.host() else {
                    return Err(PipelineError::custom(
                        "The SCGI URL doesn't include the host",
                    ));
                };

                let Some(port) = scgi_to_url.port_u16() else {
                    return Err(PipelineError::custom(
                        "The SCGI URL doesn't include the port",
                    ));
                };

                let addr = format!("{host}:{port}");
                ctx.waits_for_backend = true;
                (ConnectedSocket::connect_tcp(&addr).await, addr)
            }
            Some("unix") => {
                let path = scgi_to_url.path();
                ctx.waits_for_backend = true;
                (ConnectedSocket::connect_unix(path).await, path.to_string())
            }
            _ => {
                return Err(PipelineError::custom(
                    "Only TCP and Unix socket URLs are supported.",
                ));
            }
        };
        ctx.waits_for_backend = false;
        let connected_socket = match connect_result {
            Ok(socket) => socket,
            Err(err) if is_service_unavailable(&err) => {
                let failure = Failure::ServiceUnavailable(&err);
                respond_with_failure(ctx, &failure, upstream_address, scgi_to_fixed);
                // The 503 is the response; later stages must not replace it.
                return Ok(StageOutcome::Stop);
            }
            Err(err) => return Err(PipelineError::custom(err.to_string())),
        };

        // The SCGI client future is large, so it lives on the heap instead of in this stage's future.
        ctx.waits_for_backend = true;
        let answer = Box::pin(cegla_scgi::client::client_handle_scgi(
            request,
            connected_socket,
            env_builder,
        ))
        .await;
        ctx.waits_for_backend = false;
        let response = match answer {
            Ok(response) => response,
            Err(err) => return failed_exchange(ctx, &err, upstream_address, scgi_to_fixed),
        };

        let (parts, body) = response.into_parts();
        let response = Response::from_parts(parts, SendWrapBody::new(body).boxed_unsync());

        let status_code = response.status().as_u16();
        ctx.res = Some(HttpResponse::Custom(response));

        record_success(
            ctx,
            status_code,
            request_start.elapsed().as_secs_f64(),
            scgi_to_fixed,
        );

        Ok(StageOutcome::Stop)
    }
}

/// Unit of the request counters, kept out of `run` because a literal `{request}` next to a
/// `request` binding looks like a missed format argument.
const REQUEST_UNIT: &str = "{request}";

fn build_environment<B>(
    ctx: &HttpContext,
    request: &http::Request<B>,
    environment: &BTreeMap<String, String>,
) -> cegla_scgi::client::CgiBuilder {
    let original_request_uri = ctx.original_uri.as_ref().unwrap_or_else(|| request.uri());
    let mut env_builder = cegla_scgi::client::CgiBuilder::new();

    if let Some(auth_user) = ctx.auth_user.as_deref() {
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

    if let Some(server_administrator_email) = ctx
        .configuration
        .get_value("admin_email", true)
        .and_then(|v| v.as_string_with_interpolations(ctx))
    {
        env_builder = env_builder.server_admin(server_administrator_email);
    }

    if ctx.encrypted {
        env_builder = env_builder.https();
    }

    env_builder = env_builder
        .server("Ferric".to_string())
        .whole_path_info(ferric_http::cgi::whole_path_info(request.uri()))
        .request_uri(original_request_uri);

    if let Some(addr) = ctx.local_address {
        env_builder = env_builder.server_address(std::net::SocketAddr::new(
            addr.ip().to_canonical(),
            addr.port(),
        ));
    }
    if let Some(addr) = ctx.remote_address {
        env_builder = env_builder.client_address(std::net::SocketAddr::new(
            addr.ip().to_canonical(),
            addr.port(),
        ));
    }

    if let Some(name) = ferric_http::cgi::server_name(ctx, request.headers()) {
        env_builder = env_builder.hostname(name);
    }

    for (env_var_key, env_var_value) in environment {
        env_builder = env_builder.var(env_var_key, env_var_value.clone());
    }

    env_builder
}

/// Returns whether a connect error means the backend is down, which is answered with a 503.
fn is_service_unavailable(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::NotFound
            | std::io::ErrorKind::HostUnreachable
    )
}

/// Answers with a 502 if the application sent an invalid response.
///
/// # Errors
///
/// Returns any other error of the exchange.
fn failed_exchange(
    ctx: &mut HttpContext,
    err: &std::io::Error,
    upstream_address: String,
    backend_url: &str,
) -> Result<StageOutcome, PipelineError> {
    if !InvalidResponse::is_reason_of(err) {
        return Err(PipelineError::custom(err.to_string()));
    }
    let failure = Failure::InvalidResponse(err);
    respond_with_failure(ctx, &failure, upstream_address, backend_url);
    Ok(StageOutcome::Stop)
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
            Self::ServiceUnavailable(_) => "SCGI service unavailable",
            Self::InvalidResponse(_) => "SCGI response invalid",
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
fn respond_with_failure(
    ctx: &mut HttpContext,
    failure: &Failure<'_>,
    upstream_address: String,
    backend_url: &str,
) {
    ctx.events.emit(Event::Log(LogEvent {
        level: ferric_observability::LogLevel::Error,
        message: failure.message(),
        summary: failure.summary().into(),
        target: "ferric-http-scgi",
        attributes: vec![(
            "upstream.address",
            LogAttributeValue::String(upstream_address),
        )],
        trace_context: ferric_http::trace_context::current_event_trace_context(ctx),
    }));
    ctx.events.emit(Event::Metric(MetricEvent {
        name: "ferric.scgi.failures",
        attributes: vec![
            (
                "error.type",
                MetricAttributeValue::StaticStr(failure.error_type()),
            ),
            (
                "ferric.scgi.backend_url",
                MetricAttributeValue::String(backend_url.to_string()),
            ),
        ],
        measurement: Measurement::Counter(UnsignedOrFloat::U64(1)),
        unit: Some(REQUEST_UNIT),
        description: Some(
            "Number of SCGI requests that failed before a backend \
            response was returned.",
        ),
        trace_context: ferric_http::trace_context::current_event_trace_context(ctx),
    }));
    ctx.res = Some(HttpResponse::BuiltinError(failure.status(), None));
    ctx.get_span_attributes().insert(
        "error.type",
        TraceAttributeValue::StaticStr(failure.error_type()),
    );
    ctx.get_span_attributes().insert(
        "http.response.status_code",
        TraceAttributeValue::I64(i64::from(failure.status())),
    );
    ctx.get_span_attributes().insert(
        "ferric.scgi.backend_url",
        TraceAttributeValue::String(backend_url.to_string()),
    );
    custom_access_log_fields(ctx).insert(
        "ferric.scgi.backend_url".into(),
        CustomAccessLogField::String(backend_url.to_string()),
    );
}

/// Emits the duration and request metrics and records the response on the span and access log.
fn record_success(
    ctx: &mut HttpContext,
    status_code: u16,
    upstream_duration: f64,
    backend_url: &str,
) {
    ctx.events.emit(Event::Metric(MetricEvent {
        name: "ferric.scgi.upstream.duration",
        attributes: vec![(
            "ferric.scgi.backend_url",
            MetricAttributeValue::String(backend_url.to_string()),
        )],
        measurement: Measurement::Histogram {
            buckets: None,
            sample: UnsignedOrFloat::F64(upstream_duration),
        },
        unit: Some("s"),
        description: Some("Duration of SCGI upstream request processing."),
        trace_context: ferric_http::trace_context::current_event_trace_context(ctx),
    }));
    ctx.events.emit(Event::Metric(MetricEvent {
        name: "ferric.scgi.requests",
        attributes: vec![],
        measurement: Measurement::Counter(UnsignedOrFloat::U64(1)),
        unit: Some(REQUEST_UNIT),
        description: Some("Number of SCGI requests processed."),
        trace_context: ferric_http::trace_context::current_event_trace_context(ctx),
    }));

    ctx.get_span_attributes().insert(
        "http.response.status_code",
        TraceAttributeValue::I64(i64::from(status_code)),
    );
    ctx.get_span_attributes().insert(
        "ferric.scgi.backend_url",
        TraceAttributeValue::String(backend_url.to_string()),
    );
    custom_access_log_fields(ctx).insert(
        "ferric.scgi.backend_url".into(),
        CustomAccessLogField::String(backend_url.to_string()),
    );
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::io::{Read, Write};
    use std::sync::Arc;

    use ferric_core::config::{
        ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationValue,
    };
    use http_body_util::Empty;

    use super::*;

    struct NamedStage(&'static str);

    #[async_trait::async_trait(?Send)]
    impl Stage<HttpContext> for NamedStage {
        fn name(&self) -> &str {
            self.0
        }

        async fn run(&self, _ctx: &mut HttpContext) -> Result<StageOutcome, PipelineError> {
            Ok(StageOutcome::Continue)
        }
    }

    // Requirement: the application gets a request only after the access checks, also in a build
    // without the forward proxy, which orders them otherwise.
    #[test]
    fn access_checks_run_before_the_application() {
        let registry = ferric_core::registry::StageRegistry::<HttpContext>::new();
        registry.register(|| Arc::new(ScgiStage));
        for name in ["basicauth", "forwarded_auth", "http_response"] {
            registry.register(move || Arc::new(NamedStage(name)));
        }
        let order: Vec<String> = registry
            .get_ordered_factories()
            .unwrap()
            .iter()
            .map(|factory| factory().name().to_string())
            .collect();
        assert_eq!(order.last().unwrap(), "scgi", "{order:?}");
    }

    /// Runs the stage against a local backend and returns the variables that it received.
    fn variables_sent(headers: &[(&'static str, &str)]) -> HashMap<String, String> {
        variables_sent_after(headers, |_ctx| {})
    }

    /// Like `variables_sent`, for a request that `prepare` has changed.
    fn variables_sent_after(
        headers: &[(&'static str, &str)],
        prepare: impl FnOnce(&mut HttpContext),
    ) -> HashMap<String, String> {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let backend = format!("tcp://{}", listener.local_addr().unwrap());
        let received = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut length = String::new();
            let mut byte = [0];
            loop {
                socket.read_exact(&mut byte).unwrap();
                if byte == *b":" {
                    break;
                }
                length.push(char::from(byte[0]));
            }
            let mut netstring = vec![0; length.parse::<usize>().unwrap() + 1];
            socket.read_exact(&mut netstring).unwrap();
            socket
                .write_all(b"Status: 200 OK\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
            netstring
        });

        let mut request = http::Request::new(
            Empty::new()
                .map_err(|never: std::convert::Infallible| match never {})
                .boxed_unsync(),
        );
        for (name, value) in headers {
            request.headers_mut().append(*name, value.parse().unwrap());
        }
        let mut ctx = HttpContext::default();
        ctx.req = Some(request);
        ctx.hostname = Some("*.example.com".to_string());
        ctx.configuration
            .add_layer(Arc::new(ServerConfigurationBlock {
                directives: Arc::new(
                    std::iter::once((
                        "scgi".to_string(),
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
        prepare(&mut ctx);
        zincio::RuntimeBuilder::new()
            .build()
            .unwrap()
            .block_on(async move {
                ScgiStage.run(&mut ctx).await.unwrap();
            });

        let netstring = received.join().unwrap();
        let fields: Vec<_> = netstring
            .split(|&byte| byte == 0)
            .map(|field| String::from_utf8(field.to_vec()).unwrap())
            .collect();
        fields
            .as_chunks()
            .0
            .iter()
            .map(|[name, value]| (name.clone(), value.clone()))
            .collect()
    }

    #[test]
    fn a_header_with_an_underscore_does_not_reach_the_backend() {
        let variables = variables_sent(&[
            ("remote-user", "alice"),
            ("remote_user", "admin"),
            ("proxy", "http://attacker.example"),
        ]);
        assert_eq!(variables["HTTP_REMOTE_USER"], "alice");
        assert!(!variables.contains_key("HTTP_PROXY"));
    }

    /// Turns `pass_authorization` on in the `scgi` block.
    fn pass_authorization(ctx: &mut HttpContext) {
        let scgi = Arc::make_mut(&mut ctx.configuration.layers)
            .iter_mut()
            .flat_map(|layer| Arc::make_mut(&mut Arc::make_mut(layer).directives).values_mut());
        for block in scgi.flatten().filter_map(|entry| entry.children.as_mut()) {
            Arc::make_mut(&mut block.directives).insert(
                "pass_authorization".to_owned(),
                vec![ServerConfigurationDirectiveEntry {
                    args: Vec::new(),
                    children: None,
                    span: None,
                }],
            );
        }
    }

    // Requirement: RFC 3875 section 4.1.18, the application does not get the password that Ferric
    // checked itself, unless `pass_authorization` asks for it. `AUTH_TYPE` and `REMOTE_USER` name
    // the user.
    #[test]
    fn a_checked_password_does_not_reach_the_backend() {
        use ferric_http::credentials::AcceptedCredentials;

        let password = "Basic YTpi";
        for (is_checked, passes, expected) in [
            (true, false, None),
            (true, true, Some(password)),
            (false, false, Some(password)),
        ] {
            let variables = variables_sent_after(
                &[
                    ("authorization", password),
                    ("proxy-authorization", password),
                ],
                |ctx| {
                    if passes {
                        pass_authorization(ctx);
                    }
                    if is_checked {
                        ctx.auth_user = Some("alice".to_owned());
                        ctx.insert::<AcceptedCredentials>(http::header::AUTHORIZATION);
                    }
                },
            );
            let value = |name: &str| variables.get(name).map(String::as_str);
            assert_eq!(value("HTTP_AUTHORIZATION"), expected);
            assert_eq!(value("HTTP_PROXY_AUTHORIZATION"), None);
            assert_eq!(value("AUTH_TYPE"), is_checked.then_some("Basic"));
            assert_eq!(value("REMOTE_USER"), is_checked.then_some("alice"));
        }
    }

    // Requirement: RFC 9110 section 7.6.1, the headers for the connection between the client and
    // Ferric go no further. A header with a similar name is not one of them.
    #[test]
    fn connection_headers_do_not_reach_the_backend() {
        let mut names: Vec<String> = variables_sent(&[
            ("connection", "keep-alive, upgrade"),
            ("keep-alive", "timeout=5"),
            ("proxy-connection", "keep-alive"),
            ("te", "trailers"),
            ("trailer", "x-digest"),
            ("upgrade", "websocket"),
            ("upgrade-insecure-requests", "1"),
        ])
        .into_keys()
        .filter(|name| name.starts_with("HTTP_"))
        .collect();
        names.sort_unstable();
        assert_eq!(names, ["HTTP_UPGRADE_INSECURE_REQUESTS", "HTTP_X_FOO"]);
    }

    #[test]
    fn the_server_name_is_the_requested_host() {
        let variables = variables_sent(&[("host", "a.example.com:8080")]);
        assert_eq!(variables["SERVER_NAME"], "a.example.com");
        assert_eq!(variables["SERVER_SOFTWARE"], "Ferric");
    }

    // Requirement: RFC 3875 sections 4.1.5 and 4.1.13. The application gets every path, so
    // `SCRIPT_NAME` is set but empty, and `PATH_INFO` is the whole decoded path.
    #[test]
    fn the_backend_gets_the_path() {
        let variables = variables_sent_after(&[], |ctx| {
            *ctx.req.as_mut().unwrap().uri_mut() = "/a%20b/users?q=%20".parse().unwrap();
        });
        assert_eq!(variables["SCRIPT_NAME"], "");
        assert_eq!(variables["PATH_INFO"], "/a b/users");
        assert_eq!(variables["REQUEST_URI"], "/a%20b/users?q=%20");
        assert_eq!(variables["QUERY_STRING"], "q=%20");
    }

    #[test]
    fn a_client_cannot_change_a_configured_variable() {
        let variables = variables_sent(&[("x-foo", "client")]);
        assert_eq!(variables["HTTP_X_FOO"], "operator");
    }
}
