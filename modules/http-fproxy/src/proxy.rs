//! Core forward proxy logic: CONNECT tunneling, HTTP forwarding, and ACL enforcement.

use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::time::{Duration, Instant};

use bytes::Bytes;
use ferric_http::HttpContext;
use ferric_http::backend::{BoundedReads, on_interim_response};
use ferric_http::connection::{remove_response_connection_fields, remove_transfer_coding};
use ferric_http::credentials::AcceptedCredentials;
use ferric_http::forwarding::{NextHop, add_via, count_down_max_forwards};
use ferric_http::tunnel::{EndCause, TunnelLimits, copy_tunnel};
use ferric_observability::{
    CompositeEventSink, Event, LogAttributeValue, LogEvent, LogLevel, Measurement,
    MetricAttributeValue, MetricEvent, UnsignedOrFloat,
};
use http::{HeaderName, HeaderValue, Request, Response, StatusCode, Uri, Version, header};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Empty};
use tokio::io::{AsyncRead, AsyncWrite};
use zincio::net::{PollTcpStream, TcpStream};
use zincio_http::ServerWideOptions;
use zincio_hyper::ZincioIo;

use crate::config::{ForwardProxyConfig, domain_matches, ip_denied, port_allowed};
use crate::error::{ConnectErrorKind, ForwardErrorKind, ForwardProxyError};

const LOG_TARGET: &str = "ferric-http-fproxy";

/// How long it may take to connect to a target, with all of its addresses.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Type alias for the HTTP request body used by Ferric's HTTP pipeline.
type HttpBody = UnsyncBoxBody<Bytes, std::io::Error>;

/// Result of a forward proxy operation.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum ForwardProxyResult {
    /// Request was handled (response is set, pipeline should stop).
    Handled(ForwardProxyMode),
    /// Request is not a forward proxy request (pipeline should continue).
    PassThrough,
}

/// How a forward proxy request is served.
#[derive(Clone, Copy)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum ForwardProxyMode {
    /// A CONNECT request answered with a TCP tunnel.
    Tunnel,
    /// An absolute-form request forwarded to the origin.
    Forward,
}

impl ForwardProxyMode {
    /// The `ferric.fproxy.mode` value on spans and access logs.
    pub(crate) const fn span_name(self) -> &'static str {
        match self {
            Self::Tunnel => "tunnel",
            Self::Forward => "proxy",
        }
    }

    /// The `ferric.forward_proxy.mode` value on metrics.
    const fn metric_name(self) -> &'static str {
        match self {
            Self::Tunnel => "connect",
            Self::Forward => "request",
        }
    }
}

/// Execute forward proxy logic for an incoming request.
///
/// This function:
/// 1. Determines if the request is a forward proxy request (absolute URI or CONNECT)
/// 2. Evaluates ACLs (domain, port, IP)
/// 3. Executes the proxy (CONNECT tunneling or HTTP forwarding)
///
/// ACL, DNS and backend failures are answered with an error response and
/// `ForwardProxyResult::Handled`.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime and never move between threads"
)]
pub(crate) async fn execute_forward_proxy(
    ctx: &mut HttpContext,
    config: &ForwardProxyConfig,
) -> ForwardProxyResult {
    let Some(req) = ctx.req.take() else {
        return ForwardProxyResult::PassThrough;
    };

    let is_connect = req.method() == hyper::Method::CONNECT;
    let is_proxy_request = is_connect || uri_has_host(req.uri());

    if !is_proxy_request {
        ctx.req = Some(req);
        return ForwardProxyResult::PassThrough;
    }

    if is_connect {
        if !config.connect_method {
            respond_error(
                ctx,
                ForwardProxyMode::Tunnel,
                &ForwardProxyError::ConnectDisabled,
                403,
                "connect_disabled",
            );
            return ForwardProxyResult::Handled(ForwardProxyMode::Tunnel);
        }
        return handle_connect(ctx, req, config).await;
    }

    handle_http_forward(ctx, req, config).await
}

fn uri_has_host(uri: &Uri) -> bool {
    uri.host().is_some()
}

/// Logs `err`, answers with a built-in error page for `status` and counts the outcome.
fn respond_error(
    ctx: &mut HttpContext,
    mode: ForwardProxyMode,
    err: &ForwardProxyError,
    status: u16,
    result: &'static str,
) {
    emit_error_log(ctx, err);
    ctx.res = Some(ferric_http::HttpResponse::BuiltinError(status, None));
    emit_forward_proxy_metric(ctx, mode, result, status, None);
}

/// Like [`respond_error`], for a target that cannot be connected to.
fn respond_connect_error(
    ctx: &mut HttpContext,
    mode: ForwardProxyMode,
    err: &ForwardProxyError,
    status: StatusCode,
) {
    let status = status.as_u16();
    emit_error_log(ctx, err);
    ctx.res = Some(ferric_http::HttpResponse::BuiltinError(status, None));
    emit_forward_proxy_metric(
        ctx,
        mode,
        err.error_type(),
        status,
        Some(err.error_type().to_string()),
    );
}

/// Applies the port and domain ACLs, then resolves `host` and applies the IP deny list.
///
/// Returns the addresses to connect to, or `None` after answering with an error response.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime and never move between threads"
)]
async fn check_acl_and_resolve(
    ctx: &mut HttpContext,
    mode: ForwardProxyMode,
    host: &str,
    port: u16,
    config: &ForwardProxyConfig,
) -> Option<Vec<SocketAddr>> {
    if !port_allowed(&config.allow_ports, port) {
        respond_error(
            ctx,
            mode,
            &ForwardProxyError::PortDenied { port },
            403,
            "acl_denied",
        );
        return None;
    }

    if !domain_matches(&config.allow_domains, host) {
        let err = ForwardProxyError::DomainDenied {
            domain: host.to_string(),
        };
        respond_error(ctx, mode, &err, 403, "acl_denied");
        return None;
    }

    let resolved_ips = match resolve_and_validate_ip(ctx, host, &config.deny_ips).await {
        Ok(Some(ips)) => ips,
        Ok(None) => {
            let err = ForwardProxyError::DnsUnresolved(host.to_string());
            respond_error(ctx, mode, &err, 403, "dns_unresolved");
            return None;
        }
        Err(err) => {
            let status = err.http_status_hint().unwrap_or(403);
            let result = match &err {
                ForwardProxyError::DnsUnresolved(_) => "dns_unresolved",
                ForwardProxyError::DnsUnavailable(_) => "dns_unavailable",
                ForwardProxyError::DnsDeniedIp { .. }
                | ForwardProxyError::ConnectDisabled
                | ForwardProxyError::BadConnectRequest
                | ForwardProxyError::PortDenied { .. }
                | ForwardProxyError::DomainDenied { .. }
                | ForwardProxyError::UnsupportedScheme(_)
                | ForwardProxyError::MissingHost
                | ForwardProxyError::ConnectError { .. }
                | ForwardProxyError::ForwardError { .. } => "acl_denied",
            };
            respond_error(ctx, mode, &err, status, result);
            return None;
        }
    };
    Some(
        resolved_ips
            .into_iter()
            .map(|ip| SocketAddr::new(ip, port))
            .collect(),
    )
}

#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime and never move between threads"
)]
async fn handle_connect(
    ctx: &mut HttpContext,
    request: Request<HttpBody>,
    config: &ForwardProxyConfig,
) -> ForwardProxyResult {
    // There is no default port (RFC 9110 section 9.3.6).
    let Some((host, port)) = request
        .uri()
        .host()
        .zip(request.uri().port_u16())
        .filter(|&(host, port)| !host.is_empty() && port != 0)
    else {
        respond_error(
            ctx,
            ForwardProxyMode::Tunnel,
            &ForwardProxyError::BadConnectRequest,
            400,
            "bad_request",
        );
        return ForwardProxyResult::Handled(ForwardProxyMode::Tunnel);
    };

    let connect_address = format!("{host}:{port}");
    let host = host
        .strip_prefix('[')
        .and_then(|address| address.strip_suffix(']'))
        .unwrap_or(host);

    let Some(socket_addrs) =
        check_acl_and_resolve(ctx, ForwardProxyMode::Tunnel, host, port, config).await
    else {
        return ForwardProxyResult::Handled(ForwardProxyMode::Tunnel);
    };

    // A success tells the client that the target is connected (RFC 9110 section 9.3.6).
    let target = match connect_to_target(ctx, &connect_address, &socket_addrs).await {
        Ok(target) => target,
        Err(error) => {
            let status = if error.kind() == std::io::ErrorKind::TimedOut {
                StatusCode::GATEWAY_TIMEOUT
            } else {
                StatusCode::BAD_GATEWAY
            };
            let error = ForwardProxyError::ConnectError {
                target: connect_address,
                kind: ConnectErrorKind::Connect {
                    error: error.to_string(),
                },
            };
            respond_connect_error(ctx, ForwardProxyMode::Tunnel, &error, status);
            return ForwardProxyResult::Handled(ForwardProxyMode::Tunnel);
        }
    };

    let mut request = request;
    let Some(upgrade_future) = zincio_http::prepare_upgrade(&mut request) else {
        let error = ForwardProxyError::ConnectError {
            target: connect_address,
            kind: ConnectErrorKind::Upgrade,
        };
        respond_connect_error(
            ctx,
            ForwardProxyMode::Tunnel,
            &error,
            StatusCode::BAD_GATEWAY,
        );
        return ForwardProxyResult::Handled(ForwardProxyMode::Tunnel);
    };
    zincio::spawn_detached(run_tunnel(Tunnel {
        request,
        upgrade_future,
        target,
        connect_address,
        limits: TunnelLimits::new(config.tunnel_timeout),
        events: ctx.events.clone(),
        trace_context: ferric_http::trace_context::current_event_trace_context(ctx),
    }));

    ctx.extensions
        .insert::<ferric_http::connection::OpensTunnel>(());
    ctx.res = Some(ferric_http::HttpResponse::Custom(empty_response(
        StatusCode::OK,
    )));
    emit_forward_proxy_metric(
        ctx,
        ForwardProxyMode::Tunnel,
        "tunnel_established",
        200,
        None,
    );
    ForwardProxyResult::Handled(ForwardProxyMode::Tunnel)
}

/// Everything the CONNECT tunnel task needs.
struct Tunnel<U> {
    /// The CONNECT request, kept alive until the tunnel ends.
    request: Request<HttpBody>,
    /// Resolves to the upgraded client connection.
    upgrade_future: U,
    /// The connection to the CONNECT target.
    target: PollTcpStream,
    /// The CONNECT target as the client sent it.
    connect_address: String,
    limits: TunnelLimits,
    /// Event sink for logs and metrics.
    events: CompositeEventSink,
    /// Trace context of the request.
    trace_context: Option<ferric_observability::EventTraceContext>,
}

/// Records a failed client upgrade or copy as a log and a metric.
fn report_tunnel_error(
    events: &CompositeEventSink,
    trace_context: Option<ferric_observability::EventTraceContext>,
    connect_address: &str,
    kind: ConnectErrorKind,
    result: &'static str,
) {
    let err = ForwardProxyError::ConnectError {
        target: connect_address.to_string(),
        kind,
    };
    emit_error_log_to_events(events, &err, trace_context.clone());
    emit_forward_proxy_metric_to_events(
        events,
        ForwardProxyMode::Tunnel,
        result,
        502,
        Some(result.to_string()),
        trace_context,
    );
}

/// Waits for the client upgrade, and copies bytes both ways until both sides have ended, or nothing
/// comes for as long as the limits allow (RFC 9110 section 9.3.6).
#[expect(
    clippy::future_not_send,
    reason = "zincio sockets belong to one thread-per-core runtime and never move between threads"
)]
async fn run_tunnel<U>(tunnel: Tunnel<U>)
where
    U: std::future::Future<Output = Option<zincio_http::Upgraded>>,
{
    let Tunnel {
        request,
        upgrade_future,
        mut target,
        connect_address,
        limits,
        events,
        trace_context,
    } = tunnel;

    let Some(mut upgraded) = upgrade_future.await else {
        report_tunnel_error(
            &events,
            trace_context,
            &connect_address,
            ConnectErrorKind::Upgrade,
            "upgrade_failed",
        );
        return;
    };

    let end = copy_tunnel(&mut upgraded, &mut target, limits).await;
    if !matches!(end.cause, EndCause::Closed) {
        // The client may not take this for the end of the data (RFC 9113 section 8.5).
        upgraded.abort();
        // Nor may the target. A complete upload has to arrive (RFC 9110 section 9.3.6).
        if !end.is_upload_complete {
            ferric_core::tcp::reset_on_close(&target);
        }
    }
    let failure = match end.cause {
        EndCause::Closed => None,
        EndCause::Silent => {
            emit_silent_tunnel_log(&events, &connect_address, trace_context.clone());
            None
        }
        EndCause::Failed(failure) => Some(failure),
    };
    match failure {
        None => {
            emit_forward_proxy_metric_to_events(
                &events,
                ForwardProxyMode::Tunnel,
                "tunnel_closed",
                200,
                None,
                trace_context,
            );
        }
        Some(failure) => {
            report_tunnel_error(
                &events,
                trace_context,
                &connect_address,
                ConnectErrorKind::Copy {
                    error: failure.to_string(),
                },
                "tunnel_error",
            );
        }
    }

    drop(request);
}

/// Returns `Some(error)` when the scheme of an absolute-form request is not `http`.
fn unsupported_scheme(uri: &Uri) -> Option<ForwardProxyError> {
    match uri.scheme_str() {
        Some("http") | None => None, // none means relative URI with host, still valid
        Some(other) => Some(ForwardProxyError::UnsupportedScheme(other.to_string())),
    }
}

/// Status for a failed backend connect: 503 when the backend is down, 504 on timeout, else 502.
fn connect_error_status(err: &std::io::Error) -> StatusCode {
    let kind = err.kind();
    if matches!(
        kind,
        std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::NotFound
            | std::io::ErrorKind::HostUnreachable
    ) {
        StatusCode::SERVICE_UNAVAILABLE
    } else if kind == std::io::ErrorKind::TimedOut {
        StatusCode::GATEWAY_TIMEOUT
    } else {
        StatusCode::BAD_GATEWAY
    }
}

/// Connects to the target of a request, whose addresses the deny list allows.
///
/// # Errors
///
/// Returns the error for the last address, which is `TimedOut` if it did not answer in time.
#[expect(
    clippy::future_not_send,
    reason = "zincio sockets belong to one thread-per-core runtime and never move between threads"
)]
async fn connect_to_target(
    ctx: &HttpContext,
    target: &str,
    addresses: &[SocketAddr],
) -> std::io::Result<PollTcpStream> {
    let stream = connect_within(CONNECT_TIMEOUT, addresses, async |address| {
        TcpStream::connect(address).await
    })
    .await?;
    ferric_core::tcp::enable_keepalive(&stream);
    if let Err(err) = stream.set_nodelay(true) {
        emit_log_with_attrs(
            ctx,
            LogLevel::Warn,
            "Forward proxy: cannot set TCP_NODELAY",
            &format!("Forward proxy: cannot set TCP_NODELAY for {target}: {err}"),
            vec![
                (
                    "upstream.address",
                    LogAttributeValue::String(target.to_string()),
                ),
                ("error.message", LogAttributeValue::String(err.to_string())),
            ],
        );
    }
    stream.into_poll()
}

/// Connects with `connect` to the first of `addresses` that answers. Each one gets its share of the
/// time that is left, so that one without an answer does not use up the time of the others.
#[expect(
    clippy::future_not_send,
    reason = "zincio sockets belong to one thread-per-core runtime and never move between threads"
)]
async fn connect_within<S>(
    limit: Duration,
    addresses: &[SocketAddr],
    connect: impl AsyncFn(SocketAddr) -> std::io::Result<S>,
) -> std::io::Result<S> {
    let start = Instant::now();
    let mut last_error = std::io::Error::from(std::io::ErrorKind::TimedOut);
    for (&address, addresses_left) in addresses.iter().zip((1..=addresses.len()).rev()) {
        let time_left = limit.saturating_sub(start.elapsed());
        let share = time_left / u32::try_from(addresses_left).unwrap_or(u32::MAX);
        last_error = match zincio::time::timeout(share, connect(address)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(error)) => error,
            Err(_) => std::io::ErrorKind::TimedOut.into(),
        };
    }
    Err(last_error)
}

/// Rewrites an absolute-form request into origin form for the backend, sets `Host` to the host
/// that the ACLs allowed (RFC 9112 section 3.2.2) and strips hop-by-hop headers.
///
/// # Errors
///
/// Returns an error when the path and query do not form a valid URI, or the host is not a valid
/// header value.
fn rewrite_for_backend(
    parts: &mut http::request::Parts,
    config: &ForwardProxyConfig,
) -> Result<(), http::Error> {
    let host = match (parts.uri.host(), parts.uri.port()) {
        (Some(host), Some(port)) => HeaderValue::try_from(format!("{host}:{port}"))?,
        (Some(host), None) => HeaderValue::try_from(host)?,
        (None, _) => HeaderValue::from_static(""),
    };
    // Unless `rewrite` has set another path.
    let is_server_wide = parts.extensions.get::<ServerWideOptions>().is_some()
        && parts
            .uri
            .path_and_query()
            .is_none_or(|target| target == "/");
    let request_path = if is_server_wide {
        "*"
    } else {
        parts.uri.path()
    };
    let query = parts.uri.query().map_or_default(|q| format!("?{q}"));

    parts.uri = Uri::from_str(&format!("{request_path}{query}"))?;

    // RFC 9110 section 7.6.1. Upgrades are not forwarded, because clients use CONNECT for them.
    let connection_options: Vec<HeaderName> =
        ferric_http::field_list::token_list_of_lines(parts.headers.get_all(header::CONNECTION))
            .into_iter()
            .filter_map(|option| HeaderName::from_bytes(option).ok())
            .collect();
    for name in connection_options {
        parts.headers.remove(name);
    }
    for name in [
        HeaderName::from_static("keep-alive"),
        HeaderName::from_static("proxy-connection"),
        header::TRANSFER_ENCODING,
        header::TE,
        header::TRAILER,
        header::UPGRADE,
        header::PROXY_AUTHENTICATE,
    ] {
        parts.headers.remove(name);
    }

    add_via(parts.version, &mut parts.headers);
    parts.version = config.http_version.into();
    parts
        .headers
        .insert(header::CONNECTION, HeaderValue::from_static("close"));
    parts.headers.insert(header::HOST, host);
    Ok(())
}

/// Removes the credentials that the client sent for this proxy.
///
/// `Authorization` is for the origin, unless this server itself accepted the credentials in it.
fn strip_proxy_credentials(headers: &mut http::HeaderMap, accepted: Option<&HeaderName>) {
    headers.remove(header::PROXY_AUTHORIZATION);
    if accepted == Some(&header::AUTHORIZATION) {
        headers.remove(header::AUTHORIZATION);
    }
}

/// Handle an HTTP forwarding request (absolute URI in HTTP/1.x).
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime and never move between threads"
)]
async fn handle_http_forward(
    ctx: &mut HttpContext,
    request: Request<HttpBody>,
    config: &ForwardProxyConfig,
) -> ForwardProxyResult {
    let (mut parts, body) = request.into_parts();

    if let Some(err) = unsupported_scheme(&parts.uri) {
        respond_error(
            ctx,
            ForwardProxyMode::Forward,
            &err,
            400,
            "unsupported_scheme",
        );
        return ForwardProxyResult::Handled(ForwardProxyMode::Forward);
    }

    let Some(host) = parts.uri.host().map(ToString::to_string) else {
        respond_error(
            ctx,
            ForwardProxyMode::Forward,
            &ForwardProxyError::MissingHost,
            400,
            "bad_request",
        );
        return ForwardProxyResult::Handled(ForwardProxyMode::Forward);
    };

    let port = parts.uri.port_u16().unwrap_or(80);

    let Some(socket_addrs) =
        check_acl_and_resolve(ctx, ForwardProxyMode::Forward, &host, port, config).await
    else {
        return ForwardProxyResult::Handled(ForwardProxyMode::Forward);
    };
    let addr = format!("{host}:{port}");

    if count_down_max_forwards(&parts.method, &mut parts.headers) == NextHop::Refused {
        let (status, response) = last_recipient_response(&parts.method);
        emit_forward_proxy_metric(
            ctx,
            ForwardProxyMode::Forward,
            "max_forwards",
            status.as_u16(),
            None,
        );
        ctx.res = Some(response);
        return ForwardProxyResult::Handled(ForwardProxyMode::Forward);
    }

    let stream = match connect_to_target(ctx, &addr, &socket_addrs).await {
        Ok(stream) => stream,
        Err(error) => {
            let status = connect_error_status(&error);
            let error = ForwardProxyError::ForwardError {
                address: addr,
                kind: ForwardErrorKind::Connect {
                    error: error.to_string(),
                },
            };
            respond_connect_error(ctx, ForwardProxyMode::Forward, &error, status);
            return ForwardProxyResult::Handled(ForwardProxyMode::Forward);
        }
    };

    if let Err(err) = rewrite_for_backend(&mut parts, config) {
        let err = ForwardProxyError::from(err);
        emit_error_log(ctx, &err);
        ctx.res = Some(ferric_http::HttpResponse::BuiltinError(502, None));
        emit_forward_proxy_metric(
            ctx,
            ForwardProxyMode::Forward,
            "backend_connect_error",
            502,
            Some("handshake_failed".to_string()),
        );
        return ForwardProxyResult::Handled(ForwardProxyMode::Forward);
    }

    strip_proxy_credentials(&mut parts.headers, ctx.get::<AcceptedCredentials>());

    let mut proxy_request = Request::from_parts(parts, body);
    if let Some(client) = zincio_http::interim_responses(&proxy_request) {
        on_interim_response(&mut proxy_request, move |status, mut headers| {
            // HTTP/1.0 has no interim responses.
            add_via(Version::HTTP_11, &mut headers);
            client.send(status, headers);
        });
    }

    let result = http_proxy_forward(stream, proxy_request, ctx).await;
    let status_code = result.status().as_u16();
    emit_forward_proxy_metric(
        ctx,
        ForwardProxyMode::Forward,
        if status_code >= 400 {
            "backend_error"
        } else {
            "proxied"
        },
        status_code,
        (status_code >= 400).then(|| "backend_error".to_string()),
    );
    ctx.res = Some(ferric_http::HttpResponse::Custom(result));
    ForwardProxyResult::Handled(ForwardProxyMode::Forward)
}

/// The answer to an `OPTIONS` or `TRACE` request that may not be sent on (RFC 9110 section 7.6.2).
fn last_recipient_response(method: &http::Method) -> (StatusCode, ferric_http::HttpResponse) {
    if *method != http::Method::OPTIONS {
        let status = StatusCode::NOT_IMPLEMENTED;
        let response = ferric_http::HttpResponse::BuiltinError(status.as_u16(), None);
        return (status, response);
    }
    let status = StatusCode::OK;
    let mut response = empty_response(status);
    response
        .headers_mut()
        .insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
    (status, ferric_http::HttpResponse::Custom(response))
}

/// Forward an HTTP request to a backend over an established TCP stream.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime and never move between threads"
)]
async fn http_proxy_forward(
    stream: impl AsyncRead + AsyncWrite + Unpin + 'static,
    proxy_request: Request<HttpBody>,
    ctx: &HttpContext,
) -> Response<HttpBody> {
    let io = ZincioIo::new(BoundedReads::new(stream));

    let (mut sender, conn) = match hyper::client::conn::http1::handshake(io).await {
        Ok(data) => data,
        Err(err) => {
            let err = ForwardProxyError::ForwardError {
                address: String::new(),
                kind: ForwardErrorKind::Handshake {
                    error: err.to_string(),
                },
            };
            emit_error_log(ctx, &err);
            return empty_response(StatusCode::BAD_GATEWAY);
        }
    };

    zincio::spawn_detached(async move {
        // A connection error ends the connection; `send_request` reports it to the caller.
        let _connection_result = conn.await;
    });

    match sender.send_request(proxy_request).await {
        // Requests go out without `Upgrade`, so that a switch was not asked for (RFC 9110 section
        // 7.8).
        Ok(response) if response.status() == StatusCode::SWITCHING_PROTOCOLS => {
            let err = ForwardProxyError::ForwardError {
                address: String::new(),
                kind: ForwardErrorKind::SendRequest {
                    error: "it switched protocols, which it was not asked to".to_string(),
                },
            };
            emit_error_log(ctx, &err);
            empty_response(StatusCode::BAD_GATEWAY)
        }
        Ok(response) => {
            let (mut parts, body) = response.into_parts();
            remove_transfer_coding(&mut parts.headers);
            remove_response_connection_fields(parts.status, &mut parts.headers);
            add_via(parts.version, &mut parts.headers);
            let body = body.map_err(|e| std::io::Error::other(e.to_string()));
            Response::from_parts(parts, body.boxed_unsync())
        }
        Err(err) => {
            let err = ForwardProxyError::ForwardError {
                address: String::new(),
                kind: ForwardErrorKind::SendRequest {
                    error: err.to_string(),
                },
            };
            emit_error_log(ctx, &err);
            empty_response(StatusCode::BAD_GATEWAY)
        }
    }
}

fn empty_response(status: StatusCode) -> Response<HttpBody> {
    let mut response = Response::new(Empty::new().map_err(|e| match e {}).boxed_unsync());
    *response.status_mut() = status;
    response
}

/// Resolves `host` and checks every address against the deny list.
///
/// Returns `Ok(None)` when the DNS runtime is unavailable or the name has no addresses.
///
/// # Errors
///
/// Returns an error when the lookup fails or any resolved address is denied.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime and never move between threads"
)]
async fn resolve_and_validate_ip(
    ctx: &HttpContext,
    host: &str,
    deny_ips: &[ipnet::IpNet],
) -> Result<Option<Vec<IpAddr>>, ForwardProxyError> {
    if let Some(ip) = crate::inet_aton::convert(host) {
        if ip_denied(deny_ips, ip) {
            return Err(ForwardProxyError::DnsDeniedIp {
                host: host.to_string(),
                ip,
            });
        }
        return Ok(Some(vec![ip]));
    }

    let Some(handle) = crate::try_get_secondary_runtime_handle() else {
        let err = ForwardProxyError::DnsUnavailable(host.to_string());
        emit_error_log(ctx, &err);
        return Ok(None);
    };

    let lookup_target = format!("{host}:0");
    let lookup = handle
        .spawn(async move {
            tokio::net::lookup_host(lookup_target)
                .await
                .map(|addrs| addrs.map(|addr| addr.ip()).collect::<Vec<_>>())
        })
        .await
        .map_err(|_| {
            ForwardProxyError::DnsUnresolved(format!("DNS resolution task panicked for {host}"))
        })?;
    let ips =
        lookup.map_err(|e| ForwardProxyError::DnsUnresolved(format!("DNS lookup failed: {e}")))?;

    if let Some(&ip) = ips.iter().find(|&&ip| ip_denied(deny_ips, ip)) {
        return Err(ForwardProxyError::DnsDeniedIp {
            host: host.to_string(),
            ip,
        });
    }

    if ips.is_empty() {
        let err = ForwardProxyError::DnsUnresolved(host.to_string());
        emit_error_log(ctx, &err);
        return Ok(None);
    }

    Ok(Some(ips))
}

/// Emit a structured log event for a `ForwardProxyError`, using its `summary()`
/// and including the error type as an attribute.
fn emit_error_log(ctx: &HttpContext, err: &ForwardProxyError) {
    let mut attributes = vec![
        ("error.type", LogAttributeValue::StaticStr(err.error_type())),
        ("error.message", LogAttributeValue::String(err.to_string())),
    ];
    match err {
        ForwardProxyError::PortDenied { port } => {
            attributes.push((
                "network.destination.port",
                LogAttributeValue::I64(i64::from(*port)),
            ));
        }
        ForwardProxyError::DomainDenied { domain } => {
            attributes.push((
                "network.destination.name",
                LogAttributeValue::String(domain.clone()),
            ));
        }
        ForwardProxyError::UnsupportedScheme(scheme) => {
            attributes.push(("url.scheme", LogAttributeValue::String(scheme.clone())));
        }
        ForwardProxyError::DnsUnresolved(host)
        | ForwardProxyError::DnsUnavailable(host)
        | ForwardProxyError::DnsDeniedIp { host, .. } => {
            attributes.push(("dns.name", LogAttributeValue::String(host.clone())));
        }
        ForwardProxyError::ConnectError { target, .. } => {
            attributes.push((
                "forward_proxy.target",
                LogAttributeValue::String(target.clone()),
            ));
        }
        ForwardProxyError::ForwardError { address, .. } => {
            attributes.push((
                "upstream.address",
                LogAttributeValue::String(address.clone()),
            ));
        }
        ForwardProxyError::ConnectDisabled
        | ForwardProxyError::BadConnectRequest
        | ForwardProxyError::MissingHost => {}
    }

    let level = match err {
        ForwardProxyError::ConnectDisabled
        | ForwardProxyError::BadConnectRequest
        | ForwardProxyError::PortDenied { .. }
        | ForwardProxyError::DomainDenied { .. }
        | ForwardProxyError::UnsupportedScheme(_)
        | ForwardProxyError::MissingHost
        | ForwardProxyError::DnsUnresolved(_)
        | ForwardProxyError::DnsUnavailable(_)
        | ForwardProxyError::DnsDeniedIp { .. } => LogLevel::Warn,
        ForwardProxyError::ConnectError { kind, .. } => match kind {
            ConnectErrorKind::Upgrade | ConnectErrorKind::Connect { .. } => LogLevel::Error,
            ConnectErrorKind::Copy { .. } => LogLevel::Warn,
        },
        ForwardProxyError::ForwardError { .. } => LogLevel::Error,
    };

    ctx.events.emit(Event::Log(LogEvent {
        level,
        message: err.to_string(),
        summary: err.summary().into(),
        target: LOG_TARGET,
        attributes,
        trace_context: ferric_http::trace_context::current_event_trace_context(ctx),
    }));
}

/// Emit a structured log event for a `ForwardProxyError` to a standalone event sink
/// (used inside spawned tasks where `HttpContext` is not available).
fn emit_error_log_to_events(
    events: &CompositeEventSink,
    err: &ForwardProxyError,
    trace_context: Option<ferric_observability::EventTraceContext>,
) {
    let mut attributes = vec![
        ("error.type", LogAttributeValue::StaticStr(err.error_type())),
        ("error.message", LogAttributeValue::String(err.to_string())),
    ];
    match err {
        ForwardProxyError::ConnectError { target, .. } => {
            attributes.push((
                "forward_proxy.target",
                LogAttributeValue::String(target.clone()),
            ));
        }
        ForwardProxyError::ForwardError { address, .. } => {
            attributes.push((
                "upstream.address",
                LogAttributeValue::String(address.clone()),
            ));
        }
        ForwardProxyError::DnsUnresolved(host)
        | ForwardProxyError::DnsUnavailable(host)
        | ForwardProxyError::DnsDeniedIp { host, .. } => {
            attributes.push(("dns.name", LogAttributeValue::String(host.clone())));
        }
        ForwardProxyError::ConnectDisabled
        | ForwardProxyError::BadConnectRequest
        | ForwardProxyError::PortDenied { .. }
        | ForwardProxyError::DomainDenied { .. }
        | ForwardProxyError::UnsupportedScheme(_)
        | ForwardProxyError::MissingHost => {}
    }

    let level = match err {
        ForwardProxyError::ConnectError { kind, .. } => match kind {
            ConnectErrorKind::Upgrade | ConnectErrorKind::Connect { .. } => LogLevel::Error,
            ConnectErrorKind::Copy { .. } => LogLevel::Warn,
        },
        ForwardProxyError::ForwardError { .. } => LogLevel::Error,
        ForwardProxyError::ConnectDisabled
        | ForwardProxyError::BadConnectRequest
        | ForwardProxyError::PortDenied { .. }
        | ForwardProxyError::DomainDenied { .. }
        | ForwardProxyError::UnsupportedScheme(_)
        | ForwardProxyError::MissingHost
        | ForwardProxyError::DnsUnresolved(_)
        | ForwardProxyError::DnsUnavailable(_)
        | ForwardProxyError::DnsDeniedIp { .. } => LogLevel::Warn,
    };

    events.emit(Event::Log(LogEvent {
        level,
        message: err.to_string(),
        summary: err.summary().into(),
        target: LOG_TARGET,
        attributes,
        trace_context,
    }));
}

fn emit_log_with_attrs(
    ctx: &HttpContext,
    level: LogLevel,
    summary: &'static str,
    message: &str,
    attributes: Vec<(&'static str, LogAttributeValue)>,
) {
    ctx.events.emit(Event::Log(LogEvent {
        level,
        message: message.to_string(),
        summary: summary.into(),
        target: LOG_TARGET,
        attributes,
        trace_context: ferric_http::trace_context::current_event_trace_context(ctx),
    }));
}

fn emit_silent_tunnel_log(
    events: &CompositeEventSink,
    connect_address: &str,
    trace_context: Option<ferric_observability::EventTraceContext>,
) {
    let summary = "Forward proxy: closed a silent tunnel";
    events.emit(Event::Log(LogEvent {
        level: LogLevel::Info,
        message: format!("{summary} to {connect_address}"),
        summary: summary.into(),
        target: LOG_TARGET,
        attributes: vec![(
            "forward_proxy.target",
            LogAttributeValue::String(connect_address.to_owned()),
        )],
        trace_context,
    }));
}

fn emit_forward_proxy_metric(
    ctx: &HttpContext,
    mode: ForwardProxyMode,
    result: &'static str,
    status_code: u16,
    error_type: Option<String>,
) {
    emit_forward_proxy_metric_to_events(
        &ctx.events,
        mode,
        result,
        status_code,
        error_type,
        ferric_http::trace_context::current_event_trace_context(ctx),
    );
}

fn emit_forward_proxy_metric_to_events(
    events: &CompositeEventSink,
    mode: ForwardProxyMode,
    result: &'static str,
    status_code: u16,
    error_type: Option<String>,
    trace_context: Option<ferric_observability::EventTraceContext>,
) {
    let mut attributes = vec![
        (
            "ferric.forward_proxy.mode",
            MetricAttributeValue::StaticStr(mode.metric_name()),
        ),
        (
            "ferric.forward_proxy.result",
            MetricAttributeValue::StaticStr(result),
        ),
        (
            "http.response.status_code",
            MetricAttributeValue::I64(i64::from(status_code)),
        ),
    ];
    if let Some(error_type) = error_type {
        attributes.push(("error.type", MetricAttributeValue::String(error_type)));
    }

    events.emit(Event::Metric(MetricEvent {
        name: "ferric.forward_proxy.requests",
        attributes,
        measurement: Measurement::Counter(UnsignedOrFloat::U64(1)),
        unit: Some("{request}"),
        description: Some("Number of forward proxy requests by mode and outcome."),
        trace_context,
    }));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::UpstreamHttpVersion;

    // Requirement: an address without an answer leaves time for the next one, and a target without
    // any answer fails with a timeout when the time is over.
    #[test]
    fn every_address_gets_a_share_of_the_time() {
        const LIMIT: Duration = Duration::from_millis(400);
        let silent = SocketAddr::from(([192, 0, 2, 1], 443));
        let refusing = SocketAddr::from(([192, 0, 2, 2], 443));
        let open = SocketAddr::from(([192, 0, 2, 3], 443));
        zincio::RuntimeBuilder::new()
            .enable_timer(true)
            .build()
            .unwrap()
            .block_on(async move {
                for (addresses, result) in [
                    (&[open, silent][..], Ok(open)),
                    (&[silent, refusing, open], Ok(open)),
                    (
                        &[silent, refusing],
                        Err(std::io::ErrorKind::ConnectionRefused),
                    ),
                    (&[refusing, silent], Err(std::io::ErrorKind::TimedOut)),
                ] {
                    let start = Instant::now();
                    let connected = connect_within(LIMIT, addresses, async |address| {
                        if address == silent {
                            std::future::pending::<()>().await;
                        }
                        if address == refusing {
                            return Err(std::io::ErrorKind::ConnectionRefused.into());
                        }
                        Ok(address)
                    });
                    let connected = connected.await.map_err(|error| error.kind());
                    assert_eq!(connected, result, "{addresses:?}");
                    assert!(start.elapsed() < LIMIT * 5, "{addresses:?}");
                }
            });
    }

    // Requirement: a response comes in pieces of at most 64 KiB, so that a client
    // that does not read it holds little memory.
    #[test]
    fn a_response_comes_in_pieces_of_64_kib() {
        use std::io::{Read as _, Write as _};

        const LENGTH: usize = 5_000_000;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {LENGTH}\r\n\r\n");
            let response = [head.as_bytes(), &vec![b'a'; LENGTH]].concat();
            assert!(stream.read(&mut [0; 1024]).unwrap() > 0);
            stream.write_all(&response).unwrap();
        });
        zincio::RuntimeBuilder::new()
            .build()
            .unwrap()
            .block_on(async move {
                let stream = TcpStream::connect(address).await.unwrap();
                let request = Request::new(Empty::new().map_err(|e| match e {}).boxed_unsync());
                let stream = stream.into_poll().unwrap();
                let response = http_proxy_forward(stream, request, &HttpContext::default()).await;
                let mut body = response.into_body();
                let (mut received, mut longest) = (0, 0);
                while let Some(frame) = body.frame().await {
                    let length = frame.unwrap().into_data().unwrap().len();
                    received += length;
                    longest = longest.max(length);
                    // The backend fills the socket again.
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                assert_eq!(received, LENGTH);
                assert!(longest <= 64 * 1024, "{longest}");
            });
    }

    fn absolute_form_parts(headers: &[(&str, &str)]) -> http::request::Parts {
        let mut builder = Request::builder().uri("http://example.com:8080/path/a?query=1");
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        builder.body(()).unwrap().into_parts().0
    }

    #[test]
    fn backend_request_uses_origin_form_and_configured_version() {
        let config = ForwardProxyConfig {
            http_version: UpstreamHttpVersion::Http10,
            ..ForwardProxyConfig::default()
        };
        let mut parts = absolute_form_parts(&[("host", "example.com:8080")]);
        rewrite_for_backend(&mut parts, &config).unwrap();
        assert_eq!(parts.uri, "/path/a?query=1");
        assert_eq!(parts.version, http::Version::HTTP_10);
        assert_eq!(parts.headers[header::HOST], "example.com:8080");
    }

    #[test]
    fn backend_request_drops_hop_by_hop_headers() {
        // Requirement: hop-by-hop headers are not forwarded (RFC 9110 section 7.6.1), and the backend
        // connection is closed after one request.
        let mut parts = absolute_form_parts(&[
            ("connection", "keep-alive"),
            ("keep-alive", "timeout=5"),
            ("transfer-encoding", "chunked"),
            ("te", "trailers"),
            ("trailer", "x-checksum"),
            ("proxy-authenticate", "Basic"),
            ("proxy-connection", "keep-alive"),
            ("upgrade", "websocket"),
            ("connection", "x-first , X-Second"),
            ("x-first", "1"),
            ("x-second", "2"),
            ("accept", "text/html"),
        ]);
        rewrite_for_backend(&mut parts, &ForwardProxyConfig::default()).unwrap();
        assert_eq!(parts.version, http::Version::HTTP_11);
        let mut names: Vec<&str> = parts.headers.keys().map(HeaderName::as_str).collect();
        names.sort_unstable();
        assert_eq!(names, ["accept", "connection", "host", "via"]);
        assert_eq!(parts.headers[header::CONNECTION], "close");
    }

    #[test]
    fn the_backend_gets_the_host_that_the_acls_allowed() {
        // Requirement: RFC 9112 section 3.2.2, a proxy replaces the received `Host` with the host
        // of the request target, without user information.
        for (uri, host) in [
            ("http://allowed.example/", "allowed.example"),
            ("http://allowed.example:8080/", "allowed.example:8080"),
            ("http://user:password@allowed.example/", "allowed.example"),
            ("http://[2001:db8::1]:80/", "[2001:db8::1]:80"),
        ] {
            let mut parts = Request::builder()
                .uri(uri)
                .header("host", "denied.example")
                .header("host", "denied-too.example")
                .header("connection", "host")
                .body(())
                .unwrap()
                .into_parts()
                .0;
            rewrite_for_backend(&mut parts, &ForwardProxyConfig::default()).unwrap();
            let hosts: Vec<_> = parts.headers.get_all(header::HOST).iter().collect();
            assert_eq!(hosts, [host], "{uri}");
        }
    }

    // Requirement: the origin never gets the credentials for the proxy, but gets its own.
    #[test]
    fn credentials_for_the_proxy_do_not_reach_the_origin() {
        let forwarded = |accepted: Option<&HeaderName>| {
            let mut headers = absolute_form_parts(&[
                ("authorization", "Basic dXNlcjpwYXNz"),
                ("proxy-authorization", "Basic dXNlcjpwYXNz"),
            ])
            .headers;
            strip_proxy_credentials(&mut headers, accepted);
            headers
                .keys()
                .map(|name| name.as_str().to_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            forwarded(Some(&header::AUTHORIZATION)),
            Vec::<String>::new()
        );
        assert_eq!(
            forwarded(Some(&header::PROXY_AUTHORIZATION)),
            ["authorization"]
        );
        assert_eq!(forwarded(None), ["authorization"]);
    }
}
