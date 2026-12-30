//! Core forward proxy logic: CONNECT tunneling, HTTP forwarding, and ACL enforcement.

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use bytes::Bytes;
use ferric_core::shutdown::ClientWork;
use ferric_http::HttpContext;
use ferric_http::backend::{
    BoundedReads, announce_unusual_body, on_interim_response, peek_content,
};
use ferric_http::connection::{remove_response_connection_fields, remove_transfer_coding};
use ferric_http::credentials::AcceptedCredentials;
use ferric_http::forwarding::{NextHop, add_via, count_down_max_forwards};
use ferric_http::tunnel::{EndCause, TunnelLimits, copy_tunnel};
use ferric_observability::{
    CompositeEventSink, Event, LogAttributeValue, LogEvent, LogLevel, Measurement,
    MetricAttributeValue, MetricEvent, UnsignedOrFloat,
};
use http::uri::PathAndQuery;
use http::{HeaderName, HeaderValue, Request, Response, StatusCode, Uri, Version, header};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Empty};
use tokio::io::{AsyncRead, AsyncWrite};
use zincio::net::{PollTcpStream, TcpStream};
use zincio_http::ServerWideOptions;
use zincio_hyper::ZincioIo;

use crate::config::{
    ForwardProxyConfig, UpstreamHttpVersion, domain_matches, ip_denied, port_allowed,
};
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

/// Logs `err`, answers with its built-in error page and counts the outcome.
fn respond_error(ctx: &mut HttpContext, mode: ForwardProxyMode, err: &ForwardProxyError) {
    let status = err.status().as_u16();
    emit_error_log(
        &ctx.events,
        err,
        ferric_http::trace_context::current_event_trace_context(ctx),
    );
    ctx.res = Some(ferric_http::HttpResponse::BuiltinError(status, None));
    let error_type = err.error_type();
    emit_forward_proxy_metric(ctx, mode, error_type, status, Some(error_type));
}

/// Applies the port and domain ACLs, then resolves `host` and applies the IP deny list.
///
/// Returns the addresses to connect to.
///
/// # Errors
///
/// Returns an error when the destination is denied or has no addresses.
async fn check_acl_and_resolve(
    host: &str,
    port: u16,
    config: &ForwardProxyConfig,
) -> Result<Vec<SocketAddr>, ForwardProxyError> {
    if !port_allowed(&config.allow_ports, port) {
        return Err(ForwardProxyError::PortDenied { port });
    }
    if !domain_matches(&config.allow_domains, host) {
        return Err(ForwardProxyError::DomainDenied {
            domain: host.to_string(),
        });
    }
    let ips = resolve_and_validate_ip(
        crate::try_get_secondary_runtime_handle(),
        host,
        &config.deny_ips,
    )
    .await?;
    Ok(ips
        .into_iter()
        .map(|ip| SocketAddr::new(ip, port))
        .collect())
}

/// The host of a target without the brackets of an IPv6 address.
fn without_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|address| address.strip_suffix(']'))
        .unwrap_or(host)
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
        );
        return ForwardProxyResult::Handled(ForwardProxyMode::Tunnel);
    };

    let connect_address = format!("{host}:{port}");
    let socket_addrs = match check_acl_and_resolve(without_brackets(host), port, config).await {
        Ok(addresses) => addresses,
        Err(error) => {
            respond_error(ctx, ForwardProxyMode::Tunnel, &error);
            return ForwardProxyResult::Handled(ForwardProxyMode::Tunnel);
        }
    };

    // A success tells the client that the target is connected (RFC 9110 section 9.3.6).
    let target = match connect_to_target(ctx, &connect_address, &socket_addrs).await {
        Ok(target) => target,
        Err(error) => {
            let error = ForwardProxyError::ConnectError {
                target: connect_address,
                kind: ConnectErrorKind::Connect(error),
            };
            respond_error(ctx, ForwardProxyMode::Tunnel, &error);
            return ForwardProxyResult::Handled(ForwardProxyMode::Tunnel);
        }
    };

    let mut request = request;
    let Some(upgrade_future) = zincio_http::prepare_upgrade(&mut request) else {
        let error = ForwardProxyError::ConnectError {
            target: connect_address,
            kind: ConnectErrorKind::Upgrade,
        };
        respond_error(ctx, ForwardProxyMode::Tunnel, &error);
        return ForwardProxyResult::Handled(ForwardProxyMode::Tunnel);
    };
    zincio::spawn_detached(run_tunnel(Tunnel {
        _client_work: ClientWork::begin(),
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
    _client_work: ClientWork,
    /// The CONNECT request, kept alive until the tunnel ends.
    request: Request<HttpBody>,
    /// Resolves to the upgraded client connection.
    upgrade_future: U,
    /// The connection to the CONNECT target.
    target: PollTcpStream,
    /// The CONNECT target as the client sent it.
    connect_address: String,
    limits: TunnelLimits,
    /// Event sink for logs.
    events: CompositeEventSink,
    /// Trace context of the request.
    trace_context: Option<ferric_observability::EventTraceContext>,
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
        _client_work,
        request,
        upgrade_future,
        mut target,
        connect_address,
        limits,
        events,
        trace_context,
    } = tunnel;

    let Some(mut upgraded) = upgrade_future.await else {
        let error = ForwardProxyError::ConnectError {
            target: connect_address,
            kind: ConnectErrorKind::Upgrade,
        };
        emit_error_log(&events, &error, trace_context);
        return;
    };

    let client_left = upgraded.client_left();
    let end = copy_tunnel(&mut upgraded, &mut target, client_left, limits).await;
    if !matches!(end.cause, EndCause::Closed) {
        // The client may not take this for the end of the data (RFC 9113 section 8.5).
        upgraded.abort();
        // Nor may the target. A complete upload has to arrive (RFC 9110 section 9.3.6).
        if !end.is_upload_complete {
            ferric_core::tcp::reset_on_close(&target);
        }
    }
    match end.cause {
        EndCause::Closed | EndCause::Aborted => {}
        EndCause::Silent => emit_silent_tunnel_log(&events, &connect_address, trace_context),
        EndCause::Failed(failure) => {
            let error = ForwardProxyError::ConnectError {
                target: connect_address,
                kind: ConnectErrorKind::Copy {
                    error: failure.to_string(),
                },
            };
            emit_error_log(&events, &error, trace_context);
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

/// The `Host` of the request to the target: the host and port of `uri`, which the ACLs check (RFC
/// 9112 section 3.2.2).
fn host_field(uri: &Uri) -> Option<HeaderValue> {
    let host = uri.host().filter(|host| !host.is_empty())?;
    uri.port()
        .map_or_else(
            || HeaderValue::try_from(host),
            |port| HeaderValue::try_from(format!("{host}:{port}")),
        )
        .ok()
}

/// Rewrites an absolute-form request into origin form for the backend, sets `Host` to `host` and
/// strips hop-by-hop headers.
fn rewrite_for_backend(
    parts: &mut http::request::Parts,
    host: HeaderValue,
    config: &ForwardProxyConfig,
) {
    let target = parts.uri.path_and_query();
    // Unless `rewrite` has set another path.
    let is_server_wide = parts.extensions.get::<ServerWideOptions>().is_some()
        && target.is_none_or(|target| target == "/");
    let target = if is_server_wide {
        PathAndQuery::from_static("*")
    } else {
        target
            .cloned()
            .unwrap_or_else(|| PathAndQuery::from_static("/"))
    };
    parts.uri = Uri::from(target);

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

/// Gives a request framing for its content in the version of the target, and returns the content.
///
/// # Errors
///
/// Returns an error when that version has no framing for it.
#[expect(
    clippy::future_not_send,
    reason = "zincio timers belong to one thread-per-core runtime and never move between threads"
)]
async fn announce_content(
    version: UpstreamHttpVersion,
    parts: &mut http::request::Parts,
    body: HttpBody,
) -> Result<HttpBody, ForwardProxyError> {
    match version {
        UpstreamHttpVersion::Http11 => {
            Ok(announce_unusual_body(&parts.method, &mut parts.headers, body).await)
        }
        UpstreamHttpVersion::Http10 if parts.headers.contains_key(header::CONTENT_LENGTH) => {
            Ok(body)
        }
        UpstreamHttpVersion::Http10 => match peek_content(body).await {
            (false, body) => Ok(body),
            (true, _) => Err(ForwardProxyError::LengthRequired),
        },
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
        respond_error(ctx, ForwardProxyMode::Forward, &err);
        return ForwardProxyResult::Handled(ForwardProxyMode::Forward);
    }

    let Some((host, host_field)) = parts
        .uri
        .host()
        .map(ToString::to_string)
        .zip(host_field(&parts.uri))
    else {
        respond_error(
            ctx,
            ForwardProxyMode::Forward,
            &ForwardProxyError::MissingHost,
        );
        return ForwardProxyResult::Handled(ForwardProxyMode::Forward);
    };

    let port = parts.uri.port_u16().unwrap_or(80);

    let socket_addrs = match check_acl_and_resolve(without_brackets(&host), port, config).await {
        Ok(addresses) => addresses,
        Err(error) => {
            respond_error(ctx, ForwardProxyMode::Forward, &error);
            return ForwardProxyResult::Handled(ForwardProxyMode::Forward);
        }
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

    rewrite_for_backend(&mut parts, host_field, config);
    strip_proxy_credentials(&mut parts.headers, ctx.get::<AcceptedCredentials>());
    let body = match announce_content(config.http_version, &mut parts, body).await {
        Ok(body) => body,
        Err(error) => {
            respond_error(ctx, ForwardProxyMode::Forward, &error);
            return ForwardProxyResult::Handled(ForwardProxyMode::Forward);
        }
    };

    let stream = match connect_to_target(ctx, &addr, &socket_addrs).await {
        Ok(stream) => stream,
        Err(error) => {
            let error = ForwardProxyError::ForwardError {
                address: addr,
                kind: ForwardErrorKind::Connect(error),
            };
            respond_error(ctx, ForwardProxyMode::Forward, &error);
            return ForwardProxyResult::Handled(ForwardProxyMode::Forward);
        }
    };

    let mut proxy_request = Request::from_parts(parts, body);
    if let Some(client) = zincio_http::interim_responses(&proxy_request) {
        on_interim_response(&mut proxy_request, move |status, mut headers| {
            // HTTP/1.0 has no interim responses.
            add_via(Version::HTTP_11, &mut headers);
            client.send(status, headers);
        });
    }

    let response = match http_proxy_forward(stream, proxy_request).await {
        Ok(response) => response,
        Err(kind) => {
            let error = ForwardProxyError::ForwardError {
                address: addr,
                kind,
            };
            respond_error(ctx, ForwardProxyMode::Forward, &error);
            return ForwardProxyResult::Handled(ForwardProxyMode::Forward);
        }
    };
    let status_code = response.status().as_u16();
    let error_type = (status_code >= 400).then_some("backend_error");
    emit_forward_proxy_metric(
        ctx,
        ForwardProxyMode::Forward,
        error_type.unwrap_or("proxied"),
        status_code,
        error_type,
    );
    ctx.res = Some(ferric_http::HttpResponse::Custom(response));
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
///
/// # Errors
///
/// Returns an error when the target does not answer the request.
async fn http_proxy_forward(
    stream: impl AsyncRead + AsyncWrite + Unpin + 'static,
    proxy_request: Request<HttpBody>,
) -> Result<Response<HttpBody>, ForwardErrorKind> {
    let io = ZincioIo::new(BoundedReads::new(stream));
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .map_err(ForwardErrorKind::Handshake)?;

    zincio::spawn_detached(async move {
        // A connection error ends the connection; `send_request` reports it to the caller.
        let _connection_result = conn.await;
    });

    let response = sender
        .send_request(proxy_request)
        .await
        .map_err(ForwardErrorKind::SendRequest)?;
    // Requests go out without `Upgrade`, so that a switch was not asked for (RFC 9110 section 7.8).
    if response.status() == StatusCode::SWITCHING_PROTOCOLS {
        return Err(ForwardErrorKind::SwitchedProtocols);
    }
    let (mut parts, body) = response.into_parts();
    remove_transfer_coding(&mut parts.headers);
    remove_response_connection_fields(parts.status, &mut parts.headers);
    add_via(parts.version, &mut parts.headers);
    let body = body.map_err(|e| std::io::Error::other(e.to_string()));
    Ok(Response::from_parts(parts, body.boxed_unsync()))
}

fn empty_response(status: StatusCode) -> Response<HttpBody> {
    let mut response = Response::new(Empty::new().map_err(|e| match e {}).boxed_unsync());
    *response.status_mut() = status;
    response
}

/// Resolves `host` on `runtime` and checks every address against the deny list.
///
/// # Errors
///
/// Returns an error when the lookup fails or finds nothing, or any resolved address is denied.
async fn resolve_and_validate_ip(
    runtime: Option<tokio::runtime::Handle>,
    host: &str,
    deny_ips: &[ipnet::IpNet],
) -> Result<Vec<IpAddr>, ForwardProxyError> {
    if let Some(ip) = crate::inet_aton::convert(host) {
        if ip_denied(deny_ips, ip) {
            return Err(ForwardProxyError::DnsDeniedIp {
                host: host.to_string(),
                ip,
            });
        }
        return Ok(vec![ip]);
    }

    let unavailable = || ForwardProxyError::DnsUnavailable {
        host: host.to_string(),
    };
    let runtime = runtime.ok_or_else(unavailable)?;
    let lookup_target = host.to_string();
    // The task ends without a result only when the runtime does.
    let lookup = runtime
        .spawn(async move {
            tokio::net::lookup_host((lookup_target, 0))
                .await
                .map(|addrs| addrs.map(|addr| addr.ip()).collect::<Vec<_>>())
        })
        .await
        .map_err(|_| unavailable())?;
    let ips = lookup.map_err(|error| ForwardProxyError::DnsUnresolved {
        host: host.to_string(),
        error: Some(error),
    })?;

    if let Some(&ip) = ips.iter().find(|&&ip| ip_denied(deny_ips, ip)) {
        return Err(ForwardProxyError::DnsDeniedIp {
            host: host.to_string(),
            ip,
        });
    }
    if ips.is_empty() {
        return Err(ForwardProxyError::DnsUnresolved {
            host: host.to_string(),
            error: None,
        });
    }
    Ok(ips)
}

/// Logs `err` with its type and what it is about.
fn emit_error_log(
    events: &CompositeEventSink,
    err: &ForwardProxyError,
    trace_context: Option<ferric_observability::EventTraceContext>,
) {
    let mut attributes = vec![
        ("error.type", LogAttributeValue::StaticStr(err.error_type())),
        ("error.message", LogAttributeValue::String(err.to_string())),
    ];
    attributes.extend(err.log_attribute());
    events.emit(Event::Log(LogEvent {
        level: err.log_level(),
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
    error_type: Option<&'static str>,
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
        attributes.push(("error.type", MetricAttributeValue::StaticStr(error_type)));
    }

    ctx.events.emit(Event::Metric(MetricEvent {
        name: "ferric.forward_proxy.requests",
        attributes,
        measurement: Measurement::Counter(UnsignedOrFloat::U64(1)),
        unit: Some("{request}"),
        description: Some("Number of forward proxy requests by mode and outcome."),
        trace_context: ferric_http::trace_context::current_event_trace_context(ctx),
    }));
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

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
                let response = http_proxy_forward(stream, request).await.unwrap();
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

    fn rewrite(parts: &mut http::request::Parts, config: &ForwardProxyConfig) {
        let host = host_field(&parts.uri).unwrap();
        rewrite_for_backend(parts, host, config);
    }

    // Requirement: a lookup that cannot run is not the same as a name without addresses, and the
    // error names only the host.
    #[test]
    fn a_failed_lookup_says_why() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let resolve = |handle| {
            runtime
                .block_on(resolve_and_validate_ip(handle, "name.invalid", &[]))
                .unwrap_err()
        };
        let error = resolve(None);
        assert_matches!(&error, ForwardProxyError::DnsUnavailable { host } if host == "name.invalid");
        assert_eq!(error.status(), StatusCode::SERVICE_UNAVAILABLE);
        // RFC 6761 section 6.4: no such name exists.
        let error = resolve(Some(runtime.handle().clone()));
        assert_matches!(&error, ForwardProxyError::DnsUnresolved { host, error: Some(_) } if host == "name.invalid");
        // Requirement: a name that does not resolve is no denied destination (RFC 9209 section
        // 2.3.2).
        assert_eq!(error.status(), StatusCode::BAD_GATEWAY);
    }

    #[test]
    fn backend_request_uses_origin_form_and_configured_version() {
        let config = ForwardProxyConfig {
            http_version: UpstreamHttpVersion::Http10,
            ..ForwardProxyConfig::default()
        };
        let mut parts = absolute_form_parts(&[("host", "example.com:8080")]);
        rewrite(&mut parts, &config);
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
        rewrite(&mut parts, &ForwardProxyConfig::default());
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
            rewrite(&mut parts, &ForwardProxyConfig::default());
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
