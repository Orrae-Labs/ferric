//! Connection pool management logic.

use std::sync::Arc;
use std::time::{Duration, Instant};

use ferric_core::shutdown::ClientWork;
use ferric_http::HttpContext;
use ferric_http::backend::on_interim_response;
use ferric_http::connection::{remove_response_connection_fields, remove_transfer_coding};
use ferric_http::trace_context::current_event_trace_context;
use ferric_http::tunnel::{EndCause, TunnelLimits, TunnelSide, copy_tunnel};
use http_body_util::BodyExt;
use hyper::body::Body;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio_rustls::TlsConnector;

use crate::ProxyMetrics;
use crate::backend_message::BackendBody;
use crate::config::ProxyConfig;
use crate::connections::{ConnectionManager, PoolKey, PooledConnection, Readiness};
use crate::http3::Purpose;
use crate::metrics::ConnectionOrigin;
use crate::proxy::connect::{ProxiedConnection, build_proxy_protocol_header};
use crate::send_net_io::SendTcpStreamPoll;
#[cfg(unix)]
use crate::send_net_io::SendUnixStreamPoll;
use crate::send_request::{
    BodyTrackingState, ContentLengthTrackingBody, PoolReturnInfo, ProxyBody, SendRequestWrapper,
    TrackedBody, TruncatedTracker, announce_body, empty_body, http1_handshake, http2_handshake,
};
use crate::streams::ResponseStream;
use crate::types::error::{ConnectFailure, ProxyError, Transport};
use crate::types::upstream::{ResolvedUpstream, ServerVerification, UpstreamProtocol};

use super::ext_connect::tunnel_protocol;
use super::quic::connect_http3;
use super::tunnel::{BackendTunnel, TunnelError};
use super::webtransport::{self, Sessions};

/// How much of the body of a replaced error response is read.
const MAX_DRAINED_BYTES: u64 = 256 * 1024;

/// How long the body of a replaced error response is read. The connection
/// counts toward the limits of the pool until then.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(1);

/// How long an upgrade waits for the settings of an HTTP/2 or HTTP/3 backend if the
/// `connection_timeout` is off. Without a limit, a backend that never sends them
/// would hold the request forever.
const SETTINGS_TIMEOUT: Duration = Duration::from_secs(10);

/// The backend a pooled send targets, and how to reach it.
pub(super) struct PoolTarget<'a> {
    pub config: &'a ProxyConfig,
    pub cm: &'a ConnectionManager,
    pub upstream: Arc<ResolvedUpstream>,
    /// URL of the request on the backend.
    pub proxy_url: &'a http::Uri,
    /// The client connection for the PROXY protocol header, if one is sent.
    pub proxied: Option<ProxiedConnection>,
    /// Idle timeout of pooled connections to this backend.
    pub idle_timeout: Duration,
    /// Whether the backend is reached over TLS.
    pub is_https: bool,
    /// Whether to use HTTP/1.1, whatever the backend prefers.
    pub http1_only: bool,
    /// Whether the request asks for a WebTransport session, which gets a connection of its
    /// own.
    pub webtransport: bool,
}

impl PoolTarget<'_> {
    fn protocol(&self) -> UpstreamProtocol {
        if self.http1_only {
            UpstreamProtocol::Http1
        } else {
            self.upstream.inner.settings.connection.protocol
        }
    }

    /// The error for a backend that cannot open the tunnel of this request.
    const fn unsupported_tunnel(&self) -> ProxyError {
        if self.webtransport {
            ProxyError::WebTransportUnsupported
        } else {
            ProxyError::ExtendedConnectUnsupported
        }
    }

    /// What an HTTP/3 connection for this request is for.
    pub(super) const fn purpose(&self) -> Purpose {
        if self.webtransport {
            Purpose::WebTransport
        } else {
            Purpose::Requests
        }
    }

    /// Whether the backend can be asked for HTTP/1.1 if it does no upgrades
    /// over HTTP/2. Without TLS, nothing says whether it speaks both.
    pub(super) fn can_fall_back_to_http1(&self) -> bool {
        self.is_https && self.protocol() == UpstreamProtocol::PreferHttp2
    }

    /// The TLS settings for a new connection, with the sessions of earlier ones.
    pub(super) fn tls_config(&self) -> Result<Arc<rustls::ClientConfig>, ProxyError> {
        let connection = &self.upstream.inner.settings.connection;
        self.config
            .tls
            .client_config(
                self.protocol(),
                ServerVerification::from_no_verification(connection.no_verification),
                self.upstream.inner.mtls.clone(),
                connection.ca_bundle.clone(),
            )
            .map_err(ProxyError::TlsConfig)
    }

    /// The host of the URL, whose certificate the backend must have, whatever address
    /// Ferric connects to.
    pub(super) fn host(&self) -> Result<&str, ProxyError> {
        self.proxy_url
            .host()
            .ok_or(ProxyError::UpstreamUrlWithoutHost)
    }

    pub(super) fn port(&self) -> u16 {
        let default = if self.is_https { 443 } else { 80 };
        self.proxy_url.port_u16().unwrap_or(default)
    }

    /// The key of the connections that this request can use.
    fn key(&self) -> PoolKey {
        PoolKey {
            upstream: Arc::clone(&self.upstream),
            proxied: self.proxied,
            http1_only: self.http1_only,
            generation: self.config.generation,
        }
    }
}

/// Which connections an attempt can use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ConnectionChoice {
    Any,
    New,
}

/// Pulls a pool item for the target, recording pool wait metrics.
///
/// # Errors
///
/// Returns [`ProxyError::NoFreeConnection`] when the limits leave no connection
/// for as long as connecting to the backend may take.
#[expect(
    clippy::future_not_send,
    reason = "the pools belong to one thread, and so do the requests that use them"
)]
async fn pull_item(
    target: &PoolTarget<'_>,
    metrics: &mut ProxyMetrics,
) -> Result<PooledConnection, ProxyError> {
    let (item, waited) = with_wait_time(async {
        let pull = target.cm.pull(target.key());
        let Some(limit) = target.upstream.inner.connection_timeout else {
            return Ok(pull.await);
        };
        zincio::time::timeout(limit, pull)
            .await
            .map_err(|_| ProxyError::NoFreeConnection(limit))
    })
    .await;

    if let Some(waited) = waited {
        metrics.pool_waits += 1;
        metrics.pool_wait_time_secs += waited.as_secs_f64();
    }
    item
}

/// Runs `future`, and measures the time from when it first had to wait. That is
/// `None` if it was ready at once.
async fn with_wait_time<F: Future>(future: F) -> (F::Output, Option<Duration>) {
    let mut future = std::pin::pin!(future);
    let mut waiting_since = None;
    std::future::poll_fn(|cx| {
        let poll = future.as_mut().poll(cx);
        if poll.is_pending() {
            waiting_since.get_or_insert_with(Instant::now);
        }
        poll.map(|output| (output, waiting_since.map(|since| since.elapsed())))
    })
    .await
}

/// Try to send a request using the connection pool.
///
/// Steps:
/// 1. Obtains an item from the connection pool.
/// 2. Waits either for the connection from the item to be ready,
///    or for a new connection to be established (raced).
///    If the item doesn't contain a connection, step 2 also involves
///    waiting until an item with an existing connection is returned.
///    With [`ConnectionChoice::New`], it always establishes a new connection.
/// 3. Uses that connection to send the request.
///
/// # Errors
///
/// Returns an error when no connection becomes free in time, when a new
/// connection cannot be established (connect,
/// PROXY header, TLS or HTTP handshake failure, or connection timeout), or
/// when sending the request or handling an upgrade fails.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
pub(super) async fn try_send_with_pool(
    ctx: &mut HttpContext,
    target: &PoolTarget<'_>,
    tracked_connection: Option<Arc<()>>,
    choice: ConnectionChoice,
    metrics: &mut ProxyMetrics,
) -> Result<ferric_http::HttpResponse, ProxyError> {
    metrics.last_connection = ConnectionOrigin::New;
    if target.webtransport {
        return send_for_session(ctx, target, tracked_connection, metrics).await;
    }
    let mut item = pull_item(target, metrics).await?;
    if choice == ConnectionChoice::New {
        *item.inner_mut() = None;
    }

    let readiness = item
        .inner()
        .map(|wrapper| wrapper.check_ready(Some(target.idle_timeout)));
    let reuse = match readiness {
        Some(Readiness::Ready) => true,
        // A busy connection is waited for instead of establishing a new one in
        // the meantime, to prevent handle exhaustion.
        Some(Readiness::Busy) => wait_for_ready(&mut item, target.idle_timeout).await,
        Some(Readiness::Full | Readiness::Dead) | None => false,
    };
    if reuse && let Some(wrapper) = item.inner_mut().take() {
        metrics.connection_reused = true;
        metrics.last_connection = ConnectionOrigin::Pooled;
        return send_via_wrapper(
            ctx,
            target,
            wrapper,
            item,
            tracked_connection,
            true,
            metrics,
        )
        .await;
    }
    // Pooled connection became dead / idle-expired, or the item has no
    // connection (empty slot): fall back to a new connection.

    // Clear dead wrapper if any and race waiting for a returned pooled connection
    // against establishing a new connection.
    if item.inner().is_some() {
        *item.inner_mut() = None;
    }

    tokio::select! {
        biased;

        (mut pooled_item, wrapper) = wait_for_returned(target), if choice == ConnectionChoice::Any => {
            // Use the returned pooled connection
            pooled_item.take_over_limit(&mut item);
            drop(item);
            metrics.connection_reused = true;
            metrics.last_connection = ConnectionOrigin::Pooled;
            send_via_wrapper(ctx, target, wrapper, pooled_item, tracked_connection, true, metrics)
                .await
        },
        res = establish_wrapper(ctx, target, metrics) => {
            // If the new connection failed, don't wait for a returned pooled
            // connection, so as not to time out.
            let wrapper = res?;
            metrics.pool_miss = true;
            send_via_wrapper(
                ctx,
                target,
                wrapper,
                item,
                tracked_connection,
                target.config.keepalive,
                metrics,
            )
            .await
        }
    }
}

/// Sends a request for a WebTransport session on a new connection, which ends with the
/// session. It counts toward the limits like others.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn send_for_session(
    ctx: &mut HttpContext,
    target: &PoolTarget<'_>,
    tracked_connection: Option<Arc<()>>,
    metrics: &mut ProxyMetrics,
) -> Result<ferric_http::HttpResponse, ProxyError> {
    let has_session = ctx.req.as_ref().is_some_and(|request| {
        let offer = request.extensions().get::<zincio_http::WebTransportOffer>();
        offer.is_some()
    });
    if !has_session || target.protocol() != UpstreamProtocol::Http3Only {
        return Err(ProxyError::WebTransportUnsupported);
    }
    let mut item = pull_item(target, metrics).await?;
    if let Some(unneeded) = item.inner_mut().take() {
        // If the pool is full, the connection ends after its last request.
        let _is_stored = item.share(unneeded);
    }
    let wrapper = establish_wrapper(ctx, target, metrics).await?;
    metrics.pool_miss = true;
    send_via_wrapper(
        ctx,
        target,
        wrapper,
        item,
        tracked_connection,
        false,
        metrics,
    )
    .await
}

/// Wait for the pending connection to become ready.
///
/// Bounded by `idle_timeout`: a connection whose previous body never drains
/// must not hold its pool slot (and the downstream active-request slot)
/// until pipeline timeout. On timeout the caller falls back to establishing
/// a fresh connection. Dropping the surrounding stage future (pipeline
/// timeout) drops the owned `PooledConnection`, releasing the slot via its
/// `Drop` impl, so no slot leaks on cancellation either.
#[inline]
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn wait_for_ready(pending_item: &mut PooledConnection, idle_timeout: Duration) -> bool {
    if let Some(wrapper) = pending_item.inner_mut() {
        // `wait_ready` only enforces idle expiry after readiness, so bound
        // the pend itself.
        return zincio::time::timeout(idle_timeout, wrapper.wait_ready(Some(idle_timeout)))
            .await
            .unwrap_or_default();
    }

    false
}

/// Wait until a pooled item with an existing connection is returned.
///
/// This is used when the initially pulled item contained no connection.
/// The function loops, pulling from the pool and waiting for a returned
/// connection to appear. It is raced against establishing a new connection,
/// so it is cancelled as soon as the new connection wins.
#[inline]
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn wait_for_returned(target: &PoolTarget<'_>) -> (PooledConnection, SendRequestWrapper) {
    let idle_timeout = target.idle_timeout;
    let key = target.key();
    loop {
        let mut next_item = target.cm.pull_returned(&key).await;
        let Some(wrapper) = next_item.inner_mut() else {
            continue;
        };
        let ready = match wrapper.check_ready(Some(idle_timeout)) {
            Readiness::Ready => true,
            // Bound like `wait_for_ready`: never hold the pull loop past
            // `idle_timeout` for one busy connection. This loop is additionally
            // raced against establishing a new connection by the caller, so a
            // timeout here just moves to the next candidate instead of stalling
            // the request.
            Readiness::Busy => {
                zincio::time::timeout(idle_timeout, wrapper.wait_ready(Some(idle_timeout)))
                    .await
                    .unwrap_or_default()
            }
            Readiness::Full | Readiness::Dead => false,
        };
        if ready && let Some(wrapper) = next_item.inner_mut().take() {
            return (next_item, wrapper);
        }
        // Dead or not ready after wait, discard and continue
        drop(next_item.take());
    }
}

#[inline]
pub(super) fn classify_connect_error(transport: Transport, error: std::io::Error) -> ProxyError {
    let kind = error.kind();
    let failure = ConnectFailure { transport, error };
    match kind {
        std::io::ErrorKind::TimedOut => ProxyError::ConnectTimedOut(failure),
        std::io::ErrorKind::ConnectionAborted
        | std::io::ErrorKind::NotFound
        | std::io::ErrorKind::HostUnreachable => ProxyError::ConnectFailedUnavailable(failure),
        std::io::ErrorKind::PermissionDenied
        | std::io::ErrorKind::ConnectionRefused
        | std::io::ErrorKind::ConnectionReset
        | std::io::ErrorKind::AddrInUse
        | std::io::ErrorKind::AddrNotAvailable
        | std::io::ErrorKind::BrokenPipe
        | std::io::ErrorKind::WouldBlock
        | std::io::ErrorKind::InvalidInput
        | std::io::ErrorKind::InvalidData
        | std::io::ErrorKind::WriteZero
        | std::io::ErrorKind::Interrupted
        | std::io::ErrorKind::Unsupported
        | std::io::ErrorKind::UnexpectedEof
        | std::io::ErrorKind::OutOfMemory
        | std::io::ErrorKind::Other
        | _ => ProxyError::ConnectFailed(failure),
    }
}

pub(super) fn log_connect_failure(
    ctx: &HttpContext,
    transport: Transport,
    addr: &str,
    error: &std::io::Error,
) {
    ctx.events.emit(ferric_observability::Event::Log(
        ferric_observability::LogEvent {
            level: ferric_observability::LogLevel::Warn,
            message: format!("Reverse proxy: {transport} connect to {addr} failed: {error}"),
            summary: format!("Reverse proxy: {transport} connect to backend failed").into(),
            target: "ferric-http-proxy",
            attributes: vec![(
                "upstream.address",
                ferric_observability::LogAttributeValue::String(addr.to_owned()),
            )],
            trace_context: current_event_trace_context(ctx),
        },
    ));
}

/// TCP connect adapter: establish a TCP stream to the upstream address and
/// classify the failure.
#[inline]
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn connect_tcp(
    addr: &str,
    ctx: &HttpContext,
) -> Result<zincio::net::PollTcpStream, ProxyError> {
    let tcp = zincio::net::PollTcpStream::connect(addr)
        .await
        .map_err(|error| {
            log_connect_failure(ctx, Transport::Tcp, addr, &error);
            classify_connect_error(Transport::Tcp, error)
        })?;
    ferric_core::tcp::enable_keepalive(&tcp);
    Ok(tcp)
}

/// Unix connect adapter: establish a Unix stream and classify the failure.
#[cfg(unix)]
#[inline]
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn connect_unix(path: &str) -> Result<zincio::net::PollUnixStream, ProxyError> {
    zincio::net::PollUnixStream::connect(path)
        .await
        .map_err(|e| classify_connect_error(Transport::Unix, e))
}

/// The name or address that the certificate of a backend must be valid for,
/// from the host of its URL. IPv6 addresses are in brackets there.
pub(super) fn server_name(host: &str) -> Result<ServerName<'static>, ProxyError> {
    let host = host
        .strip_prefix('[')
        .and_then(|ipv6| ipv6.strip_suffix(']'))
        .unwrap_or(host);
    ServerName::try_from(host.to_owned()).map_err(|error| ProxyError::InvalidServerName {
        host: host.to_owned(),
        error,
    })
}

/// Whether a TLS handshake failed because the backend has none of the protocols
/// that ALPN offers.
fn is_protocol_refused(error: &std::io::Error) -> bool {
    error
        .get_ref()
        .and_then(|error| error.downcast_ref::<rustls::Error>())
        .is_some_and(|error| {
            matches!(
                error,
                rustls::Error::AlertReceived(rustls::AlertDescription::NoApplicationProtocol)
            )
        })
}

/// Shared PROXY-header / TLS / HTTP dispatch sequence for both TCP and Unix
/// upstream connections. The stream and drop-guard types are erased into the
/// generic parameters `S` and `G`.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn dispatch_handshake<S, G>(
    ctx: &HttpContext,
    target: &PoolTarget<'_>,
    label: &str,
    metrics: &mut ProxyMetrics,
    mut stream: S,
    drop_guard: G,
) -> Result<SendRequestWrapper, ProxyError>
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    G: 'static,
{
    if let (Some(version), Some(proxied)) = (target.config.proxy_header, target.proxied) {
        let header_bytes = build_proxy_protocol_header(
            version,
            proxied.client.ip(),
            proxied.local.ip(),
            proxied.client.port(),
            proxied.local.port(),
        )?;
        stream
            .write_all(&header_bytes)
            .await
            .map_err(ProxyError::WriteProxyHeader)?;
    }

    let protocol = target.protocol();
    if target.is_https {
        let connector = TlsConnector::from(target.tls_config()?);
        let domain = server_name(target.host()?)?;
        let tls_start = Instant::now();
        let tls_stream = match connector.connect(domain, stream).await {
            Ok(s) => {
                metrics.tls_handshake_time_secs += tls_start.elapsed().as_secs_f64();
                s
            }
            Err(e) => {
                if target.http1_only && is_protocol_refused(&e) {
                    return Err(ProxyError::ExtendedConnectUnsupported);
                }
                metrics.tls_handshake_failures += 1;
                log_tls_failure(ctx, label, &e.to_string());
                return Err(ProxyError::TlsHandshakeFailed(e));
            }
        };

        let negotiated_h2 = tls_stream.get_ref().1.alpn_protocol() == Some(b"h2");
        let use_http2 = match protocol {
            UpstreamProtocol::Http1 => false,
            UpstreamProtocol::PreferHttp2 => negotiated_h2,
            UpstreamProtocol::Http2Only => true,
            UpstreamProtocol::Http3Only => return Err(not_over_quic()),
        };

        if use_http2 {
            http2_handshake(tls_stream, drop_guard).await
        } else {
            http1_handshake(tls_stream, drop_guard).await
        }
    } else {
        match protocol {
            UpstreamProtocol::Http1 => http1_handshake(stream, drop_guard).await,
            // Without TLS, nothing negotiates the protocol.
            UpstreamProtocol::PreferHttp2 | UpstreamProtocol::Http2Only => {
                http2_handshake(stream, drop_guard).await
            }
            UpstreamProtocol::Http3Only => Err(not_over_quic()),
        }
    }
}

/// HTTP/3 needs QUIC, and the configuration lets no such backend through.
fn not_over_quic() -> ProxyError {
    let error = std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "HTTP/3 needs an `https://` URL",
    );
    classify_connect_error(Transport::Quic, error)
}

pub(super) fn log_tls_failure(ctx: &HttpContext, label: &str, error: &str) {
    ctx.events.emit(ferric_observability::Event::Log(
        ferric_observability::LogEvent {
            level: ferric_observability::LogLevel::Warn,
            message: format!("Reverse proxy: TLS handshake with {label} failed: {error}"),
            summary: "Reverse proxy: TLS handshake with backend failed".into(),
            target: "ferric-http-proxy",
            attributes: vec![
                (
                    "upstream.address",
                    ferric_observability::LogAttributeValue::String(label.to_owned()),
                ),
                (
                    "error.message",
                    ferric_observability::LogAttributeValue::String(error.to_owned()),
                ),
            ],
            trace_context: current_event_trace_context(ctx),
        },
    ));
}

/// Establish a new upstream connection (TCP or Unix) and perform TLS/HTTP handshakes.
///
/// It does not send the request, so that the caller can race it against waiting
/// for a pooled connection.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn establish_wrapper(
    ctx: &HttpContext,
    target: &PoolTarget<'_>,
    metrics: &mut ProxyMetrics,
) -> Result<SendRequestWrapper, ProxyError> {
    let connect_start = Instant::now();
    let upstream = &target.upstream;

    let wrapper_fut = async {
        if target.protocol() == UpstreamProtocol::Http3Only {
            return connect_http3(ctx, target, metrics).await;
        }

        #[cfg(unix)]
        if let Some(unix_path) = upstream.proxy_unix.as_ref() {
            let unix = connect_unix(unix_path).await?;
            let mut stream = SendUnixStreamPoll::new(unix);
            #[expect(
                unsafe_code,
                reason = "the drop guard API is unsafe; this is its one call for this fresh stream"
            )]
            // SAFETY: `stream` is new, so this is its only drop guard. The
            // guard moves into the connection task, which zincio runs on
            // this thread, and the guard type is `!Send`.
            let drop_guard = unsafe { stream.get_drop_guard() };
            return dispatch_handshake(ctx, target, unix_path, metrics, stream, drop_guard).await;
        }

        let addr = if let Some(ct) = &upstream.connect_to {
            ct.to_string()
        } else {
            format!("{}:{}", target.host()?, target.port())
        };

        let tcp = connect_tcp(&addr, ctx).await?;
        let mut stream = SendTcpStreamPoll::new(tcp);
        #[expect(
            unsafe_code,
            reason = "the drop guard API is unsafe; this is its one call for this fresh stream"
        )]
        // SAFETY: `stream` is new, so this is its only drop guard. The guard
        // moves into the connection task, which zincio runs on this thread,
        // and the guard type is `!Send`.
        let drop_guard = unsafe { stream.get_drop_guard() };
        dispatch_handshake(ctx, target, &addr, metrics, stream, drop_guard).await
    };
    let wrapper_result = if let Some(t) = upstream.inner.connection_timeout {
        zincio::time::timeout(t, wrapper_fut).await
    } else {
        Ok(wrapper_fut.await)
    };

    metrics.connect_time_secs += connect_start.elapsed().as_secs_f64();

    match wrapper_result {
        Ok(Ok(w)) => {
            crate::connections::watch_idle_connections();
            Ok(w)
        }
        Ok(Err(e)) => Err(e),
        Err(_) => Err(ProxyError::ConnectionTimeoutElapsed),
    }
}

/// Clones the request head, so that a failed send can put the request back.
fn clone_parts<B>(request: &http::Request<B>) -> http::request::Parts {
    let mut head = http::Request::new(());
    *head.method_mut() = request.method().clone();
    *head.uri_mut() = request.uri().clone();
    *head.version_mut() = request.version();
    *head.headers_mut() = request.headers().clone();
    *head.extensions_mut() = request.extensions().clone();
    head.into_parts().0
}

/// Reads a body that nobody needs up to its end, so that its connection can be
/// used again. Gives up when a new connection is cheaper than the rest of the
/// body, and returns whether it reached the end.
#[expect(
    clippy::future_not_send,
    reason = "the connection and the timer belong to the thread of the request"
)]
async fn drain_body<B>(mut body: B) -> bool
where
    B: Body<Data = bytes::Bytes> + Unpin,
{
    let mut left = MAX_DRAINED_BYTES;
    if body.size_hint().lower() > left {
        return false;
    }
    let drain = async {
        while let Some(frame) = body.frame().await {
            let Ok(frame) = frame else {
                return false;
            };
            let length = frame.data_ref().map_or(0, bytes::Bytes::len);
            let Some(rest) = left.checked_sub(ferric_core::cast::usize_to_u64(length)) else {
                return false;
            };
            left = rest;
        }
        true
    };
    zincio::time::timeout(DRAIN_TIMEOUT, drain)
        .await
        .unwrap_or(false)
}

/// How long the body of a response has to be, if that is declared. The
/// `Content-Length` of a response without a body is the length that another one
/// would have (RFC 9110, section 8.6).
fn declared_length(parts: &http::response::Parts, is_head: bool) -> Option<u64> {
    if is_head
        || matches!(
            parts.status,
            http::StatusCode::NO_CONTENT | http::StatusCode::NOT_MODIFIED
        )
    {
        return None;
    }
    let length = parts.headers.get(http::header::CONTENT_LENGTH)?;
    length.to_str().ok()?.parse().ok()
}

/// What lasts as long as the response body or the tunnel of a request.
struct InUse {
    /// Counts the request for the load balancing.
    tracked_connection: Option<Arc<()>>,
    /// The request on its connection.
    stream: Option<ResponseStream>,
    /// Others can use the connection, which does not end with this request.
    is_shared: bool,
}

/// Builds the client response for an ordinary (not upgraded) backend
/// response: hands the connection back to the pool when the body ends,
/// tracks truncation, and applies `intercept_errors`.
#[expect(
    clippy::significant_drop_tightening,
    reason = "the slot goes back to the pool at once, or moves into the body; the lint does not see the move"
)]
fn build_tracked_response(
    ctx: &HttpContext,
    target: &PoolTarget<'_>,
    wrapper: SendRequestWrapper,
    item: PooledConnection,
    (mut parts, body, expected_length): (http::response::Parts, BackendBody, Option<u64>),
    in_use: InUse,
    enable_keepalive: bool,
) -> ferric_http::HttpResponse {
    let status = parts.status;

    let backend_url = item.key().map_or_default(|k| k.upstream.proxy_to.clone());

    let mut slot = None;
    let return_after_body = if enable_keepalive && !wrapper.is_closed() {
        let multiplexable = wrapper.multiplexable();
        let pool_return_info = PoolReturnInfo::from_item(item, wrapper);
        if multiplexable {
            // Other requests can use the connection while this body is read.
            drop(pool_return_info);
            None
        } else {
            // An HTTP/1.x connection is busy until the end of the body.
            Some(pool_return_info)
        }
    } else {
        // A connection of its own counts until the body ends, and with it the connection.
        slot = (!in_use.is_shared).then(|| PoolReturnInfo::of_slot(item));
        None
    };

    if target.config.intercept_errors && status.as_u16() >= 400 {
        if let Some(pool_return_info) = return_after_body
            && !body.is_end_stream()
        {
            // The connection can be reused only after the body is drained.
            zincio::spawn_detached(async move {
                if drain_body(body).await {
                    drop(pool_return_info);
                } else {
                    pool_return_info.discard();
                }
            });
        }
        return ferric_http::HttpResponse::BuiltinError(status.as_u16(), None);
    }

    let tracking_state = BodyTrackingState::new(expected_length);

    let tracking_body = ContentLengthTrackingBody::new(body, tracking_state.clone());

    let truncated_tracker = TruncatedTracker::new(
        tracking_state,
        backend_url,
        ctx.events.clone(),
        ferric_http::trace_context::current_event_trace_context(ctx),
    );

    let tracked_body = TrackedBody::new(
        tracking_body.map_err(std::io::Error::other),
        in_use.tracked_connection,
        in_use.stream,
        Some(truncated_tracker),
        return_after_body.or(slot),
    );

    remove_response_connection_fields(parts.status, &mut parts.headers);

    let mut response = http::Response::from_parts(parts, tracked_body.boxed_unsync());
    *response.version_mut() = http::Version::default();

    ferric_http::HttpResponse::Custom(response)
}

/// Puts the request back after `error`, if it can be sent again.
fn keep_for_retry(
    ctx: &mut HttpContext,
    parts: Option<http::request::Parts>,
    body: ProxyBody,
    error: &ProxyError,
) {
    // Sending a request with another method twice could have another effect than
    // sending it once.
    if let Some(parts) = parts
        && (error.is_unsent() || parts.method.is_idempotent())
        && let Some(body) = body.recycle()
    {
        ctx.req = Some(http::Request::from_parts(parts, body));
    }
}

/// Lets others use a connection while a request on it waits for its response, if it can
/// do that. It then stays in the pool, whatever becomes of the request.
fn share_early(item: &PooledConnection, wrapper: &SendRequestWrapper) -> bool {
    wrapper
        .for_others()
        .is_some_and(|connection| item.share(connection))
}

/// Send request via a `SendRequestWrapper` and handle the response.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn send_via_wrapper(
    ctx: &mut HttpContext,
    target: &PoolTarget<'_>,
    mut wrapper: SendRequestWrapper,
    item: PooledConnection,
    tracked_connection: Option<Arc<()>>,
    enable_keepalive: bool,
    metrics: &mut ProxyMetrics,
) -> Result<ferric_http::HttpResponse, ProxyError> {
    let is_shared = enable_keepalive && share_early(&item, &wrapper);
    let enable_keepalive = enable_keepalive && !is_shared;
    let extended_connect = wrapper.extended_connect();
    let is_tunnel = extended_connect
        && ctx.req.as_ref().is_some_and(|request| {
            tunnel_protocol(request.method(), request.version(), request.headers()).is_some()
        });
    if is_tunnel && !does_extended_connect(&mut wrapper, target).await? {
        give_back(item, wrapper, enable_keepalive);
        return Err(target.unsupported_tunnel());
    }
    let parts = ctx.req.as_ref().map(clone_parts);
    let constructed = crate::proxy::request::construct_proxy_request(
        ctx,
        target.config,
        target.proxy_url,
        extended_connect,
    );
    let (mut request, handshake) = match constructed {
        Ok(constructed) => constructed,
        Err(error) => {
            // Nothing was sent.
            give_back(item, wrapper, enable_keepalive);
            return Err(error);
        }
    };
    let body_cloned = request.body().clone();
    let extensions = request.extensions().clone();
    let is_head = request.method() == http::Method::HEAD;

    if !extended_connect {
        announce_body(&mut request).await;
        pass_interim_responses_on(&mut request);
    }
    let start = Instant::now();
    let (response, stream) = match wrapper.send_request(request).await {
        Ok(sent) => {
            let elapsed = start.elapsed().as_secs_f64();
            metrics.backend_latency_secs = body_cloned
                .sent_at(start)
                .map(|sent_at| sent_at.elapsed().as_secs_f64());
            metrics.upstream_time_secs = elapsed;
            metrics.ttfb_secs = elapsed;
            sent
        }
        Err(ProxyError::SendRequestFailed { error, .. }) if body_cloned.is_broken_off() => {
            return Err(ProxyError::RequestBodyBrokenOff(error));
        }
        Err(e) => {
            keep_for_retry(ctx, parts, body_cloned, &e);
            return Err(e);
        }
    };

    let in_use = InUse {
        tracked_connection,
        stream,
        is_shared,
    };

    let status = response.status();
    metrics.status_code = Some(status.as_u16());

    let (mut parts, body) = response.into_parts();
    remove_transfer_coding(&mut parts.headers);

    let is_accepted = match handshake.finish(&mut parts) {
        Ok(is_accepted) => is_accepted,
        Err(error) => {
            if wrapper.multiplexable() {
                // Only the stream of this request is of no use.
                give_back(item, wrapper, enable_keepalive);
            }
            return Err(error);
        }
    };
    if !is_accepted {
        let expected_length = declared_length(&parts, is_head);
        return Ok(build_tracked_response(
            ctx,
            target,
            wrapper,
            item,
            (parts, body, expected_length),
            in_use,
            enable_keepalive,
        ));
    }

    let tunnel = BackendTunnel::new(&parts, body);
    if enable_keepalive && wrapper.multiplexable() && !wrapper.is_closed() {
        // The tunnel is one stream of a connection that others can use.
        let _is_stored = item.share(wrapper);
    }
    let sessions = Sessions::take(&extensions, &parts.extensions);
    handle_upgrade(
        (tunnel, sessions),
        extensions,
        ctx,
        &target.upstream,
        (item, in_use),
        TunnelLimits::new(target.config.tunnel_timeout),
    );

    remove_response_connection_fields(parts.status, &mut parts.headers);

    Ok(ferric_http::HttpResponse::Custom(
        http::Response::from_parts(parts, empty_body()),
    ))
}

/// Sends the interim responses that the backend gives to `request` to its client.
fn pass_interim_responses_on<B>(request: &mut http::Request<B>) {
    let Some(client) = zincio_http::interim_responses(request) else {
        return;
    };
    on_interim_response(request, move |status, headers| client.send(status, headers));
}

/// Whether the backend does upgrades over this HTTP/2 or HTTP/3 connection. A new one
/// first has to wait for the settings of the backend.
///
/// # Errors
///
/// Returns [`ProxyError::ConnectionTimeoutElapsed`] if they do not come in time.
#[expect(
    clippy::future_not_send,
    reason = "the connection and the timer belong to the thread of the request"
)]
async fn does_extended_connect(
    wrapper: &mut SendRequestWrapper,
    target: &PoolTarget<'_>,
) -> Result<bool, ProxyError> {
    let limit = target
        .upstream
        .inner
        .connection_timeout
        .unwrap_or(SETTINGS_TIMEOUT);
    zincio::time::timeout(limit, wrapper.does_extended_connect())
        .await
        .map_err(|_| ProxyError::ConnectionTimeoutElapsed)
}

/// Gives the slot of a request back, with its connection if that can be used
/// again. Requests that are still on the connection go on.
fn give_back(item: PooledConnection, wrapper: SendRequestWrapper, keepalive: bool) {
    if keepalive && !wrapper.is_closed() {
        drop(PoolReturnInfo::from_item(item, wrapper));
    }
}

/// Connects the client and the backend after an accepted upgrade, such as
/// WebSocket, in a task of its own. The tunnel counts toward the limits and the
/// load balancing with `held` until it ends or is silent for longer than `limits`
/// allow.
fn handle_upgrade(
    (tunnel, sessions): (BackendTunnel, Option<Sessions>),
    req_extensions: http::Extensions,
    ctx: &HttpContext,
    backend: &ResolvedUpstream,
    held: (PooledConnection, InUse),
    limits: TunnelLimits,
) {
    let mut upgrade_request = http::Request::new(http_body_util::Empty::<bytes::Bytes>::new());
    *upgrade_request.extensions_mut() = req_extensions;

    let events = ctx.events.clone();
    let trace_context = current_event_trace_context(ctx);
    let mut upstream_attrs = Vec::with_capacity(2);
    upstream_attrs.push((
        "ferric.proxy.backend_url",
        ferric_observability::LogAttributeValue::String(backend.proxy_to.clone()),
    ));
    if let Some(ref unix_path) = backend.proxy_unix {
        upstream_attrs.push((
            "ferric.proxy.backend_unix_path",
            ferric_observability::LogAttributeValue::String(unix_path.clone()),
        ));
    }

    let upgrade_future = zincio_http::prepare_upgrade(&mut upgrade_request);
    let client_work = ClientWork::begin();
    zincio::spawn_detached(async move {
        let _client_work = client_work;
        let _held_until_the_end = held;
        let silent = match tunnel.open(limits).await {
            Ok(mut backend) => {
                let client = match upgrade_future {
                    Some(client) => client.await,
                    None => None,
                };
                if let Some(mut client) = client {
                    let client_left = client.client_left();
                    let end = match sessions {
                        Some(sessions) => {
                            webtransport::relay(
                                sessions,
                                &mut client,
                                &mut backend,
                                client_left,
                                limits,
                            )
                            .await
                        }
                        None => copy_tunnel(&mut client, &mut backend, client_left, limits).await,
                    };
                    let malformed_side = webtransport::malformed_side(&end);
                    if malformed_side == Some(TunnelSide::Backend) {
                        backend.abort_malformed();
                    } else if !matches!(end.cause, EndCause::Closed) && !end.is_upload_complete {
                        backend.abort();
                    }
                    let silent = match end.cause {
                        EndCause::Closed => return,
                        EndCause::Aborted => {
                            client.abort();
                            return;
                        }
                        EndCause::Silent => Ok(()),
                        EndCause::Failed(failure) => Err(TunnelError::Copy(failure)),
                    };
                    // The client may not take this for the end of the data (RFC 8441 section 5).
                    if malformed_side == Some(TunnelSide::Client) {
                        client.abort_malformed();
                    } else {
                        client.abort();
                    }
                    silent
                } else {
                    backend.abort();
                    Err(TunnelError::ClientUpgrade)
                }
            }
            Err(error) => Err(error),
        };
        let (level, message, error) = match silent {
            Ok(()) => (
                ferric_observability::LogLevel::Info,
                "Reverse proxy: closed a silent tunnel",
                None,
            ),
            Err(error) => (
                ferric_observability::LogLevel::Warn,
                error.summary(),
                error.detail(),
            ),
        };
        if let Some(error) = &error {
            upstream_attrs.push((
                "error.message",
                ferric_observability::LogAttributeValue::String(error.clone()),
            ));
        }
        events.emit(ferric_observability::Event::Log(
            ferric_observability::LogEvent {
                level,
                message: error
                    .map_or_else(|| message.to_owned(), |error| format!("{message}: {error}")),
                summary: message.into(),
                target: "ferric-http-proxy",
                attributes: upstream_attrs,
                trace_context,
            },
        ));
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    // Requirement: only a pull that had to wait counts as a pool wait.
    #[tokio::test]
    async fn wait_time_is_measured_only_for_a_future_that_waits() {
        assert_eq!(with_wait_time(std::future::ready(1)).await, (1, None));

        let delay = Duration::from_millis(5);
        let ((), waited) = with_wait_time(tokio::time::sleep(delay)).await;
        assert!(waited.is_some());
    }

    #[test]
    fn a_body_is_drained_only_if_it_ends_soon() {
        use futures_util::stream;
        use hyper::body::Frame;

        type FrameResult = Result<Frame<bytes::Bytes>, std::io::Error>;
        let drained = |frames: stream::LocalBoxStream<'static, FrameResult>| {
            zincio::RuntimeBuilder::new()
                .enable_timer(true)
                .build()
                .unwrap()
                .block_on(drain_body(http_body_util::StreamBody::new(frames)))
        };
        let chunk = |size: usize| Ok(Frame::data(bytes::Bytes::from(vec![0; size])));
        let max = usize::try_from(MAX_DRAINED_BYTES).unwrap();

        assert!(drained(Box::pin(stream::empty())));
        assert!(drained(Box::pin(stream::iter([chunk(max - 1), chunk(1)]))));
        assert!(!drained(Box::pin(stream::iter([chunk(max), chunk(1)]))));
        assert!(!drained(Box::pin(stream::repeat_with(move || chunk(1024)))));
        assert!(!drained(Box::pin(stream::pending())));
        assert!(!drained(Box::pin(stream::iter([
            chunk(1),
            Err(std::io::Error::other("reset")),
        ]))));
    }

    #[test]
    fn certificates_are_checked_for_names_and_addresses() {
        for host in ["192.0.2.1", "[2001:db8::1]"] {
            std::assert_matches!(
                server_name(host).unwrap(),
                ServerName::IpAddress(_),
                "{host}"
            );
        }
        std::assert_matches!(
            server_name("backend.example").unwrap(),
            ServerName::DnsName(_)
        );
        std::assert_matches!(
            server_name("[backend]:1"),
            Err(ProxyError::InvalidServerName { .. })
        );
    }
}
