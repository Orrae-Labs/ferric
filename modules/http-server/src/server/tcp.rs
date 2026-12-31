//! TCP listener and connection handling

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use ferric_core::listeners::HeldPort;
use ferric_core::runtime::Runtime;
use ferric_core::shutdown::{ClientWork, shutdown_requested};
use ferric_core::{log_error, log_info, log_warn};
use ferric_observability::sampler::TraceSampler;
use ferric_observability::{CompositeEventSink, LogAttributeValue};
use socket2::SockRef;
use tokio_util::sync::CancellationToken;

use crate::util::proxy_protocol::{ProxyAddresses, read_proxy_header};

use crate::handler::ConnectionSecurity;

use super::common::{
    CleartextProtocol, ConfigArcSwap, ConnectionSetup, HttpConnectionOptions, HttpServerConfig,
    NoCertResolver, emit_error, normalize_host_for_lookup, resolve_http_connection_options,
    resolve_observability_sink, resolve_root_observability_sink, spawn_connection,
};
use super::kernel_tls;
use super::native_sockets::{
    ConnectionAddr, DEFAULT_SOCKET_BACKLOG, HandshakeFailure, HttpConnection, NegotiatedTls,
    Transport, emit_connection_error_metric, handle_http1_connection,
    handle_http1_connection_zerocopy, handle_http2_connection, record_handshake_success,
    report_handshake_failure,
};
use super::quic::Http3Port;

/// What a listener socket is made with. A reload that changes any of it needs a
/// new socket.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct TcpListenerOptions {
    pub address: SocketAddr,
    pub send_buffer_size: Option<usize>,
    pub recv_buffer_size: Option<usize>,
    pub backlog: Option<i32>,
    pub multipath: bool,
    /// Whether the kernel encrypts what HTTP/1 connections send, if it can. `None` is the default,
    /// which is the same, but the log has no warning if it cannot.
    pub kernel_tls: Option<bool>,
}

/// A listener socket that does not serve connections yet.
pub(super) struct BoundTcpListener {
    options: TcpListenerOptions,
    listener: std::net::TcpListener,
}

impl BoundTcpListener {
    /// # Errors
    ///
    /// Returns the error of creating, configuring, binding or listening on the
    /// socket.
    pub(super) fn bind(options: TcpListenerOptions) -> io::Result<Self> {
        let listener = build_tcp_listener(options)?;
        Ok(Self { options, listener })
    }

    pub(super) const fn address(&self) -> SocketAddr {
        self.options.address
    }
}

/// A running listener. Dropping it closes the socket. The connections go on
/// until a reload signal.
pub(super) struct TcpListenerHandle {
    options: TcpListenerOptions,
    cancel_token: CancellationToken,
}

/// Whether an accepted socket starts with the options of its listener.
///
/// Then the listener gets them once, which saves several system calls for each connection.
const ACCEPTED_SOCKETS_INHERIT_OPTIONS: bool = cfg!(target_os = "linux");

impl TcpListenerHandle {
    /// Starts an accept loop for `bound` on every primary runtime thread.
    /// Responses advertise `http3` while it serves.
    pub(super) fn start(
        bound: BoundTcpListener,
        held_port: &Arc<HeldPort>,
        http3: &Arc<Http3Port>,
        config: &ConfigArcSwap,
        runtime: &mut Runtime,
    ) -> Self {
        let BoundTcpListener { options, listener } = bound;
        let protocol = if config.load().tls_resolver.is_some() {
            "HTTPS"
        } else {
            "HTTP"
        };
        let cancel_token = CancellationToken::new();
        let connection_options = TcpListenerOptions {
            kernel_tls: Some(kernel_tls::is_usable(&options)),
            ..options
        };
        log_info!("{protocol} server listening on {}", options.address);
        let task_cancel_token = cancel_token.clone();
        let held_port = Arc::clone(held_port);
        let http3 = Arc::clone(http3);
        let config = Arc::clone(config);
        runtime.spawn_primary_task(move || {
            Box::pin(accept_loop(
                Arc::clone(&held_port),
                listener.try_clone(),
                task_cancel_token.clone(),
                Arc::clone(&config),
                connection_options,
                Arc::clone(&http3),
            ))
        });

        Self {
            options,
            cancel_token,
        }
    }

    pub(super) const fn options(&self) -> &TcpListenerOptions {
        &self.options
    }
}

impl Drop for TcpListenerHandle {
    fn drop(&mut self) {
        self.cancel_token.cancel();
    }
}

/// The observability sink for errors that happen before a host is known.
fn root_observability(server_config: &HttpServerConfig) -> CompositeEventSink {
    resolve_root_observability_sink(
        &server_config.observability_resolver,
        Some(&TraceSampler::new(&server_config.trace_sampling)),
    )
}

/// Logs a listener-level error and counts it in the connection error metric
/// under `stage`.
fn report_listener_error(
    server_config: &HttpServerConfig,
    message: String,
    error_type: &'static str,
    detail: Option<String>,
    stage: &'static str,
) {
    let observability = root_observability(server_config);
    let mut attrs = vec![("error.type", LogAttributeValue::String(error_type.into()))];
    if let Some(detail) = detail {
        attrs.push(("error.message", LogAttributeValue::String(detail)));
    }
    emit_error(&observability, message, attrs);
    emit_connection_error_metric(&observability, Transport::Tcp, stage);
}

/// Accepts connections on one primary thread until the listener is cancelled or
/// the server stops, and serves each on its own task. Parameters are dropped in reverse order, so
/// `_held_port` outlives the socket.
#[expect(
    clippy::future_not_send,
    reason = "zincio sockets belong to one thread-per-core runtime and never move between threads"
)]
async fn accept_loop(
    _held_port: Arc<HeldPort>,
    listener: io::Result<std::net::TcpListener>,
    cancel_token: CancellationToken,
    config: ConfigArcSwap,
    options: TcpListenerOptions,
    http3: Arc<Http3Port>,
) {
    // The end of the server waits for the connections only after the last accept.
    let _client_work = ClientWork::begin();
    let new_listener = match listener {
        Ok(listener) => listener,
        Err(error) => {
            log_error!("Failed to clone a TCP listener for a thread: {error}");
            return;
        }
    };

    // On Windows, `from_std` would fail with cloned sockets due to IOCP not
    // allowing multiple completion ports for the same socket, so `from_std_poll`
    // is used instead (it uses \Device\Afd, used in zincio async runtime)
    #[cfg(not(windows))]
    let listener = zincio::net::TcpListener::from_std(new_listener);
    #[cfg(windows)]
    let listener = zincio::net::TcpListener::from_std_poll(new_listener);
    let listener = match listener {
        Ok(listener) => listener,
        Err(error) => {
            log_error!("Failed to register a TCP listener with a thread: {error}");
            return;
        }
    };

    #[cfg(unix)]
    let mut handle_exhaustion_backoff = std::time::Duration::from_millis(10);
    loop {
        let accept_result = tokio::select! {
            // A server that stops lets no client in, however late this starts.
            biased;
            () = shutdown_requested() => return,
            () = cancel_token.cancelled() => return,
            res = listener.accept() => res,
        };
        let socket = match accept_result {
            Ok((socket, _)) => {
                #[cfg(unix)]
                {
                    handle_exhaustion_backoff = std::time::Duration::from_millis(10);
                }
                socket
            }
            // The client has already reset the connection.
            Err(err) if err.kind() == io::ErrorKind::NotConnected => continue,
            Err(err) => {
                report_listener_error(
                    &config.load(),
                    format!("Failed to accept connection: {err}"),
                    "tcp_accept_error",
                    Some(err.to_string()),
                    "accept",
                );
                // EMFILE: out of file descriptors. Back off so the loop does
                // not spin until descriptors are freed.
                #[cfg(unix)]
                if err.raw_os_error() == Some(24) {
                    zincio::time::sleep(handle_exhaustion_backoff).await;
                    handle_exhaustion_backoff = handle_exhaustion_backoff
                        .saturating_mul(2)
                        .min(std::time::Duration::from_secs(1));
                }
                continue;
            }
        };
        if !ACCEPTED_SOCKETS_INHERIT_OPTIONS {
            let socket = SockRef::from(&socket);
            set_connection_options(&socket);
            set_buffer_sizes(&socket, &options);
        }

        let Ok(socket) = socket.into_poll() else {
            report_listener_error(
                &config.load(),
                "Failed to convert socket to poll-based I/O".to_string(),
                "tcp_socket_setup_error",
                None,
                "socket_setup",
            );
            continue;
        };

        let server_config = config.load_full();
        let http3 = Arc::clone(&http3);
        spawn_connection(async move {
            let setup = ConnectionSetup::start(server_config.connection_setup_timeout);
            let kernel_tls = options.kernel_tls == Some(true);
            serve_tcp_connection(socket, server_config, setup, http3, kernel_tls).await;
        });
    }
}

/// Client and server address log attributes of a TCP connection.
fn tcp_address_attrs(
    remote_addr: SocketAddr,
    local_addr: SocketAddr,
) -> [(&'static str, LogAttributeValue); 4] {
    [
        (
            "client.address",
            LogAttributeValue::String(remote_addr.ip().to_canonical().to_string()),
        ),
        (
            "client.port",
            LogAttributeValue::I64(i64::from(remote_addr.port())),
        ),
        (
            "server.address",
            LogAttributeValue::String(local_addr.ip().to_canonical().to_string()),
        ),
        (
            "server.port",
            LogAttributeValue::I64(i64::from(local_addr.port())),
        ),
    ]
}

/// Logs a connection error with an optional detail and the connection's
/// addresses.
fn report_connection_error(
    observability: &CompositeEventSink,
    message: String,
    error_type: &'static str,
    detail: Option<String>,
    addrs: (SocketAddr, SocketAddr),
) {
    let mut attrs = vec![("error.type", LogAttributeValue::String(error_type.into()))];
    if let Some(detail) = detail {
        attrs.push(("error.message", LogAttributeValue::String(detail)));
    }
    attrs.extend(tcp_address_attrs(addrs.0, addrs.1));
    emit_error(observability, message, attrs);
}

/// Reads the PROXY header when enabled, then the connection's remote and
/// local addresses: from the PROXY header when it carries them, else from
/// the socket. `None` when the connection cannot be served (logged).
#[expect(
    clippy::future_not_send,
    reason = "zincio sockets belong to one thread-per-core runtime and never move between threads"
)]
async fn connection_addresses(
    socket: zincio::net::PollTcpStream,
    server_config: &HttpServerConfig,
    setup: &ConnectionSetup,
) -> Option<(zincio::net::PollTcpStream, SocketAddr, SocketAddr)> {
    // The PROXY header arrives before the request, so this
    // comes from the global `http` block or the host block
    // without a hostname for this port.
    let (socket, proxy_addresses) = if server_config.proxy_protocol_enabled {
        match setup.run(read_proxy_header(socket)).await {
            Ok(header) => header,
            Err(e) => {
                report_listener_error(
                    server_config,
                    format!("Failed to read PROXY protocol header: {e}"),
                    "tcp_proxy_protocol_error",
                    Some(e.to_string()),
                    "proxy_protocol",
                );
                return None;
            }
        }
    } else {
        (socket, None)
    };

    if let Some(ProxyAddresses { client, server }) = proxy_addresses {
        return Some((socket, client, server));
    }
    let remote_addr = match socket.peer_addr() {
        Ok(remote_addr) => remote_addr,
        // The client has already reset the connection. Clients could fill the
        // error log with this.
        Err(error) if error.kind() == io::ErrorKind::NotConnected => return None,
        Err(_error) => {
            emit_error(
                &root_observability(server_config),
                "Failed to get remote address",
                vec![(
                    "error.type",
                    LogAttributeValue::String("tcp_remote_addr_error".into()),
                )],
            );
            return None;
        }
    };
    let Ok(local_addr) = socket.local_addr() else {
        emit_error(
            &root_observability(server_config),
            "Failed to get local address",
            vec![(
                "error.type",
                LogAttributeValue::String("tcp_local_addr_error".into()),
            )],
        );
        return None;
    };
    Some((socket, remote_addr, local_addr))
}

/// Serves one accepted TCP connection: PROXY header, then TLS (when the
/// server has a TLS resolver) or cleartext HTTP.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; connections run on the thread-per-core runtime, so the future never crosses threads"
)]
pub(super) async fn serve_tcp_connection(
    socket: zincio::net::PollTcpStream,
    server_config: Arc<HttpServerConfig>,
    setup: ConnectionSetup,
    http3: Arc<Http3Port>,
    kernel_tls: bool,
) {
    let Some((socket, remote_addr, local_addr)) =
        connection_addresses(socket, &server_config, &setup).await
    else {
        return;
    };
    let ip_observability = resolve_observability_sink(
        &server_config.observability_resolver,
        Some(local_addr.ip()),
        None,
        &CompositeEventSink::with_sampler(
            vec![],
            Some(TraceSampler::new(&server_config.trace_sampling)),
        ),
    );
    let accepted = AcceptedTcp {
        server_config,
        remote_addr,
        local_addr,
        ip_observability,
        setup,
        http3,
        kernel_tls,
    };
    if accepted.server_config.tls_resolver.is_some() {
        serve_tls(socket, accepted).await;
    } else {
        serve_cleartext(socket, accepted).await;
    }
}

/// An accepted TCP connection with known addresses.
struct AcceptedTcp {
    server_config: Arc<HttpServerConfig>,
    remote_addr: SocketAddr,
    local_addr: SocketAddr,
    /// Observability for the local IP, before a hostname is known.
    ip_observability: CompositeEventSink,
    setup: ConnectionSetup,
    http3: Arc<Http3Port>,
    #[cfg_attr(
        not(target_os = "linux"),
        expect(dead_code, reason = "`is_usable` is false on other systems")
    )]
    kernel_tls: bool,
}

impl AcceptedTcp {
    const fn addrs(&self) -> (SocketAddr, SocketAddr) {
        (self.remote_addr, self.local_addr)
    }

    /// A label for log messages, such as `client: 192.0.2.1:1234`.
    fn client_label(&self) -> String {
        format!(
            "client: {}:{}",
            self.remote_addr.ip().to_canonical(),
            self.remote_addr.port()
        )
    }

    /// Observability for the connection's IP and SNI hostname.
    fn host_observability(&self, hinted_hostname: Option<&str>) -> CompositeEventSink {
        resolve_observability_sink(
            &self.server_config.observability_resolver,
            Some(self.local_addr.ip()),
            hinted_hostname,
            &self.ip_observability,
        )
    }

    fn into_connection(
        self,
        hinted_hostname: Option<String>,
        connection_options: HttpConnectionOptions,
        connection_observability: CompositeEventSink,
        security: ConnectionSecurity,
    ) -> HttpConnection {
        HttpConnection {
            conn_addr: ConnectionAddr::Tcp {
                remote_address: self.remote_addr,
                local_address: self.local_addr,
            },
            server_config: self.server_config,
            hinted_hostname,
            security,
            connection_options,
            connection_observability,
            http3: Some(self.http3),
        }
    }
}

/// Serves a cleartext connection as h2c or HTTP/1.x, as the connection
/// options allow.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; connections run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn serve_cleartext(socket: zincio::net::PollTcpStream, accepted: AcceptedTcp) {
    let connection_options = resolve_http_connection_options(
        &accepted.server_config.http_connection_options_resolver,
        Some(accepted.local_addr.ip()),
        None,
    );
    match connection_options.protocols.cleartext() {
        Some(CleartextProtocol::Http2) => {
            let observability = accepted.ip_observability.clone();
            let connection = accepted.into_connection(
                None,
                connection_options,
                observability,
                ConnectionSecurity::Cleartext,
            );
            ferric_core::tcp::limit_unsent(&socket);
            Box::pin(handle_http2_connection(socket, connection)).await;
        }
        Some(CleartextProtocol::Http1) => {
            let observability = accepted.ip_observability.clone();
            let connection = accepted.into_connection(
                None,
                connection_options,
                observability,
                ConnectionSecurity::Cleartext,
            );
            Box::pin(handle_http1_connection_zerocopy(socket, connection)).await;
        }
        None => {
            report_connection_error(
                &accepted.ip_observability,
                format!(
                    "Plain TCP listener requires HTTP/1.x or h2c support ({})",
                    accepted.client_label()
                ),
                "tcp_http1_required",
                None,
                accepted.addrs(),
            );
        }
    }
}

/// Runs the TLS handshake with the certificate resolver chosen by local IP
/// and SNI, then serves HTTP/2 or HTTP/1.x as ALPN negotiated. Without a
/// resolver the handshake is completed with no certificate, so it fails.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; connections run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn serve_tls(socket: zincio::net::PollTcpStream, accepted: AcceptedTcp) {
    let Some(tls_resolver) = accepted.server_config.tls_resolver.clone() else {
        return;
    };
    let start_handshake = match accepted
        .setup
        .run(tokio_rustls::LazyConfigAcceptor::new(
            ferric_tls::ech::acceptor(accepted.server_config.ech.as_ref()),
            socket.into(),
        ))
        .await
    {
        Ok(start_handshake) => start_handshake,
        Err(e) => {
            report_connection_error(
                &accepted.ip_observability,
                format!(
                    "Failed to start TLS handshake ({}) {e}",
                    accepted.client_label()
                ),
                "tcp_tls_handshake_error",
                Some(e.to_string()),
                accepted.addrs(),
            );
            emit_connection_error_metric(
                &accepted.ip_observability,
                Transport::Tcp,
                "tls_handshake",
            );
            return;
        }
    };
    let sni = start_handshake
        .client_hello()
        .server_name()
        .map(std::borrow::ToOwned::to_owned);
    let hinted_hostname = sni.as_deref().and_then(normalize_host_for_lookup);
    let host_tls = tls_resolver
        .lookup(Some(accepted.local_addr.ip()), sni.as_deref())
        .cloned();
    let Some(host_tls) = host_tls else {
        reject_without_certificate(start_handshake, &accepted, hinted_hostname.as_deref()).await;
        return;
    };

    let handshake_start = Instant::now();
    let handshake_result = accepted
        .setup
        .run(host_tls.resolver.handshake(start_handshake))
        .await;
    let handshake_duration = handshake_start.elapsed();
    let tls_observability = accepted.host_observability(hinted_hostname.as_deref());
    let tls_stream = match handshake_result {
        Ok(Some(tls_stream)) => tls_stream,
        Ok(None) => return,
        Err(e) => {
            let mut attrs = vec![
                (
                    "error.type",
                    LogAttributeValue::String("tcp_tls_handshake_error".into()),
                ),
                ("error.message", LogAttributeValue::String(e.to_string())),
            ];
            attrs.extend(tcp_address_attrs(accepted.remote_addr, accepted.local_addr));
            let failure = HandshakeFailure {
                observability: &tls_observability,
                transport: Transport::Tcp,
                message: format!(
                    "Failed to start TLS handshake ({}): {e}",
                    accepted.client_label()
                ),
                attrs,
                server_name: hinted_hostname.as_deref(),
                duration: handshake_duration,
            };
            report_handshake_failure(failure, &e, host_tls.resolver.as_ref());
            return;
        }
    };

    let negotiated = NegotiatedTls::from_connection(
        tls_stream.get_ref().1,
        &host_tls.client_auth,
        accepted.server_config.ech.is_some(),
    );
    let host = hinted_hostname
        .clone()
        .unwrap_or_else(|| "_global".to_string());
    let _active =
        record_handshake_success(&tls_observability, &host, handshake_duration, &negotiated);
    serve_tls_stream(
        tls_stream,
        accepted,
        hinted_hostname,
        negotiated,
        &tls_observability,
    )
    .await;
}

/// Serves an established TLS connection as HTTP/2 or HTTP/1.x, as ALPN
/// negotiated and the connection options allow.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; connections run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn serve_tls_stream(
    tls_stream: tokio_rustls::server::TlsStream<ferric_tls::TlsInnerSocket>,
    accepted: AcceptedTcp,
    hinted_hostname: Option<String>,
    negotiated: NegotiatedTls,
    tls_observability: &CompositeEventSink,
) {
    let connection_options = resolve_http_connection_options(
        &accepted.server_config.http_connection_options_resolver,
        Some(accepted.local_addr.ip()),
        hinted_hostname.as_deref(),
    );
    let http2 = negotiated.http2;
    if http2 {
        let connection = accepted.into_connection(
            hinted_hostname,
            connection_options,
            tls_observability.clone(),
            negotiated.into(),
        );
        match tls_stream.get_ref().0 {
            ferric_tls::TlsInnerSocket::Tcp(socket) => ferric_core::tcp::limit_unsent(socket),
            #[cfg(unix)]
            ferric_tls::TlsInnerSocket::Unix(_) => {}
        }
        Box::pin(handle_http2_connection(tls_stream, connection)).await;
    } else if connection_options.protocols.http1() {
        #[cfg(target_os = "linux")]
        let tls_stream = if accepted.kernel_tls {
            match kernel_tls::KernelTlsStream::new(tls_stream).await {
                Ok(tls_stream) => {
                    let connection = accepted.into_connection(
                        hinted_hostname,
                        connection_options,
                        tls_observability.clone(),
                        negotiated.into(),
                    );
                    Box::pin(handle_http1_connection_zerocopy(tls_stream, connection)).await;
                    return;
                }
                Err((tls_stream, error)) => {
                    report_connection_error(
                        tls_observability,
                        format!(
                            "The kernel does not encrypt for a connection, so Ferric does ({}): \
                             {error}",
                            accepted.client_label()
                        ),
                        "tcp_kernel_tls_error",
                        Some(error.to_string()),
                        accepted.addrs(),
                    );
                    tls_stream
                }
            }
        } else {
            tls_stream
        };
        let connection = accepted.into_connection(
            hinted_hostname,
            connection_options,
            tls_observability.clone(),
            negotiated.into(),
        );
        Box::pin(handle_http1_connection(tls_stream, connection)).await;
    } else {
        report_connection_error(
            tls_observability,
            format!(
                "TLS connection did not negotiate a supported HTTP protocol ({})",
                accepted.client_label()
            ),
            "tcp_tls_protocol_error",
            None,
            accepted.addrs(),
        );
    }
}

/// Completes the handshake with a configuration that has no certificate, so
/// the client gets a TLS alert, and logs the failure.
#[expect(
    clippy::future_not_send,
    reason = "zincio sockets belong to one thread-per-core runtime and never move between threads"
)]
async fn reject_without_certificate(
    start_handshake: tokio_rustls::StartHandshake<ferric_tls::TlsInnerSocket>,
    accepted: &AcceptedTcp,
    hinted_hostname: Option<&str>,
) {
    let Ok(builder) = ferric_tls::builder::server_config_builder() else {
        return;
    };
    let tls_config = builder
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(NoCertResolver));
    if let Err(e) = accepted
        .setup
        .run(start_handshake.into_stream(Arc::new(tls_config)))
        .await
    {
        report_connection_error(
            &accepted.host_observability(hinted_hostname),
            format!(
                "Failed to start TLS handshake ({}): {e}",
                accepted.client_label()
            ),
            "tcp_tls_handshake_error",
            Some(e.to_string()),
            accepted.addrs(),
        );
    }
}

/// Has a socket on `[::]` accept IPv4 clients too. A socket on another address
/// has none.
pub(super) fn accept_ipv4(socket: &socket2::Socket, address: SocketAddr) {
    if address.is_ipv6()
        && address.ip().is_unspecified()
        && let Err(error) = socket.set_only_v6(false)
    {
        log_warn!("The listener on {address} accepts only IPv6 clients: {error}");
    }
}

/// Sets the options that every connection has, on the connection or on the listener that hands them
/// down.
///
/// A connection also works without them, so failures are ignored.
fn set_connection_options(socket: &SockRef<'_>) {
    // Small responses must not wait for the acknowledgement of earlier data.
    let _best_effort = socket.set_tcp_nodelay(true);
    ferric_core::tcp::enable_keepalive(&**socket);
}

/// Sets the buffer sizes of an accepted socket. Like those of the listener, they are best effort.
fn set_buffer_sizes(socket: &SockRef<'_>, options: &TcpListenerOptions) {
    if let Some(size) = options.send_buffer_size {
        let _best_effort = socket.set_send_buffer_size(size);
    }
    if let Some(size) = options.recv_buffer_size {
        let _best_effort = socket.set_recv_buffer_size(size);
    }
}

fn build_tcp_listener(options: TcpListenerOptions) -> io::Result<std::net::TcpListener> {
    let TcpListenerOptions {
        address,
        send_buffer_size,
        recv_buffer_size,
        backlog,
        multipath,
        kernel_tls: _,
    } = options;
    let domain = if address.is_ipv6() {
        socket2::Domain::IPV6
    } else {
        socket2::Domain::IPV4
    };

    #[cfg(target_os = "linux")]
    let listener_socket = if multipath {
        match socket2::Socket::new(
            domain,
            socket2::Type::STREAM,
            Some(socket2::Protocol::MPTCP),
        ) {
            Ok(s) => {
                log_info!("MPTCP listener enabled on {}", address);
                s
            }
            Err(e) => {
                log_warn!(
                    "MPTCP requested but unavailable ({}), falling back to standard TCP on {}",
                    e,
                    address
                );
                socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?
            }
        }
    } else {
        socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?
    };

    // STUB: Intentional platform stub. MPTCP is Linux-only, so on other platforms
    // fall back to standard TCP; the full MPTCP implementation is the Linux branch above.
    #[cfg(not(target_os = "linux"))]
    let listener_socket = {
        if multipath {
            log_warn!(
                "MPTCP is not supported on this platform, falling back to standard TCP on {}",
                address
            );
        }
        socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?
    };

    if let Err(error) = listener_socket.set_reuse_address(!cfg!(windows)) {
        log_warn!("A restart may have to wait for the port of {address}: {error}");
    }
    if let Some(size) = send_buffer_size
        && let Err(error) = listener_socket.set_send_buffer_size(size)
    {
        log_warn!("Cannot set `send_buf` to {size} on {address}: {error}");
    }
    if let Some(size) = recv_buffer_size
        && let Err(error) = listener_socket.set_recv_buffer_size(size)
    {
        log_warn!("Cannot set `recv_buf` to {size} on {address}: {error}");
    }
    if ACCEPTED_SOCKETS_INHERIT_OPTIONS {
        set_connection_options(&SockRef::from(&listener_socket));
    }
    accept_ipv4(&listener_socket, address);

    listener_socket.bind(&address.into())?;
    listener_socket.listen(backlog.unwrap_or(DEFAULT_SOCKET_BACKLOG))?;

    Ok(listener_socket.into())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn a_connection_has_the_options_of_its_listener() {
        const BUFFER_SIZE: usize = 65_536;
        for multipath in [false, true] {
            let listener = build_tcp_listener(TcpListenerOptions {
                address: SocketAddr::from(([127, 0, 0, 1], 0)),
                send_buffer_size: Some(BUFFER_SIZE),
                recv_buffer_size: Some(BUFFER_SIZE),
                backlog: None,
                multipath,
                kernel_tls: None,
            })
            .unwrap();
            let _client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let (socket, _) = listener.accept().unwrap();
            let socket = SockRef::from(&socket);
            assert!(socket.tcp_nodelay().unwrap(), "multipath: {multipath}");
            assert!(socket.keepalive().unwrap(), "multipath: {multipath}");
            let listener = SockRef::from(&listener);
            assert_eq!(
                socket.tcp_keepalive_time().unwrap(),
                listener.tcp_keepalive_time().unwrap()
            );
            assert_eq!(
                socket.tcp_keepalive_interval().unwrap(),
                listener.tcp_keepalive_interval().unwrap()
            );
            assert_eq!(
                socket.tcp_keepalive_retries().unwrap(),
                listener.tcp_keepalive_retries().unwrap()
            );
            // Linux doubles the sizes, for its own data.
            assert_eq!(socket.send_buffer_size().unwrap(), 2 * BUFFER_SIZE);
            assert_eq!(socket.recv_buffer_size().unwrap(), 2 * BUFFER_SIZE);
        }
    }
}
