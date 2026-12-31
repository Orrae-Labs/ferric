//! Unix domain socket listener and connection handling (Unix only)

use std::collections::HashMap;
use std::ffi::OsString;
use std::io;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ferric_core::config::{ServerConfigurationBlock, ServerConfigurationValue};
use ferric_core::runtime::Runtime;
use ferric_core::shutdown::{ClientWork, shutdown_requested};
use ferric_core::{log_error, log_info};
use ferric_observability::sampler::TraceSampler;
use ferric_observability::{CompositeEventSink, LogAttributeValue};
use tokio_util::sync::CancellationToken;

use crate::handler::ConnectionSecurity;

use super::common::{
    CleartextProtocol, ConfigArcSwap, ConnectionSetup, HttpConnectionOptions, HttpServerConfig,
    NoCertResolver, emit_error, normalize_host_for_lookup, resolve_http_connection_options,
    resolve_observability_sink, resolve_root_observability_sink, spawn_connection,
};
use super::native_sockets::{
    ConnectionAddr, DEFAULT_SOCKET_BACKLOG, HandshakeFailure, HttpConnection, NegotiatedTls,
    Transport, emit_connection_error_metric, handle_http1_connection,
    handle_http1_connection_zerocopy, handle_http2_connection, record_handshake_success,
    report_handshake_failure,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::server) struct UnixListenerOptions {
    pub path: PathBuf,
    pub backlog: Option<i32>,
    pub mode: Option<u32>,
    pub owner: Option<nix::unistd::Uid>,
    pub group: Option<nix::unistd::Gid>,
}

/// The device and inode of a file. A file has one, however many names it has.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct FileId(u64, u64);

impl FileId {
    /// # Errors
    ///
    /// Returns an error when there is no file at `path`, or when Ferric may not
    /// look at it.
    pub(super) fn at(path: &Path) -> io::Result<Self> {
        let metadata = std::fs::symlink_metadata(path)?;
        Ok(Self(metadata.dev(), metadata.ino()))
    }
}

/// A socket file that Ferric created, removed on drop unless another file has
/// taken its place.
struct SocketFile {
    path: PathBuf,
    id: FileId,
}

impl SocketFile {
    fn is_in_place(&self) -> bool {
        FileId::at(&self.path).is_ok_and(|id| id == self.id)
    }
}

impl Drop for SocketFile {
    fn drop(&mut self) {
        if self.is_in_place() {
            // Nothing is left to do about a file that cannot be removed.
            let _removed = std::fs::remove_file(&self.path);
        }
    }
}

/// A Unix socket that is ready to accept connections.
pub(super) struct BoundUnixListener {
    options: UnixListenerOptions,
    listener: std::os::unix::net::UnixListener,
    /// At a temporary path if a running listener has the configured one.
    file: SocketFile,
}

impl BoundUnixListener {
    /// Binds the socket of `options`. If a running listener owns the file at its
    /// path, this file stays until [`UnixListenerHandle::start`].
    ///
    /// # Errors
    ///
    /// Returns an error when the path exists and is not a socket, when there is
    /// no free temporary path, or when creating, binding, setting the
    /// permissions of or listening on the socket fails.
    pub(super) fn bind(
        options: UnixListenerOptions,
        replaces_running: bool,
        configured: &[PathBuf],
    ) -> io::Result<Self> {
        let path = if replaces_running {
            temporary_path(&options.path, configured)?
        } else {
            options.path.clone()
        };
        let listener = build_unix_listener(&options, &path)?;
        let id = FileId::at(&path)?;
        Ok(Self {
            options,
            listener,
            file: SocketFile { path, id },
        })
    }

    pub(super) fn path(&self) -> &Path {
        &self.options.path
    }

    pub(super) const fn file_id(&self) -> FileId {
        self.file.id
    }

    /// Gives the socket file its configured path. This replaces the file of the
    /// previous listener at once, so that clients always find a socket there.
    fn publish(&mut self) -> io::Result<()> {
        if self.file.path != self.options.path {
            std::fs::rename(&self.file.path, &self.options.path)?;
            self.file.path.clone_from(&self.options.path);
        }
        Ok(())
    }
}

/// A free path in the same directory that is as long as `path`, since a socket
/// path has a maximum length. The paths in `configured` are not free, even if
/// there is no file yet.
///
/// # Errors
///
/// Returns an error when every such path is taken.
fn temporary_path(path: &Path, configured: &[PathBuf]) -> io::Result<PathBuf> {
    let mut last_bytes = (b'!'..=b'~').rev().filter(|byte| *byte != b'/');
    let candidate = last_bytes.find_map(|byte| {
        let mut bytes = path.as_os_str().as_bytes().to_vec();
        *bytes.last_mut()? = byte;
        let candidate = PathBuf::from(OsString::from_vec(bytes));
        // Another directive can have this file under another name.
        let is_free = !configured.contains(&candidate)
            && std::fs::symlink_metadata(&candidate)
                .is_err_and(|error| error.kind() == io::ErrorKind::NotFound);
        is_free.then_some(candidate)
    });
    candidate.ok_or_else(|| io::Error::other("no temporary name is free in its directory"))
}

/// A running Unix socket listener. Dropping it closes the listener.
pub(super) struct UnixListenerHandle {
    options: UnixListenerOptions,
    cancel_token: Arc<CancellationToken>,
    file: SocketFile,
}

impl UnixListenerHandle {
    /// Starts an accept loop for `bound` on every primary runtime thread.
    ///
    /// # Errors
    ///
    /// Returns an error when the socket file cannot replace the one of the
    /// previous listener.
    pub(super) fn start(
        mut bound: BoundUnixListener,
        config: &ConfigArcSwap,
        runtime: &mut Runtime,
    ) -> Result<Self, io::Error> {
        bound.publish()?;
        let BoundUnixListener {
            options,
            listener,
            file,
        } = bound;

        if config.load().tls_resolver.is_some() {
            log_info!("HTTPS server listening on unix:{}", options.path.display());
        } else {
            log_info!("HTTP server listening on unix:{}", options.path.display());
        }

        let cancel_token = Arc::new(CancellationToken::new());
        let config = config.clone();
        let task_cancel_token = cancel_token.clone();
        let path = options.path.clone();

        runtime.spawn_primary_task(move || {
            Box::pin(accept_loop(
                listener.try_clone(),
                task_cancel_token.clone(),
                config.clone(),
                path.clone(),
            ))
        });

        Ok(Self {
            options,
            cancel_token,
            file,
        })
    }

    pub(super) fn path(&self) -> &Path {
        &self.options.path
    }

    pub(super) const fn file_id(&self) -> FileId {
        self.file.id
    }

    /// Whether this listener is what `options` ask for, and clients can still
    /// reach it.
    pub(super) fn serves(&self, options: &UnixListenerOptions) -> bool {
        self.options == *options && self.file.is_in_place()
    }
}

impl Drop for UnixListenerHandle {
    fn drop(&mut self) {
        self.cancel_token.cancel();
    }
}

/// Logs a listener-level error for `unix_path` and counts it in the
/// connection error metric under `stage`.
fn report_listener_error(
    server_config: &HttpServerConfig,
    message: String,
    attrs: Vec<(&'static str, LogAttributeValue)>,
    stage: &'static str,
) {
    let observability = resolve_root_observability_sink(
        &server_config.observability_resolver,
        Some(&TraceSampler::new(&server_config.trace_sampling)),
    );
    emit_error(&observability, message, attrs);
    emit_connection_error_metric(&observability, Transport::Unix, stage);
}

/// Accepts connections on one primary thread until the listener is
/// cancelled or the server stops.
#[expect(
    clippy::future_not_send,
    reason = "zincio sockets belong to one thread-per-core runtime and never move between threads"
)]
async fn accept_loop(
    listener: io::Result<std::os::unix::net::UnixListener>,
    cancel_token: Arc<CancellationToken>,
    config: ConfigArcSwap,
    unix_path: PathBuf,
) {
    // The end of the server waits for the connections only after the last accept.
    let _client_work = ClientWork::begin();
    let new_listener = match listener {
        Ok(listener) => listener,
        Err(error) => {
            log_error!("Failed to clone a Unix socket listener for a thread: {error}");
            return;
        }
    };
    let listener = match zincio::net::UnixListener::from_std(new_listener) {
        Ok(listener) => listener,
        Err(error) => {
            log_error!("Failed to register a Unix socket listener with a thread: {error}");
            return;
        }
    };

    let mut handle_exhaustion_backoff = Duration::from_millis(10);
    loop {
        let accept_result = tokio::select! {
            // A server that stops lets no client in, however late this starts.
            biased;
            () = shutdown_requested() => return,
            () = cancel_token.cancelled() => return,
            res = listener.accept() => res,
        };
        let socket = match accept_result {
            Ok((socket, _addr)) => {
                handle_exhaustion_backoff = Duration::from_millis(10);
                socket
            }
            Err(err) => {
                report_listener_error(
                    &config.load(),
                    format!("Failed to accept Unix connection: {err}"),
                    vec![
                        (
                            "error.type",
                            LogAttributeValue::String("unix_accept_error".into()),
                        ),
                        ("error.message", LogAttributeValue::String(err.to_string())),
                        (
                            "server.address",
                            LogAttributeValue::String(unix_path.display().to_string()),
                        ),
                    ],
                    "accept",
                );
                // EMFILE: out of file descriptors. Back off so the loop does
                // not spin until descriptors are freed.
                if err.raw_os_error() == Some(24) {
                    zincio::time::sleep(handle_exhaustion_backoff).await;
                    handle_exhaustion_backoff = handle_exhaustion_backoff
                        .saturating_mul(2)
                        .min(Duration::from_secs(1));
                }
                continue;
            }
        };

        let Ok(socket) = socket.into_poll() else {
            report_listener_error(
                &config.load(),
                "Failed to convert Unix socket to poll-based I/O".to_string(),
                vec![(
                    "error.type",
                    LogAttributeValue::String("unix_socket_setup_error".into()),
                )],
                "socket_setup",
            );
            continue;
        };

        let server_config = config.load_full();
        let accepted = AcceptedUnix {
            setup: ConnectionSetup::start(server_config.connection_setup_timeout),
            server_config,
            unix_path: unix_path.clone(),
        };
        spawn_connection(serve_unix_connection(socket, accepted));
    }
}

/// An accepted Unix socket connection.
pub(super) struct AcceptedUnix {
    pub(super) server_config: Arc<HttpServerConfig>,
    pub(super) unix_path: PathBuf,
    pub(super) setup: ConnectionSetup,
}

impl AcceptedUnix {
    fn server_address_attr(&self) -> (&'static str, LogAttributeValue) {
        (
            "server.address",
            LogAttributeValue::String(self.unix_path.display().to_string()),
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
            conn_addr: ConnectionAddr::Unix {
                unix_socket_path: self.unix_path,
            },
            server_config: self.server_config,
            hinted_hostname,
            security,
            connection_options,
            connection_observability,
            http3: None,
        }
    }
}

/// Serves one accepted Unix connection with TLS (when the server has a TLS
/// resolver) or cleartext HTTP.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; connections run on the thread-per-core runtime, so the future never crosses threads"
)]
pub(super) async fn serve_unix_connection(
    socket: zincio::net::PollUnixStream,
    accepted: AcceptedUnix,
) {
    let ip_observability = resolve_observability_sink(
        &accepted.server_config.observability_resolver,
        None,
        None,
        &CompositeEventSink::with_sampler(
            vec![],
            Some(TraceSampler::new(&accepted.server_config.trace_sampling)),
        ),
    );
    if accepted.server_config.tls_resolver.is_some() {
        serve_tls(socket, accepted, ip_observability).await;
    } else {
        serve_cleartext(socket, accepted, ip_observability).await;
    }
}

/// Serves a cleartext connection as h2c or HTTP/1.x, as the connection
/// options allow.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; connections run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn serve_cleartext(
    socket: zincio::net::PollUnixStream,
    accepted: AcceptedUnix,
    ip_observability: CompositeEventSink,
) {
    let connection_options = resolve_http_connection_options(
        &accepted.server_config.http_connection_options_resolver,
        None,
        None,
    );
    match connection_options.protocols.cleartext() {
        Some(CleartextProtocol::Http2) => {
            let connection = accepted.into_connection(
                None,
                connection_options,
                ip_observability,
                ConnectionSecurity::Cleartext,
            );
            Box::pin(handle_http2_connection(socket, connection)).await;
        }
        Some(CleartextProtocol::Http1) => {
            let connection = accepted.into_connection(
                None,
                connection_options,
                ip_observability,
                ConnectionSecurity::Cleartext,
            );
            Box::pin(handle_http1_connection_zerocopy(socket, connection)).await;
        }
        None => {
            emit_error(
                &ip_observability,
                "Unix listener requires HTTP/1.x or h2c support",
                vec![
                    (
                        "error.type",
                        LogAttributeValue::String("unix_http1_required".into()),
                    ),
                    accepted.server_address_attr(),
                ],
            );
        }
    }
}

/// Runs the TLS handshake with the certificate resolver chosen by SNI, then
/// serves HTTP/2 or HTTP/1.x as ALPN negotiated. Without a resolver the
/// handshake is completed with no certificate, so it fails.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; connections run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn serve_tls(
    socket: zincio::net::PollUnixStream,
    accepted: AcceptedUnix,
    ip_observability: CompositeEventSink,
) {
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
            emit_error(
                &ip_observability,
                format!(
                    "Failed to start TLS handshake on unix:{} {e}",
                    accepted.unix_path.display()
                ),
                vec![
                    (
                        "error.type",
                        LogAttributeValue::String("unix_tls_handshake_error".into()),
                    ),
                    ("error.message", LogAttributeValue::String(e.to_string())),
                    accepted.server_address_attr(),
                ],
            );
            emit_connection_error_metric(&ip_observability, Transport::Unix, "tls_handshake");
            return;
        }
    };
    let sni = start_handshake
        .client_hello()
        .server_name()
        .map(ToOwned::to_owned);
    let hinted_hostname = sni.as_deref().and_then(normalize_host_for_lookup);
    // A Unix socket has no local IP, so only the hostname selects the resolver.
    let host_tls = tls_resolver.lookup(None, sni.as_deref()).cloned();
    let tls_observability = resolve_observability_sink(
        &accepted.server_config.observability_resolver,
        None,
        hinted_hostname.as_deref(),
        &ip_observability,
    );
    let Some(host_tls) = host_tls else {
        reject_without_certificate(start_handshake, &accepted, &tls_observability).await;
        return;
    };

    let handshake_start = Instant::now();
    let handshake_result = accepted
        .setup
        .run(host_tls.resolver.handshake(start_handshake))
        .await;
    let handshake_duration = handshake_start.elapsed();
    let tls_stream = match handshake_result {
        Ok(Some(tls_stream)) => tls_stream,
        Ok(None) => return,
        Err(e) => {
            let failure = HandshakeFailure {
                observability: &tls_observability,
                transport: Transport::Unix,
                message: format!("Failed to start TLS handshake: {e}"),
                attrs: vec![
                    (
                        "error.type",
                        LogAttributeValue::String("unix_tls_handshake_error".into()),
                    ),
                    ("error.message", LogAttributeValue::String(e.to_string())),
                    accepted.server_address_attr(),
                ],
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
    accepted: AcceptedUnix,
    hinted_hostname: Option<String>,
    negotiated: NegotiatedTls,
    tls_observability: &CompositeEventSink,
) {
    let connection_options = resolve_http_connection_options(
        &accepted.server_config.http_connection_options_resolver,
        None,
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
        Box::pin(handle_http2_connection(tls_stream, connection)).await;
    } else if connection_options.protocols.http1() {
        let connection = accepted.into_connection(
            hinted_hostname,
            connection_options,
            tls_observability.clone(),
            negotiated.into(),
        );
        Box::pin(handle_http1_connection(tls_stream, connection)).await;
    } else {
        emit_error(
            tls_observability,
            "TLS connection did not negotiate a supported HTTP protocol",
            vec![(
                "error.type",
                LogAttributeValue::String("unix_tls_protocol_error".into()),
            )],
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
    accepted: &AcceptedUnix,
    tls_observability: &CompositeEventSink,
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
        emit_error(
            tls_observability,
            format!("Failed to start TLS handshake: {e}"),
            vec![
                (
                    "error.type",
                    LogAttributeValue::String("unix_tls_handshake_error".into()),
                ),
                ("error.message", LogAttributeValue::String(e.to_string())),
                accepted.server_address_attr(),
            ],
        );
    }
}

/// Reads the `unix` directives of the global configuration.
///
/// # Errors
///
/// Returns an error when a `unix` directive has no string path, an empty
/// path, a path with a NUL byte or one that is longer than the system allows,
/// an invalid `mode`, an `owner` or `group` that does not exist, or a path used by another
/// `unix` directive.
pub(super) fn resolve_unix_listener_options(
    global_config: &ServerConfigurationBlock,
) -> anyhow::Result<Vec<UnixListenerOptions>> {
    let Some(entries) = global_config.directives.get("unix") else {
        return Ok(Vec::new());
    };
    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        let raw = entry
            .args
            .first()
            .and_then(|v| v.as_string_with_interpolations(&HashMap::<String, String>::new()))
            .ok_or_else(|| anyhow::anyhow!("unix directive requires a string path"))?;
        let raw = raw.trim();
        if raw.is_empty() {
            anyhow::bail!("unix directive path cannot be empty");
        }

        // Absolute from the first start on, so that a reload finds the same path.
        let path = std::path::absolute(raw)
            .map_err(|e| anyhow::anyhow!("cannot make the unix socket path absolute: {e}"))?;

        std::os::unix::net::SocketAddr::from_pathname(&path).map_err(|e| {
            anyhow::anyhow!("cannot use the unix socket path '{}': {e}", path.display())
        })?;

        let children = entry.children.as_ref();
        let backlog = children
            .and_then(|c| c.get_value("backlog"))
            .map(super::backlog_size)
            .transpose()
            .map_err(|e| anyhow::anyhow!("unix `backlog` {e}"))?;
        let mode = permission_value(children, "mode")?
            .map(parse_mode_value)
            .transpose()
            .map_err(|e| anyhow::anyhow!("unix `mode`: {e}"))?;
        let owner = permission_value(children, "owner")?
            .map(resolve_uid)
            .transpose()
            .map_err(|e| anyhow::anyhow!("unix `owner`: {e}"))?;
        let group = permission_value(children, "group")?
            .map(resolve_gid)
            .transpose()
            .map_err(|e| anyhow::anyhow!("unix `group`: {e}"))?;

        out.push(UnixListenerOptions {
            path,
            backlog,
            mode,
            owner,
            group,
        });
    }
    let mut seen = std::collections::HashSet::new();
    for opt in &out {
        if !seen.insert(opt.path.clone()) {
            anyhow::bail!("duplicate unix socket path '{}'", opt.path.display());
        }
    }
    Ok(out)
}

/// The value of a directive that limits who can use a socket. Such a directive
/// is never ignored, so one without a value is an error.
fn permission_value<'a>(
    children: Option<&'a ServerConfigurationBlock>,
    name: &str,
) -> anyhow::Result<Option<&'a ServerConfigurationValue>> {
    let Some(entry) = children
        .and_then(|c| c.directives.get(name))
        .and_then(|entries| entries.last())
    else {
        return Ok(None);
    };
    match entry.args.first() {
        Some(value) => Ok(Some(value)),
        None => anyhow::bail!("unix `{name}` requires a value"),
    }
}

/// The text of a string value, with environment variables filled in.
fn resolved_string(value: &ServerConfigurationValue) -> Option<String> {
    value.as_string_with_interpolations(&HashMap::<String, String>::new())
}

fn parse_mode_value(value: &ServerConfigurationValue) -> anyhow::Result<u32> {
    match value {
        ServerConfigurationValue::Number(n, _) => match u32::try_from(*n) {
            Ok(mode) if mode <= 0o777 => Ok(mode),
            _ => anyhow::bail!("mode number must be 0..0o777 (0..511), got {n}"),
        },
        ServerConfigurationValue::String(..) | ServerConfigurationValue::InterpolatedString(..) => {
            parse_mode_str(&resolved_string(value).unwrap_or_default())
        }
        ServerConfigurationValue::Float(..) | ServerConfigurationValue::Boolean(..) => {
            anyhow::bail!("mode must be a string like \"0660\" or number")
        }
    }
}

fn parse_mode_str(s: &str) -> anyhow::Result<u32> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        anyhow::bail!("empty mode");
    }
    let octal_str = trimmed
        .strip_prefix("0o")
        .or_else(|| trimmed.strip_prefix("0O"))
        .unwrap_or(trimmed);
    if octal_str.is_empty() || !octal_str.chars().all(|c| ('0'..='7').contains(&c)) {
        anyhow::bail!("mode must be octal digits (0-7), got '{s}'");
    }
    let mode =
        u32::from_str_radix(octal_str, 8).map_err(|e| anyhow::anyhow!("invalid octal: {e}"))?;
    if mode > 0o777 {
        anyhow::bail!("mode must be <= 0o777, got {mode:o}");
    }
    Ok(mode)
}

/// Checks that the socket file at `path` is a leftover, which can be removed.
///
/// # Errors
///
/// Returns an error if a program listens on the socket, or if that cannot be
/// found out.
fn refuse_live_socket(path: &Path) -> io::Result<()> {
    let socket = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)?;
    // Ferric must not wait for a program that does not accept its connections.
    socket.set_nonblocking(true)?;
    leftover_or_error(path, socket.connect(&socket2::SockAddr::unix(path)?))
}

/// What a `connection` to the socket file at `path` says about its use.
fn leftover_or_error(path: &Path, connection: io::Result<()>) -> io::Result<()> {
    let path = path.display();
    let Err(error) = connection else {
        return Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            format!("another program uses the socket {path}"),
        ));
    };
    let kind = error.kind();
    if matches!(
        kind,
        io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
    ) {
        return Ok(());
    }
    // The system also answers this for a socket that no program listens on.
    if kind == io::ErrorKind::PermissionDenied {
        return Err(io::Error::new(
            kind,
            format!(
                "cannot tell whether a program uses the socket {path} ({error}); \
                 if no program does, remove the file"
            ),
        ));
    }
    Err(io::Error::new(
        io::ErrorKind::AddrInUse,
        format!("another program uses the socket {path} ({error})"),
    ))
}

/// Creates the socket of `options` with its file at `path`.
fn build_unix_listener(
    options: &UnixListenerOptions,
    path: &Path,
) -> io::Result<std::os::unix::net::UnixListener> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileTypeExt;
            if meta.file_type().is_socket() {
                refuse_live_socket(path)?;
                // A failed removal shows up as a bind error below.
                let _removed = std::fs::remove_file(path);
            } else {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("path {} already exists and is not a socket", path.display()),
                ));
            }
        }
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }

    // The standard library cannot set the backlog of a Unix listener.
    let socket = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)?;
    let addr = socket2::SockAddr::unix(path)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    socket.bind(&addr)?;
    // Clients cannot connect before `listen`, so none gets in with the wrong
    // permissions.
    if let Err(error) = apply_permissions(options, path) {
        // The permission error is the one to report.
        let _removed = std::fs::remove_file(path);
        return Err(error);
    }
    let backlog = options.backlog.unwrap_or(DEFAULT_SOCKET_BACKLOG);
    socket.listen(backlog)?;
    Ok(socket.into())
}

/// Sets the mode, the owner and the group of the socket file at `path`.
fn apply_permissions(options: &UnixListenerOptions, path: &Path) -> io::Result<()> {
    if let Some(mode) = options.mode {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            .map_err(|e| io::Error::new(e.kind(), format!("cannot set `mode` {mode:04o}: {e}")))?;
    }
    if options.owner.is_some() || options.group.is_some() {
        nix::unistd::chown(path, options.owner, options.group).map_err(|e| {
            io::Error::new(
                io::Error::from(e).kind(),
                format!("cannot set `owner` or `group`: {e}"),
            )
        })?;
    }
    Ok(())
}

/// A numeric user or group ID. `chown` leaves the owner alone for the highest
/// one, so that one is not an ID.
fn parse_id(s: &str) -> Option<u32> {
    s.parse::<u32>().ok().filter(|id| *id != u32::MAX)
}

/// The user or group in `value`, as text.
fn name_or_id(value: &ServerConfigurationValue) -> anyhow::Result<String> {
    let name = match value {
        ServerConfigurationValue::Number(id, _) => id.to_string(),
        ServerConfigurationValue::String(..) | ServerConfigurationValue::InterpolatedString(..) => {
            resolved_string(value)
                .unwrap_or_default()
                .trim()
                .to_string()
        }
        ServerConfigurationValue::Float(..) | ServerConfigurationValue::Boolean(..) => {
            anyhow::bail!("must be a name or a numeric ID")
        }
    };
    if name.is_empty() || name.contains('\0') {
        anyhow::bail!("must be a name or a numeric ID");
    }
    Ok(name)
}

/// Resolves a user name or numeric ID. The lookup uses `getpwnam_r`, which
/// is safe to call while other threads look up users.
fn resolve_uid(value: &ServerConfigurationValue) -> anyhow::Result<nix::unistd::Uid> {
    let name = name_or_id(value)?;
    if let Some(id) = parse_id(&name) {
        return Ok(nix::unistd::Uid::from_raw(id));
    }
    nix::unistd::User::from_name(&name)?
        .map(|user| user.uid)
        .ok_or_else(|| anyhow::anyhow!("user '{name}' not found"))
}

/// Resolves a group name or numeric ID. The lookup uses `getgrnam_r`, which
/// is safe to call while other threads look up groups.
fn resolve_gid(value: &ServerConfigurationValue) -> anyhow::Result<nix::unistd::Gid> {
    let name = name_or_id(value)?;
    if let Some(id) = parse_id(&name) {
        return Ok(nix::unistd::Gid::from_raw(id));
    }
    nix::unistd::Group::from_name(&name)?
        .map(|group| group.gid)
        .ok_or_else(|| anyhow::anyhow!("group '{name}' not found"))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Requirement: a temporary socket takes neither the file nor the path of
    // another one.
    #[test]
    fn a_temporary_path_is_free() {
        let directory = tempfile::tempdir().unwrap();
        let path = |name: &str| directory.path().join(name);
        std::fs::write(path("web~"), "").unwrap();
        let temporary = temporary_path(&path("web1"), &[path("web1"), path("web}")]).unwrap();
        assert_eq!(temporary, path("web|"));
    }

    fn options(directives: &str) -> anyhow::Result<Vec<UnixListenerOptions>> {
        let configuration = crate::config::testing::parse(&format!(
            "{{\n unix /run/test.sock {{\n {directives}\n }}\n}}\n"
        ));
        resolve_unix_listener_options(&configuration.global_config)
    }

    // Requirement: a backlog that cannot be applied is an error.
    #[test]
    fn a_backlog_is_a_size_or_no_limit() {
        for (backlog, expected) in [
            ("0", Some(0)),
            ("128", Some(128)),
            ("-1", Some(-1)),
            ("-2", None),
            ("2147483648", None),
            ("\"128\"", None),
        ] {
            match options(&format!("backlog {backlog}")) {
                Ok(options) => assert_eq!(options[0].backlog, expected, "{backlog}"),
                Err(error) => {
                    assert_eq!(expected, None, "{backlog}: {error}");
                    assert!(error.to_string().starts_with("unix `backlog`"), "{error}");
                }
            }
        }
    }

    // Requirement: a directive that limits who can use a socket is applied or
    // is an error that names it.
    #[test]
    fn permissions_that_cannot_be_applied_are_errors() {
        for (directives, error) in [
            ("mode", "unix `mode` requires a value"),
            (
                "mode \"{{env.FERRIC_TEST_NO_SUCH_VARIABLE}}\"",
                "unix `mode`: ",
            ),
            ("mode \"{{mode}}\"", "unix `mode`: "),
            ("owner", "unix `owner` requires a value"),
            ("owner \"\"", "unix `owner`: must be a name"),
            ("owner -1", "unix `owner`: user '-1' not found"),
            (
                "owner 4294967295",
                "unix `owner`: user '4294967295' not found",
            ),
            (
                "owner no-such-user",
                "unix `owner`: user 'no-such-user' not found",
            ),
            ("group", "unix `group` requires a value"),
            ("group true", "unix `group`: must be a name"),
            (
                "group no-such-group",
                "unix `group`: group 'no-such-group' not found",
            ),
        ] {
            let message = options(directives).unwrap_err().to_string();
            assert!(message.starts_with(error), "{directives}: {message}");
        }
    }

    #[test]
    fn owner_and_group_can_be_a_name_or_an_id() {
        for id in ["1234", "\"1234\""] {
            let options = options(&format!("owner {id}\n group {id}")).unwrap();
            assert_eq!(options[0].owner, Some(nix::unistd::Uid::from_raw(1234)));
            assert_eq!(options[0].group, Some(nix::unistd::Gid::from_raw(1234)));
        }
        let options = options("owner root").unwrap();
        assert_eq!(options[0].owner, Some(nix::unistd::Uid::from_raw(0)));
    }

    #[test]
    fn only_a_leftover_socket_file_is_replaced() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("test.sock");
        let options = UnixListenerOptions {
            path: path.clone(),
            backlog: None,
            mode: None,
            owner: None,
            group: None,
        };
        let refused = || build_unix_listener(&options, &path).unwrap_err().kind();

        let datagram = std::os::unix::net::UnixDatagram::bind(&path).unwrap();
        assert_eq!(refused(), io::ErrorKind::AddrInUse);
        drop(datagram);

        let mut full = options.clone();
        full.backlog = Some(0);
        let listener = build_unix_listener(&full, &path).unwrap();
        let clients = [(); 3].map(|()| refused());
        assert_eq!(clients, [io::ErrorKind::AddrInUse; 3]);
        drop(listener);

        assert!(build_unix_listener(&options, &path).is_ok());
    }

    #[test]
    fn a_socket_that_cannot_be_checked_is_not_called_used() {
        let path = Path::new("/run/test.sock");
        let error = leftover_or_error(path, Err(io::ErrorKind::PermissionDenied.into()));
        let error = error.unwrap_err().to_string();
        assert!(!error.contains("another program"), "{error}");
        assert!(error.contains("/run/test.sock"), "{error}");
        assert!(error.contains("remove the file"), "{error}");
    }

    #[test]
    fn a_socket_gets_its_permissions() {
        let directory = tempfile::tempdir().unwrap();
        let options = UnixListenerOptions {
            path: directory.path().join("test.sock"),
            backlog: None,
            mode: Some(0o600),
            owner: Some(nix::unistd::getuid()),
            group: Some(nix::unistd::getgid()),
        };
        // There is no file yet, so its owner cannot be set.
        for (mode, owner) in [(options.mode, None), (None, options.owner)] {
            let options = UnixListenerOptions {
                mode,
                owner,
                ..options.clone()
            };
            assert!(apply_permissions(&options, &options.path).is_err());
        }

        let _listener = build_unix_listener(&options, &options.path).unwrap();
        let metadata = std::fs::metadata(&options.path).unwrap();
        assert_eq!(metadata.mode() & 0o777, 0o600);
        assert_eq!(metadata.uid(), nix::unistd::getuid().as_raw());
    }
}
