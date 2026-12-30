//! HTTP client and connection pooling for forwarded authentication.

use std::collections::HashMap;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use ferric_http::backend::{BoundedReads, http2_builder};
use ferric_tls::client::ResumingClient;
use hyper::body::Incoming;
use hyper::http::uri::Authority;
use hyper::{Request, Response, Uri};
use parking_lot::Mutex;
use rustls::ClientConfig;
use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::Semaphore;
use zincio_hyper::ZincioIo;

use crate::{ConnpoolItem, ConnpoolItemInner, ConnpoolKey, ProxyBody};

/// How long a request waits for a free connection, and then for the backend to accept a new one.
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(5);

enum SendRequestInner {
    Http1(hyper::client::conn::http1::SendRequest<ProxyBody>),
    Http2(hyper::client::conn::http2::SendRequest<ProxyBody>),
}

impl SendRequestInner {
    #[inline]
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), hyper::Error>> {
        match self {
            Self::Http1(s) => s.poll_ready(cx),
            Self::Http2(s) => s.poll_ready(cx),
        }
    }
}

/// A pooled HTTP send request.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct SendRequestWrapper {
    inner: SendRequestInner,
    last_used: std::time::Instant,
}

impl SendRequestWrapper {
    #[inline]
    #[must_use]
    fn http1(inner: hyper::client::conn::http1::SendRequest<ProxyBody>) -> Self {
        Self {
            inner: SendRequestInner::Http1(inner),
            last_used: std::time::Instant::now(),
        }
    }

    #[inline]
    #[must_use]
    fn http2(inner: hyper::client::conn::http2::SendRequest<ProxyBody>) -> Self {
        Self {
            inner: SendRequestInner::Http2(inner),
            last_used: std::time::Instant::now(),
        }
    }

    /// Whether the connection can take a request at once. One that was idle for longer than
    /// `idle_timeout` counts as closed.
    async fn is_ready(&mut self, idle_timeout: Duration) -> bool {
        if self.last_used.elapsed() > idle_timeout {
            return false;
        }
        std::future::poll_fn(|cx| {
            Poll::Ready(matches!(self.inner.poll_ready(cx), Poll::Ready(Ok(()))))
        })
        .await
    }

    /// Send an HTTP request and receive the response.
    ///
    /// # Errors
    ///
    /// Returns an error when hyper fails to send the request or receive the response head.
    #[inline]
    pub(crate) async fn send_request(
        &mut self,
        mut req: Request<ProxyBody>,
    ) -> Result<Response<Incoming>, Box<dyn std::error::Error + Send + Sync>> {
        self.last_used = std::time::Instant::now();
        let response = match &mut self.inner {
            SendRequestInner::Http1(sender) => {
                use_origin_form(&mut req)?;
                sender.send_request(req).await?
            }
            SendRequestInner::Http2(sender) => {
                move_host_to_uri(&mut req)?;
                sender.send_request(req).await?
            }
        };
        Ok(response)
    }
}

/// Leaves only the path and the query in the URI: an origin server gets no host there in HTTP/1
/// (RFC 9112 section 3.2.1).
///
/// # Errors
///
/// Returns an error when the path and the query are no URI of their own.
fn use_origin_form<B>(request: &mut Request<B>) -> Result<(), hyper::http::Error> {
    let mut parts = hyper::http::uri::Parts::default();
    parts.path_and_query = request.uri().path_and_query().cloned();
    *request.uri_mut() = Uri::from_parts(parts)?;
    Ok(())
}

/// Moves `Host` into the URI, from which HTTP/2 takes `:authority`. A request must not have both
/// with different values (RFC 9113 section 8.3.1).
///
/// # Errors
///
/// Returns an error when `Host` is no host with an optional port.
fn move_host_to_uri<B>(request: &mut Request<B>) -> Result<(), hyper::http::Error> {
    if let Some(host) = request.headers_mut().remove(hyper::header::HOST) {
        let mut parts = request.uri().clone().into_parts();
        parts.authority = Some(Authority::try_from(host.as_bytes())?);
        *request.uri_mut() = Uri::from_parts(parts)?;
    }
    Ok(())
}

/// HTTP/1.x handshake using zincio executor.
#[inline]
async fn http1_handshake<I>(
    io: I,
) -> Result<SendRequestWrapper, Box<dyn std::error::Error + Send + Sync>>
where
    I: AsyncRead + AsyncWrite + Unpin + 'static,
{
    let io = ZincioIo::new(BoundedReads::new(io));
    let (sender, conn) = hyper::client::conn::http1::handshake(io).await?;
    zincio::spawn_detached(async move {
        // A connection error ends the connection; the sender then reports it as closed.
        let _connection_result = conn.await;
    });
    Ok(SendRequestWrapper::http1(sender))
}

/// HTTP/2 handshake using zincio executor.
#[inline]
async fn http2_handshake<I>(
    io: I,
) -> Result<SendRequestWrapper, Box<dyn std::error::Error + Send + Sync>>
where
    I: AsyncRead + AsyncWrite + Unpin + 'static,
{
    let (sender, conn) = http2_builder().handshake(ZincioIo::new(io)).await?;
    zincio::spawn_detached(async move {
        // A connection error ends the connection; the sender then reports it as closed.
        let _connection_result = conn.await;
    });
    Ok(SendRequestWrapper::http2(sender))
}

/// TLS client config that accepts any server certificate, for `no_verification` backends.
///
/// # Errors
///
/// Returns an error when the crypto provider does not support the safe default protocol versions.
fn no_verification_tls_config() -> Result<Arc<ClientConfig>, rustls::Error> {
    Ok(Arc::new(
        ferric_tls::builder::client_config_builder()?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoServerVerifier))
            .with_no_client_auth(),
    ))
}

/// The TLS client that trusts the CA certificates of the operating system.
///
/// # Errors
///
/// Returns an error when none of the certificates can be used.
fn verified_tls_client() -> Result<Arc<ResumingClient>, Box<dyn std::error::Error + Send + Sync>> {
    Ok(Arc::new(ResumingClient::new(
        ferric_tls::builder::client_config_builder()?
            .with_root_certificates(ferric_tls::config::default_server_roots()?)
            .with_no_client_auth(),
    )))
}

/// Why there is no TLS client that verifies certificates.
#[derive(Clone, Debug)]
enum NoVerifiedTls {
    /// No configuration with `auth_to` has been loaded.
    NotLoaded,
    Unusable(Arc<str>),
}

impl std::fmt::Display for NoVerifiedTls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotLoaded => f.write_str("the CA certificates have not been loaded"),
            Self::Unusable(reason) => f.write_str(reason),
        }
    }
}

impl std::error::Error for NoVerifiedTls {}

type VerifiedTls = Result<Arc<ResumingClient>, NoVerifiedTls>;

/// How an HTTP connection runs over an established stream.
enum Transport {
    Plain,
    Tls {
        host: String,
        config: Arc<ClientConfig>,
    },
}

impl Transport {
    /// TLS to `host` with `verified_client`, or without server certificate verification when
    /// `no_verification` is set.
    fn tls(
        host: String,
        no_verification: bool,
        verified_client: VerifiedTls,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let config = if no_verification {
            no_verification_tls_config()?
        } else {
            verified_client?.config()
        };
        Ok(Self::Tls { host, config })
    }
}

/// Runs the HTTP handshake over `stream`, wrapped in TLS when `transport` asks for it; ALPN picks
/// HTTP/2 or HTTP/1.1 over TLS, and plain streams use HTTP/1.1.
async fn handshake_over<S>(
    stream: S,
    transport: Transport,
) -> Result<SendRequestWrapper, Box<dyn std::error::Error + Send + Sync>>
where
    S: AsyncRead + AsyncWrite + Unpin + 'static,
{
    let (host, tls_config) = match transport {
        Transport::Plain => return http1_handshake(stream).await,
        Transport::Tls { host, config } => (host, config),
    };
    let tls_stream = tokio_rustls::TlsConnector::from(tls_config)
        .with_alpn(vec![b"http/1.1".to_vec(), b"h2".to_vec()])
        .connect(host.try_into()?, stream)
        .await?;

    if tls_stream.get_ref().1.alpn_protocol() == Some(b"h2") {
        http2_handshake(tls_stream).await
    } else {
        http1_handshake(tls_stream).await
    }
}

#[expect(
    clippy::future_not_send,
    reason = "zincio sockets belong to one thread-per-core runtime and never move between threads"
)]
async fn establish_connection(
    url: &str,
    no_verification: bool,
    tls_client: VerifiedTls,
) -> Result<ConnpoolItemInner, Box<dyn std::error::Error + Send + Sync>> {
    let uri: Uri = url.parse()?;
    let https = uri.scheme_str() == Some("https");

    let (host, default_port) = if https {
        (
            uri.host().ok_or_else(|| anyhow::anyhow!("missing host"))?,
            443,
        )
    } else {
        (uri.host().ok_or("Missing host in URI")?, 80)
    };
    let port = uri.port_u16().unwrap_or(default_port);
    let stream = zincio::net::TcpStream::connect(format!("{host}:{port}"))
        .await?
        .into_poll()?;
    ferric_core::tcp::enable_keepalive(&stream);

    let transport = if https {
        Transport::tls(host.to_owned(), no_verification, tls_client)?
    } else {
        Transport::Plain
    };
    Ok(ConnpoolItemInner {
        client: handshake_over(stream, transport).await?,
    })
}

/// The connections of one configuration, with its limits and the certificates that it trusts.
struct AuthPool {
    /// Part of the pool, so that no connection that was made with the certificates of another
    /// configuration can be in it.
    tls_client: VerifiedTls,
    connections: connpool::Pool<ConnpoolKey, ConnpoolItemInner>,
    /// The pool's index of each limit for a backend.
    local_limit_indices: Mutex<HashMap<(ConnpoolKey, usize), usize>>,
}

impl AuthPool {
    /// `None` means no limit for all backends together.
    fn new(global_limit: Option<usize>, tls_client: VerifiedTls) -> Self {
        Self {
            tls_client,
            connections: global_limit.map_or_else(connpool::Pool::new_unbounded, |limit| {
                connpool::Pool::new(limit.min(Semaphore::MAX_PERMITS))
            }),
            local_limit_indices: Mutex::default(),
        }
    }

    /// The pool's index of `limit` for the backend, not the limit itself. All `auth_to` blocks
    /// with the same backend and limit share it.
    fn local_limit_index(&self, backend: &ConnpoolKey, limit: usize) -> usize {
        let key = (backend.clone(), limit);
        let mut indices = self.local_limit_indices.lock();
        if let Some(index) = indices.get(&key) {
            return *index;
        }
        let index = self
            .connections
            .set_local_limit(limit.min(Semaphore::MAX_PERMITS));
        indices.insert(key, index);
        drop(indices);
        index
    }
}

/// Shared state for the forwarded authentication client.
#[derive(Clone)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ForwardedAuthClient {
    /// Replaced when a configuration is loaded, because the limits of a pool cannot change.
    /// Clones of the client share it.
    pool: Arc<Mutex<Arc<AuthPool>>>,
}

impl ForwardedAuthClient {
    pub(crate) fn new(global_limit: Option<usize>) -> Self {
        Self {
            pool: Arc::new(Mutex::new(Arc::new(AuthPool::new(
                global_limit,
                Err(NoVerifiedTls::NotLoaded),
            )))),
        }
    }

    /// Starts a new pool. Requests that use a connection of the old one keep it.
    ///
    /// With `uses_backends`, this reads the CA certificates of the operating system, once for
    /// each configuration, so that a reload uses new ones and no request waits for them. If
    /// none can be used, requests that need them are refused.
    pub(crate) fn load(&self, global_limit: Option<usize>, uses_backends: bool) {
        let tls_client = if uses_backends {
            verified_tls_client().map_err(|error| NoVerifiedTls::Unusable(error.to_string().into()))
        } else {
            // For requests that began under the configuration before.
            self.pool.lock().tls_client.clone()
        };
        *self.pool.lock() = Arc::new(AuthPool::new(global_limit, tls_client));
    }

    /// Takes up to `max` connections for different backends, as many as are free.
    #[cfg(test)]
    pub(crate) fn take_connections(&self, max: usize) -> Vec<ConnpoolItem> {
        let pool = Arc::clone(&self.pool.lock());
        (0..max)
            .map_while(|index| {
                pool.connections.try_pull(ConnpoolKey {
                    url: format!("http://backend-{index}/"),
                    unix_socket: None,
                    no_verification: false,
                })
            })
            .collect()
    }

    #[expect(
        clippy::future_not_send,
        reason = "zincio sockets belong to one thread-per-core runtime and never move between threads"
    )]
    async fn establish_connection(
        key: &ConnpoolKey,
        tls_client: VerifiedTls,
    ) -> Result<ConnpoolItemInner, Box<dyn std::error::Error + Send + Sync>> {
        let url = &key.url;
        let unix_socket = &key.unix_socket;

        if let Some(unix_path) = unix_socket {
            // STUB: Intentional platform stub. Unix sockets are unavailable on non-Unix
            // platforms; the full implementation is the `#[cfg(unix)]` branch below.
            #[cfg(not(unix))]
            {
                let _ = unix_path;
                Err("Unix sockets are not supported on this platform".into())
            }

            #[cfg(unix)]
            {
                let stream = zincio::net::UnixStream::connect(unix_path)
                    .await?
                    .into_poll()?;

                let url: Uri = url.parse()?;
                let transport = if url.scheme_str() == Some("https") {
                    Transport::tls(
                        url.host()
                            .ok_or_else(|| anyhow::anyhow!("missing host"))?
                            .to_owned(),
                        key.no_verification,
                        tls_client,
                    )?
                } else {
                    Transport::Plain
                };

                Ok(ConnpoolItemInner {
                    client: handshake_over(stream, transport).await?,
                })
            }
        } else {
            establish_connection(url, key.no_verification, tls_client).await
        }
    }

    #[expect(
        clippy::future_not_send,
        reason = "zincio sockets belong to one thread-per-core runtime and never move between threads"
    )]
    /// Takes a connection to the backend out of the pool. One that was idle for longer than
    /// `idle_timeout` is replaced.
    ///
    /// # Errors
    ///
    /// Returns a [`ConnectionError`] when no connection is free, or the backend accepts none.
    pub(crate) async fn get_connection(
        &self,
        key: &ConnpoolKey,
        local_limit: Option<usize>,
        idle_timeout: Duration,
    ) -> Result<ConnpoolItem, ConnectionError> {
        let pool = Arc::clone(&self.pool.lock());
        let local_limit_index = local_limit.map(|limit| pool.local_limit_index(key, limit));
        let free_slot = pool
            .connections
            .pull_with_wait_local_limit(key.clone(), local_limit_index);
        let mut item = zincio::time::timeout(CONNECTION_TIMEOUT, free_slot)
            .await
            .map_err(|_| ConnectionError::Busy)?;
        if let Some(inner) = item.inner_mut()
            && inner.client.is_ready(idle_timeout).await
        {
            return Ok(item);
        }

        // Also closes a connection that is not ready.
        *item.inner_mut() = None;
        let established = zincio::time::timeout(
            CONNECTION_TIMEOUT,
            Self::establish_connection(key, pool.tls_client.clone()),
        )
        .await
        .map_err(|_| ConnectionError::TimedOut)?
        .map_err(ConnectionError::Failed)?;
        *item.inner_mut() = Some(established);

        Ok(item)
    }
}

/// Why there is no connection to an authentication backend.
#[derive(Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum ConnectionError {
    /// All connections that the limits allow were in use for too long.
    Busy,
    /// The backend did not accept a connection in time.
    TimedOut,
    Failed(Box<dyn std::error::Error + Send + Sync>),
}

impl std::fmt::Display for ConnectionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Busy => f.write_str("all connections that the limits allow are in use"),
            Self::TimedOut => f.write_str("the connection attempt timed out"),
            Self::Failed(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for ConnectionError {}

pin_project_lite::pin_project! {
    /// A response body that keeps its connection out of the pool. The connection is busy until
    /// the body was read.
    pub(crate) struct TrackedBody<B> {
        #[pin]
        inner: B,
        _connection: ConnpoolItem,
    }
}

impl<B> TrackedBody<B> {
    pub(crate) const fn new(inner: B, connection: ConnpoolItem) -> Self {
        Self {
            inner,
            _connection: connection,
        }
    }
}

impl<B: http_body::Body> http_body::Body for TrackedBody<B> {
    type Data = B::Data;
    type Error = B::Error;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        self.project().inner.poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

/// A certificate verifier that doesn't verify anything (for `no_verification` mode).
#[derive(Debug)]
struct NoServerVerifier;

impl ServerCertVerifier for NoServerVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::RSA_PSS_SHA256,
            rustls::SignatureScheme::RSA_PSS_SHA384,
            rustls::SignatureScheme::RSA_PSS_SHA512,
            rustls::SignatureScheme::ED25519,
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
            rustls::SignatureScheme::RSA_PKCS1_SHA256,
            rustls::SignatureScheme::RSA_PKCS1_SHA384,
            rustls::SignatureScheme::RSA_PKCS1_SHA512,
        ]
    }
}

#[cfg(test)]
mod tests {
    use hyper::Request;

    use std::time::Duration;

    use http_body_util::BodyExt;

    use super::{AuthPool, NoVerifiedTls, SendRequestWrapper, http1_handshake, move_host_to_uri};
    use crate::ConnpoolKey;

    fn backend(url: &str, unix_socket: Option<&str>) -> ConnpoolKey {
        ConnpoolKey {
            url: url.to_string(),
            unix_socket: unix_socket.map(str::to_string),
            no_verification: false,
        }
    }

    /// A connection, and the other end of it.
    async fn connection() -> (SendRequestWrapper, tokio::io::DuplexStream) {
        let (client, server) = tokio::io::duplex(1024);
        (http1_handshake(client).await.unwrap(), server)
    }

    fn request() -> Request<crate::ProxyBody> {
        let body = http_body_util::Empty::new().map_err(|error| match error {});
        let request = Request::builder().uri("http://auth.example/");
        request.body(body.boxed_unsync()).unwrap()
    }

    // Requirement: each `auth_to` block says how long a connection may be idle.
    #[test]
    fn an_idle_connection_expires_for_the_timeout_of_the_request() {
        zincio::RuntimeBuilder::new()
            .enable_timer(true)
            .build()
            .unwrap()
            .block_on(async {
                let (mut connection, _server) = connection().await;
                zincio::time::sleep(Duration::from_millis(20)).await;
                assert!(!connection.is_ready(Duration::from_millis(1)).await);
                assert!(connection.is_ready(Duration::from_secs(60)).await);
            });
    }

    // Requirement: a request that is given up leaves a connection that is not ready, not one
    // that is gone.
    #[test]
    fn a_request_that_is_given_up_leaves_a_busy_connection() {
        zincio::RuntimeBuilder::new()
            .enable_timer(true)
            .build()
            .unwrap()
            .block_on(async {
                let (mut connection, _server) = connection().await;
                zincio::time::sleep(Duration::from_millis(20)).await;
                assert!(connection.is_ready(Duration::from_secs(60)).await);
                let given_up = zincio::time::timeout(
                    Duration::from_millis(20),
                    connection.send_request(request()),
                )
                .await;
                assert!(given_up.is_err());
                assert!(!connection.is_ready(Duration::from_secs(60)).await);
            });
    }

    #[test]
    fn each_backend_and_limit_counts_apart() {
        let pool = AuthPool::new(None, Err(NoVerifiedTls::NotLoaded));
        let tcp = backend("http://auth/", None);
        let unix = backend("http://auth/", Some("/run/auth.sock"));
        let index = pool.local_limit_index(&tcp, 5);
        assert_eq!(pool.local_limit_index(&tcp, 5), index);
        assert_ne!(pool.local_limit_index(&tcp, 6), index);
        assert_ne!(pool.local_limit_index(&unix, 5), index);
    }

    // Requirement: RFC 9113 section 8.3.1, `:authority`, which comes from the URI, has the host,
    // and no `Host` can differ from it.
    #[test]
    fn an_http2_request_has_one_host() {
        let mut request = Request::builder()
            .uri("https://user:password@auth.example/check?q=1")
            .header("host", "vhost.example:8443")
            .body(())
            .unwrap();
        move_host_to_uri(&mut request).unwrap();
        assert_eq!(request.uri(), "https://vhost.example:8443/check?q=1");
        assert!(!request.headers().contains_key("host"));
    }

    #[test]
    fn an_enormous_limit_is_no_panic() {
        let pool = AuthPool::new(Some(usize::MAX), Err(NoVerifiedTls::NotLoaded));
        pool.local_limit_index(&backend("http://a/", None), usize::MAX);
    }
}
