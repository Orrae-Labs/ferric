//! Connections to backends that send requests, for connection pooling.

use std::rc::Rc;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use ferric_http::backend::{
    BoundedReads, MAX_STREAMS, announce_unusual_body, http2_builder, relay_interim_response,
};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt as _, Empty};
use hyper::client::conn::TrySendError;
use hyper::{Request, Response};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use zincio_http::{Http3Client, Http3Readiness};
use zincio_hyper::ZincioIo;

use crate::backend_message::{BackendBody, BackendError};
use crate::connections::{LimitPermit, PoolKey, PooledConnection, Readiness};
use crate::first_settings::FirstSettings;
use crate::http3::{self, Purpose};
use crate::streams::{OpenStream, ResponseStream, Streams};
use crate::types::error::ProxyError;

/// How long the body of a request can go on after the end of the response.
///
/// A backend can answer before it has read the request, and then neither read the rest
/// nor refuse it. While it takes nothing, nobody asks the client for more either, and so
/// nobody learns that the client has left.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) const LATE_UPLOAD_LIMIT: Duration = Duration::from_secs(10);

/// How far a request body has gone to the backend.
#[derive(Clone, Copy, Debug)]
enum UploadProgress {
    /// Nobody has asked for the body, or the request has none.
    NotStarted,
    Sending,
    /// The backend has had the whole request since then.
    Sent(std::time::Instant),
}

/// The body of a request that has none.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn empty_body() -> UnsyncBoxBody<Bytes, std::io::Error> {
    Empty::new().map_err(|never| match never {}).boxed_unsync()
}

/// Announces the body of a request to an HTTP/1 backend where `hyper` would leave
/// it out. The time that takes is the client's, so do it before the time of the
/// backend starts.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
#[expect(
    clippy::future_not_send,
    reason = "zincio timers belong to one thread-per-core runtime and never move between threads"
)]
pub(crate) async fn announce_body(request: &mut Request<ProxyBody>) {
    // What follows an upgrade is a tunnel.
    if request.headers().contains_key(http::header::UPGRADE) {
        return;
    }
    let Some(body) = request.body().replace(empty_body()) else {
        return;
    };
    let method = request.method().clone();
    let body = announce_unusual_body(&method, request.headers_mut(), body).await;
    request.body().replace(body);
}

struct ProxyBodyInner {
    inner: UnsyncBoxBody<Bytes, std::io::Error>,
    /// Whether nothing of the body has gone to the backend yet, so that it can
    /// be sent from its start again.
    recycleable: bool,
    /// How much of the declared length is still to come. `None` if the client
    /// did not declare one.
    missing: Option<u64>,
    /// Whether the client broke the body off.
    is_broken_off: bool,
    progress: UploadProgress,
}

#[derive(Clone)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ProxyBody {
    inner: Arc<parking_lot::Mutex<Option<ProxyBodyInner>>>,
    /// Tells that the request is open while the body is sent, except over HTTP/3.
    _stream: Option<Arc<OpenStream>>,
}

impl ProxyBody {
    /// A body whose sender declared `length`, if any.
    #[inline]
    #[must_use]
    pub(crate) fn with_length(
        body: UnsyncBoxBody<Bytes, std::io::Error>,
        length: Option<u64>,
    ) -> Self {
        let inner = Arc::new(parking_lot::Mutex::new(Some(ProxyBodyInner {
            missing: length,
            inner: body,
            recycleable: true,
            is_broken_off: false,
            progress: UploadProgress::NotStarted,
        })));
        Self {
            inner,
            _stream: None,
        }
    }

    /// Puts `body` in the place of what the client sends, and returns that.
    fn replace(
        &self,
        body: UnsyncBoxBody<Bytes, std::io::Error>,
    ) -> Option<UnsyncBoxBody<Bytes, std::io::Error>> {
        let mut guard = self.inner.lock();
        Some(std::mem::replace(&mut guard.as_mut()?.inner, body))
    }

    /// The body for `hyper`, which drops it once the upload has ended.
    fn on_stream(self, stream: &ResponseStream) -> Self {
        Self {
            _stream: Some(stream.upload()),
            ..self
        }
    }

    /// Since when the backend has had the whole request, so that the time it
    /// takes from then on is its own. `None` if part of the body is still
    /// missing, because the client then decides how long the request takes.
    pub(crate) fn sent_at(
        &self,
        headers_sent_at: std::time::Instant,
    ) -> Option<std::time::Instant> {
        let progress = self.inner.lock().as_ref()?.progress;
        match progress {
            UploadProgress::NotStarted => Some(headers_sent_at),
            UploadProgress::Sending => None,
            UploadProgress::Sent(at) => Some(at.max(headers_sent_at)),
        }
    }

    /// Whether the body had an error or not its declared length. The
    /// request then fails because of the client, not because of the backend.
    #[inline]
    #[must_use]
    pub(crate) fn is_broken_off(&self) -> bool {
        self.inner
            .lock()
            .as_ref()
            .is_some_and(|inner| inner.is_broken_off)
    }

    #[inline]
    #[must_use]
    pub(crate) fn recycle(self) -> Option<UnsyncBoxBody<Bytes, std::io::Error>> {
        let mut guard = self.inner.lock();
        if !guard.as_ref().is_some_and(|i| i.recycleable) {
            return None;
        }
        Some(guard.take()?.inner)
    }
}

impl hyper::body::Body for ProxyBody {
    type Data = Bytes;
    type Error = std::io::Error;

    #[inline]
    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        let mut guard = self.inner.lock();
        if let Some(inner) = guard.as_mut() {
            // HTTP/2 needs the end of the stream as well, and asks again after
            // all of the declared length has come.
            inner.progress = UploadProgress::Sending;
            let ready_inner =
                std::task::ready!(std::pin::Pin::new(&mut inner.inner).poll_frame(cx));
            match &ready_inner {
                Some(Ok(frame)) => {
                    inner.recycleable = false;
                    if let (Some(missing), Some(data)) = (&mut inner.missing, frame.data_ref()) {
                        let length = ferric_core::cast::usize_to_u64(data.len());
                        let Some(rest) = missing.checked_sub(length) else {
                            // HTTP/3 clients can do this.
                            inner.is_broken_off = true;
                            return Poll::Ready(Some(Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "the body is longer than its declared length",
                            ))));
                        };
                        *missing = rest;
                    }
                }
                Some(Err(_)) => {
                    inner.recycleable = false;
                    inner.is_broken_off = true;
                }
                None if inner.missing.is_some_and(|missing| missing > 0) => {
                    inner.recycleable = false;
                    inner.is_broken_off = true;
                    // An end would look like that of the whole body to an HTTP/2 or
                    // HTTP/3 backend that does not check the length.
                    return Poll::Ready(Some(Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "the body is shorter than its declared length",
                    ))));
                }
                None => {
                    if inner.recycleable {
                        // The body was empty. The next attempt cannot ask one
                        // that has ended again, and can say so from the start.
                        inner.inner = empty_body();
                    }
                }
            }
            let is_sent = match &ready_inner {
                Some(Ok(frame)) => {
                    frame.is_trailers() || inner.missing == Some(0) || inner.inner.is_end_stream()
                }
                Some(Err(_)) => false,
                None => true,
            };
            if is_sent {
                inner.progress = UploadProgress::Sent(std::time::Instant::now());
            }
            Poll::Ready(ready_inner)
        } else {
            Poll::Ready(None)
        }
    }

    #[inline]
    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.lock().as_ref().map_or_default(|i| {
            i.missing
                .map_or_else(|| i.inner.size_hint(), hyper::body::SizeHint::with_exact)
        })
    }

    /// A body that lacks a part of its declared length has not ended, even if
    /// nothing more will come. `hyper` then asks for it, and closes the
    /// connection instead of leaving the backend to wait for the rest.
    #[inline]
    fn is_end_stream(&self) -> bool {
        self.inner.lock().as_ref().is_some_and(|i| {
            i.missing.is_none_or(|missing| missing == 0) && i.inner.is_end_stream()
        })
    }
}

/// Whether an HTTP/2 backend refused the stream, which promises that it did
/// nothing with the request (RFC 9113, section 8.7).
///
/// A GOAWAY frame makes the same promise for later streams, but the error does
/// not tell whether it was one of them.
fn is_refused_stream(error: &hyper::Error) -> bool {
    std::error::Error::source(error)
        .and_then(|cause| cause.downcast_ref::<h2::Error>())
        .is_some_and(|cause| {
            cause.is_reset()
                && cause.is_remote()
                && cause.reason() == Some(h2::Reason::REFUSED_STREAM)
        })
}

enum SendRequestInner {
    Http1 {
        sender: hyper::client::conn::http1::SendRequest<ProxyBody>,
        streams: Arc<Streams>,
    },
    Http2 {
        sender: hyper::client::conn::http2::SendRequest<ProxyBody>,
        /// Whether the backend does extended CONNECT. `None` before its
        /// settings have come.
        extended_connect: watch::Receiver<Option<bool>>,
        streams: Arc<Streams>,
    },
    Http3(Http3Sender),
}

impl SendRequestInner {
    /// Waits until a request can be sent. Returns whether that is so.
    async fn wait_ready(&mut self) -> bool {
        match self {
            Self::Http1 { sender, .. } => sender.ready().await.is_ok(),
            Self::Http2 { sender, .. } => sender.ready().await.is_ok(),
            Self::Http3(sender) => sender.client.wait_ready().await,
        }
    }

    fn readiness(&self) -> Readiness {
        let (is_ready, is_full) = match self {
            Self::Http1 { sender, .. } => (sender.is_ready(), false),
            // `hyper` would hold the next request back until a stream ends, and a
            // tunnel can stay open for days.
            Self::Http2 {
                sender, streams, ..
            } => (sender.is_ready(), streams.is_full()),
            Self::Http3(sender) => return sender.readiness(),
        };
        if !is_ready {
            Readiness::Busy
        } else if is_full {
            Readiness::Full
        } else {
            Readiness::Ready
        }
    }
}

/// Why a connection ended, written by the task that drives it.
///
/// A backend that refuses the client certificate does so after the TLS
/// handshake has ended for the client. The task that drives the connection can
/// read the alert first, and the request then only learns that it was
/// canceled.
type ConnectionFailure = Arc<OnceLock<Arc<hyper::Error>>>;

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct SendRequestWrapper {
    inner: Option<SendRequestInner>,
    failure: ConnectionFailure,
    last_used: std::time::Instant,
}

impl SendRequestWrapper {
    #[inline]
    fn http1(
        sender: hyper::client::conn::http1::SendRequest<ProxyBody>,
        streams: Arc<Streams>,
        failure: ConnectionFailure,
    ) -> Self {
        Self {
            failure,
            inner: Some(SendRequestInner::Http1 { sender, streams }),
            last_used: std::time::Instant::now(),
        }
    }

    #[inline]
    fn http2(
        sender: hyper::client::conn::http2::SendRequest<ProxyBody>,
        extended_connect: watch::Receiver<Option<bool>>,
        streams: Arc<Streams>,
        failure: ConnectionFailure,
    ) -> Self {
        Self {
            failure,
            inner: Some(SendRequestInner::Http2 {
                sender,
                extended_connect,
                streams,
            }),
            last_used: std::time::Instant::now(),
        }
    }

    /// Starts HTTP/3 on a connection to a backend, over the socket of `endpoint`.
    pub(crate) fn http3(
        conn: quinn::Connection,
        endpoint: Rc<quinn::Endpoint>,
        purpose: Purpose,
    ) -> Self {
        let (client, driver) = http3::start(&conn, purpose);
        let driver = driver.limit_late_uploads(|| zincio::time::sleep(LATE_UPLOAD_LIMIT));
        zincio::spawn_detached(http3::drive(driver, conn.clone(), endpoint));
        Self {
            failure: ConnectionFailure::default(),
            inner: Some(SendRequestInner::Http3(Http3Sender {
                client,
                conn,
                purpose,
                answers: Arc::default(),
            })),
            last_used: std::time::Instant::now(),
        }
    }

    /// The same connection for other requests, if they can use it while a request is
    /// still being sent.
    pub(crate) fn for_others(&self) -> Option<Self> {
        let Some(SendRequestInner::Http3(sender)) = &self.inner else {
            return None;
        };
        Some(Self {
            failure: Arc::clone(&self.failure),
            inner: Some(SendRequestInner::Http3(sender.clone())),
            last_used: std::time::Instant::now(),
        })
    }

    #[cfg(test)]
    #[inline]
    pub(crate) fn empty() -> Self {
        Self {
            inner: None,
            failure: ConnectionFailure::default(),
            last_used: std::time::Instant::now(),
        }
    }

    #[inline]
    #[must_use]
    pub(crate) fn is_closed(&self) -> bool {
        match &self.inner {
            Some(SendRequestInner::Http1 { sender, streams }) => {
                sender.is_closed() || streams.is_closing()
            }
            Some(SendRequestInner::Http2 {
                sender, streams, ..
            }) => sender.is_closed() || streams.is_closing(),
            Some(SendRequestInner::Http3(sender)) => sender.client.is_closed(),
            None => true,
        }
    }

    /// A connection that is ready but was idle for longer than `timeout` is dead.
    #[inline]
    pub(crate) fn check_ready(&self, timeout: Option<Duration>) -> Readiness {
        if self.is_closed() {
            return Readiness::Dead;
        }
        let readiness = self
            .inner
            .as_ref()
            .map_or(Readiness::Busy, SendRequestInner::readiness);
        // Intentionally do NOT refresh `last_used` for a busy connection: it marks
        // the last actual send, and refreshing on every busy poll would defeat idle
        // expiry (a perpetually-busy connection would look forever fresh).
        if matches!(readiness, Readiness::Ready | Readiness::Full)
            && timeout.is_some_and(|t| self.last_used.elapsed() > t)
        {
            return Readiness::Dead;
        }
        readiness
    }

    /// Wait until the connection becomes ready, closed, or the idle timeout elapses.
    ///
    /// Returns `true` if the connection is now ready, `false` if closed/timed out.
    #[inline]
    pub(crate) async fn wait_ready(&mut self, timeout: Option<Duration>) -> bool {
        let Some(inner) = &mut self.inner else {
            return false;
        };
        inner.wait_ready().await && timeout.is_none_or(|t| self.last_used.elapsed() <= t)
    }

    /// Sends a request. The stream that comes with the response is not for HTTP/3,
    /// whose client counts its requests itself.
    ///
    /// # Errors
    ///
    /// Returns [`ProxyError::NoConnectionToSendOn`] if the wrapper no longer holds
    /// a connection, or [`ProxyError::SendRequestFailed`] if sending fails.
    /// On a send error the connection is dropped and the wrapper is left empty.
    pub(crate) async fn send_request(
        &mut self,
        req: Request<ProxyBody>,
    ) -> Result<(Response<BackendBody>, Option<ResponseStream>), ProxyError> {
        let (response, inner, stream) = match self.inner.take() {
            Some(SendRequestInner::Http1 {
                mut sender,
                streams,
            }) => {
                let stream = ResponseStream::open(&streams);
                let req = req.map(|body| body.on_stream(&stream));
                let result = sender.try_send_request(req).await;
                let response = result.map_err(|e| self.send_error(e))?;
                let inner = SendRequestInner::Http1 { sender, streams };
                (response.map(BackendBody::Hyper), inner, Some(stream))
            }
            Some(SendRequestInner::Http2 {
                mut sender,
                extended_connect,
                streams,
            }) => {
                let stream = ResponseStream::open(&streams);
                let req = req.map(|body| body.on_stream(&stream));
                let result = sender.try_send_request(req).await;
                let response = result.map_err(|e| self.send_error(e))?;
                let inner = SendRequestInner::Http2 {
                    sender,
                    extended_connect,
                    streams,
                };
                (response.map(BackendBody::Hyper), inner, Some(stream))
            }
            Some(SendRequestInner::Http3(sender)) => {
                let response = sender.send_request(req).await?;
                (response, SendRequestInner::Http3(sender), None)
            }
            None => return Err(ProxyError::NoConnectionToSendOn),
        };
        self.inner = Some(inner);
        self.last_used = std::time::Instant::now();
        Ok((response, stream))
    }

    fn send_error(&self, error: TrySendError<Request<ProxyBody>>) -> ProxyError {
        // Hyper gives the request back if it wrote nothing of it.
        let is_unsent = error.message().is_some() || is_refused_stream(error.error());
        let reason = self.failure.get().cloned();
        ProxyError::SendRequestFailed {
            error: BackendError::Hyper(reason.unwrap_or_else(|| Arc::new(error.into_error()))),
            is_unsent,
        }
    }

    #[inline]
    #[must_use]
    pub(crate) const fn multiplexable(&self) -> bool {
        self.extended_connect()
    }

    /// Whether the backend announces extended CONNECT, or also WebTransport if the
    /// connection is for that, once its settings have
    /// come. If the connection ends before that, sending on it tells why.
    pub(crate) async fn does_extended_connect(&mut self) -> bool {
        match &mut self.inner {
            Some(SendRequestInner::Http2 {
                extended_connect, ..
            }) => match extended_connect.wait_for(Option::is_some).await {
                Ok(known) => *known == Some(true),
                Err(_ended) => true,
            },
            Some(SendRequestInner::Http3(sender)) => match sender.purpose {
                Purpose::Requests => sender.client.does_extended_connect().await.unwrap_or(true),
                Purpose::WebTransport => {
                    sender.client.does_webtransport().await || sender.client.is_closed()
                }
            },
            Some(SendRequestInner::Http1 { .. }) | None => false,
        }
    }

    /// Check if the connection would utilize extended CONNECT instead of HTTP upgrade.
    #[inline]
    #[must_use]
    pub(crate) const fn extended_connect(&self) -> bool {
        match &self.inner {
            Some(SendRequestInner::Http2 { .. } | SendRequestInner::Http3(_)) => true,
            Some(SendRequestInner::Http1 { .. }) | None => false,
        }
    }
}

/// An HTTP/3 connection, which several requests can use at once.
#[derive(Clone)]
struct Http3Sender {
    client: Http3Client<ProxyBody>,
    /// Knows why the connection ended.
    conn: quinn::Connection,
    purpose: Purpose,
    answers: Arc<http3::Answers>,
}

impl Http3Sender {
    fn readiness(&self) -> Readiness {
        match self.client.readiness() {
            Http3Readiness::Closed => Readiness::Dead,
            Http3Readiness::Ready
                if self.client.open_requests() < http3::MAX_REQUESTS
                    && !self.answers.are_overdue(&self.conn) =>
            {
                Readiness::Ready
            }
            Http3Readiness::Ready | Http3Readiness::Full => Readiness::Full,
        }
    }

    /// Sends a request, and the interim responses to its client.
    async fn send_request(
        &self,
        mut req: Request<ProxyBody>,
    ) -> Result<Response<BackendBody>, ProxyError> {
        if let Some(protocol) = req.extensions_mut().remove::<hyper::ext::Protocol>() {
            // `Upgrade` also allows a version after a slash, which `:protocol` does not.
            let protocol = zincio_http::Protocol::from_bytes(protocol.as_ref())
                .ok_or(ProxyError::ExtendedConnectUnsupported)?;
            req.extensions_mut().insert(protocol);
        }
        let interim = zincio_http::interim_responses(&req);
        let on_interim = |status, headers| {
            if let Some(interim) = &interim {
                relay_interim_response(status, headers, |status, headers| {
                    interim.send(status, headers);
                });
            }
        };
        self.answers.expect_one(&self.conn);
        let response = self.client.send_request(req, on_interim).await;
        let response = response.map_err(|error| {
            let is_too_large = error.is_request_head_too_large();
            let is_unsent = error.is_unprocessed();
            let error = BackendError::http3(error, &self.conn);
            if is_too_large {
                ProxyError::RequestHeadTooLarge(error)
            } else {
                ProxyError::SendRequestFailed { error, is_unsent }
            }
        })?;
        Ok(response.map(|body| BackendBody::Http3 {
            body: Box::new(body),
            conn: self.conn.clone(),
        }))
    }
}

/// HTTP/1.x handshake using zincio executor.
///
/// `drop_guard` keeps the underlying poll stream alive until the connection
/// teardown; it is generic so both TCP and Unix streams share this path.
///
/// # Errors
///
/// Returns the hyper handshake error converted to [`ProxyError`].
#[inline]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) async fn http1_handshake<I, G>(
    io: I,
    drop_guard: G,
) -> Result<SendRequestWrapper, ProxyError>
where
    I: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    G: 'static,
{
    let io = ZincioIo::new(BoundedReads::new(io));
    let (sender, conn) = hyper::client::conn::http1::handshake(io).await?;
    let conn_with_upgrades = conn.with_upgrades();
    let failure = ConnectionFailure::default();
    let task_failure = Arc::clone(&failure);
    let (streams, late_uploads) = Streams::new(1);
    let abandoned = CancellationToken::new();
    let limit = late_uploads.limit(abandoned.clone());
    let drive = async move {
        tokio::select! {
            ended = conn_with_upgrades => if let Err(e) = ended {
                // Only this task sets the reason, and only here.
                let _first = task_failure.set(Arc::new(e));
            },
            () = abandoned.cancelled() => {}
        }
        drop(drop_guard);
    };
    zincio::spawn_detached(async move {
        tokio::join!(drive, limit);
    });
    Ok(SendRequestWrapper::http1(sender, streams, failure))
}

/// Runs what `hyper` starts for an HTTP/2 connection, until the token is cancelled.
/// `hyper` keeps the connection open as long as a request body is.
#[derive(Clone)]
struct ConnectionExecutor(CancellationToken);

impl<F> hyper::rt::Executor<F> for ConnectionExecutor
where
    F: Future<Output = ()> + 'static,
{
    fn execute(&self, task: F) {
        let cancelled = self.0.clone().cancelled_owned();
        zincio::spawn_detached(async move {
            tokio::select! {
                biased;
                () = task => {}
                () = cancelled => {}
            }
        });
    }
}

/// HTTP/2 handshake using zincio executor.
///
/// `drop_guard` keeps the underlying poll stream alive until the connection
/// teardown; it is generic so both TCP and Unix streams share this path.
///
/// # Errors
///
/// Returns the hyper handshake error converted to [`ProxyError`].
#[inline]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) async fn http2_handshake<I, G>(
    io: I,
    drop_guard: G,
) -> Result<SendRequestWrapper, ProxyError>
where
    I: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    G: 'static,
{
    let (io, extended_connect) = FirstSettings::watch(io);
    let io = ZincioIo::new(io);
    let abandoned = CancellationToken::new();
    let executor = ConnectionExecutor(abandoned.clone());
    let (sender, mut conn) = http2_builder(executor).handshake(io).await?;
    let max_streams = conn.current_max_send_streams().min(MAX_STREAMS);
    let (streams, late_uploads) = Streams::new(max_streams);
    let limit = late_uploads.limit(abandoned);
    let task_streams = Arc::downgrade(&streams);
    let failure = ConnectionFailure::default();
    let task_failure = Arc::clone(&failure);
    let drive = async move {
        let ended = std::future::poll_fn(move |cx| {
            let poll = std::pin::Pin::new(&mut conn).poll(cx);
            // The backend can change its limit at any time.
            let max = conn.current_max_send_streams().min(MAX_STREAMS);
            if let Some(streams) = task_streams.upgrade() {
                streams.set_max(max);
            }
            poll
        });
        if let Err(e) = ended.await {
            // Only this task sets the reason, and only here.
            let _first = task_failure.set(Arc::new(e));
        }
        drop(drop_guard);
    };
    // Without a sender left, `drive` ends before the requests do.
    zincio::spawn_detached(async move {
        tokio::join!(drive, limit);
    });
    Ok(SendRequestWrapper::http2(
        sender,
        extended_connect,
        streams,
        failure,
    ))
}

/// Information needed to return a connection back to the thread-local pool.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct PoolReturnInfo {
    key: Option<PoolKey>,
    wrapper: Option<SendRequestWrapper>,
    /// Dropped last, after the connection went back to the pool.
    _limit_permit: Option<LimitPermit>,
}

impl PoolReturnInfo {
    /// Disarms the item's Drop accounting (via `disarm`) and moves its
    /// key out, allowing the wrapper to be stored separately and returned
    /// later without leaking the item's `Rc` pool reference and `Arc`
    /// upstream key.
    #[inline]
    #[must_use]
    pub(crate) fn from_item(mut item: PooledConnection, wrapper: SendRequestWrapper) -> Self {
        // Disarm accounting; `item` still drops normally (freeing its `Rc`),
        // but no longer touches `outstanding` counts (handled on return).
        let (key, limit_permit) = item.disarm();

        Self {
            key,
            wrapper: Some(wrapper),
            _limit_permit: limit_permit,
        }
    }

    /// Only gives the slot back, for a connection that is not used again.
    #[must_use]
    pub(crate) fn of_slot(mut item: PooledConnection) -> Self {
        let (key, limit_permit) = item.disarm();
        Self {
            key,
            wrapper: None,
            _limit_permit: limit_permit,
        }
    }

    /// Discard the pulled slot without returning the connection.
    ///
    /// Used when the response body was truncated or abandoned mid-stream:
    /// an HTTP/1 connection with unread bytes cannot be safely reused, so
    /// the slot is released (outstanding is decremented, waiters are woken)
    /// and the connection is dropped instead of parked as idle.
    #[inline]
    pub(crate) fn discard(mut self) {
        let _ = self.wrapper.take();
        if let Some(key) = self.key.take() {
            crate::connections::discard_connection_to_pool(&key);
        }
    }
}

impl Drop for PoolReturnInfo {
    /// Returns the connection to the pool of this thread, the one it came from.
    #[inline]
    fn drop(&mut self) {
        let Some(key) = self.key.take() else {
            return;
        };
        let Some(wrapper) = self.wrapper.take() else {
            crate::connections::discard_connection_to_pool(&key);
            return;
        };
        match wrapper.check_ready(None) {
            Readiness::Ready | Readiness::Full => {
                crate::connections::return_connection_to_pool(&key, wrapper);
            }
            // After a complete response, `Busy` means that the connection is
            // about to close, or that the request is still being sent.
            Readiness::Busy | Readiness::Dead => {
                drop(wrapper);
                crate::connections::discard_connection_to_pool(&key);
            }
        }
    }
}

/// How far the body of a response was read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BodyProgress {
    Reading,
    /// Nothing of the response is left on the connection.
    Ended,
    Failed,
}

/// A tracked response body that returns the connection to the pool
/// after the body is fully consumed, and decrements the connection
/// tracker for LeastConnections/TwoRandomChoices algorithms.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct TrackedBody<B> {
    inner: B,
    /// Kept here because `Drop` cannot ask `inner`: it has no trait bounds.
    progress: BodyProgress,
    _tracker: Option<Arc<()>>,
    _stream: Option<ResponseStream>,
    truncated_tracker: Option<TruncatedTracker>,
    pool_return_info: Option<PoolReturnInfo>,
}

impl<B> TrackedBody<B> {
    #[inline]
    pub(crate) fn new(
        inner: B,
        tracker: Option<Arc<()>>,
        stream: Option<ResponseStream>,
        truncated_tracker: Option<TruncatedTracker>,
        pool_return_info: Option<PoolReturnInfo>,
    ) -> Self
    where
        B: hyper::body::Body,
    {
        let progress = if inner.is_end_stream() {
            BodyProgress::Ended
        } else {
            BodyProgress::Reading
        };
        Self {
            inner,
            progress,
            _tracker: tracker,
            _stream: stream,
            truncated_tracker,
            pool_return_info,
        }
    }

    /// Whether the upstream body was fully drained without truncation.
    ///
    /// Only fully-drained bodies leave an HTTP/1 connection reusable: any
    /// unread remainder would be parsed as the next response. Testable
    /// without touching pool globals.
    #[inline]
    fn response_fully_drained(&self) -> bool {
        self.progress == BodyProgress::Ended
            && !self
                .truncated_tracker
                .as_ref()
                .is_some_and(TruncatedTracker::is_truncated)
    }
}

impl<B> Drop for TrackedBody<B> {
    #[inline]
    fn drop(&mut self) {
        let Some(info) = self.pool_return_info.take() else {
            return;
        };
        // Truncated/abandoned bodies (e.g. downstream QUIC stall mid-stream)
        // poison HTTP/1 reuse: discard the slot instead of parking a
        // half-read connection as idle for the next pull to block on.
        if self.response_fully_drained() {
            drop(info);
        } else {
            info.discard();
        }
    }
}

impl<B> hyper::body::Body for TrackedBody<B>
where
    B: hyper::body::Body + Unpin,
{
    type Data = B::Data;
    type Error = B::Error;

    #[inline]
    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        let this = self.as_mut().get_mut();
        let result = std::pin::Pin::new(&mut this.inner).poll_frame(cx);
        this.progress = match (this.progress, &result) {
            (BodyProgress::Failed, _) | (_, std::task::Poll::Ready(Some(Err(_)))) => {
                BodyProgress::Failed
            }
            // The end of a chunked body only shows as the end of the frames.
            (_, std::task::Poll::Ready(None)) => BodyProgress::Ended,
            // Trailers are the last frame.
            (_, std::task::Poll::Ready(Some(Ok(frame)))) if frame.is_trailers() => {
                BodyProgress::Ended
            }
            (_, std::task::Poll::Ready(Some(Ok(_))) | std::task::Poll::Pending) => {
                if this.inner.is_end_stream() {
                    BodyProgress::Ended
                } else {
                    BodyProgress::Reading
                }
            }
        };
        result
    }

    #[inline]
    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    #[inline]
    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

/// Shared state for tracking upstream response body consumption.
///
/// Used by `ContentLengthTrackingBody` to record bytes received and
/// whether the body was truncated, and by `TruncatedTracker` to emit
/// metrics/logs when the body is dropped.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct BodyTrackingState {
    /// Whether the body ended before the expected Content-Length.
    pub truncated: std::sync::atomic::AtomicBool,
    /// Total bytes received from the upstream body.
    pub bytes_received: std::sync::atomic::AtomicU64,
    /// Expected Content-Length from the upstream response headers.
    pub expected_length: Option<u64>,
}

impl BodyTrackingState {
    #[inline]
    #[must_use]
    pub(crate) fn new(expected_length: Option<u64>) -> Arc<Self> {
        Arc::new(Self {
            truncated: std::sync::atomic::AtomicBool::new(false),
            bytes_received: std::sync::atomic::AtomicU64::new(0),
            expected_length,
        })
    }

    /// Flags a body that is over but shorter than its declared length.
    fn check_length(&self) {
        let received = self
            .bytes_received
            .load(std::sync::atomic::Ordering::Relaxed);
        if self
            .expected_length
            .is_some_and(|expected| received < expected)
        {
            self.truncated
                .store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }
}

/// A body wrapper that tracks bytes received and detects premature stream termination.
///
/// When the upstream response includes a `Content-Length` header, this wrapper counts
/// the bytes yielded by `poll_frame` and flags truncation if the stream ends before
/// the expected number of bytes have been received.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ContentLengthTrackingBody<B> {
    inner: B,
    state: Arc<BodyTrackingState>,
}

impl<B> ContentLengthTrackingBody<B> {
    #[inline]
    pub(crate) const fn new(inner: B, state: Arc<BodyTrackingState>) -> Self {
        Self { inner, state }
    }
}

impl<B> hyper::body::Body for ContentLengthTrackingBody<B>
where
    B: hyper::body::Body<Data = Bytes> + Unpin,
{
    type Data = Bytes;
    type Error = B::Error;

    #[inline]
    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        let result = std::pin::Pin::new(&mut self.inner).poll_frame(cx);

        match &result {
            std::task::Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    let len = ferric_core::cast::usize_to_u64(data.len());
                    self.state
                        .bytes_received
                        .fetch_add(len, std::sync::atomic::Ordering::Relaxed);
                }
            }
            // HTTP/1 reports a body that ends before its `Content-Length` as an
            // error.
            std::task::Poll::Ready(None | Some(Err(_))) => self.state.check_length(),
            std::task::Poll::Pending => {}
        }

        result
    }

    #[inline]
    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    #[inline]
    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

/// Drop guard that emits a metric and warning log when an upstream response
/// body was truncated (ended before the declared Content-Length).
///
/// This runs when the response body is consumed or dropped, which happens
/// after the HTTP server framework has finished streaming to the client.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct TruncatedTracker {
    state: Arc<BodyTrackingState>,
    backend_url: String,
    events: ferric_observability::CompositeEventSink,
    trace_context: Option<ferric_observability::EventTraceContext>,
}

impl TruncatedTracker {
    #[inline]
    pub(crate) const fn new(
        state: Arc<BodyTrackingState>,
        backend_url: String,
        events: ferric_observability::CompositeEventSink,
        trace_context: Option<ferric_observability::EventTraceContext>,
    ) -> Self {
        Self {
            state,
            backend_url,
            events,
            trace_context,
        }
    }

    /// Whether the upstream body ended before its declared Content-Length.
    #[inline]
    pub(crate) fn is_truncated(&self) -> bool {
        self.state
            .truncated
            .load(std::sync::atomic::Ordering::Relaxed)
    }
}

impl Drop for TruncatedTracker {
    fn drop(&mut self) {
        use ferric_observability::{
            Event, LogAttributeValue, LogEvent, LogLevel, Measurement, MetricAttributeValue,
            MetricEvent, UnsignedOrFloat,
        };

        if !self.is_truncated() {
            return;
        }
        // Only a declared length can mark the body as truncated.
        let Some(expected) = self.state.expected_length else {
            return;
        };

        let bytes = self
            .state
            .bytes_received
            .load(std::sync::atomic::Ordering::Relaxed);

        self.events.emit(Event::Metric(MetricEvent {
            name: "ferric.proxy.upstream.response_truncated",
            attributes: vec![(
                "ferric.proxy.backend_url",
                MetricAttributeValue::String(self.backend_url.clone()),
            )],
            measurement: Measurement::Counter(UnsignedOrFloat::U64(1)),
            unit: Some(crate::metrics::UNIT_RESPONSE),
            description: Some("Upstream responses that ended before the declared Content-Length."),
            trace_context: self.trace_context.clone(),
        }));

        self.events.emit(Event::Log(LogEvent {
            level: LogLevel::Warn,
            message: format!(
                "Upstream response ended prematurely: received {bytes}/{expected} bytes"
            ),
            summary: "Upstream response truncated".into(),
            target: "ferric-http-proxy",
            attributes: vec![
                (
                    "ferric.proxy.backend_url",
                    LogAttributeValue::String(self.backend_url.clone()),
                ),
                (
                    "upstream.bytes_received",
                    LogAttributeValue::I64(i64::try_from(bytes).unwrap_or(i64::MAX)),
                ),
                (
                    "upstream.content_length",
                    LogAttributeValue::I64(i64::try_from(expected).unwrap_or(i64::MAX)),
                ),
            ],
            trace_context: self.trace_context.clone(),
        }));
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::types::upstream::ResolvedUpstream;
    use bytes::Bytes;
    use hyper::body::Frame;

    /// A simple test body that yields pre-configured frames.
    struct TestBody {
        frames: Vec<Bytes>,
        index: usize,
    }

    impl TestBody {
        #[inline]
        fn new(frames: Vec<Bytes>) -> Self {
            Self { frames, index: 0 }
        }
    }

    impl hyper::body::Body for TestBody {
        type Data = Bytes;
        type Error = std::io::Error;

        #[inline]
        fn poll_frame(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            if self.index < self.frames.len() {
                let frame = Frame::data(self.frames[self.index].clone());
                self.index += 1;
                std::task::Poll::Ready(Some(Ok(frame)))
            } else {
                std::task::Poll::Ready(None)
            }
        }

        #[inline]
        fn is_end_stream(&self) -> bool {
            self.index >= self.frames.len()
        }

        #[inline]
        fn size_hint(&self) -> hyper::body::SizeHint {
            hyper::body::SizeHint::new()
        }
    }

    /// Helper: drive a body to completion using `poll_frame`.
    #[inline]
    fn drive_to_completion<B: hyper::body::Body + Unpin>(body: &mut B) {
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        loop {
            let pinned = std::pin::Pin::new(&mut *body);
            match pinned.poll_frame(&mut cx) {
                std::task::Poll::Ready(Some(Ok(_))) => {}
                std::task::Poll::Ready(Some(Err(_)) | None) | std::task::Poll::Pending => break,
            }
        }
    }

    #[test]
    fn test_tracking_body_no_content_length() {
        let state = BodyTrackingState::new(None);
        let body = TestBody::new(vec![Bytes::from("hello"), Bytes::from(" world")]);

        let mut tracking = ContentLengthTrackingBody::new(body, state.clone());
        drive_to_completion(&mut tracking);

        assert_eq!(
            state
                .bytes_received
                .load(std::sync::atomic::Ordering::Relaxed),
            11
        );
        assert!(!state.truncated.load(std::sync::atomic::Ordering::Relaxed));
    }

    #[test]
    fn test_tracking_body_complete() {
        let state = BodyTrackingState::new(Some(11));
        let body = TestBody::new(vec![Bytes::from("hello"), Bytes::from(" world")]);

        let mut tracking = ContentLengthTrackingBody::new(body, state.clone());
        drive_to_completion(&mut tracking);

        assert_eq!(
            state
                .bytes_received
                .load(std::sync::atomic::Ordering::Relaxed),
            11
        );
        assert!(!state.truncated.load(std::sync::atomic::Ordering::Relaxed));
    }

    #[test]
    fn test_tracking_body_truncated() {
        let state = BodyTrackingState::new(Some(100));
        let body = TestBody::new(vec![Bytes::from("hello"), Bytes::from(" world")]);

        let mut tracking = ContentLengthTrackingBody::new(body, state.clone());
        drive_to_completion(&mut tracking);

        assert_eq!(
            state
                .bytes_received
                .load(std::sync::atomic::Ordering::Relaxed),
            11
        );
        assert!(state.truncated.load(std::sync::atomic::Ordering::Relaxed));
    }

    // Requirement: a body that breaks off is reported, also if the connection
    // ends in an error, as hyper reports it for HTTP/1.
    #[test]
    fn an_error_before_the_end_is_a_truncated_body() {
        for (length, is_truncated) in [(Some(100), true), (Some(5), false), (None, false)] {
            let state = BodyTrackingState::new(length);
            let frames = futures_util::stream::iter([
                Ok(hyper::body::Frame::data(Bytes::from("hello"))),
                Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof)),
            ]);
            let body = http_body_util::StreamBody::new(frames);
            let mut tracking = ContentLengthTrackingBody::new(body, state.clone());
            drive_to_completion(&mut tracking);
            assert_eq!(
                state.truncated.load(std::sync::atomic::Ordering::Relaxed),
                is_truncated
            );
        }
    }

    #[test]
    fn test_tracking_body_single_frame_exact() {
        let state = BodyTrackingState::new(Some(5));
        let body = TestBody::new(vec![Bytes::from("hello")]);

        let mut tracking = ContentLengthTrackingBody::new(body, state.clone());
        drive_to_completion(&mut tracking);

        assert_eq!(
            state
                .bytes_received
                .load(std::sync::atomic::Ordering::Relaxed),
            5
        );
        assert!(!state.truncated.load(std::sync::atomic::Ordering::Relaxed));
    }

    #[test]
    fn test_tracking_body_more_bytes_than_expected() {
        let state = BodyTrackingState::new(Some(3));
        let body = TestBody::new(vec![Bytes::from("hello")]);

        let mut tracking = ContentLengthTrackingBody::new(body, state.clone());
        drive_to_completion(&mut tracking);

        assert_eq!(
            state
                .bytes_received
                .load(std::sync::atomic::Ordering::Relaxed),
            5
        );
        assert!(!state.truncated.load(std::sync::atomic::Ordering::Relaxed));
    }

    /// Helper: wrap a tracking body the way `send_via_wrapper` does, without
    /// pool globals (no `PoolReturnInfo`, so `Drop` is a no-op here).
    #[inline]
    fn drained_tracked_body(
        expected_length: Option<u64>,
        frames: Vec<Bytes>,
    ) -> (
        TrackedBody<ContentLengthTrackingBody<TestBody>>,
        Arc<BodyTrackingState>,
    ) {
        let state = BodyTrackingState::new(expected_length);
        let tracking = ContentLengthTrackingBody::new(TestBody::new(frames), state.clone());
        let tracker = TruncatedTracker::new(
            state.clone(),
            "http://backend".to_string(),
            ferric_observability::CompositeEventSink::with_sampler(vec![], None),
            None,
        );
        let tracked_body = TrackedBody::new(tracking, None, None, Some(tracker), None);
        (tracked_body, state)
    }

    #[test]
    fn test_response_fully_drained_when_complete() {
        let (mut tracked, _state) =
            drained_tracked_body(Some(11), vec![Bytes::from("hello"), Bytes::from(" world")]);
        drive_to_completion(&mut tracked);
        assert!(tracked.response_fully_drained());
    }

    #[test]
    fn test_response_not_drained_when_abandoned() {
        let (tracked, _state) =
            drained_tracked_body(Some(11), vec![Bytes::from("hello"), Bytes::from(" world")]);
        // Never polled: upstream bytes still unread, connection unusable.
        assert!(!tracked.response_fully_drained());
    }

    #[test]
    fn test_response_not_drained_when_truncated() {
        let (mut tracked, state) = drained_tracked_body(Some(100), vec![Bytes::from("hello")]);
        drive_to_completion(&mut tracked);
        assert!(state.truncated.load(std::sync::atomic::Ordering::Relaxed));
        assert!(!tracked.response_fully_drained());
    }

    /// How much of a response the client reads.
    #[derive(Clone, Copy)]
    enum ClientReads {
        /// Up to the end of the frames, or an error.
        Everything,
        /// The first frame, and then the client is gone.
        OneFrame,
        Nothing,
    }

    /// Answers each request on each connection to it with `response`, and ends
    /// a connection after the first one if `closes` is set.
    fn backend(response: impl Into<String>, closes: bool) -> std::net::SocketAddr {
        use std::io::{Read as _, Write as _};

        let response: Arc<str> = response.into().into();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let response = Arc::clone(&response);
                std::thread::spawn(move || {
                    let mut head = Vec::new();
                    let mut byte = [0];
                    // The requests have no body, or one without an empty line.
                    while stream.read(&mut byte).is_ok_and(|read| read == 1) {
                        head.extend(byte);
                        if head.ends_with(b"\r\n\r\n") {
                            head.clear();
                            if stream.write_all(response.as_bytes()).is_err() || closes {
                                break;
                            }
                        }
                    }
                });
            }
        });
        address
    }

    /// Sends one request to `address` like the proxy does, on a pooled
    /// connection if there is one. Returns whether there was, and the body.
    #[expect(
        clippy::future_not_send,
        clippy::significant_drop_tightening,
        reason = "the pool belongs to one thread, and `block_on` stays on it; the slot moves into the body"
    )]
    async fn request(
        manager: &crate::connections::ConnectionManager,
        address: std::net::SocketAddr,
        upstream: &Arc<ResolvedUpstream>,
        body: UnsyncBoxBody<Bytes, std::io::Error>,
        reads: ClientReads,
    ) -> (bool, Vec<u8>) {
        use http_body_util::BodyExt as _;

        let mut item = manager
            .pull(PoolKey {
                upstream: Arc::clone(upstream),
                proxied: None,
                http1_only: false,
                generation: crate::connections::current_generation(),
            })
            .await;
        let pooled = item.inner_mut().take();
        let is_reused = pooled.is_some();
        let mut wrapper = if let Some(wrapper) = pooled {
            wrapper
        } else {
            connect(address, false).await
        };
        let request = Request::builder()
            .method("POST")
            .header("host", "backend")
            .body(ProxyBody::with_length(body, None))
            .unwrap();
        let (response, stream) = wrapper.send_request(request).await.unwrap();
        let mut body = TrackedBody::new(
            response.into_body(),
            None,
            stream,
            None,
            Some(PoolReturnInfo::from_item(item, wrapper)),
        );
        let depth = crate::connections::POOL_STATS.depth_of(upstream);
        assert_eq!((depth.idle, depth.outstanding), (0, 1));

        let mut received = Vec::new();
        let frames = match reads {
            ClientReads::Everything => usize::MAX,
            ClientReads::OneFrame => 1,
            ClientReads::Nothing => 0,
        };
        for _ in 0..frames {
            let Some(Ok(frame)) = body.frame().await else {
                break;
            };
            received.extend(frame.into_data().unwrap_or_default());
        }
        (is_reused, received)
    }

    fn upstream_at(address: std::net::SocketAddr) -> Arc<ResolvedUpstream> {
        Arc::new(ResolvedUpstream {
            proxy_to: format!("http://{address}"),
            connect_to: None,
            proxy_unix: None,
            inner: crate::types::upstream::UpstreamInner {
                weight: 1,
                mtls: None,
                priority: 0,
                connection_timeout: None,
                idle_timeout: Duration::from_mins(1),
                // A slot that is not given back blocks the next request.
                limit: Some(1),
                settings: Arc::default(),
            },
            dns_status: crate::types::upstream::DnsResolutionStatus::default(),
        })
    }

    fn no_body() -> UnsyncBoxBody<Bytes, std::io::Error> {
        use http_body_util::BodyExt as _;
        http_body_util::Empty::new()
            .map_err(std::io::Error::other)
            .boxed_unsync()
    }

    /// Sends three requests one after the other. Returns whether each of the
    /// last two used the connection of the one before, and the bodies.
    fn three_requests(
        response: &'static str,
        closes: bool,
        reads: ClientReads,
        body: fn() -> UnsyncBoxBody<Bytes, std::io::Error>,
    ) -> (Vec<bool>, Vec<String>) {
        let address = backend(response, closes);
        let upstream = upstream_at(address);
        let (results, received) = std::sync::mpsc::channel();
        zincio::RuntimeBuilder::new()
            .enable_timer(true)
            .build()
            .unwrap()
            .block_on(async move {
                let manager = crate::connections::ConnectionManager::with_global_limit(1024);
                for _ in 0..3 {
                    let exchange = request(&manager, address, &upstream, body(), reads);
                    let exchange = zincio::time::timeout(Duration::from_secs(10), exchange).await;
                    let (is_reused, received) = exchange.expect("the slot is free");
                    // Every slot is given back, with its connection or not.
                    let depth = crate::connections::POOL_STATS.depth_of(&upstream);
                    assert_eq!(depth.outstanding, 0);
                    assert!(depth.idle <= 1, "{depth:?}");
                    results
                        .send((is_reused, String::from_utf8(received).unwrap()))
                        .unwrap();
                }
            });
        let (reused, bodies): (Vec<_>, Vec<_>) = received.iter().unzip();
        assert_eq!(reused.first(), Some(&false));
        (reused.into_iter().skip(1).collect(), bodies)
    }

    // Requirement: a connection is used again once nothing of the response is
    // left on it, whatever marks the end of the body.
    #[test]
    fn a_connection_is_reused_after_a_complete_response() {
        for (response, body) in [
            ("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", "hello"),
            ("HTTP/1.1 204 No Content\r\n\r\n", ""),
            (
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
                 5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n",
                "hello world",
            ),
            (
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
                "",
            ),
            (
                "HTTP/1.1 200 OK\r\nTrailer: x-sum\r\nTransfer-Encoding: chunked\r\n\r\n\
                 5\r\nhello\r\n0\r\nX-Sum: 1\r\n\r\n",
                "hello",
            ),
        ] {
            let (reused, bodies) =
                three_requests(response, false, ClientReads::Everything, no_body);
            assert_eq!(reused, [true, true], "{response}");
            assert_eq!(bodies, [body; 3], "{response}");
        }
    }

    // Requirement: bytes of one response never become part of another one.
    #[test]
    fn a_connection_is_not_reused_if_the_response_is_not_over() {
        const CHUNKED: &str = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
             5\r\nhello\r\n0\r\n\r\n";
        for (response, closes, reads) in [
            // The client is gone before the end.
            (CHUNKED, false, ClientReads::Nothing),
            (
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n",
                false,
                ClientReads::OneFrame,
            ),
            // The body ends in the middle, or is malformed.
            (
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n",
                true,
                ClientReads::Everything,
            ),
            (
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\nzz\r\n",
                false,
                ClientReads::Everything,
            ),
            (
                "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nhello",
                true,
                ClientReads::Everything,
            ),
            // The backend does not want another request.
            (
                "HTTP/1.1 200 OK\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n\
                 5\r\nhello\r\n0\r\n\r\n",
                false,
                ClientReads::Everything,
            ),
            // Only the end of the connection ends the body.
            (
                "HTTP/1.0 200 OK\r\n\r\nhello",
                true,
                ClientReads::Everything,
            ),
            (
                "HTTP/1.1 200 OK\r\n\r\nhello",
                true,
                ClientReads::Everything,
            ),
        ] {
            let (reused, _) = three_requests(response, closes, reads, no_body);
            assert_eq!(reused, [false, false], "{response}");
        }
    }

    // Requirement: a connection on which a request is still being sent does
    // not get another one, although the backend has answered.
    #[test]
    fn a_connection_is_not_reused_while_its_request_is_sent() {
        fn endless_upload() -> UnsyncBoxBody<Bytes, std::io::Error> {
            use futures_util::StreamExt as _;
            use http_body_util::BodyExt as _;
            let start = futures_util::stream::iter([Ok(Frame::data(Bytes::from_static(b"a")))]);
            http_body_util::StreamBody::new(start.chain(futures_util::stream::pending()))
                .boxed_unsync()
        }
        let (reused, _) = three_requests(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            false,
            ClientReads::Everything,
            endless_upload,
        );
        assert_eq!(reused, [false, false]);
    }

    // Requirement: the time that a client takes for its upload is not the time
    // that the backend takes for the request.
    #[test]
    fn the_time_of_the_backend_starts_when_it_has_the_whole_request() {
        use futures_util::StreamExt as _;
        use http_body_util::BodyExt as _;
        use hyper::body::Body as _;

        let start = std::time::Instant::now();
        let mut context = Context::from_waker(std::task::Waker::noop());
        let data = || Ok(Frame::data(Bytes::from_static(b"abc")));
        let trailers = || Ok(Frame::trailers(http::HeaderMap::new()));
        let failure = || Err(std::io::Error::other("the client is gone"));
        let unfinished = |frames: Vec<Result<Frame<Bytes>, std::io::Error>>| {
            let frames = futures_util::stream::iter(frames).chain(futures_util::stream::pending());
            http_body_util::StreamBody::new(frames).boxed_unsync()
        };
        let finished = |frames: Vec<Result<Frame<Bytes>, std::io::Error>>| {
            http_body_util::StreamBody::new(futures_util::stream::iter(frames)).boxed_unsync()
        };
        // The body, its declared length, how often hyper asks for it, and
        // whether the backend has the whole request by then.
        for (body, length, polls, is_sent) in [
            (unfinished(vec![]), None, 0, true),
            (unfinished(vec![]), Some(3), 1, false),
            (unfinished(vec![data()]), Some(3), 1, true),
            (unfinished(vec![data()]), Some(3), 2, false),
            (unfinished(vec![data()]), Some(6), 1, false),
            (unfinished(vec![data()]), None, 1, false),
            (unfinished(vec![data(), trailers()]), None, 2, true),
            (finished(vec![data()]), None, 2, true),
            (finished(vec![failure()]), None, 1, false),
        ] {
            let mut body = ProxyBody::with_length(body, length);
            for _ in 0..polls {
                let _frame = std::pin::Pin::new(&mut body).poll_frame(&mut context);
            }
            let sent_at = body.sent_at(start);
            assert_eq!(sent_at.is_some(), is_sent, "{length:?} {polls}");
            assert_eq!(sent_at == Some(start), polls == 0, "{length:?} {polls}");
        }
    }

    // Requirement: the end of a body that lacks a part of its declared length is an
    // error, because an HTTP/2 or HTTP/3 backend would take the end of the stream for
    // that of the body (RFC 9113 section 8.1.1, RFC 9114 section 4.1.2).
    #[test]
    fn a_body_that_ends_too_early_has_an_error() {
        use futures_util::FutureExt as _;

        for (length, is_whole) in [(None, true), (Some(4), true), (Some(5), false)] {
            let body = TestBody::new(vec![Bytes::from_static(b"part")]).boxed_unsync();
            let mut body = ProxyBody::with_length(body, length);
            assert!(body.frame().now_or_never().unwrap().unwrap().is_ok());
            let end = body.frame().now_or_never().unwrap();
            assert_eq!(end.is_none(), is_whole, "{length:?}");
            assert_eq!(body.is_broken_off(), !is_whole, "{length:?}");
            if let Some(end) = end {
                let kind = end.unwrap_err().kind();
                assert_eq!(kind, std::io::ErrorKind::UnexpectedEof);
            }
        }
    }

    // Requirement: a connection is not used again if the backend still waits for
    // a part of the declared body, also if it answers at once.
    #[test]
    fn a_body_that_lacks_a_part_ends_the_connection() {
        use hyper::body::Body as _;
        use std::io::{Read as _, Write as _};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            while let Ok((mut stream, _)) = listener.accept() {
                let mut request = [0; 1024];
                while stream.read(&mut request).is_ok_and(|length| length > 0) {
                    stream
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                        .unwrap();
                }
            }
        });
        let runtime = zincio::RuntimeBuilder::new().build().unwrap();
        runtime.block_on(async move {
            for (length, is_reusable) in [(None, true), (Some(0), true), (Some(80), false)] {
                let stream = zincio::net::PollTcpStream::connect(address).await.unwrap();
                let stream = crate::send_net_io::SendTcpStreamPoll::new(stream);
                let mut wrapper = http1_handshake(stream, ()).await.unwrap();
                assert!(wrapper.wait_ready(None).await);

                let body = ProxyBody::with_length(empty_body(), length);
                assert_eq!(body.is_end_stream(), is_reusable, "{length:?}");
                let mut request = Request::new(body.clone());
                *request.method_mut() = http::Method::POST;
                if let Some(length) = length {
                    request
                        .headers_mut()
                        .insert("content-length", length.into());
                }
                let result = wrapper.send_request(request).await;
                assert_eq!(body.is_broken_off(), !is_reusable, "{length:?}");
                let is_ready = result.is_ok() && wrapper.wait_ready(None).await;
                assert_eq!(is_ready, is_reusable, "{length:?}");
            }
        });
    }

    // Requirement: a request can be sent again as long as nothing of its body
    // was taken, also if it turned out to be empty.
    #[test]
    fn a_body_is_recycled_only_if_nothing_of_it_was_taken() {
        use http_body_util::BodyExt as _;
        use hyper::body::Body as _;

        let mut context = Context::from_waker(std::task::Waker::noop());
        let data = || Ok(Frame::data(Bytes::from_static(b"abc")));
        let trailers = || Ok(Frame::trailers(http::HeaderMap::new()));
        let failure = || Err(std::io::Error::other("the client is gone"));
        for (frames, length, is_recycled) in [
            (vec![], None, true),
            (vec![], Some(0), true),
            (vec![], Some(3), false),
            (vec![data()], None, false),
            (vec![trailers()], None, false),
            (vec![failure()], None, false),
        ] {
            let description = format!("{frames:?} {length:?}");
            let frames = futures_util::stream::iter(frames);
            let mut body = ProxyBody::with_length(
                http_body_util::StreamBody::new(frames).boxed_unsync(),
                length,
            );
            assert!(!body.is_end_stream(), "{description}");
            let _frame = std::pin::Pin::new(&mut body).poll_frame(&mut context);
            let recycled = body.recycle();
            assert_eq!(recycled.is_some(), is_recycled, "{description}");
            assert!(
                recycled.is_none_or(|body| body.is_end_stream()),
                "{description}"
            );
        }
    }

    #[expect(
        clippy::future_not_send,
        reason = "the connection belongs to the thread of the test"
    )]
    async fn connect(address: std::net::SocketAddr, is_http2: bool) -> SendRequestWrapper {
        let stream = zincio::net::PollTcpStream::connect(address).await.unwrap();
        let mut stream = crate::send_net_io::SendTcpStreamPoll::new(stream);
        #[expect(unsafe_code, reason = "the drop guard API is unsafe")]
        // SAFETY: this is the only guard, and the connection task gets it.
        let guard = unsafe { stream.get_drop_guard() };
        if is_http2 {
            http2_handshake(stream, guard).await.unwrap()
        } else {
            http1_handshake(stream, guard).await.unwrap()
        }
    }

    /// Runs `future` like a request to a backend.
    fn run(future: impl Future<Output = ()> + 'static) {
        zincio::RuntimeBuilder::new()
            .enable_timer(true)
            .build()
            .unwrap()
            .block_on(async move {
                zincio::time::timeout(Duration::from_secs(10), future)
                    .await
                    .unwrap();
            });
    }

    /// A POST, and the body that is left after a failure.
    fn post() -> (Request<ProxyBody>, ProxyBody) {
        use http_body_util::BodyExt as _;
        let body = http_body_util::Full::new(Bytes::from_static(b"hello"));
        let body = ProxyBody::with_length(body.map_err(std::io::Error::other).boxed_unsync(), None);
        let request = Request::post("http://backend/").body(body.clone()).unwrap();
        (request, body)
    }

    // Requirement: any request can be sent again, with its whole body, if the
    // backend closed the connection before it, but not if the backend got it.
    #[test]
    fn a_request_on_a_closed_connection_is_unsent() {
        let closing = backend("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", true);
        let silent = backend("", true);
        run(async move {
            let mut wrapper = connect(closing, false).await;
            wrapper.send_request(post().0).await.unwrap();
            // Nothing else runs on this thread, so the connection task does not
            // see the end before the next request.
            std::thread::sleep(Duration::from_millis(100));
            let (request, body) = post();
            let error = wrapper.send_request(request).await.unwrap_err();
            assert!(error.is_unsent(), "{error}");
            assert!(body.recycle().is_some());

            let error = connect(silent, false)
                .await
                .send_request(post().0)
                .await
                .unwrap_err();
            assert!(!error.is_unsent(), "{error}");
        });
    }

    // Requirement: an HTTP/2 backend that refuses a stream did nothing with the
    // request. For another reset, that is unknown.
    #[test]
    fn a_refused_stream_is_unsent() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                for reason in [h2::Reason::REFUSED_STREAM, h2::Reason::CANCEL] {
                    let (stream, _) = listener.accept().await.unwrap();
                    let mut connection = h2::server::handshake(stream).await.unwrap();
                    while let Some(Ok((_request, mut respond))) = connection.accept().await {
                        respond.send_reset(reason);
                    }
                }
            });
        });
        run(async move {
            for is_unsent in [true, false] {
                // The wrapper gives up its connection after an error.
                let mut wrapper = connect(address, true).await;
                let error = wrapper.send_request(post().0).await.unwrap_err();
                assert_eq!(error.is_unsent(), is_unsent, "{error}");
            }
        });
    }

    /// An HTTP/2 backend that allows 5000 streams. It answers `/long-head` with
    /// a header of 15 KB, `/small` with 3 MB, and anything else with a body that
    /// has no end. It tells how much of that it could send in `sent`.
    fn http2_backend(sent: Arc<AtomicUsize>) -> std::net::SocketAddr {
        async fn respond(
            path: String,
            mut respond: h2::server::SendResponse<Bytes>,
            sent: Arc<AtomicUsize>,
        ) {
            let long = if path == "/long-head" { 15_000 } else { 0 };
            let head = Response::builder().header("x-long", "a".repeat(long));
            let mut stream = respond
                .send_response(head.body(()).unwrap(), false)
                .unwrap();
            let mut left = match path.as_str() {
                "/small" => 3_000_000,
                "/long-head" => 1,
                _ => usize::MAX,
            };
            while left > 0 {
                stream.reserve_capacity(left.min(16 * 1024));
                let Some(Ok(room)) = std::future::poll_fn(|cx| stream.poll_capacity(cx)).await
                else {
                    return;
                };
                let length = room.min(left);
                left -= length;
                if path == "/endless" {
                    sent.fetch_add(length, Ordering::Relaxed);
                }
                stream
                    .send_data(vec![b'a'; length].into(), left == 0)
                    .unwrap();
            }
        }

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                let (stream, _) = listener.accept().await.unwrap();
                let mut connection = h2::server::Builder::new()
                    .max_concurrent_streams(5000)
                    .handshake(stream)
                    .await
                    .unwrap();
                while let Some(Ok((request, response))) = connection.accept().await {
                    let path = request.uri().path().to_owned();
                    tokio::spawn(respond(path, response, Arc::clone(&sent)));
                }
            });
        });
        address
    }

    fn get(path: &str) -> Request<ProxyBody> {
        Request::get(format!("http://backend{path}"))
            .body(ProxyBody::with_length(empty_body(), None))
            .unwrap()
    }

    // Requirement: clients that read nothing do not stop the response of another
    // one on the same HTTP/2 connection, and each of them holds at most 512 KiB.
    // Response headers up to the limit of 16 KiB still arrive.
    #[test]
    fn unread_http2_responses_are_limited_and_stop_no_other() {
        use http_body_util::BodyExt as _;

        const UNREAD: usize = 30;
        let sent = Arc::new(AtomicUsize::new(0));
        let address = http2_backend(Arc::clone(&sent));
        run(async move {
            let mut wrapper = connect(address, true).await;
            let mut unread = Vec::new();
            for _ in 0..UNREAD {
                unread.push(wrapper.send_request(get("/endless")).await.unwrap());
            }
            while sent.load(Ordering::Relaxed) < UNREAD * 512 * 1024 {
                zincio::time::sleep(Duration::from_millis(10)).await;
            }
            for (path, length) in [("/small", 3_000_000), ("/long-head", 1)] {
                let (response, _stream) = wrapper.send_request(get(path)).await.unwrap();
                let body = response.into_body().collect().await.unwrap();
                assert_eq!(body.to_bytes().len(), length, "{path}");
            }
            assert_eq!(sent.load(Ordering::Relaxed), UNREAD * 512 * 1024);
            drop(unread);
        });
    }

    // Requirement: a connection never has more streams than its window has room
    // for, whatever the backend allows. More requests need another connection.
    #[test]
    fn an_http2_connection_is_full_with_1024_streams() {
        use http_body_util::BodyExt as _;

        let address = http2_backend(Arc::default());
        run(async move {
            let mut wrapper = connect(address, true).await;
            // The settings of the backend come before its first response, and the
            // next request takes its limit from them.
            for _ in 0..2 {
                let (response, stream) = wrapper.send_request(get("/long-head")).await.unwrap();
                response.into_body().collect().await.unwrap();
                drop(stream);
            }
            assert!(wrapper.wait_ready(None).await);
            let Some(SendRequestInner::Http2 { streams, .. }) = &wrapper.inner else {
                panic!("not an HTTP/2 connection");
            };
            let mut open: Vec<_> = (0..1023).map(|_| ResponseStream::open(streams)).collect();
            assert!(matches!(wrapper.check_ready(None), Readiness::Ready));
            open.push(ResponseStream::open(streams));
            assert!(matches!(wrapper.check_ready(None), Readiness::Full));
            drop(open);
        });
    }

    // Requirement: a fast HTTP/1 backend does not make `hyper` read much more
    // than 64 KiB ahead for a client that reads slowly.
    #[test]
    fn http1_bodies_come_in_pieces_of_64_kib() {
        use http_body_util::BodyExt as _;

        const LENGTH: usize = 20_000_000;
        let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {LENGTH}\r\n\r\n");
        let address = backend(head + &"a".repeat(LENGTH), true);
        run(async move {
            let mut wrapper = connect(address, false).await;
            let (response, _) = wrapper.send_request(get("/")).await.unwrap();
            let mut body = response.into_body();
            let (mut received, mut longest) = (0, 0);
            while let Some(frame) = body.frame().await {
                let length = frame.unwrap().into_data().unwrap().len();
                received += length;
                longest = longest.max(length);
                // The backend fills the socket again.
                std::thread::sleep(Duration::from_millis(1));
            }
            assert_eq!(received, LENGTH);
            assert!((32 * 1024..=64 * 1024).contains(&longest), "{longest}");
        });
    }

    // Requirement: the headers of an HTTP/1 response may be as long as before the
    // limit for its body, 417,792 bytes.
    #[test]
    fn long_http1_response_headers_arrive() {
        for (length, arrives) in [(417_000, true), (500_000, false)] {
            let value = "a".repeat(length);
            let address = backend(
                format!("HTTP/1.1 200 OK\r\nx-long: {value}\r\nContent-Length: 0\r\n\r\n"),
                false,
            );
            run(async move {
                let mut wrapper = connect(address, false).await;
                let response = wrapper.send_request(get("/")).await;
                let long = response.map(|(response, _)| response.headers()["x-long"].len());
                assert_eq!(long.ok(), arrives.then_some(length));
            });
        }
    }
}
