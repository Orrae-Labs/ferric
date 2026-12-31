//! The HTTP/3 client (RFC 9114): it shares the frames, QPACK, the control
//! streams and the request streams with the server.
//!
//! [`client`] turns a QUIC connection into a [`Http3Client`], which sends
//! requests on it, and a [`Http3ClientDriver`], a future that a task has to
//! drive. The client needs no particular runtime: it starts no tasks and uses no
//! timers.
//!
//! This client allows no pushes, and it never sends anything in 0-RTT.

mod upload;

use std::error::Error;
use std::fmt;
use std::future::poll_fn;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use futures_util::stream::FuturesUnordered;
use futures_util::{FutureExt as _, StreamExt as _};
use http::header::CONTENT_LENGTH;
use http::{HeaderMap, Method, Request, Response, StatusCode};
use http_body::{Body, Frame as BodyFrame, SizeHint};
use parking_lot::Mutex;
use tokio::sync::{mpsc, watch};

use self::upload::{LimitedUpload, Upload};
use super::control::{ControlEvent, ControlStreams};
use super::error::{H3Error, TransportError};
use super::settings::LocalSettings;
use super::stream::{RequestStream, SharedCodecs, StreamError};
use super::transport::{BidiStream, Connection, OpenRequests};
use super::webtransport::{Refusal, Sessions, Version, WebTransportOffer, is_webtransport};
use super::{
    ConnResetState, H3_NO_ERROR, H3_REQUEST_REJECTED, H3Body, Role, SharedRequest,
    h3_connection_error, remove_invalid_http3_headers, reset, upgrade,
};
use crate::budget::RateBudget;
use crate::{Protocol, Upgraded};

/// How many interim responses a request may get at once, and then each second.
const INTERIM_RESPONSES: (u64, u64) = (100, 10);

type UploadError = Arc<dyn Error + Send + Sync>;

/// The settings of a client connection.
#[derive(Clone, Debug, Default)]
pub struct Http3ClientOptions {
    local_settings: LocalSettings,
}

impl Http3ClientOptions {
    /// Limits the fields of each response head, and those of the trailers (RFC
    /// 9114 Section 4.2.2). `None` removes the limit, which is 65,536 otherwise.
    #[must_use]
    pub const fn max_field_section_size(mut self, max: Option<u64>) -> Self {
        self.local_settings.max_field_section_size = max;
        self
    }

    /// Allows WebTransport sessions (draft-ietf-webtrans-http3-17). See
    /// [`Http3Client::does_webtransport`].
    #[must_use]
    pub const fn webtransport(mut self, enable: bool) -> Self {
        self.local_settings.webtransport = enable;
        self
    }

    /// Lets the server compress the fields of its responses with a table of up to
    /// `capacity` bytes, and keep `blocked_streams` responses waiting for it (RFC
    /// 9204 Section 5). Both are 0 otherwise.
    #[must_use]
    pub const fn qpack(mut self, capacity: u64, blocked_streams: u64) -> Self {
        self.local_settings.qpack_max_table_capacity = capacity;
        self.local_settings.qpack_blocked_streams = blocked_streams;
        self
    }
}

/// Why a request got no response, or not all of it.
#[derive(Clone, Debug)]
pub struct Http3ClientError {
    cause: Cause,
    is_unprocessed: bool,
}

#[derive(Clone, Debug)]
enum Cause {
    /// The stream or its connection failed.
    Stream(StreamError),
    /// The connection had ended, or was about to.
    Ended,
    /// The server allows no further stream now.
    NoStream,
    /// The server does not process the request, as it is about to close the
    /// connection.
    GoingAway,
    /// The body of the request had an error, so the request was cancelled.
    RequestBody(UploadError),
    TooManyInterimResponses,
    /// The connection has a WebTransport session, and there can only be one.
    SecondSession,
    /// The server does not support WebTransport.
    NoSessions,
}

impl Http3ClientError {
    const fn new(cause: Cause) -> Self {
        Self {
            cause,
            is_unprocessed: false,
        }
    }

    const fn unprocessed(cause: Cause) -> Self {
        Self {
            cause,
            is_unprocessed: true,
        }
    }

    /// Whether the server surely did nothing with the request, so that any request
    /// can be sent again (RFC 9114 Sections 4.1.1 and 5.2).
    #[must_use]
    pub const fn is_unprocessed(&self) -> bool {
        self.is_unprocessed
    }

    /// Whether the header fields of the request are larger than the server accepts
    /// (RFC 9114 Section 4.2.2), so that nothing was sent.
    #[must_use]
    pub const fn is_request_head_too_large(&self) -> bool {
        matches!(self.cause, Cause::Stream(StreamError::HeadersTooBig { .. }))
    }

    /// Whether the connection failed, and not only the stream of this request.
    #[must_use]
    pub const fn is_connection_failure(&self) -> bool {
        match &self.cause {
            Cause::Stream(error) => {
                !(error.is_stream_scoped()
                    || error.is_malformed_message()
                    || matches!(error, StreamError::HeadersTooBig { .. }))
            }
            Cause::Ended => true,
            Cause::NoStream
            | Cause::GoingAway
            | Cause::RequestBody(_)
            | Cause::TooManyInterimResponses
            | Cause::SecondSession
            | Cause::NoSessions => false,
        }
    }
}

impl From<StreamError> for Http3ClientError {
    fn from(error: StreamError) -> Self {
        let is_unprocessed = matches!(
            error,
            StreamError::Transport(TransportError::Reset {
                code: H3_REQUEST_REJECTED
            }) | StreamError::HeadersTooBig { .. }
        );
        Self {
            cause: Cause::Stream(error),
            is_unprocessed,
        }
    }
}

impl fmt::Display for Http3ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.cause {
            Cause::Stream(error) => match error {
                StreamError::Transport(error) => error.fmt(f),
                StreamError::Frame => f.write_str("the server sent a malformed frame"),
                StreamError::ExcessiveLoad => {
                    f.write_str("the server sent too many useless frames")
                }
                StreamError::FieldsTooLarge => {
                    f.write_str("the headers or trailers of the response are too large")
                }
                StreamError::Message => f.write_str("the response is malformed"),
                StreamError::FrameUnexpected => {
                    f.write_str("the server sent a frame that does not belong into a response")
                }
                StreamError::Push => f.write_str("the server pushed without permission"),
                StreamError::Qpack(error) => write!(f, "the headers cannot be decoded: {error:?}"),
                StreamError::HeadersTooBig { size, limit } => write!(
                    f,
                    "the request headers have {size} bytes, and the server accepts {limit}"
                ),
            },
            Cause::Ended => f.write_str("the connection has ended"),
            Cause::NoStream => f.write_str("the server allows no further request now"),
            Cause::GoingAway => f.write_str("the server is about to close the connection"),
            Cause::RequestBody(error) => write!(f, "the request body failed: {error}"),
            Cause::TooManyInterimResponses => {
                f.write_str("the server sent too many interim responses")
            }
            Cause::SecondSession => f.write_str("the connection already has a session"),
            Cause::NoSessions => f.write_str("the server does not support WebTransport"),
        }
    }
}

impl Error for Http3ClientError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.cause {
            Cause::Stream(error) => Some(error),
            Cause::RequestBody(error) => Some(&**error),
            Cause::Ended
            | Cause::NoStream
            | Cause::GoingAway
            | Cause::TooManyInterimResponses
            | Cause::SecondSession
            | Cause::NoSessions => None,
        }
    }
}

/// Whether a connection can take a request now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Http3Readiness {
    Ready,
    /// The server allows no further stream at the moment.
    Full,
    /// The connection has ended, or takes no new requests.
    Closed,
}

/// What the driver knows of the server.
#[derive(Debug, Default)]
struct PeerState {
    /// Whether the server takes extended CONNECT requests, once its settings have
    /// come.
    extended_connect: Option<bool>,
    /// The first request stream that the server does not process.
    goaway: Option<u64>,
    has_ended: bool,
}

impl PeerState {
    const fn is_open(&self) -> bool {
        !self.has_ended && self.goaway.is_none()
    }
}

/// What the parts of a client connection share.
struct Shared {
    codecs: Arc<SharedCodecs>,
    conn_state: Arc<Mutex<ConnResetState>>,
    opener: Box<dyn OpenRequests>,
    /// A stream that was opened to find out whether that is possible.
    spare: Mutex<Option<Box<dyn BidiStream>>>,
    peer: watch::Sender<PeerState>,
    /// How many [`Http3Client`]s there are.
    clients: AtomicUsize,
    /// How many requests are open, tunnels included.
    exchanges: AtomicUsize,
    was_used: AtomicBool,
    /// The WebTransport sessions, if they are allowed.
    sessions: Option<Arc<Sessions>>,
}

impl Shared {
    /// A new stream, if the server allows one now.
    fn try_open(&self) -> Result<Option<Box<dyn BidiStream>>, TransportError> {
        let spare = self.spare.lock().take();
        if spare.is_some() {
            return Ok(spare);
        }
        self.opener.open().now_or_never().transpose()
    }
}

/// One request on a connection, up to the end of its response or tunnel. Its drop
/// cancels what is not complete.
struct Exchange {
    stream: SharedRequest,
    shared: Arc<Shared>,
    /// Lets the upload go on after the end of the response.
    release_upload: Option<oneshot::Sender<()>>,
}

impl Exchange {
    fn begin(stream: Box<dyn BidiStream>, shared: &Arc<Shared>) -> Self {
        shared.exchanges.fetch_add(1, Ordering::AcqRel);
        shared.was_used.store(true, Ordering::Release);
        let stream = RequestStream::for_client(stream, Arc::clone(&shared.codecs));
        Self {
            stream: Arc::new(Mutex::new(stream)),
            shared: Arc::clone(shared),
            release_upload: None,
        }
    }

    /// Ends both directions, unless they have ended.
    fn cancel(&self, error: H3Error) {
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut stream = self.stream.lock();
        if !stream.is_send_ended() {
            // Fails only on a stream that has ended already.
            let _already_ended = stream.poll_reset(&mut cx, error.code());
        }
        if !stream.is_recv_finished() {
            let _already_ended = stream.poll_stop_sending(&mut cx, error.code());
        }
    }

    /// Ends the stream, or the connection if that is at fault.
    fn fail(&self, error: &StreamError) {
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let code = self.stream.lock().fail_recv(&mut cx, error);
        if let Some(code) = code {
            self.shared.conn_state.lock().close_code = Some(code);
            self.shared.codecs.wake_driver();
        }
    }
}

impl Drop for Exchange {
    fn drop(&mut self) {
        let is_complete = {
            let mut stream = self.stream.lock();
            if !stream.is_recv_finished() && stream.content_left() == Some(0) {
                // The end of the stream can be there without anybody having asked.
                let mut cx = Context::from_waker(std::task::Waker::noop());
                let _not_yet = stream.poll_recv_data(&mut cx);
            }
            stream.is_recv_finished() || stream.content_left() == Some(0)
        };
        if is_complete {
            if let Some(release_upload) = self.release_upload.take() {
                let _upload_has_ended = release_upload.send(());
            }
        } else {
            self.cancel(H3Error::RequestCancelled);
        }
        self.shared.exchanges.fetch_sub(1, Ordering::AcqRel);
        self.shared.codecs.wake_driver();
    }
}

/// Sends requests on an HTTP/3 connection. The connection closes once all clones
/// are gone and all requests have ended.
pub struct Http3Client<B> {
    shared: Arc<Shared>,
    uploads: mpsc::UnboundedSender<Upload<B>>,
}

impl<B> Clone for Http3Client<B> {
    fn clone(&self) -> Self {
        self.shared.clients.fetch_add(1, Ordering::AcqRel);
        Self {
            shared: Arc::clone(&self.shared),
            uploads: self.uploads.clone(),
        }
    }
}

impl<B> Drop for Http3Client<B> {
    fn drop(&mut self) {
        self.shared.clients.fetch_sub(1, Ordering::AcqRel);
        self.shared.codecs.wake_driver();
    }
}

impl<B> fmt::Debug for Http3Client<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Http3Client")
            .field("exchanges", &self.shared.exchanges)
            .finish_non_exhaustive()
    }
}

impl<B> Http3Client<B> {
    #[must_use]
    pub fn readiness(&self) -> Http3Readiness {
        if self.is_closed() {
            return Http3Readiness::Closed;
        }
        match self.shared.try_open() {
            Ok(Some(stream)) => {
                *self.shared.spare.lock() = Some(stream);
                Http3Readiness::Ready
            }
            Ok(None) => Http3Readiness::Full,
            Err(_) => Http3Readiness::Closed,
        }
    }

    /// Whether the connection takes no new requests.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        !self.shared.peer.borrow().is_open()
    }

    /// How many requests are open.
    #[must_use]
    pub fn open_requests(&self) -> usize {
        self.shared.exchanges.load(Ordering::Acquire)
    }

    /// Waits until the server allows a stream. Returns `false` if the connection
    /// ends before.
    pub async fn wait_ready(&self) -> bool {
        let mut peer = self.shared.peer.subscribe();
        let mut ended = pin!(peer.wait_for(|peer| !peer.is_open()));
        let mut open = self.shared.opener.open();
        poll_fn(|cx| {
            if ended.as_mut().poll(cx).is_ready() {
                return Poll::Ready(false);
            }
            if self.shared.spare.lock().is_some() {
                return Poll::Ready(true);
            }
            let stream = ready!(open.as_mut().poll(cx));
            Poll::Ready(stream.is_ok_and(|stream| {
                *self.shared.spare.lock() = Some(stream);
                true
            }))
        })
        .await
    }

    /// Whether the server takes extended CONNECT requests (RFC 9220 Section 3),
    /// once its settings have come. `None` if the connection ends before.
    pub async fn does_extended_connect(&self) -> Option<bool> {
        let mut peer = self.shared.peer.subscribe();
        let known = peer
            .wait_for(|peer| peer.extended_connect.is_some() || peer.has_ended)
            .await
            .ok()?;
        known.extended_connect
    }

    /// Whether a WebTransport session is possible, once the settings of the server have
    /// come. A `CONNECT` request with the [`Protocol`] [`WEBTRANSPORT_PROTOCOL`] may
    /// only be sent then. It asks for the newest version that the server supports, whatever
    /// version its headers and `Protocol` are of. A successful response to it has a
    /// [`WebTransportOffer`] in its extensions.
    ///
    /// [`WEBTRANSPORT_PROTOCOL`]: crate::WEBTRANSPORT_PROTOCOL
    pub async fn does_webtransport(&self) -> bool {
        self.does_extended_connect().await.is_some()
            && self
                .shared
                .sessions
                .as_ref()
                .is_some_and(|sessions| sessions.newest_version().is_some())
    }
}

impl<B> Http3Client<B>
where
    B: Body<Data = Bytes, Error: Into<Box<dyn Error + Send + Sync>>> + Unpin,
{
    /// Sends a request, and waits for the head of the final response. `on_interim`
    /// gets the interim responses before it.
    ///
    /// The scheme and the authority of the request are those of its URI. The `Host`
    /// field only counts if the URI has no authority. A [`Protocol`] in the
    /// extensions of a `CONNECT` request makes it an extended CONNECT.
    ///
    /// The driver sends the body, also while nobody asks for the response. Dropping
    /// this future or the body of the response cancels the request, unless the
    /// response is complete. See [`Http3ClientDriver::limit_late_uploads`] for what
    /// then becomes of a request body that is not over.
    ///
    /// # Errors
    ///
    /// Fails if the server or the connection does, if the server does not keep to
    /// the protocol, or if the request body fails. If the server allows no stream
    /// now, the request fails as an unprocessed one, so look at
    /// [`readiness`](Self::readiness) before.
    pub async fn send_request(
        &self,
        request: Request<B>,
        on_interim: impl FnMut(StatusCode, HeaderMap),
    ) -> Result<Response<Http3ResponseBody>, Http3ClientError> {
        let not_sent = |cause| Err(Http3ClientError::unprocessed(cause));
        if self.is_closed() {
            return not_sent(Cause::Ended);
        }
        let (mut head, body) = request.into_parts();
        remove_invalid_http3_headers(&mut head.headers);
        let is_connect = head.method == Method::CONNECT;
        let asks_for_session = is_connect
            && head
                .extensions
                .get::<Protocol>()
                .is_some_and(|protocol| is_webtransport(protocol.as_str()));
        let session = match &self.shared.sessions {
            Some(sessions) if asks_for_session => {
                let Some(version) = sessions.newest_version() else {
                    return not_sent(Cause::NoSessions);
                };
                head.extensions.insert(version.protocol());
                version.offer(&mut head.headers);
                Some((sessions, version))
            }
            Some(_) | None => None,
        };
        let stream = match self.shared.try_open() {
            Ok(Some(stream)) => stream,
            Ok(None) => return not_sent(Cause::NoStream),
            Err(error) => return not_sent(Cause::Stream(error.into())),
        };
        let mut exchange = Exchange::begin(stream, &self.shared);
        let has_body = !is_connect && !body.is_end_stream();
        if has_body && let Some(length) = body.size_hint().exact() {
            head.headers
                .entry(CONTENT_LENGTH)
                .or_insert_with(|| length.into());
        }

        let sent = poll_fn(|cx| {
            let mut stream = exchange.stream.lock();
            ready!(stream.poll_send_request(cx, &head))?;
            if has_body || is_connect {
                return Poll::Ready(Ok(()));
            }
            stream.poll_finish(cx)
        })
        .await;
        if let Err(error) = sent {
            if exchange.stream.lock().is_unsent() {
                return Err(Http3ClientError::unprocessed(Cause::Stream(error)));
            }
            // The server can have answered before it had the whole request.
            if !error.is_stream_scoped() {
                return Err(error.into());
            }
        }
        let mut upload_error = has_body.then(|| exchange.start_upload(body, &self.uploads));

        let mut response = exchange
            .final_response(&head.method, &mut upload_error, on_interim)
            .await?;

        let is_tunnel = is_connect && response.status().is_success();
        if is_tunnel && let Some((sessions, version)) = session {
            Version::remove_selected(response.headers_mut());
            let id = exchange.stream.lock().stream_id();
            let session = sessions
                .begin(id, version, 0)
                .map_err(|refusal| match refusal {
                    Refusal::Busy => Cause::SecondSession,
                    Refusal::Unsupported => Cause::NoSessions,
                });
            let offer = WebTransportOffer::new(session.map_err(Http3ClientError::new)?);
            response.extensions_mut().insert(offer);
        }
        if is_connect && !is_tunnel {
            // There is nothing more to send.
            let _connection_gone = poll_fn(|cx| exchange.stream.lock().poll_finish(cx)).await;
        }
        let tunnel_error = is_tunnel.then(|| {
            // RFC 9220 Section 3 for an extended CONNECT, RFC 9114 Section 4.4
            // for others.
            if head.extensions.get::<Protocol>().is_some() {
                H3Error::RequestCancelled
            } else {
                H3Error::Connect
            }
        });
        let has_no_content = !is_tunnel && exchange.stream.lock().content_left() == Some(0);
        let body = H3Body::new(
            Arc::clone(&exchange.stream),
            None,
            Arc::clone(&self.shared.conn_state),
        );
        Ok(response.map(|()| Http3ResponseBody {
            body,
            exchange,
            upload_error,
            has_no_content,
            tunnel_error,
        }))
    }
}

impl Exchange {
    /// Waits for the head of the final response to a request with `method`.
    async fn final_response(
        &self,
        method: &Method,
        upload_error: &mut Option<oneshot::AsyncReceiver<UploadError>>,
        mut on_interim: impl FnMut(StatusCode, HeaderMap),
    ) -> Result<Response<()>, Http3ClientError> {
        let mut peer = self.shared.peer.subscribe();
        let stream_id = self.stream.lock().stream_id();
        let mut refused =
            pin!(peer.wait_for(|peer| peer.goaway.is_some_and(|goaway| goaway <= stream_id)));
        let (burst, per_second) = INTERIM_RESPONSES;
        let mut interim_budget = RateBudget::new(burst, per_second, Instant::now());
        loop {
            let response = poll_fn(|cx| {
                let response = self.stream.lock().poll_response(cx, method);
                if let Poll::Ready(response) = response {
                    return Poll::Ready(response.map_err(|error| {
                        self.fail(&error);
                        error.into()
                    }));
                }
                if let Poll::Ready(error) = poll_upload_error(upload_error, cx) {
                    return Poll::Ready(Err(error));
                }
                match refused.as_mut().poll(cx) {
                    Poll::Ready(Ok(_)) => {
                        Poll::Ready(Err(Http3ClientError::unprocessed(Cause::GoingAway)))
                    }
                    // The stream tells of the end of the connection.
                    Poll::Ready(Err(_)) | Poll::Pending => Poll::Pending,
                }
            })
            .await?;
            if !response.status().is_informational() {
                return Ok(response);
            }
            if !interim_budget.take(Instant::now()) {
                return Err(Http3ClientError::new(Cause::TooManyInterimResponses));
            }
            let (interim, ()) = response.into_parts();
            on_interim(interim.status, interim.headers);
        }
    }

    /// Gives the body to the driver. Returns what tells its error.
    fn start_upload<B>(
        &mut self,
        body: B,
        uploads: &mpsc::UnboundedSender<Upload<B>>,
    ) -> oneshot::AsyncReceiver<UploadError> {
        let (release_upload, released) = oneshot::async_channel();
        let (failed, upload_error) = oneshot::async_channel();
        self.release_upload = Some(release_upload);
        // Without the driver, the stream tells of the end of the connection.
        let _driver_gone = uploads.send(Upload::new(
            Arc::clone(&self.stream),
            body,
            released,
            failed,
        ));
        upload_error
    }
}

/// Is ready once the request body has failed. An upload that ends otherwise tells
/// nothing.
fn poll_upload_error(
    upload_error: &mut Option<oneshot::AsyncReceiver<UploadError>>,
    cx: &mut Context<'_>,
) -> Poll<Http3ClientError> {
    let Some(receiver) = upload_error else {
        return Poll::Pending;
    };
    let failed = ready!(Pin::new(receiver).poll(cx));
    *upload_error = None;
    failed.map_or(Poll::Pending, |error| {
        Poll::Ready(Http3ClientError::new(Cause::RequestBody(error)))
    })
}

/// The body of a response. Its drop cancels the request if the response is not
/// complete.
pub struct Http3ResponseBody {
    body: H3Body,
    exchange: Exchange,
    upload_error: Option<oneshot::AsyncReceiver<UploadError>>,
    /// The response ends with its head, whatever length it declares.
    has_no_content: bool,
    /// The stream is a tunnel, and is reset with this error if it breaks off.
    tunnel_error: Option<H3Error>,
}

impl Http3ResponseBody {
    /// The tunnel of an accepted `CONNECT` request, and the future that a task has
    /// to drive to send what is written to it. Gives the body back if there is no
    /// tunnel.
    ///
    /// The server can take its time while the tunnel is open. After its end,
    /// `write_timeout` limits how long the server may take nothing of the rest.
    ///
    /// # Errors
    ///
    /// Gives the body back if the request was no `CONNECT`, or was refused.
    pub fn into_tunnel(
        self,
        write_timeout: Option<Duration>,
    ) -> Result<(Upgraded, impl Future<Output = ()> + use<>), Self> {
        let Some(tunnel_error) = self.tunnel_error else {
            return Err(self);
        };
        let Self { exchange, .. } = self;
        let (upgraded, tunnel) = upgrade::pair(
            Arc::clone(&exchange.stream),
            Arc::clone(&exchange.shared.conn_state),
            tunnel_error,
        );
        let sending = async move {
            // The application learns of a failure from its side of the tunnel.
            let result = tunnel.run(&exchange.stream, write_timeout).await;
            if result.is_err() {
                reset(&exchange.stream, tunnel_error).await;
            }
        };
        Ok((upgraded, sending))
    }
}

impl fmt::Debug for Http3ResponseBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Http3ResponseBody").finish_non_exhaustive()
    }
}

impl Body for Http3ResponseBody {
    type Data = Bytes;
    type Error = Http3ClientError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<BodyFrame<Bytes>, Self::Error>>> {
        let this = self.get_mut();
        let frame = this.body.poll_message_frame(cx);
        if frame.is_pending()
            && let Poll::Ready(error) = poll_upload_error(&mut this.upload_error, cx)
        {
            return Poll::Ready(Some(Err(error)));
        }
        frame.map_err(Http3ClientError::from)
    }

    fn is_end_stream(&self) -> bool {
        self.has_no_content || self.exchange.stream.lock().is_recv_finished()
    }

    fn size_hint(&self) -> SizeHint {
        let left = self.exchange.stream.lock().content_left();
        left.map_or_else(SizeHint::default, SizeHint::with_exact)
    }
}

/// Drives a client connection. It ends when the connection does.
#[must_use = "the connection does nothing unless this is polled"]
pub struct Http3ClientDriver<C, B, S = std::future::Pending<()>> {
    conn: C,
    controls: ControlStreams,
    are_controls_open: bool,
    shared: Arc<Shared>,
    new_uploads: mpsc::UnboundedReceiver<Upload<B>>,
    uploads: FuturesUnordered<LimitedUpload<B, S>>,
    begin_upload_limit: fn() -> S,
    /// Closes the connection as soon as no request is open.
    close_when_idle: Option<Pin<Box<dyn Future<Output = ()> + Send>>>,
    is_closing_when_idle: bool,
    end_notice: EndNotice,
}

/// Starts HTTP/3 on a QUIC connection whose handshake is complete.
pub fn client<C, B>(
    conn: C,
    opener: impl OpenRequests + 'static,
    options: Http3ClientOptions,
) -> (Http3Client<B>, Http3ClientDriver<C, B>)
where
    C: Connection,
{
    let mut controls = ControlStreams::new(Role::Client, options.local_settings);
    let conn_state = ConnResetState {
        local_resets: None,
        unanswered_resets: None,
        close_code: None,
    };
    let conn_state = Arc::new(Mutex::new(conn_state));
    let shared = Arc::new(Shared {
        codecs: Arc::clone(controls.shared()),
        sessions: controls.allow_sessions(&conn, &conn_state),
        conn_state,
        opener: Box::new(opener),
        spare: Mutex::new(None),
        peer: watch::Sender::default(),
        clients: AtomicUsize::new(1),
        exchanges: AtomicUsize::new(0),
        was_used: AtomicBool::new(false),
    });
    let (uploads, new_uploads) = mpsc::unbounded_channel();
    (
        Http3Client {
            shared: Arc::clone(&shared),
            uploads,
        },
        Http3ClientDriver {
            conn,
            controls,
            are_controls_open: false,
            end_notice: EndNotice(Arc::clone(&shared)),
            shared,
            new_uploads,
            uploads: FuturesUnordered::new(),
            begin_upload_limit: std::future::pending,
            close_when_idle: None,
            is_closing_when_idle: false,
        },
    )
}

impl<C, B, S> Http3ClientDriver<C, B, S> {
    /// Limits how long a request body can go on after the end of the response.
    ///
    /// A server can answer before it has read the request (RFC 9114 Section 4.1). If
    /// it then neither reads the rest nor refuses it, nothing else ends the upload.
    /// It is reset once the future that `begin_limit` returns at the end of the
    /// response is ready.
    pub fn limit_late_uploads<T>(self, begin_limit: fn() -> T) -> Http3ClientDriver<C, B, T> {
        Http3ClientDriver {
            conn: self.conn,
            controls: self.controls,
            are_controls_open: self.are_controls_open,
            shared: self.shared,
            new_uploads: self.new_uploads,
            uploads: FuturesUnordered::new(),
            begin_upload_limit: begin_limit,
            close_when_idle: self.close_when_idle,
            is_closing_when_idle: self.is_closing_when_idle,
            end_notice: self.end_notice,
        }
    }

    /// After `signal`, closes the connection as soon as it has served a request and
    /// no other one is open, even if there still are [`Http3Client`]s. A request body
    /// that goes on after the end of the response breaks off.
    pub fn close_when_idle_after(
        mut self,
        signal: impl Future<Output = ()> + Send + 'static,
    ) -> Self {
        self.close_when_idle = Some(Box::pin(signal));
        self
    }
}

impl<C, B, S> Http3ClientDriver<C, B, S>
where
    C: Connection,
{
    /// Lets the requests wake this task when they queue QPACK instructions, record
    /// an error or end.
    fn register_waker(&self, cx: &Context<'_>) {
        let mut waiter = self.shared.codecs.driver_waiter.lock();
        if waiter.as_ref().is_none_or(|w| !w.will_wake(cx.waker())) {
            *waiter = Some(cx.waker().clone());
        }
    }

    /// Writes and reads the control streams. Is ready when the connection has
    /// ended, or has to.
    fn poll_controls(&mut self, cx: &mut Context<'_>) -> Poll<Ending> {
        if !self.are_controls_open {
            match self.controls.poll_init(&mut self.conn, cx) {
                Poll::Ready(Ok(())) => self.are_controls_open = true,
                Poll::Ready(Err(error)) => return Poll::Ready(error.into()),
                // Requests need not wait for this.
                Poll::Pending => {}
            }
        }
        self.controls
            .queue_encoder_streams_from_shared(&self.shared.codecs);
        self.controls.queue_decoder_stream_from_shared();
        if let Poll::Ready(Err(error)) = self.controls.poll_flush(cx) {
            return Poll::Ready(error.into());
        }
        loop {
            match ready!(self.controls.poll_read(&mut self.conn, cx)) {
                Ok(Some(ControlEvent::Settings(settings))) => {
                    self.shared.peer.send_modify(|peer| {
                        peer.extended_connect = Some(settings.enable_connect_protocol());
                    });
                }
                Ok(Some(ControlEvent::Goaway { id })) => {
                    self.shared.peer.send_modify(|peer| peer.goaway = Some(id));
                }
                // Only a server gets these two events.
                Ok(
                    Some(ControlEvent::MaxPushId { .. } | ControlEvent::PriorityUpdate { .. })
                    | None,
                ) => {}
                Err(error) => return Poll::Ready(error.into()),
            }
        }
    }

    /// Whether nobody needs the connection any more.
    fn is_unused(&mut self, cx: &mut Context<'_>) -> bool {
        if let Some(signal) = &mut self.close_when_idle
            && signal.as_mut().poll(cx).is_ready()
        {
            self.close_when_idle = None;
            self.is_closing_when_idle = true;
        }
        let shared = &self.shared;
        // In this order, as only a client begins an exchange.
        let has_clients = shared.clients.load(Ordering::Acquire) > 0;
        let is_wanted =
            has_clients && !(self.is_closing_when_idle && shared.was_used.load(Ordering::Acquire));
        let has_uploads = !self.is_closing_when_idle && !self.uploads.is_empty();
        !is_wanted && !has_uploads && shared.exchanges.load(Ordering::Acquire) == 0
    }
}

/// Why a connection ends.
enum Ending {
    /// The connection is gone, or the server closed it without an error.
    Gone(Result<(), TransportError>),
    /// The server did not keep to the protocol.
    Violation { code: u64, detail: Option<String> },
}

impl From<super::control::ControlError> for Ending {
    fn from(error: super::control::ControlError) -> Self {
        use super::control::ControlError;
        if error.is_orderly_close() {
            return Self::Gone(Ok(()));
        }
        match error {
            ControlError::Transport(error) => Self::Gone(Err(error)),
            ControlError::ClosedCriticalStream
            | ControlError::MissingSettings
            | ControlError::StreamCreation
            | ControlError::FrameUnexpected
            | ControlError::Frame
            | ControlError::Settings
            | ControlError::ExcessiveLoad
            | ControlError::Id
            | ControlError::Qpack(_) => Self::Violation {
                code: error.h3_code(),
                detail: Some(error.to_string()),
            },
        }
    }
}

impl<C, B, S> Http3ClientDriver<C, B, S>
where
    C: Connection,
    B: Body<Data = Bytes, Error: Into<Box<dyn Error + Send + Sync>>> + Unpin,
    S: Future<Output = ()>,
{
    fn poll_ending(&mut self, cx: &mut Context<'_>) -> Poll<Ending> {
        self.register_waker(cx);
        let close_code = self.shared.conn_state.lock().close_code.take();
        if let Some(code) = close_code {
            return Poll::Ready(Ending::Violation { code, detail: None });
        }
        if let Poll::Ready(ending) = self.poll_controls(cx) {
            return Poll::Ready(ending);
        }
        while let Poll::Ready(accepted) = self.conn.poll_accept(cx) {
            match (accepted, &self.shared.sessions) {
                (Ok(stream), Some(sessions)) => sessions.add_bidi(stream, BytesMut::new(), true),
                // RFC 9114 Section 6.1: a server opens no such stream.
                (Ok(_), None) => {
                    return Poll::Ready(Ending::Violation {
                        code: H3Error::StreamCreation.code(),
                        detail: None,
                    });
                }
                (Err(error), _) if error.is_orderly_close() => {
                    return Poll::Ready(Ending::Gone(Ok(())));
                }
                (Err(error), _) => return Poll::Ready(Ending::Gone(Err(error))),
            }
        }
        while let Poll::Ready(Some(upload)) = self.new_uploads.poll_recv(cx) {
            self.uploads
                .push(LimitedUpload::new(upload, self.begin_upload_limit));
        }
        while self.uploads.poll_next_unpin(cx) == Poll::Ready(Some(())) {}
        if self.is_unused(cx) {
            // Nobody is told before the close, so that no request comes too late.
            self.shared.peer.send_modify(|peer| peer.has_ended = true);
            let _closed = self.conn.poll_shutdown(cx, H3_NO_ERROR);
            return Poll::Ready(Ending::Gone(Ok(())));
        }
        Poll::Pending
    }
}

impl<C, B, S> Future for Http3ClientDriver<C, B, S>
where
    C: Connection + Unpin,
    B: Body<Data = Bytes, Error: Into<Box<dyn Error + Send + Sync>>> + Unpin,
    S: Future<Output = ()>,
{
    type Output = Result<(), std::io::Error>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let ending = ready!(this.poll_ending(cx));
        this.shared.peer.send_modify(|peer| peer.has_ended = true);
        Poll::Ready(match ending {
            Ending::Gone(result) => result.map_err(std::io::Error::from),
            Ending::Violation { code, detail } => {
                let _closed = this.conn.poll_shutdown(cx, code);
                Err(h3_connection_error(code, detail.as_deref()))
            }
        })
    }
}

/// Tells the requests of the end of the driver, without which none can end well.
struct EndNotice(Arc<Shared>);

impl Drop for EndNotice {
    fn drop(&mut self) {
        self.0.peer.send_modify(|peer| peer.has_ended = true);
    }
}
