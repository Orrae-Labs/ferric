//! Native HTTP/3 server and client (RFC 9114) over the [`transport`] abstraction.
//! The [`client`] module has the client; the rest of this page is about the
//! server.
//!
//! A single connection task owns the control plane ([`control`]) and
//! accept loops; each accepted request stream is handed to its own task,
//! sharing the connection's QPACK codecs ([`stream::SharedCodecs`]) with the driver. Requests and
//! responses are streamed with trailers; `100 Continue` and `103 Early
//! Hints` interim responses are supported, as are `Date` header caching
//! and graceful shutdown via a [`CancellationToken`].

mod client;
mod control;
mod date;
mod error;
mod frame;
mod options;
mod priorities;
pub mod qpack;
#[cfg(feature = "h3-quinn")]
pub mod quinn;
mod settings;
mod stream;
pub mod transport;
mod upgrade;
mod webtransport;

pub use client::{
    Http3Client, Http3ClientDriver, Http3ClientError, Http3ClientOptions, Http3Readiness,
    Http3ResponseBody, client,
};
pub use error::{H3Error, TransportError};
pub use frame::{
    Frame, FrameDecoder, FrameError, MAX_FRAME_PAYLOAD, MAX_SETTINGS_ENTRIES, MAX_SETTINGS_PAYLOAD,
    Settings,
};
pub use options::*;
pub use webtransport::{
    WEBTRANSPORT_PROTOCOL, WebTransport, WebTransportOffer, WebTransportStream,
    WebTransportStreamKind, is_webtransport,
};

use std::{
    cell::RefCell,
    ops::ControlFlow,
    pin::Pin,
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    time::Instant,
};

use bytes::Bytes;
use futures_util::stream::FuturesUnordered;
use futures_util::{Future, StreamExt, ready};
use http::{Request, Response, StatusCode};
use http_body::{Body, Frame as BodyFrame};
use http_body_util::BodyExt;
use tokio_util::sync::{CancellationToken, WaitForCancellationFutureOwned};

use crate::{
    HttpProtocol, Incoming, Protocol, StreamErrorCallback, Upgrade, Upgraded,
    budget::RateBudget,
    content::{complete_content_length, is_without_content},
    early_hints::{EarlyHints, Interim, InterimReceiver, RequestLink},
    h3::{
        control::{ControlEvent, ControlStreams},
        date::DateCache,
        priorities::{Priorities, RequestPriority},
        stream::{RequestStream, SharedCodecs, StreamError},
        webtransport::{Refusal, Sessions, StartedStream, Version},
    },
};

/// Application error codes from RFC 9114 Section 8.1 used by the driver.
const H3_NO_ERROR: u64 = 0x0100;
const H3_REQUEST_REJECTED: u64 = 0x010b;

/// Which end of a connection this is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Role {
    Server,
    Client,
}

/// Whether `id` is that of a bidirectional stream that the client opens (RFC
/// 9000 Section 2.1), as every request stream is.
const fn is_request_stream(id: u64) -> bool {
    id.is_multiple_of(4)
}

/// What the requests of a connection tell its driver, as they cannot close the
/// connection themselves. It limits what a hostile peer can make this endpoint
/// do for nothing (RFC 9114 Section 10.5); `None` disables a limit.
struct ConnResetState {
    /// Streams that we reset because of what the peer did.
    local_resets: Option<RateBudget>,
    /// Streams that ended before their response started.
    unanswered_resets: Option<RateBudget>,
    /// Application error code the connection must close with; the driver
    /// drains it on its next turn.
    close_code: Option<u64>,
}

impl ConnResetState {
    fn new(options: &Http3Options) -> Self {
        let now = Instant::now();
        let budget = |burst| RateBudget::for_resets(burst, now);
        Self {
            local_resets: options.max_local_error_reset_streams.map(budget),
            unanswered_resets: options.max_pending_accept_reset_streams.map(budget),
            close_code: None,
        }
    }

    /// Counts a stream that we reset because of what the peer did.
    fn count_local_reset(&mut self) {
        Self::count(&mut self.local_resets, &mut self.close_code);
    }

    /// Counts a stream that ended before its response started, whose handler
    /// may have run for nothing. Later cancellations are ordinary. The end of a
    /// request can show in its body and in its response, and counts once.
    fn count_unanswered_reset(&mut self, stream: &mut RequestStream) {
        if stream.take_unanswered() {
            Self::count(&mut self.unanswered_resets, &mut self.close_code);
        }
    }

    /// Closes the connection when there were too many.
    fn count(budget: &mut Option<RateBudget>, close_code: &mut Option<u64>) {
        let within = budget
            .as_mut()
            .is_none_or(|budget| budget.take(Instant::now()));
        if !within {
            *close_code = Some(H3Error::ExcessiveLoad.code());
        }
    }
}

/// The shared handle on a request stream: the connection task, the request
/// task, the response body, and a possible upgrade all work through it.
///
/// It is locked for one poll only: a writer that waits for flow control must
/// not keep the body from being read, as the peer may first want to send it.
type SharedRequest = Arc<parking_lot::Mutex<RequestStream>>;

static HTTP3_INVALID_HEADERS: [http::header::HeaderName; 5] = [
    http::header::HeaderName::from_static("keep-alive"),
    http::header::HeaderName::from_static("proxy-connection"),
    http::header::CONNECTION,
    http::header::TRANSFER_ENCODING,
    http::header::UPGRADE,
];

/// The read half of a shared request stream, as a [`Body`].
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct H3Body {
    stream: SharedRequest,
    data_done: bool,
    /// An error was returned, so there is nothing more to read.
    failed: bool,
    send_continue_body: Option<Arc<AtomicBool>>,
    /// The connection's reset accounting, so a failure that only surfaces
    /// while the body is read can still end the stream or the connection.
    conn_state: Arc<parking_lot::Mutex<ConnResetState>>,
}

impl H3Body {
    #[inline]
    const fn new(
        stream: SharedRequest,
        send_continue_body: Option<Arc<AtomicBool>>,
        conn_state: Arc<parking_lot::Mutex<ConnResetState>>,
    ) -> Self {
        Self {
            stream,
            data_done: false,
            failed: false,
            send_continue_body,
            conn_state,
        }
    }
}

impl Body for H3Body {
    type Data = Bytes;
    type Error = std::io::Error;

    #[inline]
    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<BodyFrame<Self::Data>, Self::Error>>> {
        self.get_mut()
            .poll_message_frame(cx)
            .map_err(h3_stream_error_to_io)
    }
}

impl H3Body {
    /// The next part of the content or the trailers. A failure ends the stream or
    /// the connection, as it has to, and is returned once.
    #[inline]
    fn poll_message_frame(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<BodyFrame<Bytes>, StreamError>>> {
        if self.failed {
            return Poll::Ready(None);
        }
        if !self.data_done {
            loop {
                let mut stream = self.stream.lock();
                match stream.poll_recv_data(cx) {
                    Poll::Ready(Ok(Some(data))) => {
                        if data.is_empty() {
                            continue;
                        }
                        return Poll::Ready(Some(Ok(BodyFrame::data(data))));
                    }
                    Poll::Ready(Ok(None)) => {
                        drop(stream);
                        self.data_done = true;
                        break;
                    }
                    Poll::Ready(Err(err)) => {
                        self.failed = true;
                        fail_request_body(&mut stream, cx, &self.conn_state, &err);
                        return Poll::Ready(Some(Err(err)));
                    }
                    Poll::Pending => {
                        if let Some(scb) = self.send_continue_body.as_ref() {
                            scb.store(true, std::sync::atomic::Ordering::Relaxed);
                        }
                        return Poll::Pending;
                    }
                };
            }
        }

        let mut stream = self.stream.lock();
        match stream.poll_recv_trailers(cx) {
            Poll::Ready(Ok(Some(trailers))) => Poll::Ready(Some(Ok(BodyFrame::trailers(trailers)))),
            Poll::Ready(Ok(None)) => Poll::Ready(None),
            Poll::Ready(Err(err)) => {
                self.failed = true;
                fail_request_body(&mut stream, cx, &self.conn_state, &err);
                Poll::Ready(Some(Err(err)))
            }
            Poll::Pending => {
                if let Some(scb) = self.send_continue_body.as_ref() {
                    scb.store(true, std::sync::atomic::Ordering::Relaxed);
                }
                Poll::Pending
            }
        }
    }
}

#[inline]
fn h3_control_error_to_io(error: control::ControlError) -> std::io::Error {
    std::io::Error::other(error)
}

#[inline]
fn h3_transport_error_to_io(error: TransportError) -> std::io::Error {
    std::io::Error::other(error)
}

#[inline]
fn h3_stream_error_to_io(error: stream::StreamError) -> std::io::Error {
    std::io::Error::other(error)
}

/// Ends the stream or the connection for a failure that surfaced while the
/// request body was read. The application sees it only as a body error, which
/// it may ignore.
#[inline]
fn fail_request_body(
    stream: &mut RequestStream,
    cx: &mut Context<'_>,
    conn_state: &parking_lot::Mutex<ConnResetState>,
    error: &StreamError,
) {
    let mut state = conn_state.lock();
    if let Some(code) = stream.fail_recv(cx, error) {
        state.close_code = Some(code);
    } else if error.is_malformed_message() {
        state.count_local_reset();
        state.count_unanswered_reset(stream);
    } else if error.is_stream_scoped() {
        state.count_unanswered_reset(stream);
    }
    if state.close_code.is_some() {
        // The handler may go on for long.
        stream.wake_driver();
    }
}

/// Human-readable name for an HTTP/3 application error code, if known.
#[inline]
fn h3_code_name(code: u64) -> String {
    match code {
        // QPACK errors live in a separate family (RFC 9204 Section 6).
        0x0200 => "QpackDecompressionFailed".to_string(),
        0x0201 => "QpackEncoderStream".to_string(),
        0x0202 => "QpackDecoderStream".to_string(),
        _ => H3Error::from_code(code)
            .map_or_else(|| "Unknown".to_string(), |known| format!("{known:?}")),
    }
}

/// Builds a clear connection-level [`std::io::Error`] for an HTTP/3
/// connection torn down with the given application error code.
#[inline]
fn h3_connection_error(code: u64, detail: Option<&str>) -> std::io::Error {
    let name = h3_code_name(code);
    let mut message = format!("HTTP/3 connection error: {name} ({code:#x})");
    if let Some(detail) = detail {
        message.push_str(": ");
        message.push_str(detail);
    }
    std::io::Error::other(message)
}

/// Builds a stream-level [`std::io::Error`] for an HTTP/3 stream failure.
#[inline]
fn h3_stream_error(stream_id: u64, error: &impl std::fmt::Display) -> std::io::Error {
    std::io::Error::other(format!("HTTP/3 stream {stream_id} error: {error}"))
}

#[inline]
fn remove_invalid_http3_headers(headers: &mut http::HeaderMap) {
    for header in &HTTP3_INVALID_HEADERS {
        headers.remove(header);
    }
    if headers
        .get(http::header::TE)
        .is_some_and(|v| v != "trailers")
    {
        headers.remove(http::header::TE);
    }
}

/// Writes an interim (1xx) response HEADERS frame.
#[inline]
async fn send_interim_response(
    stream: &SharedRequest,
    status: StatusCode,
) -> Result<(), std::io::Error> {
    std::future::poll_fn(|cx| {
        stream
            .lock()
            .poll_send_response(cx, status, &http::HeaderMap::new())
    })
    .await
    .map_err(h3_stream_error_to_io)
}

/// Writes the response HEADERS frame for `status`/`headers`. This does not wait
/// for the peer's SETTINGS (RFC 9114 Section 7.2.4.2).
#[inline]
async fn send_response(
    stream: &SharedRequest,
    status: StatusCode,
    headers: &http::HeaderMap,
) -> Result<(), std::io::Error> {
    std::future::poll_fn(|cx| stream.lock().poll_send_response(cx, status, headers))
        .await
        .map_err(h3_stream_error_to_io)
}

/// Writes one response DATA frame.
#[inline]
async fn send_data(stream: &SharedRequest, data: Bytes) -> Result<(), std::io::Error> {
    std::future::poll_fn(|cx| stream.lock().poll_send_data(cx, data.clone()))
        .await
        .map_err(h3_stream_error_to_io)
}

/// Writes the response trailers HEADERS frame.
#[inline]
async fn send_trailers(
    stream: &SharedRequest,
    trailers: &http::HeaderMap,
) -> Result<(), std::io::Error> {
    std::future::poll_fn(|cx| stream.lock().poll_send_trailers(cx, trailers))
        .await
        .map_err(h3_stream_error_to_io)
}

/// Watches for the end of a request that comes from the client: it no longer
/// wants the response (`STOP_SENDING`), or the connection is gone.
struct Cancellation<'a> {
    stream: &'a SharedRequest,
    /// The transport has nothing to report.
    done: bool,
}

impl<'a> Cancellation<'a> {
    #[inline]
    const fn new(stream: &'a SharedRequest) -> Self {
        Self {
            stream,
            done: false,
        }
    }

    #[inline]
    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<StreamError> {
        if self.done {
            return Poll::Pending;
        }
        let stopped = self.stream.lock().poll_stopped(cx);
        match ready!(stopped) {
            Ok(()) => {
                self.done = true;
                Poll::Pending
            }
            Err(error) => Poll::Ready(error),
        }
    }

    /// Waits until the client has all of a stream that was finished, or does
    /// not want the rest.
    async fn wait_until_received(&mut self) {
        std::future::poll_fn(|cx| {
            if self.poll(cx).is_pending() && !self.done {
                return Poll::Pending;
            }
            Poll::Ready(())
        })
        .await;
    }
}

/// Resets a response that will not be complete, so that the client sees that it
/// was cut short: dropping the stream finishes it, as if it were whole.
async fn reset(stream: &SharedRequest, error: H3Error) {
    // Fails if the connection is gone.
    let _already_ended =
        std::future::poll_fn(|cx| stream.lock().poll_reset(cx, error.code())).await;
}

/// Limits how long a response waits for the client, which has to take something
/// of it from time to time.
struct WriteLimit {
    timeout: Option<std::time::Duration>,
    /// How much was sent at the last progress, and when that was.
    progress: (u64, Instant),
    /// Runs while a write waits.
    timer: Option<zincio::time::Sleep>,
}

impl WriteLimit {
    fn new(timeout: Option<std::time::Duration>) -> Self {
        Self {
            timeout,
            progress: (0, Instant::now()),
            timer: None,
        }
    }

    /// Is ready once the write that waits has made no progress for too long.
    /// `waiting_write` is what [`RequestStream::waiting_write`] returns.
    fn poll(&mut self, cx: &mut Context<'_>, waiting_write: Option<u64>) -> Poll<()> {
        let (Some(timeout), Some(sent)) = (self.timeout, waiting_write) else {
            self.timer = None;
            return Poll::Pending;
        };
        if self.timer.is_none() || sent != self.progress.0 {
            self.progress = (sent, Instant::now());
        }
        let timer = self
            .timer
            .get_or_insert_with(|| zincio::time::sleep(timeout));
        // The timer is only moved when it fires, not on each progress.
        while Pin::new(&mut *timer).poll(cx).is_ready() {
            if self.progress.1.elapsed() >= timeout {
                return Poll::Ready(());
            }
            timer.reset(self.progress.1 + timeout);
        }
        Poll::Pending
    }
}

/// Why a request ended before its response was complete.
enum Interruption {
    /// The client cancelled it, or is gone.
    Cancelled(StreamError),
    /// The client took nothing of the response for too long.
    Stalled,
}

impl std::fmt::Display for Interruption {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Cancelled(error) => error.fmt(f),
            Self::Stalled => f.write_str("the client does not accept the response"),
        }
    }
}

/// How serving a request ended.
enum Served {
    /// The whole response was written.
    Finished,
    /// The stream was reset, and the failure reported.
    Aborted,
    /// The application takes the stream over.
    Tunnel(upgrade::Tunnel),
}

/// Finishes the response (`FIN`).
#[inline]
async fn send_finish(stream: &SharedRequest) -> Result<(), std::io::Error> {
    std::future::poll_fn(|cx| stream.lock().poll_finish(cx))
        .await
        .map_err(h3_stream_error_to_io)
}

/// What the requests of a connection have in common.
struct RequestContext<F> {
    request_fn: F,
    date_cache: DateCache,
    /// Request tasks record connection-scoped errors and resets here, as only
    /// the driver can close the connection.
    conn_state: Arc<parking_lot::Mutex<ConnResetState>>,
    stream_error_callback: Option<StreamErrorCallback>,
    send_continue_response: bool,
    send_date_header: bool,
    header_read_timeout: Option<std::time::Duration>,
    write_timeout: Option<std::time::Duration>,
    /// The WebTransport sessions, if they are allowed.
    sessions: Option<Arc<Sessions>>,
    priorities: Rc<RefCell<Priorities>>,
}

/// One accepted request stream, driven to its end by its own task.
struct Exchange<F> {
    stream: SharedRequest,
    stream_id: u64,
    priority: RequestPriority,
    context: Rc<RequestContext<F>>,
}

/// Why a response cannot be completed.
enum ResponseError {
    Write(std::io::Error),
    Handler(String),
    Body(String),
}

impl std::fmt::Display for ResponseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Write(error) => error.fmt(f),
            Self::Handler(error) => write!(f, "request handler error: {error}"),
            Self::Body(error) => write!(f, "response body error: {error}"),
        }
    }
}

/// The `100 Continue` response that a request may wait for.
struct ContinueResponse {
    /// Set once the handler reads the body. `None` when the request does not
    /// expect the response, or it is switched off.
    wanted: Option<Arc<AtomicBool>>,
    sent: bool,
}

impl ContinueResponse {
    /// Whether the request expects it and has not got it.
    const fn is_outstanding(&self) -> bool {
        self.wanted.is_some() && !self.sent
    }

    /// Whether the handler waits for the body, which the client holds back.
    fn is_due(&self) -> bool {
        !self.sent
            && self
                .wanted
                .as_ref()
                .is_some_and(|wanted| wanted.load(Ordering::Relaxed))
    }
}

/// The offer to take the stream of a CONNECT request over as a tunnel.
struct TunnelOffer {
    sender: oneshot::Sender<Upgraded>,
    /// Set by the application when it takes the offer.
    link: Arc<RequestLink>,
    /// How the stream is reset if the tunnel breaks off.
    abort_error: H3Error,
}

/// What happens while the request handler runs.
enum HandlerEvent<R> {
    Finished(R),
    Interim(Interim),
    /// The `100 Continue` response is due.
    ContinueWanted,
}

impl<F> Exchange<F> {
    fn new(
        stream: Box<dyn transport::BidiStream>,
        shared: Arc<SharedCodecs>,
        enable_connect: bool,
        priority: RequestPriority,
        context: Rc<RequestContext<F>>,
    ) -> Self {
        let stream_id = stream.id();
        let stream = RequestStream::new(stream, shared, enable_connect);
        let stream = Arc::new(parking_lot::Mutex::new(stream));
        priority.attach(&stream);
        Self {
            stream,
            stream_id,
            priority,
            context,
        }
    }

    /// Tells the application about a failure of the stream.
    #[inline]
    fn report(&self, error: impl std::fmt::Display) {
        if let Some(callback) = &self.context.stream_error_callback {
            callback(h3_stream_error(self.stream_id, &error));
        }
    }

    /// Reads the request. `None` when there is nothing to respond to: the
    /// stream ended without one, or the failure has been dealt with.
    #[expect(
        clippy::future_not_send,
        reason = "a connection stays on the thread that accepted it, so its stream and handler need not be `Send`"
    )]
    async fn read_request(&self, cancellation: &mut Cancellation<'_>) -> Option<Request<()>> {
        let poll_headers = std::future::poll_fn(|cx| {
            // A section that waits for the QPACK encoder stream does not read
            // the request stream, so only this notices its end.
            let headers = self.stream.lock().poll_headers(cx);
            if headers.is_pending() {
                return cancellation.poll(cx).map(Err);
            }
            headers
        });
        let headers = if let Some(timeout) = self.context.header_read_timeout {
            let Ok(headers) = zincio::time::timeout(timeout, poll_headers).await else {
                self.report("stream header read timeout");
                // The client can send it again (RFC 9114 Section 4.1.1).
                self.reject(H3_REQUEST_REJECTED).await;
                return None;
            };
            headers
        } else {
            poll_headers.await
        };
        match headers {
            Ok(Some(request)) => Some(request),
            Ok(None) => {
                // RFC 9114 Section 4.1: there is no request to respond to.
                reset(&self.stream, H3Error::RequestIncomplete).await;
                None
            }
            Err(error) => {
                self.end_unread_request(&error).await;
                None
            }
        }
    }

    /// Begins the session that the request asks for, which goes into its extensions. Breaks
    /// off if the request was rejected.
    #[expect(
        clippy::future_not_send,
        reason = "a connection stays on the thread that accepted it, so its stream and handler need not be `Send`"
    )]
    async fn begin_session(
        &self,
        request: &mut Request<()>,
        priority: i32,
        cancellation: &mut Cancellation<'_>,
    ) -> ControlFlow<(), Option<Version>> {
        let Some(sessions) = &self.context.sessions else {
            return ControlFlow::Continue(None);
        };
        let protocol = request.extensions().get::<Protocol>();
        let version = protocol.and_then(|protocol| Version::from_protocol(protocol.as_str()));
        let Some(version) = version else {
            return ControlFlow::Continue(None);
        };
        // The request can overtake the settings of the client.
        let mut settings = std::pin::pin!(sessions.wait_for_settings());
        let settings = std::future::poll_fn(|cx| {
            if cancellation.poll(cx).is_ready() {
                return Poll::Ready(());
            }
            settings.as_mut().poll(cx)
        });
        if let Some(timeout) = self.context.header_read_timeout {
            let _too_late = zincio::time::timeout(timeout, settings).await;
        } else {
            settings.await;
        }
        match sessions.begin(self.stream_id, version, priority) {
            Ok(session) => {
                request
                    .extensions_mut()
                    .insert(WebTransportOffer::new(session));
                ControlFlow::Continue(Some(version))
            }
            Err(refusal) => {
                self.report(refusal);
                let code = match refusal {
                    Refusal::Busy => H3_REQUEST_REJECTED,
                    Refusal::Unsupported => H3Error::Message.code(),
                };
                self.reject(code).await;
                ControlFlow::Break(())
            }
        }
    }

    /// Ends both directions of the stream because of what the client did.
    #[expect(
        clippy::future_not_send,
        reason = "a connection stays on the thread that accepted it, so its stream and handler need not be `Send`"
    )]
    async fn reject(&self, code: u64) {
        let stream = &self.stream;
        let _already_ended = std::future::poll_fn(|cx| stream.lock().poll_reset(cx, code)).await;
        let _already_ended =
            std::future::poll_fn(|cx| stream.lock().poll_stop_sending(cx, code)).await;
        self.context.conn_state.lock().count_local_reset();
    }

    /// Ends the stream or the connection for a request that cannot be read.
    #[expect(
        clippy::future_not_send,
        reason = "a connection stays on the thread that accepted it, so its stream and handler need not be `Send`"
    )]
    async fn end_unread_request(&self, error: &StreamError) {
        let conn_state = &self.context.conn_state;
        if error.is_stream_scoped() {
            // The peer terminated the stream, which never reached the handler.
            self.report(error);
            {
                let mut stream = self.stream.lock();
                conn_state.lock().count_unanswered_reset(&mut stream);
            }
            let stopped = matches!(
                error,
                StreamError::Transport(TransportError::Stopped { .. })
            );
            let code = if stopped {
                H3Error::RequestCancelled
            } else {
                H3Error::RequestIncomplete
            };
            reset(&self.stream, code).await;
        } else if matches!(error, StreamError::FieldsTooLarge) {
            // The request can be answered without its headers (RFC 9114
            // Section 4.2.2). The drop of the stream tells the client that
            // the rest is not read.
            self.report(error);
            std::future::poll_fn(|cx| {
                self.stream
                    .lock()
                    .refuse(cx, StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
                Poll::Ready(())
            })
            .await;
            conn_state.lock().count_local_reset();
        } else if matches!(error, StreamError::Message) {
            // Only the stream is aborted (RFC 9114 Section 4.1.2), bounded by
            // the local-reset budget.
            self.report(error);
            self.reject(error.h3_code()).await;
        } else if !error.is_orderly_close() {
            // A connection-scoped protocol violation: a malformed frame, an
            // invalid frame sequence, or a QPACK error.
            conn_state.lock().close_code = Some(error.h3_code());
        }
    }

    /// Gives the request its body and the extensions for early hints and, for
    /// a CONNECT request, for the tunnel.
    fn prepare(
        &self,
        request: Request<()>,
    ) -> (
        Request<Incoming>,
        ContinueResponse,
        InterimReceiver,
        Option<TunnelOffer>,
    ) {
        let expects_continue = self.context.send_continue_response
            && crate::field::expects_continue(request.headers());
        let continue_response = ContinueResponse {
            wanted: expects_continue.then(|| Arc::new(AtomicBool::new(false))),
            sent: false,
        };

        let is_connect = request.method() == http::Method::CONNECT;
        let mut request = request.map(|()| {
            if is_connect {
                return Incoming::Empty;
            }
            Incoming::Boxed(Box::pin(H3Body::new(
                self.stream.clone(),
                continue_response.wanted.clone(),
                self.context.conn_state.clone(),
            )))
        });

        let link = Arc::new(RequestLink::default());
        let interim = link.receiver();
        request.extensions_mut().insert(EarlyHints(link.clone()));

        // RFC 9220 Section 3 for an extended CONNECT, RFC 9114 Section 4.4 for others.
        let abort_error = if request.extensions().get::<Protocol>().is_some() {
            H3Error::RequestCancelled
        } else {
            H3Error::Connect
        };
        let tunnel_offer = is_connect.then(|| {
            let (sender, receiver) = oneshot::async_channel();
            let upgrade = Upgrade::new(receiver, link.clone());
            request.extensions_mut().insert(upgrade);
            TunnelOffer {
                sender,
                link,
                abort_error,
            }
        });
        (request, continue_response, interim, tunnel_offer)
    }

    /// Completes the head of the response with the headers that this endpoint
    /// is responsible for.
    fn complete_head<B: Body>(&self, response: &mut Response<B>, is_connect: bool) {
        let headers = response.headers_mut();
        if self.context.send_date_header
            && let Some(http_date) = self.context.date_cache.get_date_header_value()
        {
            headers.entry(http::header::DATE).or_insert(http_date);
        }
        remove_invalid_http3_headers(headers);
        complete_content_length(response, is_connect);
    }

    /// Writes the content of the response, and its trailers.
    #[expect(
        clippy::future_not_send,
        reason = "a connection stays on the thread that accepted it, so its stream and handler need not be `Send`"
    )]
    async fn send_body<B>(&self, mut body: B) -> Result<(), ResponseError>
    where
        B: Body<Data = Bytes, Error: std::error::Error> + Unpin,
    {
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|error| ResponseError::Body(error.to_string()))?;
            match frame.into_data() {
                // An empty DATA frame would only waste bandwidth.
                Ok(data) if data.is_empty() => {}
                Ok(data) => send_data(&self.stream, data)
                    .await
                    .map_err(ResponseError::Write)?,
                Err(frame) => {
                    if let Ok(mut trailers) = frame.into_trailers() {
                        remove_invalid_http3_headers(&mut trailers);
                        return send_trailers(&self.stream, &trailers)
                            .await
                            .map_err(ResponseError::Write);
                    }
                }
            }
        }
        Ok(())
    }
}

#[expect(
    clippy::future_not_send,
    reason = "a connection stays on the thread that accepted it, so its stream and handler need not be `Send`"
)]
impl<F, Fut, ResB, ResBE, ResE> Exchange<F>
where
    F: Fn(Request<Incoming>) -> Fut,
    Fut: std::future::Future<Output = Result<Response<ResB>, ResE>>,
    ResB: Body<Data = Bytes, Error = ResBE> + Unpin,
    ResE: std::error::Error,
    ResBE: std::error::Error,
{
    /// Drives the stream to its end.
    async fn run(self) {
        let mut cancellation = Cancellation::new(&self.stream);
        let Some(mut request) = self.read_request(&mut cancellation).await else {
            return;
        };
        let priority = self.priority.begin(request.headers());
        let session = self
            .begin_session(&mut request, priority, &mut cancellation)
            .await;
        let ControlFlow::Continue(session) = session else {
            return;
        };

        let mut write_limit = WriteLimit::new(self.context.write_timeout);
        let served = {
            let mut serving = std::pin::pin!(self.serve(request, session));
            std::future::poll_fn(|cx| {
                // The cancellation goes first, so that the handler does not make an
                // answer of the end of the request body that comes with it.
                if let Poll::Ready(error) = cancellation.poll(cx) {
                    return Poll::Ready(Err(Interruption::Cancelled(error)));
                }
                if let Poll::Ready(served) = serving.as_mut().poll(cx) {
                    return Poll::Ready(Ok(served));
                }
                let waiting_write = self.stream.lock().waiting_write();
                write_limit
                    .poll(cx, waiting_write)
                    .map(|()| Err(Interruption::Stalled))
            })
            .await
            // Here the request handler and the response body are dropped.
        };
        match served {
            Ok(Served::Finished) => {
                cancellation.wait_until_received().await;
            }
            Ok(Served::Aborted) => {}
            Ok(Served::Tunnel(tunnel)) => {
                match tunnel.run(&self.stream, self.context.write_timeout).await {
                    Ok(()) => {}
                    // The application learns of it from its side of the tunnel.
                    Err(Interruption::Cancelled(error))
                        if error.is_orderly_close() || error.is_stream_scoped() => {}
                    Err(error) => self.report(&error),
                }
            }
            Err(Interruption::Cancelled(error)) if error.is_orderly_close() => {}
            Err(error) => {
                self.report(&error);
                if matches!(error, Interruption::Cancelled(_)) {
                    let mut stream = self.stream.lock();
                    self.context
                        .conn_state
                        .lock()
                        .count_unanswered_reset(&mut stream);
                }
                // The client does not want or take it (RFC 9114 Section 4.1.1).
                reset(&self.stream, H3Error::RequestCancelled).await;
            }
        }
    }

    /// Runs the request handler and writes its response. Dropping the future
    /// cancels both.
    async fn serve(&self, request: Request<()>, session: Option<Version>) -> Served {
        match self.respond(request, session).await {
            Ok(Some(tunnel)) => return Served::Tunnel(tunnel),
            Ok(None) => {}
            Err(error) => {
                self.report(&error);
                reset(&self.stream, H3Error::Internal).await;
                return Served::Aborted;
            }
        }
        if let Err(error) = send_finish(&self.stream).await {
            self.report(&error);
            return Served::Aborted;
        }
        Served::Finished
    }

    /// Writes the response without its end, or returns the tunnel that takes
    /// the place of its content.
    async fn respond(
        &self,
        request: Request<()>,
        session: Option<Version>,
    ) -> Result<Option<upgrade::Tunnel>, ResponseError> {
        let is_head = request.method() == http::Method::HEAD;
        let (request, mut continue_response, mut interim, tunnel_offer) = self.prepare(request);
        let mut response = self
            .run_handler(request, &mut interim, &mut continue_response)
            .await?;
        self.complete_head(&mut response, tunnel_offer.is_some());

        let status = response.status();
        if continue_response.is_outstanding()
            && !status.is_client_error()
            && !status.is_server_error()
        {
            send_interim_response(&self.stream, StatusCode::CONTINUE)
                .await
                .map_err(ResponseError::Write)?;
        }

        let status = if tunnel_offer.is_some() && status == StatusCode::SWITCHING_PROTOCOLS {
            // HTTP/3 upgrades use 200 OK, not 101 Switching Protocols
            StatusCode::OK
        } else {
            status
        };
        let has_content =
            !is_head && !is_without_content(status) && !response.body().is_end_stream();
        let (mut head, body) = response.into_parts();
        if let Some(version) = session
            && status.is_success()
        {
            version.select(&mut head.headers);
        }
        self.priority.respond(&head.headers);
        send_response(&self.stream, status, &head.headers)
            .await
            .map_err(ResponseError::Write)?;

        // Another part of the server can have replaced the response after the handler has taken the
        // offer, and only a 2xx opens a tunnel (RFC 9110 section 9.3.6).
        if let Some(offer) = tunnel_offer
            && status.is_success()
            && offer.link.upgraded.load(Ordering::Relaxed)
        {
            let (upgraded, tunnel) = self::upgrade::pair(
                self.stream.clone(),
                self.context.conn_state.clone(),
                offer.abort_error,
            );
            let _application_gone = offer.sender.send(upgraded);
            return Ok(Some(tunnel));
        }
        if has_content {
            self.send_body(body).await?;
        }
        Ok(None)
    }

    /// Runs the request handler, and writes the interim responses that it asks
    /// for in the meantime.
    async fn run_handler(
        &self,
        request: Request<Incoming>,
        interim: &mut InterimReceiver,
        continue_response: &mut ContinueResponse,
    ) -> Result<Response<ResB>, ResponseError> {
        let mut handler = std::pin::pin!((self.context.request_fn)(request));
        let result = loop {
            let event = std::future::poll_fn(|cx| {
                if let Poll::Ready(result) = handler.as_mut().poll(cx) {
                    return Poll::Ready(HandlerEvent::Finished(result));
                }
                if let Poll::Ready(interim) = interim.poll_recv(cx) {
                    return Poll::Ready(HandlerEvent::Interim(interim));
                }
                if continue_response.is_due() {
                    return Poll::Ready(HandlerEvent::ContinueWanted);
                }
                Poll::Pending
            })
            .await;
            match event {
                HandlerEvent::Finished(result) => break result,
                HandlerEvent::Interim(interim) => self.send_interim(interim).await,
                HandlerEvent::ContinueWanted => {
                    continue_response.sent = true;
                    send_interim_response(&self.stream, StatusCode::CONTINUE)
                        .await
                        .map_err(ResponseError::Write)?;
                }
            }
        };
        // What came before the final response goes out before it.
        while let Some(interim) = interim.try_recv() {
            self.send_interim(interim).await;
        }
        result.map_err(|error| ResponseError::Handler(error.to_string()))
    }

    /// Writes an interim response that somebody asked for. If this fails, the final
    /// response does so, too.
    async fn send_interim(&self, interim: Interim) {
        let sent = send_response(&self.stream, interim.status, &interim.headers).await;
        interim.finish(sent);
    }
}

/// An HTTP/3 connection handler.
///
/// `Http3` wraps a QUIC connection (`Io`) and drives the HTTP/3 server
/// connection over the native transport stack. It supports:
///
/// - Concurrent request stream handling
/// - Streaming request/response bodies and trailers
/// - Automatic `100 Continue` and `103 Early Hints` interim responses
/// - Per-connection `Date` header caching
/// - Graceful shutdown via a [`CancellationToken`]
///
/// # Construction
///
/// ```rust,ignore
/// let http3 = Http3::new(quic_connection, Http3Options::default());
/// ```
///
/// # Serving requests
///
/// Use the [`HttpProtocol`] trait methods ([`handle`](HttpProtocol::handle) /
/// [`handle_with_error_fn`](HttpProtocol::handle_with_error_fn)) to drive the
/// connection to completion.
pub struct Http3<Io> {
    io_to_handshake: Option<Io>,
    date_header_value_cached: DateCache,
    options: Http3Options,
    cancel_token: Option<CancellationToken>,
    stream_error_callback: Option<StreamErrorCallback>,
}

impl<Io> Http3<Io>
where
    Io: transport::Connection + Unpin + 'static,
{
    /// Creates a new `Http3` connection handler wrapping the given QUIC
    /// connection.
    ///
    /// The `options` value controls HTTP/3 protocol configuration, connection
    /// setup and accept timeouts, and optional behaviour such as automatic
    /// `100 Continue` responses; see [`Http3Options`] for details.
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// let http3 = Http3::new(quic_connection, Http3Options::default());
    /// ```
    #[inline]
    pub fn new(io: Io, options: Http3Options) -> Self {
        Self {
            io_to_handshake: Some(io),
            date_header_value_cached: DateCache::default(),
            options,
            cancel_token: None,
            stream_error_callback: None,
        }
    }

    /// Attaches a [`CancellationToken`] for graceful shutdown.
    ///
    /// When the token is cancelled, the handler sends an HTTP/3 graceful
    /// shutdown signal (GOAWAY), stops accepting new request streams, and
    /// exits cleanly once the in-flight requests have drained.
    #[inline]
    #[must_use]
    pub fn graceful_shutdown_token(mut self, token: CancellationToken) -> Self {
        self.cancel_token = Some(token);
        self
    }

    /// Attaches a stream error callback invoked with a [`std::io::Error`]
    /// whenever an HTTP/3 stream fails (for example a malformed request,
    /// a reset by the peer, or a response write failure).
    ///
    /// Connection-level failures continue to surface as the `Err` return
    /// value of [`HttpProtocol::handle`]; this callback only observes
    /// per-stream failures so they can be logged.
    #[inline]
    #[must_use]
    pub fn stream_error_callback<F>(mut self, callback: F) -> Self
    where
        F: Fn(std::io::Error) + Send + Sync + 'static,
    {
        self.stream_error_callback = Some(std::sync::Arc::new(callback));
        self
    }
}

/// How long the connection stays open after its last response, see
/// [`Driver::poll_drained`].
const DRAIN_GRACE: std::time::Duration = std::time::Duration::from_millis(50);
/// When a shutdown that waits for requests first looks at them again. Each time
/// after that it waits twice as long, as a tunnel can stay open for days.
const FIRST_DRAIN_CHECK: std::time::Duration = std::time::Duration::from_millis(10);
const MAX_DRAIN_CHECK_INTERVAL: std::time::Duration = std::time::Duration::from_secs(1);

/// A protocol error that closes the connection.
struct ConnectionFailure {
    code: u64,
    /// What is known about it besides the code.
    detail: Option<String>,
}

/// Polls the driver from time to time.
struct DrainCheck {
    timer: zincio::time::Sleep,
    interval: std::time::Duration,
}

/// Drives a connection: its control plane, and the streams it accepts.
struct Driver<C, F> {
    /// The receiver of each request task, whose sender goes with the task.
    ongoing: FuturesUnordered<oneshot::AsyncReceiver<()>>,
    /// Bounds how long an idle connection waits for its next request.
    accept_timeout: Option<std::time::Duration>,
    accept_timer: Option<zincio::time::Sleep>,
    cancelled: Option<Pin<Box<WaitForCancellationFutureOwned>>>,
    /// Runs while a shutdown waits for requests.
    drain_check: Option<DrainCheck>,
    /// Runs after the last request of a shutdown.
    drain_grace: Option<zincio::time::Sleep>,
    /// No request is accepted any more.
    shutdown: bool,
    /// The control streams have failed or gone, and are not used any more.
    control_dead: bool,
    /// Closes the connection in place of the graceful shutdown.
    failure: Option<ConnectionFailure>,
    /// What [`HttpProtocol::handle`] returns after the shutdown.
    outcome: Option<Result<(), std::io::Error>>,
    /// The lowest request stream that has not been accepted yet: a GOAWAY
    /// names the first request that is not processed.
    next_request_id: u64,
    enable_connect: bool,
    context: Rc<RequestContext<F>>,
    shared: Arc<SharedCodecs>,
    controls: ControlStreams,
    conn: C,
}

impl<C, F> Driver<C, F>
where
    C: transport::Connection + Unpin,
{
    fn new(
        conn: C,
        options: &Http3Options,
        cancel_token: Option<CancellationToken>,
        mut context: RequestContext<F>,
    ) -> Self {
        let mut controls = ControlStreams::new(Role::Server, options.local_settings.clone());
        context.sessions = controls.allow_sessions(&conn, &context.conn_state);
        Self {
            ongoing: FuturesUnordered::new(),
            accept_timeout: options.accept_timeout,
            accept_timer: None,
            cancelled: cancel_token.map(|token| Box::pin(token.cancelled_owned())),
            drain_check: None,
            drain_grace: None,
            shutdown: false,
            control_dead: false,
            failure: None,
            outcome: None,
            next_request_id: 0,
            enable_connect: options.local_settings.enable_connect_protocol,
            context: Rc::new(context),
            shared: controls.shared().clone(),
            controls,
            conn,
        }
    }

    /// Brings up the control plane (control stream plus QPACK encoder/decoder
    /// streams) and writes the initial SETTINGS.
    fn poll_start(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), control::ControlError>> {
        ready!(self.controls.poll_init(&mut self.conn, cx))?;
        self.controls.poll_flush(cx)
    }

    /// Starts the shutdown, unless there is one already.
    fn shut_down(&mut self, outcome: Result<(), std::io::Error>) {
        if !self.shutdown {
            self.shutdown = true;
            self.outcome = Some(outcome);
        }
    }

    /// Makes the connection close with a protocol error.
    fn fail(&mut self, code: u64, detail: Option<String>) {
        self.failure = Some(ConnectionFailure { code, detail });
        self.shutdown = true;
        self.control_dead = true;
    }

    fn take_outcome(&mut self) -> Result<(), std::io::Error> {
        self.outcome.take().unwrap_or(Ok(()))
    }

    /// Takes over a connection-scoped error that a request task has recorded.
    fn take_recorded_failure(&mut self) {
        let code = self.context.conn_state.lock().close_code.take();
        if let Some(code) = code
            && self.failure.is_none()
        {
            self.fail(code, None);
        }
    }

    /// Whether the connection was idle for too long. A request (or response)
    /// that outlasts the timeout must not start the graceful shutdown, so it
    /// only runs while none is in flight.
    fn accept_timed_out(&mut self, cx: &mut Context<'_>) -> bool {
        if !self.ongoing.is_empty() {
            self.accept_timer = None;
            return false;
        }
        let Some(timeout) = self.accept_timeout else {
            return false;
        };
        let timer = self
            .accept_timer
            .get_or_insert_with(|| zincio::time::sleep(timeout));
        if Pin::new(timer).poll(cx).is_pending() {
            return false;
        }
        self.accept_timer = None;
        true
    }

    /// While a graceful shutdown waits for requests, polls again from time to
    /// time, so that a lost wake-up cannot keep it from its end.
    fn poll_drain_check(&mut self, cx: &mut Context<'_>) {
        if let Some(DrainCheck { timer, interval }) = self.drain_check.as_mut()
            && Pin::new(&mut *timer).poll(cx).is_ready()
        {
            *interval = (*interval * 2).min(MAX_DRAIN_CHECK_INTERVAL);
            timer.reset(Instant::now() + *interval);
            // Registers the wake-up for the new deadline.
            let _pending = Pin::new(timer).poll(cx);
        }
    }

    /// Lets the request tasks wake this one when they queue QPACK
    /// instructions or record an error.
    fn register_waker(&self, cx: &Context<'_>) {
        let mut waiter = self.shared.driver_waiter.lock();
        if waiter.as_ref().is_none_or(|w| !w.will_wake(cx.waker())) {
            *waiter = Some(cx.waker().clone());
        }
    }

    /// Writes the outbound control streams, reads those of the peer and reacts
    /// to its events. Is ready when the peer has closed the connection without
    /// an error.
    ///
    /// The peer may tear its control streams down once it sees our GOAWAY.
    /// Requests in flight still get their responses then, so the connection
    /// only goes on without the control streams.
    fn poll_controls(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        self.controls
            .queue_encoder_streams_from_shared(&self.shared);
        self.controls.queue_decoder_stream_from_shared();
        if !self.control_dead
            && let Poll::Ready(Err(error)) = self.controls.poll_flush(cx)
        {
            if error.is_orderly_close() {
                return Poll::Ready(());
            }
            if self.shutdown {
                self.control_dead = true;
            } else {
                self.fail(error.h3_code(), Some(error.to_string()));
            }
        }
        while !self.control_dead {
            match self.controls.poll_read(&mut self.conn, cx) {
                // It limits pushes, and this server has none (RFC 9114 Section
                // 5.2). The client is about to leave, so this end shuts down
                // too, and rejects later requests so that it can retry them.
                Poll::Ready(Ok(Some(ControlEvent::Goaway { .. }))) => self.shut_down(Ok(())),
                Poll::Ready(Ok(Some(ControlEvent::PriorityUpdate { id, value }))) => {
                    self.context.priorities.borrow_mut().update(id, &value);
                }
                Poll::Ready(Ok(
                    Some(ControlEvent::Settings(_) | ControlEvent::MaxPushId { .. }) | None,
                )) => {}
                Poll::Ready(Err(error)) if error.is_orderly_close() => return Poll::Ready(()),
                Poll::Ready(Err(error)) if self.shutdown && error.is_teardown() => {
                    self.control_dead = true;
                }
                Poll::Ready(Err(error)) => self.fail(error.h3_code(), Some(error.to_string())),
                Poll::Pending => break,
            }
        }
        Poll::Pending
    }

    /// Is ready once every request in flight has ended, and a grace time after
    /// that.
    ///
    /// The close must not follow the last response at once: quinn's `close()`
    /// sends exactly one frame and then stops transmitting, discarding any
    /// response bytes still buffered in the send scheduler. The grace time
    /// lets the background transmit flush them.
    fn poll_drained(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        if self.ongoing.is_empty() {
            // Polled as soon as it is armed, so its wake-up is registered
            // before the driver returns `Pending`.
            let grace = self
                .drain_grace
                .get_or_insert_with(|| zincio::time::sleep(DRAIN_GRACE));
            return Pin::new(grace).poll(cx);
        }
        if self.drain_check.is_none() {
            let mut timer = zincio::time::sleep(FIRST_DRAIN_CHECK);
            // Registers the wake-up; `poll_drain_check` re-arms it.
            let _pending = Pin::new(&mut timer).poll(cx);
            self.drain_check = Some(DrainCheck {
                timer,
                interval: FIRST_DRAIN_CHECK,
            });
        }
        Poll::Pending
    }

    /// Rejects both directions of a request after our GOAWAY, so the client
    /// can retry it (RFC 9114 Sections 4.1.1 and 5.2).
    fn reject_request(&self, stream: Box<dyn transport::BidiStream>, cx: &mut Context<'_>) {
        let mut rejected = RequestStream::new(stream, self.shared.clone(), self.enable_connect);
        let _already_ended = rejected.poll_reset(cx, H3_REQUEST_REJECTED);
        let _already_ended = rejected.poll_stop_sending(cx, H3_REQUEST_REJECTED);
    }
}

impl<C, F, Fut, ResB, ResBE, ResE> Driver<C, F>
where
    C: transport::Connection + Unpin,
    F: Fn(Request<Incoming>) -> Fut + 'static,
    Fut: std::future::Future<Output = Result<Response<ResB>, ResE>> + 'static,
    ResB: Body<Data = Bytes, Error = ResBE> + Unpin + 'static,
    ResE: std::error::Error + 'static,
    ResBE: std::error::Error + 'static,
{
    /// Accepts request streams until none is left. Is ready when the
    /// connection has ended.
    fn poll_accept_requests(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), std::io::Error>> {
        loop {
            let stream = match ready!(self.conn.poll_accept(cx)) {
                Ok(stream) => stream,
                Err(error) if error.is_orderly_close() => return Poll::Ready(self.take_outcome()),
                Err(error) => return Poll::Ready(Err(h3_transport_error_to_io(error))),
            };
            let id = stream.id();
            if let (Some(timer), Some(timeout)) = (self.accept_timer.as_mut(), self.accept_timeout)
            {
                timer.reset(Instant::now() + timeout);
            }
            let is_too_late = self.shutdown
                && self
                    .controls
                    .goaway_sent()
                    .is_none_or(|goaway| id >= goaway);
            if let Some(sessions) = &self.context.sessions {
                self.classify(stream, Arc::clone(sessions), is_too_late);
                if !is_too_late {
                    self.next_request_id = self.next_request_id.max(id.saturating_add(4));
                }
                continue;
            }
            if is_too_late {
                self.reject_request(stream, cx);
                continue;
            }
            // Client-initiated bidirectional streams are 4 apart (RFC 9000
            // Section 2.1).
            self.next_request_id = self.next_request_id.max(id.saturating_add(4));
            let (end_tx, end_rx) = oneshot::async_channel();
            self.ongoing.push(end_rx);
            let exchange = Exchange::new(
                stream,
                Arc::clone(&self.shared),
                self.enable_connect,
                RequestPriority::new(id, Rc::clone(&self.context.priorities)),
                Rc::clone(&self.context),
            );
            zincio::spawn(async move {
                let _end = end_tx;
                exchange.run().await;
            });
        }
    }

    /// Serves the stream if it is a request, or gives it to its WebTransport session.
    /// A request that comes too late is rejected, but the streams of an open session are
    /// welcome after a GOAWAY, too (draft-ietf-webtrans-http3-17 Section 4.7).
    fn classify(
        &self,
        stream: Box<dyn transport::BidiStream>,
        sessions: Arc<Sessions>,
        is_too_late: bool,
    ) {
        let (end_tx, end_rx) = oneshot::async_channel();
        self.ongoing.push(end_rx);
        let context = Rc::clone(&self.context);
        let priority = RequestPriority::new(stream.id(), Rc::clone(&context.priorities));
        let shared = Arc::clone(&self.shared);
        let enable_connect = self.enable_connect;
        zincio::spawn(async move {
            let _end = end_tx;
            let mut stream = StartedStream::new(stream);
            let is_request = if let Some(timeout) = context.header_read_timeout {
                zincio::time::timeout(timeout, stream.is_request())
                    .await
                    .ok()
            } else {
                Some(stream.is_request().await)
            };
            if is_request == Some(false) {
                let (stream, unread) = stream.into_parts();
                sessions.add_bidi(stream, unread, false);
                return;
            }
            let exchange =
                Exchange::new(Box::new(stream), shared, enable_connect, priority, context);
            if is_too_late {
                exchange.reject(H3_REQUEST_REJECTED).await;
            } else if is_request.is_none() {
                exchange.report("stream header read timeout");
                exchange.reject(H3_REQUEST_REJECTED).await;
            } else {
                exchange.run().await;
            }
        });
    }

    /// Drives the connection to its end.
    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), std::io::Error>> {
        loop {
            self.take_recorded_failure();
            let timed_out = self.accept_timed_out(cx);
            self.poll_drain_check(cx);
            if let Some(cancelled) = self.cancelled.as_mut()
                && cancelled.as_mut().poll(cx).is_ready()
            {
                self.shut_down(Ok(()));
            } else if timed_out {
                self.shut_down(Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "accept timeout",
                )));
            }

            self.register_waker(cx);
            if self.poll_controls(cx).is_ready() {
                return Poll::Ready(self.take_outcome());
            }

            if let Some(failure) = &self.failure {
                ready!(self.conn.poll_shutdown(cx, failure.code))
                    .map_err(h3_transport_error_to_io)?;
                let error = h3_connection_error(failure.code, failure.detail.as_deref());
                return Poll::Ready(self.outcome.take().unwrap_or(Err(error)));
            }
            if self.shutdown {
                if self.controls.goaway_sent().is_none() {
                    self.controls.send_goaway(self.next_request_id);
                    // Written before the grace time starts, so it arrives
                    // before the close.
                    continue;
                }
                if self.poll_drained(cx).is_ready() {
                    ready!(self.conn.poll_shutdown(cx, H3_NO_ERROR))
                        .map_err(h3_transport_error_to_io)?;
                    return Poll::Ready(self.take_outcome());
                }
            }

            if let Poll::Ready(ended) = self.poll_accept_requests(cx) {
                return Poll::Ready(ended);
            }

            // A request task that has ended: what it leaves behind may matter
            // to all of the above.
            if let Poll::Ready(Some(_)) = self.ongoing.poll_next_unpin(cx) {
                continue;
            }
            // The last request of a shutdown has just ended: arms the grace
            // timer, and then waits for it.
            if self.ongoing.is_empty() && self.shutdown && self.drain_grace.is_none() {
                continue;
            }
            return Poll::Pending;
        }
    }
}

/// Waits for the QUIC handshake, which may not be complete yet (0-RTT).
#[expect(
    clippy::future_not_send,
    reason = "a connection stays on the thread that accepted it, so its stream and handler need not be `Send`"
)]
async fn handshake(conn: &impl transport::Connection) {
    while !conn.is_handshake_complete() {
        zincio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
}

#[expect(
    clippy::future_not_send,
    reason = "a connection stays on the thread that accepted it, so its stream and handler need not be `Send`"
)]
impl<Io> HttpProtocol for Http3<Io>
where
    Io: transport::Connection + Unpin + 'static,
{
    #[inline]
    async fn handle<F, Fut, ResB, ResBE, ResE>(self, request_fn: F) -> Result<(), std::io::Error>
    where
        F: Fn(Request<super::Incoming>) -> Fut + 'static,
        Fut: std::future::Future<Output = Result<Response<ResB>, ResE>> + 'static,
        ResB: http_body::Body<Data = bytes::Bytes, Error = ResBE> + Unpin + 'static,
        ResE: std::error::Error + 'static,
        ResBE: std::error::Error + 'static,
    {
        let Self {
            io_to_handshake,
            date_header_value_cached,
            options,
            cancel_token,
            stream_error_callback,
        } = self;
        let conn = io_to_handshake.ok_or_else(|| std::io::Error::other("no io to handshake"))?;
        if let Some(timeout) = options.handshake_timeout {
            zincio::time::timeout(timeout, handshake(&conn))
                .await
                .map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::TimedOut, "handshake timeout")
                })?;
        } else {
            handshake(&conn).await;
        }

        let context = RequestContext {
            request_fn,
            date_cache: date_header_value_cached,
            conn_state: Arc::new(parking_lot::Mutex::new(ConnResetState::new(&options))),
            stream_error_callback,
            send_continue_response: options.send_continue_response,
            send_date_header: options.send_date_header,
            header_read_timeout: options.header_read_timeout,
            write_timeout: options.write_timeout,
            sessions: None,
            priorities: Rc::default(),
        };
        let mut driver = Driver::new(conn, &options, cancel_token, context);
        match std::future::poll_fn(|cx| driver.poll_start(cx)).await {
            Ok(()) => {}
            Err(error) if error.is_orderly_close() => return Ok(()),
            Err(error) => return Err(h3_control_error_to_io(error)),
        }
        std::future::poll_fn(|cx| driver.poll(cx)).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_error_message_includes_stream_id() {
        let error = h3_stream_error(9, &"reset by peer with code 0xc");
        let text = error.to_string();
        assert!(text.contains("stream 9"), "got: {text}");
        assert!(text.contains("reset by peer"), "got: {text}");
    }

    #[test]
    fn connection_error_names_known_codes() {
        let error = h3_connection_error(H3Error::GeneralProtocol.code(), None);
        let text = error.to_string();
        assert!(text.contains("HTTP/3 connection error"), "got: {text}");
        assert!(text.contains("GeneralProtocol"), "got: {text}");
        assert!(text.contains("0x101"), "got: {text}");
    }

    #[test]
    fn connection_error_carries_detail() {
        let error = h3_connection_error(H3Error::FrameUnexpected.code(), Some("bad frame"));
        let text = error.to_string();
        assert!(text.contains("FrameUnexpected"), "got: {text}");
        assert!(text.contains("bad frame"), "got: {text}");
    }

    #[test]
    fn unknown_code_is_reported_as_unknown() {
        assert_eq!(h3_code_name(0x0101), "GeneralProtocol");
        assert_eq!(h3_code_name(0x0200), "QpackDecompressionFailed");
        assert_eq!(h3_code_name(0xdead_beef), "Unknown");
    }
}
