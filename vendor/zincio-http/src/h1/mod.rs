mod body;
mod exchange;
mod head;
mod io;
mod options;
mod write;
mod writebuf;
mod zerocopy;

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) use body::Http1Body;
pub use options::*;
pub use zerocopy::*;

use std::{
    cell::RefCell,
    convert::Infallible,
    future::{Future as _, poll_fn},
    mem::MaybeUninit,
    pin::pin,
    sync::{Arc, atomic::Ordering},
    task::Poll,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use bytes::{Buf, Bytes, BytesMut};
use futures_util::FutureExt;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, Version, header};
use http_body::Body;
use http_body_util::Empty;
use tokio::io::AsyncWriteExt as _;
use tokio_util::sync::CancellationToken;

use crate::{
    FramingError, HttpProtocol, Incoming, RequestRejection, Upgrade, Upgraded,
    early_hints::{EarlyHints, RequestLink},
    h1::{
        body::{BodyReader, MAX_CHUNK_EXTENSIONS, ReadRequest},
        exchange::{
            BodyState, Progress, finish_body, finish_interim_responses, receive_body, run_handler,
            send_interim_responses, write_response,
        },
        head::{RequestError, find_end_of_fields, has_connection_option, is_request_line_complete},
        io::{SharedIo, fill_buf, within},
        write::{Framing, ResponseWriter, WrittenResponse, send_file, set_framing},
        writebuf::WriteBuf,
    },
};

const HEX_DIGITS: &[u8; 16] = b"0123456789ABCDEF";
const WRITE_BUF_BATCH_THRESHOLD: usize = 16384;
/// How much of a request body that nobody wants is dropped to keep the connection.
const MAX_DISCARDED_BODY: usize = 1 << 16;

/// How often a closed stream is checked for data that the client has not got yet.
const UNSENT_DATA_CHECK: Duration = Duration::from_millis(100);

/// What [`Http1`] needs from a stream at its end ([`Http1::stream_control`]).
#[derive(Clone, Copy, Debug)]
pub struct StreamControl<Io> {
    /// Makes the stream end with a reset once it is dropped, and not like a complete one.
    ///
    /// A response to an HTTP/1.0 client can end with the connection. This is the only way to tell
    /// the client that it broke off.
    pub reset_on_drop: fn(&Io),
    /// Whether the system still holds data that has not reached the client.
    ///
    /// The connection stays open for that time, but not longer than
    /// [`close_timeout`](Http1Options::close_timeout).
    pub has_unsent_data: fn(&Io) -> bool,
}

/// How a connection ends.
enum ConnectionEnd {
    /// After a complete response, or without a request.
    Orderly,
    /// After a complete response, while the client is still sending a request.
    Early(Result<(), std::io::Error>),
    /// The stream or a response broke off, which the client must be able to notice.
    Broken(std::io::Error),
    /// Another protocol takes the stream over.
    Upgraded(oneshot::Sender<Upgraded>),
}

/// Why a request got no response of its handler.
enum Unanswered {
    /// The request is malformed, which the server answers itself.
    Refused(RequestError),
    /// The response of the handler has no clear length.
    WithoutLength(FramingError),
    /// There is nobody to answer.
    Ended(ConnectionEnd),
}

impl Unanswered {
    const fn broken(error: std::io::Error) -> Self {
        Self::Ended(ConnectionEnd::Broken(error))
    }
}

/// A request that has its response.
struct Answered<B> {
    written: WrittenResponse<B>,
    /// Where the stream goes, if another protocol takes it over.
    upgrade_tx: Option<oneshot::Sender<Upgraded>>,
    /// What is known about the request body by then.
    body_state: BodyState,
    keep_alive: bool,
}

/// An HTTP/1.x connection handler.
///
/// `Http1` wraps an async I/O stream (`Io`) and provides a complete
/// HTTP/1.0 and HTTP/1.1 server implementation, including:
///
/// - Request head parsing (via [`httparse`])
/// - Streaming request bodies (content-length and chunked transfer-encoding)
/// - Chunked response encoding and trailer support
/// - `100 Continue` and `103 Early Hints` interim responses
/// - HTTP connection upgrades (e.g. WebSocket)
/// - Optional zero-copy response sending on Linux or FreeBSD (see `Http1::zerocopy`)
/// - Keep-alive connection reuse
/// - Graceful shutdown via a [`CancellationToken`]
///
/// # Construction
///
/// ```rust,ignore
/// let http1 = Http1::new(tcp_stream, Http1Options::default());
/// ```
///
/// # Serving requests
///
/// Use the [`HttpProtocol`] trait methods ([`handle`](HttpProtocol::handle) /
/// [`handle_with_error_fn`](HttpProtocol::handle_with_error_fn)) to drive the
/// connection to completion:
///
/// ```rust,ignore
/// http1.handle(|req| async move {
///     Ok::<_, Infallible>(Response::new(Full::new(Bytes::from("Hello!"))))
/// }).await?;
/// ```
pub struct Http1<Io> {
    io: Io,
    options: options::Http1Options,
    cancel_token: Option<CancellationToken>,
    last_response_token: Option<CancellationToken>,
    parsed_headers: Box<[MaybeUninit<httparse::Header<'static>>]>,
    date: DateCache,
    cached_headers: Option<HeaderMap>,
    read_buf: BytesMut,
    write_buf: WriteBuf,
    connection_idle: bool,
    /// Whether the end of the connection says that the last response is complete.
    is_ended_by_close: bool,
    control: Option<StreamControl<Io>>,
}

#[cfg(all(
    any(target_os = "linux", target_os = "freebsd"),
    feature = "h1-zerocopy"
))]
impl<Io> Http1<Io>
where
    Io: tokio::io::AsyncRead + tokio::io::AsyncWrite + ZerocopyWrite + Unpin + 'static,
{
    /// Converts this `Http1` into an [`Http1Zerocopy`] that has the stream
    /// send zero-copy response bodies itself ([`ZerocopyWrite`]).
    ///
    /// Responses without a zero-copy hint are sent normally.
    #[inline]
    pub const fn zerocopy_by_io(self) -> Http1Zerocopy<Io> {
        Http1Zerocopy { inner: self }
    }
}

#[expect(
    clippy::future_not_send,
    reason = "a connection stays on the thread that accepted it, so its stream and handler need not be `Send`"
)]
impl<Io> Http1<Io>
where
    Io: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + 'static,
{
    /// Creates a new `Http1` connection handler wrapping the given I/O stream.
    ///
    /// The `options` value controls limits, timeouts, and optional features;
    /// see [`Http1Options`] for details.
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// let http1 = Http1::new(tcp_stream, Http1Options::default());
    /// ```
    #[inline]
    pub fn new(io: Io, options: options::Http1Options) -> Self {
        let read_buf = BytesMut::with_capacity(options.max_header_size);
        let parsed_headers: Box<[MaybeUninit<httparse::Header<'static>>]> =
            Box::new_uninit_slice(options.max_header_count);
        Self {
            io,
            options,
            cancel_token: None,
            last_response_token: None,
            parsed_headers,
            date: DateCache::default(),
            cached_headers: None,
            read_buf,
            write_buf: WriteBuf::new(),
            connection_idle: false,
            is_ended_by_close: false,
            control: None,
        }
    }

    /// Tells how to handle the ends of the stream that need more than [`AsyncWrite`]
    /// (see [`StreamControl`]).
    ///
    /// [`AsyncWrite`]: tokio::io::AsyncWrite
    #[inline]
    #[must_use]
    pub const fn stream_control(mut self, control: StreamControl<Io>) -> Self {
        self.control = Some(control);
        self
    }

    /// Attaches a [`CancellationToken`] for graceful shutdown.
    ///
    /// After the current in-flight request has been fully handled and its
    /// response written, the connection loop checks whether the token has been
    /// cancelled. If it has, the loop exits cleanly instead of waiting for the
    /// next request.
    ///
    /// This allows the server to drain active connections without abruptly
    /// closing them mid-response.
    #[inline]
    #[must_use]
    pub fn graceful_shutdown_token(mut self, token: CancellationToken) -> Self {
        self.cancel_token = Some(token);
        self
    }

    /// Attaches a [`CancellationToken`] that makes the next response the last one.
    ///
    /// Once it is cancelled, the next response announces the end of the connection. Unlike
    /// [`graceful_shutdown_token`](Self::graceful_shutdown_token), an idle connection stays open
    /// until then, since the client can be about to use it.
    #[inline]
    #[must_use]
    pub fn last_response_token(mut self, token: CancellationToken) -> Self {
        self.last_response_token = Some(token);
        self
    }

    /// Reads the bytes of the next request head, or returns `None` at the end of the stream.
    #[inline]
    async fn get_head(&mut self) -> Result<Option<Bytes>, RequestError> {
        // The start of the head that has been searched for its end already.
        let mut searched = 0;
        let mut has_request_line = false;
        let mut max_size = self.options.max_header_size;
        loop {
            // Empty lines before the request (RFC 9112 section 2.2)
            while searched == 0 && self.read_buf.starts_with(b"\r\n") {
                self.read_buf.advance(2);
                max_size = max_size.saturating_sub(2);
            }
            let head = self.read_buf.get(..max_size).unwrap_or(&self.read_buf);
            // The start of an empty line
            if head != b"\r" {
                has_request_line = has_request_line || is_request_line_complete(head)?;
                if let Some(end) = find_end_of_fields(head, searched)? {
                    return Ok(Some(self.read_buf.split_to(end).freeze()));
                }
                searched = head.len();
            }
            if head.len() == max_size {
                // Without a space, not even the method has ended.
                if !has_request_line && head.contains(&b' ') {
                    return Err(RequestError::Rejected(RequestRejection::TargetTooLong));
                }
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "request too large",
                )
                .into());
            }

            if fill_buf(&mut self.io, &mut self.read_buf).await? == 0 {
                if self.read_buf.is_empty() {
                    return Ok(None);
                }
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "unexpected EOF",
                )
                .into());
            }
            self.connection_idle = false;
        }
    }

    /// Reads the next request, or returns `None` if a graceful shutdown ends the
    /// connection first.
    ///
    /// A request of which some bytes have arrived when the shutdown starts is still read:
    /// the client has sent it on a connection that it was told to reuse.
    async fn next_request(&mut self) -> Option<Result<Option<ReadRequest>, RequestError>> {
        let Some(token) = self.cancel_token.clone() else {
            return Some(self.read_request().await);
        };
        if let Some(result) = token.run_until_cancelled(self.read_request()).await {
            return Some(result);
        }
        if self.read_buf.is_empty() {
            // Takes what the socket has already received, without waiting for more.
            if let Some(result) = self.read_request().now_or_never() {
                return Some(result);
            }
        }
        if self.read_buf.is_empty() {
            return None;
        }
        Some(self.read_request().await)
    }

    /// Answers a request that is refused. The caller ends the connection.
    async fn reject<B, E>(
        &mut self,
        response: impl std::future::Future<Output = Result<Response<B>, E>>,
    ) where
        B: Body<Data = Bytes, Error: std::error::Error> + Unpin,
    {
        let Ok(mut response) = response.await else {
            return;
        };
        response
            .headers_mut()
            .insert(header::CONNECTION, HeaderValue::from_static("close"));
        if self.options.send_date_header {
            self.date.insert_missing(response.headers_mut());
        }
        let Ok(framing) = set_framing(&mut response, Version::HTTP_11, false, false) else {
            return;
        };
        let writer = ResponseWriter {
            io: &mut self.io,
            write_buf: &mut self.write_buf,
            options: &self.options,
            version: Version::HTTP_11,
            framing,
            write_trailers: false,
            has_zerocopy: false,
        };
        // The caller reports why the request was refused, which says more.
        let _unsent = writer.write(response).await;
    }

    /// Answers a request that could not be read.
    async fn refuse<B, E, Fut>(
        &mut self,
        error: RequestError,
        error_fn: impl FnOnce(RequestRejection) -> Fut,
    ) -> ConnectionEnd
    where
        B: Body<Data = Bytes, Error: std::error::Error> + Unpin,
        Fut: std::future::Future<Output = Result<Response<B>, E>>,
    {
        let rejection = match error {
            RequestError::Io(_) => RequestRejection::Malformed,
            RequestError::Rejected(rejection) => rejection,
        };
        let error = error.to_io_error();
        self.reject(error_fn(rejection)).await;
        ConnectionEnd::Early(Err(error))
    }

    /// Ends the connection in stages, so that the client gets everything that was sent
    /// (RFC 9112 section 9.6).
    async fn close(&mut self, is_client_sending: bool) {
        let must_wait =
            is_client_sending || !self.read_buf.is_empty() || self.has_unread_input().await;
        let limit = self.options.close_timeout;
        let closed = async {
            self.io.shutdown().await?;
            if limit.is_none() {
                return Ok(());
            }
            while must_wait || self.has_unsent_data() {
                self.read_buf.clear();
                let filled = fill_buf(&mut self.io, &mut self.read_buf);
                if must_wait {
                    if filled.await? == 0 {
                        break;
                    }
                } else if let Ok(filled) = zincio::time::timeout(UNSENT_DATA_CHECK, filled).await
                    && filled? == 0
                {
                    break;
                }
            }
            Ok(())
        };
        // The response is out, so there is nothing left to do for a client that is gone.
        let _gone = within(limit, closed).await;
    }

    /// Whether something of the last response is still on its way. If more arrives from the client
    /// after the stream is closed, the system drops it.
    fn has_unsent_data(&self) -> bool {
        self.control
            .as_ref()
            .is_some_and(|control| (control.has_unsent_data)(&self.io))
    }

    /// Whether something has arrived that nobody has read. If the stream is closed then, the
    /// system may drop what the client has not received yet.
    async fn has_unread_input(&mut self) -> bool {
        let mut filled = pin!(fill_buf(&mut self.io, &mut self.read_buf));
        // A stream can be ready and still give way to other connections once.
        for _ in 0..2 {
            let polled = poll_fn(|cx| Poll::Ready(filled.as_mut().poll(cx))).await;
            if let Poll::Ready(filled) = polled {
                return filled.is_ok_and(|filled| filled > 0);
            }
        }
        false
    }

    #[inline]
    async fn handle_with_error_fn_and_zerocopy<
        F,
        Fut,
        ResB,
        ResBE,
        ResE,
        EF,
        EFut,
        EResB,
        EResBE,
        EResE,
        Z,
    >(
        mut self,
        request_fn: F,
        error_fn: EF,
        zerocopy: Z,
    ) -> Result<(), std::io::Error>
    where
        F: Fn(Request<Incoming>) -> Fut + 'static,
        Fut: std::future::Future<Output = Result<Response<ResB>, ResE>> + 'static,
        ResB: Body<Data = bytes::Bytes, Error = ResBE> + Unpin + 'static,
        ResE: std::error::Error + 'static,
        ResBE: std::error::Error + 'static,
        EF: FnOnce(RequestRejection) -> EFut,
        EFut: std::future::Future<Output = Result<Response<EResB>, EResE>>,
        EResB: Body<Data = bytes::Bytes, Error = EResBE> + Unpin + 'static,
        EResE: std::error::Error + 'static,
        EResBE: std::error::Error + 'static,
        Z: ZerocopySend<Io>,
    {
        match self.serve(request_fn, error_fn, &zerocopy).await {
            ConnectionEnd::Orderly => {
                self.close(false).await;
                Ok(())
            }
            ConnectionEnd::Early(result) => {
                self.close(true).await;
                result
            }
            ConnectionEnd::Broken(error) => {
                if self.is_ended_by_close
                    && let Some(control) = &self.control
                {
                    (control.reset_on_drop)(&self.io);
                }
                Err(error)
            }
            ConnectionEnd::Upgraded(upgrade_tx) => {
                let leftover = (!self.read_buf.is_empty()).then(|| self.read_buf.freeze());
                // Nobody waits for the upgrade if the handler dropped it.
                let _unwanted = upgrade_tx.send(Upgraded::new(self.io, leftover));
                Ok(())
            }
        }
    }

    /// Answers the requests of the connection until it has to end.
    #[inline]
    async fn serve<F, Fut, ResB, ResBE, ResE, EF, EFut, EResB, EResBE, EResE, Z>(
        &mut self,
        request_fn: F,
        error_fn: EF,
        zerocopy: &Z,
    ) -> ConnectionEnd
    where
        F: Fn(Request<Incoming>) -> Fut + 'static,
        Fut: std::future::Future<Output = Result<Response<ResB>, ResE>> + 'static,
        ResB: Body<Data = bytes::Bytes, Error = ResBE> + Unpin + 'static,
        ResE: std::error::Error + 'static,
        ResBE: std::error::Error + 'static,
        EF: FnOnce(RequestRejection) -> EFut,
        EFut: std::future::Future<Output = Result<Response<EResB>, EResE>>,
        EResB: Body<Data = bytes::Bytes, Error = EResBE> + Unpin + 'static,
        EResE: std::error::Error + 'static,
        EResBE: std::error::Error + 'static,
        Z: ZerocopySend<Io>,
    {
        loop {
            let request = match self.request_in_time().await {
                Ok(request) => request,
                Err(None) => return ConnectionEnd::Orderly,
                Err(Some(error)) => return self.refuse(error, error_fn).await,
            };
            let answered = match self.answer(request, &request_fn, Z::IS_ENABLED).await {
                Ok(answered) => answered,
                Err(Unanswered::Ended(end)) => return end,
                Err(Unanswered::Refused(error)) => return self.refuse(error, error_fn).await,
                Err(Unanswered::WithoutLength(error)) => {
                    let mut response = Response::new(Empty::<Bytes>::new());
                    *response.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
                    self.reject(async { Ok::<_, Infallible>(response) }).await;
                    return ConnectionEnd::Early(Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("the handler gave a response without a clear length: {error}"),
                    )));
                }
            };
            if let Some(body) = answered.written.zerocopy
                && let Err(error) =
                    send_file(zerocopy, body, &mut self.io, self.options.write_timeout).await
            {
                return ConnectionEnd::Broken(error);
            }
            self.cached_headers = Some(answered.written.headers);

            match (answered.body_state, answered.upgrade_tx) {
                (BodyState::Complete, Some(upgrade_tx)) => {
                    return ConnectionEnd::Upgraded(upgrade_tx);
                }
                (BodyState::Complete, None) => {}
                (BodyState::Reading | BodyState::Unwanted, _) => {
                    return ConnectionEnd::Early(Ok(()));
                }
                (BodyState::Failed(error), _) => {
                    return ConnectionEnd::Early(Err(error.to_io_error()));
                }
            }
            self.connection_idle = self.read_buf.is_empty();
            if !answered.keep_alive {
                return ConnectionEnd::Orderly;
            }
        }
    }

    /// Reads the next request. If none comes, gives the error to answer, or `None` when the
    /// connection just ends.
    #[inline]
    async fn request_in_time(&mut self) -> Result<ReadRequest, Option<RequestError>> {
        let next_request = match self.options.header_read_timeout {
            Some(timeout) => zincio::time::timeout(timeout, self.next_request()).await,
            None => Ok(self.next_request().await),
        };
        match next_request {
            Ok(Some(Ok(Some(request)))) => Ok(request),
            // The client has closed the connection, or this is a graceful shutdown.
            Ok(Some(Ok(None)) | None) => Err(None),
            Ok(Some(Err(RequestError::Io(e))))
                if self.connection_idle
                    && matches!(
                        e.kind(),
                        std::io::ErrorKind::BrokenPipe
                            | std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::ConnectionAborted
                            | std::io::ErrorKind::UnexpectedEof
                    ) =>
            {
                // HTTP/1.x abruptly closed when idle
                Err(None)
            }
            Ok(Some(Err(error))) => Err(Some(error)),
            // Without a request, there is nothing to respond to (RFC 9112 section 9.2).
            Err(_) if self.read_buf.is_empty() => Err(None),
            Err(_) => Err(Some(RequestError::Rejected(RequestRejection::Timeout))),
        }
    }

    /// Runs the handler for a request and writes its response, except for a body that the stream
    /// sends from a file.
    #[inline]
    async fn answer<F, Fut, ResB, ResBE, ResE>(
        &mut self,
        request: ReadRequest,
        request_fn: &F,
        has_zerocopy: bool,
    ) -> Result<Answered<ResB>, Unanswered>
    where
        F: Fn(Request<Incoming>) -> Fut + 'static,
        Fut: std::future::Future<Output = Result<Response<ResB>, ResE>> + 'static,
        ResB: Body<Data = bytes::Bytes, Error = ResBE> + Unpin + 'static,
        ResE: std::error::Error + 'static,
        ResBE: std::error::Error + 'static,
    {
        let ReadRequest {
            mut request,
            body_tx,
            body_length,
            send_continue_body,
        } = request;
        let mut keep_alive = allows_keep_alive(&request);
        let version = request.version();
        let method = request.method().clone();
        let is_100_continue = send_continue_body.is_some();
        let write_trailers = accepts_trailers(request.headers());
        let write_timeout = self.options.write_timeout;

        let io = RefCell::new(&mut self.io);
        let progress = Progress::new();
        let (link, upgrade_tx) = link_request(&mut request, self.options.enable_early_hints);
        let interim_responses = send_interim_responses(
            link.receiver(),
            SharedIo(&io),
            write_timeout,
            version != Version::HTTP_10,
            &progress,
        );
        let reader = BodyReader {
            io: SharedIo(&io),
            read_buf: &mut self.read_buf,
            options: &self.options,
            body_tx,
            send_continue_body,
            continue_sent: &progress.continue_sent,
            interim: &progress.interim,
            is_optional: &progress.is_body_optional,
            discard_budget: MAX_DISCARDED_BODY,
            extension_budget: MAX_CHUNK_EXTENSIONS,
        };
        let mut body = pin!(receive_body(reader, body_length, &progress).fuse());
        let handler = pin!(request_fn(request));
        let mut interim_responses = pin!(Some(interim_responses));
        let mut response = run_handler(
            handler,
            body.as_mut(),
            interim_responses.as_mut(),
            &progress,
        )
        .await
        .into_response(&progress)?;

        let is_upgrade =
            link.upgraded.load(Ordering::Relaxed) && allows_upgrade(&method, response.status());
        finish_body(body.as_mut(), is_upgrade, &progress).await;
        // If the body is not complete by now, nobody knows whether it ever will be.
        keep_alive &= progress.is_body_complete();
        finish_interim_responses(
            body.as_mut(),
            interim_responses.as_mut(),
            SharedIo(&io),
            write_timeout,
            is_100_continue,
            response.status(),
            &progress,
        )
        .await
        .map_err(Unanswered::broken)?;

        let is_shutting_down = is_cancelled(self.cancel_token.as_ref())
            || is_cancelled(self.last_response_token.as_ref());
        let framing = set_framing(&mut response, version, method == Method::HEAD, is_upgrade)
            .map_err(Unanswered::WithoutLength)?;
        self.is_ended_by_close = framing == Framing::UntilClose;
        keep_alive &= !is_shutting_down
            && !self.is_ended_by_close
            && !has_connection_option(response.headers(), "close");
        set_connection(&mut response, version, is_upgrade, keep_alive);
        if self.options.send_date_header {
            self.date.insert_missing(response.headers_mut());
        }

        let writer = ResponseWriter {
            io: SharedIo(&io),
            write_buf: &mut self.write_buf,
            options: &self.options,
            version,
            framing,
            write_trailers,
            has_zerocopy,
        };
        let written = write_response(
            writer,
            response,
            body.as_mut(),
            self.options.close_timeout,
            &progress,
        )
        .await
        .map_err(Unanswered::broken)?;
        Ok(Answered {
            written,
            upgrade_tx: is_upgrade.then_some(upgrade_tx),
            body_state: progress.body_state.replace(BodyState::Reading),
            keep_alive,
        })
    }
}

/// Gives the handler the means to upgrade the connection and to send interim responses.
fn link_request(
    request: &mut Request<Incoming>,
    has_early_hints: bool,
) -> (Arc<RequestLink>, oneshot::Sender<Upgraded>) {
    let link = Arc::new(RequestLink::default());
    let (upgrade_tx, upgrade_rx) = oneshot::async_channel();
    let extensions = request.extensions_mut();
    extensions.insert(Upgrade::new(upgrade_rx, link.clone()));
    if has_early_hints {
        extensions.insert(EarlyHints(link.clone()));
    }
    (link, upgrade_tx)
}

/// Whether another request can follow this one (RFC 9112 section 9.3).
///
/// None can follow a `CONNECT`. If it gets no tunnel, the client can still have sent data for one,
/// which must not count as a request (RFC 9931 section 8).
fn allows_keep_alive<B>(request: &Request<B>) -> bool {
    let headers = request.headers();
    request.method() != Method::CONNECT
        && !has_connection_option(headers, "close")
        && (request.version() == Version::HTTP_11 || has_connection_option(headers, "keep-alive"))
}

/// Whether an upgrade that the handler has prepared can start with this response. Another part of the
/// server can have replaced the response after that. A client takes only a 2xx for the start of the
/// tunnel of a `CONNECT` (RFC 9110 section 9.3.6), and only a 101 for that of another protocol
/// (RFC 9110 section 7.8).
fn allows_upgrade(method: &Method, status: StatusCode) -> bool {
    if *method == Method::CONNECT {
        status.is_success()
    } else {
        status == StatusCode::SWITCHING_PROTOCOLS
    }
}

fn is_cancelled(token: Option<&CancellationToken>) -> bool {
    token.is_some_and(CancellationToken::is_cancelled)
}

/// Whether the client takes trailers (RFC 9110 section 6.5.1).
fn accepts_trailers(headers: &HeaderMap) -> bool {
    headers
        .get(header::TE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.split(',')
                .any(|v| v.trim().eq_ignore_ascii_case("trailers"))
        })
}

/// Tells the client what becomes of the connection. It must not reuse one that ends after this
/// response.
///
/// `Upgrade` is only for this connection, too, so an option names it, also where it says what the
/// server wants or offers, as in a 426 (RFC 9110 sections 7.8 and 15.5.22).
fn set_connection<B>(
    response: &mut Response<B>,
    version: Version,
    is_upgrade: bool,
    keep_alive: bool,
) {
    let has_upgrade = response.headers().contains_key(header::UPGRADE);
    let connection = if is_upgrade {
        "upgrade"
    } else if !keep_alive {
        if has_upgrade {
            "close, upgrade"
        } else {
            "close"
        }
    } else if version == Version::HTTP_10 {
        if has_upgrade {
            "keep-alive, upgrade"
        } else {
            "keep-alive"
        }
    } else if has_upgrade {
        "upgrade"
    } else if response.headers().contains_key(header::CONNECTION) {
        "keep-alive"
    } else {
        return;
    };
    response
        .headers_mut()
        .insert(header::CONNECTION, HeaderValue::from_static(connection));
}

#[expect(
    clippy::future_not_send,
    reason = "a connection stays on the thread that accepted it, so its stream and handler need not be `Send`"
)]
impl<Io> HttpProtocol for Http1<Io>
where
    Io: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + 'static,
{
    #[inline]
    fn handle_with_error_fn<F, Fut, ResB, ResBE, ResE, EF, EFut, EResB, EResBE, EResE>(
        self,
        request_fn: F,
        error_fn: EF,
    ) -> impl std::future::Future<Output = Result<(), std::io::Error>>
    where
        F: Fn(Request<Incoming>) -> Fut + 'static,
        Fut: std::future::Future<Output = Result<Response<ResB>, ResE>> + 'static,
        ResB: Body<Data = bytes::Bytes, Error = ResBE> + Unpin + 'static,
        ResE: std::error::Error + 'static,
        ResBE: std::error::Error + 'static,
        EF: FnOnce(RequestRejection) -> EFut,
        EFut: std::future::Future<Output = Result<Response<EResB>, EResE>>,
        EResB: Body<Data = bytes::Bytes, Error = EResBE> + Unpin + 'static,
        EResE: std::error::Error + 'static,
        EResBE: std::error::Error + 'static,
    {
        self.handle_with_error_fn_and_zerocopy(request_fn, error_fn, NoZerocopy)
    }

    #[inline]
    fn handle<F, Fut, ResB, ResBE, ResE>(
        self,
        request_fn: F,
    ) -> impl std::future::Future<Output = Result<(), std::io::Error>>
    where
        F: Fn(Request<Incoming>) -> Fut + 'static,
        Fut: std::future::Future<Output = Result<Response<ResB>, ResE>> + 'static,
        ResB: Body<Data = bytes::Bytes, Error = ResBE> + Unpin + 'static,
        ResE: std::error::Error + 'static,
        ResBE: std::error::Error + 'static,
    {
        self.handle_with_error_fn(request_fn, rejection_response)
    }
}

/// The value of the `Date` header, which changes once a second.
#[derive(Default)]
struct DateCache {
    value: Option<(u64, HeaderValue)>,
}

impl DateCache {
    /// Sets the date of a response that has none. One from a backend or a cache tells when that made
    /// the response (RFC 9110 section 6.6.1).
    #[inline]
    fn insert_missing(&mut self, headers: &mut HeaderMap) {
        if headers.contains_key(header::DATE) {
            return;
        }
        let now = SystemTime::now();
        let second = now
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since_epoch| since_epoch.as_secs());
        if self.value.as_ref().is_none_or(|(of, _)| *of != second) {
            self.value = HeaderValue::from_str(&httpdate::fmt_http_date(now))
                .ok()
                .map(|date| (second, date));
        }
        if let Some((_, date)) = &self.value {
            headers.insert(header::DATE, date.clone());
        }
    }
}

/// The response to a refused request, unless the server has its own.
async fn rejection_response(
    rejection: RequestRejection,
) -> Result<Response<Empty<Bytes>>, http::Error> {
    Response::builder()
        .status(rejection.status())
        .body(Empty::new())
}

/// Writes the chunk size to the given buffer in hexadecimal format, followed by `\r\n`.
#[inline]
fn write_chunk_size(dst: &mut [u8; 18], len: usize) -> &[u8] {
    let [digits @ .., cr, lf] = dst;
    *cr = b'\r';
    *lf = b'\n';
    let mut rest = len;
    let mut start = digits.len();
    for digit in digits.iter_mut().rev() {
        #[expect(
            clippy::indexing_slicing,
            reason = "the mask keeps the index within the 16 digits"
        )]
        let hex = HEX_DIGITS[rest & 0xF];
        *digit = hex;
        start -= 1;
        rest >>= 4;
        if rest == 0 {
            break;
        }
    }
    dst.split_at(start).1
}
