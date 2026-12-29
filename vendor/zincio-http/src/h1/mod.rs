mod body;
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
    cell::{Cell, RefCell},
    convert::Infallible,
    future::{Future as _, poll_fn},
    mem::MaybeUninit,
    pin::pin,
    task::Poll,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use bytes::{Buf, Bytes, BytesMut};
use futures_util::FutureExt;
use http::{HeaderMap, HeaderValue, Request, Response, StatusCode, Version, header};
use http_body::Body;
use http_body_util::Empty;
use tokio::io::AsyncWriteExt as _;
use tokio_util::sync::CancellationToken;

use crate::{
    EarlyHints, HttpProtocol, Incoming, RequestRejection, Upgrade, Upgraded,
    h1::{
        body::{
            BodyError, BodyMessage, BodyReader, ClientEnd, MAX_CHUNK_EXTENSIONS, ReadRequest,
            watch_client,
        },
        head::{RequestError, find_end_of_fields, has_connection_option, is_request_line_complete},
        io::{SharedIo, fill_buf, within, write_100_continue, write_early_hints},
        write::{Framing, ResponseWriter, send_file, set_framing},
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

/// How a request handler ended.
enum Handled<T> {
    Done(T),
    /// The rest of the request is malformed or did not come.
    Refused,
    Abandoned(ClientEnd),
    /// An interim response broke off.
    Broken(std::io::Error),
}

/// What is known about the end of a request body.
enum BodyState {
    Reading,
    Complete,
    /// The handler does not want the rest, which has not arrived yet.
    Unwanted,
    Failed(RequestError),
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
            self.date.insert(response.headers_mut());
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
        let mut keep_alive = true;

        while keep_alive {
            let next_request = match self.options.header_read_timeout {
                Some(timeout) => zincio::time::timeout(timeout, self.next_request()).await,
                None => Ok(self.next_request().await),
            };
            let ReadRequest {
                mut request,
                body_tx,
                body_length,
                send_continue_body,
            } = match next_request {
                Ok(Some(Ok(Some(d)))) => d,
                Ok(Some(Ok(None))) => {
                    return ConnectionEnd::Orderly;
                }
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
                    return ConnectionEnd::Orderly;
                }
                Ok(Some(Err(error))) => {
                    return self.refuse(error, error_fn).await;
                }
                Ok(None) => {
                    // Graceful shutdown
                    return ConnectionEnd::Orderly;
                }
                Err(_) if self.read_buf.is_empty() => {
                    // Without a request, there is nothing to respond to (RFC 9112 section 9.2).
                    return ConnectionEnd::Orderly;
                }
                Err(_) => {
                    // Timeout error
                    let error = RequestError::Rejected(RequestRejection::Timeout);
                    return self.refuse(error, error_fn).await;
                }
            };

            keep_alive = !has_connection_option(request.headers(), "close")
                && (request.version() == Version::HTTP_11
                    || has_connection_option(request.headers(), "keep-alive"));

            let version = request.version();
            let is_head = request.method() == http::Method::HEAD; // Used to inhibit body sending (to keep HTTP protocol compliance)
            let is_100_continue = send_continue_body.is_some();

            let io = RefCell::new(&mut self.io);
            // 103 Early Hints
            let has_interim_responses = version != Version::HTTP_10;
            // Interim responses come from two futures and must not mix.
            let interim = tokio::sync::Mutex::new(());
            let write_timeout = self.options.write_timeout;
            let interim_error = Cell::new(None);
            let early_hints = self.options.enable_early_hints.then(|| {
                let (early_hints, mut early_hints_rx) = EarlyHints::new_lazy();
                request.extensions_mut().insert(early_hints);
                let mut io = SharedIo(&io);
                let interim = &interim;
                let interim_error = &interim_error;
                async move {
                    while let Some((headers, sender)) =
                        poll_fn(|cx| early_hints_rx.poll_recv(cx)).await
                    {
                        let sent = if has_interim_responses {
                            let _written_alone = interim.lock().await;
                            write_early_hints(&mut io, write_timeout, headers).await
                        } else {
                            // They are only hints, so the handler need not know.
                            Ok(())
                        };
                        if let Err(error) = &sent {
                            interim_error
                                .set(Some(std::io::Error::new(error.kind(), error.to_string())));
                        }
                        // The handler may no longer wait for them.
                        let _unwanted = sender.into_inner().send(sent);
                    }
                }
            });

            let write_trailers = request
                .headers()
                .get(header::TE)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| {
                    v.split(',')
                        .any(|v| v.trim().eq_ignore_ascii_case("trailers"))
                });

            // Install HTTP upgrade
            let (upgrade_tx, upgrade_rx) = oneshot::async_channel();
            let upgrade = Upgrade::new(upgrade_rx);
            let upgraded = upgrade.upgraded.clone();
            request.extensions_mut().insert(upgrade);

            let continue_sent = Cell::new(false);
            let is_body_optional = Cell::new(false);
            let body_state = RefCell::new(BodyState::Reading);
            let is_body_passed_on = Cell::new(false);
            let is_handler_waiting = Cell::new(false);
            let client_end = Cell::new(None);
            let written = 'written: {
                let mut reader = BodyReader {
                    io: SharedIo(&io),
                    read_buf: &mut self.read_buf,
                    options: &self.options,
                    body_tx,
                    send_continue_body,
                    continue_sent: &continue_sent,
                    interim: &interim,
                    is_optional: &is_body_optional,
                    discard_budget: MAX_DISCARDED_BODY,
                    extension_budget: MAX_CHUNK_EXTENSIONS,
                };
                let body = async {
                    let state = match reader.read_body(body_length).await {
                        Ok(()) => BodyState::Complete,
                        Err(BodyError::Unwanted) => BodyState::Unwanted,
                        Err(BodyError::Failed(error)) => BodyState::Failed(error),
                    };
                    let last_message = match &state {
                        BodyState::Complete => Some(BodyMessage::End),
                        BodyState::Failed(error) => Some(BodyMessage::Failed(error.to_io_error())),
                        BodyState::Reading | BodyState::Unwanted => None,
                    };
                    let is_watched = matches!(state, BodyState::Complete | BodyState::Failed(_));
                    let has_stopped_sending =
                        matches!(&state, BodyState::Failed(error) if error.is_end_of_stream());
                    body_state.replace(state);
                    let BodyReader {
                        mut io,
                        read_buf,
                        options,
                        body_tx,
                        ..
                    } = reader;
                    if let Some(message) = last_message {
                        // The handler may have dropped the body.
                        let _unwanted = body_tx.send(message).await;
                    }
                    is_body_passed_on.set(true);

                    // This costs a read, so not for a handler that answers at once.
                    poll_fn(|_cx| {
                        if is_watched && is_handler_waiting.get() {
                            Poll::Ready(())
                        } else {
                            Poll::Pending
                        }
                    })
                    .await;
                    let end = watch_client(&mut io, read_buf, options, has_stopped_sending).await;
                    client_end.set(Some(end));
                };
                let mut body = pin!(body.fuse());
                let mut handler = pin!(request_fn(request));
                let mut early_hints = pin!(early_hints.map(FutureExt::fuse));
                let handled = poll_fn(|cx| {
                    // This ends once the client has left.
                    let _watching = body.as_mut().poll(cx);
                    if let BodyState::Failed(error) = &*body_state.borrow()
                        && !error.is_end_of_stream()
                    {
                        return Poll::Ready(Handled::Refused);
                    }
                    if let Some(early_hints) = early_hints.as_mut().as_pin_mut() {
                        // This ends when the handler drops the request.
                        let _sending = early_hints.poll(cx);
                    }
                    if let Some(error) = interim_error.take() {
                        return Poll::Ready(Handled::Broken(error));
                    }
                    if let Poll::Ready(result) = handler.as_mut().poll(cx) {
                        return Poll::Ready(Handled::Done(result));
                    }
                    if !is_handler_waiting.replace(true) {
                        let _watching = body.as_mut().poll(cx);
                    }
                    match client_end.take() {
                        Some(end) => Poll::Ready(Handled::Abandoned(end)),
                        None => Poll::Pending,
                    }
                })
                .await;
                match handled {
                    Handled::Refused => None,
                    Handled::Broken(error) => return ConnectionEnd::Broken(error),
                    Handled::Abandoned(ClientEnd::Reset(error)) => {
                        return ConnectionEnd::Broken(error);
                    }
                    Handled::Abandoned(ClientEnd::StoppedSending) => {
                        return ConnectionEnd::Broken(std::io::Error::new(
                            std::io::ErrorKind::ConnectionAborted,
                            "the client stopped sending and got no response in time",
                        ));
                    }
                    Handled::Done(Err(error)) => {
                        return ConnectionEnd::Broken(match &*body_state.borrow() {
                            // This is why the handler failed.
                            BodyState::Failed(cause) => cause.to_io_error(),
                            BodyState::Reading | BodyState::Complete | BodyState::Unwanted => {
                                std::io::Error::other(error.to_string())
                            }
                        });
                    }
                    Handled::Done(Ok(mut response)) => {
                        let is_upgrade = upgraded.load(std::sync::atomic::Ordering::Relaxed);
                        // Another protocol can only start after the whole body.
                        is_body_optional.set(!is_upgrade);
                        poll_fn(|cx| {
                            // This drops the part of an unwanted body that has arrived.
                            let _reading = body.as_mut().poll(cx);
                            if is_upgrade && matches!(*body_state.borrow(), BodyState::Reading) {
                                Poll::Pending
                            } else {
                                Poll::Ready(())
                            }
                        })
                        .await;
                        let is_body_complete = matches!(*body_state.borrow(), BodyState::Complete);

                        {
                            let mut lock = pin!(interim.lock());
                            let _written_alone = poll_fn(|cx| {
                                // One of these can be in the middle of an interim response.
                                let _reading = body.as_mut().poll(cx);
                                if let Some(early_hints) = early_hints.as_mut().as_pin_mut() {
                                    let _sending = early_hints.poll(cx);
                                }
                                lock.as_mut().poll(cx)
                            })
                            .await;
                            if let Some(error) = interim_error.take() {
                                return ConnectionEnd::Broken(error);
                            }
                            // An interim response after the final one would count as the next, so
                            // the body gets its `100 Continue` now or never.
                            let is_body_wanted = matches!(
                                *body_state.borrow(),
                                BodyState::Reading | BodyState::Complete
                            );
                            if is_100_continue
                                && !continue_sent.replace(true)
                                && is_body_wanted
                                && !response.status().is_client_error()
                                && !response.status().is_server_error()
                                && let Err(error) =
                                    write_100_continue(&mut SharedIo(&io), write_timeout).await
                            {
                                return ConnectionEnd::Broken(error);
                            }
                            early_hints.set(None);
                        }

                        // The client must not reuse a connection that ends after this response. If
                        // the body is not complete by now, nobody knows whether it ever will be.
                        let is_shutting_down = [&self.cancel_token, &self.last_response_token]
                            .into_iter()
                            .flatten()
                            .any(CancellationToken::is_cancelled);
                        let framing = match set_framing(&mut response, version, is_head, is_upgrade)
                        {
                            Ok(framing) => framing,
                            Err(error) => break 'written Some(Err(error)),
                        };
                        self.is_ended_by_close = framing == Framing::UntilClose;
                        if is_shutting_down
                            || self.is_ended_by_close
                            || !is_body_complete
                            || has_connection_option(response.headers(), "close")
                        {
                            keep_alive = false;
                        }
                        let connection = if is_upgrade {
                            Some("upgrade")
                        } else if !keep_alive {
                            Some("close")
                        } else if version == Version::HTTP_10
                            || response.headers().contains_key(header::CONNECTION)
                        {
                            Some("keep-alive")
                        } else {
                            None
                        };
                        if let Some(connection) = connection {
                            response
                                .headers_mut()
                                .insert(header::CONNECTION, HeaderValue::from_static(connection));
                        }
                        if self.options.send_date_header {
                            self.date.insert(response.headers_mut());
                        }

                        let writer = ResponseWriter {
                            io: SharedIo(&io),
                            write_buf: &mut self.write_buf,
                            options: &self.options,
                            version,
                            framing,
                            write_trailers,
                            has_zerocopy: Z::IS_ENABLED,
                        };
                        let mut write = pin!(writer.write(response));
                        let written = poll_fn(|cx| {
                            // The response may need the rest of the request.
                            let _watching = body.as_mut().poll(cx);
                            let written = write.as_mut().poll(cx);
                            if written.is_pending()
                                && let Some(ClientEnd::Reset(error)) = client_end.take()
                            {
                                return Poll::Ready(Err(error));
                            }
                            written
                        })
                        .await;
                        match written {
                            Ok(written) => {
                                // Another task may still read the body. A file goes first, since
                                // the client may wait for the response.
                                if written.zerocopy.is_none() {
                                    let passed_on = poll_fn(|cx| {
                                        let _watching = body.as_mut().poll(cx);
                                        if is_body_passed_on.get() {
                                            Poll::Ready(Ok(()))
                                        } else {
                                            Poll::Pending
                                        }
                                    });
                                    // After that, the body breaks off for the task.
                                    let _late = within(self.options.close_timeout, passed_on).await;
                                }
                                Some(Ok((written, is_upgrade)))
                            }
                            Err(error) => return ConnectionEnd::Broken(error),
                        }
                    }
                }
            };
            let body_state = body_state.into_inner();
            let Some(written) = written else {
                return match body_state {
                    BodyState::Failed(error @ RequestError::Rejected(_)) => {
                        self.refuse(error, error_fn).await
                    }
                    BodyState::Failed(RequestError::Io(error)) => ConnectionEnd::Broken(error),
                    BodyState::Reading | BodyState::Complete | BodyState::Unwanted => {
                        ConnectionEnd::Orderly
                    }
                };
            };
            let (written, is_upgrade) = match written {
                Ok(written) => written,
                Err(error) => {
                    let mut response = Response::new(Empty::<Bytes>::new());
                    *response.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
                    self.reject(async { Ok::<_, Infallible>(response) }).await;
                    return ConnectionEnd::Early(Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("the handler gave a response without a clear length: {error}"),
                    )));
                }
            };
            if let Some(body) = written.zerocopy
                && let Err(error) =
                    send_file(zerocopy, body, &mut self.io, self.options.write_timeout).await
            {
                return ConnectionEnd::Broken(error);
            }
            self.cached_headers = Some(written.headers);

            match body_state {
                BodyState::Complete if is_upgrade => return ConnectionEnd::Upgraded(upgrade_tx),
                BodyState::Complete => {}
                BodyState::Reading | BodyState::Unwanted => return ConnectionEnd::Early(Ok(())),
                BodyState::Failed(error) => {
                    return ConnectionEnd::Early(Err(error.to_io_error()));
                }
            }
            self.connection_idle = self.read_buf.is_empty();
        }
        ConnectionEnd::Orderly
    }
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
    #[inline]
    fn insert(&mut self, headers: &mut HeaderMap) {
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
