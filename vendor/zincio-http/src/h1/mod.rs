mod body;
mod head;
mod io;
mod options;
mod write;
mod writebuf;
mod zerocopy;

pub(crate) use body::Http1Body;
pub use options::*;
pub use zerocopy::*;

#[cfg(unix)]
pub(crate) type RawHandle = std::os::fd::RawFd;
#[cfg(windows)]
pub(crate) type RawHandle = std::os::windows::io::RawHandle;

use std::{
    cell::{Cell, RefCell},
    future::{Future as _, poll_fn},
    mem::MaybeUninit,
    pin::pin,
    task::Poll,
    time::{SystemTime, UNIX_EPOCH},
};

use bytes::{Buf, Bytes, BytesMut};
use futures_util::{FutureExt, future::FusedFuture as _};
use http::{HeaderMap, HeaderValue, Request, Response, Version, header};
use http_body::Body;
use http_body_util::Empty;
use tokio::io::AsyncWriteExt as _;
use tokio_util::sync::CancellationToken;

use crate::{
    EarlyHints, HttpProtocol, Incoming, RequestRejection, Upgrade, Upgraded,
    h1::{
        body::{BodyError, BodyMessage, BodyReader, ReadRequest},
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
/// How much input is dropped so that the client gets the last response.
const MAX_DISCARDED_AT_CLOSE: usize = 1 << 20;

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
    parsed_headers: Box<[MaybeUninit<httparse::Header<'static>>]>,
    date: DateCache,
    cached_headers: Option<HeaderMap>,
    read_buf: BytesMut,
    write_buf: WriteBuf,
    connection_idle: bool,
}

#[cfg(all(
    any(target_os = "linux", target_os = "freebsd"),
    feature = "h1-zerocopy"
))]
impl<Io> Http1<Io>
where
    for<'a> Io: tokio::io::AsyncRead
        + tokio::io::AsyncWrite
        + zincio::io::AsInnerRawHandle<'a>
        + Unpin
        + 'static,
{
    /// Converts this `Http1` into an [`Http1Zerocopy`] that uses emulated
    /// sendfile (Linux only) to send response bodies without copying data
    /// through user space.
    ///
    /// The response body must have a `ZerocopyResponse` extension installed
    /// (via [`install_zerocopy`]) containing the file descriptor to send from.
    /// Responses without that extension are sent normally.
    ///
    /// Only available on Linux and FreeBSD, and only when `Io`
    /// implements [`zincio::io::AsInnerRawHandle`].
    #[inline]
    pub fn zerocopy(self) -> Http1Zerocopy<Io> {
        Http1Zerocopy {
            inner: self,
            sender: Sendfile,
        }
    }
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
    /// send zero-copy response bodies itself ([`ZerocopyWrite`]), for streams
    /// that need more than a plain sendfile, such as kernel TLS.
    ///
    /// Responses without a zero-copy hint are sent normally.
    #[inline]
    pub fn zerocopy_by_io(self) -> Http1Zerocopy<Io, ByIo> {
        Http1Zerocopy {
            inner: self,
            sender: ByIo,
        }
    }
}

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
        // Safety: u8 is a primitive type, so we can safely assume initialization
        let read_buf = BytesMut::with_capacity(options.max_header_size);
        let parsed_headers: Box<[MaybeUninit<httparse::Header<'static>>]> =
            Box::new_uninit_slice(options.max_header_count);
        Self {
            io,
            options,
            cancel_token: None,
            parsed_headers,
            date: DateCache::default(),
            cached_headers: None,
            read_buf,
            write_buf: WriteBuf::new(),
            connection_idle: false,
        }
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
    pub fn graceful_shutdown_token(mut self, token: CancellationToken) -> Self {
        self.cancel_token = Some(token);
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
        let framing = set_framing(&mut response, Version::HTTP_11, false, false);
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
        let is_client_sending = is_client_sending || !self.read_buf.is_empty();
        let closed = async {
            self.io.shutdown().await?;
            let mut left = MAX_DISCARDED_AT_CLOSE;
            while is_client_sending && self.options.close_timeout.is_some() && left > 0 {
                self.read_buf.clear();
                let discarded = fill_buf(&mut self.io, &mut self.read_buf).await?;
                if discarded == 0 {
                    break;
                }
                left = left.saturating_sub(discarded);
            }
            Ok(())
        };
        // The response is out, so there is nothing left to do for a client that is gone.
        let _gone = within(self.options.close_timeout, closed).await;
    }

    #[inline]
    pub(crate) async fn handle_with_error_fn_and_zerocopy<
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
        mut zerocopy: Z,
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
        match self.serve(request_fn, error_fn, &mut zerocopy).await {
            ConnectionEnd::Orderly => {
                self.close(false).await;
                Ok(())
            }
            ConnectionEnd::Early(result) => {
                self.close(true).await;
                result
            }
            ConnectionEnd::Broken(error) => Err(error),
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
        zerocopy: &mut Z,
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
                Err(_) if self.connection_idle => {
                    // Idle connection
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
            let early_hints = self.options.enable_early_hints.then(|| {
                let (early_hints, mut early_hints_rx) = EarlyHints::new_lazy();
                request.extensions_mut().insert(early_hints);
                let mut io = SharedIo(&io);
                let interim = &interim;
                async move {
                    while let Some((headers, sender)) =
                        poll_fn(|cx| early_hints_rx.poll_recv(cx)).await
                    {
                        let sent = if has_interim_responses {
                            let _written_alone = interim.lock().await;
                            write_early_hints(&mut io, headers).await
                        } else {
                            // They are only hints, so the handler need not know.
                            Ok(())
                        };
                        // The handler may no longer wait for them.
                        let _unwanted = sender.into_inner().send(sent);
                    }
                }
            });

            let write_trailers = request
                .headers()
                .get(header::TE)
                .and_then(|v| v.to_str().ok())
                .map(|v| {
                    v.split(',')
                        .any(|v| v.trim().eq_ignore_ascii_case("trailers"))
                })
                .unwrap_or(false);

            // Install HTTP upgrade
            let (upgrade_tx, upgrade_rx) = oneshot::async_channel();
            let upgrade = Upgrade::new(upgrade_rx);
            let upgraded = upgrade.upgraded.clone();
            request.extensions_mut().insert(upgrade);

            let continue_sent = Cell::new(false);
            let is_body_optional = Cell::new(false);
            let body_state = RefCell::new(BodyState::Reading);
            let written = {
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
                    body_state.replace(state);
                    if let Some(message) = last_message {
                        // The handler may have dropped the body.
                        let _unwanted = reader.body_tx.send(message).await;
                    }
                };
                let mut body = pin!(body.fuse());
                let mut handler = pin!(request_fn(request));
                let mut early_hints = pin!(early_hints.map(FutureExt::fuse));
                let handled = poll_fn(|cx| {
                    // This ends once the state is known.
                    let _reading = body.as_mut().poll(cx);
                    if let BodyState::Failed(error) = &*body_state.borrow()
                        && !error.is_end_of_stream()
                    {
                        return Poll::Ready(None);
                    }
                    if let Some(early_hints) = early_hints.as_mut().as_pin_mut() {
                        // This ends when the handler drops the request.
                        let _sending = early_hints.poll(cx);
                    }
                    handler.as_mut().poll(cx).map(Some)
                })
                .await;
                match handled {
                    None => None,
                    Some(Err(error)) => {
                        return ConnectionEnd::Broken(match &*body_state.borrow() {
                            // This is why the handler failed.
                            BodyState::Failed(cause) => cause.to_io_error(),
                            BodyState::Reading | BodyState::Complete | BodyState::Unwanted => {
                                std::io::Error::other(error.to_string())
                            }
                        });
                    }
                    Some(Ok(mut response)) => {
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
                                && let Err(error) = write_100_continue(&mut SharedIo(&io)).await
                            {
                                return ConnectionEnd::Broken(error);
                            }
                            early_hints.set(None);
                        }

                        // The client must not reuse a connection that ends after this response. If
                        // the body is not complete by now, nobody knows whether it ever will be.
                        let is_shutting_down = self
                            .cancel_token
                            .as_ref()
                            .is_some_and(CancellationToken::is_cancelled);
                        let framing = set_framing(&mut response, version, is_head, is_upgrade);
                        if is_shutting_down
                            || framing == Framing::UntilClose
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
                            has_zerocopy: zerocopy.enabled(),
                        };
                        let mut write = pin!(writer.write(response));
                        let written = poll_fn(|cx| {
                            // The response may need the rest of the request.
                            let _reading = body.as_mut().poll(cx);
                            write.as_mut().poll(cx)
                        })
                        .await;
                        match written {
                            Ok(written) => {
                                // Another task may still read the body. A file goes first, since
                                // the client may wait for the response.
                                if written.zerocopy.is_none() && !body.is_terminated() {
                                    body.as_mut().await;
                                }
                                Some((written, is_upgrade))
                            }
                            Err(error) => return ConnectionEnd::Broken(error),
                        }
                    }
                }
            };
            let body_state = body_state.into_inner();
            let Some((written, is_upgrade)) = written else {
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
            if let Some((file, length)) = &written.zerocopy
                && let Err(error) = send_file(
                    zerocopy,
                    file,
                    *length,
                    &mut self.io,
                    self.options.write_timeout,
                )
                .await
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
            self.connection_idle = true;
        }
        ConnectionEnd::Orderly
    }
}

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
    let mut n = len;
    let mut pos = dst.len() - 2;
    loop {
        pos -= 1;
        dst[pos] = HEX_DIGITS[n & 0xF];
        n >>= 4;
        if n == 0 {
            break;
        }
    }
    dst[dst.len() - 2] = b'\r';
    dst[dst.len() - 1] = b'\n';
    &dst[pos..]
}
