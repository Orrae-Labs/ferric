//! The HTTP/2 client for requests to backends, on `h2`.
//!
//! The one of `hyper` drops interim responses, and can end no tunnel with an error.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, Waker, ready};

use bytes::{Buf as _, Bytes};
use ferric_http::backend::{CONNECTION_WINDOW, STREAM_WINDOW, relay_interim_response};
use futures_util::FutureExt as _;
use h2::client::{Connection, ResponseFuture};
use h2::{Reason, RecvStream, SendStream};
use http::{HeaderMap, HeaderValue, Method, Request, Response, header};
use hyper::body::{Body, Frame, SizeHint};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::sync::CancellationToken;

use crate::send_request::ProxyBody;

/// How large the header fields of a response can be.
const MAX_HEADER_LIST_SIZE: u32 = 16 * 1024;

/// How much of a request a slow backend can leave in memory.
const SEND_BUFFER: usize = 1024 * 1024;

/// How many requests may be sent before the settings of the backend have come. Every
/// backend should allow as many (RFC 9113 section 6.5.2).
const FIRST_STREAMS: usize = 100;

/// How much a tunnel takes from its client at once.
const TUNNEL_WRITE: usize = 64 * 1024;

/// Header fields that HTTP/2 forbids (RFC 9113 section 8.2.2).
const FORBIDDEN_FIELDS: [&str; 5] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "transfer-encoding",
    "upgrade",
];

/// Starts HTTP/2 on `io`. The connection has to be polled until it ends, which it does
/// after its last request once the client is dropped.
///
/// # Errors
///
/// Returns the error of `io`.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) async fn start<I>(io: I) -> Result<(Http2Client, Connection<I, Bytes>), h2::Error>
where
    I: AsyncRead + AsyncWrite + Unpin,
{
    let (requests, connection) = h2::client::Builder::new()
        .initial_window_size(STREAM_WINDOW)
        .initial_connection_window_size(CONNECTION_WINDOW)
        .initial_max_send_streams(FIRST_STREAMS)
        .max_header_list_size(MAX_HEADER_LIST_SIZE)
        .max_send_buffer_size(SEND_BUFFER)
        .enable_push(false)
        .handshake(io)
        .await?;
    Ok((Http2Client(requests), connection))
}

/// Why there is no response.
#[derive(Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct Http2SendError {
    pub(crate) error: h2::Error,
    /// Whether the backend did nothing with the request.
    pub(crate) is_unsent: bool,
}

impl From<h2::Error> for Http2SendError {
    /// A refused stream promises that nothing was done (RFC 9113 section 8.7). A GOAWAY
    /// frame promises the same for later streams, but the error does not tell whether
    /// it was one of them.
    fn from(error: h2::Error) -> Self {
        let is_unsent =
            error.is_reset() && error.is_remote() && error.reason() == Some(Reason::REFUSED_STREAM);
        Self { error, is_unsent }
    }
}

/// Sends requests on one connection.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct Http2Client(h2::client::SendRequest<Bytes>);

impl Http2Client {
    /// Whether no more requests can be sent, because the connection has ended or the
    /// backend is about to close it.
    pub(crate) fn is_closed(&self) -> bool {
        let mut context = Context::from_waker(Waker::noop());
        let polled = self.0.clone().poll_ready(&mut context);
        matches!(polled, Poll::Ready(Err(_)))
    }

    /// Sends a request, and gives its interim responses to its client.
    ///
    /// Dropping the future resets the stream. After the response, the rest of the
    /// request goes on in a task of its own.
    pub(crate) async fn send_request(
        &mut self,
        mut request: Request<ProxyBody>,
    ) -> Result<Response<Http2ResponseBody>, Http2SendError> {
        std::future::poll_fn(|cx| self.0.poll_ready(cx))
            .await
            .map_err(|error| Http2SendError {
                error,
                is_unsent: true,
            })?;
        let interim = zincio_http::interim_responses(&request);
        prepare(&mut request);
        let is_connect = request.method() == Method::CONNECT;
        let (head, body) = request.into_parts();
        let has_ended = !is_connect && body.is_end_stream();
        let (response, mut stream) = self
            .0
            .send_request(Request::from_parts(head, ()), has_ended)?;
        // Before the stream is open, its data would only take room from others.
        std::future::poll_fn(|cx| self.0.poll_ready(cx)).await?;

        let canceled = CancellationToken::new();
        let cancel_on_drop = canceled.clone().drop_guard();
        let tunnel = if is_connect {
            Some(stream)
        } else {
            if !has_ended {
                let mut upload = Box::pin(async move {
                    tokio::select! {
                        biased;
                        () = canceled.cancelled() => stream.send_reset(Reason::CANCEL),
                        () = upload(body, &mut stream) => {}
                    }
                });
                // What is there already can go with the header fields.
                if upload.as_mut().now_or_never().is_none() {
                    zincio::spawn_detached(upload);
                }
            }
            None
        };
        let response = final_response(response, |response| {
            if let Some(interim) = &interim {
                let (head, ()) = response.into_parts();
                relay_interim_response(head.status, head.headers, |status, headers| {
                    interim.send(status, headers);
                });
            }
        })
        .await?;
        let _goes_on = cancel_on_drop.disarm();
        Ok(Http2ResponseBody::of(response, tunnel))
    }
}

/// Gives a request the form that `h2` takes.
fn prepare(request: &mut Request<ProxyBody>) {
    for name in FORBIDDEN_FIELDS {
        request.headers_mut().remove(name);
    }
    if let Some(protocol) = request.extensions_mut().remove::<hyper::ext::Protocol>() {
        request
            .extensions_mut()
            .insert(h2::ext::Protocol::from(protocol.as_str()));
    }
    // An empty body only means something where there usually is one (RFC 9110 section 8.6).
    let has_no_content = matches!(
        *request.method(),
        Method::GET | Method::HEAD | Method::DELETE | Method::CONNECT
    );
    if let Some(length) = request.body().size_hint().exact()
        && (length > 0 || !has_no_content)
    {
        request
            .headers_mut()
            .entry(header::CONTENT_LENGTH)
            .or_insert_with(|| HeaderValue::from(length));
    }
}

/// Waits for the final response, and gives those before it to `on_interim`.
async fn final_response(
    mut response: ResponseFuture,
    on_interim: impl Fn(Response<()>),
) -> Result<Response<RecvStream>, h2::Error> {
    while let Some(Ok(interim)) = std::future::poll_fn(|cx| response.poll_informational(cx)).await {
        on_interim(interim);
    }
    response.await
}

/// Sends `body` until its end, or until the backend wants no more of it.
async fn upload(mut body: ProxyBody, stream: &mut SendStream<Bytes>) {
    // An error means that the stream has ended, which the response tells too.
    let _ended = try_upload(&mut body, stream).await;
}

async fn try_upload(body: &mut ProxyBody, stream: &mut SendStream<Bytes>) -> Result<(), h2::Error> {
    loop {
        let frame = std::future::poll_fn(|cx| {
            if let Poll::Ready(reset) = stream.poll_reset(cx) {
                return Poll::Ready(Err(reset.map_or_else(|error| error, h2::Error::from)));
            }
            Pin::new(&mut *body).poll_frame(cx).map(Ok)
        })
        .await?;
        let frame = match frame {
            Some(Ok(frame)) => frame,
            Some(Err(_broken_off)) => {
                stream.send_reset(Reason::INTERNAL_ERROR);
                return Ok(());
            }
            None => return stream.send_data(Bytes::new(), true),
        };
        match frame.into_data() {
            Ok(data) => {
                let is_last = body.is_end_stream();
                if !data.is_empty() {
                    // `h2` asks for the rest itself. Room that is reserved before there
                    // is data would be missing for others.
                    stream.reserve_capacity(1);
                    std::future::poll_fn(|cx| poll_room(stream, cx)).await?;
                }
                stream.send_data(data, is_last)?;
                if is_last {
                    return Ok(());
                }
            }
            Err(frame) => {
                if let Ok(trailers) = frame.into_trailers() {
                    return stream.send_trailers(trailers);
                }
            }
        }
    }
}

/// Waits until some of the capacity that was reserved is there.
fn poll_room(stream: &mut SendStream<Bytes>, cx: &mut Context<'_>) -> Poll<Result<(), h2::Error>> {
    while stream.capacity() == 0 {
        // `None` means that nothing can be sent any more.
        ready!(stream.poll_capacity(cx)).unwrap_or_else(|| Err(Reason::STREAM_CLOSED.into()))?;
    }
    Poll::Ready(Ok(()))
}

/// The body of a response, or the tunnel that it opens.
#[derive(Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct Http2ResponseBody {
    stream: RecvStream,
    /// How much of the declared length is still to come.
    left: Option<u64>,
    has_all_data: bool,
    /// The way to the backend, if it accepted a CONNECT request.
    tunnel: Option<SendStream<Bytes>>,
}

impl Http2ResponseBody {
    fn of(response: Response<RecvStream>, tunnel: Option<SendStream<Bytes>>) -> Response<Self> {
        let left = declared_length(response.headers());
        let is_accepted = response.status().is_success();
        let tunnel = tunnel.and_then(|mut stream| {
            if is_accepted {
                return Some(stream);
            }
            // There is nothing to send. If the stream has ended, that is known.
            let _ended = stream.send_data(Bytes::new(), true);
            None
        });
        response.map(|stream| Self {
            stream,
            left,
            has_all_data: false,
            tunnel,
        })
    }

    /// The tunnel, if the backend opened one.
    pub(crate) fn into_tunnel(self) -> Option<Http2Tunnel> {
        Some(Http2Tunnel {
            to_backend: self.tunnel?,
            from_backend: self.stream,
            unread: Bytes::new(),
            is_shut: false,
        })
    }
}

/// `h2` checks the length, so this is only a hint.
fn declared_length(headers: &HeaderMap) -> Option<u64> {
    let length = headers.get(header::CONTENT_LENGTH)?;
    length.to_str().ok()?.parse().ok()
}

impl Body for Http2ResponseBody {
    type Data = Bytes;
    type Error = h2::Error;

    #[inline]
    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, h2::Error>>> {
        let this = self.get_mut();
        if !this.has_all_data {
            if let Some(data) = ready!(this.stream.poll_data(cx)) {
                let data = data?;
                this.stream.flow_control().release_capacity(data.len())?;
                let length = ferric_core::cast::usize_to_u64(data.len());
                this.left = this.left.map(|left| left.saturating_sub(length));
                return Poll::Ready(Some(Ok(Frame::data(data))));
            }
            this.has_all_data = true;
        }
        let trailers = ready!(this.stream.poll_trailers(cx))?;
        Poll::Ready(trailers.map(|trailers| Ok(Frame::trailers(trailers))))
    }

    #[inline]
    fn is_end_stream(&self) -> bool {
        self.stream.is_end_stream()
    }

    /// The answer to a `HEAD` request declares a length, but has no body.
    #[inline]
    fn size_hint(&self) -> SizeHint {
        if self.is_end_stream() {
            return SizeHint::with_exact(0);
        }
        self.left.map_or_default(SizeHint::with_exact)
    }
}

/// The bytes of a tunnel to the backend.
///
/// Dropping it before the end of either side resets the stream, so that the backend
/// does not take what it got for all there is.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct Http2Tunnel {
    to_backend: SendStream<Bytes>,
    from_backend: RecvStream,
    unread: Bytes,
    is_shut: bool,
}

impl Http2Tunnel {
    /// Ends both directions with an error.
    pub(crate) fn abort(mut self, reason: Reason) {
        self.to_backend.send_reset(reason);
    }
}

fn io_error(error: h2::Error) -> io::Error {
    if error.is_io()
        && let Some(error) = error.into_io()
    {
        return error;
    }
    io::ErrorKind::ConnectionReset.into()
}

impl AsyncRead for Http2Tunnel {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while this.unread.is_empty() {
            match ready!(this.from_backend.poll_data(cx)) {
                Some(data) => this.unread = data.map_err(io_error)?,
                None => return Poll::Ready(Ok(())),
            }
        }
        let length = this.unread.len().min(buf.remaining());
        buf.put_slice(&this.unread.split_to(length));
        let released = this.from_backend.flow_control().release_capacity(length);
        Poll::Ready(released.map_err(io_error))
    }
}

impl AsyncWrite for Http2Tunnel {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let stream = &mut self.get_mut().to_backend;
        stream.reserve_capacity(buf.len().min(TUNNEL_WRITE));
        ready!(poll_room(stream, cx)).map_err(io_error)?;
        let data = Bytes::copy_from_slice(buf.take(stream.capacity()).chunk());
        let length = data.len();
        let sent = stream.send_data(data, false);
        Poll::Ready(sent.map(|()| length).map_err(io_error))
    }

    /// The task of the connection sends what is there.
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.is_shut {
            return Poll::Ready(Ok(()));
        }
        this.is_shut = true;
        let sent = this.to_backend.send_data(Bytes::new(), true);
        Poll::Ready(sent.map_err(io_error))
    }
}

#[cfg(test)]
mod tests;
