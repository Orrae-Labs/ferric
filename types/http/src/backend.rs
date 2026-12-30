//! What proxies need for the messages of HTTP backends: limits on what a response
//! takes in memory while its client does not read it, interim responses, and the
//! bodies that `hyper` would leave out.

use std::io::{self, IoSlice};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use ferric_core::cast::u32_to_usize;
use http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use http_body_util::BodyExt as _;
use http_body_util::combinators::UnsyncBoxBody;
use hyper::body::{Body as _, Frame};
use hyper::client::conn::http2;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, ReadBuf, Take};
use zincio_hyper::ZincioExecutor;

use crate::connection::remove_response_connection_fields;

/// How much of one HTTP/2 response a backend may send ahead of its client.
///
/// A response gets at most this much through in each round trip to the backend, so
/// a smaller window makes downloads from distant backends slower.
const STREAM_WINDOW: u32 = 512 * 1024;

/// How many streams may be open on an HTTP/2 connection to a backend.
///
/// This holds even if the backend allows more. All of them together can then not
/// use up the window of the connection, so that clients which read nothing never
/// stop another response.
pub const MAX_STREAMS: usize = u32_to_usize(STREAM_COUNT);

const STREAM_COUNT: u32 = 1024;

/// The windows of all streams together.
const CONNECTION_WINDOW: u32 = STREAM_COUNT * STREAM_WINDOW;

/// `hyper` doubles its buffer of 64 KiB when a read fills it, so this is one
/// octet less.
const READ_LIMIT: u64 = 64 * 1024 - 1;

#[must_use]
pub fn http2_builder() -> http2::Builder<ZincioExecutor> {
    let mut builder = http2::Builder::new(ZincioExecutor);
    builder
        .initial_stream_window_size(STREAM_WINDOW)
        .initial_connection_window_size(CONNECTION_WINDOW);
    builder
}

/// Gives each interim response of an HTTP/1 backend to `relay`, which sends it to the
/// client. A proxy must do that (RFC 9110 section 15.2).
///
/// Call it for a `request` that is about to be sent. `100 Continue` is left out,
/// because the HTTP server sends it itself. The fields of the connection to the
/// backend are removed.
// FIXME: Interim responses of HTTP/2 backends are lost, because the client of
// `hyper` 1 drops them without a call.
pub fn on_interim_response<B>(
    request: &mut http::Request<B>,
    relay: impl Fn(StatusCode, HeaderMap) + Send + Sync + 'static,
) {
    hyper::ext::on_informational(request, move |response| {
        relay_interim_response(response.status(), response.headers().clone(), &relay);
    });
}

/// Gives one interim response of a backend to `relay`, as [`on_interim_response`] does.
pub fn relay_interim_response(
    status: StatusCode,
    mut headers: HeaderMap,
    relay: impl Fn(StatusCode, HeaderMap),
) {
    if status == StatusCode::CONTINUE {
        return;
    }
    remove_response_connection_fields(status, &mut headers);
    relay(status, headers);
}

/// How long the first part of a body may take before a proxy takes it that there is one.
/// The same as in the reverse proxy of Go.
const FIRST_FRAME_TIMEOUT: Duration = Duration::from_millis(200);

type BodyFrame = io::Result<Frame<Bytes>>;

/// A body whose first frame has been read already.
struct PeekedBody {
    first: Option<BodyFrame>,
    rest: UnsyncBoxBody<Bytes, io::Error>,
}

impl hyper::body::Body for PeekedBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<BodyFrame>> {
        if let Some(first) = self.first.take() {
            return Poll::Ready(Some(first));
        }
        Pin::new(&mut self.rest).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.first.is_none() && self.rest.is_end_stream()
    }
}

/// Whether the client sends content in `body`, and the body to send on. Without an
/// answer in time, it may.
///
/// Over HTTP/2 and HTTP/3, the end of a request can come after its header fields.
#[expect(
    clippy::future_not_send,
    reason = "zincio timers belong to one thread-per-core runtime and never move between threads"
)]
pub async fn peek_content(
    mut body: UnsyncBoxBody<Bytes, io::Error>,
) -> (bool, UnsyncBoxBody<Bytes, io::Error>) {
    if body.is_end_stream() {
        return (false, body);
    }
    match zincio::time::timeout(FIRST_FRAME_TIMEOUT, body.frame()).await {
        Ok(None) => {
            let empty = http_body_util::Empty::new().map_err(|never| match never {});
            (false, empty.boxed_unsync())
        }
        Ok(first) => (true, PeekedBody { first, rest: body }.boxed_unsync()),
        Err(_) => (true, body),
    }
}

/// Makes `hyper` send the body of a `GET` or `HEAD` request without a declared
/// length to an HTTP/1.1 backend, which it would leave out. Returns the body to send.
///
/// Backends that expect no body there should not get an empty one, so this waits
/// a moment for the end.
#[expect(
    clippy::future_not_send,
    reason = "zincio timers belong to one thread-per-core runtime and never move between threads"
)]
pub async fn announce_unusual_body(
    method: &Method,
    headers: &mut HeaderMap,
    body: UnsyncBoxBody<Bytes, io::Error>,
) -> UnsyncBoxBody<Bytes, io::Error> {
    let is_announced = headers.contains_key(header::CONTENT_LENGTH)
        || headers.contains_key(header::TRANSFER_ENCODING);
    if is_announced || !matches!(*method, Method::GET | Method::HEAD) {
        return body;
    }
    let (has_content, body) = peek_content(body).await;
    if has_content {
        headers.insert(
            header::TRANSFER_ENCODING,
            HeaderValue::from_static("chunked"),
        );
    }
    body
}

/// An HTTP/1 connection to a backend that gives `hyper` at most 64 KiB at once.
///
/// `hyper` reads more and more at once from a fast backend, and hands each read
/// over as one piece of the body, of which some wait for the client. Its own
/// setting, `max_buf_size`, would limit the headers of a response too. They may
/// have about 400 KiB.
pub struct BoundedReads<I>(Take<I>);

impl<I: AsyncRead> BoundedReads<I> {
    pub fn new(io: I) -> Self {
        Self(io.take(READ_LIMIT))
    }
}

impl<I: AsyncRead + Unpin> AsyncRead for BoundedReads<I> {
    #[inline]
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let io = &mut self.get_mut().0;
        // The limit is for each read, not for all of them.
        io.set_limit(READ_LIMIT);
        Pin::new(io).poll_read(cx, buf)
    }
}

impl<I: AsyncRead + AsyncWrite + Unpin> AsyncWrite for BoundedReads<I> {
    #[inline]
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(self.get_mut().0.get_mut()).poll_write(cx, buf)
    }

    #[inline]
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(self.get_mut().0.get_mut()).poll_write_vectored(cx, bufs)
    }

    #[inline]
    fn is_write_vectored(&self) -> bool {
        self.0.get_ref().is_write_vectored()
    }

    #[inline]
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.get_mut().0.get_mut()).poll_flush(cx)
    }

    #[inline]
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.get_mut().0.get_mut()).poll_shutdown(cx)
    }
}
