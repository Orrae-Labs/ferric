//! Limits on what a response of an HTTP backend takes in memory while its client
//! does not read it.

use std::io::{self, IoSlice};
use std::pin::Pin;
use std::task::{Context, Poll};

use http::{HeaderMap, StatusCode};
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
pub const MAX_STREAMS: usize = 1024;

/// The windows of all streams together.
const CONNECTION_WINDOW: u32 = 1024 * STREAM_WINDOW;
const _: () = assert!(MAX_STREAMS == 1024, "the window has room for all streams");

/// `hyper` doubles its buffer of 64 KiB when a read fills it, so this is one
/// octet less.
const READ_LIMIT: u64 = 64 * 1024 - 1;

/// The settings for HTTP/2 connections to backends.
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
        let status = response.status();
        if status == StatusCode::CONTINUE {
            return;
        }
        let mut headers = response.headers().clone();
        remove_response_connection_fields(status, &mut headers);
        relay(status, headers);
    });
}

/// An HTTP/1 connection to a backend that gives `hyper` at most 64 KiB at once.
///
/// `hyper` reads more and more at once from a fast backend, and hands each read
/// over as one piece of the body, of which some wait for the client. Its own
/// setting, `max_buf_size`, would limit the headers of a response too. They may
/// have about 400 KiB.
pub struct BoundedReads<I>(Take<I>);

impl<I: AsyncRead> BoundedReads<I> {
    /// Limits the reads from `io`.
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
