use std::{
    future::Future,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use bytes::BufMut;
use futures_util::FutureExt;
use http::Request;
use http_body::Body;
use parking_lot::Mutex;
use send_wrapper::SendWrapper;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::early_hints::RequestLink;

/// Represents a successfully upgraded HTTP connection.
///
/// After a successful HTTP upgrade handshake (e.g. WebSocket or HTTP/2
/// cleartext), the original TCP stream is handed off as an [`Upgraded`] value.
/// It implements both [`AsyncRead`] and [`AsyncWrite`], so it can be used as a
/// plain async I/O object by the protocol taking over the connection.
///
/// Any bytes that were already read from the socket as part of the HTTP request
/// but not yet consumed are prepended to the read stream via the `leftover`
/// buffer, ensuring no data is lost during the transition.
pub struct Upgraded {
    io: SendWrapper<Box<dyn UpgradedIo>>,
    leftover: Option<bytes::Bytes>,
    has_ended: bool,
    /// Tells the task of an HTTP/2 or HTTP/3 stream to reset it once this is dropped.
    is_aborted: Option<Arc<AtomicBool>>,
    /// Whether that is because of what the peer sent.
    #[cfg(feature = "h3")]
    is_malformed: Option<Arc<AtomicBool>>,
    #[cfg(feature = "h3")]
    client_left: Option<tokio_util::sync::CancellationToken>,
}

/// The connection's own I/O, kept as its type so [`Upgraded::downcast`] can
/// hand it back.
trait UpgradedIo: AsyncRead + AsyncWrite + Unpin {
    fn into_any(self: Box<Self>) -> Box<dyn std::any::Any>;
    fn is_a(&self, type_id: std::any::TypeId) -> bool;
}

impl<T: AsyncRead + AsyncWrite + Unpin + 'static> UpgradedIo for T {
    #[inline]
    fn into_any(self: Box<Self>) -> Box<dyn std::any::Any> {
        self
    }

    #[inline]
    fn is_a(&self, type_id: std::any::TypeId) -> bool {
        std::any::TypeId::of::<T>() == type_id
    }
}

impl Upgraded {
    #[inline]
    pub(super) fn new(
        io: impl AsyncRead + AsyncWrite + Unpin + 'static,
        leftover: Option<bytes::Bytes>,
    ) -> Self {
        Self {
            io: SendWrapper::new(Box::new(io)),
            leftover,
            has_ended: false,
            is_aborted: None,
            #[cfg(feature = "h3")]
            is_malformed: None,
            #[cfg(feature = "h3")]
            client_left: None,
        }
    }

    /// An upgraded stream, whose task looks at `is_aborted` when `io` is dropped.
    #[cfg(feature = "h2")]
    pub(super) fn of_stream(
        io: impl AsyncRead + AsyncWrite + Unpin + 'static,
        is_aborted: Arc<AtomicBool>,
    ) -> Self {
        Self {
            is_aborted: Some(is_aborted),
            ..Self::new(io, None)
        }
    }

    /// An upgraded HTTP/3 stream, whose task also tells when the client has left.
    #[cfg(feature = "h3")]
    pub(super) fn of_http3_stream(
        io: impl AsyncRead + AsyncWrite + Unpin + 'static,
        is_aborted: Arc<AtomicBool>,
        is_malformed: Arc<AtomicBool>,
        client_left: tokio_util::sync::CancellationToken,
    ) -> Self {
        Self {
            is_aborted: Some(is_aborted),
            is_malformed: Some(is_malformed),
            client_left: Some(client_left),
            ..Self::new(io, None)
        }
    }

    /// Resolves once the client has cancelled the tunnel or is gone, also while
    /// nobody reads or writes. What had arrived before can still be read.
    ///
    /// Only HTTP/3 tells this. For other versions, this never resolves.
    pub fn client_left(&self) -> impl Future<Output = ()> + use<> {
        #[cfg(feature = "h3")]
        let client_left = self.client_left.clone();
        async move {
            #[cfg(feature = "h3")]
            if let Some(client_left) = client_left {
                return client_left.cancelled().await;
            }
            std::future::pending::<()>().await;
        }
    }

    /// Ends a tunnel whose data did not come to its regular end, such as when the connection to the
    /// target broke off. A drop looks like a regular end to the client.
    ///
    /// The stream of a `CONNECT` is reset with `CONNECT_ERROR` (RFC 9113 section 8.5, RFC 9114
    /// section 4.4), and that of an extended `CONNECT` with `CANCEL` over HTTP/2 (RFC 8441 section
    /// 5) and `H3_REQUEST_CANCELLED` over HTTP/3 (RFC 9220 section 3). HTTP/1 has no such signal,
    /// so that its connection is only dropped.
    ///
    /// The reset comes after what was written as far as the flow-control window of an HTTP/2 client
    /// has room for it. What waits for the window can be lost, because the client may never open it.
    /// Over HTTP/3, a reset overtakes all that the client does not have yet (RFC 9000 section 3.1).
    pub fn abort(self) {
        if let Some(is_aborted) = &self.is_aborted {
            is_aborted.store(true, Ordering::Release);
        }
    }

    /// Ends a tunnel like [`abort`](Self::abort), but because of what the peer sent, such as a
    /// capsule that is not valid (RFC 9297 section 3.3).
    ///
    /// Over HTTP/3, the stream is reset with `H3_MESSAGE_ERROR`.
    #[cfg(feature = "h3")]
    pub fn abort_malformed(self) {
        if let Some(is_malformed) = &self.is_malformed {
            is_malformed.store(true, Ordering::Release);
        }
        self.abort();
    }

    /// The I/O the connection was served on, when it is a `T`, with the bytes
    /// read from it past the request and not yet read from this `Upgraded`;
    /// otherwise the `Upgraded` unchanged. For a protocol that needs the
    /// connection itself, such as one handing a kernel TLS socket to
    /// `splice`.
    ///
    /// # Errors
    ///
    /// Gives the `Upgraded` back when the I/O is not a `T`.
    ///
    /// # Panics
    ///
    /// On a thread other than the one the connection was served on, as any
    /// other use of an `Upgraded`.
    #[inline]
    pub fn downcast<T: AsyncRead + AsyncWrite + Unpin + 'static>(
        self,
    ) -> Result<(T, Option<bytes::Bytes>), Self> {
        // The boxed value's type, not the box's (which is I/O too).
        if !(**self.io).is_a(std::any::TypeId::of::<T>()) {
            return Err(self);
        }
        #[expect(
            clippy::expect_used,
            reason = "the check above looks at the same value, which `into_any` has consumed"
        )]
        let io = self
            .io
            .take()
            .into_any()
            .downcast::<T>()
            .expect("the type was checked above");
        Ok((*io, self.leftover))
    }
}

/// Whether an operation failed with an error of this kind.
fn failed_with<T>(result: &std::task::Poll<std::io::Result<T>>, kind: std::io::ErrorKind) -> bool {
    matches!(result, std::task::Poll::Ready(Err(error)) if error.kind() == kind)
}

impl AsyncRead for Upgraded {
    #[inline]
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let orig_buf_len = buf.remaining();
        if let Some(leftover) = &mut self.leftover {
            let slice_len = leftover.len().min(buf.remaining());
            let leftover_to_write = leftover.split_to(slice_len);
            buf.put(leftover_to_write);
            if leftover.is_empty() {
                self.leftover = None;
            }
            return std::task::Poll::Ready(Ok(()));
        }
        let read = Pin::new(&mut **self.io).poll_read(cx, buf);
        if failed_with(&read, std::io::ErrorKind::UnexpectedEof) {
            self.has_ended = true;
            return std::task::Poll::Ready(Ok(()));
        }
        // While more data can come, a read without data is pending.
        if matches!(read, std::task::Poll::Ready(Ok(()))) && buf.remaining() == orig_buf_len {
            self.has_ended = true;
        }
        read
    }
}

impl AsyncWrite for Upgraded {
    #[inline]
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let written = Pin::new(&mut **self.io).poll_write(cx, buf);
        if self.has_ended && failed_with(&written, std::io::ErrorKind::BrokenPipe) {
            return std::task::Poll::Ready(Ok(0));
        }
        written
    }

    #[inline]
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let flushed = Pin::new(&mut **self.io).poll_flush(cx);
        if self.has_ended && failed_with(&flushed, std::io::ErrorKind::BrokenPipe) {
            return std::task::Poll::Ready(Ok(()));
        }
        flushed
    }

    #[inline]
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let shut_down = Pin::new(&mut **self.io).poll_shutdown(cx);
        if self.has_ended && failed_with(&shut_down, std::io::ErrorKind::BrokenPipe) {
            return std::task::Poll::Ready(Ok(()));
        }
        shut_down
    }

    #[inline]
    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    #[inline]
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        Pin::new(&mut **self.io).poll_write_vectored(cx, bufs)
    }
}

#[derive(Clone)]
pub(super) struct Upgrade {
    inner: Arc<Mutex<oneshot::AsyncReceiver<Upgraded>>>,
    pub(super) link: Arc<RequestLink>,
}

impl Upgrade {
    #[inline]
    pub(super) fn new(inner: oneshot::AsyncReceiver<Upgraded>, link: Arc<RequestLink>) -> Self {
        Self {
            inner: Arc::new(Mutex::new(inner)),
            link,
        }
    }
}

impl Future for Upgrade {
    type Output = Option<Upgraded>;

    #[inline]
    fn poll(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        self.inner.lock().poll_unpin(cx).map(Result::ok)
    }
}

/// A future that resolves to an [`Upgraded`] connection once the HTTP upgrade
/// handshake has been completed by the server side.
///
/// Obtain an `OnUpgrade` by calling [`prepare_upgrade`] on an incoming
/// request. The future will yield `Some(Upgraded)` when the server has
/// finished writing the upgrade response, or `None` if the upgrade was
/// cancelled or the connection was closed before the handshake completed.
///
/// # Example
///
/// ```rust,ignore
/// if let Some(on_upgrade) = prepare_upgrade(&mut request) {
///     tokio::spawn(async move {
///         if let Some(upgraded) = on_upgrade.await {
///             // `upgraded` is now a raw async I/O stream
///         }
///     });
/// }
/// ```
pub struct OnUpgrade {
    inner: Upgrade,
}

impl Future for OnUpgrade {
    type Output = Option<Upgraded>;

    #[inline]
    fn poll(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        self.inner.poll_unpin(cx)
    }
}

/// Prepares an HTTP upgrade on the given request.
///
/// This function removes the internal `Upgrade` token from the request's
/// extensions and marks the connection as "to be upgraded". The returned
/// [`OnUpgrade`] future resolves to the raw [`Upgraded`] I/O stream after the
/// server has sent the `101 Switching Protocols` response.
///
/// Returns `None` if the request does not carry an upgrade token, which
/// happens when the connection handler was not configured to support upgrades
/// or the upgrade extension has already been consumed.
#[inline]
pub fn prepare_upgrade(req: &mut Request<impl Body>) -> Option<OnUpgrade> {
    req.extensions_mut().remove::<Upgrade>().map(|inner| {
        inner
            .link
            .upgraded
            .store(true, std::sync::atomic::Ordering::Relaxed);
        OnUpgrade { inner }
    })
}
