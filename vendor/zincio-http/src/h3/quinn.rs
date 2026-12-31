//! `quinn` transport adapter (behind the `h3-quinn` feature).
//!
//! Implements the transport traits of [`crate::h3::transport`] over the real
//! `quinn` 0.11 API, keeping the native HTTP/3 logic 100% quinn-free. The
//! mapping is mechanical:
//!
//! - [`quinn::Connection`] ↔ [`transport::Connection`]: `open_uni`/
//!   `accept_uni`/`accept_bi` are driven through persistent `stream::unfold`
//!   futures. The quinn accept/open futures are stateful: each poll
//!   registers a waiter that must stay alive across polls, so creating a
//!   fresh future every poll loses wakeups. The `unfold` streams keep one
//!   in-flight future for the adapter's whole lifetime, `close` for
//!   `poll_shutdown`, `side()` for stream-id parity, `handshake_data()` for
//!   handshake state.
//! - `quinn` uni streams are half-open: `open_uni` yields a write-only
//!   [`quinn::SendStream`] and `accept_uni` a read-only [`quinn::RecvStream`].
//!   The HTTP/3 layer needs both halves on one `UniStream` handle, so the
//!   adapter maps them onto an internal enum (see `UniStream`).
//! - `RecvStream::poll_recv` polls `read_chunk(usize::MAX, true)`, which
//!   returns the received chunks in order and without a copy.
//! - `SendStream::poll_send` must consume its whole buffer, so partial
//!   `poll_write` results are staged in an internal `BytesMut` remainder.
//!
//! Error mapping follows RFC 9114 Section 8.1 semantics: application close
//! codes and stream errors carry their wire `u64` codes, everything else
//! degenerates to [`TransportError::Transport`].

use std::{
    future::Future,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use bytes::Bytes;
use futures_util::{Stream, StreamExt, ready, stream};

use crate::h3::error::TransportError;
use crate::h3::transport::{
    self, Accept, BidiStream as BidiStreamTrait, OpenRequests, OpenStreams, OpeningRequest,
    RecvStream as RecvStreamTrait, SendStream as SendStreamTrait, UniStream as UniStreamTrait,
};

/// An infinite stream of `quinn` accept/open outcomes.
type BoxStream<T> = Pin<Box<dyn Stream<Item = T> + std::marker::Send + 'static>>;
type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + std::marker::Send + 'static>>;

type AcceptBiItem = Result<(quinn::SendStream, quinn::RecvStream), quinn::ConnectionError>;
type AcceptUniItem = Result<quinn::RecvStream, quinn::ConnectionError>;
type OpenUniItem = Result<quinn::SendStream, quinn::ConnectionError>;

/// A `quinn` connection adapted to the HTTP/3 transport traits.
///
/// Wraps a[`quinn::Connection`]; clone the underlying connection and adapt
/// each side independently as needed.
pub struct Connection {
    conn: quinn::Connection,
    /// Persistent `accept_bi` futures.
    ///
    /// The quinn futures are stateful: a poll registers a waiter which must
    /// stay alive across polls, otherwise a wakeup arriving between polls is
    /// lost and the accept never completes. The `unfold` streams keep one
    /// future alive for the lifetime of the adapter.
    accept_bi: BoxStream<AcceptBiItem>,
    accept_uni: BoxStream<AcceptUniItem>,
    /// Lazily created the first time a stream is opened.
    open_uni: Option<BoxStream<OpenUniItem>>,
}

impl Connection {
    /// Adapts an established `quinn` connection.
    ///
    /// The given connection must already have completed its handshake (for
    /// example `Connecting::await` on the client side, or awaiting an
    /// `Incoming` on the server side).
    #[inline]
    #[must_use]
    pub fn new(conn: quinn::Connection) -> Self {
        let accept_bi = Box::pin(stream::unfold(conn.clone(), |conn| async move {
            Some((conn.accept_bi().await, conn))
        }));
        let accept_uni = Box::pin(stream::unfold(conn.clone(), |conn| async move {
            Some((conn.accept_uni().await, conn))
        }));
        Self {
            conn,
            accept_bi,
            accept_uni,
            open_uni: None,
        }
    }

    /// The reason the connection was closed, if it has been.
    ///
    /// Exposes the raw `quinn` close reason, of which [`TransportError`] keeps
    /// only the application close code (diagnostics, tests).
    #[inline]
    #[must_use]
    pub fn close_reason(&self) -> Option<quinn::ConnectionError> {
        self.conn.close_reason()
    }
}

/// Opens request streams on a `quinn` connection of a client.
#[derive(Clone, Debug)]
pub struct RequestOpener(quinn::Connection);

impl RequestOpener {
    #[inline]
    #[must_use]
    pub const fn new(conn: quinn::Connection) -> Self {
        Self(conn)
    }
}

impl OpenRequests for RequestOpener {
    fn open(&self) -> OpeningRequest {
        let conn = self.0.clone();
        Box::pin(async move {
            let (send, recv) = conn.open_bi().await.map_err(map_connection_error)?;
            let stream: Box<dyn BidiStreamTrait> = Box::new(BidiStream {
                send: Send::new(send),
                recv: Recv::new(recv),
            });
            Ok(stream)
        })
    }
}

impl transport::WebTransport for RequestOpener {
    fn has_datagrams(&self) -> bool {
        self.0.max_datagram_size().is_some()
    }

    fn has_reliable_resets(&self) -> bool {
        self.0.peer_supports_reset_at()
    }

    fn open_bidi(&self) -> OpeningRequest {
        self.open()
    }

    fn open_uni(&self) -> BoxFuture<Result<Box<dyn UniStreamTrait>, TransportError>> {
        let conn = self.0.clone();
        Box::pin(async move {
            let stream = conn.open_uni().await.map_err(map_connection_error)?;
            let stream: Box<dyn UniStreamTrait> = Box::new(UniStream::Send(Send::new(stream)));
            Ok(stream)
        })
    }

    fn send_datagram(&self, datagram: Bytes) {
        // A datagram that does not fit, or comes after the end, is lost like any other.
        let _lost = self.0.send_datagram(datagram);
    }

    fn read_datagram(&self) -> transport::ReadingDatagram {
        let conn = self.0.clone();
        Box::pin(async move { conn.read_datagram().await.map_err(map_connection_error) })
    }
}

impl OpenStreams for Connection {
    #[inline]
    fn poll_open_uni(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Box<dyn UniStreamTrait>, TransportError>> {
        let stream = self.open_uni.get_or_insert_with(|| {
            let conn = self.conn.clone();
            Box::pin(stream::unfold(conn, |conn| async move {
                Some((conn.open_uni().await, conn))
            }))
        });
        match ready!(stream.poll_next_unpin(cx)) {
            Some(Ok(stream)) => Poll::Ready(Ok(Box::new(UniStream::Send(Send::new(stream))))),
            Some(Err(err)) => Poll::Ready(Err(map_connection_error(err))),
            None => Poll::Ready(Err(TransportError::Other)),
        }
    }
}

impl Accept for Connection {
    #[inline]
    fn poll_accept(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Box<dyn BidiStreamTrait>, TransportError>> {
        match ready!(self.accept_bi.as_mut().poll_next_unpin(cx)) {
            Some(Ok((send, recv))) => Poll::Ready(Ok(Box::new(BidiStream {
                send: Send::new(send),
                recv: Recv::new(recv),
            }))),
            Some(Err(err)) => Poll::Ready(Err(map_connection_error(err))),
            None => Poll::Ready(Err(TransportError::Other)),
        }
    }

    #[inline]
    fn poll_accept_uni(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Box<dyn UniStreamTrait>, TransportError>> {
        match ready!(self.accept_uni.as_mut().poll_next_unpin(cx)) {
            Some(Ok(stream)) => Poll::Ready(Ok(Box::new(UniStream::Recv(Recv::new(stream))))),
            Some(Err(err)) => Poll::Ready(Err(map_connection_error(err))),
            None => Poll::Ready(Err(TransportError::Other)),
        }
    }
}

impl transport::Connection for Connection {
    #[inline]
    fn is_handshake_complete(&self) -> bool {
        self.conn.handshake_data().is_some()
    }

    fn webtransport(&self) -> Option<Arc<dyn transport::WebTransport>> {
        Some(Arc::new(RequestOpener::new(self.conn.clone())))
    }

    #[inline]
    fn poll_shutdown(
        &mut self,
        _cx: &mut Context<'_>,
        error_code: u64,
    ) -> Poll<Result<(), TransportError>> {
        let Ok(code) = quinn::VarInt::from_u64(error_code) else {
            return Poll::Ready(Err(TransportError::Other));
        };
        // quinn's `close` is synchronous and idempotent; it sends
        // CONNECTION_CLOSE immediately.
        self.conn.close(code, b"");
        Poll::Ready(Ok(()))
    }
}

/// The send half of a QUIC stream, adapted to [`SendStreamTrait`].
pub(super) struct Send {
    stream: quinn::SendStream,
    /// How much of the slice that the caller passes was already taken.
    ///
    /// quinn may take only a part of it before the flow-control window is
    /// exhausted. The caller then passes the same slice until it gets `Ready`
    /// ([`SendStreamTrait::poll_send`]).
    taken: usize,
    bytes_sent: u64,
    stopped_future: Option<BoxFuture<Result<Option<quinn::VarInt>, quinn::StoppedError>>>,
}

impl Send {
    #[inline]
    fn new(stream: quinn::SendStream) -> Self {
        Self {
            stream,
            taken: 0,
            bytes_sent: 0,
            stopped_future: None,
        }
    }

    #[inline]
    fn id(&self) -> u64 {
        self.stream.id().into()
    }

    #[inline]
    fn poll_send(&mut self, cx: &mut Context<'_>, data: &[u8]) -> Poll<Result<(), TransportError>> {
        while let Some(rest) = data.get(self.taken..).filter(|rest| !rest.is_empty()) {
            // quinn writes a part that is not empty, or registers the waker.
            let written =
                ready!(Pin::new(&mut self.stream).poll_write(cx, rest)).map_err(map_write_error)?;
            debug_assert!(written > 0);
            self.taken = self.taken.saturating_add(written);
            self.bytes_sent = self.bytes_sent.saturating_add(written as u64);
        }
        self.taken = 0;
        Poll::Ready(Ok(()))
    }

    #[inline]
    fn set_priority(&self, priority: i32) {
        // Fails only on a stream that has ended.
        let _already_ended = self.stream.set_priority(priority);
    }

    #[inline]
    fn poll_stopped(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), TransportError>> {
        let stopped = self
            .stopped_future
            .get_or_insert_with(|| Box::pin(self.stream.stopped()));
        let result = ready!(stopped.as_mut().poll(cx));
        // A future must not be polled again after it completed.
        self.stopped_future = None;
        Poll::Ready(match result {
            Ok(None) => Ok(()),
            Ok(Some(code)) => Err(TransportError::Stopped {
                code: code.into_inner(),
            }),
            Err(quinn::StoppedError::ConnectionLost(err)) => Err(map_connection_error(err)),
            Err(quinn::StoppedError::ZeroRttRejected) => Err(TransportError::Transport),
        })
    }

    #[inline]
    fn poll_finish(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), TransportError>> {
        // quinn's `finish` is synchronous; its only failure mode is an
        // already-finished or reset stream, which is not an error for the
        // caller.
        let _already_ended = self.stream.finish();
        Poll::Ready(Ok(()))
    }

    #[inline]
    fn poll_reset(&mut self, _cx: &mut Context<'_>, code: u64) -> Poll<Result<(), TransportError>> {
        let Ok(code) = quinn::VarInt::from_u64(code) else {
            return Poll::Ready(Err(TransportError::Other));
        };
        if self.stream.reset(code).is_err() {
            return Poll::Ready(Err(TransportError::Other));
        }
        Poll::Ready(Ok(()))
    }
}

impl Send {
    /// Without the extension on the side of the peer, the reset delivers nothing.
    fn poll_reset_at(
        &mut self,
        cx: &mut Context<'_>,
        code: u64,
        reliable_size: u64,
    ) -> Poll<Result<(), TransportError>> {
        let Ok(wire_code) = quinn::VarInt::from_u64(code) else {
            return Poll::Ready(Err(TransportError::Other));
        };
        match self.stream.reset_at(wire_code, reliable_size) {
            Ok(()) => Poll::Ready(Ok(())),
            Err(_) => self.poll_reset(cx, code),
        }
    }
}

/// The receive half of a QUIC stream, adapted to [`RecvStreamTrait`].
pub(super) struct Recv(quinn::RecvStream);

impl Recv {
    #[inline]
    const fn new(stream: quinn::RecvStream) -> Self {
        Self(stream)
    }

    #[inline]
    fn id(&self) -> u64 {
        self.0.id().into()
    }

    #[inline]
    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<Result<Option<Bytes>, TransportError>> {
        // A new future for each poll loses no wake-up: quinn keeps the waker
        // of a blocked reader with the connection, not in the future. So the
        // stream stays at hand for `stop_sending`.
        let read = std::pin::pin!(self.0.read_chunk(usize::MAX, true));
        read.poll(cx)
            .map_ok(|chunk| chunk.map(|chunk| chunk.bytes))
            .map_err(map_read_error)
    }

    #[inline]
    fn stop_sending(&mut self, code: u64) -> Result<(), TransportError> {
        let code = quinn::VarInt::from_u64(code).map_err(|_| TransportError::Other)?;
        self.0.stop(code).map_err(|_| TransportError::Other)
    }
}

/// A bidirectional QUIC stream (an HTTP/3 request stream).
pub(super) struct BidiStream {
    send: Send,
    recv: Recv,
}

impl RecvStreamTrait for BidiStream {
    #[inline]
    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<Result<Option<Bytes>, TransportError>> {
        self.recv.poll_recv(cx)
    }

    #[inline]
    fn id(&self) -> u64 {
        self.send.id()
    }
}

impl SendStreamTrait for BidiStream {
    #[inline]
    fn poll_send(&mut self, cx: &mut Context<'_>, data: &[u8]) -> Poll<Result<(), TransportError>> {
        self.send.poll_send(cx, data)
    }

    #[inline]
    fn bytes_sent(&self) -> u64 {
        self.send.bytes_sent
    }

    #[inline]
    fn set_priority(&mut self, priority: i32) {
        self.send.set_priority(priority);
    }

    #[inline]
    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), TransportError>> {
        self.send.poll_finish(cx)
    }

    #[inline]
    fn poll_stopped(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), TransportError>> {
        self.send.poll_stopped(cx)
    }

    #[inline]
    fn poll_reset(&mut self, cx: &mut Context<'_>, code: u64) -> Poll<Result<(), TransportError>> {
        self.send.poll_reset(cx, code)
    }

    #[inline]
    fn poll_reset_at(
        &mut self,
        cx: &mut Context<'_>,
        code: u64,
        reliable_size: u64,
    ) -> Poll<Result<(), TransportError>> {
        self.send.poll_reset_at(cx, code, reliable_size)
    }

    #[inline]
    fn poll_stop_sending(
        &mut self,
        _cx: &mut Context<'_>,
        code: u64,
    ) -> Poll<Result<(), TransportError>> {
        // `STOP_SENDING` is a direction-specific frame: on a bidirectional
        // stream it asks the peer to stop sending in *our* receive
        // direction, which is the receive half's job in quinn.
        Poll::Ready(self.recv.stop_sending(code))
    }
}

impl BidiStreamTrait for BidiStream {}

/// A unidirectional QUIC stream (control stream, QPACK encoder/decoder
/// streams, and any extension stream types).
///
/// The HTTP/3 layer observes both directions through this handle even though
/// quinn's uni streams are half-open: streams we opened are write-only
/// ([`UniStream::Send`]) and streams we accepted are read-only
/// ([`UniStream::Recv`]). Operations in the wrong direction surface a
/// [`TransportError::Transport`].
pub(super) enum UniStream {
    /// A stream this endpoint opened: write-only.
    Send(Send),
    /// A stream the peer opened: read-only.
    Recv(Recv),
}

impl RecvStreamTrait for UniStream {
    #[inline]
    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<Result<Option<Bytes>, TransportError>> {
        match self {
            Self::Recv(recv) => recv.poll_recv(cx),
            Self::Send(_) => Poll::Ready(Err(TransportError::Transport)),
        }
    }

    #[inline]
    fn id(&self) -> u64 {
        match self {
            Self::Send(send) => send.id(),
            Self::Recv(recv) => recv.id(),
        }
    }
}

impl SendStreamTrait for UniStream {
    #[inline]
    fn poll_send(&mut self, cx: &mut Context<'_>, data: &[u8]) -> Poll<Result<(), TransportError>> {
        match self {
            Self::Send(send) => send.poll_send(cx, data),
            Self::Recv(_) => Poll::Ready(Err(TransportError::Transport)),
        }
    }

    #[inline]
    fn bytes_sent(&self) -> u64 {
        match self {
            Self::Send(send) => send.bytes_sent,
            Self::Recv(_) => 0,
        }
    }

    #[inline]
    fn set_priority(&mut self, priority: i32) {
        match self {
            Self::Send(send) => send.set_priority(priority),
            Self::Recv(_) => {}
        }
    }

    #[inline]
    fn poll_stopped(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), TransportError>> {
        match self {
            Self::Send(send) => send.poll_stopped(cx),
            Self::Recv(_) => Poll::Ready(Err(TransportError::Transport)),
        }
    }

    #[inline]
    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), TransportError>> {
        match self {
            Self::Send(send) => send.poll_finish(cx),
            Self::Recv(_) => Poll::Ready(Err(TransportError::Transport)),
        }
    }

    #[inline]
    fn poll_reset(&mut self, cx: &mut Context<'_>, code: u64) -> Poll<Result<(), TransportError>> {
        match self {
            Self::Send(send) => send.poll_reset(cx, code),
            Self::Recv(_) => Poll::Ready(Err(TransportError::Transport)),
        }
    }

    #[inline]
    fn poll_reset_at(
        &mut self,
        cx: &mut Context<'_>,
        code: u64,
        reliable_size: u64,
    ) -> Poll<Result<(), TransportError>> {
        match self {
            Self::Send(send) => send.poll_reset_at(cx, code, reliable_size),
            Self::Recv(_) => Poll::Ready(Err(TransportError::Transport)),
        }
    }

    #[inline]
    fn poll_stop_sending(
        &mut self,
        _cx: &mut Context<'_>,
        code: u64,
    ) -> Poll<Result<(), TransportError>> {
        match self {
            Self::Recv(recv) => Poll::Ready(recv.stop_sending(code)),
            Self::Send(_) => Poll::Ready(Err(TransportError::Transport)),
        }
    }
}

impl UniStreamTrait for UniStream {}

#[inline]
fn map_connection_error(err: quinn::ConnectionError) -> TransportError {
    match err {
        quinn::ConnectionError::ApplicationClosed(close) => TransportError::Closed {
            code: close.error_code.into_inner(),
        },
        quinn::ConnectionError::TimedOut => TransportError::Timeout,
        // These carry no application error code.
        quinn::ConnectionError::VersionMismatch
        | quinn::ConnectionError::TransportError(_)
        | quinn::ConnectionError::ConnectionClosed(_)
        | quinn::ConnectionError::Reset
        | quinn::ConnectionError::LocallyClosed
        | quinn::ConnectionError::CidsExhausted => TransportError::Transport,
    }
}

#[inline]
fn map_read_error(err: quinn::ReadError) -> TransportError {
    match err {
        quinn::ReadError::Reset(code) => TransportError::Reset {
            code: code.into_inner(),
        },
        quinn::ReadError::ConnectionLost(err) => map_connection_error(err),
        // The stream was stopped, finished, or reset before any read.
        quinn::ReadError::ClosedStream => TransportError::Closed { code: 0 },
        // The adapter only performs ordered reads, so the first cannot arise.
        quinn::ReadError::IllegalOrderedRead | quinn::ReadError::ZeroRttRejected => {
            TransportError::Transport
        }
    }
}

#[inline]
fn map_write_error(err: quinn::WriteError) -> TransportError {
    match err {
        quinn::WriteError::Stopped(code) => TransportError::Stopped {
            code: code.into_inner(),
        },
        quinn::WriteError::ConnectionLost(err) => map_connection_error(err),
        // The stream was finished or reset locally before the write.
        quinn::WriteError::ClosedStream => TransportError::Closed { code: 0 },
        quinn::WriteError::ZeroRttRejected => TransportError::Transport,
    }
}
