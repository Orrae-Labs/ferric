//! QUIC transport abstraction for the HTTP/3 implementation.
//!
//! The HTTP/3 layer (RFC 9114) is written against these traits instead of a
//! concrete QUIC stack, so any QUIC implementation can be adapted (the
//! `quinn` adapter behind the `h3-quinn` feature is one such adapter). The
//! shape mirrors the `h3` crate's `quic` module so adapters are mechanical:
//! polling only, `Unpin`, fallible operations returning
//! [`TransportError`].
//!
//! The HTTP/3 layer needs three things from a QUIC stack:
//!
//! - this endpoint's own outbound unidirectional streams (control stream,
//!   QPACK encoder/decoder streams) via [`OpenStreams`];
//! - the peer's inbound streams: request streams via [`Accept`], plus the
//!   peer's unidirectional streams (their control stream and QPACK
//!   streams), and
//! - connection-level state: handshake completion and graceful shutdown.
//!
//! Streams are consumed as trait objects (`Box<dyn BidiStream>`,
//! `Box<dyn UniStream>`): the connection driver is a single task that
//! spawns per-request tasks, so the boxes it hands off must be neither
//! generic-bound nor borrowed. QUIC stream handles are cheap to move, so
//! boxing adds no meaningful cost.

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;

use crate::h3::error::TransportError;

/// The receive half of a QUIC stream.
///
/// Polls for the next chunk of received bytes; the stream is finished when
/// `Ok(None)` is returned (the peer closed its sending side with `FIN`).
/// A `TransportError::Reset` is returned when the peer resets the stream
/// instead.
pub trait RecvStream: Unpin + Send {
    /// Polls for the next chunk of data on the stream.
    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<Result<Option<Bytes>, TransportError>>;

    /// The QUIC stream ID (RFC 9000 Section 2.1).
    ///
    /// Each bidirectional stream is a distinct HTTP/3 request stream, and
    /// the HTTP/3 layer keys QPACK state (blocked field sections, section
    /// acknowledgements) by stream ID.
    fn id(&self) -> u64;
}

/// The send half of a QUIC stream.
pub trait SendStream: Unpin + Send {
    /// Polls to send `data` on the stream, consuming it entirely.
    ///
    /// `Poll::Pending` means the stream's flow-control window is exhausted;
    /// the caller must poll again later, with the same data. More can have been
    /// added at its end. A `TransportError::Stopped` is
    /// returned when the peer sends `STOP_SENDING`.
    fn poll_send(&mut self, cx: &mut Context<'_>, data: &[u8]) -> Poll<Result<(), TransportError>>;

    /// How much of the data of all [`poll_send`](Self::poll_send) calls the
    /// transport has taken so far, also of one that is not complete.
    fn bytes_sent(&self) -> u64;

    /// Lets the data of streams with a higher priority go first. All streams begin with
    /// 0. The transport may ignore it.
    #[inline]
    fn set_priority(&mut self, _priority: i32) {}

    /// Polls until the peer stops the stream or reads the stream to
    /// completion.
    #[inline]
    fn poll_stopped(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), TransportError>> {
        Poll::Ready(Ok(()))
    }

    /// Polls to finish the sending side of the stream (`FIN`). The peer
    /// then observes `Ok(None)` from its receive side when all data is
    /// delivered.
    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), TransportError>>;

    /// Polls to reset the sending side of the stream with an application
    /// error `code` (RFC 9114 error codes), discarding buffered data.
    fn poll_reset(&mut self, cx: &mut Context<'_>, code: u64) -> Poll<Result<(), TransportError>>;

    /// Polls to reset the sending side like [`poll_reset`](Self::poll_reset), but
    /// still delivers the first `reliable_size` bytes of the stream if the transport
    /// can (`RESET_STREAM_AT`).
    fn poll_reset_at(
        &mut self,
        cx: &mut Context<'_>,
        code: u64,
        reliable_size: u64,
    ) -> Poll<Result<(), TransportError>>;

    /// Polls to stop the peer from sending on the stream (`STOP_SENDING`)
    /// with an application error `code`.
    fn poll_stop_sending(
        &mut self,
        cx: &mut Context<'_>,
        code: u64,
    ) -> Poll<Result<(), TransportError>>;
}

/// A bidirectional QUIC stream: an HTTP/3 request stream.
pub trait BidiStream: RecvStream + SendStream {}

/// A unidirectional QUIC stream: the control stream, the QPACK encoder and
/// decoder streams, and any extension stream types.
pub trait UniStream: RecvStream + SendStream {}

/// Opens outbound unidirectional streams.
///
/// The HTTP/3 layer uses this to create its control stream and QPACK
/// encoder/decoder streams.
pub trait OpenStreams {
    /// Polls the connection to open a new unidirectional stream.
    fn poll_open_uni(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Box<dyn UniStream>, TransportError>>;
}

/// Opens the request streams of a client.
pub trait OpenRequests: Send + Sync {
    /// Opens a bidirectional stream as soon as the server allows one. A future that
    /// is ready at its first poll did not have to wait.
    fn open(&self) -> OpeningRequest;
}

/// A stream that [`OpenRequests::open`] opens.
pub type OpeningRequest =
    Pin<Box<dyn Future<Output = Result<Box<dyn BidiStream>, TransportError>> + Send>>;

/// An operation of a [`WebTransport`] connection.
type Operation<T> = Pin<Box<dyn Future<Output = Result<T, TransportError>> + Send>>;

/// A datagram that [`WebTransport::read_datagram`] waits for.
pub type ReadingDatagram = Pin<Box<dyn Future<Output = Result<Bytes, TransportError>> + Send>>;

/// What WebTransport needs of a QUIC connection besides HTTP/3
/// (draft-ietf-webtrans-http3-17 Section 3.1).
pub trait WebTransport: Send + Sync {
    /// Whether both sides support datagrams.
    fn has_datagrams(&self) -> bool;

    /// Whether both sides support `RESET_STREAM_AT`.
    fn has_reliable_resets(&self) -> bool;

    /// Opens a bidirectional stream as soon as the peer allows one.
    fn open_bidi(&self) -> Operation<Box<dyn BidiStream>>;

    /// Opens a unidirectional stream as soon as the peer allows one.
    fn open_uni(&self) -> Operation<Box<dyn UniStream>>;

    /// Sends a datagram, which can get lost.
    fn send_datagram(&self, datagram: Bytes);

    /// Waits for the next datagram of the peer.
    fn read_datagram(&self) -> ReadingDatagram;
}

/// Accepts inbound streams.
///
/// Inbound streams must not be accepted out of order: the HTTP/3 layer
/// assigns meanings to unidirectional streams by stream type and to
/// request streams by stream ID (RFC 9114 Section 6), so an adapter must
/// deliver streams in the order the peer created them.
pub trait Accept {
    /// Polls for the next accepted bidirectional (request) stream.
    ///
    /// # Errors
    ///
    /// Fails with the reason of the close once the connection is closed and
    /// every stream that arrived before was accepted.
    fn poll_accept(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Box<dyn BidiStream>, TransportError>>;

    /// Polls for the next accepted unidirectional stream (the peer's
    /// control stream and QPACK streams).
    ///
    /// # Errors
    ///
    /// Fails like [`poll_accept`](Self::poll_accept).
    fn poll_accept_uni(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Box<dyn UniStream>, TransportError>>;
}

/// A QUIC connection as seen by the HTTP/3 layer.
pub trait Connection: OpenStreams + Accept {
    /// Whether the handshake has completed.
    ///
    /// The accept and handshake timeouts of the HTTP/3 layer are measured
    /// against this: a connection must not be timed out before its
    /// handshake completes.
    fn is_handshake_complete(&self) -> bool;

    /// What WebTransport needs of this connection, if the adapter has it.
    fn webtransport(&self) -> Option<Arc<dyn WebTransport>> {
        None
    }

    /// Polls to shut down the connection gracefully with an application
    /// error `code`, allowing in-flight streams to drain.
    fn poll_shutdown(
        &mut self,
        cx: &mut Context<'_>,
        error_code: u64,
    ) -> Poll<Result<(), TransportError>>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::task::noop_waker_ref;

    fn cx() -> Context<'static> {
        Context::from_waker(noop_waker_ref())
    }

    /// Minimal mock streams proving the traits are object-safe and usable
    /// through `Box<dyn ...>` the way the connection driver consumes them.
    struct Mock {
        data: Option<Bytes>,
    }

    impl RecvStream for Mock {
        #[inline]
        fn poll_recv(
            &mut self,
            _cx: &mut Context<'_>,
        ) -> Poll<Result<Option<Bytes>, TransportError>> {
            Poll::Ready(Ok(self.data.take()))
        }

        #[inline]
        fn id(&self) -> u64 {
            0
        }
    }

    impl SendStream for Mock {
        #[inline]
        fn poll_send(
            &mut self,
            _cx: &mut Context<'_>,
            _data: &[u8],
        ) -> Poll<Result<(), TransportError>> {
            Poll::Ready(Ok(()))
        }

        fn bytes_sent(&self) -> u64 {
            0
        }

        #[inline]
        fn poll_stopped(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), TransportError>> {
            Poll::Ready(Ok(()))
        }

        #[inline]
        fn poll_finish(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), TransportError>> {
            Poll::Ready(Ok(()))
        }

        #[inline]
        fn poll_reset(
            &mut self,
            _cx: &mut Context<'_>,
            _code: u64,
        ) -> Poll<Result<(), TransportError>> {
            Poll::Ready(Ok(()))
        }

        #[inline]
        fn poll_reset_at(
            &mut self,
            cx: &mut std::task::Context<'_>,
            code: u64,
            _reliable_size: u64,
        ) -> std::task::Poll<Result<(), crate::h3::error::TransportError>> {
            self.poll_reset(cx, code)
        }

        fn poll_stop_sending(
            &mut self,
            _cx: &mut Context<'_>,
            _code: u64,
        ) -> Poll<Result<(), TransportError>> {
            Poll::Ready(Ok(()))
        }
    }

    impl BidiStream for Mock {}
    impl UniStream for Mock {}

    #[test]
    fn bidi_stream_object_drains() {
        let mut stream: Box<dyn BidiStream> = Box::new(Mock {
            data: Some(Bytes::from_static(b"hi")),
        });
        let mut cx = cx();
        assert_eq!(
            stream.poll_recv(&mut cx),
            Poll::Ready(Ok(Some(Bytes::from_static(b"hi"))))
        );
        assert_eq!(stream.poll_recv(&mut cx), Poll::Ready(Ok(None)));
        assert!(stream.poll_send(&mut cx, b"x").is_ready());
        assert!(stream.poll_finish(&mut cx).is_ready());
        assert!(stream.poll_reset(&mut cx, 0x10c).is_ready());
        assert!(stream.poll_stop_sending(&mut cx, 0x10c).is_ready());
    }

    #[test]
    fn uni_stream_object_drains() {
        let mut stream: Box<dyn UniStream> = Box::new(Mock { data: None });
        let mut cx = cx();
        assert_eq!(stream.poll_recv(&mut cx), Poll::Ready(Ok(None)));
        assert!(stream.poll_send(&mut cx, b"y").is_ready());
        assert!(stream.poll_finish(&mut cx).is_ready());
    }
}
