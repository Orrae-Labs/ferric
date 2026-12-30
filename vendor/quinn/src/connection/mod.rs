use std::{
    any::Any,
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use bytes::Bytes;
use proto::{ConnectionError, ConnectionStats, Dir, Side, congestion::Controller};

use crate::VarInt;

mod connecting;
mod datagrams;
mod driver;
mod handle;
mod state;
mod streams;

pub use connecting::{Connecting, ZeroRttAccepted};
pub use datagrams::{ReadDatagram, SendDatagram, SendDatagramError};
pub(crate) use handle::{ConnectionRef, StreamHandle};
pub(crate) use state::{State, wake_stream_notify};
pub use streams::{AcceptBi, AcceptUni, OpenBi, OpenUni};

/// A QUIC connection.
///
/// If all references to a connection (including every clone of the `Connection` handle, streams of
/// incoming streams, and the various stream types) have been dropped, then the connection will be
/// automatically closed with an `error_code` of 0 and an empty `reason`. You can also close the
/// connection explicitly by calling [`Connection::close()`].
///
/// Closing the connection immediately abandons efforts to deliver data to the peer. Upon
/// receiving `CONNECTION_CLOSE` the peer *may* drop any stream data not yet delivered to the
/// application. [`Connection::close()`] describes in more detail how to gracefully close a
/// connection without losing application data.
///
/// May be cloned to obtain another handle to the same connection.
///
/// [`Connection::close()`]: Connection::close
#[derive(Debug, Clone)]
pub struct Connection(ConnectionRef);

impl Connection {
    /// Initiate a new outgoing unidirectional stream.
    ///
    /// Streams are cheap and instantaneous to open unless blocked by flow control. As a
    /// consequence, the peer won't be notified that a stream has been opened until the stream is
    /// actually used.
    #[must_use]
    pub fn open_uni(&self) -> OpenUni<'_> {
        OpenUni {
            conn: &self.0,
            notify: self
                .0
                .shared
                .stream_budget_available
                .of(Dir::Uni)
                .notified(),
        }
    }

    /// Initiate a new outgoing bidirectional stream.
    ///
    /// Streams are cheap and instantaneous to open unless blocked by flow control. As a
    /// consequence, the peer won't be notified that a stream has been opened until the stream is
    /// actually used. Calling [`open_bi()`] then waiting on the [`RecvStream`] without writing
    /// anything to [`SendStream`] will never succeed.
    ///
    /// [`open_bi()`]: crate::Connection::open_bi
    /// [`SendStream`]: crate::SendStream
    /// [`RecvStream`]: crate::RecvStream
    #[must_use]
    pub fn open_bi(&self) -> OpenBi<'_> {
        OpenBi {
            conn: &self.0,
            notify: self.0.shared.stream_budget_available.of(Dir::Bi).notified(),
        }
    }

    /// Accept the next incoming uni-directional stream
    #[must_use]
    pub fn accept_uni(&self) -> AcceptUni<'_> {
        AcceptUni {
            conn: &self.0,
            notify: self.0.shared.stream_incoming.of(Dir::Uni).notified(),
        }
    }

    /// Accept the next incoming bidirectional stream
    ///
    /// **Important Note**: The `Connection` that calls [`open_bi()`] must write to its [`SendStream`]
    /// before the other `Connection` is able to `accept_bi()`. Calling [`open_bi()`] then
    /// waiting on the [`RecvStream`] without writing anything to [`SendStream`] will never succeed.
    ///
    /// [`accept_bi()`]: crate::Connection::accept_bi
    /// [`open_bi()`]: crate::Connection::open_bi
    /// [`SendStream`]: crate::SendStream
    /// [`RecvStream`]: crate::RecvStream
    #[must_use]
    pub fn accept_bi(&self) -> AcceptBi<'_> {
        AcceptBi {
            conn: &self.0,
            notify: self.0.shared.stream_incoming.of(Dir::Bi).notified(),
        }
    }

    /// Wait for the connection to be closed for any reason
    ///
    /// Despite the return type's name, closed connections are often not an error condition at the
    /// application layer. Cases that might be routine include [`ConnectionError::LocallyClosed`]
    /// and [`ConnectionError::ApplicationClosed`].
    #[expect(
        clippy::significant_drop_tightening,
        reason = "the lock is held until the wake-up is registered, so that none is missed"
    )]
    pub async fn closed(&self) -> ConnectionError {
        {
            let conn = self.0.state.lock();
            if let Some(error) = conn.error.as_ref() {
                return error.clone();
            }
            // Construct the future while the lock is held to ensure we can't miss a wakeup if
            // the `Notify` is signaled immediately after we release the lock. `await` it after
            // the lock guard is out of scope.
            self.0.shared.closed.notified()
        }
        .await;
        self.0.state.lock().close_reason()
    }

    /// If the connection is closed, the reason why.
    ///
    /// Returns `None` if the connection is still open.
    #[must_use]
    pub fn close_reason(&self) -> Option<ConnectionError> {
        self.0.state.lock().error.clone()
    }

    /// Close the connection immediately.
    ///
    /// Pending operations will fail immediately with [`ConnectionError::LocallyClosed`]. No
    /// more data is sent to the peer and the peer may drop buffered data upon receiving
    /// the `CONNECTION_CLOSE` frame.
    ///
    /// `error_code` and `reason` are not interpreted, and are provided directly to the peer.
    ///
    /// `reason` will be truncated to fit in a single packet with overhead; to improve odds that it
    /// is preserved in full, it should be kept under 1KiB.
    ///
    /// # Gracefully closing a connection
    ///
    /// Only the peer last receiving application data can be certain that all data is
    /// delivered. The only reliable action it can then take is to close the connection,
    /// potentially with a custom error code. The delivery of the final `CONNECTION_CLOSE`
    /// frame is very likely if both endpoints stay online long enough, and
    /// [`Endpoint::wait_idle()`] can be used to provide sufficient time. Otherwise, the
    /// remote peer will time out the connection, provided that the idle timeout is not
    /// disabled.
    ///
    /// The sending side can not guarantee all stream data is delivered to the remote
    /// application. It only knows the data is delivered to the QUIC stack of the remote
    /// endpoint. Once the local side sends a `CONNECTION_CLOSE` frame in response to calling
    /// [`close()`] the remote endpoint may drop any data it received but is as yet
    /// undelivered to the application, including data that was acknowledged as received to
    /// the local endpoint.
    ///
    /// [`ConnectionError::LocallyClosed`]: crate::ConnectionError::LocallyClosed
    /// [`Endpoint::wait_idle()`]: crate::Endpoint::wait_idle
    /// [`close()`]: Connection::close
    pub fn close(&self, error_code: VarInt, reason: &[u8]) {
        let conn = &mut *self.0.state.lock();
        conn.close(error_code, Bytes::copy_from_slice(reason), &self.0.shared);
    }

    /// The side of the connection (client or server)
    #[must_use]
    pub fn side(&self) -> Side {
        self.0.state.lock().inner.side()
    }

    /// The peer's UDP address
    ///
    /// If `ServerConfig::migration` is `true`, clients may change addresses at will, e.g. when
    /// switching to a cellular internet connection.
    #[must_use]
    pub fn remote_address(&self) -> SocketAddr {
        self.0.state.lock().inner.remote_address()
    }

    /// The local IP address to which the peer sent its attempt to connect
    ///
    /// It tells more than the address of the endpoint if that is a wildcard like `0.0.0.0` or
    /// `::`. `None` for clients, and if the socket does not tell it.
    #[must_use]
    pub fn local_ip(&self) -> Option<IpAddr> {
        self.0.state.lock().inner.local_ip()
    }

    /// Current best estimate of this connection's latency (round-trip-time)
    #[must_use]
    pub fn rtt(&self) -> Duration {
        self.0.state.lock().inner.rtt()
    }

    /// Minimum RTT seen on this path, ignoring ack delay
    #[must_use]
    pub fn min_rtt(&self) -> Duration {
        self.0.state.lock().inner.min_rtt()
    }

    /// Returns connection statistics
    #[must_use]
    pub fn stats(&self) -> ConnectionStats {
        self.0.state.lock().inner.stats()
    }

    /// Current state of the congestion control algorithm, for debugging purposes
    #[must_use]
    pub fn congestion_state(&self) -> Box<dyn Controller> {
        self.0.state.lock().inner.congestion_state().clone_box()
    }

    /// Whether [`SendStream::reset_at()`](crate::SendStream::reset_at) can be used
    ///
    /// During 0-RTT, this is what the server supported before. If it then refuses 0-RTT, this can
    /// change.
    #[must_use]
    pub fn peer_supports_reset_at(&self) -> bool {
        self.0.state.lock().inner.peer_supports_reset_at()
    }

    /// Parameters negotiated during the handshake
    ///
    /// Guaranteed to return `Some` on fully established connections or after
    /// [`Connecting::handshake_data()`] succeeds. See that method's documentation for details on
    /// the returned value.
    ///
    /// [`Connecting::handshake_data()`]: crate::Connecting::handshake_data
    #[must_use]
    pub fn handshake_data(&self) -> Option<Box<dyn Any>> {
        self.0.state.lock().inner.crypto_session().handshake_data()
    }

    /// Cryptographic identity of the peer
    ///
    /// The dynamic type returned is determined by the configured
    /// [`Session`](proto::crypto::Session). For the default `rustls` session, the return value can
    /// be [`downcast`](Box::downcast) to a <code>Vec<[rustls::pki_types::CertificateDer]></code>
    #[must_use]
    pub fn peer_identity(&self) -> Option<Box<dyn Any>> {
        self.0.state.lock().inner.crypto_session().peer_identity()
    }

    /// A stable identifier for this connection
    ///
    /// Peer addresses and connection IDs can change, but this value will remain
    /// fixed for the lifetime of the connection.
    #[must_use]
    pub fn stable_id(&self) -> usize {
        self.0.stable_id()
    }

    /// Update traffic keys spontaneously
    ///
    /// This primarily exists for testing purposes.
    pub fn force_key_update(&self) {
        self.0.state.lock().inner.force_key_update();
    }

    /// Derive keying material from this connection's TLS session secrets.
    ///
    /// When both peers call this method with the same `label` and `context`
    /// arguments and `output` buffers of equal length, they will get the
    /// same sequence of bytes in `output`. These bytes are cryptographically
    /// strong and pseudorandom, and are suitable for use as keying material.
    ///
    /// See [RFC 5705](https://www.rfc-editor.org/rfc/rfc5705) for more information.
    ///
    /// # Errors
    ///
    /// If `output` has a length that the TLS library does not support.
    pub fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), proto::crypto::ExportKeyingMaterialError> {
        self.0
            .state
            .lock()
            .inner
            .crypto_session()
            .export_keying_material(output, label, context)
    }

    /// Modify the number of remotely initiated unidirectional streams that may be concurrently open
    ///
    /// No streams may be opened by the peer unless fewer than `count` are already open. Large
    /// `count`s increase both minimum and worst-case memory consumption.
    pub fn set_max_concurrent_uni_streams(&self, count: VarInt) {
        let mut conn = self.0.state.lock();
        conn.inner.set_max_concurrent_streams(Dir::Uni, count);
        // May need to send MAX_STREAMS to make progress
        conn.wake();
    }

    /// See [`proto::TransportConfig::send_window()`]
    pub fn set_send_window(&self, send_window: u64) {
        let mut conn = self.0.state.lock();
        conn.inner.set_send_window(send_window);
        conn.wake();
    }

    /// See [`proto::TransportConfig::receive_window()`]
    pub fn set_receive_window(&self, receive_window: VarInt) {
        let mut conn = self.0.state.lock();
        conn.inner.set_receive_window(receive_window);
        conn.wake();
    }

    /// Modify the number of remotely initiated bidirectional streams that may be concurrently open
    ///
    /// No streams may be opened by the peer unless fewer than `count` are already open. Large
    /// `count`s increase both minimum and worst-case memory consumption.
    pub fn set_max_concurrent_bi_streams(&self, count: VarInt) {
        let mut conn = self.0.state.lock();
        conn.inner.set_max_concurrent_streams(Dir::Bi, count);
        // May need to send MAX_STREAMS to make progress
        conn.wake();
    }
}
