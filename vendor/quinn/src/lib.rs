//! QUIC (RFC 9000) for async runtimes
//!
//! An [`Endpoint`] sends and receives on one UDP socket. It makes [`Connection`]s, as a client, a
//! server or both, and these have streams and unreliable datagrams. `quinn-proto` implements the
//! protocol without any I/O; this crate connects it with sockets, timers and tasks. What it needs
//! from the async runtime for that is in the trait [`Runtime`].
//!
//! Each side can open streams up to a limit that its peer sets and raises as earlier ones end. A
//! stream costs little, so an application can use one for each message. The data of one stream
//! arrives reliably and in order, and nothing orders it in relation to that of the others.

use std::sync::Arc;

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches the other modules; `pub` would trip `unreachable_pub`"
)]
mod connection;
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches the other modules; `pub` would trip `unreachable_pub`"
)]
mod endpoint;
mod incoming;
mod recv_stream;
mod runtime;
mod send_stream;
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches the other modules; `pub` would trip `unreachable_pub`"
)]
mod work_limiter;

pub use proto::{
    AckFrequencyConfig, ApplicationClose, Chunk, ClientConfig, ClosedStream, ConfigError,
    ConnectError, ConnectionClose, ConnectionError, ConnectionId, ConnectionIdGenerator,
    ConnectionStats, Dir, EcnCodepoint, EndpointConfig, FrameStats, FrameType, IdleTimeout,
    MtuDiscoveryConfig, NoneTokenLog, NoneTokenStore, PathStats, ResetAtError, ServerConfig, Side,
    StdSystemTime, StreamId, TimeSource, TokenLog, TokenMemoryCache, TokenReuseError, TokenStore,
    Transmit, TransportConfig, TransportErrorCode, UdpStats, ValidationTokenConfig, VarInt,
    VarIntBoundsExceeded, Written, congestion, crypto,
};
pub use rustls;
pub use udp;

pub use crate::connection::{
    AcceptBi, AcceptUni, Connecting, Connection, OpenBi, OpenUni, ReadDatagram, SendDatagram,
    SendDatagramError, ZeroRttAccepted,
};
pub use crate::endpoint::{Accept, Endpoint, EndpointStats};
pub use crate::incoming::{Incoming, IncomingFuture, RetryError};
pub use crate::recv_stream::{ReadError, ReadExactError, ReadToEndError, RecvStream, ResetError};
#[cfg(feature = "runtime-tokio")]
pub use crate::runtime::TokioRuntime;
pub use crate::runtime::{AsyncTimer, AsyncUdpSocket, Runtime, UdpPoller, default_runtime};
pub use crate::send_stream::{SendStream, StoppedError, WriteError};

#[cfg(test)]
#[cfg(feature = "runtime-tokio")]
mod tests;
#[cfg(test)]
#[cfg(feature = "runtime-tokio")]
#[path = "../tests/tls/mod.rs"]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches the other modules; `pub` would trip `unreachable_pub`"
)]
mod tls;

/// What an endpoint tells one of its connections
#[derive(Debug)]
enum ConnectionEvent {
    Close {
        error_code: VarInt,
        reason: bytes::Bytes,
    },
    Proto(proto::ConnectionEvent),
    Rebind(Arc<dyn AsyncUdpSocket>),
}

/// Describes `transmit`, whose bytes are the first ones of `buffer`, for the socket
fn udp_transmit<'a>(transmit: &proto::Transmit, buffer: &'a [u8]) -> udp::Transmit<'a> {
    udp::Transmit {
        destination: transmit.destination,
        ecn: transmit.ecn.map(udp_ecn),
        contents: buffer.get(..transmit.size).unwrap_or(buffer),
        segment_size: transmit.segment_size,
        src_ip: transmit.src_ip,
    }
}

const fn udp_ecn(ecn: proto::EcnCodepoint) -> udp::EcnCodepoint {
    match ecn {
        proto::EcnCodepoint::Ect0 => udp::EcnCodepoint::Ect0,
        proto::EcnCodepoint::Ect1 => udp::EcnCodepoint::Ect1,
        proto::EcnCodepoint::Ce => udp::EcnCodepoint::Ce,
    }
}
