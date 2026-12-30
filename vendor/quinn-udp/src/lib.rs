//! Sending and receiving UDP datagrams with the features of the system that QUIC needs.
//!
//! `std` and the async runtimes offer none of them. They are:
//!
//! - Segmentation offload for bulk send and receive operations, reducing CPU load.
//! - Reporting the exact destination address of received packets and specifying explicit source
//!   addresses for sent packets, allowing responses to be sent from the address that the peer
//!   expects when there are multiple possibilities. This is common when bound to a wildcard address
//!   in IPv6 due to [RFC 8981] temporary addresses.
//! - [Explicit Congestion Notification], which is required by QUIC to prevent packet loss and reduce
//!   latency on congested links when supported by the network path.
//! - Disabled IP-layer fragmentation, which allows the true physical MTU to be detected and reduces
//!   risk of QUIC packet loss.
//!
//! Linux, FreeBSD, macOS and Windows are supported. macOS and FreeBSD have no segmentation offload
//! here, and an old kernel or a driver can lack other features. [`UdpSocketState`] finds that out
//! and does without them.
//!
//! [RFC 8981]: https://www.rfc-editor.org/rfc/rfc8981.html
//! [Explicit Congestion Notification]: https://www.rfc-editor.org/rfc/rfc3168.html

use std::net::{IpAddr, Ipv6Addr, SocketAddr};
#[cfg(unix)]
use std::os::unix::io::AsFd;
#[cfg(windows)]
use std::os::windows::io::AsSocket;

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches the other modules; `pub` would trip `unreachable_pub`"
)]
mod cmsg;
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches the other modules; `pub` would trip `unreachable_pub`"
)]
mod num;
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches the other modules; `pub` would trip `unreachable_pub`"
)]
mod send_error_log;

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches the other modules; `pub` would trip `unreachable_pub`"
)]
#[cfg(unix)]
#[path = "unix/mod.rs"]
mod imp;

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches the other modules; `pub` would trip `unreachable_pub`"
)]
#[cfg(windows)]
#[path = "windows.rs"]
mod imp;

pub use imp::UdpSocketState;

/// The most buffers that one call of [`UdpSocketState::recv`] fills
pub const BATCH_SIZE: usize = imp::BATCH_SIZE;

/// Metadata for a single buffer filled with bytes received from the network
///
/// This associated buffer can contain one or more datagrams, see [`stride`].
///
/// [`stride`]: RecvMeta::stride
#[derive(Debug, Copy, Clone)]
pub struct RecvMeta {
    /// The source address of the datagram(s) contained in the buffer
    pub addr: SocketAddr,
    /// The number of bytes received in the associated buffer
    ///
    /// This is 0 for a datagram that is empty, or that could not be received, for example because
    /// it is longer than the buffer.
    pub len: usize,
    /// The size of a single datagram in the associated buffer
    ///
    /// With GRO (Generic Receive Offload), the buffer can hold several datagrams, and [`len`] is
    /// then greater than this value. Each datagram begins at a multiple of `stride`, and the last
    /// one can be shorter.
    ///
    /// [`len`]: RecvMeta::len
    pub stride: usize,
    /// The Explicit Congestion Notification bits for the datagram(s) in the buffer
    pub ecn: Option<EcnCodepoint>,
    /// The destination IP address which was encoded in this datagram
    ///
    /// All supported systems tell it.
    pub dst_ip: Option<IpAddr>,
}

impl Default for RecvMeta {
    /// Constructs a value with arbitrary fields, intended to be overwritten
    fn default() -> Self {
        Self {
            addr: SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0),
            len: 0,
            stride: 0,
            ecn: None,
            dst_ip: None,
        }
    }
}

/// An outgoing packet
#[derive(Debug, Clone)]
pub struct Transmit<'a> {
    /// The address to send to
    pub destination: SocketAddr,
    /// Explicit congestion notification bits to set on the packet
    pub ecn: Option<EcnCodepoint>,
    /// Contents of the datagram
    pub contents: &'a [u8],
    /// The size of each datagram but the last if `contents` has several, or `None` for one
    pub segment_size: Option<usize>,
    /// The address to send from, or `None` for the choice of the system
    pub src_ip: Option<IpAddr>,
}

/// The size of the datagrams in `transmit`, if the system must split it into several.
///
/// Some network drivers refuse to split a single datagram, which occurs often: once segmentation is
/// turned off, a batch is sent one by one, and its last datagram can be smaller than the segment
/// size.
#[cfg(any(target_os = "linux", windows))]
fn gso_segment_size(transmit: &Transmit<'_>) -> Option<usize> {
    transmit
        .segment_size
        .filter(|segment_size| (1..transmit.contents.len()).contains(segment_size))
}

/// A borrowed UDP socket
///
/// It is made with `From` out of a reference to anything that is `AsFd` on Unix, or `AsSocket` on
/// Windows.
pub struct UdpSockRef<'a>(socket2::SockRef<'a>);

#[cfg(unix)]
impl<'s, S> From<&'s S> for UdpSockRef<'s>
where
    S: AsFd,
{
    fn from(socket: &'s S) -> Self {
        Self(socket.into())
    }
}

#[cfg(windows)]
impl<'s, S> From<&'s S> for UdpSockRef<'s>
where
    S: AsSocket,
{
    fn from(socket: &'s S) -> Self {
        Self(socket.into())
    }
}

/// Explicit congestion notification codepoint
#[repr(u8)]
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum EcnCodepoint {
    /// ECT(0): the endpoints of the transport are capable of ECN
    Ect0 = 0b10,
    /// ECT(1): as ECT(0), with a meaning that the transport chooses
    Ect1 = 0b01,
    /// CE: a router on the path experienced congestion
    Ce = 0b11,
}

impl EcnCodepoint {
    /// The codepoint in the two lowest bits of `bits`, or `None` without ECN
    #[must_use]
    pub const fn from_bits(bits: u8) -> Option<Self> {
        match bits & 0b11 {
            0b10 => Some(Self::Ect0),
            0b01 => Some(Self::Ect1),
            0b11 => Some(Self::Ce),
            _ => None,
        }
    }
}

#[cfg(all(test, any(target_os = "linux", windows)))]
mod tests {
    use super::*;

    // Requirement: the system is asked to split only what holds more than one datagram.
    #[test]
    fn one_datagram_is_not_split() {
        for (segment_size, expected) in [
            (None, None),
            (Some(0), None),
            (Some(7), Some(7)),
            (Some(8), None),
            (Some(9), None),
        ] {
            let transmit = Transmit {
                destination: (Ipv6Addr::LOCALHOST, 1).into(),
                ecn: None,
                contents: b"datagram",
                segment_size,
                src_ip: None,
            };
            assert_eq!(gso_segment_size(&transmit), expected);
        }
    }
}
