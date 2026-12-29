//! Options of TCP connections.

use std::time::Duration;

use socket2::{SockRef, TcpKeepalive};

/// How long a connection is silent before the first probe.
const KEEPALIVE_TIME: Duration = Duration::from_secs(60);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
/// How many probes may stay without an answer.
const KEEPALIVE_RETRIES: u32 = 5;

/// Lets the system end a connection whose peer has vanished without a word, a
/// little over two minutes after its last packet.
///
/// OpenBSD only has system-wide times, and Solaris takes the interval and the
/// number of probes from the system. A connection also works without probes, so a
/// failure is ignored.
pub fn enable_keepalive<'s, S>(socket: &'s S)
where
    SockRef<'s>: From<&'s S>,
{
    let keepalive = TcpKeepalive::new().with_time(KEEPALIVE_TIME);
    #[cfg(any(
        target_os = "android",
        target_os = "dragonfly",
        target_os = "freebsd",
        target_os = "illumos",
        target_os = "ios",
        target_os = "linux",
        target_os = "macos",
        target_os = "netbsd",
        windows,
    ))]
    let keepalive = keepalive
        .with_interval(KEEPALIVE_INTERVAL)
        .with_retries(KEEPALIVE_RETRIES);
    SockRef::from(socket)
        .set_tcp_keepalive(&keepalive)
        .unwrap_or_default();
}

/// Makes the close of a connection a reset, so that the peer does not take what it got for all there
/// is. What is not sent yet is lost.
///
/// A socket that refuses this is only closed.
pub fn reset_on_close<'s, S>(socket: &'s S)
where
    SockRef<'s>: From<&'s S>,
{
    SockRef::from(socket)
        .set_linger(Some(Duration::ZERO))
        .unwrap_or_default();
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn a_socket_gets_the_times() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let socket = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let options = SockRef::from(&socket);
        assert!(!options.keepalive().unwrap());
        enable_keepalive(&socket);
        assert!(options.keepalive().unwrap());
        assert_eq!(options.tcp_keepalive_time().unwrap(), KEEPALIVE_TIME);
        assert_eq!(
            options.tcp_keepalive_interval().unwrap(),
            KEEPALIVE_INTERVAL
        );
        assert_eq!(options.tcp_keepalive_retries().unwrap(), KEEPALIVE_RETRIES);
    }
}
