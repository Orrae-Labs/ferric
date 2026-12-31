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
    let _best_effort = SockRef::from(socket).set_tcp_keepalive(&keepalive);
}

/// How much of what the system has not sent yet it keeps for a connection with
/// [`limit_unsent`].
#[cfg(any(target_os = "android", target_os = "linux"))]
const MAX_UNSENT: u32 = 128 * 1024;

/// Keeps the system from taking far more data than it can send now.
///
/// Then more urgent data does not have to wait behind it, which the priorities of HTTP/2
/// need. What was sent but not acknowledged does not count, so this does not limit the speed.
///
/// Only does something on Linux. A connection also works without it, so a failure is
/// ignored.
#[cfg_attr(
    not(any(target_os = "android", target_os = "linux")),
    expect(
        clippy::missing_const_for_fn,
        reason = "it is no `const fn` on Linux, and the signature is the same everywhere"
    )
)]
pub fn limit_unsent<'s, S>(socket: &'s S)
where
    SockRef<'s>: From<&'s S>,
{
    #[cfg(any(target_os = "android", target_os = "linux"))]
    let _best_effort = SockRef::from(socket).set_tcp_notsent_lowat(MAX_UNSENT);
    #[cfg(not(any(target_os = "android", target_os = "linux")))]
    let _ = socket;
}

/// Makes the close of a connection a reset, so that the peer does not take what it got for all there
/// is. What is not sent yet is lost.
///
/// A socket that refuses this is only closed.
pub fn reset_on_close<'s, S>(socket: &'s S)
where
    SockRef<'s>: From<&'s S>,
{
    let _best_effort = SockRef::from(socket).set_linger(Some(Duration::ZERO));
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
        limit_unsent(&socket);
        assert_eq!(options.tcp_notsent_lowat().unwrap(), MAX_UNSENT);
    }
}
