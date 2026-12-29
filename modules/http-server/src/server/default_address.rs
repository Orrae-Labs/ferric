//! The addresses of a port without a `listen` directive: all of the system.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::LazyLock;

/// What the system can do with a socket on `[::]`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Ipv6Support {
    /// It also accepts IPv4 connections.
    DualStack,
    /// It accepts only IPv6 connections, as always on OpenBSD.
    Ipv6Only,
    /// IPv6 is turned off.
    Unavailable,
}

impl Ipv6Support {
    /// An error that does not come from the support counts as support, so that
    /// the listener reports it.
    fn detect() -> Self {
        let socket = match socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::STREAM, None)
        {
            Ok(socket) => socket,
            Err(error) if is_unsupported(&error) => return Self::Unavailable,
            Err(_error) => return Self::DualStack,
        };
        let is_dual_stack = socket.set_only_v6(false).is_ok();
        let any_port = std::net::SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0));
        match socket.bind(&any_port.into()) {
            Err(error) if is_unsupported(&error) => Self::Unavailable,
            _ if is_dual_stack => Self::DualStack,
            _ => Self::Ipv6Only,
        }
    }

    const fn default_addresses(self) -> &'static [IpAddr] {
        const IPV4: IpAddr = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        const IPV6: IpAddr = IpAddr::V6(Ipv6Addr::UNSPECIFIED);
        match self {
            Self::DualStack => &[IPV6],
            Self::Ipv6Only => &[IPV4, IPV6],
            Self::Unavailable => &[IPV4],
        }
    }
}

/// Whether the system has no IPv6, or no IPv6 address.
fn is_unsupported(error: &io::Error) -> bool {
    #[cfg(unix)]
    let is_unknown_family = error.raw_os_error().map(nix::errno::Errno::from_raw)
        == Some(nix::errno::Errno::EAFNOSUPPORT);
    // `WSAEAFNOSUPPORT`
    #[cfg(not(unix))]
    let is_unknown_family = error.raw_os_error() == Some(10047);
    is_unknown_family || error.kind() == io::ErrorKind::AddrNotAvailable
}

/// The answer stays the same, so that a reload keeps the listeners.
pub(super) fn default_addresses() -> &'static [IpAddr] {
    static SUPPORT: LazyLock<Ipv6Support> = LazyLock::new(Ipv6Support::detect);
    SUPPORT.default_addresses()
}

#[cfg(test)]
mod tests {
    use super::*;

    // Requirement: without `listen`, a port serves IPv4 on every system, and
    // IPv6 where there is IPv6.
    #[test]
    fn the_default_addresses_fit_the_system() {
        for (support, expected) in [
            (Ipv6Support::DualStack, ["::"].as_slice()),
            (Ipv6Support::Ipv6Only, &["0.0.0.0", "::"]),
            (Ipv6Support::Unavailable, &["0.0.0.0"]),
        ] {
            let addresses = support.default_addresses().iter();
            let addresses: Vec<_> = addresses.map(ToString::to_string).collect();
            assert_eq!(addresses, expected);
        }
    }

    // Requirement: an error for another reason, such as too many open files, does
    // not turn IPv6 off.
    #[cfg(unix)]
    #[test]
    fn only_missing_support_turns_ipv6_off() {
        use nix::errno::Errno;

        for (error, expected) in [
            (Errno::EAFNOSUPPORT, true),
            (Errno::EADDRNOTAVAIL, true),
            (Errno::EMFILE, false),
            (Errno::EACCES, false),
        ] {
            assert_eq!(is_unsupported(&error.into()), expected, "{error}");
        }
    }
}
