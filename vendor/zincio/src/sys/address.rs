//! Conversion between [`SocketAddr`] and the socket addresses of the system.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

#[cfg(unix)]
use libc::{
    c_int as Family, sockaddr_in as Ipv4, sockaddr_in6 as Ipv6, sockaddr_storage, AF_INET, AF_INET6,
};
#[cfg(windows)]
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, SOCKADDR_IN as Ipv4, SOCKADDR_IN6 as Ipv6, SOCKADDR_STORAGE,
};

/// Room for a socket address of every family.
#[cfg(unix)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) type AddressStorage = sockaddr_storage;
#[cfg(windows)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) type AddressStorage = SOCKADDR_STORAGE;

/// The number of bytes of a socket address.
#[cfg(unix)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) type AddressLen = libc::socklen_t;
#[cfg(windows)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) type AddressLen = i32;

#[cfg(windows)]
type Family = i32;

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) const ADDRESS_STORAGE_LEN: AddressLen = address_len::<AddressStorage>();

/// The integers of all three types leave no padding, and every bit pattern is valid for them.
union RawAddress {
    storage: AddressStorage,
    ipv4: Ipv4,
    ipv6: Ipv6,
}

/// The size of an argument, in the type that the calls for sockets take it in.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) const fn address_len<T>() -> AddressLen {
    const { assert!(size_of::<T>() <= size_of::<AddressStorage>()) };
    size_of::<T>() as AddressLen
}

/// `AF_INET` or `AF_INET6` as the type of the field that holds it.
#[cfg(unix)]
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "the family constants are small and positive, and `try_from` is not const"
)]
const fn family_field(family: Family) -> libc::sa_family_t {
    family as libc::sa_family_t
}

/// Returns a storage that the system can write an address to.
#[expect(
    unsafe_code,
    reason = "this C type has no safe way to make a zero value"
)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) const fn empty_address() -> AddressStorage {
    // SAFETY: the storage consists of integers, and zero is valid for them.
    unsafe { std::mem::zeroed() }
}

/// Returns the family, the address and the length of the address.
#[expect(
    unsafe_code,
    reason = "the fields of a union can only be read this way"
)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn socket_addr_to_raw(address: SocketAddr) -> (Family, AddressStorage, AddressLen) {
    let mut raw = RawAddress {
        storage: empty_address(),
    };
    let (family, length) = match address {
        SocketAddr::V4(address) => {
            raw.ipv4 = ipv4_to_raw(address);
            (Family::from(AF_INET), address_len::<Ipv4>())
        }
        SocketAddr::V6(address) => {
            raw.ipv6 = ipv6_to_raw(address);
            (Family::from(AF_INET6), address_len::<Ipv6>())
        }
    };
    // SAFETY: see `RawAddress`; the bytes after the address are still those of `empty_address`.
    (family, unsafe { raw.storage }, length)
}

#[cfg(unix)]
const fn ipv4_to_raw(address: SocketAddrV4) -> Ipv4 {
    Ipv4 {
        sin_family: family_field(AF_INET),
        sin_port: address.port().to_be(),
        sin_addr: libc::in_addr {
            s_addr: u32::from_ne_bytes(address.ip().octets()),
        },
        sin_zero: [0; 8],
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "dragonfly",
            target_os = "netbsd",
            target_os = "haiku",
            target_os = "aix",
            target_os = "hurd",
        ))]
        sin_len: 0,
    }
}

#[cfg(windows)]
fn ipv4_to_raw(address: SocketAddrV4) -> Ipv4 {
    let mut raw = Ipv4 {
        sin_family: AF_INET,
        sin_port: address.port().to_be(),
        ..Ipv4::default()
    };
    raw.sin_addr.S_un.S_addr = u32::from_ne_bytes(address.ip().octets());
    raw
}

#[cfg(unix)]
const fn ipv6_to_raw(address: SocketAddrV6) -> Ipv6 {
    Ipv6 {
        sin6_family: family_field(AF_INET6),
        sin6_port: address.port().to_be(),
        sin6_flowinfo: address.flowinfo(),
        sin6_addr: libc::in6_addr {
            s6_addr: address.ip().octets(),
        },
        sin6_scope_id: address.scope_id(),
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "dragonfly",
            target_os = "netbsd",
            target_os = "haiku",
            target_os = "aix",
            target_os = "hurd",
        ))]
        sin6_len: 0,
    }
}

#[cfg(windows)]
fn ipv6_to_raw(address: SocketAddrV6) -> Ipv6 {
    let mut raw = Ipv6 {
        sin6_family: AF_INET6,
        sin6_port: address.port().to_be(),
        sin6_flowinfo: address.flowinfo(),
        ..Ipv6::default()
    };
    raw.sin6_addr.u.Byte = address.ip().octets();
    raw.Anonymous.sin6_scope_id = address.scope_id();
    raw
}

/// Reads an IPv4 or IPv6 address.
///
/// # Errors
///
/// Returns an error if the address is of another family.
#[expect(
    unsafe_code,
    reason = "the fields of a union can only be read this way"
)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn socket_addr_from_raw(storage: &AddressStorage) -> io::Result<SocketAddr> {
    let family = Family::from(storage.ss_family);
    let raw = RawAddress { storage: *storage };
    if family == Family::from(AF_INET) {
        // SAFETY: see `RawAddress`.
        Ok(SocketAddr::V4(ipv4_from_raw(unsafe { &raw.ipv4 })))
    } else if family == Family::from(AF_INET6) {
        // SAFETY: see `RawAddress`.
        Ok(SocketAddr::V6(ipv6_from_raw(unsafe { &raw.ipv6 })))
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported socket family",
        ))
    }
}

fn ipv4_from_raw(raw: &Ipv4) -> SocketAddrV4 {
    #[cfg(unix)]
    let address = raw.sin_addr.s_addr;
    #[cfg(windows)]
    #[expect(
        unsafe_code,
        reason = "the fields of a union can only be read this way"
    )]
    // SAFETY: all fields of the union are views of the same four bytes.
    let address = unsafe { raw.sin_addr.S_un.S_addr };
    SocketAddrV4::new(
        Ipv4Addr::from(u32::from_be(address)),
        u16::from_be(raw.sin_port),
    )
}

fn ipv6_from_raw(raw: &Ipv6) -> SocketAddrV6 {
    #[cfg(unix)]
    let (octets, scope_id) = (raw.sin6_addr.s6_addr, raw.sin6_scope_id);
    #[cfg(windows)]
    #[expect(
        unsafe_code,
        reason = "the fields of a union can only be read this way"
    )]
    // SAFETY: the fields of the union are views of the same bytes, and all of them are integers.
    let octets = unsafe { raw.sin6_addr.u.Byte };
    #[cfg(windows)]
    #[expect(
        unsafe_code,
        reason = "the fields of a union can only be read this way"
    )]
    // SAFETY: as above.
    let scope_id = unsafe { raw.Anonymous.sin6_scope_id };
    SocketAddrV6::new(
        Ipv6Addr::from(octets),
        u16::from_be(raw.sin6_port),
        raw.sin6_flowinfo,
        scope_id,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_survive_the_conversion() {
        for text in ["192.0.2.7:8080", "[2001:db8::1%5]:443"] {
            let address: SocketAddr = text.parse().expect("the address is valid");
            let (_, raw, _) = socket_addr_to_raw(address);
            let returned = socket_addr_from_raw(&raw).expect("the family is supported");
            assert_eq!(returned, address);
        }
    }
}
