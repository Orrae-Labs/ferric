// Copyright 2021 Axum Server Contributors
// Portions of this file are derived from `hyper-server` (https://github.com/warlock-labs/postel/tree/6d93b4251766d97120b96ecee6d198b3406da7da).
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.

use std::fmt;
use std::net::{IpAddr, SocketAddr};

use ppp::v2::{IPv4, IPv6, Unix};
use tokio::io::{AsyncRead, AsyncReadExt};

const V1_PREFIX_LEN: usize = 5;
const V1_MAX_LENGTH: usize = 107;
const V1_TERMINATOR: &[u8] = b"\r\n";
const V2_PREFIX_LEN: usize = 12;
const V2_MINIMUM_LEN: usize = 16;
const V2_COMMAND_INDEX: usize = 12;
/// Version 2 and the command `LOCAL`.
const V2_LOCAL: u8 = 0x20;
const V2_LENGTH_INDEX: usize = 14;
const READ_BUFFER_LEN: usize = 512;

/// The endpoints of the proxied connection, as the PROXY header states them.
#[derive(Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ProxyAddresses {
    pub(crate) client: SocketAddr,
    pub(crate) server: SocketAddr,
}

impl From<IPv4> for ProxyAddresses {
    fn from(ip: IPv4) -> Self {
        Self {
            client: SocketAddr::new(IpAddr::V4(ip.source_address), ip.source_port),
            server: SocketAddr::new(IpAddr::V4(ip.destination_address), ip.destination_port),
        }
    }
}

impl From<IPv6> for ProxyAddresses {
    fn from(ip: IPv6) -> Self {
        Self {
            client: SocketAddr::new(IpAddr::V6(ip.source_address), ip.source_port),
            server: SocketAddr::new(IpAddr::V6(ip.destination_address), ip.destination_port),
        }
    }
}

#[derive(Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum ProxyHeaderError {
    Io(std::io::Error),
    /// The stream starts with neither the v1 nor the v2 prefix.
    NotProxyProtocol,
    /// No line end within the longest v1 header the protocol allows.
    UnterminatedV1,
    /// The v2 header does not fit the read buffer.
    V2TooLong,
    InvalidV1,
    InvalidV2,
    UnixAddresses(Box<Unix>),
}

impl fmt::Display for ProxyHeaderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => error.fmt(f),
            Self::NotProxyProtocol | Self::UnterminatedV1 => {
                f.write_str("No valid Proxy Protocol header detected")
            }
            Self::V2TooLong => f.write_str("PROXY protocol V2 header too long"),
            Self::InvalidV1 => f.write_str("No valid V1 Proxy Protocol header received"),
            Self::InvalidV2 => f.write_str("No valid V2 Proxy Protocol header received"),
            Self::UnixAddresses(unix) => write!(
                f,
                "Unix socket addresses are not supported. Addresses: {unix:?}"
            ),
        }
    }
}

impl std::error::Error for ProxyHeaderError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => error.source(),
            Self::NotProxyProtocol
            | Self::UnterminatedV1
            | Self::V2TooLong
            | Self::InvalidV1
            | Self::InvalidV2
            | Self::UnixAddresses(_) => None,
        }
    }
}

impl From<std::io::Error> for ProxyHeaderError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

/// Reads the PROXY protocol header from the given `AsyncRead`.
///
/// Returns the stream with the header consumed, then the addresses the header
/// carries. These are `None` for an `UNKNOWN` or unspecified header, and for the
/// `LOCAL` command.
///
/// # Errors
///
/// Returns [`ProxyHeaderError::Io`] if reading fails, and the variant that
/// names the fault for a header that is missing, invalid or unsupported.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) async fn read_proxy_header<I>(
    mut stream: I,
) -> Result<(I, Option<ProxyAddresses>), ProxyHeaderError>
where
    I: AsyncRead + Unpin,
{
    let mut buffer = [0; READ_BUFFER_LEN];

    stream.read_exact(&mut buffer[..V1_PREFIX_LEN]).await?;

    let addresses = if &buffer[..V1_PREFIX_LEN] == ppp::v1::PROTOCOL_PREFIX.as_bytes() {
        read_v1_header(&mut stream, &mut buffer).await?;
        parse_v1_header(&buffer)?
    } else {
        stream
            .read_exact(&mut buffer[V1_PREFIX_LEN..V2_MINIMUM_LEN])
            .await?;
        if &buffer[..V2_PREFIX_LEN] != ppp::v2::PROTOCOL_PREFIX {
            return Err(ProxyHeaderError::NotProxyProtocol);
        }
        read_v2_header(&mut stream, &mut buffer).await?;
        parse_v2_header(&buffer)?
    };

    Ok((stream, addresses))
}

fn parse_v1_header(
    buffer: &[u8; READ_BUFFER_LEN],
) -> Result<Option<ProxyAddresses>, ProxyHeaderError> {
    let header = ppp::v1::Header::try_from(buffer.as_slice())
        .map_err(|_error| ProxyHeaderError::InvalidV1)?;
    Ok(match header.addresses {
        ppp::v1::Addresses::Tcp4(ip) => Some(ip.into()),
        ppp::v1::Addresses::Tcp6(ip) => Some(ip.into()),
        ppp::v1::Addresses::Unknown => None,
    })
}

fn parse_v2_header(
    buffer: &[u8; READ_BUFFER_LEN],
) -> Result<Option<ProxyAddresses>, ProxyHeaderError> {
    // The proxy itself has made the connection, for example for a health check.
    // The rest of the header does not matter, even if it is not valid.
    if buffer[V2_COMMAND_INDEX] == V2_LOCAL {
        return Ok(None);
    }
    let header = ppp::v2::Header::try_from(buffer.as_slice())
        .map_err(|_error| ProxyHeaderError::InvalidV2)?;
    match header.addresses {
        ppp::v2::Addresses::IPv4(ip) => Ok(Some(ip.into())),
        ppp::v2::Addresses::IPv6(ip) => Ok(Some(ip.into())),
        ppp::v2::Addresses::Unix(unix) => Err(ProxyHeaderError::UnixAddresses(Box::new(unix))),
        ppp::v2::Addresses::Unspecified => Ok(None),
    }
}

async fn read_v2_header<I>(
    mut stream: I,
    buffer: &mut [u8; READ_BUFFER_LEN],
) -> Result<(), ProxyHeaderError>
where
    I: AsyncRead + Unpin,
{
    let length = usize::from(u16::from_be_bytes([
        buffer[V2_LENGTH_INDEX],
        buffer[V2_LENGTH_INDEX + 1],
    ]));
    let full_length = V2_MINIMUM_LEN + length;

    // Fail if header is too long; v2 has no maximum length
    // - PROXY v2 header with IPv4 would have 28 bytes
    // - PROXY v2 header with IPv6 would have 52 bytes
    // - PROXY v2 header with Unix sockets would have 232 bytes
    let Some(remaining) = buffer.get_mut(V2_MINIMUM_LEN..full_length) else {
        return Err(ProxyHeaderError::V2TooLong);
    };
    stream.read_exact(remaining).await?;

    Ok(())
}

async fn read_v1_header<I>(
    mut stream: I,
    buffer: &mut [u8; READ_BUFFER_LEN],
) -> Result<(), ProxyHeaderError>
where
    I: AsyncRead + Unpin,
{
    // One byte at a time, so that nothing past the terminator is consumed.
    let mut previous = buffer[V1_PREFIX_LEN - 1];
    for slot in buffer.iter_mut().take(V1_MAX_LENGTH).skip(V1_PREFIX_LEN) {
        let byte = stream.read_u8().await?;
        *slot = byte;

        if [previous, byte] == V1_TERMINATOR {
            return Ok(());
        }
        previous = byte;
    }

    Err(ProxyHeaderError::UnterminatedV1)
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use super::*;

    const AFTER_HEADER: &[u8] = b"GET / HTTP/1.1\r\n";

    fn v2_header(family_and_protocol: u8, payload: &[u8]) -> Vec<u8> {
        let mut header = ppp::v2::PROTOCOL_PREFIX.to_vec();
        header.extend([0x21, family_and_protocol]);
        header.extend(u16::try_from(payload.len()).unwrap().to_be_bytes());
        header.extend(payload);
        header
    }

    async fn read_addresses(header: &[u8]) -> Option<ProxyAddresses> {
        let input = [header, AFTER_HEADER].concat();
        let (rest, addresses) = read_proxy_header(input.as_slice()).await.unwrap();
        assert_eq!(rest, AFTER_HEADER);
        addresses
    }

    fn addresses(client: &str, server: &str) -> ProxyAddresses {
        ProxyAddresses {
            client: client.parse().unwrap(),
            server: server.parse().unwrap(),
        }
    }

    #[tokio::test]
    async fn v1_header_gives_source_as_client_and_destination_as_server() {
        assert_eq!(
            read_addresses(b"PROXY TCP4 192.0.2.1 198.51.100.2 1234 443\r\n").await,
            Some(addresses("192.0.2.1:1234", "198.51.100.2:443"))
        );
        assert_eq!(
            read_addresses(b"PROXY TCP6 2001:db8::1 2001:db8::2 1234 443\r\n").await,
            Some(addresses("[2001:db8::1]:1234", "[2001:db8::2]:443"))
        );
    }

    #[tokio::test]
    async fn v2_header_gives_source_as_client_and_destination_as_server() {
        let ipv4 = [192, 0, 2, 1, 198, 51, 100, 2, 0x04, 0xD2, 0x01, 0xBB];
        assert_eq!(
            read_addresses(&v2_header(0x11, &ipv4)).await,
            Some(addresses("192.0.2.1:1234", "198.51.100.2:443"))
        );

        let client: std::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
        let server: std::net::Ipv6Addr = "2001:db8::2".parse().unwrap();
        let mut ipv6 = [client.octets(), server.octets()].concat();
        ipv6.extend([0x04, 0xD2, 0x01, 0xBB]);
        assert_eq!(
            read_addresses(&v2_header(0x21, &ipv6)).await,
            Some(addresses("[2001:db8::1]:1234", "[2001:db8::2]:443"))
        );
    }

    // Requirement: for the `LOCAL` command, the addresses are those of the
    // connection, and the receiver ignores the address family and the rest of the
    // header (PROXY protocol, section 2.2).
    #[tokio::test]
    async fn the_local_command_gives_no_addresses() {
        let ipv4 = [192, 0, 2, 1, 198, 51, 100, 2, 0x04, 0xD2, 0x01, 0xBB];
        for (family_and_protocol, payload) in [
            (0x00, [].as_slice()),
            (0x11, &ipv4),
            (0x31, &[0; 216]),
            (0x41, &[1, 2, 3]),
        ] {
            let mut header = v2_header(family_and_protocol, payload);
            header[V2_COMMAND_INDEX] = V2_LOCAL;
            assert_eq!(read_addresses(&header).await, None);
        }
    }

    async fn read_error(input: &[u8]) -> ProxyHeaderError {
        read_proxy_header(input).await.unwrap_err()
    }

    #[tokio::test]
    async fn each_header_fault_has_its_own_variant() {
        let not_proxy = read_error(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n").await;
        assert_matches!(not_proxy, ProxyHeaderError::NotProxyProtocol);
        assert_eq!(
            not_proxy.to_string(),
            "No valid Proxy Protocol header detected"
        );

        let unterminated = read_error(&[b"PROXY ".as_slice(), &[b'a'; 200]].concat()).await;
        assert_matches!(unterminated, ProxyHeaderError::UnterminatedV1);
        assert_eq!(
            unterminated.to_string(),
            "No valid Proxy Protocol header detected"
        );

        let too_long = read_error(&v2_header(0x11, &[0; READ_BUFFER_LEN])).await;
        assert_matches!(too_long, ProxyHeaderError::V2TooLong);
        assert_eq!(too_long.to_string(), "PROXY protocol V2 header too long");

        let invalid_v1 = read_error(b"PROXY TCP4 nonsense\r\n").await;
        assert_matches!(invalid_v1, ProxyHeaderError::InvalidV1);
        assert_eq!(
            invalid_v1.to_string(),
            "No valid V1 Proxy Protocol header received"
        );

        let invalid_v2 = read_error(&v2_header(0x41, &[])).await;
        assert_matches!(invalid_v2, ProxyHeaderError::InvalidV2);
        assert_eq!(
            invalid_v2.to_string(),
            "No valid V2 Proxy Protocol header received"
        );

        let unix = read_error(&v2_header(0x31, &[0; 216])).await;
        assert_matches!(unix, ProxyHeaderError::UnixAddresses(_));
        assert!(
            unix.to_string().starts_with(
                "Unix socket addresses are not supported. Addresses: Unix { source: ["
            )
        );

        let truncated = read_error(b"PROXY TCP4 192.0.2.1").await;
        assert_matches!(
            truncated,
            ProxyHeaderError::Io(ref error)
                if error.kind() == std::io::ErrorKind::UnexpectedEof
        );
    }

    #[tokio::test]
    async fn header_without_addresses_gives_none() {
        assert_eq!(read_addresses(b"PROXY UNKNOWN\r\n").await, None);
        assert_eq!(read_addresses(&v2_header(0x00, &[])).await, None);
    }
}
