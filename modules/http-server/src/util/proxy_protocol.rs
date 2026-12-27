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

use std::net::{IpAddr, SocketAddr};

use ppp::HeaderResult;
use ppp::v2::{IPv4, IPv6};
use tokio::io::{AsyncRead, AsyncReadExt};

/// The length of a v1 header in bytes.
const V1_PREFIX_LEN: usize = 5;
/// The maximum length of a v1 header in bytes.
const V1_MAX_LENGTH: usize = 107;
/// The terminator bytes of a v1 header.
const V1_TERMINATOR: &[u8] = b"\r\n";
/// The prefix length of a v2 header in bytes.
const V2_PREFIX_LEN: usize = 12;
/// The minimum length of a v2 header in bytes.
const V2_MINIMUM_LEN: usize = 16;
/// The index of the start of the big-endian u16 length in the v2 header.
const V2_LENGTH_INDEX: usize = 14;
/// The length of the read buffer used to read the PROXY protocol header.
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

/// Reads the PROXY protocol header from the given `AsyncRead`.
///
/// Returns the stream with the header consumed, then the addresses the header
/// carries (`None` for an `UNKNOWN`/unspecified header).
///
/// # Errors
///
/// Returns an I/O error if reading fails, and an
/// [`std::io::ErrorKind::InvalidData`] error if no valid v1 or v2 header is
/// present, a v2 header is longer than the read buffer, or a v2 header
/// carries Unix socket addresses.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) async fn read_proxy_header<I>(
    mut stream: I,
) -> Result<(I, Option<ProxyAddresses>), std::io::Error>
where
    I: AsyncRead + Unpin,
{
    // Mutable buffer for storing stream data
    let mut buffer = [0; READ_BUFFER_LEN];

    // Read prefix to check for v1, v2, or kill
    stream.read_exact(&mut buffer[..V1_PREFIX_LEN]).await?;

    if &buffer[..V1_PREFIX_LEN] == ppp::v1::PROTOCOL_PREFIX.as_bytes() {
        read_v1_header(&mut stream, &mut buffer).await?;
    } else {
        stream
            .read_exact(&mut buffer[V1_PREFIX_LEN..V2_MINIMUM_LEN])
            .await?;
        if &buffer[..V2_PREFIX_LEN] == ppp::v2::PROTOCOL_PREFIX {
            read_v2_header(&mut stream, &mut buffer).await?;
        } else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "No valid Proxy Protocol header detected",
            ));
        }
    }

    let addresses = match HeaderResult::parse(&buffer) {
        HeaderResult::V1(Ok(header)) => match header.addresses {
            ppp::v1::Addresses::Tcp4(ip) => Some(ip.into()),
            ppp::v1::Addresses::Tcp6(ip) => Some(ip.into()),
            ppp::v1::Addresses::Unknown => None,
        },
        // FIXME: a `LOCAL` command must be served with the socket's own
        // addresses, but the addresses in its header are used.
        HeaderResult::V2(Ok(header)) => match header.addresses {
            ppp::v2::Addresses::IPv4(ip) => Some(ip.into()),
            ppp::v2::Addresses::IPv6(ip) => Some(ip.into()),
            ppp::v2::Addresses::Unix(unix) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("Unix socket addresses are not supported. Addresses: {unix:?}"),
                ));
            }
            ppp::v2::Addresses::Unspecified => None,
        },
        // FIXME: `HeaderResult::parse` retries an invalid v2 header as v1, so
        // an invalid v2 header is reported here as an invalid v1 header.
        HeaderResult::V1(Err(_error)) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "No valid V1 Proxy Protocol header received",
            ));
        }
        HeaderResult::V2(Err(_error)) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "No valid V2 Proxy Protocol header received",
            ));
        }
    };

    Ok((stream, addresses))
}

async fn read_v2_header<I>(
    mut stream: I,
    buffer: &mut [u8; READ_BUFFER_LEN],
) -> Result<(), std::io::Error>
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
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "PROXY protocol V2 header too long",
        ));
    };
    // Read the remaining header length
    stream.read_exact(remaining).await?;

    Ok(())
}

async fn read_v1_header<I>(
    mut stream: I,
    buffer: &mut [u8; READ_BUFFER_LEN],
) -> Result<(), std::io::Error>
where
    I: AsyncRead + Unpin,
{
    // Read one byte at a time until terminator found
    let mut previous = buffer[V1_PREFIX_LEN - 1];
    for slot in buffer.iter_mut().take(V1_MAX_LENGTH).skip(V1_PREFIX_LEN) {
        let byte = stream.read_u8().await?;
        *slot = byte;

        if [previous, byte] == V1_TERMINATOR {
            return Ok(());
        }
        previous = byte;
    }

    Err(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        "No valid Proxy Protocol header detected",
    ))
}

#[cfg(test)]
mod tests {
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

    #[tokio::test]
    async fn header_without_addresses_gives_none() {
        assert_eq!(read_addresses(b"PROXY UNKNOWN\r\n").await, None);
        assert_eq!(read_addresses(&v2_header(0x00, &[])).await, None);
    }
}
