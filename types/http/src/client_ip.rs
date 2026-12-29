//! Client IP address resolution from proxy headers.
//!
//! This module provides [`ClientIpFromHeaderConfig`] for extracting the
//! real client IP from `X-Forwarded-For` or `Forwarded` (RFC 7239) headers.
//! The `client_ip_from_header` directive enables this feature.

use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use cidr::{IpCidr, Ipv4Cidr};

use ferric_core::config::ServerConfigurationDirectiveEntry;

use crate::HttpContext;

/// Headers that state the client address. Only a trusted proxy may send them.
pub const CLIENT_ADDRESS_HEADERS: [&str; 8] = [
    "x-forwarded-for",
    "x-real-ip",
    "forwarded",
    "x-client-ip",
    "x-cluster-client-ip",
    "true-client-ip",
    "cf-connecting-ip",
    "fastly-client-ip",
];

/// Which header to read the client IP from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ClientIpHeader {
    /// `X-Forwarded-For`: a list of addresses.
    XForwardedFor,
    /// `Forwarded` (RFC 7239): a list of elements with a `for` parameter.
    Forwarded,
}

impl ClientIpHeader {
    #[inline]
    fn from_str(s: &str) -> Option<Self> {
        match s.to_lowercase().as_str() {
            "x-forwarded-for" => Some(Self::XForwardedFor),
            "forwarded" => Some(Self::Forwarded),
            _ => None,
        }
    }

    #[inline]
    const fn header_name(self) -> &'static str {
        match self {
            Self::XForwardedFor => "x-forwarded-for",
            Self::Forwarded => "forwarded",
        }
    }
}

/// The addresses in `trusted_proxy`, whose forwarded headers are believed.
#[derive(Clone, Debug, Default)]
pub struct TrustedProxies(Vec<IpCidr>);

impl TrustedProxies {
    /// The `trusted_proxy` list that applies to the request. It is empty
    /// without `client_ip_from_header`, which holds the list.
    #[must_use]
    pub fn resolve_from_context(ctx: &HttpContext) -> Self {
        ctx.configuration
            .get_entry("client_ip_from_header", false)
            .map_or_default(Self::of_loaded)
    }

    /// Reads the `trusted_proxy` list of a `client_ip_from_header` entry.
    ///
    /// Apart from environment variables, the values cannot have variables: a
    /// client could otherwise choose which proxies are trusted.
    ///
    /// # Errors
    ///
    /// Returns the first value that is not an IP address or CIDR range.
    pub fn from_entry(
        client_ip_from_header: &ServerConfigurationDirectiveEntry,
    ) -> Result<Self, InvalidTrustedProxy> {
        let without_request = HashMap::<String, String>::new();
        client_ip_from_header
            .children
            .iter()
            .filter_map(|children| children.directives.get("trusted_proxy"))
            .flatten()
            .flat_map(|entry| &entry.args)
            .map(|arg| {
                let value = arg.as_string_with_interpolations(&without_request);
                let cidr = value.as_ref().and_then(|value| value.parse().ok());
                cidr.map(canonical_cidr).ok_or(InvalidTrustedProxy(value))
            })
            .collect::<Result<_, _>>()
            .map(Self)
    }

    /// The list of an entry that is in use. Loading refuses an invalid one, so
    /// to trust nobody then is only the safe way out.
    fn of_loaded(client_ip_from_header: &ServerConfigurationDirectiveEntry) -> Self {
        Self::from_entry(client_ip_from_header).unwrap_or_default()
    }

    /// Whether `ip` is in the list. An IPv4 address and its IPv4-mapped IPv6
    /// form are the same address.
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.0.iter().any(|cidr| cidr.contains(&ip))
    }

    /// Whether the connecting peer of the request is in the list. A peer
    /// without an address (a Unix socket) never is.
    #[must_use]
    pub fn contains_peer(&self, ctx: &HttpContext) -> bool {
        ctx.peer_address
            .is_some_and(|peer| self.contains(peer.ip()))
    }
}

/// A `trusted_proxy` value that is not an IP address or CIDR range, or `None`
/// if it is not text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvalidTrustedProxy(Option<String>);

impl fmt::Display for InvalidTrustedProxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            Some(value) => write!(f, "`trusted_proxy` value {value:?}")?,
            None => f.write_str("A `trusted_proxy` value that is not text")?,
        }
        f.write_str(
            " is not an IP address or CIDR range. The only variables it can use are environment \
             variables",
        )
    }
}

impl std::error::Error for InvalidTrustedProxy {}

/// Configuration for client IP extraction from a proxy header.
///
/// Parsed from the `client_ip_from_header` directive. Supports
/// `X-Forwarded-For` and `Forwarded` (RFC 7239) headers with an
/// optional trusted proxy allowlist.
#[derive(Clone, Debug)]
pub struct ClientIpFromHeaderConfig {
    header: ClientIpHeader,
    trusted_proxies: TrustedProxies,
}

impl ClientIpFromHeaderConfig {
    /// The client IP that the configured header names, for a request from a
    /// trusted proxy.
    ///
    /// Each proxy appends the address of its own peer, so only the entries at
    /// the right end come from trusted proxies, and a client can put anything
    /// before them. The client is therefore the first address from the right
    /// that is not a trusted proxy, or the leftmost one when all are trusted.
    ///
    /// Returns `None`, so the connecting peer stays the client, when the header
    /// has no entries or its last entry is not an address. At such an entry
    /// further left, the client is the last trusted proxy before it.
    #[must_use]
    pub fn extract_client_ip(&self, headers: &http::HeaderMap) -> Option<IpAddr> {
        let lines = headers.get_all(self.header.header_name()).iter().rev();
        match self.header {
            ClientIpHeader::XForwardedFor => {
                self.first_untrusted(lines.flat_map(x_forwarded_for_from_right))
            }
            ClientIpHeader::Forwarded => self.first_untrusted(
                lines.flat_map(|line| forwarded_for(line.as_bytes()).into_iter().rev()),
            ),
        }
    }

    /// Walks `entries`, the last one of the header first. `None` is an entry
    /// that is not an address.
    fn first_untrusted(&self, entries: impl Iterator<Item = Option<IpAddr>>) -> Option<IpAddr> {
        let mut client = None;
        for entry in entries {
            let Some(ip) = entry else {
                break;
            };
            client = Some(ip);
            if !self.is_trusted_proxy(ip) {
                break;
            }
        }
        client
    }

    #[must_use]
    pub fn is_trusted_proxy(&self, ip: IpAddr) -> bool {
        self.trusted_proxies.contains(ip)
    }

    #[must_use]
    pub const fn trusted_proxies(&self) -> &TrustedProxies {
        &self.trusted_proxies
    }

    /// Resolve which header to use from the configuration. Returns `None` if the
    /// directive is absent or invalid (meaning this stage is a no-op).
    #[must_use]
    pub fn resolve_from_context(ctx: &HttpContext) -> Option<Self> {
        let entry = ctx
            .configuration
            .get_entry("client_ip_from_header", false)?;
        let header_value = entry.args.first()?.as_string_with_interpolations(ctx)?;
        let header = ClientIpHeader::from_str(&header_value)?;

        Some(Self {
            header,
            trusted_proxies: TrustedProxies::of_loaded(entry),
        })
    }

    #[inline]
    #[must_use]
    pub const fn header_name(&self) -> &'static str {
        self.header.header_name()
    }
}

/// The entries of one `X-Forwarded-For` line, the last one first. Empty
/// elements are not entries (RFC 9110 section 5.6.1.2).
fn x_forwarded_for_from_right(
    line: &http::HeaderValue,
) -> impl Iterator<Item = Option<IpAddr>> + '_ {
    line.as_bytes()
        .rsplit(|&byte| byte == b',')
        .map(<[u8]>::trim_ascii)
        .filter(|entry| !entry.is_empty())
        .map(|entry| std::str::from_utf8(entry).ok().and_then(parse_node))
}

/// The address in a node, with or without a port: `192.0.2.1`,
/// `192.0.2.1:80`, `2001:db8::1`, `[2001:db8::1]` or `[2001:db8::1]:80`.
///
/// `unknown` and obfuscated identifiers such as `_hidden` have none.
fn parse_node(node: &str) -> Option<IpAddr> {
    if let Ok(ip) = node.parse::<IpAddr>() {
        return Some(ip.to_canonical());
    }
    if let Some(rest) = node.strip_prefix('[') {
        let (ip, port) = rest.split_once(']')?;
        let has_valid_port = port.is_empty() || port.strip_prefix(':').is_some_and(is_node_port);
        let ip = ip.parse::<Ipv6Addr>().ok().filter(|_| has_valid_port)?;
        return Some(IpAddr::V6(ip).to_canonical());
    }
    let (ip, port) = node.split_once(':')?;
    let ip = ip.parse::<Ipv4Addr>().ok().filter(|_| is_node_port(port))?;
    Some(IpAddr::V4(ip))
}

/// Whether `port` is a port number or an obfuscated port (RFC 7239 section 6).
fn is_node_port(port: &str) -> bool {
    port.strip_prefix('_').map_or_else(
        || port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok(),
        |name| {
            !name.is_empty()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        },
    )
}

/// The address in the `for` parameter of each element of one `Forwarded` line.
///
/// An element that does not follow the grammar has no address. In particular,
/// a quote that a client leaves open makes the rest of the line one element
/// without an address, instead of hiding what the proxies appended.
fn forwarded_for(line: &[u8]) -> Vec<Option<IpAddr>> {
    split_unquoted(line, b',')
        .into_iter()
        .filter(|element| !element.is_empty())
        .map(forwarded_element_for)
        .collect()
}

fn forwarded_element_for(element: &[u8]) -> Option<IpAddr> {
    let mut address = None;
    for pair in split_unquoted(element, b';') {
        if pair.is_empty() {
            continue;
        }
        let equals = pair.iter().position(|&byte| byte == b'=')?;
        let (name, value) = (pair.get(..equals)?, pair.get(equals + 1..)?);
        let value = forwarded_value(value)?;
        if name.eq_ignore_ascii_case(b"for") {
            // A parameter must not occur twice (RFC 7239 section 4).
            if address.is_some() {
                return None;
            }
            address = Some(std::str::from_utf8(value).ok().and_then(parse_node)?);
        }
    }
    address
}

/// The content of a parameter value: a quoted string, or anything without
/// quotes, as some proxies do not quote ports and IPv6 addresses. Escapes are
/// kept, because no address has them.
fn forwarded_value(value: &[u8]) -> Option<&[u8]> {
    let Some(quoted) = value.strip_prefix(b"\"") else {
        return (!value.contains(&b'"')).then_some(value);
    };
    let mut bytes = quoted.iter().enumerate();
    while let Some((index, byte)) = bytes.next() {
        match byte {
            b'\\' => {
                bytes.next()?;
            }
            b'"' => {
                return (index + 1 == quoted.len())
                    .then(|| quoted.get(..index))
                    .flatten();
            }
            _ => {}
        }
    }
    None
}

/// Where a byte of a field value stands with respect to quoted strings.
#[derive(Clone, Copy)]
enum Quoting {
    Outside,
    Inside,
    /// Inside, right after a `\`.
    Escaped,
}

impl Quoting {
    const fn after(self, byte: u8) -> Self {
        match (self, byte) {
            (Self::Outside, b'"') | (Self::Escaped, _) => Self::Inside,
            (Self::Inside, b'\\') => Self::Escaped,
            (Self::Inside, b'"') | (Self::Outside, _) => Self::Outside,
            (Self::Inside, _) => Self::Inside,
        }
    }
}

/// Splits `value` at each `separator` outside quoted strings, and trims the
/// parts.
#[must_use]
pub fn split_unquoted(value: &[u8], separator: u8) -> Vec<&[u8]> {
    let mut quoting = Quoting::Outside;
    value
        .split(|&byte| {
            let is_separator = match quoting {
                Quoting::Outside => byte == separator,
                Quoting::Inside | Quoting::Escaped => false,
            };
            quoting = quoting.after(byte);
            is_separator
        })
        .map(<[u8]>::trim_ascii)
        .collect()
}

/// Turns a range of IPv4-mapped IPv6 addresses into the IPv4 range. Ranges in a
/// configuration need this, as the address of a client is compared in its
/// [canonical](IpAddr::to_canonical) form.
#[must_use]
pub fn canonical_cidr(cidr: IpCidr) -> IpCidr {
    let IpCidr::V6(v6) = cidr else {
        return cidr;
    };
    v6.network_length()
        .checked_sub(96)
        .zip(v6.first_address().to_ipv4_mapped())
        .and_then(|(length, address)| Ipv4Cidr::new(address, length).ok())
        .map_or(cidr, IpCidr::V4)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferric_core::config::{
        ServerConfigurationBlock, ServerConfigurationInterpolatedStringPart,
        ServerConfigurationValue,
    };

    #[test]
    fn client_ip_header_from_str_valid() {
        assert_eq!(
            ClientIpHeader::from_str("x-forwarded-for"),
            Some(ClientIpHeader::XForwardedFor)
        );
        assert_eq!(
            ClientIpHeader::from_str("X-Forwarded-For"),
            Some(ClientIpHeader::XForwardedFor)
        );
        assert_eq!(
            ClientIpHeader::from_str("FORWARDED"),
            Some(ClientIpHeader::Forwarded)
        );
        assert_eq!(
            ClientIpHeader::from_str("forwarded"),
            Some(ClientIpHeader::Forwarded)
        );
    }

    #[test]
    fn client_ip_header_from_str_invalid() {
        assert_eq!(ClientIpHeader::from_str("x-real-ip"), None);
        assert_eq!(ClientIpHeader::from_str("cf-connecting-ip"), None);
        assert_eq!(ClientIpHeader::from_str(""), None);
    }

    fn extract(header: ClientIpHeader, trusted: &[&str], lines: &[&str]) -> Option<String> {
        let config = ClientIpFromHeaderConfig {
            header,
            trusted_proxies: TrustedProxies(
                trusted
                    .iter()
                    .map(|cidr| canonical_cidr(cidr.parse().unwrap()))
                    .collect(),
            ),
        };
        let mut headers = http::HeaderMap::new();
        for line in lines {
            headers.append(
                header.header_name(),
                http::HeaderValue::from_bytes(line.as_bytes()).unwrap(),
            );
        }
        config.extract_client_ip(&headers).map(|ip| ip.to_string())
    }

    // Requirement: a client cannot choose its own address by sending the header
    // itself, as the trusted proxies append to what it sent.
    #[test]
    fn x_forwarded_for_is_read_from_the_right() {
        for (lines, expected) in [
            (&["192.0.2.1"][..], Some("192.0.2.1")),
            (&["6.6.6.6, 192.0.2.1"], Some("192.0.2.1")),
            (&["6.6.6.6, 192.0.2.1, 10.0.0.2"], Some("192.0.2.1")),
            (&["6.6.6.6", "192.0.2.1", "10.0.0.2"], Some("192.0.2.1")),
            // Every hop is trusted.
            (&["10.0.0.3, 10.0.0.2"], Some("10.0.0.3")),
            // Something that is not an address ends the trusted part.
            (&["6.6.6.6, unknown, 10.0.0.2"], Some("10.0.0.2")),
            (&["6.6.6.6, unknown"], None),
            (&["6.6.6.6, \u{e9}"], None),
            (&["6.6.6.6, 192.0.2.1:99999"], None),
            (&["6.6.6.6, 192.0.2.1:"], None),
            (&["6.6.6.6, 192.0.2.1:+80"], None),
            (&["6.6.6.6, [192.0.2.1]"], None),
            (&["6.6.6.6, [2001:db8::1]80"], None),
            (&["6.6.6.6, [2001:db8::1"], None),
            // Empty elements do not count.
            (&["192.0.2.1, , 10.0.0.2,", ""], Some("192.0.2.1")),
            (&["", " , "], None),
            (&[], None),
            // Ports, and the forms of IPv6 addresses.
            (&["6.6.6.6, 192.0.2.1:5678"], Some("192.0.2.1")),
            (&["192.0.2.1, 10.0.0.2:5678"], Some("192.0.2.1")),
            (&["6.6.6.6, 2001:db8::1"], Some("2001:db8::1")),
            (&["6.6.6.6, [2001:db8::1]"], Some("2001:db8::1")),
            (&["6.6.6.6, [2001:db8::1]:80"], Some("2001:db8::1")),
            (&["6.6.6.6, ::ffff:192.0.2.1"], Some("192.0.2.1")),
            (&["192.0.2.1, [::ffff:10.0.0.2]:80"], Some("192.0.2.1")),
        ] {
            assert_eq!(
                extract(ClientIpHeader::XForwardedFor, &["10.0.0.0/8"], lines).as_deref(),
                expected,
                "{lines:?}"
            );
        }
    }

    #[test]
    fn forwarded_is_read_from_the_right() {
        for (lines, expected) in [
            (&["for=192.0.2.1;proto=https"][..], Some("192.0.2.1")),
            (&["for=6.6.6.6, for=192.0.2.1"], Some("192.0.2.1")),
            (
                &["for=6.6.6.6", "For=192.0.2.1 , proto=http;for=10.0.0.2"],
                Some("192.0.2.1"),
            ),
            (&["for=10.0.0.3, for=10.0.0.2"], Some("10.0.0.3")),
            (&["for=6.6.6.6, for=\"192.0.2.1:80\""], Some("192.0.2.1")),
            (
                &["for=6.6.6.6, for=\"[2001:db8::1]:_x\";by=\"[::1]\""],
                Some("2001:db8::1"),
            ),
            (&["for=6.6.6.6, for=[2001:db8::1]"], Some("2001:db8::1")),
            // Nodes without an address, and elements without a node.
            (
                &["for=6.6.6.6, for=_hidden, for=10.0.0.2"],
                Some("10.0.0.2"),
            ),
            (&["for=6.6.6.6, for=\"_hidden\""], None),
            (&["for=6.6.6.6, for=unknown"], None),
            (&["for=6.6.6.6, proto=https;by=203.0.113.43"], None),
            (&["for=6.6.6.6;for=192.0.2.1"], None),
            (&["for"], None),
            (&["for=192.0.2.1, ,", ""], Some("192.0.2.1")),
            // Separators in quotes, and quotes that a client left open.
            (&["for=192.0.2.1;host=\"a,b;c\\\"\""], Some("192.0.2.1")),
            (&["for=6.6.6.6;host=\", for=192.0.2.1;proto=http"], None),
            (&["for=6.6.6.6;host=\", for=\"[2001:db8::1]\""], None),
            (
                &["for=6.6.6.6;host=\", for=\"[2001:db8::1]\";by=\"[::1]\""],
                None,
            ),
            (&["for=6.6.6.6;host=\"", "for=192.0.2.1"], Some("192.0.2.1")),
        ] {
            assert_eq!(
                extract(ClientIpHeader::Forwarded, &["10.0.0.0/8"], lines).as_deref(),
                expected,
                "{lines:?}"
            );
        }
    }

    #[test]
    fn ipv4_mapped_ranges_are_ipv4_ranges() {
        for (cidr, ip, expected) in [
            ("::ffff:10.0.0.0/104", "10.1.2.3", true),
            ("::ffff:10.0.0.0/104", "::ffff:10.1.2.3", true),
            ("::ffff:10.0.0.0/104", "11.0.0.1", false),
            ("10.0.0.0/8", "::ffff:10.1.2.3", true),
            ("::/0", "10.1.2.3", false),
            ("2001:db8::/32", "2001:db8::1", true),
        ] {
            assert_eq!(
                TrustedProxies(vec![canonical_cidr(cidr.parse().unwrap())])
                    .contains(ip.parse().unwrap()),
                expected,
                "{cidr} {ip}"
            );
        }
    }

    // Requirement: a value that is no address is refused, also one that depends
    // on the request, as a client could then choose who is trusted.
    #[test]
    fn an_unusable_trusted_proxy_is_refused() {
        let text = |value: &str| ServerConfigurationValue::String(value.to_string(), None);
        let variable = |name: &str| {
            let part = ServerConfigurationInterpolatedStringPart::Variable(name.to_string());
            ServerConfigurationValue::InterpolatedString(vec![part], None)
        };
        for (value, message) in [
            (text("192.0.2.1"), None),
            (text("10.0.0.300"), Some("\"10.0.0.300\"")),
            (
                variable("request.header.x_proxy"),
                Some("\"{{request.header.x_proxy}}\""),
            ),
            (
                ServerConfigurationValue::Number(1, None),
                Some("that is not text"),
            ),
        ] {
            let trusted_proxy = ServerConfigurationDirectiveEntry {
                args: vec![text("10.0.0.0/8"), value],
                ..Default::default()
            };
            let directives = std::iter::once(("trusted_proxy".to_string(), vec![trusted_proxy]));
            let entry = ServerConfigurationDirectiveEntry {
                children: Some(ServerConfigurationBlock {
                    directives: std::sync::Arc::new(directives.collect()),
                    ..Default::default()
                }),
                ..Default::default()
            };
            let trusted = TrustedProxies::from_entry(&entry);
            let Some(message) = message else {
                let trusted = trusted.unwrap();
                assert!(trusted.contains("10.1.2.3".parse().unwrap()));
                assert!(trusted.contains("192.0.2.1".parse().unwrap()));
                continue;
            };
            let error = trusted.unwrap_err().to_string();
            assert!(error.contains(message), "{error}");
        }
    }
}
