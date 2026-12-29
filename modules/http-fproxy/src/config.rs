//! Configuration parsing for the forward proxy module.

use std::error::Error;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use std::time::Duration;

use ferric_core::config::{ServerConfigurationBlock, ServerConfigurationValue};
use ipnet::IpNet;

/// Default denied IP ranges: addresses that are not public destinations. The list is documented
/// in `docs/configuration/proxy/forward-proxy.md`.
const DEFAULT_DENIED_IPS: [IpNet; 29] = [
    IpNet::new_assert(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8),
    IpNet::new_assert(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 128),
    IpNet::new_assert(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 0)), 8),
    IpNet::new_assert(IpAddr::V6(Ipv6Addr::LOCALHOST), 128),
    IpNet::new_assert(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 8),
    IpNet::new_assert(IpAddr::V4(Ipv4Addr::new(172, 16, 0, 0)), 12),
    IpNet::new_assert(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 0)), 16),
    IpNet::new_assert(IpAddr::V4(Ipv4Addr::new(169, 254, 0, 0)), 16),
    IpNet::new_assert(IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0)), 10),
    IpNet::new_assert(IpAddr::V6(Ipv6Addr::new(0xfec0, 0, 0, 0, 0, 0, 0, 0)), 10),
    IpNet::new_assert(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 0)), 10),
    IpNet::new_assert(IpAddr::V4(Ipv4Addr::new(192, 0, 0, 0)), 24),
    IpNet::new_assert(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)), 24),
    IpNet::new_assert(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 0)), 24),
    IpNet::new_assert(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 0)), 24),
    IpNet::new_assert(
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0)),
        32,
    ),
    IpNet::new_assert(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 0)), 15),
    IpNet::new_assert(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 0)), 4),
    IpNet::new_assert(IpAddr::V6(Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0)), 8),
    IpNet::new_assert(IpAddr::V4(Ipv4Addr::new(240, 0, 0, 0)), 4),
    IpNet::new_assert(IpAddr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0)), 7),
    IpNet::new_assert(
        IpAddr::V6(Ipv6Addr::new(0x64, 0xff9b, 1, 0, 0, 0, 0, 0)),
        48,
    ),
    IpNet::new_assert(IpAddr::V6(Ipv6Addr::new(0x100, 0, 0, 0, 0, 0, 0, 0)), 64),
    IpNet::new_assert(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)), 32),
    IpNet::new_assert(IpAddr::V4(Ipv4Addr::new(168, 63, 129, 16)), 32),
    IpNet::new_assert(IpAddr::V4(Ipv4Addr::new(192, 88, 99, 0)), 24),
    IpNet::new_assert(IpAddr::V6(Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0)), 23),
    IpNet::new_assert(IpAddr::V6(Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 0)), 20),
    IpNet::new_assert(IpAddr::V6(Ipv6Addr::new(0x5f00, 0, 0, 0, 0, 0, 0, 0)), 16),
];

/// The same as for the tunnels of the reverse proxy.
const DEFAULT_TUNNEL_TIMEOUT: Duration = Duration::from_hours(1);

fn default_allowed_ports() -> Vec<u16> {
    vec![80, 443]
}

/// An `allow_domains` pattern.
#[derive(Clone, Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum DomainPattern {
    /// `*`: every domain.
    Any,
    /// A domain that must match exactly.
    Exact(String),
    /// `*.parent`: every domain below `parent`, but not `parent` itself. Holds `parent` without
    /// the leading dot.
    Subdomain(String),
}

impl From<&str> for DomainPattern {
    fn from(pattern: &str) -> Self {
        if pattern == "*" {
            Self::Any
        } else if let Some(parent) = pattern.strip_prefix("*.") {
            Self::Subdomain(parent.to_string())
        } else {
            // FIXME: any other leading `*` is dropped and the rest is an exact match, so
            // `*example.com` matches only `example.com`. The validator accepts such patterns.
            Self::Exact(pattern.strip_prefix('*').unwrap_or(pattern).to_string())
        }
    }
}

impl DomainPattern {
    #[inline]
    pub(crate) fn matches(&self, domain: &str) -> bool {
        match self {
            Self::Any => true,
            Self::Exact(name) => domain == name,
            Self::Subdomain(parent) => domain
                .strip_suffix(parent.as_str())
                .is_some_and(|labels| labels.ends_with('.')),
        }
    }
}

/// The HTTP version used for upstream connections.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum UpstreamHttpVersion {
    Http10,
    Http11,
}

/// An `http_version` argument other than `1.0` or `1.1`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct UnsupportedHttpVersion;

impl TryFrom<&str> for UpstreamHttpVersion {
    type Error = UnsupportedHttpVersion;

    /// Parses an `http_version` argument.
    #[inline]
    fn try_from(value: &str) -> Result<Self, Self::Error> {
        match value {
            "1.0" => Ok(Self::Http10),
            "1.1" => Ok(Self::Http11),
            _ => Err(UnsupportedHttpVersion),
        }
    }
}

impl From<UpstreamHttpVersion> for http::Version {
    #[inline]
    fn from(version: UpstreamHttpVersion) -> Self {
        match version {
            UpstreamHttpVersion::Http10 => Self::HTTP_10,
            UpstreamHttpVersion::Http11 => Self::HTTP_11,
        }
    }
}

/// A parsed forward proxy configuration block.
#[derive(Clone)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ForwardProxyConfig {
    /// Allowed destination domains (supports `*` wildcards).
    /// If empty, all domains are denied (deny-by-default).
    pub(crate) allow_domains: Vec<DomainPattern>,
    /// Allowed destination ports.
    pub(crate) allow_ports: Vec<u16>,
    /// Denied destination IP ranges (applied after DNS resolution).
    pub(crate) deny_ips: Vec<IpNet>,
    /// Enable HTTP CONNECT tunneling.
    pub(crate) connect_method: bool,
    pub(crate) http_version: UpstreamHttpVersion,
    /// How long a tunnel stays open without a byte in either direction. `None` for no limit.
    pub(crate) tunnel_timeout: Option<Duration>,
}

impl Default for ForwardProxyConfig {
    fn default() -> Self {
        Self {
            allow_domains: Vec::new(),
            allow_ports: Vec::new(),
            deny_ips: DEFAULT_DENIED_IPS.to_vec(),
            connect_method: true,
            http_version: UpstreamHttpVersion::Http11,
            tunnel_timeout: Some(DEFAULT_TUNNEL_TIMEOUT),
        }
    }
}

/// Parse forward proxy configuration from an `HttpContext`.
///
/// Returns `Some(config)` if `forward_proxy` is enabled, `None` otherwise.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn parse_forward_proxy_config(
    ctx: &ferric_http::HttpContext,
) -> Result<Option<ForwardProxyConfig>, Box<dyn Error + Send + Sync>> {
    let Some(entry) = ctx.configuration.get_entry("forward_proxy", false) else {
        return Ok(None);
    };

    if let Some(first_arg) = entry.args.first()
        && first_arg.as_boolean() == Some(false)
    {
        return Ok(None);
    }

    // FIXME: without a block, `allow_ports` is empty instead of the documented 80 and 443. Every
    // request is still denied because `allow_domains` is empty too, but the log reports a port
    // denial instead of a domain denial.
    let Some(block) = &entry.children else {
        return Ok(Some(ForwardProxyConfig::default()));
    };
    parse_forward_proxy_block(block).map(Some)
}

fn directive_args<'a>(
    block: &'a ServerConfigurationBlock,
    name: &str,
) -> impl Iterator<Item = &'a ServerConfigurationValue> + use<'a> {
    block
        .directives
        .get(name)
        .into_iter()
        .flatten()
        .flat_map(|entry| &entry.args)
}

fn last_directive_arg<'a>(
    block: &'a ServerConfigurationBlock,
    name: &str,
) -> Option<&'a ServerConfigurationValue> {
    block
        .directives
        .get(name)
        .and_then(|entries| entries.last())
        .and_then(|entry| entry.args.first())
}

fn parse_deny_ip(value: &str) -> Option<IpNet> {
    IpNet::from_str(value).ok().or_else(|| {
        IpAddr::from_str(value)
            .ok()
            .map(|ip| IpNet::from(ip.to_canonical()))
    })
}

fn parse_forward_proxy_block(
    block: &ServerConfigurationBlock,
) -> Result<ForwardProxyConfig, Box<dyn Error + Send + Sync>> {
    let http_version = match last_directive_arg(block, "http_version").and_then(|v| v.as_str()) {
        None => UpstreamHttpVersion::Http11,
        Some(http_version) => {
            UpstreamHttpVersion::try_from(http_version).map_err(|UnsupportedHttpVersion| {
                format!("Invalid `http_version`: {http_version}. Expected 1.0 or 1.1")
            })?
        }
    };

    let allow_domains = directive_args(block, "allow_domains")
        .filter_map(ServerConfigurationValue::as_str)
        .map(DomainPattern::from)
        .collect();

    let allow_ports = if block.directives.contains_key("allow_ports") {
        directive_args(block, "allow_ports")
            .filter_map(ServerConfigurationValue::as_number)
            .filter_map(|port| u16::try_from(port).ok().filter(|&port| port != 0))
            .collect()
    } else {
        default_allowed_ports()
    };

    let deny_ips = if block.directives.contains_key("deny_ips") {
        directive_args(block, "deny_ips")
            .filter_map(ServerConfigurationValue::as_str)
            .filter_map(parse_deny_ip)
            .collect()
    } else {
        DEFAULT_DENIED_IPS.to_vec()
    };

    let connect_method = last_directive_arg(block, "connect_method")
        .and_then(ServerConfigurationValue::as_boolean)
        .unwrap_or(true);

    let tunnel_timeout = match last_directive_arg(block, "tunnel_timeout") {
        Some(argument) if argument.as_boolean() == Some(false) => None,
        Some(argument) => argument.as_duration().or(Some(DEFAULT_TUNNEL_TIMEOUT)),
        None => Some(DEFAULT_TUNNEL_TIMEOUT),
    };

    Ok(ForwardProxyConfig {
        allow_domains,
        allow_ports,
        deny_ips,
        connect_method,
        http_version,
        tunnel_timeout,
    })
}

#[inline]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn domain_matches(allow_domains: &[DomainPattern], domain: &str) -> bool {
    allow_domains.iter().any(|d| d.matches(domain))
}

#[inline]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn port_allowed(allow_ports: &[u16], port: u16) -> bool {
    allow_ports.contains(&port)
}

#[inline]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn ip_denied(deny_ips: &[IpNet], ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    let (v4, mapped) = match ip {
        IpAddr::V4(v4) => (Some(v4), Some(v4.to_ipv6_mapped())),
        IpAddr::V6(v6) => (embedded_ipv4(v6), None),
    };
    deny_ips.iter().any(|net| {
        net.contains(&ip)
            || v4.is_some_and(|v4| net.contains(&IpAddr::V4(v4)))
            || mapped.is_some_and(|v6| is_ipv4_mapped(net) && net.contains(&IpAddr::V6(v6)))
    })
}

/// Whether `net` lies inside `::ffff:0:0/96`, so that it stands for IPv4 addresses. A wider range
/// such as `::/0` is about IPv6 only.
fn is_ipv4_mapped(net: &IpNet) -> bool {
    match net {
        IpNet::V4(_) => false,
        IpNet::V6(net) => net.prefix_len() >= 96 && net.network().to_ipv4_mapped().is_some(),
    }
}

/// The IPv4 address that a NAT64 gateway (`64:ff9b::/96`, RFC 6052), a 6to4 relay (`2002::/16`,
/// RFC 3056) or an old translator (`::ffff:0:0:0/96`) sends the traffic for `ip` to, or that an
/// IPv4-compatible address (`::/96`, RFC 4291 section 2.5.5.1) stands for.
///
/// The prefix for translators is from RFC 2765. RFC 6145 and later RFC 7915 replaced it, without
/// this prefix.
fn embedded_ipv4(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    let from_segments =
        |high: u16, low: u16| Ipv4Addr::from((u32::from(high) << 16) | u32::from(low));
    match ip.segments() {
        [0x64, 0xff9b, 0, 0, 0, 0, high, low]
        | [0x2002, high, low, ..]
        | [0, 0, 0, 0, 0 | 0xffff, 0, high, low] => Some(from_segments(high, low)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_domain_matches() {
        let patterns = [
            DomainPattern::from("example.com"),
            DomainPattern::from("*.example.com"),
        ];

        assert!(domain_matches(&patterns, "example.com"));
        assert!(domain_matches(&patterns, "api.example.com"));
        assert!(!domain_matches(&patterns, "evil.com"));
        assert!(!domain_matches(&patterns, "notexample.com"));
    }

    #[test]
    fn test_domain_matches_empty() {
        // deny-by-default when no patterns configured
        let patterns: [DomainPattern; 0] = [];
        assert!(!domain_matches(&patterns, "example.com"));
    }

    #[test]
    fn test_port_allowed() {
        assert!(port_allowed(&[80, 443], 80));
        assert!(port_allowed(&[80, 443], 443));
        assert!(!port_allowed(&[80, 443], 8080));
        assert!(!port_allowed(&[], 80));
    }

    #[test]
    fn default_denied_ips_match_documented_ranges() {
        // Requirement: the default deny list is the table in
        // docs/configuration/proxy/forward-proxy.md, in that order.
        let documented: Vec<IpNet> = [
            "0.0.0.0/8",
            "::/128",
            "127.0.0.0/8",
            "::1/128",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "169.254.0.0/16",
            "fe80::/10",
            "fec0::/10",
            "100.64.0.0/10",
            "192.0.0.0/24",
            "192.0.2.0/24",
            "198.51.100.0/24",
            "203.0.113.0/24",
            "2001:db8::/32",
            "198.18.0.0/15",
            "224.0.0.0/4",
            "ff00::/8",
            "240.0.0.0/4",
            "fc00::/7",
            "64:ff9b:1::/48",
            "100::/64",
            "169.254.169.254/32",
            "168.63.129.16/32",
            "192.88.99.0/24",
            "2001::/23",
            "3fff::/20",
            "5f00::/16",
        ]
        .iter()
        .map(|range| range.parse().unwrap())
        .collect();
        assert_eq!(DEFAULT_DENIED_IPS.to_vec(), documented);
    }

    #[test]
    fn test_ip_denied() {
        let denied = DEFAULT_DENIED_IPS;
        let localhost: IpAddr = "127.0.0.1".parse().unwrap();
        assert!(ip_denied(&denied, localhost));
        let private: IpAddr = "192.168.0.1".parse().unwrap();
        assert!(ip_denied(&denied, private));
        let rfc1918: IpAddr = "10.0.0.1".parse().unwrap();
        assert!(ip_denied(&denied, rfc1918));
        let metadata: IpAddr = "169.254.169.254".parse().unwrap();
        assert!(ip_denied(&denied, metadata));
        let public: IpAddr = "8.8.8.8".parse().unwrap();
        assert!(!ip_denied(&denied, public));
    }

    #[test]
    fn addresses_that_are_not_public_are_denied_by_default() {
        for ip in [
            "fe80::1",
            "fc00::1",
            "fd00::1",
            "ff02::1",
            "224.0.0.1",
            "255.255.255.255",
            "198.18.0.1",
            "192.0.0.192",
            "64:ff9b:1::a00:1",
            // NAT64 and 6to4 forms of 10.0.0.1 and 169.254.169.254.
            "64:ff9b::a00:1",
            "64:ff9b::a9fe:a9fe",
            "2002:a00:1::",
            "::ffff:10.0.0.1",
            // IPv4-compatible and IPv4-translated forms.
            "::10.0.0.1",
            "::ffff:0:10.0.0.1",
            "168.63.129.16",
            "64:ff9b::168.63.129.16",
            "192.88.99.1",
            // Teredo, the newer documentation range and segment routing.
            "2001::1",
            "3fff::1",
            "5f00::1",
        ] {
            assert!(ip_denied(&DEFAULT_DENIED_IPS, ip.parse().unwrap()), "{ip}");
        }
        // The same forms of 8.8.8.8 stay allowed: an IPv6-only network with DNS64 needs them.
        for ip in [
            "8.8.8.8",
            "2001:4860:4860::8888",
            "64:ff9b::808:808",
            "2002:808:808::",
            "2001:200::1",
        ] {
            assert!(!ip_denied(&DEFAULT_DENIED_IPS, ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn an_ipv4_mapped_range_denies_ipv4_addresses() {
        let denied = ["::ffff:10.0.0.0/104".parse().unwrap()];
        assert!(ip_denied(&denied, "10.1.2.3".parse().unwrap()));
        assert!(ip_denied(&denied, "::ffff:10.1.2.3".parse().unwrap()));
        assert!(!ip_denied(&denied, "11.1.2.3".parse().unwrap()));
    }

    #[test]
    fn a_wide_ipv6_range_does_not_deny_ipv4_addresses() {
        let denied = ["::/0".parse().unwrap()];
        assert!(ip_denied(&denied, "2001:4860:4860::8888".parse().unwrap()));
        assert!(!ip_denied(&denied, "8.8.8.8".parse().unwrap()));
        assert!(!ip_denied(&denied, "::ffff:8.8.8.8".parse().unwrap()));
        let denied = ["::ffff:0:0/96".parse().unwrap()];
        assert!(ip_denied(&denied, "8.8.8.8".parse().unwrap()));
    }

    fn string(value: &str) -> ServerConfigurationValue {
        ServerConfigurationValue::String(value.to_string(), None)
    }

    fn number(value: i64) -> ServerConfigurationValue {
        ServerConfigurationValue::Number(value, None)
    }

    fn block(directives: Vec<(&str, Vec<ServerConfigurationValue>)>) -> ServerConfigurationBlock {
        ServerConfigurationBlock {
            directives: std::sync::Arc::new(
                directives
                    .into_iter()
                    .map(|(name, args)| {
                        (
                            name.to_string(),
                            vec![ferric_core::config::ServerConfigurationDirectiveEntry {
                                args,
                                children: None,
                                span: None,
                            }],
                        )
                    })
                    .collect(),
            ),
            ..ServerConfigurationBlock::default()
        }
    }

    #[test]
    fn domain_patterns_parse_documented_forms() {
        // Requirement: `*` allows every domain and `*.parent` allows the subdomains of `parent`.
        assert_eq!(DomainPattern::from("*"), DomainPattern::Any);
        assert_eq!(
            DomainPattern::from("*.example.com"),
            DomainPattern::Subdomain("example.com".to_string())
        );
        assert_eq!(
            DomainPattern::from("example.com"),
            DomainPattern::Exact("example.com".to_string())
        );
        assert!(DomainPattern::from("*").matches("any.host"));
        assert!(DomainPattern::from("*.example.com").matches("a.b.example.com"));
        assert!(!DomainPattern::from("*.example.com").matches("example.com"));
        assert!(!DomainPattern::from("example.com").matches("api.example.com"));
    }

    #[test]
    fn empty_block_uses_documented_defaults() {
        let config = parse_forward_proxy_block(&block(vec![])).unwrap();
        assert_eq!(config.allow_domains, Vec::<DomainPattern>::new());
        assert_eq!(config.allow_ports, [80, 443]);
        assert_eq!(config.deny_ips, DEFAULT_DENIED_IPS);
        assert!(config.connect_method);
        assert_eq!(config.http_version, UpstreamHttpVersion::Http11);
        assert_eq!(config.tunnel_timeout, Some(Duration::from_hours(1)));
    }

    #[test]
    fn a_tunnel_timeout_is_a_duration_or_false() {
        for (argument, limit) in [
            (string("30m"), Some(Duration::from_mins(30))),
            (ServerConfigurationValue::Boolean(false, None), None),
        ] {
            let block = block(vec![("tunnel_timeout", vec![argument])]);
            let config = parse_forward_proxy_block(&block).unwrap();
            assert_eq!(config.tunnel_timeout, limit);
        }
    }

    #[test]
    fn directives_set_their_fields() {
        let config = parse_forward_proxy_block(&block(vec![
            (
                "allow_domains",
                vec![string("example.com"), string("*.example.org")],
            ),
            ("allow_ports", vec![number(8080)]),
            (
                "connect_method",
                vec![ServerConfigurationValue::Boolean(false, None)],
            ),
            ("http_version", vec![string("1.0")]),
        ]))
        .unwrap();
        assert_eq!(
            config.allow_domains,
            [
                DomainPattern::Exact("example.com".to_string()),
                DomainPattern::Subdomain("example.org".to_string()),
            ]
        );
        assert_eq!(config.allow_ports, [8080]);
        assert!(!config.connect_method);
        assert_eq!(config.http_version, UpstreamHttpVersion::Http10);
        assert_eq!(
            http::Version::from(config.http_version),
            http::Version::HTTP_10
        );
    }

    #[test]
    fn deny_ips_replaces_the_default_list() {
        // Requirement: a configured `deny_ips` overrides the built-in list; a bare IP denies that
        // one address, and an IPv4-mapped IPv6 address denies the IPv4 address.
        let config = parse_forward_proxy_block(&block(vec![(
            "deny_ips",
            vec![string("10.0.0.0/8"), string("::ffff:127.0.0.1")],
        )]))
        .unwrap();
        let expected: Vec<IpNet> = vec![
            "10.0.0.0/8".parse().unwrap(),
            "127.0.0.1/32".parse().unwrap(),
        ];
        assert_eq!(config.deny_ips, expected);
    }

    #[test]
    fn unknown_http_version_is_an_error() {
        let Err(error) =
            parse_forward_proxy_block(&block(vec![("http_version", vec![string("2")])]))
        else {
            panic!("http_version 2 must be rejected");
        };
        assert_eq!(
            error.to_string(),
            "Invalid `http_version`: 2. Expected 1.0 or 1.1"
        );
    }
}
