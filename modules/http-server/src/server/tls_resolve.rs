use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use ferron_tls::config::TlsClientAuthConfig;

use crate::server::sni::HostnameRadixTree;

/// The address that entries for `ip` are stored under. The configuration
/// resolver treats every loopback address as one, so this does too.
pub(super) const fn ip_key(ip: IpAddr) -> IpAddr {
    let ip = ip.to_canonical();
    if ip.is_loopback() {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    } else {
        ip
    }
}

/// Values by IP address, by hostname, or by both. The root data applies when
/// no entry matches. A hostname entry does not match subdomains; an entry
/// such as `*.example.com` does.
///
/// The entry found has to be the one of the host block that serves the
/// request, so the order of precedence is that of `ThreeStageResolver`.
#[derive(Debug)]
pub(super) struct RadixTree<T> {
    root_data: Option<T>,
    ip_map: BTreeMap<IpAddr, T>,
    host_tree: HostnameRadixTree<T>,
    ip_host_trees: BTreeMap<IpAddr, HostnameRadixTree<T>>,
}

impl<T: Clone> RadixTree<T> {
    #[inline]
    #[must_use]
    pub(super) const fn new() -> Self {
        Self {
            root_data: None,
            ip_map: BTreeMap::new(),
            host_tree: HostnameRadixTree::new(),
            ip_host_trees: BTreeMap::new(),
        }
    }

    #[inline]
    pub(super) fn set_root_data(&mut self, data: T) {
        self.root_data = Some(data);
    }

    #[inline]
    pub(super) fn root_data(&self) -> Option<T> {
        self.root_data.clone()
    }

    #[inline]
    pub(super) fn insert_ip(&mut self, ip: IpAddr, data: T) {
        self.ip_map.insert(ip_key(ip), data);
    }

    #[inline]
    pub(super) fn insert_hostname(&mut self, hostname: &str, data: T) {
        self.host_tree.insert(hostname, data);
    }

    #[inline]
    pub(super) fn insert_ip_and_hostname(&mut self, ip: IpAddr, hostname: &str, data: T) {
        let tree = self.ip_host_trees.entry(ip_key(ip)).or_default();
        tree.insert(hostname, data);
    }

    /// The addresses that have entries, as `ip_key` gives them.
    pub(super) fn ips(&self) -> impl Iterator<Item = IpAddr> {
        self.ip_map.keys().chain(self.ip_host_trees.keys()).copied()
    }

    /// Looks up data for an address and a hostname, of which either can be
    /// absent. Without both, this is the root data.
    #[inline]
    pub(super) fn lookup(&self, ip: Option<IpAddr>, hostname: Option<&str>) -> Option<T> {
        match (ip, hostname) {
            (Some(ip), Some(hostname)) => self.lookup_ip_and_hostname(ip, hostname),
            (Some(ip), None) => self.lookup_ip(ip),
            (None, Some(hostname)) => self.lookup_hostname(hostname),
            (None, None) => self.root_data(),
        }
    }

    #[inline]
    fn lookup_ip(&self, ip: IpAddr) -> Option<T> {
        self.ip_map
            .get(&ip_key(ip))
            .cloned()
            .or_else(|| self.root_data.clone())
    }

    #[inline]
    fn lookup_hostname(&self, hostname: &str) -> Option<T> {
        self.host_tree
            .get(hostname)
            .cloned()
            .or_else(|| self.root_data.clone())
    }

    /// Order of precedence:
    /// 1. ip-specific hostname exact/wildcard
    /// 2. hostname-only entry (including wildcard)
    /// 3. ip-only entry
    /// 4. root data fallback
    #[inline]
    pub(super) fn lookup_ip_and_hostname(&self, ip: IpAddr, hostname: &str) -> Option<T> {
        self.ip_host_trees
            .get(&ip_key(ip))
            .and_then(|tree| tree.get(hostname))
            .or_else(|| self.host_tree.get(hostname))
            .cloned()
            .or_else(|| self.lookup_ip(ip))
    }
}

impl<T: Clone> Default for RadixTree<T> {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

/// What a TLS handshake checks about the client. A request may only use a
/// host whose policy is the one its connection was set up with.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(super) enum ClientAuthPolicy {
    #[default]
    Disabled,
    Enabled(TlsClientAuthConfig),
}

impl From<TlsClientAuthConfig> for ClientAuthPolicy {
    fn from(config: TlsClientAuthConfig) -> Self {
        // Without client authentication, a configured CA has no effect.
        if config.enabled {
            Self::Enabled(config)
        } else {
            Self::Disabled
        }
    }
}

/// The TLS settings of a host. The policy is kept here because a
/// `rustls::ServerConfig` does not tell which one it was built with.
pub(super) struct HostTlsSettings {
    pub resolver: Arc<dyn ferron_tls::TlsResolver>,
    pub client_auth: Arc<ClientAuthPolicy>,
}

pub(super) type TlsResolverRadixTree = RadixTree<Arc<HostTlsSettings>>;

impl TlsResolverRadixTree {
    /// The policy of a handshake for `hostname` on `ip`.
    pub(super) fn client_auth(
        &self,
        ip: Option<IpAddr>,
        hostname: Option<&str>,
    ) -> Arc<ClientAuthPolicy> {
        self.lookup(ip, hostname)
            .map_or_default(|settings| Arc::clone(&settings.client_auth))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn test_insert_and_lookup_ip() {
        let mut tree = RadixTree::new();
        tree.insert_ip(IpAddr::V4(Ipv4Addr::LOCALHOST), "127-resolver".to_string());

        let found = tree.lookup_ip(IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert!(found.is_some());
        assert_eq!(found.unwrap(), "127-resolver");

        let not_found = tree.lookup_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)));
        assert!(not_found.is_none());
    }

    // Requirement: routing treats every loopback address as one, so the
    // connection settings have to as well.
    #[test]
    fn test_loopback_addresses_share_an_entry() {
        let mut tree = RadixTree::new();
        tree.insert_ip(IpAddr::V4(Ipv4Addr::LOCALHOST), "loopback");
        tree.insert_ip_and_hostname("::1".parse().unwrap(), "localhost", "named");

        for ip in ["127.0.0.1", "127.0.0.2", "::1", "::ffff:127.0.0.1"] {
            let ip = ip.parse().unwrap();
            assert_eq!(tree.lookup_ip(ip), Some("loopback"));
            assert_eq!(tree.lookup_ip_and_hostname(ip, "localhost"), Some("named"));
        }
        assert_eq!(tree.lookup_ip("192.0.2.1".parse().unwrap()), None);
    }

    #[test]
    fn test_insert_and_lookup_hostname() {
        let mut tree = RadixTree::new();
        tree.insert_hostname("example.com", "example-com".to_string());

        let found = tree.lookup_hostname("example.com");
        assert!(found.is_some());
        assert_eq!(found.unwrap(), "example-com");

        let not_found = tree.lookup_hostname("test.com");
        assert!(not_found.is_none());
    }

    #[test]
    fn test_wildcard_lookup() {
        let mut tree = RadixTree::new();
        tree.insert_hostname("*.example.com", "wildcard-example-com".to_string());

        let found = tree.lookup_hostname("sub.example.com");
        assert!(found.is_some());
        assert_eq!(found.unwrap(), "wildcard-example-com");
    }

    #[test]
    fn test_hierarchy_priority() {
        let mut tree = RadixTree::new();

        tree.insert_hostname("com", "com-resolver".to_string());
        tree.insert_hostname("example.com", "example-com-resolver".to_string());

        let found = tree.lookup_hostname("example.com");
        assert!(found.is_some());
        assert_eq!(found.unwrap(), "example-com-resolver");
    }

    #[test]
    fn test_mixed_ip_and_hostname() {
        let mut tree = RadixTree::new();

        tree.insert_ip(IpAddr::V4(Ipv4Addr::LOCALHOST), "ip-127".to_string());
        tree.insert_hostname("localhost", "localhost".to_string());

        assert_eq!(
            tree.lookup_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)).as_deref(),
            Some("ip-127")
        );
        assert_eq!(
            tree.lookup_hostname("localhost").as_deref(),
            Some("localhost")
        );
    }

    #[test]
    fn test_btree_ordering() {
        let mut tree = RadixTree::new();

        tree.insert_hostname("z.com", "z-resolver".to_string());
        tree.insert_hostname("a.com", "a-resolver".to_string());
        tree.insert_hostname("m.com", "m-resolver".to_string());

        assert_eq!(tree.lookup_hostname("z.com").as_deref(), Some("z-resolver"));
        assert_eq!(tree.lookup_hostname("a.com").as_deref(), Some("a-resolver"));
        assert_eq!(tree.lookup_hostname("m.com").as_deref(), Some("m-resolver"));
    }

    #[test]
    fn test_insert_ip_and_hostname() {
        let mut tree = RadixTree::new();
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        tree.insert_ip_and_hostname(ip, "localhost", "combined".to_string());

        let found = tree.lookup_ip_and_hostname(ip, "localhost");
        assert!(found.is_some());
        assert_eq!(found.unwrap(), "combined");

        let ip_only = tree.lookup_ip(ip);
        assert!(ip_only.is_none());

        let hostname_only = tree.lookup_hostname("localhost");
        assert!(hostname_only.is_none());
    }

    #[test]
    fn test_ip_and_hostname_with_wildcard() {
        let mut tree = RadixTree::new();
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        tree.insert_ip_and_hostname(ip, "*.example.com", "wildcard".to_string());

        let found = tree.lookup_ip_and_hostname(ip, "sub.example.com");
        assert!(found.is_some());
        assert_eq!(found.unwrap(), "wildcard");
    }

    #[test]
    fn test_ip_and_hostname_without_wildcard() {
        let mut tree = RadixTree::new();
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        tree.insert_ip_and_hostname(ip, "example.com", "exact".to_string());

        let found = tree.lookup_ip_and_hostname(ip, "example.com");
        assert!(found.is_some());
        assert_eq!(found.unwrap(), "exact");

        let not_found = tree.lookup_ip_and_hostname(ip, "sub.example.com");
        assert!(not_found.is_none());
    }

    #[test]
    fn test_lookup_fallback_order() {
        let mut tree = RadixTree::new();

        let ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));
        tree.insert_ip(ip, "ip-only".to_string());
        tree.insert_hostname("example.com", "hostname-only".to_string());

        // The hostname entry comes before the IP entry, as in routing.
        let found = tree.lookup_ip_and_hostname(ip, "example.com");
        assert_eq!(found.as_deref(), Some("hostname-only"));
        let found = tree.lookup_ip_and_hostname(ip, "other.example");
        assert_eq!(found.as_deref(), Some("ip-only"));

        // Without an IP entry, the hostname entry applies.
        let other_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2));
        let found = tree.lookup_ip_and_hostname(other_ip, "example.com");
        assert_eq!(found.as_deref(), Some("hostname-only"));
    }

    #[test]
    fn test_combined_more_specific_than_separate() {
        let mut tree = RadixTree::new();

        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let ip_prefix = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0));
        tree.insert_ip(ip_prefix, "ip-resolver".to_string());
        tree.insert_hostname("example.com", "hostname-resolver".to_string());
        tree.insert_ip_and_hostname(ip, "example.com", "combined-resolver".to_string());

        let found = tree.lookup_ip_and_hostname(ip, "example.com");
        assert!(found.is_some());
        assert_eq!(found.unwrap(), "combined-resolver");
    }

    #[test]
    fn test_ipv6_support() {
        let mut tree = RadixTree::new();
        let ip = IpAddr::V6("::1".parse().unwrap());
        tree.insert_ip(ip, "ipv6-localhost".to_string());

        let found = tree.lookup_ip(ip);
        assert!(found.is_some());
        assert_eq!(found.unwrap(), "ipv6-localhost");
    }

    #[test]
    fn test_root_data() {
        let mut tree = RadixTree::new();

        assert!(tree.root_data().is_none());

        tree.set_root_data("root-resolver".to_string());
        assert!(tree.root_data().is_some());
        assert_eq!(tree.root_data().unwrap(), "root-resolver");

        let ip = IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4));
        let found = tree.lookup_ip(ip);
        assert!(found.is_some());
        assert_eq!(found.unwrap(), "root-resolver");

        let found = tree.lookup_hostname("nonexistent.com");
        assert!(found.is_some());
        assert_eq!(found.unwrap(), "root-resolver");
    }

    #[test]
    fn test_root_data_with_specific_matches() {
        let mut tree = RadixTree::new();
        tree.set_root_data("root-resolver".to_string());

        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        tree.insert_ip(ip, "specific-resolver".to_string());

        let found = tree.lookup_ip(ip);
        assert!(found.is_some());
        assert_eq!(found.unwrap(), "specific-resolver");

        let other_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));
        let found = tree.lookup_ip(other_ip);
        assert!(found.is_some());
        assert_eq!(found.unwrap(), "root-resolver");
    }

    #[test]
    fn test_lookup_ip_and_hostname_with_root_fallback() {
        let mut tree = RadixTree::new();
        tree.set_root_data("root-resolver".to_string());

        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let found = tree.lookup_ip_and_hostname(ip, "example.com");
        assert!(found.is_some());
        assert_eq!(found.unwrap(), "root-resolver");
    }

    #[test]
    fn lookup_uses_the_entry_for_the_known_parts() {
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let mut tree = RadixTree::new();
        tree.set_root_data("root");
        tree.insert_ip(ip, "ip");
        tree.insert_hostname("example.com", "hostname");
        tree.insert_ip_and_hostname(ip, "example.com", "both");

        assert_eq!(tree.lookup(Some(ip), Some("example.com")), Some("both"));
        assert_eq!(tree.lookup(Some(ip), None), Some("ip"));
        assert_eq!(tree.lookup(None, Some("example.com")), Some("hostname"));
        assert_eq!(tree.lookup(None, None), Some("root"));
    }
}
