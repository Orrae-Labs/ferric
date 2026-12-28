use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

use super::hostname_radix_tree::HostnameRadixTree;

/// The address that entries for `ip` are stored under. The configuration
/// resolver treats every loopback address as one, so this does too.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) const fn ip_key(ip: IpAddr) -> IpAddr {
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
/// Routing and the lookups of TLS, connection and observability settings all go
/// through [`for_each_match`](Self::for_each_match). If they found different
/// host blocks for one name, a client could get past the client authentication
/// of a host by naming it in a way that only routing understands.
#[derive(Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct HostMap<T> {
    root_data: Option<T>,
    ip_map: BTreeMap<IpAddr, T>,
    host_tree: HostnameRadixTree<T>,
    ip_host_trees: BTreeMap<IpAddr, HostnameRadixTree<T>>,
}

impl<T> HostMap<T> {
    #[inline]
    #[must_use]
    pub(crate) const fn new() -> Self {
        Self {
            root_data: None,
            ip_map: BTreeMap::new(),
            host_tree: HostnameRadixTree::new(),
            ip_host_trees: BTreeMap::new(),
        }
    }

    /// Sets the value for an address and a hostname, or the root data when both
    /// are absent.
    pub(crate) fn insert(&mut self, ip: Option<IpAddr>, hostname: Option<&str>, value: T) {
        match (ip.map(ip_key), hostname) {
            (Some(ip), Some(hostname)) => self
                .ip_host_trees
                .entry(ip)
                .or_default()
                .insert(hostname, value),
            (None, Some(hostname)) => self.host_tree.insert(hostname, value),
            (Some(ip), None) => {
                self.ip_map.insert(ip, value);
            }
            (None, None) => self.root_data = Some(value),
        }
    }

    /// The addresses that have entries, as `ip_key` gives them.
    pub(crate) fn ips(&self) -> impl Iterator<Item = IpAddr> {
        self.ip_map.keys().chain(self.ip_host_trees.keys()).copied()
    }

    /// Calls `found` with every value for an address and a hostname, of which
    /// either can be absent, the most specific last:
    ///
    /// 1. root data
    /// 2. entry for the address
    /// 3. entries for the hostname, the exact one after the wildcards
    /// 4. entries for both, the exact one after the wildcards
    pub(crate) fn for_each_match<'a>(
        &'a self,
        ip: Option<IpAddr>,
        hostname: Option<&str>,
        mut found: impl FnMut(&'a T),
    ) {
        let ip = ip.map(ip_key);
        if let Some(value) = &self.root_data {
            found(value);
        }
        if let Some(value) = ip.and_then(|ip| self.ip_map.get(&ip)) {
            found(value);
        }
        if let Some(hostname) = hostname {
            self.host_tree.for_each_match(hostname, &mut found);
            if let Some(tree) = ip.and_then(|ip| self.ip_host_trees.get(&ip)) {
                tree.for_each_match(hostname, &mut found);
            }
        }
    }

    /// Whether `is_wanted` accepts a value for an address and a hostname.
    pub(crate) fn any_match(
        &self,
        ip: Option<IpAddr>,
        hostname: Option<&str>,
        is_wanted: impl Fn(&T) -> bool,
    ) -> bool {
        let mut is_found = false;
        self.for_each_match(ip, hostname, |value| {
            is_found = is_found || is_wanted(value);
        });
        is_found
    }

    #[inline]
    pub(crate) const fn root_data(&self) -> Option<&T> {
        self.root_data.as_ref()
    }

    /// The most specific value for an address and a hostname.
    #[inline]
    pub(crate) fn lookup(&self, ip: Option<IpAddr>, hostname: Option<&str>) -> Option<&T> {
        let mut last = None;
        self.for_each_match(ip, hostname, |value| last = Some(value));
        last
    }
}

impl<T> Default for HostMap<T> {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn test_insert_and_lookup_ip() {
        let mut host_map = HostMap::new();
        host_map.insert(
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            None,
            "127-resolver".to_string(),
        );

        let found = host_map.lookup(Some(IpAddr::V4(Ipv4Addr::LOCALHOST)), None);
        assert!(found.is_some());
        assert_eq!(found.unwrap(), "127-resolver");

        let not_found = host_map.lookup(Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))), None);
        assert!(not_found.is_none());
    }

    // Requirement: routing treats every loopback address as one, so the
    // connection settings have to as well.
    #[test]
    fn test_loopback_addresses_share_an_entry() {
        let mut host_map = HostMap::new();
        host_map.insert(Some(IpAddr::V4(Ipv4Addr::LOCALHOST)), None, "loopback");
        host_map.insert(Some("::1".parse().unwrap()), Some("localhost"), "named");

        for ip in ["127.0.0.1", "127.0.0.2", "::1", "::ffff:127.0.0.1"] {
            let ip = ip.parse().unwrap();
            assert_eq!(host_map.lookup(Some(ip), None), Some(&"loopback"));
            assert_eq!(host_map.lookup(Some(ip), Some("localhost")), Some(&"named"));
        }
        assert_eq!(
            host_map.lookup(Some("192.0.2.1".parse().unwrap()), None),
            None
        );
    }

    #[test]
    fn test_insert_and_lookup_hostname() {
        let mut host_map = HostMap::new();
        host_map.insert(None, Some("example.com"), "example-com".to_string());

        let found = host_map.lookup(None, Some("example.com"));
        assert!(found.is_some());
        assert_eq!(found.unwrap(), "example-com");

        let not_found = host_map.lookup(None, Some("test.com"));
        assert!(not_found.is_none());
    }

    #[test]
    fn test_wildcard_lookup() {
        let mut host_map = HostMap::new();
        host_map.insert(
            None,
            Some("*.example.com"),
            "wildcard-example-com".to_string(),
        );

        let found = host_map.lookup(None, Some("sub.example.com"));
        assert!(found.is_some());
        assert_eq!(found.unwrap(), "wildcard-example-com");
    }

    #[test]
    fn test_hierarchy_priority() {
        let mut host_map = HostMap::new();

        host_map.insert(
            None,
            Some("example.com"),
            "example-com-resolver".to_string(),
        );
        host_map.insert(None, Some("*.com"), "wildcard-com-resolver".to_string());

        let found = host_map.lookup(None, Some("example.com"));
        assert!(found.is_some());
        assert_eq!(found.unwrap(), "example-com-resolver");

        let found = host_map.lookup(None, Some("other.com"));
        assert_eq!(found.map(String::as_str), Some("wildcard-com-resolver"));
    }

    #[test]
    fn test_mixed_ip_and_hostname() {
        let mut host_map = HostMap::new();

        host_map.insert(
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            None,
            "ip-127".to_string(),
        );
        host_map.insert(None, Some("localhost"), "localhost".to_string());

        assert_eq!(
            host_map
                .lookup(Some(IpAddr::V4(Ipv4Addr::LOCALHOST)), None)
                .map(String::as_str),
            Some("ip-127")
        );
        assert_eq!(
            host_map.lookup(None, Some("localhost")).map(String::as_str),
            Some("localhost")
        );
    }

    #[test]
    fn test_btree_ordering() {
        let mut host_map = HostMap::new();

        host_map.insert(None, Some("z.com"), "z-resolver".to_string());
        host_map.insert(None, Some("a.com"), "a-resolver".to_string());
        host_map.insert(None, Some("m.com"), "m-resolver".to_string());

        assert_eq!(
            host_map.lookup(None, Some("z.com")).map(String::as_str),
            Some("z-resolver")
        );
        assert_eq!(
            host_map.lookup(None, Some("a.com")).map(String::as_str),
            Some("a-resolver")
        );
        assert_eq!(
            host_map.lookup(None, Some("m.com")).map(String::as_str),
            Some("m-resolver")
        );
    }

    #[test]
    fn test_insert_ip_and_hostname() {
        let mut host_map = HostMap::new();
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        host_map.insert(Some(ip), Some("localhost"), "combined".to_string());

        let found = host_map.lookup(Some(ip), Some("localhost"));
        assert!(found.is_some());
        assert_eq!(found.unwrap(), "combined");

        let ip_only = host_map.lookup(Some(ip), None);
        assert!(ip_only.is_none());

        let hostname_only = host_map.lookup(None, Some("localhost"));
        assert!(hostname_only.is_none());
    }

    #[test]
    fn test_ip_and_hostname_with_wildcard() {
        let mut host_map = HostMap::new();
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        host_map.insert(Some(ip), Some("*.example.com"), "wildcard".to_string());

        let found = host_map.lookup(Some(ip), Some("sub.example.com"));
        assert!(found.is_some());
        assert_eq!(found.unwrap(), "wildcard");
    }

    #[test]
    fn test_ip_and_hostname_without_wildcard() {
        let mut host_map = HostMap::new();
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        host_map.insert(Some(ip), Some("example.com"), "exact".to_string());

        let found = host_map.lookup(Some(ip), Some("example.com"));
        assert!(found.is_some());
        assert_eq!(found.unwrap(), "exact");

        let not_found = host_map.lookup(Some(ip), Some("sub.example.com"));
        assert!(not_found.is_none());
    }

    #[test]
    fn test_lookup_fallback_order() {
        let mut host_map = HostMap::new();

        let ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));
        host_map.insert(Some(ip), None, "ip-only".to_string());
        host_map.insert(None, Some("example.com"), "hostname-only".to_string());

        // The hostname entry comes before the IP entry, as in routing.
        let found = host_map.lookup(Some(ip), Some("example.com"));
        assert_eq!(found.map(String::as_str), Some("hostname-only"));
        let found = host_map.lookup(Some(ip), Some("other.example"));
        assert_eq!(found.map(String::as_str), Some("ip-only"));

        // Without an IP entry, the hostname entry applies.
        let other_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2));
        let found = host_map.lookup(Some(other_ip), Some("example.com"));
        assert_eq!(found.map(String::as_str), Some("hostname-only"));
    }

    #[test]
    fn test_combined_more_specific_than_separate() {
        let mut host_map = HostMap::new();

        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        host_map.insert(Some(ip), None, "ip-resolver".to_string());
        host_map.insert(None, Some("example.com"), "hostname-resolver".to_string());
        host_map.insert(
            Some(ip),
            Some("example.com"),
            "combined-resolver".to_string(),
        );

        let found = host_map.lookup(Some(ip), Some("example.com"));
        assert!(found.is_some());
        assert_eq!(found.unwrap(), "combined-resolver");
    }

    #[test]
    fn test_ipv6_support() {
        let mut host_map = HostMap::new();
        let ip = IpAddr::V6("::1".parse().unwrap());
        host_map.insert(Some(ip), None, "ipv6-localhost".to_string());

        let found = host_map.lookup(Some(ip), None);
        assert!(found.is_some());
        assert_eq!(found.unwrap(), "ipv6-localhost");
    }

    #[test]
    fn test_root_data() {
        let mut host_map = HostMap::new();

        assert!(host_map.root_data().is_none());

        host_map.insert(None, None, "root-resolver".to_string());
        assert!(host_map.root_data().is_some());
        assert_eq!(host_map.root_data().unwrap(), "root-resolver");

        let ip = IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4));
        let found = host_map.lookup(Some(ip), None);
        assert!(found.is_some());
        assert_eq!(found.unwrap(), "root-resolver");

        let found = host_map.lookup(None, Some("nonexistent.com"));
        assert!(found.is_some());
        assert_eq!(found.unwrap(), "root-resolver");
    }

    #[test]
    fn test_root_data_with_specific_matches() {
        let mut host_map = HostMap::new();
        host_map.insert(None, None, "root-resolver".to_string());

        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        host_map.insert(Some(ip), None, "specific-resolver".to_string());

        let found = host_map.lookup(Some(ip), None);
        assert!(found.is_some());
        assert_eq!(found.unwrap(), "specific-resolver");

        let other_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));
        let found = host_map.lookup(Some(other_ip), None);
        assert!(found.is_some());
        assert_eq!(found.unwrap(), "root-resolver");
    }

    #[test]
    fn test_lookup_ip_and_hostname_with_root_fallback() {
        let mut host_map = HostMap::new();
        host_map.insert(None, None, "root-resolver".to_string());

        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let found = host_map.lookup(Some(ip), Some("example.com"));
        assert!(found.is_some());
        assert_eq!(found.unwrap(), "root-resolver");
    }

    // Requirement: every matching entry counts, not only the most specific one,
    // and no other entry does.
    #[test]
    fn any_match_considers_every_matching_entry() {
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let mut host_map = HostMap::new();
        host_map.insert(None, None, "root");
        host_map.insert(Some(ip), None, "ip");
        host_map.insert(None, Some("*.example.com"), "wildcard");
        host_map.insert(None, Some("www.example.com"), "hostname");
        host_map.insert(Some(ip), Some("www.example.com"), "both");
        host_map.insert(None, Some("other.example"), "other");

        let finds = |ip, hostname, wanted| host_map.any_match(ip, hostname, |v| *v == wanted);
        for wanted in ["root", "ip", "wildcard", "hostname", "both"] {
            assert!(finds(Some(ip), Some("www.example.com"), wanted), "{wanted}");
        }
        assert!(!finds(Some(ip), Some("www.example.com"), "other"));
        assert!(!finds(None, Some("www.example.com"), "both"));
        assert!(!finds(Some(ip), None, "hostname"));
    }

    #[test]
    fn lookup_uses_the_entry_for_the_known_parts() {
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let mut host_map = HostMap::new();
        host_map.insert(None, None, "root");
        host_map.insert(Some(ip), None, "ip");
        host_map.insert(None, Some("example.com"), "hostname");
        host_map.insert(Some(ip), Some("example.com"), "both");

        assert_eq!(
            host_map.lookup(Some(ip), Some("example.com")),
            Some(&"both")
        );
        assert_eq!(host_map.lookup(Some(ip), None), Some(&"ip"));
        assert_eq!(
            host_map.lookup(None, Some("example.com")),
            Some(&"hostname")
        );
        assert_eq!(host_map.lookup(None, None), Some(&"root"));
    }
}
