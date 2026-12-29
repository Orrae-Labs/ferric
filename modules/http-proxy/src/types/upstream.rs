use std::{net::SocketAddr, sync::Arc};

use super::dns_cache::DnsCaches;

/// How the address of a backend was found, for the `ferric.proxy.dns_status`
/// attribute of the metrics.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub enum DnsResolutionStatus {
    /// DNS resolution not applicable (static URL, IP literal, Unix socket).
    #[default]
    NotApplicable,
    /// DNS resolution succeeded (`connect_to` contains the resolved IP).
    Resolved,
    /// Logical DNS mode: resolution deferred to TCP connect time.
    LogicalDns,
}

impl DnsResolutionStatus {
    #[inline]
    #[must_use]
    pub const fn as_label(&self) -> &'static str {
        match self {
            Self::NotApplicable => "static",
            Self::Resolved => "resolved",
            Self::LogicalDns => "logical_dns",
        }
    }
}

#[derive(Clone, Eq, PartialEq, Debug)]
pub struct UpstreamInner {
    /// Weight for weighted load balancing algorithms (default 1).
    pub weight: u32,
    pub mtls: Option<Arc<MtlsCredentials>>,
    /// Priority for tiered failover. Lower values = higher priority.
    /// Backends at the highest-priority tier are tried first; lower-priority
    /// tiers are used as fallbacks when all higher-priority backends are
    /// unavailable. Default: 0 (highest priority).
    pub priority: u16,
    /// `None` waits without a limit of its own.
    pub connection_timeout: Option<std::time::Duration>,
    pub idle_timeout: std::time::Duration,
    /// The most connections to a backend that requests use at once.
    pub limit: Option<usize>,
    pub settings: Arc<BackendSettings>,
}

/// How Ferric connects to a backend and checks its health.
///
/// Host blocks can name the same backend with different settings, and a wrong
/// setting makes the backend fail for that host alone. The settings are part of
/// what tells backends apart, so the hosts share its connections and its health
/// only when they are equal.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BackendSettings {
    pub(crate) connection: ConnectionSetup,
    pub(crate) health_check: crate::types::health::UpstreamHealthCheckConfig,
}

/// The settings of a `proxy` block that a connection keeps for its lifetime.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ConnectionSetup {
    pub protocol: UpstreamProtocol,
    /// Accept any server certificate.
    pub no_verification: bool,
    /// The certificate authorities to trust instead of the default ones.
    pub ca_bundle: Option<Arc<CaBundle>>,
    /// The PROXY protocol header to send.
    pub proxy_header: Option<ProxyHeader>,
}

/// The HTTP versions that Ferric speaks with a backend.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum UpstreamProtocol {
    #[default]
    Http1,
    /// HTTP/2 if TLS negotiates it, and else HTTP/1.1. Without TLS, HTTP/2.
    PreferHttp2,
    Http2Only,
}

impl UpstreamProtocol {
    /// `http2` has no effect with `http2_only`.
    #[inline]
    #[must_use]
    pub(crate) const fn from_flags(http2: bool, http2_only: bool) -> Self {
        if http2_only {
            Self::Http2Only
        } else if http2 {
            Self::PreferHttp2
        } else {
            Self::Http1
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum ServerVerification {
    Verify,
    /// Accept any server certificate.
    Skip,
}

impl ServerVerification {
    #[inline]
    #[must_use]
    pub(crate) const fn from_no_verification(no_verification: bool) -> Self {
        if no_verification {
            Self::Skip
        } else {
            Self::Verify
        }
    }
}

impl std::hash::Hash for UpstreamInner {
    #[inline]
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        (&self.mtls,).hash(state);
    }
}

/// One backend, and the key of its pooled connections and of its state.
///
/// Every field takes part in the comparison. Upstreams with the same URL but
/// different options, such as `weight`, are different backends.
#[derive(Clone, Hash, Eq, PartialEq, Debug)]
pub struct ResolvedUpstream {
    /// The URL, such as `http://localhost:8080/path`.
    pub proxy_to: String,
    /// Pre-resolved IP address for TCP connection (e.g. `1.2.3.4:8080`).
    ///
    /// When set, the connection layer uses this address for the TCP connect
    /// instead of resolving the hostname from `proxy_to`. The original hostname
    /// in `proxy_to` is still used for TLS SNI and the HTTP request URI.
    ///
    /// Set by strict DNS resolution (A/AAAA records). `None` for static URLs,
    /// IP literals, Unix sockets, and logical DNS mode.
    pub connect_to: Option<SocketAddr>,
    /// The path of the Unix socket to connect to instead of the URL.
    pub proxy_unix: Option<String>,
    pub inner: UpstreamInner,
    pub dns_status: DnsResolutionStatus,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum ProxyHeader {
    /// `HAProxy` PROXY protocol v1 (text-based).
    V1,
    /// `HAProxy` PROXY protocol v2 (binary).
    V2,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct StaticUpstream {
    pub url: String,
    pub target: ConnectTarget,
    pub inner: UpstreamInner,
}

/// What Ferric connects to for the URL of an `upstream`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum ConnectTarget {
    UnixSocket {
        path: String,
    },
    /// The host is looked up for each connection, and is one backend.
    LogicalDns,
    /// The host is an IP address or localhost.
    Literal,
    /// Each A and AAAA record of the host is a backend of its own.
    StrictDns {
        /// Empty for the system resolver.
        dns_servers: Vec<std::net::IpAddr>,
    },
}

impl ConnectTarget {
    /// A Unix socket needs no DNS lookup, whatever `logical_dns` says.
    /// `dns_servers` has no effect unless the host needs strict DNS.
    pub(crate) fn new(
        url: &str,
        unix_socket: Option<String>,
        is_logical_dns_set: bool,
        dns_servers: Vec<std::net::IpAddr>,
    ) -> Self {
        if let Some(path) = unix_socket {
            return Self::UnixSocket { path };
        }
        if is_logical_dns_set {
            Self::LogicalDns
        } else if is_ip_literal_or_localhost(url) {
            Self::Literal
        } else {
            Self::StrictDns { dns_servers }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct SrvUpstream {
    /// SRV record name (e.g. `_http._tcp.example.com`).
    pub srv_name: String,
    /// Custom DNS servers (empty = use system resolver).
    pub dns_servers: Vec<std::net::IpAddr>,
    pub inner: UpstreamInner,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum Upstream {
    Static(StaticUpstream),
    Srv(SrvUpstream),
}

impl Upstream {
    /// The settings shared by static and SRV upstreams.
    pub(crate) const fn inner(&self) -> &UpstreamInner {
        match self {
            Self::Static(cfg) => &cfg.inner,
            Self::Srv(cfg) => &cfg.inner,
        }
    }

    pub(crate) fn set_connection_setup(&mut self, connection: ConnectionSetup) {
        let inner = match self {
            Self::Static(cfg) => &mut cfg.inner,
            Self::Srv(cfg) => &mut cfg.inner,
        };
        Arc::make_mut(&mut inner.settings).connection = connection;
    }

    /// Resolve this upstream to a list of concrete `ResolvedUpstream` entries.
    ///
    /// Static upstreams resolve A/AAAA records via Hickory for hostnames
    /// (strict DNS mode), or pass through as-is for IP literals, Unix sockets,
    /// and logical DNS mode. SRV upstreams perform an SRV DNS lookup.
    #[inline]
    pub(crate) async fn resolve(self, dns: &DnsCaches) -> Vec<Arc<ResolvedUpstream>> {
        match self {
            Self::Static(StaticUpstream { url, target, inner }) => {
                let (proxy_unix, dns_status) = match target {
                    ConnectTarget::StrictDns { dns_servers } => {
                        return super::strict_dns::resolve_strict_dns(url, dns_servers, inner, dns)
                            .await;
                    }
                    ConnectTarget::UnixSocket { path } => {
                        (Some(path), DnsResolutionStatus::NotApplicable)
                    }
                    ConnectTarget::LogicalDns => (None, DnsResolutionStatus::LogicalDns),
                    ConnectTarget::Literal => (None, DnsResolutionStatus::NotApplicable),
                };
                vec![Arc::new(ResolvedUpstream {
                    proxy_to: url,
                    connect_to: None,
                    proxy_unix,
                    inner,
                    dns_status,
                })]
            }
            Self::Srv(srv_data) => super::srv::resolve_srv(srv_data, dns).await,
        }
    }
}

/// Whether Ferric connects to `url` over TLS. It reads a URL without a scheme,
/// such as `backend:8443`, as one without TLS.
#[must_use]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn uses_tls(url: &str) -> bool {
    url.parse::<http::Uri>()
        .is_ok_and(|uri| uri.scheme() == Some(&http::uri::Scheme::HTTPS))
}

/// Returns true if the URL host is an IP literal (IPv4 or IPv6) or localhost.
#[inline]
#[must_use]
fn is_ip_literal_or_localhost(url: &str) -> bool {
    let host = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))
        .unwrap_or(url);
    let host = host.split('/').next().unwrap_or(host);
    // An IPv6 address has colons of its own, inside brackets.
    let host = host
        .strip_prefix('[')
        .map_or_else(|| host.split(':').next(), |ipv6| ipv6.split(']').next())
        .unwrap_or(host);
    let host = host.to_lowercase();
    host.parse::<std::net::IpAddr>().is_ok()
        || host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".localdomain")
        || host.ends_with(".localdomain6")
}

/// A client certificate chain and its private key, ready for TLS handshakes.
///
/// Two values are equal when their chains are: [`Self::new`] ties the key to
/// the first certificate.
#[derive(Debug)]
pub struct MtlsCredentials(Arc<rustls::sign::CertifiedKey>);

impl MtlsCredentials {
    /// Checks that the key type is supported and that `key` belongs to the
    /// first certificate of `chain`.
    ///
    /// # Errors
    ///
    /// The reason from rustls when the credential cannot be used.
    pub fn new(
        chain: Vec<rustls::pki_types::CertificateDer<'static>>,
        key: rustls::pki_types::PrivateKeyDer<'static>,
    ) -> Result<Self, rustls::Error> {
        let provider = ferric_tls::builder::post_quantum_provider();
        rustls::sign::CertifiedKey::from_der(chain, key, &provider)
            .map(|certified_key| Self(Arc::new(certified_key)))
    }

    /// Presents this credential to every server that asks for one.
    #[must_use]
    pub fn resolver(&self) -> Arc<dyn rustls::client::ResolvesClientCert> {
        Arc::new(rustls::sign::SingleCertAndKey::from(Arc::clone(&self.0)))
    }
}

impl PartialEq for MtlsCredentials {
    fn eq(&self, other: &Self) -> bool {
        self.0.cert == other.0.cert
    }
}

impl Eq for MtlsCredentials {}

impl std::hash::Hash for MtlsCredentials {
    #[inline]
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.0.cert.hash(state);
    }
}

/// The certificate authorities that an upstream certificate must chain to.
#[derive(Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct CaBundle(Arc<rustls::RootCertStore>);

impl CaBundle {
    /// Trusts `certificates`, and returns how many of them were left out
    /// because their encoding is not supported.
    ///
    /// Gives `None` when no certificate is left.
    #[must_use]
    pub(crate) fn new(
        certificates: Vec<rustls::pki_types::CertificateDer<'static>>,
    ) -> Option<(Self, usize)> {
        let mut roots = rustls::RootCertStore::empty();
        let (added, left_out) = roots.add_parsable_certificates(certificates);
        (added > 0).then(|| (Self(Arc::new(roots)), left_out))
    }

    /// The trust anchors for a TLS client configuration.
    #[must_use]
    pub(crate) fn roots(&self) -> Arc<rustls::RootCertStore> {
        Arc::clone(&self.0)
    }
}

impl PartialEq for CaBundle {
    fn eq(&self, other: &Self) -> bool {
        self.0.roots == other.0.roots
    }
}

impl Eq for CaBundle {}

impl std::hash::Hash for CaBundle {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        for root in &self.0.roots {
            root.subject.as_ref().hash(state);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Requirement: a Unix socket is used whatever the URL says, `logical_dns`
    // leaves the lookup to the connection, and only another hostname gets a
    // strict DNS lookup.
    #[test]
    fn the_options_and_the_host_decide_what_to_connect_to() {
        let dns_servers = vec![std::net::IpAddr::from([192, 0, 2, 53])];
        let target = |url, unix_socket: Option<&str>, is_logical_dns_set| {
            let unix_socket = unix_socket.map(str::to_owned);
            ConnectTarget::new(url, unix_socket, is_logical_dns_set, dns_servers.clone())
        };

        for url in ["http://backend", "http://192.0.2.1"] {
            for is_logical_dns_set in [false, true] {
                assert_eq!(
                    target(url, Some("/run/app.sock"), is_logical_dns_set),
                    ConnectTarget::UnixSocket {
                        path: "/run/app.sock".to_owned()
                    }
                );
            }
            assert_eq!(target(url, None, true), ConnectTarget::LogicalDns);
        }
        assert_eq!(
            target("http://192.0.2.1", None, false),
            ConnectTarget::Literal
        );
        assert_eq!(
            target("http://backend", None, false),
            ConnectTarget::StrictDns {
                dns_servers: dns_servers.clone()
            }
        );
    }

    // Requirement: hosts share a backend with the same settings, and `http2`
    // changes nothing about a backend with `http2_only`.
    #[test]
    fn only_the_protocols_in_use_tell_backends_apart() {
        let setup = |http2, http2_only| ConnectionSetup {
            protocol: UpstreamProtocol::from_flags(http2, http2_only),
            ..ConnectionSetup::default()
        };
        assert_eq!(setup(false, true), setup(true, true));
        assert_ne!(setup(true, false), setup(true, true));
        assert_ne!(setup(true, false), setup(false, false));
        assert_eq!(setup(false, false), ConnectionSetup::default());
    }

    #[test]
    fn addresses_need_no_dns_lookup() {
        for url in [
            "http://192.0.2.1",
            "https://192.0.2.1:8443/app",
            "http://[2001:db8::1]",
            "https://[::1]:8443/app",
            "http://localhost:3000",
            "http://APP.localhost",
        ] {
            assert!(is_ip_literal_or_localhost(url), "{url}");
        }
        for url in ["http://backend", "https://backend.example:8443/[::1]"] {
            assert!(!is_ip_literal_or_localhost(url), "{url}");
        }
    }
}
