//! Core upstream types: connection keys, proxy protocol, and health check configuration.

use std::{net::SocketAddr, sync::Arc};

/// DNS resolution status for an upstream backend.
///
/// Tracks whether DNS resolution was applicable and its outcome,
/// used for metric labeling when `metrics_resolved_ip` is enabled.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub enum DnsResolutionStatus {
    /// DNS resolution not applicable (static URL, IP literal, Unix socket).
    #[default]
    NotApplicable,
    /// DNS resolution succeeded (`connect_to` contains the resolved IP).
    Resolved,
    /// DNS lookup failed: domain not found (NXDOMAIN).
    Nxdomain,
    /// DNS lookup failed: other error (SERVFAIL, timeout, etc.).
    DnsError,
    /// Logical DNS mode: resolution deferred to TCP connect time.
    LogicalDns,
}

impl DnsResolutionStatus {
    /// Returns the metric label value for this status.
    #[inline]
    #[must_use]
    pub const fn as_label(&self) -> &'static str {
        match self {
            Self::NotApplicable => "static",
            Self::Resolved => "resolved",
            Self::Nxdomain => "nxdomain",
            Self::DnsError => "dns_error",
            Self::LogicalDns => "logical_dns",
        }
    }
}

#[derive(Clone, Eq, PartialEq, Debug)]
pub struct UpstreamInner {
    /// Weight for weighted load balancing algorithms (default 1).
    pub weight: u32,
    /// mTLS credentials for an upstream
    pub mtls: Option<Arc<MtlsCredentials>>,
    /// Priority for tiered failover. Lower values = higher priority.
    /// Backends at the highest-priority tier are tried first; lower-priority
    /// tiers are used as fallbacks when all higher-priority backends are
    /// unavailable. Default: 0 (highest priority).
    pub priority: u16,
    /// Connection timeout for this upstream
    pub connection_timeout: Option<std::time::Duration>,
    /// Idle timeout for keepalive connections to this upstream.
    pub idle_timeout: std::time::Duration,
    /// Per-upstream connection limit.
    pub limit: Option<usize>,
    /// How Ferron connects to the backend and checks its health.
    pub settings: Arc<BackendSettings>,
}

/// How Ferron connects to a backend and checks its health.
///
/// Host blocks can name the same backend with different settings, and a wrong
/// setting makes the backend fail for that host alone. The settings are part of
/// what tells backends apart, so the hosts share its connections and its health
/// only when they are equal.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BackendSettings {
    /// How connections are set up.
    pub(crate) connection: ConnectionSetup,
    /// The active health checks.
    pub(crate) health_check: crate::types::health::UpstreamHealthCheckConfig,
}

/// The settings of a `proxy` block that a connection keeps for its lifetime.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ConnectionSetup {
    /// Offer HTTP/2 as well as HTTP/1.1.
    // FIXME: `http2` has no effect with `http2_only`, but it still tells
    // backends apart. Hosts with `http2_only` that differ only in it share
    // neither connections, the connection limit nor the health of the backend.
    pub http2: bool,
    /// Use HTTP/2 only.
    pub http2_only: bool,
    /// Accept any server certificate.
    pub no_verification: bool,
    /// The certificate authorities to trust instead of the default ones.
    pub ca_bundle: Option<Arc<CaBundle>>,
    /// The PROXY protocol header to send.
    pub proxy_header: Option<ProxyHeader>,
}

impl ConnectionSetup {
    #[inline]
    #[must_use]
    pub(crate) const fn protocol(&self) -> UpstreamProtocol {
        if self.http2_only {
            UpstreamProtocol::Http2Only
        } else if self.http2 {
            UpstreamProtocol::PreferHttp2
        } else {
            UpstreamProtocol::Http1
        }
    }
}

/// The HTTP versions that Ferron speaks with a backend.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum UpstreamProtocol {
    Http1,
    /// HTTP/2 if TLS negotiates it, and else HTTP/1.1. Without TLS, HTTP/2.
    PreferHttp2,
    Http2Only,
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

/// A representation of a resolved upstream backend, including the target URL,
///
/// This uniquely identifies a backend server for connection pooling and health tracking.
/// It combines the target URL and optional Unix socket path.
///
/// This also contains data for connection pooling, mTLS credentials, and DNS resolution status.
#[derive(Clone, Hash, Eq, PartialEq, Debug)]
pub struct ResolvedUpstream {
    /// Target URL (e.g. `http://localhost:8080/path`).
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
    /// Optional Unix socket path for local backends.
    pub proxy_unix: Option<String>,
    /// Inner upstream data
    pub inner: UpstreamInner,
    /// DNS resolution status, used for metric labeling.
    pub dns_status: DnsResolutionStatus,
}

/// Proxy protocol version to send to backends.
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

/// Configured upstream backend.
#[derive(Clone, Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct StaticUpstream {
    /// Target URL.
    pub url: String,
    /// Optional Unix socket path.
    pub unix_socket: Option<String>,
    /// Use logical DNS mode (`ToSocketAddrs` at connect time, one backend).
    ///
    /// When false (default) and the URL contains a hostname, A/AAAA records
    /// are resolved via Hickory and each IP becomes a distinct backend
    /// (strict DNS mode).
    pub logical_dns: bool,
    /// Custom DNS servers for strict DNS resolution (empty = system resolver).
    pub dns_servers: Vec<std::net::IpAddr>,
    /// Inner upstream data
    pub inner: UpstreamInner,
}

/// Data for an SRV-based upstream.
///
/// The DNS resolver and runtime handle are obtained lazily at resolution time
/// from the globally-captured secondary runtime handle.
#[derive(Clone)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct SrvUpstream {
    /// SRV record name (e.g. `_http._tcp.example.com`).
    pub srv_name: String,
    /// Custom DNS servers (empty = use system resolver).
    pub dns_servers: Vec<std::net::IpAddr>,
    /// Inner upstream data
    pub inner: UpstreamInner,
}

/// An upstream backend, either a static URL or an SRV record.
#[derive(Clone)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum Upstream {
    /// Static upstream with a fixed URL and configuration.
    Static(StaticUpstream),
    /// SRV-based upstream resolved via DNS.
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

    /// Sets how Ferron connects to the backends of this upstream.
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
    pub(crate) async fn resolve(self) -> Vec<Arc<ResolvedUpstream>> {
        match self {
            Self::Static(cfg) => {
                let needs_dns = !cfg.logical_dns
                    && cfg.unix_socket.is_none()
                    && !is_ip_literal_or_localhost(&cfg.url);

                if needs_dns {
                    super::strict_dns::resolve_strict_dns(cfg).await
                } else {
                    let dns_status = if cfg.logical_dns {
                        DnsResolutionStatus::LogicalDns
                    } else {
                        DnsResolutionStatus::NotApplicable
                    };
                    vec![Arc::new(ResolvedUpstream {
                        proxy_to: cfg.url,
                        connect_to: None,
                        proxy_unix: cfg.unix_socket,
                        inner: cfg.inner,
                        dns_status,
                    })]
                }
            }
            Self::Srv(srv_data) => super::srv::resolve_srv(srv_data).await,
        }
    }
}

/// Whether Ferron connects to `url` over TLS. It reads a URL without a scheme,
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
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn is_ip_literal_or_localhost(url: &str) -> bool {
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
        let provider = ferron_tls::builder::post_quantum_provider();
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

macro_rules! deref_upstreaminner {
    ($($t:ty),+) => {
        $(
            impl std::ops::Deref for $t {
                type Target = UpstreamInner;
                #[inline]
                fn deref(&self) -> &Self::Target {
                    &self.inner
                }
            }
        )+
    };
}

deref_upstreaminner!(StaticUpstream, SrvUpstream, ResolvedUpstream);

#[cfg(test)]
mod tests {
    use super::*;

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
