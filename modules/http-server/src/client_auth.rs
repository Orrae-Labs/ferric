//! Which client certificate each host asks for, and whether a connection
//! presented it.
//!
//! The content of a host with `client_auth` is served only on a connection whose
//! TLS handshake did the client authentication of that host. [`HostPolicies`] tells what a
//! host asks for. It is part of the configuration resolver, so a listener
//! cannot route requests without it. `ConnectionSecurity` records what the
//! handshake did, and the request handler compares the two for every request.

use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use ferron_core::config::ServerConfigurationHostFilters;
use ferron_tls::config::{TlsClientAuthCaSource, TlsClientAuthConfig, build_root_cert_store};
use ferron_tls::trust_anchors::TrustAnchors;

use crate::config::RadixTree;

/// What a TLS handshake checks about the client.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
#[cfg_attr(
    not(feature = "fuzz"),
    expect(
        unreachable_pub,
        reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
    )
)]
pub enum ClientAuthPolicy {
    #[default]
    Disabled,
    Enabled(ClientAuthRequirement),
}

/// A `tls` directive with `client_auth`. Two of them are equal when a client
/// that passes the handshake of one also passes that of the other.
#[derive(Clone, Debug)]
#[cfg_attr(
    not(feature = "fuzz"),
    expect(
        unreachable_pub,
        reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
    )
)]
pub struct ClientAuthRequirement {
    /// Whether the handshake fails without a certificate.
    required: bool,
    authorities: Authorities,
    ca_source: TlsClientAuthCaSource,
    /// The host block or global block with the directive, for messages.
    origin: String,
}

impl PartialEq for ClientAuthRequirement {
    fn eq(&self, other: &Self) -> bool {
        self.required == other.required && self.authorities == other.authorities
    }
}

impl Eq for ClientAuthRequirement {}

/// The certificate authorities whose client certificates are accepted.
#[derive(Clone, Debug, Eq, PartialEq)]
enum Authorities {
    System,
    WebPki,
    File(TrustAnchors),
    /// The TLS provider refuses the file when a listener uses it.
    UnreadableFile(String),
}

impl ClientAuthPolicy {
    pub(crate) const fn is_enabled(&self) -> bool {
        match self {
            Self::Disabled => false,
            Self::Enabled(_) => true,
        }
    }

    /// The block that states the policy, unless it is the default.
    pub(crate) fn origin(&self) -> Option<&str> {
        match self {
            Self::Disabled => None,
            Self::Enabled(requirement) => Some(&requirement.origin),
        }
    }

    /// Whether a client that a handshake with `other` refuses can pass one with
    /// this policy.
    pub(crate) fn admits_more_than(&self, other: &Self) -> bool {
        match (self, other) {
            (_, Self::Disabled) => false,
            (Self::Disabled, Self::Enabled(_)) => true,
            (Self::Enabled(own), Self::Enabled(other)) => {
                own.authorities != other.authorities || (other.required && !own.required)
            }
        }
    }

    /// Whether every client of a handshake with this policy has a certificate.
    pub(crate) const fn requires_certificate(&self) -> bool {
        match self {
            Self::Disabled => false,
            Self::Enabled(requirement) => requirement.required,
        }
    }
}

impl fmt::Display for ClientAuthPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let requirement = match self {
            Self::Disabled => return f.write_str("no client certificate"),
            Self::Enabled(requirement) => requirement,
        };
        f.write_str(if requirement.required {
            "a client certificate"
        } else {
            "an optional client certificate"
        })?;
        match &requirement.ca_source {
            TlsClientAuthCaSource::SystemRoots => f.write_str(" of a system CA")?,
            TlsClientAuthCaSource::WebPkiRoots => f.write_str(" of a WebPKI CA")?,
            TlsClientAuthCaSource::SingleCaCert(path) => {
                write!(f, " of a CA in {path:?}")?;
            }
        }
        Ok(())
    }
}

/// Makes policies from `tls` directives, and reads each CA file once.
#[derive(Default)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct PolicyReader {
    ca_files: HashMap<String, Authorities>,
}

impl PolicyReader {
    /// `origin` names the block with the `tls` directive.
    pub(crate) fn policy(
        &mut self,
        config: TlsClientAuthConfig,
        origin: impl FnOnce() -> String,
    ) -> Arc<ClientAuthPolicy> {
        // Without client authentication, a configured CA has no effect.
        if !config.enabled {
            return Arc::default();
        }
        let authorities = match &config.ca_source {
            TlsClientAuthCaSource::SystemRoots => Authorities::System,
            TlsClientAuthCaSource::WebPkiRoots => Authorities::WebPki,
            TlsClientAuthCaSource::SingleCaCert(path) => self
                .ca_files
                .entry(path.clone())
                .or_insert_with(|| {
                    build_root_cert_store(&config.ca_source).map_or_else(
                        |_| Authorities::UnreadableFile(path.clone()),
                        |roots| Authorities::File(TrustAnchors::of(&roots)),
                    )
                })
                .clone(),
        };
        Arc::new(ClientAuthPolicy::Enabled(ClientAuthRequirement {
            required: config.required,
            authorities,
            ca_source: config.ca_source,
            origin: origin(),
        }))
    }
}

/// The policy of the handshake for each host on the default HTTPS port. Hosts
/// without a port have their HTTPS listener there, so it also counts for them
/// on the listeners where they have no TLS.
#[derive(Default)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct HttpsPolicies(RadixTree<Arc<ClientAuthPolicy>>);

impl HttpsPolicies {
    pub(crate) fn insert(
        &mut self,
        filters: &ServerConfigurationHostFilters,
        policy: Arc<ClientAuthPolicy>,
    ) {
        self.0.insert(filters.ip, filters.host.as_deref(), policy);
    }
}

/// Where the policy of a host block on a listener comes from.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum PolicySource {
    /// The `tls` directive that applies to the block, or `tls false`.
    Stated(Arc<ClientAuthPolicy>),
    /// The next less specific block of the listener, whose TLS would serve the
    /// host.
    LessSpecificBlock,
    /// The TLS that the host has on the default HTTPS port, or else the next
    /// less specific block.
    HttpsPort,
    /// Both of the above. A Unix socket serves the blocks of all ports, so
    /// either block can be the one that keeps the host private.
    #[cfg(unix)]
    HttpsPortAndLessSpecificBlock,
}

/// The client authentication policy of every host of a listener.
#[derive(Default)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct HostPolicies {
    sources: RadixTree<PolicySource>,
    https: Arc<HttpsPolicies>,
}

impl HostPolicies {
    pub(crate) const fn new(https: Arc<HttpsPolicies>) -> Self {
        Self {
            sources: RadixTree::new(),
            https,
        }
    }

    pub(crate) fn insert(
        &mut self,
        filters: &ServerConfigurationHostFilters,
        source: PolicySource,
    ) {
        self.sources
            .insert(filters.ip, filters.host.as_deref(), source);
    }

    /// The policy of the host blocks that routing finds for `ip` and
    /// `hostname`, or `None` if there is no such block.
    pub(crate) fn lookup(
        &self,
        ip: Option<IpAddr>,
        hostname: Option<&str>,
    ) -> Option<Arc<ClientAuthPolicy>> {
        let https = std::cell::OnceCell::new();
        let https = || {
            https
                .get_or_init(|| self.https.0.lookup(ip, hostname))
                .clone()
        };
        let mut has_block = false;
        let mut policy: Option<Arc<ClientAuthPolicy>> = None;
        self.sources.for_each_match(ip, hostname, |source| {
            has_block = true;
            let less_specific = policy.take();
            policy = match source {
                PolicySource::Stated(policy) => Some(Arc::clone(policy)),
                PolicySource::LessSpecificBlock => less_specific,
                PolicySource::HttpsPort => https().or(less_specific),
                #[cfg(unix)]
                PolicySource::HttpsPortAndLessSpecificBlock => https()
                    .filter(|policy| policy.is_enabled())
                    .or(less_specific),
            };
        });
        has_block.then(|| policy.unwrap_or_default())
    }
}
