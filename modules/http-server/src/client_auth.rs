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

use ferric_core::config::ServerConfigurationHostFilters;
use ferric_tls::config::{TlsClientAuthCaSource, TlsClientAuthConfig, build_root_cert_store};
use ferric_tls::trust_anchors::TrustAnchors;

use crate::config::HostMap;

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
    /// The file with the revocation lists that count.
    crl_file: Option<String>,
    /// The host block or global block with the directive, for messages.
    origin: String,
}

impl PartialEq for ClientAuthRequirement {
    fn eq(&self, other: &Self) -> bool {
        self.required == other.required
            && self.authorities == other.authorities
            && self.crl_file == other.crl_file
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
            (Self::Disabled | Self::Enabled(_), Self::Disabled) => false,
            (Self::Disabled, Self::Enabled(_)) => true,
            (Self::Enabled(own), Self::Enabled(other)) => {
                own.authorities != other.authorities
                    || (other.required && !own.required)
                    || (other.crl_file.is_some() && own.crl_file != other.crl_file)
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
        if let Some(path) = &requirement.crl_file {
            write!(f, " that no list in {path:?} revokes")?;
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
        let (required, ca_source, crl_file) = match config {
            TlsClientAuthConfig::Disabled => return Arc::default(),
            TlsClientAuthConfig::Enabled {
                required,
                ca_source,
                crl_file,
            } => (required, ca_source, crl_file),
        };
        let authorities = match &ca_source {
            TlsClientAuthCaSource::SystemRoots => Authorities::System,
            TlsClientAuthCaSource::WebPkiRoots => Authorities::WebPki,
            TlsClientAuthCaSource::SingleCaCert(path) => self
                .ca_files
                .entry(path.clone())
                .or_insert_with(|| {
                    build_root_cert_store(&ca_source).map_or_else(
                        |_| Authorities::UnreadableFile(path.clone()),
                        |roots| Authorities::File(TrustAnchors::of(&roots)),
                    )
                })
                .clone(),
        };
        Arc::new(ClientAuthPolicy::Enabled(ClientAuthRequirement {
            required,
            authorities,
            ca_source,
            crl_file,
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
pub(crate) struct HttpsPolicies {
    hosts: HostMap<Arc<ClientAuthPolicy>>,
    /// Whether some host asks for a client certificate.
    has_client_auth: bool,
    /// The hosts that the HTTPS listener has TLS for. `hosts` also has blocks
    /// that are not on this listener.
    served: HostMap<()>,
}

impl HttpsPolicies {
    pub(crate) fn insert_served(&mut self, filters: &ServerConfigurationHostFilters) {
        self.served.insert(filters.ip, filters.host.as_deref(), ());
    }

    pub(crate) fn insert(
        &mut self,
        filters: &ServerConfigurationHostFilters,
        policy: Arc<ClientAuthPolicy>,
    ) {
        self.has_client_auth |= policy.is_enabled();
        self.hosts
            .insert(filters.ip, filters.host.as_deref(), policy);
    }

    /// Whether some block gives `hostname` its TLS on the default HTTPS port.
    pub(crate) fn has_tls(&self, ip: Option<IpAddr>, hostname: Option<&str>) -> bool {
        self.served.lookup(ip, hostname).is_some()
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

struct PolicyBlock {
    filters: Arc<ServerConfigurationHostFilters>,
    source: PolicySource,
}

/// What a request must satisfy to get the content of the block that answers it.
///
/// The name in the request can have a more specific block on the default HTTPS
/// port than on the listener. Its policy then says nothing about the content,
/// which is that of a less specific block, so both policies count.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct RequestPolicy {
    requested_policy: Arc<ClientAuthPolicy>,
    /// `None` if no host of the listener asks for a client certificate.
    answering: Option<AnsweringBlock>,
}

struct AnsweringBlock {
    filters: Arc<ServerConfigurationHostFilters>,
    /// The policy of the block, whatever the request names.
    policy: Arc<ClientAuthPolicy>,
    /// Whether the block has the requested policy on the address of the
    /// connection, where the block for the address can supply its TLS.
    agrees_on_address: bool,
}

impl RequestPolicy {
    /// The policies that a connection has to satisfy, all of them.
    pub(crate) fn policies(&self) -> impl Iterator<Item = &ClientAuthPolicy> {
        let answering = self.answering.as_ref().map(|block| &*block.policy);
        std::iter::once(&*self.requested_policy).chain(answering)
    }

    /// Whether the content may depend on who the client is: only if both the
    /// requested host and the block that answers ask for the same certificate.
    pub(crate) fn may_see_identity(&self) -> bool {
        self.requested_policy.is_enabled()
            && self
                .answering
                .as_ref()
                .is_some_and(|block| block.agrees_on_address)
    }

    /// The host block that answers, unless no host asks for a certificate.
    pub(crate) fn answering_block(&self) -> Option<&ServerConfigurationHostFilters> {
        self.answering.as_ref().map(|block| &*block.filters)
    }
}

/// The client authentication policy of every host of a listener.
#[derive(Default)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct HostPolicies {
    blocks: HostMap<PolicyBlock>,
    https: Arc<HttpsPolicies>,
    /// Whether some block asks for a client certificate.
    has_client_auth: bool,
}

impl HostPolicies {
    pub(crate) fn new(https: Arc<HttpsPolicies>) -> Self {
        Self {
            blocks: HostMap::new(),
            has_client_auth: https.has_client_auth,
            https,
        }
    }

    pub(crate) fn insert(
        &mut self,
        filters: &ServerConfigurationHostFilters,
        source: PolicySource,
    ) {
        self.has_client_auth |= match &source {
            PolicySource::Stated(policy) => policy.is_enabled(),
            // These have the policy of `https` or of a block that states one.
            PolicySource::LessSpecificBlock | PolicySource::HttpsPort => false,
            #[cfg(unix)]
            PolicySource::HttpsPortAndLessSpecificBlock => false,
        };
        let block = PolicyBlock {
            filters: Arc::new(filters.clone()),
            source,
        };
        self.blocks
            .insert(filters.ip, filters.host.as_deref(), block);
    }

    /// What a request for `hostname` on a connection to `ip` must satisfy, or
    /// `None` if there is no host block for it.
    pub(crate) fn for_request(&self, ip: Option<IpAddr>, hostname: &str) -> Option<RequestPolicy> {
        let requested_policy = self.lookup(ip, Some(hostname))?;
        let answering = self
            .has_client_auth
            .then(|| self.blocks.lookup(ip, Some(hostname)))
            .flatten();
        let answering = answering.map(|PolicyBlock { filters, .. }| {
            let policy_on = |ip| self.lookup(ip, filters.host.as_deref()).unwrap_or_default();
            AnsweringBlock {
                filters: Arc::clone(filters),
                policy: policy_on(filters.ip),
                agrees_on_address: policy_on(ip) == requested_policy,
            }
        });
        Some(RequestPolicy {
            requested_policy,
            answering,
        })
    }

    /// The policy of the host blocks that routing finds for `ip` and
    /// `hostname`, or `None` if there is no such block. For a hostname with a
    /// block on the default HTTPS port only, this is not the policy of the
    /// content: see [`Self::for_request`].
    pub(crate) fn lookup(
        &self,
        ip: Option<IpAddr>,
        hostname: Option<&str>,
    ) -> Option<Arc<ClientAuthPolicy>> {
        let https = std::cell::OnceCell::new();
        let https = || {
            https
                .get_or_init(|| self.https.hosts.lookup(ip, hostname))
                .cloned()
        };
        let mut has_block = false;
        let mut policy: Option<Arc<ClientAuthPolicy>> = None;
        self.blocks.for_each_match(ip, hostname, |block| {
            has_block = true;
            let less_specific = policy.take();
            policy = match &block.source {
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

#[cfg(test)]
mod tests {
    use super::*;

    // Requirement: a connection counts for a host only if it was checked against the same
    // revocation lists, and an address that checks fewer of them admits more clients.
    #[test]
    fn revocation_lists_are_part_of_the_policy() {
        let policy = |crl_file: Option<&str>| {
            let config = TlsClientAuthConfig::Enabled {
                required: true,
                ca_source: TlsClientAuthCaSource::WebPkiRoots,
                crl_file: crl_file.map(str::to_owned),
            };
            PolicyReader::default().policy(config, String::new)
        };
        let (none, first, second) = (policy(None), policy(Some("/a")), policy(Some("/b")));
        assert_eq!(first, policy(Some("/a")));
        assert_ne!(first, second);
        assert_ne!(first, none);
        assert!(none.admits_more_than(&first));
        assert!(second.admits_more_than(&first));
        assert!(!first.admits_more_than(&none));
        assert!(!first.admits_more_than(&policy(Some("/a"))));
        assert!(first.to_string().contains("\"/a\""), "{first}");
    }
}
