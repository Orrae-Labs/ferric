use std::net::IpAddr;
use std::sync::Arc;

use ferron_tls::config::TlsClientAuthConfig;

pub(super) use crate::config::{RadixTree, ip_key};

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
