use std::sync::Arc;

use crate::client_auth::ClientAuthPolicy;
pub(super) use crate::config::{HostMap, ip_key};

/// The TLS settings of a host. The policy is kept here because a
/// `rustls::ServerConfig` does not tell which one it was built with.
pub(super) struct HostTlsSettings {
    pub resolver: Arc<dyn ferric_tls::TlsResolver>,
    pub client_auth: Arc<ClientAuthPolicy>,
}

pub(super) type TlsHostMap = HostMap<Arc<HostTlsSettings>>;
