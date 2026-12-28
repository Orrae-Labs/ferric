use std::ops::Deref;

use ferron_core::config::ServerConfigurationPort;

/// Host blocks with their hostnames as requests are looked up: in lowercase and
/// without a trailing dot.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct NormalizedPorts(Vec<ServerConfigurationPort>);

impl NormalizedPorts {
    pub(crate) fn new(port_configs: &[ServerConfigurationPort]) -> Self {
        let mut port_configs = port_configs.to_vec();
        for port_config in &mut port_configs {
            for (filters, _) in &mut port_config.hosts {
                if let Some(host) = &mut filters.host {
                    *host = host.trim_end_matches('.').to_ascii_lowercase();
                }
            }
        }
        Self(port_configs)
    }
}

impl Deref for NormalizedPorts {
    type Target = [ServerConfigurationPort];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
