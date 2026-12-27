use std::collections::HashMap;
use std::io::Write;

use ferron_core::config::{
    ServerConfiguration, ServerConfigurationBlock, ServerConfigurationHostFilters,
};
use ferron_core::loader::ModuleLoader;

/// Parses `config` with the `ferronconf` adapter, as Ferron does on startup.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn parse(config: &str) -> ServerConfiguration {
    let mut file = tempfile::NamedTempFile::new().unwrap();
    file.write_all(config.as_bytes()).unwrap();

    let mut adapters = HashMap::new();
    ferron_config_ferronconf::FerronConfConfigurationAdapterModuleLoader
        .register_configuration_adapters(&mut adapters);
    let params = HashMap::from([("file".to_string(), file.path().display().to_string())]);
    let (configuration, _, _) = adapters["ferronconf"].adapt(&params).unwrap();
    configuration
}

/// The HTTP host blocks of `config`, of all ports.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn http_hosts(
    config: &ServerConfiguration,
) -> Vec<(ServerConfigurationHostFilters, ServerConfigurationBlock)> {
    config.ports["http"]
        .iter()
        .flat_map(|port| port.hosts.clone())
        .collect()
}
