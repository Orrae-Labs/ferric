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

/// Directives with a block that have an argument they cannot use, and the
/// error for it.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) const REFUSED_BLOCK_ARGUMENTS: &[(&str, &str)] = &[
    (
        "location 123",
        "`location` directive must have one argument, a path string",
    ),
    (
        "location",
        "`location` directive must have one argument, a path string",
    ),
    (
        "location /a /b",
        "`location` directive must have one argument, a path string",
    ),
    (
        r#"location "/{{env.PREFIX}}""#,
        "`location` directive must have one argument, a path string",
    ),
    (
        "if 1",
        "`if` directive must have one argument, a matcher name",
    ),
    (
        "if any any",
        "`if` directive must have one argument, a matcher name",
    ),
    (
        "if_not true",
        "`if_not` directive must have one argument, a matcher name",
    ),
    (
        "handle_error not_found",
        "`handle_error` directive arguments must be integer status codes",
    ),
    (
        "handle_error 404 not_found",
        "`handle_error` directive arguments must be integer status codes",
    ),
    (
        "handle_error 404 70000",
        "Invalid error code 70000 in `handle_error` directive",
    ),
];

/// Blocks, and whether they can say how the client IP is found.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) const CLIENT_IP_IN_BLOCKS: &[(&str, bool)] = &[
    ("location /a", true),
    ("if any", false),
    ("if_not any", false),
    ("handle_error 404", false),
];

/// A host that finds the client IP in a location of `block`.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn client_ip_in_block(block: &str) -> String {
    format!(
        "match any {{\n request.method == GET\n}}
         example.com:80 {{\n {block} {{\n location /b {{\n
             client_ip_from_header x-forwarded-for {{\n trusted_proxy 192.0.2.1\n }}
         }}\n }}\n}}"
    )
}
