use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::Arc;

use ferric_core::builtin::BuiltinConfigurationValidator;
use ferric_core::config::validator::{
    ConfigurationValidationError, ConfigurationValidatorDiagnostic,
    ConfigurationValidatorDiagnosticKind,
};
use ferric_core::config::{
    ServerConfigurationBlock, ServerConfigurationHostFilters, ServerConfigurationPort,
};
use ferric_core::directives::{Directive, DirectiveRegistry, DirectiveSubblock};
use ferric_core::listeners::ListenAddress;
use ferric_core::loader::ModuleLoader;
use ferric_core::registry::RegistryBuilder;
use ferric_http::HttpContext;
use ferric_tls::ech::{EchSettings, StoredEchKeys};

use crate::client_auth::{HttpsPolicies, PolicyReader};
use crate::config::{NormalizedPorts, ReplacedSettings, prepare_host_config};
#[cfg(unix)]
use crate::server::UnixHttpModule;
use crate::server::{
    BasicHttpModule, BlockMerging, CheckedListener, ConfiguredBlocks, Listener, PendingReload,
    SharedSettings, SupplierCheck, TcpPort, TcpSettings, add_hosts_with_tls, block_name,
    check_merged_client_auth, check_tls_is_used, https_policies, turns_tls_off,
};
use crate::stages::{ClientIpFromHeaderStage, HttpsRedirectStage};
use crate::tls_auto::is_local_host;
use crate::validator::HttpConfigurationValidator;

const DEFAULT_HTTP_PORT: u16 = 80;
const DEFAULT_HTTPS_PORT: u16 = 443;

/// Returns `None` if the directive is `false` or not a valid port.
fn resolve_default_port(
    config: &ferric_core::config::ServerConfiguration,
    directive: &str,
    default: u16,
) -> Option<u16> {
    config
        .global_config
        .directives
        .get(directive)
        .and_then(|entries| entries.last())
        .and_then(|entry| entry.args.first())
        .map_or(Some(default), |v| {
            v.as_boolean().map_or_else(
                || v.as_number().and_then(|n| u16::try_from(n).ok()),
                |enabled| enabled.then_some(default),
            )
        })
}

fn resolve_default_http_port(config: &ferric_core::config::ServerConfiguration) -> Option<u16> {
    resolve_default_port(config, "default_http_port", DEFAULT_HTTP_PORT)
}

fn resolve_default_https_port(config: &ferric_core::config::ServerConfiguration) -> Option<u16> {
    resolve_default_port(config, "default_https_port", DEFAULT_HTTPS_PORT)
}

type HostBlock = (ServerConfigurationHostFilters, ServerConfigurationBlock);

struct PortListener {
    port: u16,
    /// Whether every host names the port.
    explicit: bool,
    hosts: Vec<HostBlock>,
}

/// Splits the hosts of a port block without an explicit port into an HTTP and
/// an HTTPS listener. A host joins the HTTPS listener when it has a `tls` directive or
/// an automatic provider.
fn expand_default_ports(
    registry: Option<&ferric_core::registry::Registry>,
    hosts: &[HostBlock],
    default_port: Option<u16>,
    default_https: Option<u16>,
    listeners: &mut Vec<PortListener>,
) {
    let mut plain_hosts = Vec::new();
    let mut tls_hosts = Vec::new();

    for (filters, block) in hosts {
        let hostname = filters.host.as_deref();
        let auto_selection =
            crate::tls_auto::select_auto_tls_provider(registry, hostname, filters.ip);

        plain_hosts.push((filters.clone(), block.clone()));
        if auto_selection != crate::tls_auto::TlsAutoSelection::None
            || block.directives.contains_key("tls")
        {
            tls_hosts.push((filters.clone(), block.clone()));
        }
    }

    if let Some(http_port) = default_port
        && !plain_hosts.is_empty()
    {
        listeners.push(PortListener {
            port: http_port,
            explicit: false,
            hosts: plain_hosts,
        });
    }

    if let Some(https_port) = default_https
        && !tls_hosts.is_empty()
    {
        listeners.push(PortListener {
            port: https_port,
            explicit: false,
            hosts: tls_hosts,
        });
    }

    if default_port.is_none() && default_https.is_none() {
        ferric_core::log_warn!(
            "Host block without explicit port will be skipped because both default_http_port and default_https_port are disabled"
        );
    }
}

/// The listeners of every host block. One port can have several.
fn port_listeners(
    registry: Option<&ferric_core::registry::Registry>,
    port_configs: &[ServerConfigurationPort],
    default_port: Option<u16>,
    default_https: Option<u16>,
) -> Vec<PortListener> {
    let mut listeners = Vec::new();
    for port_config in port_configs {
        if let Some(port) = port_config.port {
            listeners.push(PortListener {
                port,
                explicit: true,
                hosts: port_config.hosts.clone(),
            });
        } else {
            expand_default_ports(
                registry,
                &port_config.hosts,
                default_port,
                default_https,
                &mut listeners,
            );
        }
    }
    listeners
}

/// As [`turns_tls_off`], for all blocks of a host. The last one with a `tls`
/// directive counts.
fn host_turns_tls_off(
    hosts: &[HostBlock],
    filters: &ServerConfigurationHostFilters,
) -> Option<bool> {
    hosts
        .iter()
        .rev()
        .filter(|(other, _)| other == filters)
        .find_map(|(_, block)| turns_tls_off(block))
}

/// Keeps hosts with `tls false` off the default HTTPS port when no host has TLS
/// there, because the port would serve them in clear text. Hosts with a block
/// that names the port stay.
fn apply_disabled_tls(
    listeners: &mut Vec<MergedListener>,
    named_https_hosts: &[ServerConfigurationHostFilters],
    global_config: &ServerConfigurationBlock,
    default_https: Option<u16>,
) {
    let is_off_globally = turns_tls_off(global_config) == Some(true);
    listeners.retain_mut(|listener| {
        let TcpPort::Default { port, .. } = listener.port else {
            return true;
        };
        if default_https != Some(port) {
            return true;
        }
        // Only hosts without a named port get TLS without a directive.
        let is_plain = |filters: &ServerConfigurationHostFilters| {
            host_turns_tls_off(&listener.hosts, filters)
                .unwrap_or_else(|| is_off_globally || listener.explicit_hosts.contains(filters))
        };
        if listener.hosts.iter().all(|(filters, _)| is_plain(filters)) {
            listener
                .hosts
                .retain(|(filters, _)| named_https_hosts.contains(filters));
        }
        !listener.hosts.is_empty()
    });
}

/// The hosts on `port` that have the settings of a named port. A host that also
/// has a block without a port keeps the settings of the default port, unless
/// the block with the port has a `tls` directive for it.
fn explicit_hosts(listeners: &[PortListener], port: u16) -> Vec<ServerConfigurationHostFilters> {
    let hosts = |explicit: bool| {
        listeners
            .iter()
            .filter(move |listener| listener.port == port && listener.explicit == explicit)
            .flat_map(|listener| &listener.hosts)
    };
    hosts(true)
        .filter(|(filters, block)| {
            block.directives.contains_key("tls") || !hosts(false).any(|(other, _)| other == filters)
        })
        .map(|(filters, _)| filters.clone())
        .collect()
}

/// Merges the listeners of each port. A host can have several blocks then, and
/// the one that names the port, as the most specific one, comes last.
fn merge_listeners_by_port(mut listeners: Vec<PortListener>) -> Vec<PortListener> {
    listeners.sort_by_key(|listener| listener.explicit);
    let mut merged: Vec<PortListener> = Vec::new();
    for listener in listeners {
        if let Some(existing) = merged.iter_mut().find(|l| l.port == listener.port) {
            existing.explicit &= listener.explicit;
            existing.hosts.extend(listener.hosts);
        } else {
            merged.push(listener);
        }
    }
    merged
}

/// A TCP listener with the blocks of all its hosts.
struct MergedListener {
    port: TcpPort,
    hosts: Vec<HostBlock>,
    /// The hosts that name the port.
    explicit_hosts: Vec<ServerConfigurationHostFilters>,
}

fn merged_listeners(
    registry: Option<&ferric_core::registry::Registry>,
    port_configs: &[ServerConfigurationPort],
    global_config: &ServerConfigurationBlock,
    default_port: Option<u16>,
    default_https: Option<u16>,
) -> Vec<MergedListener> {
    let listeners = port_listeners(registry, port_configs, default_port, default_https);
    let mut explicit_hosts_by_port: HashMap<_, _> = listeners
        .iter()
        .map(|listener| (listener.port, explicit_hosts(&listeners, listener.port)))
        .collect();
    let mut merged = merge_listeners_by_port(listeners)
        .into_iter()
        .map(|listener| MergedListener {
            port: if listener.explicit {
                TcpPort::Explicit {
                    port: listener.port,
                }
            } else {
                TcpPort::Default {
                    port: listener.port,
                    https_port: default_https,
                }
            },
            hosts: listener.hosts,
            explicit_hosts: explicit_hosts_by_port
                .remove(&listener.port)
                .unwrap_or_default(),
        })
        .collect();
    let named_https_hosts: Vec<_> = port_configs
        .iter()
        .filter(|port_config| port_config.port.is_some() && port_config.port == default_https)
        .flat_map(|port_config| &port_config.hosts)
        .map(|(filters, _)| filters.clone())
        .collect();
    apply_disabled_tls(
        &mut merged,
        &named_https_hosts,
        global_config,
        default_https,
    );
    merged
}

/// The hosts of every port, for listeners without one. As on a port, a block
/// without a port comes before the others of the host.
#[cfg(unix)]
fn hosts_of_all_ports(port_configs: &[ServerConfigurationPort]) -> Vec<HostBlock> {
    let mut port_configs: Vec<_> = port_configs.iter().collect();
    port_configs.sort_by_key(|port_config| port_config.port);
    port_configs
        .into_iter()
        .flat_map(|port_config| port_config.hosts.iter().cloned())
        .collect()
}

/// The client authentication policies of the hosts on the default HTTPS port:
/// all blocks without a port and those that name the port.
///
/// All blocks without a port count, also those that have no HTTPS listener,
/// so that the global `tls` directive applies to them too.
fn default_https_policies(
    registry: Option<&ferric_core::registry::Registry>,
    port_configs: &[ServerConfigurationPort],
    global_config: &ServerConfigurationBlock,
    default_https: Option<u16>,
) -> Result<Arc<HttpsPolicies>, ConfigurationValidationError> {
    let port = default_https.unwrap_or(DEFAULT_HTTPS_PORT);
    let listeners: Vec<_> = port_configs
        .iter()
        .filter(|port_config| port_config.port.is_none() || port_config.port == default_https)
        .map(|port_config| PortListener {
            port,
            explicit: port_config.port.is_some(),
            hosts: port_config.hosts.clone(),
        })
        .collect();
    let explicit_hosts = explicit_hosts(&listeners, port);
    let hosts: Vec<_> = merge_listeners_by_port(listeners)
        .into_iter()
        .flat_map(|listener| listener.hosts)
        .collect();
    let mut policies = https_policies(registry, &hosts, global_config, port, &explicit_hosts)?;
    if default_https.is_some() {
        let listeners =
            merged_listeners(registry, port_configs, global_config, None, default_https);
        for listener in listeners.iter().filter(|other| other.port.number() == port) {
            add_hosts_with_tls(
                &mut policies,
                registry,
                &listener.hosts,
                global_config,
                listener.port,
                &listener.explicit_hosts,
            )?;
        }
    }
    Ok(Arc::new(policies))
}

/// Whether the global `unix` directive replaces the TCP listeners.
#[cfg(unix)]
fn uses_unix_sockets(config: &ferric_core::config::ServerConfiguration) -> bool {
    config
        .global_config
        .directives
        .get("unix")
        .is_some_and(|entries| !entries.is_empty())
}

fn block_merging(config: &ferric_core::config::ServerConfiguration) -> BlockMerging {
    #[cfg(unix)]
    if uses_unix_sockets(config) {
        return BlockMerging::AllPorts;
    }
    BlockMerging::ByPort {
        default_http: resolve_default_http_port(config),
        default_https: resolve_default_https_port(config),
    }
}

/// Checks on every listener that no host loses the `client_auth` of a block that
/// covers it, and returns warnings. Without a `registry`, every TLS provider
/// counts as available.
fn check_client_auth_suppliers(
    registry: Option<&ferric_core::registry::Registry>,
    config: &ferric_core::config::ServerConfiguration,
    port_configs: &NormalizedPorts,
) -> Result<Vec<ConfigurationValidatorDiagnostic>, ConfigurationValidationError> {
    let default_https = resolve_default_https_port(config);
    let mut policy_reader = PolicyReader::default();
    let Some(blocks) = ConfiguredBlocks::new(
        port_configs,
        &config.global_config,
        default_https,
        &mut policy_reader,
    )?
    else {
        return Ok(Vec::new());
    };
    let mut check = SupplierCheck::new(registry, &blocks, &mut policy_reader);
    let https_policies =
        default_https_policies(registry, port_configs, &config.global_config, default_https)?;
    #[cfg(unix)]
    if uses_unix_sockets(config) {
        check.check(&CheckedListener {
            listener: Listener::Unix,
            hosts: &hosts_of_all_ports(port_configs),
            explicit_hosts: &[],
            https_policies: &https_policies,
        })?;
        return check.finish();
    }
    let default_port = resolve_default_http_port(config);
    for listener in merged_listeners(
        registry,
        port_configs,
        &config.global_config,
        default_port,
        default_https,
    ) {
        check.check(&CheckedListener {
            listener: Listener::Tcp(listener.port),
            hosts: &listener.hosts,
            explicit_hosts: &listener.explicit_hosts,
            https_policies: &https_policies,
        })?;
    }
    check.finish()
}

/// The warnings for blocks of settings that another block for the same host replaces.
fn replaced_settings(
    config: &ferric_core::config::ServerConfiguration,
    port_configs: &NormalizedPorts,
) -> Result<Vec<ConfigurationValidatorDiagnostic>, ConfigurationValidationError> {
    let mut replaced = ReplacedSettings::default();
    for hosts in hosts_by_listener(config, port_configs) {
        let prepared = prepare_host_config(hosts)
            .map_err(|error| ConfigurationValidationError::from(error.to_string()))?;
        for (ip, hosts) in prepared {
            let default_host = hosts.default_host.map(|block| (None, block));
            let named_hosts = hosts.named_hosts.into_iter();
            for (host, block) in named_hosts
                .map(|(name, block)| (Some(name), block))
                .chain(default_host)
            {
                let label = block_name(&ServerConfigurationHostFilters { ip, host }, None);
                replaced.check(&label, &block);
            }
        }
    }
    Ok(replaced.finish())
}

/// The host blocks that apply together on each listener, the most specific last.
fn hosts_by_listener(
    config: &ferric_core::config::ServerConfiguration,
    port_configs: &NormalizedPorts,
) -> Vec<Vec<HostBlock>> {
    #[cfg(unix)]
    if uses_unix_sockets(config) {
        return vec![hosts_of_all_ports(port_configs)];
    }
    served_listeners(config, port_configs)
        .into_iter()
        .map(|listener| listener.hosts)
        .collect()
}

/// The TCP listeners that a start opens when every TLS provider is available.
fn served_listeners(
    config: &ferric_core::config::ServerConfiguration,
    port_configs: &NormalizedPorts,
) -> Vec<MergedListener> {
    let default_http = resolve_default_http_port(config);
    let default_https = resolve_default_https_port(config);
    let is_served = |port: &&ServerConfigurationPort| {
        port.port.is_some() || default_http.is_some() || default_https.is_some()
    };
    let served_ports: Vec<_> = port_configs.iter().filter(is_served).cloned().collect();
    merged_listeners(
        None,
        &served_ports,
        &config.global_config,
        default_http,
        default_https,
    )
}

/// The keys for Encrypted Client Hello, or `None` without `ech`.
fn load_ech_keys(
    global_config: &ServerConfigurationBlock,
) -> Result<Option<StoredEchKeys>, Box<dyn std::error::Error>> {
    let Some(settings) = EchSettings::from_config(global_config)? else {
        return Ok(None);
    };
    let keys = settings.load()?;
    ferric_core::log_info!(
        "Encrypted Client Hello is on with the public name {}. Clients use it for a host whose \
         HTTPS record in the DNS has the parameter ech={}",
        settings.public_name(),
        keys.dns_parameter()
    );
    Ok(Some(keys))
}

/// A warning if no host has a certificate for the public name of `ech`.
fn ech_without_public_host(
    config: &ferric_core::config::ServerConfiguration,
    port_configs: &NormalizedPorts,
) -> Result<Option<ConfigurationValidatorDiagnostic>, ConfigurationValidationError> {
    let Some(settings) = EchSettings::from_config(&config.global_config)? else {
        return Ok(None);
    };
    #[cfg(unix)]
    if uses_unix_sockets(config) {
        return Ok(None);
    }
    let listeners = served_listeners(config, port_configs);
    let with_tls = hosts_with_tls(config, &listeners)?;
    let hosts = listeners.iter().flat_map(|listener| &listener.hosts);
    let is_served = std::iter::once(None)
        .chain(hosts.map(|(filters, _)| filters.ip))
        .any(|ip| with_tls.has_tls(ip, Some(settings.public_name())));
    Ok((!is_served).then(|| ConfigurationValidatorDiagnostic {
        kind: ConfigurationValidatorDiagnosticKind::SecurityWarning,
        message: format!(
            "No host serves `{}`, the public name of `ech`, over TLS. A client with old keys \
             needs the certificate for this name to get the current ones, and fails without it",
            settings.public_name()
        ),
        span: config
            .global_config
            .directives
            .get("ech")
            .and_then(|entries| entries.last())
            .and_then(|entry| entry.span.clone()),
        scope: None,
    }))
}

fn hosts_with_tls(
    config: &ferric_core::config::ServerConfiguration,
    listeners: &[MergedListener],
) -> Result<HttpsPolicies, ConfigurationValidationError> {
    let mut with_tls = HttpsPolicies::default();
    for listener in listeners {
        add_hosts_with_tls(
            &mut with_tls,
            None,
            &listener.hosts,
            &config.global_config,
            listener.port,
            &listener.explicit_hosts,
        )?;
    }
    Ok(with_tls)
}

/// The reminders for public names that no listener serves over TLS, except the
/// ones with a `tls` directive of their own, such as `tls false`.
fn hosts_without_tls(
    config: &ferric_core::config::ServerConfiguration,
    port_configs: &NormalizedPorts,
) -> Result<Vec<ConfigurationValidatorDiagnostic>, ConfigurationValidationError> {
    // Only programs on this machine reach a socket, so TLS ends in front of it.
    #[cfg(unix)]
    if uses_unix_sockets(config) {
        return Ok(Vec::new());
    }
    let listeners = served_listeners(config, port_configs);
    let with_tls = hosts_with_tls(config, &listeners)?;
    let mut reported = HashSet::new();
    Ok(listeners
        .iter()
        .flat_map(|listener| &listener.hosts)
        .filter(|(filters, block)| {
            let host = filters.host.as_deref();
            host.is_some()
                && !is_local_host(host, filters.ip)
                && !block.directives.contains_key("tls")
                && !with_tls.has_tls(filters.ip, host)
                && reported.insert((filters.ip, host))
        })
        .map(|(filters, block)| ConfigurationValidatorDiagnostic {
            kind: ConfigurationValidatorDiagnosticKind::BestPracticeViolation,
            message: "Ferric serves this host only over HTTP. Make sure that a proxy or load balancer in front of it ends TLS".to_owned(),
            span: block.span.clone(),
            scope: Some(format!("http {}", block_name(filters, None))),
        })
        .collect())
}

fn queue_nested_blocks<'a>(
    block_name: &str,
    block: &'a ServerConfigurationBlock,
    pending_blocks: &mut VecDeque<(String, &'a ServerConfigurationBlock)>,
) {
    for directive_name in ["if", "if_not", "location", "handle_error"] {
        let entries = block.directives.get(directive_name).into_iter().flatten();
        for children in entries.filter_map(|entry| entry.children.as_ref()) {
            pending_blocks.push_back((format!("{block_name} {directive_name}"), children));
        }
    }
}

#[derive(Default)]
pub struct BasicHttpModuleLoader {
    pub(crate) cache: HashMap<u16, Arc<BasicHttpModule>>,
    #[cfg(unix)]
    pub(crate) unix_cache: Option<Arc<UnixHttpModule>>,
}

impl ModuleLoader for BasicHttpModuleLoader {
    fn register_per_protocol_configuration_blocks<'a>(
        &mut self,
        config: &'a ferric_core::config::ServerConfiguration,
        registry: &mut BTreeMap<
            &'static str,
            Vec<(String, &'a ferric_core::config::ServerConfigurationBlock)>,
        >,
    ) {
        // Hosts without a port can be on either default port. All of them count,
        // as only the registry tells which ones get a certificate.
        let default_port =
            resolve_default_http_port(config).or_else(|| resolve_default_https_port(config));
        let mut blocks = Vec::new();
        let mut pending_blocks = VecDeque::new();
        if let Some(ports) = config.ports.get("http") {
            for port in ports {
                let listener = match port.port.or(default_port) {
                    Some(port) => format!("port {port}"),
                    #[cfg(unix)]
                    None if uses_unix_sockets(config) => "unix".to_owned(),
                    // Nothing serves these hosts.
                    None => continue,
                };

                for (filters, host) in &port.hosts {
                    let block_name = match (&filters.host, &filters.ip) {
                        (Some(hostname), Some(ip)) => {
                            format!("{listener} host {hostname} ip {ip}")
                        }
                        (Some(hostname), None) => {
                            format!("{listener} host {hostname}")
                        }
                        (None, Some(ip)) => {
                            format!("{listener} ip {ip}")
                        }
                        (None, None) => listener.clone(),
                    };
                    queue_nested_blocks(&block_name, host, &mut pending_blocks);
                    blocks.push((block_name, host));
                }
            }
        }
        while let Some((block_name, host)) = pending_blocks.pop_front() {
            queue_nested_blocks(&block_name, host, &mut pending_blocks);
            blocks.push((block_name, host));
        }
        registry.insert("http", blocks);
    }

    fn register_global_configuration_validators(
        &mut self,
        registry: &mut Vec<Box<dyn ferric_core::config::validator::ConfigurationValidator>>,
    ) {
        registry.push(Box::new(HttpConfigurationValidator));
    }

    fn register_per_protocol_configuration_validators(
        &mut self,
        registry: &mut std::collections::HashMap<
            &'static str,
            Vec<Box<dyn ferric_core::config::validator::ConfigurationValidator>>,
        >,
    ) {
        registry
            .entry("http")
            .or_default()
            .push(Box::new(HttpConfigurationValidator));
        registry
            .entry("http")
            .or_default()
            .push(Box::new(BuiltinConfigurationValidator));
    }

    fn validate_configuration(
        &self,
        config: &ferric_core::config::ServerConfiguration,
    ) -> Result<Vec<ConfigurationValidatorDiagnostic>, ConfigurationValidationError> {
        let Some(port_configs) = config.ports.get("http") else {
            return Ok(Vec::new());
        };
        let normalized_ports = NormalizedPorts::new(port_configs)?;
        // The validators of the blocks skip hosts without a port when the default
        // HTTP port is disabled.
        let hosts = port_configs.iter().flat_map(|port| &port.hosts);
        std::iter::once(&*config.global_config)
            .chain(hosts.map(|(_, block)| block))
            .try_for_each(check_tls_is_used)?;
        check_merged_client_auth(
            &normalized_ports,
            &config.global_config,
            block_merging(config),
        )?;
        let mut diagnostics = check_client_auth_suppliers(None, config, &normalized_ports)?;
        diagnostics.extend(replaced_settings(config, &normalized_ports)?);
        diagnostics.extend(hosts_without_tls(config, &normalized_ports)?);
        diagnostics.extend(ech_without_public_host(config, &normalized_ports)?);
        Ok(diagnostics)
    }

    fn listen_addresses(
        &self,
        config: &ferric_core::config::ServerConfiguration,
    ) -> Result<Vec<ListenAddress>, ConfigurationValidationError> {
        let Some(port_configs) = config.ports.get("http") else {
            return Ok(Vec::new());
        };
        #[cfg(unix)]
        if uses_unix_sockets(config) {
            return Ok(Vec::new());
        }
        let settings = TcpSettings::from_global(&config.global_config)?;
        let mut addresses = Vec::new();
        for listener in served_listeners(config, &NormalizedPorts::new(port_configs)?) {
            let listened = settings.addresses(listener.port.number())?;
            addresses.extend(listened.into_iter().map(|address| ListenAddress {
                address,
                user: "the HTTP server",
            }));
        }
        Ok(addresses)
    }

    fn register_stages(&mut self, registry: RegistryBuilder) -> RegistryBuilder {
        registry
            .with_stage::<HttpContext, _>(|| Arc::new(ClientIpFromHeaderStage))
            .with_stage::<HttpContext, _>(|| Arc::new(HttpsRedirectStage))
    }

    fn register_directives(&mut self, registry: &mut DirectiveRegistry) {
        use ferric_core::directives::DirectiveSubblock;

        register_http_server_base_directives(registry);
        register_ech_directives(registry);
        register_http_server_conditional_directives(registry);
        register_http_server_http_protocol_directives(registry);
        register_http_server_trace_directives(registry);
        ferric_tls::directives::register_tls_common_directives(
            registry,
            DirectiveSubblock::custom("tls"),
            Some(&["http"]),
        );
    }

    fn register_modules(
        &mut self,
        registry: Arc<ferric_core::registry::Registry>,
        modules: &mut Vec<Arc<dyn ferric_core::Module>>,
        config: Arc<ferric_core::config::ServerConfiguration>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let mut new = self.build_listeners(&registry, &config)?;
        for module in &new.added {
            module.bind()?;
        }
        for reload in &mut new.reloads {
            reload.bind()?;
        }
        #[cfg(unix)]
        if let Some(module) = &new.unix {
            module.bind(&config.global_config)?;
        }

        // Nothing below can fail, so a refused reload changes nothing.
        for reload in new.reloads {
            reload.apply();
        }
        // The ports that run too, since their listeners may have to change.
        for module in new.running.into_iter().chain(new.added) {
            modules.push(module);
        }
        self.cache = new.tcp;
        #[cfg(unix)]
        {
            if let Some(module) = &new.unix {
                modules.push(module.clone());
            }
            self.unix_cache = new.unix;
        }
        Ok(())
    }
}

/// The listeners of a configuration that is not in use yet.
#[derive(Default)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct NewListeners {
    /// All TCP ports, including the ones that already run.
    pub(crate) tcp: HashMap<u16, Arc<BasicHttpModule>>,
    /// The TCP ports that already run.
    running: Vec<Arc<BasicHttpModule>>,
    /// The TCP ports to start.
    added: Vec<Arc<BasicHttpModule>>,
    #[cfg(unix)]
    pub(crate) unix: Option<Arc<UnixHttpModule>>,
    /// The new configurations of the listeners that already run.
    reloads: Vec<PendingReload>,
}

impl BasicHttpModuleLoader {
    /// Builds what `config` needs, without a change to what runs.
    pub(crate) fn build_listeners(
        &self,
        registry: &Arc<ferric_core::registry::Registry>,
        config: &ferric_core::config::ServerConfiguration,
    ) -> Result<NewListeners, Box<dyn std::error::Error>> {
        let mut new = NewListeners::default();
        if let Some(port_configs) = config.ports.get("http") {
            let port_configs = &NormalizedPorts::new(port_configs)?;
            // Validation assumes that automatic certificates are available. In
            // a build without their provider, the block for an IP address
            // supplies TLS instead. The warnings are known from validation.
            check_client_auth_suppliers(Some(registry), config, port_configs)?;
            let default_https = resolve_default_https_port(config);
            let https_policies = default_https_policies(
                Some(registry),
                port_configs,
                &config.global_config,
                default_https,
            )?;
            let shared = &SharedSettings {
                https_policies,
                ech: load_ech_keys(&config.global_config)?,
            };
            #[cfg(unix)]
            {
                if uses_unix_sockets(config) {
                    self.build_unix_module(registry, config, port_configs, shared, &mut new)?;
                    return Ok(new);
                }
            }

            let default_port = resolve_default_http_port(config);

            for listener in merged_listeners(
                Some(registry),
                port_configs,
                &config.global_config,
                default_port,
                default_https,
            ) {
                let MergedListener {
                    port: tcp_port,
                    hosts,
                    explicit_hosts,
                } = listener;
                let port = tcp_port.number();

                // A listener that could not be started is built anew.
                if let Some(cached) = self.cache.get(&port).filter(|m| m.is_started()) {
                    new.reloads.push(cached.reload(
                        registry,
                        &hosts,
                        &config.global_config,
                        tcp_port,
                        &explicit_hosts,
                        shared,
                    )?);
                    new.running.push(cached.clone());
                    new.tcp.insert(port, cached.clone());
                } else {
                    let http_module = Arc::new(BasicHttpModule::new(
                        registry,
                        &hosts,
                        &config.global_config,
                        tcp_port,
                        &explicit_hosts,
                        shared,
                    )?);
                    new.added.push(http_module.clone());
                    new.tcp.insert(port, http_module);
                }
            }
        }
        Ok(new)
    }

    /// Builds the global Unix socket module, or its new configuration. It
    /// serves the hosts of every `http` port.
    #[cfg(unix)]
    fn build_unix_module(
        &self,
        registry: &Arc<ferric_core::registry::Registry>,
        config: &ferric_core::config::ServerConfiguration,
        port_configs: &[ServerConfigurationPort],
        shared: &SharedSettings,
        new: &mut NewListeners,
    ) -> Result<(), Box<dyn std::error::Error>> {
        UnixHttpModule::validate_listeners(&config.global_config)?;
        let all_hosts = hosts_of_all_ports(port_configs);
        new.unix = Some(if let Some(cached) = &self.unix_cache {
            new.reloads
                .push(cached.reload(registry, &config.global_config, &all_hosts, shared)?);
            cached.clone()
        } else {
            Arc::new(UnixHttpModule::new(
                registry,
                &config.global_config,
                &all_hosts,
                shared,
            )?)
        });
        Ok(())
    }
}

fn reg(
    registry: &mut DirectiveRegistry,
    name: &'static str,
    usage: &'static str,
    description: &'static str,
    global_only: bool,
    link: Option<DirectiveSubblock>,
    parent: DirectiveSubblock,
) {
    registry.register(
        Directive {
            name,
            usage,
            description,
            applicable_protocols: Some(&["http"]),
            global_only,
            subblock_link: link,
        },
        parent,
    );
}

fn register_ech_directives(registry: &mut DirectiveRegistry) {
    reg(
        registry,
        "ech",
        "ech <public_name> { file <path> }",
        "This directive turns on Encrypted Client Hello, which hides the name of the requested host from the network. Clients send the public name in the clear in its place. The file has the keys and is created if it does not exist.",
        true,
        Some(DirectiveSubblock::custom("ech")),
        DirectiveSubblock::default(),
    );
    reg(
        registry,
        "file",
        "file <path>",
        "This directive specifies the file with the keys for Encrypted Client Hello. Ferric creates it with new keys if it does not exist.",
        true,
        None,
        DirectiveSubblock::custom("ech"),
    );
}

fn register_http_server_base_directives(registry: &mut DirectiveRegistry) {
    let d = DirectiveSubblock::default();
    reg(
        registry,
        "default_http_port",
        "default_http_port <port>",
        "This directive specifies the default HTTP port when no port is specified in a host block. Must be a positive integer <= 65535, or false to disable the default HTTP listener entirely. Default: 80",
        true,
        None,
        d,
    );
    reg(
        registry,
        "default_https_port",
        "default_https_port <port>",
        "This directive specifies the default HTTPS port used for HTTP-to-HTTPS redirects and URL generation. Must be a positive integer <= 65535, or false to disable. Default: 443",
        true,
        None,
        d,
    );
    reg(
        registry,
        "tls",
        "tls [bool] | tls <cert> <key> | tls { ... }",
        "This directive configures TLS for the host. Accepts a boolean to disable, cert and key paths as a shorthand for the manual provider, or a block with provider-specific configuration.",
        false,
        Some(DirectiveSubblock::custom("tls")),
        d,
    );
    reg(
        registry,
        "root",
        "root <path>",
        "This directive specifies the webroot directory for static file serving.",
        false,
        None,
        d,
    );
    reg(
        registry,
        "disable_symlinks",
        "disable_symlinks [false|true|if_not_owner]",
        "This directive specifies whether to disable following symlinks in static file serving.",
        false,
        None,
        d,
    );
    reg(
        registry,
        "admin_email",
        "admin_email <email>",
        "This directive specifies the server administrator's email address. Used in built-in error responses. Interpolation is supported.",
        false,
        None,
        d,
    );
    reg(
        registry,
        "index",
        "index <files>...",
        "This directive specifies the index file names for directory requests.",
        false,
        None,
        d,
    );
    reg(
        registry,
        "trailing_slash_redirect",
        "trailing_slash_redirect [bool]",
        "This directive specifies whether requests for directories without a trailing slash are redirected to include one.",
        false,
        None,
        d,
    );
    reg(
        registry,
        "https_redirect",
        "https_redirect [bool]",
        "This directive specifies whether automatic HTTP-to-HTTPS redirects are enabled. Uses 308 Permanent Redirect. Default: true (when TLS is enabled)",
        false,
        None,
        d,
    );
    reg(
        registry,
        "client_ip_from_header",
        "client_ip_from_header <header> { trusted_proxy ... }",
        "This directive specifies the header to read the client IP from. Supported values: x-forwarded-for, forwarded.",
        false,
        Some(DirectiveSubblock::custom("client_ip")),
        d,
    );
}

fn register_http_server_conditional_directives(registry: &mut DirectiveRegistry) {
    let d = DirectiveSubblock::default();
    reg(
        registry,
        "if",
        "if <condition> { ... }",
        "This directive defines a conditional block that is evaluated when the given condition matches.",
        false,
        Some(d),
        d,
    );
    reg(
        registry,
        "if_not",
        "if_not <condition> { ... }",
        "This directive defines a conditional block that is evaluated when the given condition does not match.",
        false,
        Some(d),
        d,
    );
    reg(
        registry,
        "location",
        "location <path> { ... }",
        "This directive defines a location block that matches request path patterns.",
        false,
        Some(d),
        d,
    );
    reg(
        registry,
        "handle_error",
        "handle_error [<code>...] { ... }",
        "This directive defines custom error page handling for specific HTTP status codes.",
        false,
        Some(d),
        d,
    );
}

fn register_http_server_http_protocol_directives(registry: &mut DirectiveRegistry) {
    let http = DirectiveSubblock::custom("http");
    reg(
        registry,
        "http",
        "http { ... }",
        "This directive specifies per-host HTTP protocol settings in a nested block.",
        false,
        Some(http),
        DirectiveSubblock::default(),
    );
    reg(
        registry,
        "protocols",
        "protocols <name>...",
        "This directive specifies the enabled HTTP protocols. Supported values: h1 (HTTP/1.1), h2 (HTTP/2), h2c (HTTP/2 without TLS), h3 (HTTP/3). Default: h1 h2 h3",
        false,
        None,
        http,
    );
    reg(
        registry,
        "options_allowed_methods",
        "options_allowed_methods <methods>",
        "This directive specifies the HTTP methods advertised in the Allow header for OPTIONS * requests. Default: GET, HEAD, POST, OPTIONS",
        false,
        None,
        http,
    );
    reg(
        registry,
        "timeout",
        "timeout <duration>",
        "This directive specifies the pipeline execution timeout. Accepts a duration string (e.g. 30m, 90s), a number in seconds, or false to disable. Default: 5m",
        false,
        None,
        http,
    );
    reg(
        registry,
        "url_sanitize",
        "url_sanitize [bool]",
        "This directive specifies whether URL path sanitization is enabled. When enabled, dangerous sequences such as path traversal attempts, null bytes, and invalid percent-encodings are removed or normalized. Default: enabled",
        true,
        Some(http),
        http,
    );
    reg(
        registry,
        "url_reject_backslash",
        "url_reject_backslash [bool]",
        "This directive specifies whether URLs containing backslashes are rejected. When enabled, requests with literal \\ or percent-encoded backslashes in the path are rejected with 400. Default: enabled",
        true,
        Some(http),
        http,
    );
    reg(
        registry,
        "h1_enable_early_hints",
        "h1_enable_early_hints [bool]",
        "This directive specifies whether HTTP/1.1 early hints (103 Early Hints) support is enabled. Default: disabled",
        false,
        None,
        http,
    );
    register_http_server_h2_h3_directives(registry, http);
    reg(
        registry,
        "protocol_proxy",
        "protocol_proxy [bool]",
        "This directive specifies whether PROXY protocol v1/v2 parsing is enabled for incoming TCP connections. When enabled, Ferric reads the PROXY protocol header before processing the HTTP request. Read from the global `http` block or from a host block without a hostname. Default: disabled",
        false,
        None,
        http,
    );
    reg(
        registry,
        "trusted_proxy",
        "trusted_proxy <ip-or-cidr>...",
        "This directive specifies trusted reverse-proxy IPs or CIDR ranges allowed to supply forwarded client IP headers and X-Forwarded-Proto. List every proxy between the client and Ferric. Repeatable — each occurrence adds one entry.",
        false,
        None,
        DirectiveSubblock::custom("client_ip"),
    );
}

fn register_http_server_h2_h3_directives(
    registry: &mut DirectiveRegistry,
    http: DirectiveSubblock,
) {
    reg(
        registry,
        "h2_initial_window_size",
        "h2_initial_window_size <size>",
        "This directive specifies the HTTP/2 initial flow-control window size.",
        false,
        None,
        http,
    );
    reg(
        registry,
        "h2_max_frame_size",
        "h2_max_frame_size <size>",
        "This directive specifies the HTTP/2 maximum frame size.",
        false,
        None,
        http,
    );
    reg(
        registry,
        "h2_max_concurrent_streams",
        "h2_max_concurrent_streams <count>",
        "This directive specifies the HTTP/2 maximum concurrent streams.",
        false,
        None,
        http,
    );
    reg(
        registry,
        "h2_max_header_list_size",
        "h2_max_header_list_size <size>",
        "This directive specifies the HTTP/2 maximum header list size.",
        false,
        None,
        http,
    );
    reg(
        registry,
        "h2_enable_connect_protocol",
        "h2_enable_connect_protocol [bool]",
        "This directive specifies whether the HTTP/2 extended CONNECT protocol is enabled. Default: disabled",
        false,
        None,
        http,
    );
    reg(
        registry,
        "h3_qpack_max_table_capacity",
        "h3_qpack_max_table_capacity <size>",
        "This directive specifies the maximum QPACK table capacity for HTTP/3.",
        false,
        None,
        http,
    );
    reg(
        registry,
        "h3_qpack_blocked_streams",
        "h3_qpack_blocked_streams <count>",
        "This directive specifies the number of blocked streams for HTTP/3.",
        false,
        None,
        http,
    );
    reg(
        registry,
        "h3_max_field_section_size",
        "h3_max_field_section_size <size>",
        "This directive specifies the maximum field section size for HTTP/3.",
        false,
        None,
        http,
    );
    reg(
        registry,
        "h3_enable_connect_protocol",
        "h3_enable_connect_protocol [bool]",
        "This directive specifies whether the HTTP/3 extended CONNECT protocol is enabled. Default: disabled",
        false,
        None,
        http,
    );
    reg(
        registry,
        "h3_webtransport",
        "h3_webtransport [bool]",
        "This directive specifies whether WebTransport over HTTP/3 is enabled, which includes the extended CONNECT protocol. Default: disabled",
        false,
        None,
        http,
    );
}

fn register_http_server_trace_directives(registry: &mut DirectiveRegistry) {
    let trace = DirectiveSubblock::custom("trace");
    reg(
        registry,
        "trace",
        "trace { generate ...; trust_request ... }",
        "This directive configures W3C Trace Context generation and trust settings.",
        false,
        Some(trace),
        DirectiveSubblock::custom("http"),
    );
    reg(
        registry,
        "trace_sampling",
        "trace_sampling <trace_sampling_mode> { ... }",
        "This directive configures trace sampling behavior.",
        false,
        None,
        DirectiveSubblock::custom("http"),
    );
    reg(
        registry,
        "generate",
        "generate [bool]",
        "This directive specifies whether trace IDs are generated for requests that do not carry a W3C traceparent header. Default: enabled",
        false,
        None,
        trace,
    );
    reg(
        registry,
        "trust_request",
        "trust_request [bool]",
        "This directive specifies whether the incoming W3C traceparent header is trusted and propagated through the pipeline.",
        false,
        None,
        trace,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferric_core::config::validator::ConfigurationValidatorDiagnosticKind;
    use ferric_core::config::{
        ServerConfiguration, ServerConfigurationDirectiveEntry, ServerConfigurationPort,
        ServerConfigurationValue,
    };
    use rustc_hash::FxHashMap;
    use std::collections::BTreeMap;
    use std::sync::Arc;

    fn make_config_with_directives(
        directives: FxHashMap<String, Vec<ServerConfigurationDirectiveEntry>>,
        ports: BTreeMap<String, Vec<ServerConfigurationPort>>,
    ) -> Arc<ServerConfiguration> {
        Arc::new(ServerConfiguration {
            global_config: Arc::new(ServerConfigurationBlock {
                directives: Arc::new(directives),
                matchers: FxHashMap::default(),
                span: None,
            }),
            ports,
        })
    }

    fn make_host_block(
        hostname: Option<&str>,
        directives: FxHashMap<String, Vec<ServerConfigurationDirectiveEntry>>,
    ) -> (ServerConfigurationHostFilters, ServerConfigurationBlock) {
        let filters = ServerConfigurationHostFilters {
            host: hostname.map(std::string::ToString::to_string),
            ip: None,
        };
        let block = ServerConfigurationBlock {
            directives: Arc::new(directives),
            matchers: FxHashMap::default(),
            span: None,
        };
        (filters, block)
    }

    fn root(path: &str) -> FxHashMap<String, Vec<ServerConfigurationDirectiveEntry>> {
        std::iter::once((
            "root".to_owned(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![ServerConfigurationValue::String(path.to_owned(), None)],
                ..ServerConfigurationDirectiveEntry::default()
            }],
        ))
        .collect()
    }

    /// The values of `directive`, from the least to the most specific block.
    fn values_at(hosts: &[HostBlock], directive: &str, path: &str) -> Vec<String> {
        let resolver = crate::config::ThreeStageResolver::from_prepared_with_global(
            crate::config::prepare_host_config(hosts.to_vec()).unwrap(),
            Arc::default(),
            crate::client_auth::HostPolicies::default(),
        );
        let mut ctx = HttpContext::default();
        ctx.original_uri = Some(path.parse().unwrap());
        resolver
            .resolve(None, "example.test", path, &ctx)
            .unwrap()
            .configuration
            .get_entries_in_application_order(directive, false)
            .iter()
            .filter_map(|entry| entry.get_value()?.as_str().map(str::to_owned))
            .collect()
    }

    fn listeners_of(config: &str) -> Vec<PortListener> {
        port_listeners(
            Some(&ferric_core::registry::Registry::new()),
            &crate::config::testing::parse(config).ports["http"],
            Some(80),
            Some(443),
        )
    }

    // Requirement: the block that names the port comes last, whatever the order
    // of the blocks in the configuration.
    #[test]
    fn the_block_with_the_port_has_the_last_word() {
        let without_port =
            "example.test {\n root /default\n location /a {\n root /default-a\n }\n}\n";
        let with_port = "example.test:80 {\n root /port\n location /a {\n root /port-a\n }\n}\n";
        for (first, second) in [(without_port, with_port), (with_port, without_port)] {
            for reverse in [false, true] {
                let mut listeners = listeners_of(&format!("{first}{second}"));
                if reverse {
                    listeners.reverse();
                }
                let [listener] = <[_; 1]>::try_from(merge_listeners_by_port(listeners))
                    .unwrap_or_else(|listeners| panic!("{} listeners", listeners.len()));
                assert!(!listener.explicit);
                assert_eq!(
                    values_at(&listener.hosts, "root", "/"),
                    ["/default", "/port"]
                );
                assert_eq!(
                    values_at(&listener.hosts, "root", "/a"),
                    ["/default", "/port", "/default-a", "/port-a"]
                );
            }
        }
    }

    // Requirement: a hostname matches whatever its case, and two spellings of one
    // name are one host.
    #[cfg(unix)]
    #[test]
    fn hostnames_are_case_insensitive() {
        let configuration = crate::config::testing::parse(
            "Example.TEST:80 {\n root /upper\n}\nexample.test {\n root /lower\n}\n",
        );
        let hosts =
            hosts_of_all_ports(&NormalizedPorts::new(&configuration.ports["http"]).unwrap());
        assert_eq!(values_at(&hosts, "root", "/"), ["/lower", "/upper"]);
    }

    // Requirement: `ferric validate` tells when the access rules of a block have no effect because
    // another block for the same host and port replaces them.
    #[test]
    fn replaced_blocks_of_settings_are_reported() {
        let warnings = |config: &str| {
            let config = crate::config::testing::parse(config);
            BasicHttpModuleLoader::default()
                .validate_configuration(&config)
                .map_err(|error| error.to_string())
                .unwrap()
        };
        let deny = "forward_proxy {\ndeny_ips 127.0.0.0/8\n}";
        let open = "forward_proxy {\nallow_ports 80\n}";
        for (host, port, first, second, warned) in [
            ("*", "80", deny, open, true),
            (
                "*",
                "443",
                "tls false\nforward_proxy",
                "forward_proxy",
                true,
            ),
            ("example.com", "80", deny, open, true),
            ("EXAMPLE.com.", "80", "cors", "cors", true),
            ("*", "80", "abuse_protection", "abuse_protection", true),
            (
                "*",
                "80",
                "location /a {\ncors\n}",
                "location /a/ {\ncors\n}",
                true,
            ),
            ("*", "80", "handle_error {\ncors\n}", "cors", false),
            ("*", "80", "location /a {\ncors\n}", "cors", false),
            ("*", "80", deny, "forward_proxy false", false),
            ("*", "80", "forward_proxy false", open, false),
            ("*", "80", deny, "cors", false),
            ("*", "8080", deny, open, false),
        ] {
            let name = host.trim_end_matches('.').to_ascii_lowercase();
            let without_port = format!("{host} {{\n{first}\n}}\n");
            let with_port = format!("{name}:{port} {{\n{second}\n}}\n");
            // The block with the port replaces the other one, whichever comes first.
            for config in [
                format!("{without_port}{with_port}"),
                format!("{with_port}{without_port}"),
            ] {
                let warnings = warnings(&config);
                assert_eq!(
                    warnings.len(),
                    usize::from(warned),
                    "{config}: {warnings:?}"
                );
                for warning in warnings {
                    std::assert_matches!(
                        warning.kind,
                        ConfigurationValidatorDiagnosticKind::SecurityWarning
                    );
                    let line = warning.span.unwrap().line;
                    let before = config.find(&without_port).unwrap();
                    let start = config[..before].lines().count() + 1;
                    let block = start..start + without_port.lines().count();
                    assert!(block.contains(&line), "{line} in {config}");
                }
            }
        }

        let listed = warnings(&format!("* {{\n{deny}\n}}\n*:80 {{\n{open}\n}}\n"));
        assert!(
            listed[0].message.contains("such as `deny_ips`"),
            "{listed:?}"
        );
        assert!(listed[0].message.contains("at line 7"), "{listed:?}");
        assert_eq!(listed[0].scope.as_deref(), Some("http *"));
    }

    // Requirement: `ferric doctor` reminds of TLS for each public name that Ferric
    // serves only over HTTP.
    #[test]
    fn hosts_that_are_only_served_over_http_are_reported() {
        for (config, reported) in [
            ("example.com:80 {\n}", &["http example.com"][..]),
            (
                "example.com:8080 {\nlocation /a {\nroot /a\n}\n}",
                &["http example.com"],
            ),
            (
                "example.com:80 {\n}\nexample.com:8080 {\n}",
                &["http example.com"],
            ),
            (
                "{\ndefault_https_port false\n}\nexample.com {\n}",
                &["http example.com"],
            ),
            ("example.com {\n}", &[]),
            ("example.com {\n}\nexample.com:80 {\n}", &[]),
            ("example.com {\ntls false\n}", &[]),
            (
                "*.example.com:443 {\ntls \"/c.pem\" \"/k.pem\"\n}\na.example.com:80 {\n}",
                &[],
            ),
            ("app.localhost:80 {\n}\n127.0.0.1:80 {\n}\n*:80 {\n}", &[]),
        ] {
            let warnings = BasicHttpModuleLoader::default()
                .validate_configuration(&crate::config::testing::parse(config))
                .map_err(|error| error.to_string())
                .unwrap();
            let scopes: Vec<_> = warnings.iter().filter_map(|w| w.scope.as_deref()).collect();
            assert_eq!(scopes, reported, "{config}: {warnings:?}");
            assert_eq!(warnings.len(), reported.len(), "{config}: {warnings:?}");
        }
    }

    // Requirement: on a socket, the blocks of all ports of a host apply together.
    #[cfg(unix)]
    #[test]
    fn blocks_that_a_socket_replaces_are_reported() {
        let hosts = "*:81 {\ncors\n}\n*:82 {\ncors\n}\n";
        for (global, count) in [("", 0), ("{\nunix \"/nonexistent/a.sock\"\n}\n", 1)] {
            let config = crate::config::testing::parse(&format!("{global}{hosts}"));
            let warnings = BasicHttpModuleLoader::default()
                .validate_configuration(&config)
                .map_err(|error| error.to_string())
                .unwrap();
            assert_eq!(warnings.len(), count, "{global}{warnings:?}");
        }
    }

    // Requirement: a hostname with a `*` that is not the whole first label is
    // refused, on validation and on load, as it would match other names than
    // it says.
    #[test]
    fn unsupported_wildcard_hosts_are_refused() {
        let build = |config: &ServerConfiguration| {
            let registry = Arc::new(ferric_core::registry::RegistryBuilder::new().build());
            BasicHttpModuleLoader::default()
                .build_listeners(&registry, config)
                .map(drop)
                .map_err(|error| error.to_string())
        };
        for host in ["x.*.example.test", "*.*.example.test", "*.*", "example.*"] {
            for port in ["", ":8080"] {
                // A file with such a name can't be read, but a configuration in JSON can have it.
                let mut config = crate::config::testing::parse(&format!(
                    "example.test{port} {{\n root /a\n}}\n"
                ));
                for port_config in config.ports.get_mut("http").unwrap() {
                    for (filters, _) in &mut port_config.hosts {
                        filters.host = Some(host.to_string());
                    }
                }
                let error = BasicHttpModuleLoader::default()
                    .validate_configuration(&config)
                    .err()
                    .unwrap_or_else(|| panic!("{host}{port} is accepted"));
                assert!(error.to_string().contains(&format!("`{host}`")), "{error}");
                assert!(error.span.is_some(), "{host}");
                let error = build(&config).unwrap_err();
                assert!(error.contains(&format!("`{host}`")), "{error}");
            }
        }
        for host in [
            "*",
            "*.example.test",
            "*.EXAMPLE.test.",
            "*.a.b.example.test",
            "example.test",
            "localhost",
            "127.0.0.1",
            "[2001:db8::1]",
        ] {
            let config = crate::config::testing::parse(&format!("{host}:8080 {{\n root /a\n}}\n"));
            let result = BasicHttpModuleLoader::default().validate_configuration(&config);
            assert!(
                result.is_ok(),
                "{host}: {:?}",
                result.err().map(|e| e.to_string())
            );
        }
    }

    // Requirement: on a socket, which has no port, every block of a host
    // applies, those without a port first.
    #[cfg(unix)]
    #[test]
    fn sockets_layer_the_blocks_of_all_ports() {
        let mut ports = crate::config::testing::parse(
            "example.test:8443 {\n root /8443\n}\nexample.test:80 {\n root /80\n}\n\
             example.test {\n root /default\n}\n",
        )
        .ports["http"]
            .clone();
        for _ in 0..ports.len() {
            ports.rotate_left(1);
            assert_eq!(
                values_at(&hosts_of_all_ports(&ports), "root", "/"),
                ["/default", "/80", "/8443"]
            );
        }
    }

    /// Prepares `hosts` for routing and returns the status directives that
    /// apply to `path`, sorted.
    fn statuses_at(hosts: Vec<HostBlock>, path: &str) -> Vec<i64> {
        let resolver = crate::config::ThreeStageResolver::from_prepared_with_global(
            crate::config::prepare_host_config(hosts).unwrap(),
            Arc::default(),
            crate::client_auth::HostPolicies::default(),
        );
        let mut ctx = HttpContext::default();
        ctx.original_uri = Some(path.parse().unwrap());
        let resolution = resolver.resolve(None, "example.test", path, &ctx).unwrap();
        let mut statuses: Vec<_> = resolution
            .configuration
            .get_entries("status", true)
            .iter()
            .filter_map(|entry| entry.get_value()?.as_number())
            .collect();
        statuses.sort_unstable();
        statuses
    }

    // Requirement: two blocks for one host on one port both apply in full. Each
    // block uses its own matcher, even if both have the same name.
    #[test]
    fn blocks_of_one_host_on_one_port_all_apply() {
        let config = crate::config::testing::parse(
            r#"
example.test {
    match area {
        request.uri.path ~ "^/first"
    }
    status 410
    location /a {
        status 401
    }
    if area {
        status 403
    }
}

example.test:80 {
    match area {
        request.uri.path ~ "^/second"
    }
    match only_here {
        request.uri.path ~ "^/third"
    }
    status 411
    location /b {
        status 402
    }
    if area {
        status 405
    }
    if only_here {
        status 406
    }
}
"#,
        );
        let listeners = config.ports["http"]
            .iter()
            .map(|port| PortListener {
                port: port.port.unwrap_or(80),
                explicit: port.port.is_some(),
                hosts: port.hosts.clone(),
            })
            .collect();
        let [listener] = <[_; 1]>::try_from(merge_listeners_by_port(listeners))
            .unwrap_or_else(|listeners| panic!("{} listeners", listeners.len()));

        for (path, status) in [
            ("/a", 401),
            ("/b", 402),
            ("/first", 403),
            ("/second", 405),
            ("/third", 406),
        ] {
            assert_eq!(
                statuses_at(listener.hosts.clone(), path),
                [status, 410, 411],
                "{path}"
            );
        }
    }

    // Requirement: hosts that name a default port and hosts that name none can
    // share that port, and each host keeps its own settings.
    #[test]
    fn explicit_hosts_are_those_without_a_default_port_block() {
        let config = crate::config::testing::parse(
            "both.test {\n}\nboth.test:80 {\n}\n\
             tls.test {\n}\ntls.test:80 {\n tls\n}\n\
             implicit.test {\n}\nexplicit.test:80 {\n}\nother.test:8080 {\n}\n",
        );
        let listeners = port_listeners(
            Some(&ferric_core::registry::Registry::new()),
            &config.ports["http"],
            Some(80),
            Some(443),
        );
        let explicit = |port| {
            let mut names: Vec<_> = explicit_hosts(&listeners, port)
                .into_iter()
                .filter_map(|filters| filters.host)
                .collect();
            names.sort_unstable();
            names
        };
        assert_eq!(explicit(80), ["explicit.test", "tls.test"]);
        assert_eq!(explicit(8080), ["other.test"]);

        let mut ports: Vec<_> = merge_listeners_by_port(listeners)
            .iter()
            .map(|listener| (listener.port, listener.explicit))
            .collect();
        ports.sort_unstable();
        assert_eq!(ports, [(80, false), (8080, true)]);
    }

    // Requirement: `tls false` never makes the HTTPS port serve clear text.
    #[test]
    fn tls_false_opens_no_https_port() {
        let cert = "tls \"/c.pem\" \"/k.pem\"";
        for (config, expected) in [
            ("a.test {\n tls false\n}", "80: a.test"),
            (
                "{\n tls false\n}\na.test {\n tls false\n}\nb.test {\n}",
                "80: a.test b.test",
            ),
            (
                &format!("a.test {{\n tls false\n}}\nb.test {{\n {cert}\n}}"),
                "80: a.test b.test | 443: a.test b.test",
            ),
            // A block that names the port asks for it.
            (
                "a.test {\n tls false\n}\nb.test:443 {\n}",
                "80: a.test | 443: b.test(named)",
            ),
            (
                &format!("a.test {{\n tls false\n}}\na.test:443 {{\n {cert}\n}}"),
                "80: a.test | 443: a.test(named) a.test(named)",
            ),
        ] {
            let config = crate::config::testing::parse(config);
            let mut listeners: Vec<_> = merged_listeners(
                Some(&ferric_core::registry::Registry::new()),
                &config.ports["http"],
                &config.global_config,
                Some(80),
                Some(443),
            )
            .iter()
            .map(|listener| {
                let mut hosts: Vec<_> = listener
                    .hosts
                    .iter()
                    .map(|(filters, _)| {
                        let named = listener.explicit_hosts.contains(filters);
                        let suffix = if named { "(named)" } else { "" };
                        format!("{}{suffix}", filters.host.as_deref().unwrap_or("*"))
                    })
                    .collect();
                hosts.sort_unstable();
                (listener.port.number(), hosts.join(" "))
            })
            .collect();
            listeners.sort_unstable();
            let listeners: Vec<_> = listeners
                .iter()
                .map(|(port, hosts)| format!("{port}: {hosts}"))
                .collect();
            assert_eq!(listeners.join(" | "), expected);
        }
    }

    #[test]
    fn only_hosts_with_tls_join_the_default_https_listener() {
        let tls = std::iter::once((
            "tls".to_owned(),
            vec![ServerConfigurationDirectiveEntry::default()],
        ))
        .collect();
        let mut listeners = Vec::new();
        // The registry has no TLS provider, so none is selected automatically.
        expand_default_ports(
            Some(&ferric_core::registry::Registry::new()),
            &[
                make_host_block(Some("localhost"), tls),
                make_host_block(Some("plain.test"), FxHashMap::default()),
            ],
            Some(8080),
            Some(8443),
            &mut listeners,
        );

        let hosts_by_port: Vec<_> = listeners
            .iter()
            .map(|listener| {
                let hosts: Vec<_> = listener
                    .hosts
                    .iter()
                    .map(|(filters, _)| filters.host.as_deref())
                    .collect();
                (listener.port, hosts)
            })
            .collect();
        assert_eq!(
            hosts_by_port,
            [
                (8080, vec![Some("localhost"), Some("plain.test")]),
                (8443, vec![Some("localhost")]),
            ]
        );
    }

    #[test]
    fn test_resolve_default_http_port_number() {
        let mut directives = FxHashMap::default();
        directives.insert(
            "default_http_port".to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![ServerConfigurationValue::Number(8080, None)],
                children: None,
                span: None,
            }],
        );
        let config = make_config_with_directives(directives, BTreeMap::new());
        assert_eq!(resolve_default_http_port(&config), Some(8080));
    }

    #[test]
    fn test_resolve_default_http_port_false() {
        let mut directives = FxHashMap::default();
        directives.insert(
            "default_http_port".to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![ServerConfigurationValue::Boolean(false, None)],
                children: None,
                span: None,
            }],
        );
        let config = make_config_with_directives(directives, BTreeMap::new());
        assert_eq!(resolve_default_http_port(&config), None);
    }

    #[test]
    fn test_resolve_default_http_port_true() {
        let mut directives = FxHashMap::default();
        directives.insert(
            "default_http_port".to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![ServerConfigurationValue::Boolean(true, None)],
                children: None,
                span: None,
            }],
        );
        let config = make_config_with_directives(directives, BTreeMap::new());
        assert_eq!(resolve_default_http_port(&config), Some(DEFAULT_HTTP_PORT));
    }

    #[test]
    fn test_resolve_default_http_port_missing() {
        let config = make_config_with_directives(FxHashMap::default(), BTreeMap::new());
        assert_eq!(resolve_default_http_port(&config), Some(DEFAULT_HTTP_PORT));
    }

    #[test]
    fn test_resolve_default_https_port_number() {
        let mut directives = FxHashMap::default();
        directives.insert(
            "default_https_port".to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![ServerConfigurationValue::Number(8443, None)],
                children: None,
                span: None,
            }],
        );
        let config = make_config_with_directives(directives, BTreeMap::new());
        assert_eq!(resolve_default_https_port(&config), Some(8443));
    }

    #[test]
    fn test_resolve_default_https_port_false() {
        let mut directives = FxHashMap::default();
        directives.insert(
            "default_https_port".to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![ServerConfigurationValue::Boolean(false, None)],
                children: None,
                span: None,
            }],
        );
        let config = make_config_with_directives(directives, BTreeMap::new());
        assert_eq!(resolve_default_https_port(&config), None);
    }

    fn nested(
        directive: &str,
        children: FxHashMap<String, Vec<ServerConfigurationDirectiveEntry>>,
    ) -> FxHashMap<String, Vec<ServerConfigurationDirectiveEntry>> {
        let (_, block) = make_host_block(None, children);
        std::iter::once((
            directive.to_owned(),
            vec![ServerConfigurationDirectiveEntry {
                children: Some(block),
                ..ServerConfigurationDirectiveEntry::default()
            }],
        ))
        .collect()
    }

    #[test]
    fn host_blocks_register_before_nested_blocks_breadth_first() {
        let mut first_host = nested("location", nested("if", root("/a")));
        first_host.extend(nested("handle_error", root("/b")));
        let mut ports = BTreeMap::new();
        ports.insert(
            "http".to_string(),
            vec![ServerConfigurationPort {
                port: Some(8080),
                hosts: vec![
                    make_host_block(Some("a.test"), first_host),
                    make_host_block(Some("b.test"), nested("if_not", root("/c"))),
                ],
            }],
        );
        let config = make_config_with_directives(FxHashMap::default(), ports);
        let mut registry = BTreeMap::new();

        BasicHttpModuleLoader::default()
            .register_per_protocol_configuration_blocks(&config, &mut registry);

        let names: Vec<_> = registry["http"]
            .iter()
            .map(|(name, _)| name.as_str())
            .collect();
        assert_eq!(
            names,
            [
                "port 8080 host a.test",
                "port 8080 host b.test",
                "port 8080 host a.test location",
                "port 8080 host a.test handle_error",
                "port 8080 host b.test if_not",
                "port 8080 host a.test location if",
            ]
        );
    }

    // Requirement: every host that a listener serves is validated.
    #[test]
    fn hosts_without_a_port_register_when_something_serves_them() {
        let off = || ServerConfigurationValue::Boolean(false, None);
        let socket = || ServerConfigurationValue::String("/run/a.sock".to_owned(), None);
        for (settings, expected) in [
            (
                vec![("default_http_port", off())],
                Some("port 443 host a.test"),
            ),
            (
                vec![("default_https_port", off())],
                Some("port 80 host a.test"),
            ),
            (
                vec![
                    ("default_http_port", off()),
                    ("default_https_port", off()),
                    ("unix", socket()),
                ],
                cfg!(unix).then_some("unix host a.test"),
            ),
        ] {
            let directives = settings.into_iter().map(|(name, value)| {
                let entry = ServerConfigurationDirectiveEntry {
                    args: vec![value],
                    ..Default::default()
                };
                (name.to_owned(), vec![entry])
            });
            let port = ServerConfigurationPort {
                port: None,
                hosts: vec![make_host_block(Some("a.test"), FxHashMap::default())],
            };
            let ports = BTreeMap::from([("http".to_owned(), vec![port])]);
            let config = make_config_with_directives(directives.collect(), ports);
            let mut registry = BTreeMap::new();
            BasicHttpModuleLoader::default()
                .register_per_protocol_configuration_blocks(&config, &mut registry);
            let names: Vec<_> = registry["http"]
                .iter()
                .map(|(name, _)| name.as_str())
                .collect();
            assert_eq!(names, Vec::from_iter(expected));
        }
    }

    #[test]
    fn test_register_blocks_with_disabled_defaults() {
        // Test that host blocks without explicit ports are skipped when both defaults are false
        let mut directives = FxHashMap::default();
        directives.insert(
            "default_http_port".to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![ServerConfigurationValue::Boolean(false, None)],
                children: None,
                span: None,
            }],
        );
        directives.insert(
            "default_https_port".to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![ServerConfigurationValue::Boolean(false, None)],
                children: None,
                span: None,
            }],
        );

        let mut ports = BTreeMap::new();
        let host = make_host_block(Some("example.com"), FxHashMap::default());
        ports.insert(
            "http".to_string(),
            vec![ServerConfigurationPort {
                port: None,
                hosts: vec![host],
            }],
        );

        let config = make_config_with_directives(directives, ports);
        let mut loader = BasicHttpModuleLoader::default();
        let mut registry = BTreeMap::new();

        loader.register_per_protocol_configuration_blocks(&config, &mut registry);

        // Should be empty because both defaults are disabled and no explicit port
        assert_eq!(registry.get("http").map(Vec::len), Some(0));
    }

    #[test]
    fn test_register_blocks_with_explicit_port_and_disabled_defaults() {
        // Test that explicit ports still work when defaults are disabled
        let mut directives = FxHashMap::default();
        directives.insert(
            "default_http_port".to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![ServerConfigurationValue::Boolean(false, None)],
                children: None,
                span: None,
            }],
        );
        directives.insert(
            "default_https_port".to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![ServerConfigurationValue::Boolean(false, None)],
                children: None,
                span: None,
            }],
        );

        let mut ports = BTreeMap::new();
        let host = make_host_block(Some("example.com"), FxHashMap::default());
        ports.insert(
            "http".to_string(),
            vec![ServerConfigurationPort {
                port: Some(9090),
                hosts: vec![host],
            }],
        );

        let config = make_config_with_directives(directives, ports);
        let mut loader = BasicHttpModuleLoader::default();
        let mut registry = BTreeMap::new();

        loader.register_per_protocol_configuration_blocks(&config, &mut registry);

        // Should have one block for the explicit port
        let blocks = registry.get("http").expect("http key should exist");
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].0, "port 9090 host example.com");
    }

    #[test]
    fn test_register_blocks_with_http_enabled_https_disabled() {
        // Test that only HTTP listener is created when HTTPS is disabled
        let mut directives = FxHashMap::default();
        directives.insert(
            "default_https_port".to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![ServerConfigurationValue::Boolean(false, None)],
                children: None,
                span: None,
            }],
        );

        let mut ports = BTreeMap::new();
        let host = make_host_block(Some("example.com"), FxHashMap::default());
        ports.insert(
            "http".to_string(),
            vec![ServerConfigurationPort {
                port: None,
                hosts: vec![host],
            }],
        );

        let config = make_config_with_directives(directives, ports);
        let mut loader = BasicHttpModuleLoader::default();
        let mut registry = BTreeMap::new();

        loader.register_per_protocol_configuration_blocks(&config, &mut registry);

        // Should have one block for HTTP on default port 80
        let blocks = registry.get("http").expect("http key should exist");
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].0, "port 80 host example.com");
    }
}
