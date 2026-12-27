//! Host blocks that Ferron merges must agree on `client_auth`.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;

use ferron_core::config::validator::ConfigurationValidationError;
use ferron_core::config::{ServerConfigurationHostFilters, ServerConfigurationPort};

use super::tls_resolve::ip_key;
use super::{client_auth_of, format_location};
use crate::client_auth::{ClientAuthPolicy, PolicyReader};

/// Which blocks of one host Ferron merges.
#[derive(Clone, Copy)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum BlockMerging {
    /// A block without a port applies on both default ports, together with the
    /// blocks for these ports. Other ports are separate.
    ByPort {
        default_http: Option<u16>,
        default_https: Option<u16>,
    },
    /// Unix sockets serve the blocks of all ports.
    #[cfg(unix)]
    AllPorts,
}

/// The client authentication that a `tls` directive states.
struct Statement {
    policy: Arc<ClientAuthPolicy>,
    /// The block with the directive.
    block: String,
    span: Option<ferron_core::config::ServerConfigurationSpan>,
}

/// The IP address and the hostname of a host block.
type Host = (Option<IpAddr>, Option<String>);

/// The port of a block, and what its `tls` directives state.
type BlockStatements = (Option<u16>, Vec<Statement>);

/// Checks that the `tls` directives of the blocks that are merged for a host
/// state the same client authentication. Only one of them can apply, and with
/// the wrong one, the content of the other block would need no certificate.
///
/// `port_configs` have normalized hostnames.
///
/// # Errors
///
/// Returns an error that names both blocks.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn check_merged_client_auth(
    port_configs: &[ServerConfigurationPort],
    merging: BlockMerging,
) -> Result<(), ConfigurationValidationError> {
    let mut policy_reader = PolicyReader::default();
    let mut hosts: BTreeMap<Host, Vec<BlockStatements>> = BTreeMap::new();
    for port_config in port_configs {
        for (filters, block) in &port_config.hosts {
            let statements = block
                .directives
                .get("tls")
                .into_iter()
                .flatten()
                .map(|entry| Statement {
                    policy: client_auth_of(entry, Some(filters), &mut policy_reader),
                    block: format!(
                        "`{}` ({})",
                        block_name(filters, port_config.port),
                        format_location(None, entry.span.as_ref()).trim_end()
                    ),
                    span: entry.span.clone(),
                })
                .collect();
            hosts
                .entry((filters.ip.map(ip_key), filters.host.clone()))
                .or_default()
                .push((port_config.port, statements));
        }
    }

    for blocks in hosts.into_values() {
        let has_block_without_port = blocks.iter().any(|(port, _)| port.is_none());
        // By the port, or `None` for the blocks that a block without a port is
        // merged with.
        let mut merged: BTreeMap<Option<u16>, Statement> = BTreeMap::new();
        for (port, statements) in blocks {
            let group = match merging {
                #[cfg(unix)]
                BlockMerging::AllPorts => None,
                BlockMerging::ByPort {
                    default_http,
                    default_https,
                } => port.filter(|_| {
                    !has_block_without_port || (port != default_http && port != default_https)
                }),
            };
            for statement in statements {
                let Some(first) = merged.get(&group) else {
                    merged.insert(group, statement);
                    continue;
                };
                if first.policy != statement.policy {
                    return Err(conflict(first, &statement));
                }
            }
        }
    }
    Ok(())
}

fn conflict(first: &Statement, second: &Statement) -> ConfigurationValidationError {
    ConfigurationValidationError::from(format!(
        "Invalid `client_auth` - Ferron merges the host blocks {} and {}, but the first asks for \
         {} and the second for {}. Use the same `client_auth` settings in all `tls` directives of \
         the host, or give the content its own hostname",
        first.block, second.block, first.policy, second.policy
    ))
    .with_span(second.span.clone())
}

/// The block as an operator would write it.
fn block_name(filters: &ServerConfigurationHostFilters, port: Option<u16>) -> String {
    let mut name = match (&filters.host, filters.ip) {
        (Some(host), _) => host.clone(),
        (None, Some(IpAddr::V6(ip))) => format!("[{ip}]"),
        (None, Some(IpAddr::V4(ip))) => ip.to_string(),
        (None, None) => "*".to_owned(),
    };
    if let Some(port) = port {
        name = format!("{name}:{port}");
    }
    if let (Some(_), Some(ip)) = (&filters.host, filters.ip) {
        name = format!("{name} on {ip}");
    }
    name
}
