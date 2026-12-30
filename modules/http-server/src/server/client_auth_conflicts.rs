//! Host blocks that Ferric merges must agree on `client_auth`.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;

use ferric_core::config::validator::{ConfigurationValidationError, entry_span};
use ferric_core::config::{
    ServerConfigurationBlock, ServerConfigurationHostFilters, ServerConfigurationSpan,
};

use super::tls_resolve::ip_key;
use super::{client_auth_of, format_location};
use crate::client_auth::{ClientAuthPolicy, PolicyReader};
use crate::config::NormalizedPorts;

/// Which blocks of one host Ferric merges.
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

pub(super) struct ClientAuthStatement {
    pub(super) policy: Arc<ClientAuthPolicy>,
    /// The block with the directive.
    pub(super) block: String,
    pub(super) span: Option<ServerConfigurationSpan>,
}

/// What each `tls` directive of a host block states.
fn statements<'a>(
    filters: &'a ServerConfigurationHostFilters,
    port: Option<u16>,
    block: &'a ServerConfigurationBlock,
    policy_reader: &'a mut PolicyReader,
) -> impl Iterator<Item = Result<ClientAuthStatement, ConfigurationValidationError>> + 'a {
    let entries = block.directives.get("tls").into_iter().flatten();
    entries.map(move |entry| {
        Ok(ClientAuthStatement {
            policy: client_auth_of(entry, Some(filters), policy_reader)?,
            block: located_block(&block_name(filters, port), entry.span.as_ref()),
            span: entry.span.clone(),
        })
    })
}

pub(super) fn located_block(name: &str, span: Option<&ServerConfigurationSpan>) -> String {
    format!("`{name}` ({})", format_location(None, span).trim_end())
}

type Host<'a> = (Option<IpAddr>, Option<&'a str>);

struct BlockStatements {
    port: Option<u16>,
    statements: Vec<ClientAuthStatement>,
}

/// The client authentication that the `tls` directives of one block state, or `None` without
/// such a directive.
///
/// # Errors
///
/// Returns an error if one of them is invalid, or if two of them state different ones.
pub(super) fn statement_of_block(
    filters: &ServerConfigurationHostFilters,
    port: Option<u16>,
    block: &ServerConfigurationBlock,
    policy_reader: &mut PolicyReader,
) -> Result<Option<ClientAuthStatement>, ConfigurationValidationError> {
    statements(filters, port, block, policy_reader).try_fold(
        None,
        |stated: Option<ClientAuthStatement>, statement| {
            let statement = statement?;
            match stated {
                Some(first) if first.policy != statement.policy => {
                    Err(conflict(&first, &statement))
                }
                Some(_) | None => Ok(Some(statement)),
            }
        },
    )
}

/// Checks that the `tls` directives of the blocks that are merged for a host
/// state the same client authentication. Only one of them can apply, and with
/// the wrong one, the content of the other block would need no certificate.
///
/// # Errors
///
/// Returns an error that names both blocks, or both directives of the global
/// block.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn check_merged_client_auth(
    port_configs: &NormalizedPorts,
    global_config: &ServerConfigurationBlock,
    merging: BlockMerging,
) -> Result<(), ConfigurationValidationError> {
    let mut policy_reader = PolicyReader::default();
    check_global_directives(global_config, &mut policy_reader)?;
    let mut hosts: BTreeMap<Host<'_>, Vec<BlockStatements>> = BTreeMap::new();
    for port_config in port_configs.iter() {
        for (filters, block) in &port_config.hosts {
            let statements = statements(filters, port_config.port, block, &mut policy_reader)
                .collect::<Result<_, _>>()?;
            hosts
                .entry((filters.ip.map(ip_key), filters.host.as_deref()))
                .or_default()
                .push(BlockStatements {
                    port: port_config.port,
                    statements,
                });
        }
    }

    for blocks in hosts.into_values() {
        let has_block_without_port = blocks.iter().any(|block| block.port.is_none());
        // By the port, or `None` for the blocks that a block without a port is
        // merged with.
        let mut merged: BTreeMap<Option<u16>, ClientAuthStatement> = BTreeMap::new();
        for BlockStatements { port, statements } in blocks {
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

/// Only the last `tls` directive of the global block applies.
fn check_global_directives(
    global_config: &ServerConfigurationBlock,
    policy_reader: &mut PolicyReader,
) -> Result<(), ConfigurationValidationError> {
    let mut entries = global_config.directives.get("tls").into_iter().flatten();
    let Some(first) = entries.next() else {
        return Ok(());
    };
    let first_policy = client_auth_of(first, None, policy_reader)?;
    for entry in entries {
        let policy = client_auth_of(entry, None, policy_reader)?;
        if policy != first_policy {
            return Err(ConfigurationValidationError::from(format!(
                "Invalid `client_auth` - only the last `tls` directive of the global block \
                 applies, but {} asks for {first_policy} and {} for {policy}. Keep one of them",
                located_block("tls", first.span.as_ref()),
                located_block("tls", entry.span.as_ref()),
            ))
            .with_span(entry_span(entry)));
        }
    }
    Ok(())
}

fn conflict(
    first: &ClientAuthStatement,
    second: &ClientAuthStatement,
) -> ConfigurationValidationError {
    ConfigurationValidationError::from(format!(
        "Invalid `client_auth` - Ferric merges the host blocks {} and {}, but the first asks for \
         {} and the second for {}. Use the same `client_auth` settings in all `tls` directives of \
         the host, or give the content its own hostname",
        first.block, second.block, first.policy, second.policy
    ))
    .with_span(second.span.clone())
}

/// The block as an operator would write it.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn block_name(filters: &ServerConfigurationHostFilters, port: Option<u16>) -> String {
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
