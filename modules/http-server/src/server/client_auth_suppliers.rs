//! Host blocks that can give a host its TLS must agree on `client_auth`.
//!
//! A host without a `tls` directive has the client authentication of another
//! block: `*`, a wildcard name, an IP address, the block for the other default
//! port or the global block. Which one applies can depend on the address and the
//! port of a connection. If one asks for a certificate and another one applies
//! somewhere, the content of the host is open there, although a block that
//! covers it says otherwise. Such a configuration is refused.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;

use ferron_core::config::validator::ConfigurationValidationError;
use ferron_core::config::{
    ServerConfigurationBlock, ServerConfigurationHostFilters, ServerConfigurationPort,
    ServerConfigurationSpan,
};

use super::client_auth_conflicts::{Statement, block_name, located_block, statements};
use super::tls_resolve::{RadixTree, ip_key};
use super::{
    HostBlock, Listener, TcpPort, applied_tls, client_auth_of, host_policies, merge_host_blocks,
};
use crate::client_auth::{ClientAuthPolicy, HttpsPolicies, PolicyReader};

/// A host block and what its last `tls` directive states.
struct Block<'a> {
    filters: &'a ServerConfigurationHostFilters,
    port: Option<u16>,
    span: Option<&'a ServerConfigurationSpan>,
    statement: Option<Statement>,
}

impl Block<'_> {
    fn name(&self) -> String {
        located_block(&block_name(self.filters, self.port), self.span)
    }

    /// Whether the directives of `other` count as those of this block. Ferron
    /// does not tell loopback addresses apart, but an operator does.
    fn is_same_host(&self, other: &Self) -> bool {
        let ip = |block: &Self| block.filters.ip.map(|ip| ip.to_canonical());
        self.filters.host == other.filters.host
            && (ip(self) == ip(other) || (other.filters.host.is_some() && ip(other).is_none()))
    }

    /// Whether `other` has another loopback address and otherwise the same host.
    fn is_loopback_alias(&self, other: &Self) -> bool {
        self.filters.host == other.filters.host
            && self.filters.ip.map(ip_key) == other.filters.ip.map(ip_key)
            && !self.is_same_host(other)
    }
}

/// Host blocks as routing finds them. Blocks that it cannot tell apart are in
/// one group.
type Blocks<'a, 'b> = RadixTree<Vec<&'b Block<'a>>>;

/// A listener as it will be built from the configuration.
#[derive(Clone, Copy)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct CheckedListener<'a> {
    pub(crate) listener: Listener,
    pub(crate) hosts: &'a [HostBlock],
    pub(crate) explicit_hosts: &'a [ServerConfigurationHostFilters],
    pub(crate) https_policies: &'a Arc<HttpsPolicies>,
}

/// The blocks of a configuration, for the check of each listener.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct SupplierCheck<'a> {
    blocks: Vec<Block<'a>>,
    global_config: &'a ServerConfigurationBlock,
    global: Option<Statement>,
    default_https: Option<u16>,
    policy_reader: PolicyReader,
}

/// A policy that a host has on some of its addresses.
struct Effective<'a> {
    policy: Arc<ClientAuthPolicy>,
    /// The `tls` directive that it comes from, if there is one.
    source: Option<&'a Statement>,
}

impl<'a> SupplierCheck<'a> {
    /// `port_configs` have normalized hostnames. `None` if there is nothing to
    /// check, as no block asks for a client certificate.
    pub(crate) fn new(
        port_configs: &'a [ServerConfigurationPort],
        global_config: &'a ServerConfigurationBlock,
        default_https: Option<u16>,
    ) -> Option<Self> {
        let mut policy_reader = PolicyReader::default();
        let mut blocks = Vec::new();
        for port_config in port_configs {
            for (filters, block) in &port_config.hosts {
                blocks.push(Block {
                    filters,
                    port: port_config.port,
                    span: block.span.as_ref(),
                    // All directives of the block state the same.
                    statement: statements(filters, port_config.port, block, &mut policy_reader)
                        .last(),
                });
            }
        }
        let global = global_config
            .directives
            .get("tls")
            .and_then(|entries| entries.last())
            .map(|entry| Statement {
                policy: client_auth_of(entry, None, &mut policy_reader),
                block: located_block("tls", entry.span.as_ref()) + " of the global block",
                span: entry.span.clone(),
            });
        let has_client_auth = blocks
            .iter()
            .filter_map(|block| block.statement.as_ref())
            .chain(&global)
            .any(|statement| statement.policy.is_enabled());
        has_client_auth.then_some(Self {
            blocks,
            global_config,
            global,
            default_https,
            policy_reader,
        })
    }

    /// # Errors
    ///
    /// Returns an error that names the host and the blocks that disagree.
    pub(crate) fn check(
        &mut self,
        checked: &CheckedListener<'_>,
    ) -> Result<(), ConfigurationValidationError> {
        let CheckedListener {
            listener,
            hosts,
            explicit_hosts,
            https_policies,
        } = *checked;
        let hosts = merge_host_blocks(hosts);
        // The policies that the listener will enforce, by the code that it uses.
        let applied = applied_tls(
            None,
            &hosts,
            self.global_config,
            listener,
            explicit_hosts,
            &mut self.policy_reader,
        );
        let policies = host_policies(
            &hosts,
            &applied,
            listener,
            explicit_hosts,
            https_policies,
            &mut self.policy_reader,
        );
        // A handshake needs a `tls` directive that covers the address.
        let is_reachable = |ip: Option<IpAddr>| {
            applied.is_empty()
                || applied.iter().any(|applied| {
                    applied
                        .filters
                        .ip
                        .is_none_or(|other| Some(ip_key(other)) == ip)
                })
        };

        let on_listener = self.blocks_on(|port| match listener {
            Listener::Tcp(TcpPort::Default { port: own, .. }) => {
                port.is_none_or(|port| port == own)
            }
            Listener::Tcp(TcpPort::Explicit { port: own }) => port == Some(own),
            #[cfg(unix)]
            Listener::Unix => true,
        });
        let on_https = self.blocks_on(|port| port.is_none() || port == self.default_https);
        let addresses = Self::addresses(listener, [&on_listener, &on_https]);

        let mut supplied_hosts = Vec::new();
        for block in &self.blocks {
            let is_default_host = block.filters.host.is_none() && block.filters.ip.is_none();
            if is_default_host || !contains(&on_listener, block) {
                continue;
            }
            let https = match listener.for_host(block.filters, explicit_hosts) {
                Listener::Tcp(TcpPort::Explicit { .. }) => None,
                Listener::Tcp(TcpPort::Default { .. }) => Some(&on_https),
                #[cfg(unix)]
                Listener::Unix => Some(&on_https),
            };
            let host = block.filters.host.as_deref();
            let mut suppliers = Vec::new();
            let mut effective = Vec::new();
            for &ip in &addresses {
                let is_other_block = block.filters.ip.map_or_else(
                    || ip.is_some() && has_block_for(&on_listener, ip, block),
                    |own| Some(ip_key(own)) != ip,
                );
                if is_other_block || !is_reachable(ip) {
                    continue;
                }
                let found = self.suppliers(block, ip, https, &on_listener)?;
                let policy = policies.lookup(ip, host).unwrap_or_default();
                let source = found
                    .iter()
                    .copied()
                    .rfind(|statement| statement.policy == policy);
                effective.push(Effective { policy, source });
                suppliers.extend(found);
            }
            supplied_hosts.push((block, suppliers, effective));
        }
        // Only now, as `suppliers` explains differences between loopback
        // addresses better.
        for (block, suppliers, effective) in supplied_hosts {
            check_agreement(block, &suppliers, &effective)?;
        }
        Ok(())
    }

    /// The blocks with a port that `is_included` accepts.
    fn blocks_on(&self, is_included: impl Fn(Option<u16>) -> bool) -> Blocks<'a, '_> {
        let mut groups: BTreeMap<_, Vec<_>> = BTreeMap::new();
        for block in self.blocks.iter().filter(|block| is_included(block.port)) {
            groups
                .entry((block.filters.ip.map(ip_key), block.filters.host.as_deref()))
                .or_default()
                .push(block);
        }
        let mut tree = RadixTree::new();
        for ((ip, host), blocks) in groups {
            tree.insert(ip, host, blocks);
        }
        tree
    }

    /// The addresses that blocks name, and `None` for all others. Unix sockets
    /// have no address.
    fn addresses(listener: Listener, blocks: [&Blocks<'a, '_>; 2]) -> BTreeSet<Option<IpAddr>> {
        let named = blocks.into_iter().flat_map(Blocks::ips).map(Some);
        match listener {
            Listener::Tcp(_) => named.chain([None]).collect(),
            #[cfg(unix)]
            Listener::Unix => BTreeSet::from([None]),
        }
    }

    /// The `tls` directives that can apply to the host of `block` on `ip`, the
    /// most specific last. A directive of the host itself hides those of less
    /// specific blocks. `https` has the blocks on the default HTTPS port if
    /// they count for the host.
    fn suppliers<'b>(
        &'b self,
        block: &Block<'_>,
        ip: Option<IpAddr>,
        https: Option<&Blocks<'a, 'b>>,
        on_listener: &Blocks<'a, 'b>,
    ) -> Result<Vec<&'b Statement>, ConfigurationValidationError> {
        let host = block.filters.host.as_deref();
        let mut from_https: Vec<&Statement> = Vec::new();
        let mut has_own_https = false;
        let mut aliases: Vec<&Statement> = Vec::new();
        if let Some(https) = https {
            from_https.extend(&self.global);
            https.for_each_match(ip, host, |group| {
                for other in group {
                    let Some(statement) = &other.statement else {
                        continue;
                    };
                    if block.is_same_host(other) {
                        has_own_https = true;
                        from_https.clear();
                    } else if block.is_loopback_alias(other) {
                        aliases.push(statement);
                        continue;
                    }
                    from_https.push(statement);
                }
            });
        }
        let mut found: Vec<&Statement> = Vec::new();
        on_listener.for_each_match(ip, host, |group| {
            for other in group {
                let is_same_host = block.is_same_host(other);
                if is_same_host && has_own_https {
                    found.clear();
                }
                let Some(statement) = &other.statement else {
                    continue;
                };
                if is_same_host {
                    from_https.clear();
                    found.clear();
                } else if block.is_loopback_alias(other) {
                    aliases.push(statement);
                    continue;
                }
                found.push(statement);
            }
        });
        from_https.extend(found);

        let public = ClientAuthPolicy::default();
        let own = from_https
            .last()
            .map_or(&public, |statement| &*statement.policy);
        if let Some(alias) = aliases.iter().find(|alias| *alias.policy != *own) {
            return Err(alias_conflict(block, own, alias));
        }
        Ok(from_https)
    }
}

/// Whether `blocks` has this very block, and not only one for the same host.
fn contains(blocks: &Blocks<'_, '_>, block: &Block<'_>) -> bool {
    let mut is_found = false;
    blocks.for_each_match(block.filters.ip, block.filters.host.as_deref(), |group| {
        is_found |= group.iter().any(|other| std::ptr::eq(*other, block));
    });
    is_found
}

/// Whether the host of `block` also has a block for `ip`, which is checked on
/// its own.
fn has_block_for(blocks: &Blocks<'_, '_>, ip: Option<IpAddr>, block: &Block<'_>) -> bool {
    let mut is_found = false;
    blocks.for_each_match(ip, block.filters.host.as_deref(), |group| {
        is_found |= group.iter().any(|other| {
            other.filters.host == block.filters.host && other.filters.ip.map(ip_key) == ip
        });
    });
    is_found
}

fn check_agreement(
    block: &Block<'_>,
    suppliers: &[&Statement],
    effective: &[Effective<'_>],
) -> Result<(), ConfigurationValidationError> {
    for supplier in suppliers {
        if !supplier.policy.is_enabled() {
            continue;
        }
        // Preferably one that the error can name.
        if let Some(other) = effective
            .iter()
            .filter(|effective| effective.policy != supplier.policy)
            .max_by_key(|effective| effective.source.is_some())
        {
            return Err(conflict(block, supplier, other));
        }
    }
    Ok(())
}

fn conflict(
    block: &Block<'_>,
    supplier: &Statement,
    other: &Effective<'_>,
) -> ConfigurationValidationError {
    let name = block.name();
    let policy = &other.policy;
    let other = other.source.map_or_else(
        || {
            format!(
                "Ferron would also serve the host with {policy}, for example with an automatic \
                 certificate"
            )
        },
        |source| format!("{} asks for {policy}", source.block),
    );
    ConfigurationValidationError::from(format!(
        "Invalid `client_auth` - The TLS settings of the host block {name} can come from several \
         places that differ: {} asks for {}, but {other}. Give the host a `tls` directive of its \
         own with the `client_auth` settings that it needs, or `tls false` if it only serves plain \
         HTTP",
        supplier.block, supplier.policy
    ))
    .with_span(block.span.cloned())
}

fn alias_conflict(
    block: &Block<'_>,
    own: &ClientAuthPolicy,
    alias: &Statement,
) -> ConfigurationValidationError {
    ConfigurationValidationError::from(format!(
        "Invalid `client_auth` - Ferron treats all loopback addresses as one, but the host block \
         {} asks for {own} and {} for {}. Use the same `client_auth` settings in a `tls` directive \
         of each of these blocks, or give the content its own hostname",
        block.name(),
        alias.block,
        alias.policy
    ))
    .with_span(block.span.cloned())
}
