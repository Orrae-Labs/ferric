//! What the host blocks that can give a host its TLS mean for its `client_auth`.
//!
//! A host without a `tls` directive has the client authentication of another
//! block: `*`, a wildcard name, an IP address, the block for the other default
//! port or the global block. Which one applies can depend on the address and the
//! port of a connection.
//!
//! A configuration is refused if a host has the `client_auth` of a block that
//! covers it on some connections only, because its content is open on the
//! others. If a host has the `client_auth` of the block for an IP address
//! nowhere, for example because of an automatic certificate, there is a warning.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;

use ferron_core::config::validator::{
    ConfigurationValidationError, ConfigurationValidatorDiagnostic,
    ConfigurationValidatorDiagnosticKind,
};
use ferron_core::config::{
    ServerConfigurationBlock, ServerConfigurationHostFilters, ServerConfigurationPort,
    ServerConfigurationSpan,
};
use ferron_core::registry::Registry;

use super::client_auth_conflicts::{Statement, block_name, located_block, statements};
use super::tls_resolve::{RadixTree, ip_key};
use super::{
    HostBlock, Listener, TcpPort, applied_tls, client_auth_of, host_policies, merge_host_blocks,
};
use crate::client_auth::{ClientAuthPolicy, HostPolicies, HttpsPolicies, PolicyReader};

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

    const fn is_for_all_hosts(&self) -> bool {
        self.filters.host.is_none() && self.filters.ip.is_none()
    }

    /// A warning about what the block states.
    fn warning(&self, message: String) -> ConfigurationValidatorDiagnostic {
        let stated = self.statement.as_ref();
        ConfigurationValidatorDiagnostic {
            kind: ConfigurationValidatorDiagnosticKind::SecurityWarning,
            message,
            span: stated
                .and_then(|statement| statement.span.clone())
                .or_else(|| self.span.cloned()),
            scope: Some(format!("http {}", block_name(self.filters, self.port))),
        }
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

/// A `tls` directive that can apply to a host.
#[derive(Clone, Copy)]
struct Supplier<'a, 'b> {
    statement: &'b Statement,
    /// The block with the directive if it is for an IP address, and not a block
    /// of the host itself.
    address_block: Option<&'b Block<'a>>,
}

/// What the check found, by the index of the host block that is concerned. A
/// block can be on several listeners, but is reported once.
#[derive(Default)]
struct Findings {
    /// Blocks that differ from one for another loopback address.
    aliases: BTreeMap<usize, String>,
    /// Hosts that have the `client_auth` of a block on some connections only.
    conflicts: BTreeMap<usize, String>,
    /// Blocks for IP addresses, with the hosts that do not have their
    /// `client_auth`.
    unprotected: BTreeMap<usize, BTreeMap<usize, String>>,
    /// Blocks for IP addresses that let more clients in than `*`.
    inherited: BTreeMap<usize, String>,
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
    registry: Option<&'a Registry>,
    findings: Findings,
}

/// A policy that a host has on some of its addresses.
struct Effective<'a> {
    policy: Arc<ClientAuthPolicy>,
    /// The `tls` directive that it comes from, if there is one.
    source: Option<&'a Statement>,
}

impl<'a> SupplierCheck<'a> {
    /// `port_configs` have normalized hostnames. Without a `registry`, every TLS
    /// provider counts as available. `None` if there is nothing to check, as no
    /// block asks for a client certificate.
    pub(crate) fn new(
        registry: Option<&'a Registry>,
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
            registry,
            findings: Findings::default(),
        })
    }

    /// Checks the hosts of one listener. [`Self::finish`] returns the result.
    pub(crate) fn check(&mut self, checked: &CheckedListener<'_>) {
        let CheckedListener {
            listener,
            hosts,
            explicit_hosts,
            https_policies,
        } = *checked;
        let hosts = merge_host_blocks(hosts);
        // The policies that the listener will enforce, by the code that it uses.
        let applied = applied_tls(
            self.registry,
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

        let mut findings = std::mem::take(&mut self.findings);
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

        for (index, block) in self.blocks.iter().enumerate() {
            // A block without a port is not on the HTTPS listener if nothing gives
            // it TLS there.
            let is_served = hosts.iter().any(|(filters, _)| filters == block.filters);
            if !is_served || !contains(&on_listener, block) {
                continue;
            }
            let host_listener = listener.for_host(block.filters, explicit_hosts);
            let https = match host_listener {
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
                let (found, alias) = self.suppliers(block, ip, https, &on_listener);
                if let Some(alias) = alias {
                    findings.aliases.entry(index).or_insert(alias);
                }
                let policy = policies.lookup(ip, host).unwrap_or_default();
                let source = found
                    .iter()
                    .map(|supplier| supplier.statement)
                    .rfind(|statement| statement.policy == policy);
                effective.push(Effective { policy, source });
                suppliers.extend(found);
            }
            // Such a block can only serve plain HTTP, so it is public by design.
            let is_plain_http = applied.is_empty()
                && host_listener.is_explicit()
                && self.blocks.iter().all(|other| {
                    other.filters.host != block.filters.host || other.port == block.port
                });
            if let Some(conflict) = find_conflict(block, &suppliers, &effective, is_plain_http) {
                findings.conflicts.entry(index).or_insert(conflict);
            } else {
                self.find_unprotected(index, &suppliers, &effective, &mut findings);
            }
        }

        let has_default_directives = hosts.iter().any(|(filters, block)| {
            filters.host.is_none()
                && filters.ip.is_none()
                && block.directives.keys().any(|name| name != "tls")
        });
        if has_default_directives {
            self.find_inherited(&on_listener, &policies, &mut findings);
        }
        self.findings = findings;
    }

    /// Finds blocks for an IP address with `client_auth` that does not apply to
    /// the host of the block with `index`, although it covers the host.
    fn find_unprotected(
        &self,
        index: usize,
        suppliers: &[Supplier<'a, '_>],
        effective: &[Effective<'_>],
        findings: &mut Findings,
    ) {
        let Some(block) = self.blocks.get(index) else {
            return;
        };
        if block.is_for_all_hosts() {
            return;
        }
        for supplier in suppliers {
            let policy = &supplier.statement.policy;
            let Some(address_block) = supplier.address_block else {
                continue;
            };
            let Some(other) = effective.iter().find(|other| other.policy != *policy) else {
                continue;
            };
            if !policy.is_enabled() {
                continue;
            }
            let applies_on_address = effective.iter().any(|other| other.policy == *policy);
            let place = if applies_on_address {
                " on other addresses"
            } else {
                ""
            };
            let host = format!("{} asks for {}{place}", block.name(), other.policy);
            if let Some(address_block) = self.index_of(address_block) {
                let hosts = findings.unprotected.entry(address_block).or_default();
                hosts.entry(index).or_insert(host);
            }
        }
    }

    /// Finds blocks for an IP address that let more clients in than `*`. They
    /// answer for all hostnames there, with directives that they inherit.
    fn find_inherited(
        &self,
        on_listener: &Blocks<'a, '_>,
        policies: &HostPolicies,
        findings: &mut Findings,
    ) {
        let default_policy = policies.lookup(None, None).unwrap_or_default();
        for ip in on_listener.ips() {
            let policy = policies.lookup(Some(ip), None).unwrap_or_default();
            if !policy.admits_more_than(&default_policy) {
                continue;
            }
            let mut default_block = None;
            let mut address_block = None;
            on_listener.for_each_match(Some(ip), None, |group| {
                for &block in group {
                    let found = if block.is_for_all_hosts() {
                        &mut default_block
                    } else {
                        &mut address_block
                    };
                    // Preferably the one with the `tls` directive.
                    if found.is_none() || block.statement.is_some() {
                        *found = Some(block);
                    }
                }
            });
            let (Some(default_block), Some(address_block)) = (default_block, address_block) else {
                continue;
            };
            let Some(index) = self.index_of(address_block) else {
                continue;
            };
            findings.inherited.entry(index).or_insert_with(|| {
                format!(
                    "{} asks for {default_policy}, but {} for {policy}. On this address, the second \
                     block answers for every hostname without a block of its own, and it has \
                     inherited directives of the first one, such as `status`, but not `proxy` or \
                     `root`. For content without a certificate, such as a health check, use a host \
                     block with its own hostname and `tls` directive instead of the IP address. \
                     Keep what needs the certificate and is inherited out of the first block",
                    default_block.name(),
                    address_block.name(),
                )
            });
        }
    }

    fn index_of(&self, block: &Block<'_>) -> Option<usize> {
        self.blocks
            .iter()
            .position(|other| std::ptr::eq(other, block))
    }

    /// Returns warnings about the listeners that were checked.
    ///
    /// # Errors
    ///
    /// Returns an error that names all hosts that can lose their `client_auth`,
    /// and the blocks that disagree.
    pub(crate) fn finish(
        self,
    ) -> Result<Vec<ConfigurationValidatorDiagnostic>, ConfigurationValidationError> {
        let Findings {
            aliases,
            mut conflicts,
            unprotected,
            inherited,
        } = self.findings;
        // The difference between the loopback addresses explains these.
        conflicts.retain(|index, _| !aliases.contains_key(index));
        let first = aliases.keys().chain(conflicts.keys()).min();
        if let Some(first) = first {
            let mut parts = vec!["Invalid `client_auth`".to_owned()];
            if !aliases.is_empty() {
                parts.push(format!(
                    "Ferron treats all loopback addresses as one, but {}. Use the same \
                     `client_auth` settings in a `tls` directive of each of these blocks, or give \
                     the content its own hostname",
                    joined(&aliases)
                ));
            }
            if !conflicts.is_empty() {
                parts.push(format!(
                    "The TLS settings of these host blocks can come from several places that \
                     differ. {}. Give each of these host blocks a `tls` directive of its own: \
                     `tls {{ ... client_auth }}`, with a `provider` and the settings that it needs, \
                     if it needs a client certificate, and otherwise for example \
                     `tls {{ provider acme }}` or `tls {{ provider local }}`. Use `tls false` if it \
                     only serves plain HTTP",
                    joined(&conflicts)
                ));
            }
            let message = parts.join(" - ");
            let span = self
                .blocks
                .get(*first)
                .and_then(|block| block.span.cloned());
            return Err(ConfigurationValidationError::from(message).with_span(span));
        }

        let unprotected = unprotected.into_iter().filter_map(|(index, hosts)| {
            let block = self.blocks.get(index)?;
            let policy = &block.statement.as_ref()?.policy;
            Some(block.warning(format!(
                "{} asks for {policy}, but this does not protect all hosts on the address. {}. If \
                 a host needs the certificate, give it a `tls` directive of its own with a \
                 `provider` and `client_auth`. If it is meant to be public, `tls {{ provider acme \
                 }}`, `tls {{ provider local }}` or, for plain HTTP, `tls false` in its block says so",
                block.name(),
                joined(&hosts)
            )))
        });
        let inherited = inherited
            .into_iter()
            .filter_map(|(index, message)| Some(self.blocks.get(index)?.warning(message)));
        Ok(unprotected.chain(inherited).collect())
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
    /// they count for the host. The second value describes a block for another
    /// loopback address that differs.
    fn suppliers<'b>(
        &'b self,
        block: &Block<'_>,
        ip: Option<IpAddr>,
        https: Option<&Blocks<'a, 'b>>,
        on_listener: &Blocks<'a, 'b>,
    ) -> (Vec<Supplier<'a, 'b>>, Option<String>) {
        let supplier = |other: &'b Block<'a>, statement: &'b Statement| Supplier {
            statement,
            address_block: (other.filters.ip.is_some() && !block.is_same_host(other))
                .then_some(other),
        };
        let host = block.filters.host.as_deref();
        let mut from_https = Vec::new();
        let mut has_own_https = false;
        let mut aliases: Vec<&Statement> = Vec::new();
        if let Some(https) = https {
            from_https.extend(self.global.iter().map(|statement| Supplier {
                statement,
                address_block: None,
            }));
            https.for_each_match(ip, host, |group| {
                for &other in group {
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
                    from_https.push(supplier(other, statement));
                }
            });
        }
        let mut found = Vec::new();
        on_listener.for_each_match(ip, host, |group| {
            for &other in group {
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
                found.push(supplier(other, statement));
            }
        });
        from_https.extend(found);

        let public = ClientAuthPolicy::default();
        let own = from_https
            .last()
            .map_or(&public, |supplier| &*supplier.statement.policy);
        let alias = aliases.iter().find(|alias| *alias.policy != *own);
        let alias = alias.map(|alias| {
            format!(
                "{} asks for {own} and {} for {}",
                block.name(),
                alias.block,
                alias.policy
            )
        });
        (from_https, alias)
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

/// Whether the host of `block` would have the `client_auth` of one of its
/// `suppliers` on some connections only.
fn find_conflict(
    block: &Block<'_>,
    suppliers: &[Supplier<'_, '_>],
    effective: &[Effective<'_>],
    is_plain_http: bool,
) -> Option<String> {
    let is_same_everywhere = effective
        .windows(2)
        .all(|pair| matches!(pair, [first, second] if first.policy == second.policy));
    suppliers
        .iter()
        .filter(|supplier| supplier.statement.policy.is_enabled())
        // What an address asks for is no promise for a host that never had it,
        // or for the content of `*` on other addresses.
        .filter(|supplier| {
            supplier.address_block.is_none()
                || !(is_same_everywhere || is_plain_http || block.is_for_all_hosts())
        })
        .find_map(|supplier| {
            let supplier = supplier.statement;
            // Preferably one that the error can name.
            let other = effective
                .iter()
                .filter(|effective| effective.policy != supplier.policy)
                .max_by_key(|effective| effective.source.is_some())?;
            let policy = &other.policy;
            let other = other.source.map_or_else(
                || {
                    format!(
                        "Ferron would also serve the host with {policy}, for example with an \
                         automatic certificate"
                    )
                },
                |source| format!("{} asks for {policy}", source.block),
            );
            Some(format!(
                "For {}, {} asks for {}, but {other}",
                block.name(),
                supplier.block,
                supplier.policy
            ))
        })
}

/// The texts about each block in one line.
fn joined(texts: &BTreeMap<usize, String>) -> String {
    texts
        .values()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(". ")
}
