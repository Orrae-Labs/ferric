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
//!
//! Two other cases are refused, because `client_auth` is stated but would not
//! protect the content. The global `tls` directive does not apply to a block with
//! a port. A block without a port is served on both default ports, and one of
//! them can have a `client_auth` that the other has not.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;

use ferric_core::config::validator::{
    ConfigurationValidationError, ConfigurationValidatorDiagnostic,
    ConfigurationValidatorDiagnosticKind,
};
use ferric_core::config::{
    ServerConfigurationBlock, ServerConfigurationHostFilters, ServerConfigurationSpan,
};
use ferric_core::registry::Registry;

use super::client_auth_conflicts::{ClientAuthStatement, block_name, located_block, statements};
use super::tls_resolve::{HostMap, ip_key};
use super::{
    HostBlock, Listener, TcpPort, applied_tls, client_auth_of, host_policies, merge_host_blocks,
};
use crate::client_auth::{ClientAuthPolicy, HostPolicies, HttpsPolicies, PolicyReader};
use crate::config::NormalizedPorts;

/// A host block and what its last `tls` directive states.
struct Block<'a> {
    /// The place in the configuration, which tells blocks for one host apart.
    position: usize,
    filters: &'a ServerConfigurationHostFilters,
    port: Option<u16>,
    span: Option<&'a ServerConfigurationSpan>,
    statement: Option<ClientAuthStatement>,
}

impl PartialEq for Block<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.position == other.position
    }
}

impl Eq for Block<'_> {}

impl PartialOrd for Block<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Block<'_> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.position.cmp(&other.position)
    }
}

/// A block for an IP address, in its role as a supplier for other hosts.
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
struct AddressBlock<'a, 'b>(&'b Block<'a>);

impl Block<'_> {
    fn name(&self) -> String {
        located_block(&block_name(self.filters, self.port), self.span)
    }

    const fn is_for_all_hosts(&self) -> bool {
        self.filters.host.is_none() && self.filters.ip.is_none()
    }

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

    /// Whether the directives of `other` count as those of this block. Ferric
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
type Blocks<'a, 'b> = HostMap<Vec<&'b Block<'a>>>;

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
    statement: &'b ClientAuthStatement,
    /// The block with the directive if it is for an IP address, and not a block
    /// of the host itself.
    address_block: Option<AddressBlock<'a, 'b>>,
}

/// Which `tls` directive of a host itself counts, among the blocks read so far:
/// those on the default HTTPS port and then those on the listener, each with
/// the most specific last.
#[derive(Clone, Copy)]
enum OwnDirective {
    Missing,
    OnHttps {
        /// Whether one of them is for the address of the block, too.
        is_for_address: bool,
    },
    OnListener,
}

impl OwnDirective {
    const fn is_for_address(self) -> bool {
        match self {
            Self::OnHttps { is_for_address } => is_for_address,
            Self::Missing | Self::OnListener => false,
        }
    }
}

/// A block of the host itself, or its directive.
#[derive(Clone, Copy)]
enum OwnBlock {
    HttpsDirective { is_for_address: bool },
    Listener,
    ListenerDirective,
}

struct SupplierLists<'a, 'b> {
    own: OwnDirective,
    from_https: Vec<Supplier<'a, 'b>>,
    from_listener: Vec<Supplier<'a, 'b>>,
}

impl SupplierLists<'_, '_> {
    /// Drops the suppliers that a block of the host itself hides.
    fn meet_own(&mut self, met: OwnBlock) {
        self.own = match (self.own, met) {
            (OwnDirective::Missing, OwnBlock::HttpsDirective { is_for_address }) => {
                self.from_https.clear();
                OwnDirective::OnHttps { is_for_address }
            }
            (
                OwnDirective::OnHttps {
                    is_for_address: is_other_for_address,
                },
                OwnBlock::HttpsDirective { is_for_address },
            ) => {
                self.from_https.clear();
                OwnDirective::OnHttps {
                    is_for_address: is_other_for_address || is_for_address,
                }
            }
            // This drops less specific blocks, but not a directive of the host.
            (own @ OwnDirective::OnHttps { .. }, OwnBlock::Listener) => {
                self.from_listener.clear();
                own
            }
            (own @ (OwnDirective::Missing | OwnDirective::OnListener), OwnBlock::Listener)
            | (own @ OwnDirective::OnListener, OwnBlock::HttpsDirective { .. }) => own,
            (
                OwnDirective::Missing | OwnDirective::OnHttps { .. } | OwnDirective::OnListener,
                OwnBlock::ListenerDirective,
            ) => {
                self.from_https.clear();
                self.from_listener.clear();
                OwnDirective::OnListener
            }
        };
    }
}

/// The hosts that a block for an IP address does not protect.
struct Unprotected<'a, 'b> {
    policy: &'b ClientAuthPolicy,
    hosts: BTreeMap<&'b Block<'a>, String>,
}

/// What the check found, by the host block that is concerned. A block can be on
/// several listeners, but is reported once.
#[derive(Default)]
struct Findings<'a, 'b> {
    /// Blocks that differ from one for another loopback address.
    aliases: BTreeMap<&'b Block<'a>, String>,
    /// Hosts that have the `client_auth` of a block on some connections only.
    conflicts: BTreeMap<&'b Block<'a>, String>,
    /// Blocks with a port, to which the global `client_auth` does not apply.
    without_global: BTreeMap<&'b Block<'a>, String>,
    /// Blocks without a port that need other certificates on the default HTTP
    /// port than on the default HTTPS port.
    differing_ports: BTreeMap<&'b Block<'a>, String>,
    /// Blocks for IP addresses, with the hosts that do not have their
    /// `client_auth`.
    unprotected: BTreeMap<AddressBlock<'a, 'b>, Unprotected<'a, 'b>>,
    /// Blocks for IP addresses that let more clients in than `*`.
    inherited: BTreeMap<AddressBlock<'a, 'b>, String>,
    /// The policies of each block without a port on the default port that was
    /// checked first, for the comparison with the other one.
    on_first_port: BTreeMap<&'b Block<'a>, PortPolicies>,
}

/// The host blocks of a configuration and the global block.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ConfiguredBlocks<'a> {
    blocks: Vec<Block<'a>>,
    ports_by_host: BTreeMap<Option<&'a str>, BTreeSet<Option<u16>>>,
    global_config: &'a ServerConfigurationBlock,
    global: Option<ClientAuthStatement>,
    default_https: Option<u16>,
}

/// The check of each listener of a configuration.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct SupplierCheck<'a, 'b> {
    configured: &'b ConfiguredBlocks<'a>,
    policy_reader: &'b mut PolicyReader,
    registry: Option<&'b Registry>,
    findings: Findings<'a, 'b>,
}

/// What one listener does with its blocks.
struct ListenerView<'a, 'b, 'l> {
    listener: Listener,
    explicit_hosts: &'l [ServerConfigurationHostFilters],
    serves_tls: bool,
    /// The addresses that clients can connect to.
    addresses: Vec<Option<IpAddr>>,
    on_listener: Blocks<'a, 'b>,
    /// The blocks on the default HTTPS port.
    on_https: Blocks<'a, 'b>,
    policies: HostPolicies,
}

struct PortPolicies {
    port: u16,
    by_address: BTreeMap<Option<IpAddr>, PortPolicy>,
}

struct PortPolicy {
    policy: Arc<ClientAuthPolicy>,
    /// What the policy comes from, for messages.
    description: String,
}

impl PortPolicies {
    fn new(port: u16, effective: &[Effective<'_>]) -> Self {
        let by_address = effective
            .iter()
            .map(|effective| {
                let policy = PortPolicy {
                    policy: Arc::clone(&effective.policy),
                    description: effective.describe(),
                };
                (effective.ip, policy)
            })
            .collect();
        Self { port, by_address }
    }

    /// The difference to another port on the same address, if there is one.
    fn difference(&self, other: &Self) -> Option<String> {
        self.by_address.iter().find_map(|(ip, own)| {
            let other_policy = other.by_address.get(ip)?;
            (own.policy != other_policy.policy).then(|| {
                format!(
                    "on port {}, {}, and on port {}, {}",
                    self.port, own.description, other.port, other_policy.description
                )
            })
        })
    }
}

/// A policy that a host has on some of its addresses.
struct Effective<'a> {
    ip: Option<IpAddr>,
    policy: Arc<ClientAuthPolicy>,
    /// The `tls` directive that it comes from, if there is one.
    source: Option<&'a ClientAuthStatement>,
}

impl Effective<'_> {
    fn describe(&self) -> String {
        let policy = &self.policy;
        self.source.map_or_else(
            || {
                let example = if policy.is_enabled() {
                    ""
                } else {
                    ", for example with an automatic certificate"
                };
                format!("Ferric would serve the host with {policy}{example}")
            },
            |source| format!("{} asks for {policy}", source.block),
        )
    }
}

impl<'a> ConfiguredBlocks<'a> {
    /// `None` if there is nothing to check, as no block asks for a client
    /// certificate.
    pub(crate) fn new(
        port_configs: &'a NormalizedPorts,
        global_config: &'a ServerConfigurationBlock,
        default_https: Option<u16>,
        policy_reader: &mut PolicyReader,
    ) -> Result<Option<Self>, ConfigurationValidationError> {
        let mut blocks = Vec::new();
        let mut ports_by_host: BTreeMap<_, BTreeSet<_>> = BTreeMap::new();
        for port_config in port_configs.iter() {
            for (filters, block) in &port_config.hosts {
                ports_by_host
                    .entry(filters.host.as_deref())
                    .or_default()
                    .insert(port_config.port);
                blocks.push(Block {
                    position: blocks.len(),
                    filters,
                    port: port_config.port,
                    span: block.span.as_ref(),
                    // FIXME: the directives of a block state the same only after
                    // `check_merged_client_auth`, which `build_listeners` does
                    // not call. It relies on an earlier validation.
                    statement: statements(filters, port_config.port, block, policy_reader)
                        .last()
                        .transpose()?,
                });
            }
        }
        let global = global_config
            .directives
            .get("tls")
            .and_then(|entries| entries.last())
            .map(|entry| {
                Ok::<_, ConfigurationValidationError>(ClientAuthStatement {
                    policy: client_auth_of(entry, None, policy_reader)?,
                    block: located_block("tls", entry.span.as_ref()) + " of the global block",
                    span: entry.span.clone(),
                })
            })
            .transpose()?;
        let has_client_auth = blocks
            .iter()
            .filter_map(|block| block.statement.as_ref())
            .chain(&global)
            .any(|statement| statement.policy.is_enabled());
        Ok(has_client_auth.then_some(Self {
            blocks,
            ports_by_host,
            global_config,
            global,
            default_https,
        }))
    }

    /// Checks a block that is served on the listener.
    fn check_block<'b>(
        &'b self,
        block: &'b Block<'a>,
        view: &ListenerView<'a, 'b, '_>,
        findings: &mut Findings<'a, 'b>,
    ) {
        let host_listener = view.listener.for_host(block.filters, view.explicit_hosts);
        let https = match host_listener {
            Listener::Tcp(TcpPort::Explicit { .. }) => None,
            Listener::Tcp(TcpPort::Default { .. }) => Some(&view.on_https),
            #[cfg(unix)]
            Listener::Unix => Some(&view.on_https),
        };
        let host = block.filters.host.as_deref();
        let mut suppliers = Vec::new();
        let mut effective = Vec::new();
        for &ip in &view.addresses {
            let is_other_block = block.filters.ip.map_or_else(
                || ip.is_some() && has_block_for(&view.on_listener, ip, block),
                |own| Some(ip_key(own)) != ip,
            );
            if is_other_block {
                continue;
            }
            let (found, alias) = self.suppliers(block, ip, https, &view.on_listener);
            if let Some(alias) = alias {
                findings.aliases.entry(block).or_insert(alias);
            }
            let policy = view.policies.lookup(ip, host).unwrap_or_default();
            let source = found
                .iter()
                .map(|supplier| supplier.statement)
                .rfind(|statement| statement.policy == policy);
            effective.push(Effective { ip, policy, source });
            suppliers.extend(found);
        }

        if host_listener.is_explicit()
            && let Some(policy) = self.find_without_global(block, &effective, view)
        {
            findings.without_global.entry(block).or_insert(policy);
            return;
        }
        match view.listener {
            Listener::Tcp(TcpPort::Default { port, .. }) => {
                find_differing_port(block, PortPolicies::new(port, &effective), findings);
            }
            Listener::Tcp(TcpPort::Explicit { .. }) => {}
            #[cfg(unix)]
            Listener::Unix => {}
        }
        // Such a block can only serve plain HTTP, so it is public by design.
        let is_plain_http = !view.serves_tls
            && host_listener.is_explicit()
            && self
                .ports_by_host
                .get(&host)
                .is_none_or(|ports| ports.iter().all(|port| *port == block.port));
        if let Some(conflict) = find_conflict(block, &suppliers, &effective, is_plain_http) {
            findings.conflicts.entry(block).or_insert(conflict);
        } else {
            findings.find_unprotected(block, &suppliers, &effective);
        }
    }

    /// Describes what a block with a port and without a `tls` directive has
    /// instead of the `client_auth` of the global block.
    fn find_without_global(
        &self,
        block: &Block<'_>,
        effective: &[Effective<'_>],
        view: &ListenerView<'_, '_, '_>,
    ) -> Option<String> {
        let global = self.global.as_ref()?;
        let has_own_statement = || {
            let host = block.filters.host.as_deref();
            view.on_listener.any_match(block.filters.ip, host, |group| {
                group
                    .iter()
                    .any(|other| other.statement.is_some() && block.is_same_host(other))
            })
        };
        if block.port.is_none() || !global.policy.is_enabled() || has_own_statement() {
            return None;
        }
        let mut policies: Vec<_> = effective
            .iter()
            .map(|effective| Arc::clone(&effective.policy))
            .collect();
        if policies.is_empty() {
            // Clients can reach no address of the block yet. It has these
            // settings when another block makes one reachable.
            let host = block.filters.host.as_deref();
            policies.extend(view.policies.lookup(block.filters.ip, host));
        }
        let other = policies.iter().find(|policy| **policy != global.policy)?;
        Some(format!("{} would ask for {other}", block.name()))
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
        let mut host_map = HostMap::new();
        for ((ip, host), blocks) in groups {
            host_map.insert(ip, host, blocks);
        }
        host_map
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
        let supplier = |other: &'b Block<'a>, statement: &'b ClientAuthStatement| Supplier {
            statement,
            address_block: (other.filters.ip.is_some() && !block.is_same_host(other))
                .then_some(AddressBlock(other)),
        };
        let host = block.filters.host.as_deref();
        let mut lists = SupplierLists {
            own: OwnDirective::Missing,
            from_https: Vec::new(),
            from_listener: Vec::new(),
        };
        let mut aliases: Vec<&ClientAuthStatement> = Vec::new();
        if let Some(https) = https {
            lists
                .from_https
                .extend(self.global.iter().map(|statement| Supplier {
                    statement,
                    address_block: None,
                }));
            https.for_each_match(ip, host, |group| {
                for &other in group {
                    let Some(statement) = &other.statement else {
                        continue;
                    };
                    if block.is_same_host(other) {
                        lists.meet_own(OwnBlock::HttpsDirective {
                            is_for_address: other.filters.ip.is_some(),
                        });
                    } else if block.is_loopback_alias(other) {
                        aliases.push(statement);
                        continue;
                    }
                    lists.from_https.push(supplier(other, statement));
                }
            });
        }
        on_listener.for_each_match(ip, host, |group| {
            for &other in group {
                let is_same_host = block.is_same_host(other);
                if is_same_host {
                    // The host on this address has already stated something else.
                    if other.filters.ip.is_none() && lists.own.is_for_address() {
                        continue;
                    }
                    lists.meet_own(OwnBlock::Listener);
                }
                let Some(statement) = &other.statement else {
                    continue;
                };
                if is_same_host {
                    lists.meet_own(OwnBlock::ListenerDirective);
                } else if block.is_loopback_alias(other) {
                    aliases.push(statement);
                    continue;
                }
                lists.from_listener.push(supplier(other, statement));
            }
        });
        let mut suppliers = lists.from_https;
        suppliers.extend(lists.from_listener);

        let public = ClientAuthPolicy::default();
        let own = suppliers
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
        (suppliers, alias)
    }
}

impl<'a, 'b> Findings<'a, 'b> {
    /// Finds blocks for an IP address with `client_auth` that does not apply to
    /// the host of `block`, although it covers the host.
    fn find_unprotected(
        &mut self,
        block: &'b Block<'a>,
        suppliers: &[Supplier<'a, 'b>],
        effective: &[Effective<'_>],
    ) {
        if block.is_for_all_hosts() {
            return;
        }
        for supplier in suppliers {
            let policy = &*supplier.statement.policy;
            let Some(address_block) = supplier.address_block else {
                continue;
            };
            let Some(other) = effective.iter().find(|other| *other.policy != *policy) else {
                continue;
            };
            if !policy.is_enabled() {
                continue;
            }
            let applies_on_address = effective.iter().any(|other| *other.policy == *policy);
            let place = if applies_on_address {
                " on other addresses"
            } else {
                ""
            };
            let host = format!("{} asks for {}{place}", block.name(), other.policy);
            self.unprotected
                .entry(address_block)
                .or_insert_with(|| Unprotected {
                    policy,
                    hosts: BTreeMap::new(),
                })
                .hosts
                .entry(block)
                .or_insert(host);
        }
    }

    /// Finds blocks for an IP address that let more clients in than `*`. They
    /// answer for all hostnames there, with directives that they inherit.
    fn find_inherited(&mut self, on_listener: &Blocks<'a, 'b>, policies: &HostPolicies) {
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
            self.inherited.entry(AddressBlock(address_block)).or_insert_with(|| {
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
}

impl<'a, 'b> SupplierCheck<'a, 'b> {
    /// Without a `registry`, every TLS provider counts as available.
    pub(crate) fn new(
        registry: Option<&'b Registry>,
        configured: &'b ConfiguredBlocks<'a>,
        policy_reader: &'b mut PolicyReader,
    ) -> Self {
        Self {
            configured,
            policy_reader,
            registry,
            findings: Findings::default(),
        }
    }

    /// Checks the hosts of one listener. [`Self::finish`] returns the result.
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
        let configured = self.configured;
        let hosts = merge_host_blocks(hosts);
        // The policies that the listener will enforce, by the code that it uses.
        let applied = applied_tls(
            self.registry,
            &hosts,
            configured.global_config,
            listener,
            explicit_hosts,
            self.policy_reader,
        )?;
        let policies = host_policies(
            &hosts,
            &applied,
            listener,
            explicit_hosts,
            https_policies,
            self.policy_reader,
        )?;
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

        let on_listener = configured.blocks_on(|port| match listener {
            Listener::Tcp(TcpPort::Default { port: own, .. }) => {
                port.is_none_or(|port| port == own)
            }
            Listener::Tcp(TcpPort::Explicit { port: own }) => port == Some(own),
            #[cfg(unix)]
            Listener::Unix => true,
        });
        let on_https =
            configured.blocks_on(|port| port.is_none() || port == configured.default_https);
        let mut addresses = addresses(listener, [&on_listener, &on_https]);
        addresses.retain(|ip| is_reachable(*ip));
        let view = ListenerView {
            listener,
            explicit_hosts,
            serves_tls: !applied.is_empty(),
            addresses: addresses.into_iter().collect(),
            on_listener,
            on_https,
            policies,
        };

        let served: BTreeSet<_> = hosts
            .iter()
            .map(|(filters, _)| (filters.ip, filters.host.as_deref()))
            .collect();
        for block in &configured.blocks {
            // A block without a port is not on the HTTPS listener if nothing gives
            // it TLS there.
            let is_served = served.contains(&(block.filters.ip, block.filters.host.as_deref()));
            if is_served && contains(&view.on_listener, block) {
                configured.check_block(block, &view, &mut self.findings);
            }
        }

        let has_default_directives = hosts.iter().any(|(filters, block)| {
            filters.host.is_none()
                && filters.ip.is_none()
                && block.directives.keys().any(|name| name != "tls")
        });
        if has_default_directives {
            self.findings
                .find_inherited(&view.on_listener, &view.policies);
        }
        Ok(())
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
            without_global,
            differing_ports,
            unprotected,
            inherited,
            on_first_port: _,
        } = self.findings;
        // The difference between the loopback addresses explains these.
        conflicts.retain(|block, _| !aliases.contains_key(block));
        let first = [&aliases, &conflicts, &without_global, &differing_ports]
            .into_iter()
            .flat_map(BTreeMap::keys)
            .min();
        if let Some(first) = first {
            let mut parts = vec!["Invalid `client_auth`".to_owned()];
            if !aliases.is_empty() {
                parts.push(format!(
                    "Ferric treats all loopback addresses as one, but {}. Use the same \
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
            if let Some(global) = self
                .configured
                .global
                .as_ref()
                .filter(|_| !without_global.is_empty())
            {
                parts.push(format!(
                    "{} asks for {}, but the global `tls` directive does not apply to a host block \
                     with a port. Without a `tls` directive, {}. Give each of these host blocks a \
                     `tls` directive of its own: `tls {{ ... client_auth }}`, with a `provider` and \
                     the settings that it needs, if it needs a client certificate. To serve it \
                     openly on purpose, use `tls false`, or for example `tls {{ provider acme }}` or \
                     `tls {{ provider local }}`",
                    global.block,
                    global.policy,
                    without_global
                        .values()
                        .map(String::as_str)
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            if !differing_ports.is_empty() {
                parts.push(format!(
                    "Ferric serves the content of a host block without a port on both default \
                     ports, so they need the same `client_auth` settings. {}. Put one `tls` \
                     directive with the settings that the content needs in the host block without \
                     a port, and remove those of the same host for a default port, or give the \
                     content its own hostname",
                    joined(&differing_ports)
                ));
            }
            let message = parts.join(" - ");
            return Err(ConfigurationValidationError::from(message).with_span(first.span.cloned()));
        }

        let unprotected = unprotected.into_iter().map(|(AddressBlock(block), found)| {
            let Unprotected { policy, hosts } = found;
            block.warning(format!(
                "{} asks for {policy}, but this does not protect all hosts on the address. {}. If \
                 a host needs the certificate, give it a `tls` directive of its own with a \
                 `provider` and `client_auth`. If it is meant to be public, `tls {{ provider acme \
                 }}`, `tls {{ provider local }}` or, for plain HTTP, `tls false` in its block says so",
                block.name(),
                joined(&hosts)
            ))
        });
        let inherited = inherited
            .into_iter()
            .map(|(AddressBlock(block), message)| block.warning(message));
        Ok(unprotected.chain(inherited).collect())
    }
}

/// The addresses that blocks name, and `None` for all others. Unix sockets
/// have no address.
fn addresses(listener: Listener, blocks: [&Blocks<'_, '_>; 2]) -> BTreeSet<Option<IpAddr>> {
    let named = blocks.into_iter().flat_map(Blocks::ips).map(Some);
    match listener {
        Listener::Tcp(_) => named.chain([None]).collect(),
        #[cfg(unix)]
        Listener::Unix => BTreeSet::from([None]),
    }
}

/// Whether `blocks` has this very block, and not only one for the same host.
fn contains(blocks: &Blocks<'_, '_>, block: &Block<'_>) -> bool {
    blocks.any_match(block.filters.ip, block.filters.host.as_deref(), |group| {
        group.contains(&block)
    })
}

/// Whether the host of `block` also has a block for `ip`, which is checked on
/// its own.
fn has_block_for(blocks: &Blocks<'_, '_>, ip: Option<IpAddr>, block: &Block<'_>) -> bool {
    blocks.any_match(ip, block.filters.host.as_deref(), |group| {
        group.iter().any(|other| {
            other.filters.host == block.filters.host && other.filters.ip.map(ip_key) == ip
        })
    })
}

/// Compares a block without a port with itself on the other default port.
fn find_differing_port<'a, 'b>(
    block: &'b Block<'a>,
    policies: PortPolicies,
    findings: &mut Findings<'a, 'b>,
) {
    // With a `tls` directive, the block says itself what its content needs.
    if block.port.is_some() || block.statement.is_some() {
        return;
    }
    let Some(first) = findings.on_first_port.get(block) else {
        findings.on_first_port.insert(block, policies);
        return;
    };
    if let Some(difference) = first.difference(&policies) {
        let difference = format!("For {}, {difference}", block.name());
        findings.differing_ports.insert(block, difference);
    }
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
        .array_windows()
        .all(|[first, second]| first.policy == second.policy);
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
                        "Ferric would also serve the host with {policy}, for example with an \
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

fn joined(texts: &BTreeMap<&Block<'_>, String>) -> String {
    texts
        .values()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(". ")
}
