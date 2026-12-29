//! The `tls` blocks of hosts on other ports, which do not get the one of `*` in
//! Ferric 3.

use std::mem;

use ferricconf::{
    Block, Config, Directive, HostBlock, HostLabels, HostPattern, ListedStatement, Statement, Value,
};

use crate::client_certificates::{self, ClientCertificates};
use crate::translate::MigrationDiagnostics;

/// Stands for `auto_tls #false` until the `tls` blocks are in place. It is not
/// written to the converted file.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) const AUTO_TLS_OFF: &str = "auto_tls_off";

/// A statement of the converted file and what Ferron 2 settings mean for it.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct Server {
    pub(crate) statement: Statement,
    pub(crate) client_certificates: Option<ClientCertificates>,
    is_auto_tls_off: bool,
}

/// A `tls` block that Ferron 2 used for other hosts, too.
struct SharedTls {
    scope: Scope,
    /// The `tls` directive, if it supplies certificates.
    directive: Option<Directive>,
    is_auto_tls_off: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Scope {
    Globals,
    /// `*`, or `*:port`.
    Every(Option<u16>),
}

/// Gives each host the TLS settings that it had in Ferron 2.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn apply_to_hosts(config: &mut Config, diagnostics: &mut MigrationDiagnostics) {
    let mut servers: Vec<Server> = mem::take(&mut config.statements)
        .into_iter()
        .map(|listed| Server::new(listed.statement))
        .collect();
    let shared: Vec<SharedTls> = servers.iter().flat_map(shared_tls).collect();
    servers = servers
        .into_iter()
        .flat_map(|server| with_shared_tls(server, &shared))
        .collect();
    client_certificates::require(&mut servers, diagnostics);
    config.statements = servers
        .into_iter()
        .map(|server| ListedStatement::from(server.statement))
        .collect();
}

impl Server {
    fn new(mut statement: Statement) -> Self {
        let block = match &mut statement {
            Statement::GlobalBlock(block) => Some(block),
            Statement::HostBlock(host) => Some(&mut host.block),
            Statement::Directive(_)
            | Statement::MatchBlock(_)
            | Statement::SnippetBlock(_)
            | Statement::Comment(_, _) => None,
        };
        let (client_certificates, is_auto_tls_off) = block.map_or((None, false), |block| {
            (
                client_certificates::take_setting(block),
                take_auto_tls_off(block),
            )
        });
        Self {
            statement,
            client_certificates,
            is_auto_tls_off,
        }
    }
}

/// Removes [`AUTO_TLS_OFF`] everywhere in `block`, and returns whether it was at
/// the top, as Ferron 2 ignored `auto_tls` in a `location`.
fn take_auto_tls_off(block: &mut Block) -> bool {
    let mut is_off = false;
    block.statements.retain_mut(|listed| {
        let Statement::Directive(directive) = &mut listed.statement else {
            return true;
        };
        if let Some(block) = &mut directive.block {
            take_auto_tls_off(block);
        }
        let is_marker = directive.name == AUTO_TLS_OFF;
        is_off |= is_marker;
        !is_marker
    });
    is_off
}

fn shared_tls(server: &Server) -> Vec<SharedTls> {
    let (block, scopes) = match &server.statement {
        Statement::GlobalBlock(block) => (block, vec![Scope::Globals]),
        Statement::HostBlock(host) => {
            let every = host.hosts.iter().filter(|pattern| match pattern.labels {
                HostLabels::Wildcard => true,
                HostLabels::Hostname(_) | HostLabels::IpAddr(_) => false,
            });
            let scopes = every.map(|pattern| Scope::Every(pattern.port)).collect();
            (&host.block, scopes)
        }
        Statement::Directive(_)
        | Statement::MatchBlock(_)
        | Statement::SnippetBlock(_)
        | Statement::Comment(_, _) => return Vec::new(),
    };
    let directive = block.statements.iter().find_map(|listed| {
        let Statement::Directive(directive) = &listed.statement else {
            return None;
        };
        provider(directive).map(|_| directive)
    });
    scopes
        .into_iter()
        .map(|scope| SharedTls {
            scope,
            directive: directive.cloned(),
            is_auto_tls_off: server.is_auto_tls_off,
        })
        .collect()
}

/// The `provider` of a `tls` directive.
fn provider(tls: &Directive) -> Option<&str> {
    let block = tls.block.as_ref().filter(|_| tls.name == "tls")?;
    block
        .statements
        .iter()
        .find_map(|listed| match &listed.statement {
            Statement::Directive(directive) if directive.name == "provider" => {
                match directive.args.first() {
                    Some(Value::String(provider, _)) => Some(provider.as_str()),
                    Some(
                        Value::Integer(_, _)
                        | Value::Float(_, _)
                        | Value::Boolean(_, _)
                        | Value::InterpolatedString(_, _),
                    )
                    | None => None,
                }
            }
            Statement::Directive(_)
            | Statement::HostBlock(_)
            | Statement::MatchBlock(_)
            | Statement::GlobalBlock(_)
            | Statement::SnippetBlock(_)
            | Statement::Comment(_, _) => None,
        })
}

/// Which of the `shared` ones Ferron 2 used for a host on `port` that has no
/// `tls` block. The nearest one counts: `*:port`, `*`, then `globals`.
fn nearest(shared: &[SharedTls], port: Option<u16>, mut is_auto_tls_off: bool) -> Option<usize> {
    for scope in [Scope::Every(port), Scope::Every(None), Scope::Globals] {
        let in_scope = || {
            shared
                .iter()
                .enumerate()
                .filter(|(_, tls)| tls.scope == scope)
        };
        is_auto_tls_off |= in_scope().any(|(_, tls)| tls.is_auto_tls_off);
        for (index, tls) in in_scope() {
            let provider = tls.directive.as_ref().and_then(provider);
            if provider.is_some_and(|provider| !is_auto_tls_off || provider != "acme") {
                return Some(index);
            }
        }
    }
    None
}

/// Copies the `tls` block of `*` or `globals` into a host on another port, as it
/// covers only the default ports in Ferric 3. Hosts that share a block but not
/// the certificate get a block each.
fn with_shared_tls(mut server: Server, shared: &[SharedTls]) -> Vec<Server> {
    let Statement::HostBlock(host) = &mut server.statement else {
        return vec![server];
    };
    if tls_blocks(&mut host.block).next().is_some() {
        return vec![server];
    }
    let mut groups: Vec<(Option<usize>, Vec<HostPattern>)> = Vec::new();
    for pattern in mem::take(&mut host.hosts) {
        let tls = nearest(shared, pattern.port, server.is_auto_tls_off);
        match groups.iter_mut().find(|(other, _)| *other == tls) {
            Some((_, patterns)) => patterns.push(pattern),
            None => groups.push((tls, vec![pattern])),
        }
    }
    let host = &*host;
    groups
        .into_iter()
        .map(|(tls, hosts)| {
            let mut block = host.block.clone();
            if hosts.iter().any(|pattern| pattern.port.is_some()) {
                let tls = tls.and_then(|index| shared.get(index));
                let tls = tls.and_then(|tls| tls.directive.clone());
                let tls = tls.map(Statement::Directive).map(ListedStatement::from);
                block.statements.extend(tls);
            }
            Server {
                statement: Statement::HostBlock(HostBlock {
                    hosts,
                    block,
                    span: host.span,
                }),
                client_certificates: server.client_certificates.clone(),
                is_auto_tls_off: server.is_auto_tls_off,
            }
        })
        .collect()
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn has_port(statement: &Statement) -> bool {
    match statement {
        Statement::HostBlock(host) => host.hosts.iter().any(|pattern| pattern.port.is_some()),
        Statement::Directive(_)
        | Statement::MatchBlock(_)
        | Statement::GlobalBlock(_)
        | Statement::SnippetBlock(_)
        | Statement::Comment(_, _) => false,
    }
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn tls_blocks(block: &mut Block) -> impl Iterator<Item = &mut Block> {
    block.statements.iter_mut().filter_map(|listed| {
        let Statement::Directive(directive) = &mut listed.statement else {
            return None;
        };
        directive.block.as_mut().filter(|_| directive.name == "tls")
    })
}
