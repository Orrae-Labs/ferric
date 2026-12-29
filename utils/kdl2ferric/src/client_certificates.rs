//! Client certificates, which Ferron 2 sets for the whole server and Ferric 3
//! for each host with TLS.

use ferricconf::{Block, Directive, HostBlock, HostLabels, Span, Statement, Value};

use crate::host_tls::{Server, has_port, tls_blocks};
use crate::translate::{MigrationDiagnostics, empty_block};

const NOWHERE: Span = Span { line: 0, column: 0 };

/// What a `tls_client_certificate` directive asks for.
#[derive(Clone)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum ClientCertificates {
    Off,
    /// Every client needs a certificate from this `client_auth_ca`.
    Required(Value),
}

impl ClientCertificates {
    fn required_ca(self) -> Option<Value> {
        match self {
            Self::Off => None,
            Self::Required(ca) => Some(ca),
        }
    }
}

/// Adds the client certificate settings to the `tls` blocks that supply the
/// certificates of the hosts, as only those count in Ferric 3.
///
/// Ferron 2 ignored the setting in other places than `globals` and `*`. If only
/// a host has it, it applies to this host, as whoever wrote it wanted client
/// certificates. Hosts where nothing asks for one are reported.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn require(servers: &mut [Server], diagnostics: &mut MigrationDiagnostics) {
    let mut of_globals = None;
    let mut of_every_host = None;
    let mut has_shared_tls = false;
    for server in &mut *servers {
        let setting = &server.client_certificates;
        let Some((block, kind)) = server_block(&mut server.statement) else {
            continue;
        };
        match kind {
            ServerBlockKind::Globals => of_globals = of_globals.or_else(|| setting.clone()),
            ServerBlockKind::Host(HostKind::Every) => {
                of_every_host = of_every_host.or_else(|| setting.clone());
            }
            ServerBlockKind::Host(HostKind::AutomaticTls | HostKind::Other) => continue,
        }
        has_shared_tls |= tls_blocks(block).next().is_some();
    }
    let of_server = of_every_host
        .or(of_globals)
        .and_then(ClientCertificates::required_ca);

    let mut is_enforced = false;
    for server in servers {
        let names = host_names(&server.statement);
        // The `tls` block of `*` covers only the default ports.
        let is_inherited = has_shared_tls && of_server.is_some() && !has_port(&server.statement);
        let own = server.client_certificates.take();
        let own = own.and_then(ClientCertificates::required_ca);
        let Some((block, kind)) = server_block(&mut server.statement) else {
            continue;
        };
        let Some(ca) = of_server.clone().or(own) else {
            continue;
        };
        let (is_one_host, has_automatic_tls) = match kind {
            ServerBlockKind::Globals | ServerBlockKind::Host(HostKind::Every) => (false, false),
            ServerBlockKind::Host(HostKind::AutomaticTls) => (true, true),
            ServerBlockKind::Host(HostKind::Other) => (true, false),
        };
        if has_automatic_tls && !has_shared_tls && tls_blocks(block).next().is_none() {
            // Ferric 3 would get a certificate without a `tls` block, too, but
            // not ask for one of the client.
            let mut tls = empty_block();
            push(&mut tls, "provider", Value::String("acme".into(), NOWHERE));
            block.statements.push(
                Statement::Directive(Directive {
                    name: "tls".into(),
                    args: Vec::new(),
                    block: Some(tls),
                    span: NOWHERE,
                })
                .into(),
            );
        }
        let mut has_tls = false;
        for tls in tls_blocks(block) {
            has_tls = true;
            push(tls, "client_auth", Value::Boolean(true, NOWHERE));
            push(tls, "client_auth_ca", ca.clone());
        }
        is_enforced |= has_tls;
        if is_one_host && !has_tls && !is_inherited {
            report(
                &format!("on `{names}`, which has no `tls` block"),
                diagnostics,
            );
        }
    }
    if of_server.is_some() && !is_enforced {
        report("anywhere, as no host has a `tls` block", diagnostics);
    }
}

/// Reports that clients can connect to `place` without a certificate.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn report(place: &str, diagnostics: &mut MigrationDiagnostics) {
    let message = format!(
        "Client certificates are NOT enforced {place}. If clients need one there, add `client_auth` \
         and `client_auth_ca` to a `tls` block with a `provider`."
    );
    diagnostics.todo(message.clone());
    diagnostics.warn(message);
}

/// Which certificate Ferron 2 gave a host block without a `tls` directive.
#[derive(Clone, Copy)]
enum HostKind {
    /// `*`, whose settings the other hosts inherit.
    Every,
    AutomaticTls,
    Other,
}

#[derive(Clone, Copy)]
enum ServerBlockKind {
    Globals,
    Host(HostKind),
}

fn server_block(statement: &mut Statement) -> Option<(&mut Block, ServerBlockKind)> {
    match statement {
        Statement::GlobalBlock(block) => Some((block, ServerBlockKind::Globals)),
        Statement::HostBlock(host) => {
            let kind = host_kind(host);
            Some((&mut host.block, ServerBlockKind::Host(kind)))
        }
        Statement::Directive(_)
        | Statement::MatchBlock(_)
        | Statement::SnippetBlock(_)
        | Statement::Comment(_, _) => None,
    }
}

fn host_kind(host: &HostBlock) -> HostKind {
    let is_every = |labels: &HostLabels| matches!(labels, HostLabels::Wildcard);
    if host
        .hosts
        .iter()
        .any(|h| h.port.is_none() && is_every(&h.labels))
    {
        return HostKind::Every;
    }
    let is_automatic = host.hosts.iter().all(|pattern| match &pattern.labels {
        HostLabels::Hostname(labels) => {
            let is_local = labels
                .last()
                .is_some_and(|label| label.eq_ignore_ascii_case("localhost"));
            pattern.port.is_none() && !is_local
        }
        HostLabels::IpAddr(_) | HostLabels::Wildcard => false,
    });
    if is_automatic {
        HostKind::AutomaticTls
    } else {
        HostKind::Other
    }
}

/// The hosts of a host block, or an empty text for another statement.
fn host_names(statement: &Statement) -> String {
    let Statement::HostBlock(host) = statement else {
        return String::new();
    };
    let names = host.hosts.iter().map(|pattern| {
        let name = pattern.labels.to_text_without_brackets();
        match pattern.port {
            Some(port) => format!("{name}:{port}"),
            None => name,
        }
    });
    names.collect::<Vec<_>>().join(", ")
}

/// Removes the client certificate settings from the `tls` blocks in `block`,
/// and the `tls` blocks that had no others. The first setting counts.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn take_setting(block: &mut Block) -> Option<ClientCertificates> {
    let mut setting = None;
    block.statements.retain_mut(|listed| {
        let Statement::Directive(directive) = &mut listed.statement else {
            return true;
        };
        let Some(tls) = directive.block.as_mut().filter(|_| directive.name == "tls") else {
            return true;
        };
        let mut found = None;
        tls.statements.retain(|listed| {
            let Statement::Directive(directive) = &listed.statement else {
                return true;
            };
            match directive.name.as_str() {
                "client_auth" => {
                    found.get_or_insert(ClientCertificates::Off);
                    false
                }
                "client_auth_ca" => {
                    if let Some(ca) = directive.args.first() {
                        found = Some(ClientCertificates::Required(ca.clone()));
                    }
                    false
                }
                _ => true,
            }
        });
        let is_used_up = found.is_some() && tls.statements.is_empty();
        if setting.is_none() {
            setting = found;
        }
        !is_used_up
    });
    setting
}

fn push(block: &mut Block, name: &str, value: Value) {
    block.statements.push(
        Statement::Directive(Directive {
            name: name.to_owned(),
            args: vec![value],
            block: None,
            span: NOWHERE,
        })
        .into(),
    );
}
