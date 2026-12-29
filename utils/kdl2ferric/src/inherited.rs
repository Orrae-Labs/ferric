//! Features that Ferron 2 sets with several directives, each of which a block gets
//! from the nearest block that has it. Ferric 3 has one directive for all of them,
//! and uses the nearest one as a whole.

use std::collections::HashMap;

use ferricconf::{Block, Directive, ListedStatement, Span, Statement, Value};
use kdlite::dom::Node;

use crate::access::{first_value, property, text, text_property};
use crate::translate::{MigrationDiagnostics, empty_block};

const NOWHERE: Span = Span { line: 0, column: 0 };

/// The directives for forwarded authentication.
const AUTH_TO: [&str; 3] = ["auth_to", "auth_to_copy", "auth_to_no_verification"];

/// The directives for CGI. Only `cgi` turns it on.
const CGI: [&str; 4] = ["cgi", "cgi_environment", "cgi_extension", "cgi_interpreter"];

/// The address lists, which other code writes.
const ADDRESS_LISTS: [&str; 2] = ["allow", "block"];

const TRUST_X_FORWARDED_FOR: &str = "trust_x_forwarded_for";

/// What a block gets from the blocks around it.
#[derive(Clone, Default)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct Inherited {
    /// The directives that count in Ferron 2, by name.
    nearest: HashMap<&'static str, Vec<Node<'static>>>,
    /// Whether an outer block has an `auth_to` in Ferric 3.
    has_auth_to: bool,
    /// Whether an outer block has CGI on in Ferric 3.
    has_cgi: bool,
    /// Whether an outer block reads the client address from `X-Forwarded-For`.
    has_client_ip_from_header: bool,
    next_block: NextBlock,
}

/// What the block is that gets the settings.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum NextBlock {
    #[default]
    Host,
    /// A `location` or a conditional block, for some of the requests to a host.
    PartOfHost,
}

impl Inherited {
    /// Writes the features that `nodes` have directives for, and keeps the settings
    /// for the blocks in this one.
    pub(crate) fn enter(
        &mut self,
        nodes: &[Node<'static>],
        statements: &mut Vec<Statement>,
        diagnostics: &mut MigrationDiagnostics,
    ) {
        if self.take(&ADDRESS_LISTS, nodes) && self.allows_nobody() {
            diagnostics.report(
                "`allow #null` together with a `block` refused every client in Ferron 2. In \
                 Ferric 3, only the addresses in `block` are refused.",
            );
        }
        if self.take(&AUTH_TO, nodes) {
            self.write_auth_to(statements);
        }
        if self.take(&CGI, nodes) {
            self.write_cgi(statements, diagnostics);
        }
        if self.take(&[TRUST_X_FORWARDED_FOR], nodes) {
            self.write_client_ip_from_header(statements, diagnostics);
        }
    }

    pub(crate) const fn enter_host(&mut self) {
        self.next_block = NextBlock::PartOfHost;
    }

    /// Replaces the directives in `names` with those of `nodes`, and returns whether
    /// there are any.
    fn take(&mut self, names: &[&'static str], nodes: &[Node<'static>]) -> bool {
        let mut has_any = false;
        for &name in names {
            let own = nodes.iter().filter(|node| node.name() == name);
            let own: Vec<_> = own.cloned().collect();
            if !own.is_empty() {
                self.nearest.insert(name, own);
                has_any = true;
            }
        }
        has_any
    }

    fn all(&self, name: &str) -> &[Node<'static>] {
        self.nearest.get(name).map_or(&[], Vec::as_slice)
    }

    /// Whether the flag `name` is on. A directive without a value means `#true`.
    fn is_on(&self, name: &str) -> bool {
        self.all(name).last().is_some_and(|node| {
            first_value(node).is_none_or(|value| matches!(value, kdlite::dom::Value::Bool(true)))
        })
    }

    /// Whether an `allow` without addresses counts. In Ferron 2, it did only next to
    /// a `block`.
    fn allows_nobody(&self) -> bool {
        let has_address = |name| {
            let mut entries = self.all(name).iter().flat_map(|node| &node.entries);
            entries.any(|entry| text(&entry.value).is_some())
        };
        !self.all("allow").is_empty() && !has_address("allow") && has_address("block")
    }

    fn write_auth_to(&mut self, statements: &mut Vec<Statement>) {
        // In Ferron 2, only the last backend counts.
        let backend = self.all("auth_to").last();
        let Some((node, url)) = backend.and_then(|node| Some((node, text(first_value(node)?)?)))
        else {
            // `#null` turns off the one of the outer blocks.
            if self.has_auth_to {
                statements.push(directive("auth_to", vec![boolean(false)], None));
                self.has_auth_to = false;
            }
            return;
        };
        let mut options = Vec::new();
        if let Some(path) = text_property(node, "unix") {
            options.push(directive("unix", vec![string(&path)], None));
        }
        if let Some(kdlite::dom::Value::Integer(limit)) = property(node, "limit") {
            let limit = i64::try_from(*limit).unwrap_or(i64::MAX);
            options.push(directive(
                "limit",
                vec![Value::Integer(limit, NOWHERE)],
                None,
            ));
        }
        match property(node, "idle_timeout") {
            Some(kdlite::dom::Value::Integer(milliseconds)) => {
                let seconds = (milliseconds / 1000).max(1);
                let timeout = vec![string(&format!("{seconds}s"))];
                options.push(directive("idle_timeout", timeout, None));
            }
            Some(kdlite::dom::Value::Null) => {
                options.push(directive("idle_timeout", vec![boolean(false)], None));
            }
            Some(
                kdlite::dom::Value::String(_)
                | kdlite::dom::Value::Float(_)
                | kdlite::dom::Value::Bool(_),
            )
            | None => {}
        }
        if self.is_on("auth_to_no_verification") {
            options.push(directive("no_verification", vec![boolean(true)], None));
        }
        let headers = self
            .all("auth_to_copy")
            .iter()
            .flat_map(|node| &node.entries);
        let headers = headers.filter_map(|entry| text(&entry.value));
        let headers: Vec<Value> = headers.map(|header| string(&header)).collect();
        if !headers.is_empty() {
            options.push(directive("copy", headers, None));
        }
        if self.has_auth_to {
            // Ferron 2 asked only the backend of the innermost block.
            statements.push(directive("auth_to", vec![boolean(false)], None));
        }
        let block = (!options.is_empty()).then(|| {
            let mut block = empty_block();
            block.statements = options.into_iter().map(ListedStatement::from).collect();
            block
        });
        statements.push(directive("auth_to", vec![string(&url)], block));
        self.has_auth_to = true;
    }

    fn write_cgi(
        &mut self,
        statements: &mut Vec<Statement>,
        diagnostics: &mut MigrationDiagnostics,
    ) {
        if !self.is_on("cgi") {
            if self.has_cgi {
                statements.push(directive("cgi", vec![boolean(false)], None));
                self.has_cgi = false;
            }
            return;
        }
        let mut block = empty_block();
        for node in self.all("cgi_extension") {
            let extensions = node.entries.iter().filter_map(|entry| text(&entry.value));
            let extensions =
                extensions.map(|name| directive("extension", vec![string(&name)], None));
            block
                .statements
                .extend(extensions.map(ListedStatement::from));
        }
        for node in self.all("cgi_interpreter") {
            let args = node.entries.iter().map(|entry| {
                // `#null` turns the interpreter off.
                text(&entry.value).map_or(boolean(false), |arg| string(&arg))
            });
            let interpreter = directive("interpreter", args.collect(), None);
            block.statements.push(interpreter.into());
        }
        for node in self.all("cgi_environment") {
            let mut args = node.entries.iter().map(|entry| text(&entry.value));
            if let (Some(Some(name)), Some(Some(value))) = (args.next(), args.next()) {
                let args = vec![string(&name), string(&value)];
                block
                    .statements
                    .push(directive("environment", args, None).into());
            } else {
                diagnostics.warn(
                    "Directive 'cgi_environment' was ignored because it is missing a name or value.",
                );
            }
        }
        statements.push(directive("cgi", Vec::new(), Some(block)));
        self.has_cgi = true;
    }

    fn write_client_ip_from_header(
        &mut self,
        statements: &mut Vec<Statement>,
        diagnostics: &mut MigrationDiagnostics,
    ) {
        let is_on = self.is_on(TRUST_X_FORWARDED_FOR);
        if !is_on && !self.has_client_ip_from_header {
            return;
        }
        if self.next_block == NextBlock::PartOfHost {
            diagnostics.report(
                "Ferric 3 refuses the `client_ip_from_header` that `trust_x_forwarded_for` in a \
                 `location`, `if` or `if_not` block became. It can only be for a whole host. Move it \
                 there, or remove it, and review the address lists of the host.",
            );
        }
        // Without a `trusted_proxy`, Ferric 3 ignores the header.
        let block = is_on.then(|| {
            let mut block = empty_block();
            let everyone = vec![string("0.0.0.0/0"), string("::/0")];
            block
                .statements
                .push(directive("trusted_proxy", everyone, None).into());
            block
        });
        let header = vec![string("x-forwarded-for")];
        statements.push(directive("client_ip_from_header", header, block));
        self.has_client_ip_from_header = is_on;
    }
}

fn directive(name: &str, args: Vec<Value>, block: Option<Block>) -> Statement {
    Statement::Directive(Directive {
        name: name.to_owned(),
        args,
        block,
        span: NOWHERE,
    })
}

fn string(value: &str) -> Value {
    Value::String(value.to_owned(), NOWHERE)
}

const fn boolean(value: bool) -> Value {
    Value::Boolean(value, NOWHERE)
}
