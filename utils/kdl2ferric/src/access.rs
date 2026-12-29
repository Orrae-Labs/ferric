//! Logins and address lists, which Ferron 2 sets with properties of `status` and
//! Ferric 3 with `basic_auth`, `block` and `allow`.
//!
//! In Ferron 2, the nearest block with a directive replaces the outer ones. In
//! Ferric 3, the users and addresses of all blocks add up, and a named host does
//! not get them from `*`. What would let more clients in is reported.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::net::IpAddr;

use ferricconf::{
    Block, Directive, ListedStatement, MatchBlock, MatcherExpression, Operand, Operator, Span,
    Statement, Value,
};
use kdlite::dom::Node;

use crate::addresses::canonical_address;
use crate::hosts;
use crate::inherited::Inherited;
use crate::translate::{MigrationDiagnostics, empty_block};

const NOWHERE: Span = Span { line: 0, column: 0 };

/// Directives about access whose Ferric 3 form a named host does not get from `*`.
const LOST_IN_NAMED_HOSTS: [&str; 14] = [
    "allow",
    "auth_to",
    "auth_to_copy",
    "auth_to_no_verification",
    "block",
    "cgi",
    "cgi_environment",
    "cgi_extension",
    "cgi_interpreter",
    "directory_listing",
    "forward_proxy",
    "forward_proxy_auth",
    "status",
    "trust_x_forwarded_for",
];

/// Other directives that decide who gets what. Overlapping blocks can differ in them.
const OTHER_ACCESS_DIRECTIVES: [&str; 3] = ["abort", "disable_url_sanitizer", "user"];

/// The directives of a block and of those in it, by name.
type Settings = BTreeMap<String, Vec<String>>;

#[derive(Clone)]
struct User {
    name: String,
    hash: String,
}

/// A `status 401` or `forward_proxy_auth` directive.
#[derive(Clone)]
struct Login {
    kind: LoginKind,
    /// The names in `users`, if only these may log in.
    only: Option<Vec<String>>,
    realm: Option<String>,
    has_brute_force_protection: bool,
    /// The requests that need a login. All, if this is empty.
    filters: Vec<Filter>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LoginKind {
    Status,
    ForwardProxy,
}

/// The `url` or `regex` of a `status` directive.
#[derive(Clone, PartialEq, Eq)]
enum Filter {
    Url(String),
    Regex(String),
}

/// What a block gets from the blocks around it.
#[derive(Clone, Default)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct Access {
    /// The `user` directives that count in Ferron 2.
    users: Vec<User>,
    logins: Vec<Login>,
    /// Users that can log in with the `basic_auth` of an outer block in Ferric 3.
    admitted: HashSet<String>,
    /// Addresses in the `allow` of an outer block in Ferric 3.
    allowed: Vec<String>,
    inherited: Inherited,
    /// Whether `trust_x_forwarded_for` is on for some of the requests to the host.
    trusts_forwarded_addresses: bool,
    /// The conditions of the `if` and `if_not` blocks for these requests.
    used_conditions: HashSet<String>,
}

/// A block that is for some of the requests of the block around it.
#[derive(PartialEq, Eq)]
enum Scope {
    If(String),
    IfNot(String),
    /// Its [`hosts::path`].
    Location(String),
}

/// The settings for the whole server.
#[derive(Default)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ServerAccess {
    globals: Vec<Node<'static>>,
    /// The content of `*` and `*:port` blocks.
    every_host: Vec<(Option<u16>, Vec<Node<'static>>)>,
    has_login_in_host: bool,
    /// Each host, and whether its block has access directives.
    hosts: Vec<(String, bool)>,
    /// The two values of [`Access`] for all hosts, as they all use the conditions in
    /// `globals`.
    trusts_forwarded_addresses: bool,
    used_conditions: HashSet<String>,
}

impl ServerAccess {
    pub(crate) fn add(&mut self, name: &str, nodes: &[Node<'static>]) {
        if name == "globals" {
            self.globals.extend(nodes.iter().cloned());
            return;
        }
        self.has_login_in_host |= has_login_at_any_depth(nodes);
        for EveryHost { port } in name.split(',').filter_map(parse_every_host) {
            self.every_host.push((port, nodes.to_vec()));
        }
        self.trusts_forwarded_addresses |= trusts_forwarded_addresses_at_any_depth(nodes);
        add_used_conditions(nodes, &mut self.used_conditions);
        let has_access = !access_settings(nodes).is_empty();
        let hosts = name.split(',').map(|name| (name.to_owned(), has_access));
        self.hosts.extend(hosts);
    }

    /// Reports the hosts for which Ferron 2 could use another block, as it looked
    /// for the port and the IP address of the server first, and then for the name.
    pub(crate) fn report_hosts_without_port(&self, diagnostics: &mut MigrationDiagnostics) {
        let every_host = self.every_host.iter().map(|(_, nodes)| nodes);
        let all = every_host.chain([&self.globals]).flatten();
        let ports =
            all.filter(|node| matches!(node.name(), "default_http_port" | "default_https_port"));
        let mut default_ports = vec![80, 443];
        default_ports.extend(ports.filter_map(|node| match first_value(node) {
            Some(kdlite::dom::Value::Integer(port)) => u16::try_from(*port).ok(),
            _ => None,
        }));
        let is_every_host_restricted = self
            .hosts
            .iter()
            .any(|(name, has_access)| *has_access && parse_every_host(name).is_some());
        for (name, has_access) in &self.hosts {
            if parse_every_host(name).is_some() || port_of(name).is_some() {
                continue;
            }
            let other = self.hosts.iter().find(|(other, has_other_access)| {
                let is_first = port_of(other).map_or_else(
                    || is_address(other) && !is_address(name),
                    |port| default_ports.contains(&port),
                );
                is_first && (*has_access || *has_other_access || is_every_host_restricted)
            });
            if let Some((other, _)) = other {
                diagnostics.report(&format!(
                    "In Ferron 2, a request for `{name}` could get the settings of `{other}` or `*`, \
                     as blocks with a port or an IP address came first. In Ferric 3, it gets those \
                     of `{name}`. Compare the access rules of these blocks."
                ));
            }
        }
    }

    /// The nodes of the block `name`, with those from `*` that Ferric 3 would not
    /// use for it, and the settings around it.
    pub(crate) fn host(
        &self,
        name: &str,
        mut nodes: Vec<Node<'static>>,
        diagnostics: &mut MigrationDiagnostics,
    ) -> (Vec<Node<'static>>, Access) {
        let mut access = Access::default();
        let every_host = self.every_host.iter().map(|(_, nodes)| nodes.as_slice());
        access.trusts_forwarded_addresses = every_host
            .chain([self.globals.as_slice(), nodes.as_slice()])
            .any(trusts_forwarded_addresses_at_any_depth);
        add_used_conditions(&nodes, &mut access.used_conditions);
        if name == "globals" {
            access.trusts_forwarded_addresses = self.trusts_forwarded_addresses;
            access.used_conditions.clone_from(&self.used_conditions);
            // The users are for the hosts that ask for a login.
            if self.has_login_in_host && logins(&nodes).is_empty() {
                nodes.retain(|node| node.name() != "user");
            }
            return (nodes, access);
        }
        let globals = logins(&self.globals);
        access.users = users(&self.globals);
        if !globals.is_empty() || !self.has_login_in_host {
            access.admitted = accepted_users(&globals, &access.users);
        }
        access.logins = globals;
        access.allowed = allowed_addresses(&self.globals);
        // The conversion of `globals` writes them.
        access.inherited.enter(
            &self.globals,
            &mut Vec::new(),
            &mut MigrationDiagnostics::new(),
        );

        let mut ports: Vec<Option<u16>> = name.split(',').map(port_of).collect();
        ports.dedup();
        let is_every_host = name.split(',').any(|name| parse_every_host(name).is_some());
        // Ferron 2 looked into `*:port` first, then into `*`.
        let layers_for = |port: Option<u16>| {
            let of_port = self
                .every_host
                .iter()
                .filter(move |(other, _)| *other == port);
            let of_all = self.every_host.iter().filter(|(other, _)| other.is_none());
            [
                of_port.flat_map(|(_, nodes)| nodes).collect::<Vec<_>>(),
                of_all.flat_map(|(_, nodes)| nodes).collect::<Vec<_>>(),
            ]
        };
        let own: HashSet<String> = nodes.iter().map(|node| node.name().to_owned()).collect();
        let inherited = |directive: &str, port: Option<u16>| -> Vec<Node<'static>> {
            layers_for(port)
                .into_iter()
                .map(|layer| {
                    let layer = layer.into_iter().filter(|node| node.name() == directive);
                    layer.cloned().collect::<Vec<_>>()
                })
                .find(|found| !found.is_empty())
                .unwrap_or_default()
        };
        let first_port = ports.first().copied().flatten();
        let from_every_host = inherited("user", first_port);
        if !from_every_host.is_empty() {
            access.users = users(&from_every_host);
        }
        if is_every_host && ports == [None] {
            if self.has_login_in_host && !has_login_at_any_depth(&nodes) && access.logins.is_empty()
            {
                nodes.retain(|node| node.name() != "user");
            }
            return (nodes, access);
        }
        for directive in LOST_IN_NAMED_HOSTS {
            if own.contains(directive) {
                continue;
            }
            let found = inherited(directive, first_port);
            if ports
                .iter()
                .any(|port| inherited(directive, *port) != found)
            {
                diagnostics.report(&format!(
                    "The hosts `{name}` get different `{directive}` settings from `*` in \
                         Ferron 2. All of them now have those of the first one. Review the access \
                         to these hosts."
                ));
            }
            // Ferric 3 uses any other `status` of `*` for named hosts.
            nodes.extend(found.into_iter().filter(|node| {
                directive != "status" || login(node).is_some() || has_address_list(node)
            }));
        }
        (nodes, access)
    }
}

impl Access {
    /// Writes the logins of a block with these `nodes`, and what `Inherited` has, and returns the settings
    /// for the blocks in it.
    pub(crate) fn enter(
        &self,
        nodes: &[Node<'static>],
        statements: &mut Vec<Statement>,
        diagnostics: &mut MigrationDiagnostics,
    ) -> Self {
        let mut inner = self.write(nodes, statements, diagnostics);
        inner.inherited.enter(nodes, statements, diagnostics);
        inner.inherited.enter_host();
        report_overlaps(nodes, diagnostics);
        inner
    }

    pub(crate) fn uses_condition(&self, name: &str) -> bool {
        self.used_conditions.contains(name)
    }

    pub(crate) const fn trusts_forwarded_addresses(&self) -> bool {
        self.trusts_forwarded_addresses
    }

    fn write(
        &self,
        nodes: &[Node<'static>],
        statements: &mut Vec<Statement>,
        diagnostics: &mut MigrationDiagnostics,
    ) -> Self {
        let mut inner = self.clone();
        let own_users = users(nodes);
        let has_own_users = !own_users.is_empty();
        if has_own_users {
            inner.users = own_users;
        }
        let own_logins = logins(nodes);
        let replaces = |kind: LoginKind| match kind {
            LoginKind::Status => nodes.iter().any(|node| node.name() == "status"),
            LoginKind::ForwardProxy => nodes.iter().any(|node| node.name() == "forward_proxy_auth"),
        };
        let lost = inner.logins.iter().find(|login| replaces(login.kind));
        if let Some(lost) = lost.filter(|_| own_logins.is_empty()) {
            diagnostics.report(&format!(
                "Ferric 3 asks for the login of `{}` in all inner blocks, also in one that has \
                     no login in Ferron 2.",
                lost.source()
            ));
        }
        inner.logins.retain(|login| !replaces(login.kind));
        inner.logins.extend(own_logins.iter().cloned());

        if !own_logins.is_empty() || (has_own_users && !inner.logins.is_empty()) {
            write_logins(
                &inner.logins,
                &inner.users,
                &self.admitted,
                statements,
                diagnostics,
            );
            inner
                .admitted
                .extend(accepted_users(&inner.logins, &inner.users));
        } else if has_own_users && !has_login_at_any_depth(nodes) {
            // Ferron 2 did not use these users. Whoever wrote them expects a login.
            diagnostics.report(
                "There is no `status 401` for the `user` directives of a block. Ferric 3 asks for \
                 a login for everything in this block. Remove the `basic_auth` if this is wrong.",
            );
            statements.push(basic_auth(
                &inner.users.iter().collect::<Vec<_>>(),
                None,
                true,
            ));
            inner.admitted.extend(accepted_users(&[], &inner.users));
        }

        report_moved_statuses(nodes, diagnostics);

        let own_allowed = allowed_addresses(nodes);
        if !own_allowed.is_empty() {
            if self
                .allowed
                .iter()
                .any(|address| !own_allowed.contains(address))
            {
                diagnostics.report(
                    "The addresses in an `allow` directive of an outer block are accepted in an \
                     inner block with an `allow` of its own, too. In Ferron 2, only those of the \
                     inner block were.",
                );
            }
            inner.allowed.extend(own_allowed);
        }
        inner
    }
}

/// Reports where Ferron 2 used one of several blocks in `nodes` for a request, and
/// Ferric 3 uses all of them, if they differ.
fn report_overlaps(nodes: &[Node<'static>], diagnostics: &mut MigrationDiagnostics) {
    let mut scopes: Vec<(Scope, Settings)> = Vec::new();
    for node in nodes {
        let Some(children) = &node.children else {
            continue;
        };
        let access = access_settings(&children.nodes);
        if node.name() == "error_config" && !access.is_empty() {
            diagnostics.report(&format!(
                "Review the access rules in the `handle_error` block that `error_config` became: {}.",
                names_of(access.keys())
            ));
        }
        let Some(scope) = Scope::of(node) else {
            continue;
        };
        let own = |node: &&Node<'static>| is_setting(node);
        let own: BTreeSet<_> = children.nodes.iter().filter(own).map(Node::name).collect();
        if !own.is_empty() && children.nodes.iter().any(|node| Scope::of(node).is_some()) {
            diagnostics.report(&format!(
                "In Ferron 2, the blocks in {scope} did not get its own settings. In Ferric 3, they \
                 do. Review the settings of these blocks: {}.",
                names_of(own.into_iter())
            ));
        }
        scopes.push((scope, settings(&children.nodes, &is_setting)));
    }
    for (index, (scope, settings)) in scopes.iter().enumerate() {
        for (other_scope, other) in scopes.iter().skip(index + 1) {
            if !scope.can_overlap(other_scope) || settings == other {
                continue;
            }
            let different = settings.keys().chain(other.keys());
            let different: BTreeSet<_> = different
                .filter(|name| settings.get(*name) != other.get(*name))
                .collect();
            diagnostics.report(&format!(
                "For a request that both {scope} and {other_scope} are for, Ferron 2 used only one \
                 of the two blocks. Ferric 3 uses both, and adds up users and addresses. Review \
                 their settings: {}.",
                names_of(different.into_iter())
            ));
        }
    }
}

fn names_of(names: impl Iterator<Item = impl std::fmt::Display>) -> String {
    let names: Vec<_> = names.map(|name| format!("`{name}`")).collect();
    names.join(", ")
}

fn is_access_directive(name: &str) -> bool {
    LOST_IN_NAMED_HOSTS.contains(&name) || OTHER_ACCESS_DIRECTIVES.contains(&name)
}

/// Whether `node` sets something for requests, unlike a `condition` or a block that
/// is for some of them.
fn is_setting(node: &Node<'static>) -> bool {
    !matches!(node.name(), "condition" | "error_config") && Scope::of(node).is_none()
}

fn access_settings(nodes: &[Node<'static>]) -> Settings {
    settings(nodes, &|node| is_access_directive(node.name()))
}

/// The directives in `nodes`, and in the blocks for some of the requests, that are
/// `wanted`.
fn settings(nodes: &[Node<'static>], wanted: &impl Fn(&Node<'static>) -> bool) -> Settings {
    let mut found = Settings::new();
    for node in nodes {
        if wanted(node) {
            let values = found.entry(node.name().to_owned()).or_default();
            values.push(description(node));
        } else if let (Some(scope), Some(children)) = (Scope::of(node), &node.children) {
            for (name, values) in settings(&children.nodes, wanted) {
                let values = values.into_iter().map(|value| format!("{scope} {value}"));
                found.entry(name).or_default().extend(values);
            }
        }
    }
    found
}

/// The content of `node`, without its layout.
fn description(node: &Node<'static>) -> String {
    let entries = node.entries.iter();
    let entries: Vec<_> = entries.map(|entry| (entry.key(), &entry.value)).collect();
    let children = node.children.iter().flat_map(|children| &children.nodes);
    let children: Vec<_> = children.map(description).collect();
    format!("{} {entries:?} {children:?}", node.name())
}

fn trusts_forwarded_addresses_at_any_depth(nodes: &[Node<'static>]) -> bool {
    nodes.iter().any(|node| {
        let is_off = matches!(first_value(node), Some(kdlite::dom::Value::Bool(false)));
        let is_on = node.name() == "trust_x_forwarded_for" && !is_off;
        let children = node.children.as_ref();
        is_on
            || children
                .is_some_and(|children| trusts_forwarded_addresses_at_any_depth(&children.nodes))
    })
}

/// Adds the conditions of the `if` and `if_not` blocks in `nodes` to `names`.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn add_used_conditions(nodes: &[Node<'static>], names: &mut HashSet<String>) {
    for node in nodes {
        if matches!(node.name(), "if" | "if_not") {
            names.extend(first_value(node).and_then(text));
        }
        if let Some(children) = &node.children {
            add_used_conditions(&children.nodes, names);
        }
    }
}

/// Whether `node` is a `location` that removes its path from the URL.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn is_location_without_base(node: &Node<'static>) -> bool {
    let removes_base = property(node, "remove_base");
    node.name() == "location" && matches!(removes_base, Some(kdlite::dom::Value::Bool(true)))
}

impl Scope {
    fn of(node: &Node<'static>) -> Option<Self> {
        let name = first_value(node).and_then(text)?;
        match node.name() {
            "if" => Some(Self::If(name)),
            "if_not" => Some(Self::IfNot(name)),
            "location" => Some(Self::Location(hosts::path(&name))),
            _ => None,
        }
    }

    fn can_overlap(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::If(name), Self::IfNot(other)) | (Self::IfNot(name), Self::If(other)) => {
                name != other
            }
            // The converted blocks exclude the requests for longer locations.
            (Self::Location(_), Self::Location(_)) => false,
            (Self::If(_), Self::If(_))
            | (Self::IfNot(_), Self::IfNot(_))
            | (Self::If(_) | Self::IfNot(_), Self::Location(_))
            | (Self::Location(_), Self::If(_) | Self::IfNot(_)) => true,
        }
    }
}

impl std::fmt::Display for Scope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::If(name) => write!(f, "`if \"{name}\"`"),
            Self::IfNot(name) => write!(f, "`if_not \"{name}\"`"),
            Self::Location(path) if path.is_empty() => write!(f, "`location \"/\"`"),
            Self::Location(path) => write!(f, "`location \"{path}\"`"),
        }
    }
}

/// Whether `path` is `base` or below it, both as [`hosts::path`] writes them.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn is_below(path: &str, base: &str) -> bool {
    path.strip_prefix(base)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// The names of the `users` that can log in with the `basic_auth` for `logins`.
fn accepted_users(logins: &[Login], users: &[User]) -> HashSet<String> {
    let is_accepted =
        |user: &&User| logins.is_empty() || logins.iter().any(|login| login.accepts(&user.name));
    let users = users.iter().filter(is_accepted);
    users.map(|user| user.name.clone()).collect()
}

impl Login {
    fn accepts(&self, name: &str) -> bool {
        let only = self.only.as_ref();
        only.is_none_or(|names| names.iter().any(|other| other == name))
    }

    /// The directive in the Ferron 2 configuration.
    fn source(&self) -> String {
        let name = match self.kind {
            LoginKind::Status => "status 401",
            LoginKind::ForwardProxy => "forward_proxy_auth",
        };
        let users = self.only.as_ref();
        let users = users.map(|names| format!(" users=\"{}\"", names.join(",")));
        format!("{name}{}", users.unwrap_or_default())
    }
}

/// The host `*` or `*:port`.
struct EveryHost {
    port: Option<u16>,
}

fn parse_every_host(name: &str) -> Option<EveryHost> {
    let port = port_of(name);
    let host = match port {
        Some(_) => name.rsplit_once(':').map_or(name, |(host, _)| host),
        None => name,
    };
    (host == "*" || host.is_empty()).then_some(EveryHost { port })
}

fn is_address(name: &str) -> bool {
    let address = name
        .strip_prefix('[')
        .and_then(|name| name.strip_suffix(']'));
    address.unwrap_or(name).parse::<IpAddr>().is_ok()
}

fn port_of(name: &str) -> Option<u16> {
    // An IPv6 address without a port has colons, too.
    if name.parse::<IpAddr>().is_ok() {
        return None;
    }
    name.rsplit_once(':')?.1.parse().ok()
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn text(value: &kdlite::dom::Value<'_>) -> Option<String> {
    match value {
        kdlite::dom::Value::String(text) => Some(text.to_string()),
        kdlite::dom::Value::Integer(_)
        | kdlite::dom::Value::Float(_)
        | kdlite::dom::Value::Bool(_)
        | kdlite::dom::Value::Null => None,
    }
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn property<'node>(
    node: &'node Node<'static>,
    name: &str,
) -> Option<&'node kdlite::dom::Value<'static>> {
    let mut entries = node
        .entries
        .iter()
        .filter(|entry| entry.key() == Some(name));
    entries.next_back().map(|entry| &entry.value)
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn text_property(node: &Node<'static>, name: &str) -> Option<String> {
    property(node, name).and_then(text)
}

fn users(nodes: &[Node<'static>]) -> Vec<User> {
    let directives = nodes.iter().filter(|node| node.name() == "user");
    directives
        .filter_map(|node| {
            let mut values = node.entries.iter().filter_map(|entry| text(&entry.value));
            Some(User {
                name: values.next()?,
                hash: values.next()?,
            })
        })
        .collect()
}

fn logins(nodes: &[Node<'static>]) -> Vec<Login> {
    nodes.iter().filter_map(login).collect()
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn first_value<'node>(
    node: &'node Node<'static>,
) -> Option<&'node kdlite::dom::Value<'static>> {
    let mut values = node.entries.iter().filter(|entry| entry.key().is_none());
    values.next().map(|entry| &entry.value)
}

/// The code of a `status`. The tool also takes `status code=403`, which Ferron 2
/// refused.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn status_code(node: &Node<'static>) -> Option<i128> {
    match first_value(node).or_else(|| property(node, "code"))? {
        kdlite::dom::Value::Integer(code) => Some(*code),
        kdlite::dom::Value::Float(_)
        | kdlite::dom::Value::String(_)
        | kdlite::dom::Value::Bool(_)
        | kdlite::dom::Value::Null => None,
    }
}

fn login(node: &Node<'static>) -> Option<Login> {
    let kind = match node.name() {
        "status" if status_code(node) == Some(401) => LoginKind::Status,
        "forward_proxy_auth"
            if matches!(
                first_value(node),
                None | Some(kdlite::dom::Value::Bool(true))
            ) =>
        {
            LoginKind::ForwardProxy
        }
        _ => return None,
    };
    let names = text_property(node, "users");
    Some(Login {
        kind,
        only: names.map(|names| names.split(',').map(str::to_owned).collect()),
        realm: text_property(node, "realm"),
        has_brute_force_protection: !matches!(
            property(node, "brute_protection"),
            Some(kdlite::dom::Value::Bool(false))
        ),
        filters: match kind {
            LoginKind::Status => filters(node),
            LoginKind::ForwardProxy => Vec::new(),
        },
    })
}

fn has_login_at_any_depth(nodes: &[Node<'static>]) -> bool {
    nodes.iter().any(|node| {
        let children = Scope::of(node).and(node.children.as_ref());
        login(node).is_some()
            || children.is_some_and(|children| has_login_at_any_depth(&children.nodes))
    })
}

/// The `url` and `regex` of a `status` directive. Either is enough in Ferron 2.
fn filters(node: &Node<'static>) -> Vec<Filter> {
    let url = text_property(node, "url").map(Filter::Url);
    let regex = text_property(node, "regex").map(Filter::Regex);
    url.into_iter().chain(regex).collect()
}

/// Writes `match` blocks for the requests that one of the `filters` is for, and
/// returns their names.
fn write_matchers(filters: &[Filter], statements: &mut Vec<Statement>) -> Vec<String> {
    let mut names = Vec::new();
    for filter in filters {
        // Ferron 2 had resolved `..` when it looked at the regular expression, and
        // the path can have a query there. Only `request.uri` has the query, and
        // only `request.uri.path` is resolved.
        let (variables, pattern, op): (&[&[&str]], _, _) = match filter {
            Filter::Url(url) => (
                &[&["request", "uri", "path"]],
                decoded_path(url),
                Operator::Eq,
            ),
            Filter::Regex(regex) => (
                &[&["request", "uri", "path"], &["request", "uri"]],
                regex.clone(),
                Operator::Regex,
            ),
        };
        for variable in variables {
            let name = format!("ferric2__status_{:x}", rand::random::<u64>());
            let variable = variable.iter().map(ToString::to_string).collect();
            statements.push(Statement::MatchBlock(MatchBlock {
                matcher: name.clone(),
                expr: vec![MatcherExpression {
                    left: Operand::Identifier(variable, NOWHERE),
                    right: Operand::String(pattern.clone(), NOWHERE),
                    op,
                    span: NOWHERE,
                }],
                span: NOWHERE,
            }));
            names.push(name);
        }
    }
    names
}

/// The value of `request.uri.path` in Ferric 3 for a request with the path `url`:
/// it is decoded, slashes next to each other are one, and bytes that are not UTF-8
/// are U+FFFD.
fn decoded_path(url: &str) -> String {
    let bytes = urlencoding::decode_binary(url.as_bytes());
    let mut decoded = String::with_capacity(bytes.len());
    for character in String::from_utf8_lossy(&bytes).chars() {
        if character != '/' || !decoded.ends_with('/') {
            decoded.push(character);
        }
    }
    decoded
}

/// Puts `content` into an `if` (or `if_not`) block for each of the `matchers`.
fn conditional(name: &str, matcher: &str, content: Vec<Statement>) -> Statement {
    let mut block = empty_block();
    block.statements = content.into_iter().map(ListedStatement::from).collect();
    directive(
        name,
        vec![Value::String(matcher.to_owned(), NOWHERE)],
        Some(block),
    )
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

fn basic_auth(users: &[&User], realm: Option<&str>, has_brute_force_protection: bool) -> Statement {
    let mut block = empty_block();
    if let Some(realm) = realm {
        let realm = directive("realm", vec![string(realm)], None);
        block.statements.push(realm.into());
    }
    // It is on by default in Ferric 3.
    if !has_brute_force_protection {
        let off = vec![Value::Boolean(false, NOWHERE)];
        block
            .statements
            .push(directive("brute_force_protection", off, None).into());
    }
    let mut list = empty_block();
    let entries = users.iter();
    list.statements = entries
        .map(|user| directive(&user.name, vec![string(&user.hash)], None).into())
        .collect();
    block
        .statements
        .push(directive("users", Vec::new(), Some(list)).into());
    directive("basic_auth", Vec::new(), Some(block))
}

/// The `basic_auth` for `login`, or what refuses the requests if nobody can log
/// in: Ferric 3 needs a user in each `basic_auth`.
fn login_statements(
    login: &Login,
    users: &[&User],
    diagnostics: &mut MigrationDiagnostics,
) -> Vec<Statement> {
    if !users.is_empty() {
        let realm = login.realm.as_deref();
        return vec![basic_auth(users, realm, login.has_brute_force_protection)];
    }
    let consequence = match login.kind {
        LoginKind::Status => "Ferric 3 refuses all these requests with the status 401",
        LoginKind::ForwardProxy => "The forward proxy is off",
    };
    diagnostics.report(&format!(
        "Nobody can log in for `{}`: there is no `user` directive for it in the \
             configuration. {consequence}.",
        login.source()
    ));
    // Without this, the forward proxy could answer before the `status`.
    let off = vec![Value::Boolean(false, NOWHERE)];
    let mut statements = vec![directive("forward_proxy", off, None)];
    if login.kind == LoginKind::Status {
        let code = vec![Value::Integer(401, NOWHERE)];
        statements.push(directive("status", code, None));
    }
    statements
}

/// Writes a `basic_auth` for each of the `logins`. In Ferron 2, a request that
/// several of them are for needs a user that all of them accept.
fn write_logins(
    logins: &[Login],
    users: &[User],
    admitted: &HashSet<String>,
    statements: &mut Vec<Statement>,
    diagnostics: &mut MigrationDiagnostics,
) {
    let (general, filtered): (Vec<&Login>, Vec<&Login>) =
        logins.iter().partition(|login| login.filters.is_empty());
    let for_all: Vec<&User> = users
        .iter()
        .filter(|user| general.iter().all(|login| login.accepts(&user.name)))
        .collect();
    let names = |users: &[&User]| -> HashSet<String> {
        users.iter().map(|user| user.name.clone()).collect()
    };

    // The matchers of the requests with fewer users than the others.
    let mut exceptions = Vec::new();
    let mut accepted = Vec::new();
    for login in filtered {
        let own: Vec<&User> = for_all
            .iter()
            .copied()
            .filter(|user| login.accepts(&user.name))
            .collect();
        if !general.is_empty() && own.len() == for_all.len() {
            continue;
        }
        let content = login_statements(login, &own, diagnostics);
        let matchers = write_matchers(&login.filters, statements);
        for matcher in &matchers {
            statements.push(conditional("if", matcher, content.clone()));
        }
        exceptions.extend(matchers);
        accepted.push((login, names(&own)));
    }
    // A `status 401` is for all requests, `forward_proxy_auth` only for some.
    let strictest = general
        .iter()
        .min_by_key(|login| (login.kind != LoginKind::Status, login.only.is_none()));
    if let Some(strictest) = strictest {
        let for_proxy = general
            .iter()
            .filter(|login| login.kind == LoginKind::ForwardProxy);
        for login in for_proxy.filter(|_| !for_all.is_empty()) {
            diagnostics.report(&format!(
                "`{}` became `basic_auth`, which asks for a login for ordinary requests, too, \
                     not only for those to the forward proxy.",
                login.source()
            ));
        }
        let content = login_statements(strictest, &for_all, diagnostics);
        // Ferric 3 adds up the users of all blocks for a request.
        let content = exceptions.iter().fold(content, |content, matcher| {
            vec![conditional("if_not", matcher, content)]
        });
        statements.extend(content);
        accepted.push((strictest, names(&for_all)));
    }

    for (login, names) in &accepted {
        if admitted.iter().any(|name| !names.contains(name)) {
            report_extra_users(login, "an outer block", diagnostics);
        }
    }
    let with_filters: Vec<_> = accepted
        .iter()
        .filter(|(login, _)| !login.filters.is_empty())
        .collect();
    for (index, (login, names)) in with_filters.iter().enumerate() {
        let others = with_filters.iter().skip(index + 1);
        if others.into_iter().any(|(other, others)| {
            can_match_same_request(&login.filters, &other.filters) && others != names
        }) {
            report_extra_users(login, "another `status 401` for the same path", diagnostics);
        }
    }
}

/// Reports `status` directives on the other side of a login than in Ferron 2, which went
/// through them in order. Ferric 3 redirects before it asks for a login, and gives content,
/// which is a success or a body, only after it.
fn report_moved_statuses(nodes: &[Node<'static>], diagnostics: &mut MigrationDiagnostics) {
    let logins: Vec<(usize, Login)> = nodes
        .iter()
        .enumerate()
        .filter(|(_, node)| node.name() == "status")
        .filter_map(|(position, node)| Some((position, login(node)?)))
        .collect();
    let has_auth_backend = nodes
        .iter()
        .any(|node| node.name() == "auth_to" && first_value(node).and_then(text).is_some());
    for (position, node) in nodes.iter().enumerate() {
        let Some((code, kind)) = answer(node) else {
            continue;
        };
        let own = filters(node);
        let mut same_requests = logins
            .iter()
            .filter(|(_, login)| can_match_same_request(&own, &login.filters));
        match kind {
            AnswerKind::Content => {
                if has_auth_backend {
                    diagnostics.report(&format!(
                        "Ferric 3 asks the backend of `auth_to` before it answers with `status \
                         {code}`. If everyone should get it, move it to a `location` with \
                         `auth_to false`."
                    ));
                }
                let needed_login = logins.iter().any(|(other, login)| {
                    *other < position && (login.filters.is_empty() || login.filters == own)
                });
                if needed_login {
                    continue;
                }
                if let Some((_, login)) = same_requests.find(|(other, _)| *other > position) {
                    diagnostics.report(&format!(
                        "Ferric 3 asks for the login of `{}` before it answers with `status \
                         {code}`. In Ferron 2, everyone got it. If it is public, move it to a \
                         `location` with `basic_auth false`.",
                        login.source()
                    ));
                }
            }
            AnswerKind::Redirect => {
                if let Some((_, login)) = same_requests.find(|(other, _)| *other < position) {
                    diagnostics.report(&format!(
                        "Ferric 3 answers with `status {code}` before it asks for the login of \
                         `{}`. In Ferron 2, only clients that had logged in got it.",
                        login.source()
                    ));
                }
                report_redirect_of_inner_logins(code, &own, nodes, diagnostics);
            }
            AnswerKind::Denial => {}
        }
    }
}

/// Reports a redirect with `code` for the requests of `redirected`, if a block in `nodes` asks
/// for a login. The `status 401` replaced the redirect in Ferron 2, and Ferric 3 uses both.
fn report_redirect_of_inner_logins(
    code: i128,
    redirected: &[Filter],
    nodes: &[Node<'static>],
    diagnostics: &mut MigrationDiagnostics,
) {
    for node in nodes {
        let (Some(scope), Some(children)) = (Scope::of(node), &node.children) else {
            continue;
        };
        let can_be_inside = match &scope {
            Scope::Location(path) => {
                redirected.is_empty()
                    || redirected.iter().any(|filter| match filter {
                        Filter::Url(url) => is_below(&decoded_path(url), &decoded_path(path)),
                        Filter::Regex(_) => true,
                    })
            }
            Scope::If(_) | Scope::IfNot(_) => true,
        };
        if can_be_inside && has_status_login_at_any_depth(&children.nodes) {
            diagnostics.report(&format!(
                "Ferric 3 answers with the `status {code}` around {scope} before it asks for the \
                 login of `status 401` in this block. Ferron 2 did not use this `status {code}` \
                 there."
            ));
        }
    }
}

fn has_status_login_at_any_depth(nodes: &[Node<'static>]) -> bool {
    nodes.iter().any(|node| {
        let children = Scope::of(node).and(node.children.as_ref());
        login(node).is_some_and(|login| login.kind == LoginKind::Status)
            || children.is_some_and(|children| has_status_login_at_any_depth(&children.nodes))
    })
}

/// What a `status` other than a login does in Ferric 3.
enum AnswerKind {
    /// A success or a body, which needs the login.
    Content,
    Redirect,
    Denial,
}

/// The code of a `status` that is written as one, and what it does.
fn answer(node: &Node<'static>) -> Option<(i128, AnswerKind)> {
    if node.name() != "status" || has_address_list(node) {
        return None;
    }
    let code = status_code(node).filter(|code| *code != 401)?;
    // The conversion leaves out a body that is not a string.
    let kind = if (200..300).contains(&code) || text_property(node, "body").is_some() {
        AnswerKind::Content
    } else if code < 400 {
        AnswerKind::Redirect
    } else {
        AnswerKind::Denial
    };
    Some((code, kind))
}

/// Whether a request can be for both of two `status` directives with these filters.
fn can_match_same_request(filters: &[Filter], others: &[Filter]) -> bool {
    filters.is_empty()
        || others.is_empty()
        || filters.iter().any(|filter| {
            others.iter().any(|other| match (filter, other) {
                (Filter::Url(url), Filter::Url(other)) => decoded_path(url) == decoded_path(other),
                (Filter::Regex(_), _) | (_, Filter::Regex(_)) => true,
            })
        })
}

fn report_extra_users(login: &Login, place: &str, diagnostics: &mut MigrationDiagnostics) {
    diagnostics.report(&format!(
        "Every configured user of {place} is accepted for `{}`, too, as Ferric 3 adds up the \
             users of all `basic_auth` blocks for a request.",
        login.source()
    ));
}

/// The addresses of `allow` directives, and of `status 403 allowed=` ones that
/// become `allow`.
fn allowed_addresses(nodes: &[Node<'static>]) -> Vec<String> {
    let mut addresses = Vec::new();
    for node in nodes {
        match node.name() {
            "allow" => addresses.extend(
                node.entries
                    .iter()
                    .filter_map(|entry| Some(canonical_address(&text(&entry.value)?).0)),
            ),
            "status" if becomes_allow(node, nodes) => {
                addresses.extend(address_list(node, "allowed").unwrap_or_default());
            }
            _ => {}
        }
    }
    addresses
}

fn has_address_list(node: &Node<'static>) -> bool {
    property(node, "allowed").is_some() || property(node, "not_allowed").is_some()
}

/// The addresses in a property of `status`. Ferron 2 ignored invalid ones.
fn address_list(node: &Node<'static>, name: &str) -> Option<Vec<String>> {
    let list = text_property(node, name)?;
    let addresses = list.split(',').filter_map(|address| {
        // Ferron 2 took only the IPv6 address for this name.
        if address == "localhost" {
            return Some("::1".to_owned());
        }
        let (ip, prefix) = match address.split_once('/') {
            Some((ip, prefix)) => (ip, Some(prefix)),
            None => (address, None),
        };
        let is_valid = ip.parse::<IpAddr>().is_ok()
            && prefix.is_none_or(|prefix| prefix.parse::<u8>().is_ok());
        is_valid.then(|| canonical_address(address).0)
    });
    Some(addresses.collect())
}

fn is_403(node: &Node<'static>) -> bool {
    node.name() == "status" && status_code(node) == Some(403)
}

/// Whether an `allow` has the same effect as this `status`. All `allow`
/// directives for a request add up, so there can be only one.
fn becomes_allow(node: &Node<'static>, nodes: &[Node<'static>]) -> bool {
    let is_allow = |node: &&Node<'static>| {
        node.name() == "allow" || (is_403(node) && property(node, "allowed").is_some())
    };
    is_403(node)
        && property(node, "not_allowed").is_none()
        && address_list(node, "allowed").is_some_and(|addresses| !addresses.is_empty())
        && nodes.iter().filter(is_allow).count() == 1
}

/// Translates a `status` with `allowed` or `not_allowed`. Returns `false` if it has
/// to be written as a `status` for all addresses.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn translate_address_status(
    node: &Node<'static>,
    code: i128,
    nodes: &[Node<'static>],
    outer: &Access,
    statements: &mut Vec<Statement>,
    diagnostics: &mut MigrationDiagnostics,
) -> bool {
    if !has_address_list(node) {
        return false;
    }
    if code == 401 {
        diagnostics.report(
            "`allowed` and `not_allowed` of `status 401` were left out: Ferric 3 asks clients from \
             all addresses for a login.",
        );
        return false;
    }
    let (name, addresses) = if becomes_allow(node, nodes) && outer.allowed.is_empty() {
        ("allow", address_list(node, "allowed"))
    } else if is_403(node) && property(node, "not_allowed").is_some() {
        if property(node, "allowed").is_some() {
            diagnostics.report("`status 403` with `allowed` and `not_allowed` became `block`: Ferric 3 refuses all \
                 addresses in `not_allowed`, also those in `allowed`.",
            );
        }
        ("block", address_list(node, "not_allowed"))
    } else {
        diagnostics.report(&format!(
            "`allowed` and `not_allowed` of `status {code}` were left out: Ferric 3 sends this \
                 status to clients from all addresses."
        ));
        return false;
    };
    if property(node, "body").is_some() {
        diagnostics.report(&format!(
            "The `body` of a `status 403` that became `{name}` was left out."
        ));
    }
    let addresses: Vec<Value> = addresses.iter().flatten().map(|a| string(a)).collect();
    if addresses.is_empty() {
        // Ferron 2 did not use this `status` for any client.
        return true;
    }
    let filters = filters(node);
    let content = directive(name, addresses, None);
    if filters.is_empty() {
        statements.push(content);
        return true;
    }
    for matcher in write_matchers(&filters, statements) {
        statements.push(conditional("if", &matcher, vec![content.clone()]));
    }
    true
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use ferric_http::HttpContext;
    use ferric_http::variables::resolve_variable;

    use super::*;
    use crate::translate::translate;

    fn converted(directives: &str) -> (String, String) {
        let hash = "$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA";
        let source = format!(
            "example.com {{\nuser \"alice\" \"{hash}\"\nuser \"bob\" \"{hash}\"\n{directives}\n}}\n"
        );
        let document = kdlite::dom::Document::parse(&source).unwrap().into_owned();
        let mut diagnostics = MigrationDiagnostics::new();
        let config = translate(&document, Path::new("ferron.kdl"), &mut diagnostics).unwrap();
        (config.to_string(), diagnostics.warnings.join("\n"))
    }

    // Requirement: a request whose path is written like the `url` of a `status 401` needs
    // the login, as in Ferron 2, so the condition has the path that Ferric 3 compares.
    #[test]
    fn a_login_for_a_url_is_for_requests_with_this_path() {
        for (url, path) in [
            ("/admin", "/admin"),
            ("/a%20b", "/a b"),
            ("/%C5%BC", "/\u{17c}"),
            ("/%FF", "/\u{fffd}"),
            ("/%C5%BC%FF", "/\u{17c}\u{fffd}"),
            ("/%2Fadmin", "/admin"),
            ("/a%2f/b", "/a/b"),
            ("//admin///x", "/admin/x"),
            // Not escapes.
            ("/%+f", "/%+f"),
            ("/%4", "/%4"),
        ] {
            let mut request = HttpContext::default();
            request.original_uri = Some(url.parse().unwrap());
            let compared = resolve_variable("request.uri.path", &request);
            assert_eq!(compared.as_deref(), Some(path), "{url}");

            let (config, _) = converted(&format!("status 401 url=\"{url}\""));
            let condition = format!("request.uri.path == \"{path}\"");
            assert!(config.contains(&condition), "{url}: {config}");
        }
    }

    // Requirement: the tool says so if the users of two logins add up.
    #[test]
    fn logins_for_the_same_decoded_path_are_reported() {
        for (url, is_reported) in [("/%2Fadmin", true), ("/%61dmin", true), ("/other", false)] {
            let (_, warnings) = converted(&format!(
                "status 401 url=\"/admin\" users=\"alice\"\nstatus 401 url=\"{url}\" users=\"bob\""
            ));
            let message = "another `status 401` for the same path";
            assert_eq!(warnings.contains(message), is_reported, "{url}: {warnings}");
        }
    }

    // Requirement: a redirect is compared with the logins in a `location` for its path.
    #[test]
    fn a_redirect_is_found_in_an_escaped_location() {
        let (_, warnings) = converted(
            "status 302 url=\"/a%20b/x\" location=\"/t\"\nlocation \"/a%20b\" {\nstatus 401\n}",
        );
        assert!(warnings.contains("before it asks for the"), "{warnings}");
    }
}
