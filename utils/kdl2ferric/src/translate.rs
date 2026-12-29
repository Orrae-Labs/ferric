use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use crate::access::{
    Access, ServerAccess, first_value, is_below, is_location_without_base, text,
    translate_address_status,
};
use crate::addresses::{Addresses, RangeNote, UnsupportedEntry, canonical_address};
use crate::client_certificates;
use crate::host_tls;
use crate::hosts;
use crate::read_kdl::read_kdl_file;

const LETS_ENCRYPT_PRODUCTION: &str = "https://acme-v02.api.letsencrypt.org/directory";
const LETS_ENCRYPT_STAGING: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";

#[derive(Debug, Clone, Default)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct MigrationDiagnostics {
    pub warnings: Vec<String>,
    pub todos: Vec<String>,
}

impl MigrationDiagnostics {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn warn(&mut self, msg: impl Into<String>) {
        self.warnings.push(one_line(&msg.into()));
    }

    pub(crate) fn todo(&mut self, msg: impl Into<String>) {
        self.todos.push(one_line(&msg.into()));
    }

    /// Adds `message` to the warnings and to the converted file.
    pub(crate) fn report(&mut self, message: &str) {
        self.warn(message);
        self.todo(message);
    }
}

/// `text` with its control characters escaped. A line break from the Ferron 2
/// configuration would end the comment that the text becomes, and the rest would
/// be read as directives.
fn one_line(text: &str) -> String {
    let mut line = String::with_capacity(text.len());
    for character in text.chars() {
        if character.is_control() {
            line.extend(character.escape_default());
        } else {
            line.push(character);
        }
    }
    line
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn translate(
    doc: &kdlite::dom::Document<'static>,
    file: &Path,
    diagnostics: &mut MigrationDiagnostics,
) -> Result<ferricconf::Config, anyhow::Error> {
    let mut sources = Sources::default();
    sources.open_files.push(canonical(file));
    sources.collect_blocks(doc, diagnostics)?;
    let blocks = hosts::merge(&sources.blocks, diagnostics);
    let mut server = ServerAccess::default();
    for (name, nodes) in &blocks {
        server.add(name, nodes);
    }
    server.report_hosts_without_port(diagnostics);

    let mut config = ferricconf::Config {
        trailing_comments: HashMap::new(),
        blank_lines_before: HashMap::new(),
        statements: vec![],
    };
    for (name, nodes) in blocks {
        let (nodes, outer) = server.host(&name, nodes, diagnostics);
        let block = process_block(&nodes, &outer, diagnostics)?;
        config.statements.push(server_block(&name, block));
    }
    Ok(config)
}

/// The path that is the same for every way to write the name of a file.
fn canonical(file: &Path) -> PathBuf {
    std::fs::canonicalize(file).unwrap_or_else(|_| file.to_path_buf())
}

/// What the files of a Ferron 2 configuration contain.
#[derive(Default)]
struct Sources {
    snippets: HashMap<String, kdlite::dom::Document<'static>>,
    /// The blocks, with the snippets in them expanded.
    blocks: Vec<(String, kdlite::dom::Document<'static>)>,
    /// The file being read, after the ones that include it.
    open_files: Vec<PathBuf>,
    /// The snippet being expanded, after the ones that use it.
    open_snippets: Vec<String>,
}

impl Sources {
    /// Adds the blocks of `doc`, and of the files and snippets that it uses.
    fn collect_blocks(
        &mut self,
        doc: &kdlite::dom::Document<'static>,
        diagnostics: &mut MigrationDiagnostics,
    ) -> Result<(), anyhow::Error> {
        // Ferron 2 read the included files after the rest of the file.
        let is_include = |node: &&kdlite::dom::Node<'static>| node.name() == "include";
        let (includes, others): (Vec<_>, Vec<_>) = doc.nodes.iter().partition(is_include);
        for node in others.into_iter().chain(includes) {
            match node.name() {
                "include" => {
                    let value = node
                        .entries
                        .first()
                        .and_then(|e| kdl_str(&e.value))
                        .ok_or_else(|| anyhow::anyhow!("include node must have a value"))?;
                    let mut has_file = false;
                    let pattern = self.include_pattern(value);
                    let glob_found = glob::glob(&pattern)
                        .map_err(|e| anyhow::anyhow!("can't parse glob pattern: {e}"))?;
                    for path in glob_found {
                        let path = path.map_err(|e| anyhow::anyhow!("can't read file: {e}"))?;
                        self.include(&path, diagnostics)?;
                        has_file = true;
                    }
                    if !has_file {
                        diagnostics.report(&format!(
                            "`include \"{value}\"` matches no file, so its settings are missing here. \
                             Look for access rules in them."
                        ));
                    }
                }
                "snippet" => {
                    let value = node
                        .entries
                        .first()
                        .and_then(|e| kdl_str(&e.value))
                        .ok_or_else(|| anyhow::anyhow!("snippet node must have a value"))?;
                    if let Some(kdl_document) = node.children.clone() {
                        self.snippets.insert(value.to_string(), kdl_document);
                    }
                }
                "use" => {
                    let snippet = self.open_snippet(node)?;
                    self.collect_blocks(&snippet, diagnostics)?;
                    self.open_snippets.pop();
                }
                block_scope => {
                    let children = node
                        .children
                        .as_ref()
                        .ok_or_else(|| anyhow::anyhow!("block node must have children"))?;
                    let children = self.expand_uses(children)?;
                    self.blocks.push((block_scope.to_owned(), children));
                }
            }
        }
        Ok(())
    }

    /// The pattern of an `include`, which is relative to the file that has it.
    fn include_pattern(&self, value: &str) -> String {
        let directory = self.open_files.last().and_then(|file| file.parent());
        directory
            .filter(|_| !Path::new(value).is_absolute())
            .map_or_else(
                || value.to_owned(),
                |directory| {
                    let directory = glob::Pattern::escape(&directory.to_string_lossy());
                    format!("{directory}/{value}")
                },
            )
    }

    fn include(
        &mut self,
        path: &Path,
        diagnostics: &mut MigrationDiagnostics,
    ) -> Result<(), anyhow::Error> {
        let file = canonical(path);
        if self.open_files.contains(&file) {
            return Err(anyhow::anyhow!(
                "the file {} includes itself",
                file.display()
            ));
        }
        let kdl_document =
            read_kdl_file(path).map_err(|e| anyhow::anyhow!("can't parse kdl file: {e}"))?;
        self.open_files.push(file);
        self.collect_blocks(&kdl_document, diagnostics)?;
        self.open_files.pop();
        Ok(())
    }

    /// The content of the snippet that `node` uses. The caller removes the snippet
    /// from `open_snippets` after its use.
    fn open_snippet(
        &mut self,
        node: &kdlite::dom::Node<'static>,
    ) -> Result<kdlite::dom::Document<'static>, anyhow::Error> {
        let name = node
            .entries
            .first()
            .and_then(|e| kdl_str(&e.value))
            .ok_or_else(|| anyhow::anyhow!("use directive must have a snippet name"))?;
        if self.open_snippets.iter().any(|open| open == name) {
            return Err(anyhow::anyhow!("the snippet {name:?} uses itself"));
        }
        let snippet = self
            .snippets
            .get(name)
            .ok_or_else(|| anyhow::anyhow!("snippet not found: {name}"))?
            .clone();
        self.open_snippets.push(name.to_owned());
        Ok(snippet)
    }

    /// Puts the content of the snippets in place of the `use` directives.
    fn expand_uses(
        &mut self,
        doc: &kdlite::dom::Document<'static>,
    ) -> Result<kdlite::dom::Document<'static>, anyhow::Error> {
        let mut expanded = kdlite::dom::Document::default();
        for node in &doc.nodes {
            if node.name() == "use" {
                let snippet = self.open_snippet(node)?;
                expanded.nodes.extend(self.expand_uses(&snippet)?.nodes);
                self.open_snippets.pop();
            } else {
                let mut node = node.clone();
                if let Some(children) = &node.children {
                    node.children = Some(self.expand_uses(children)?);
                }
                expanded.nodes.push(node);
            }
        }
        Ok(expanded)
    }
}

fn server_block(block_scope: &str, block: ferricconf::Block) -> ferricconf::Statement {
    if block_scope == "globals" {
        ferricconf::Statement::GlobalBlock(block)
    } else {
        ferricconf::Statement::HostBlock(ferricconf::HostBlock {
            trailing_comment: None,
            hosts: block_scope
                .split(',')
                .map(|scope| {
                    let host_port = scope
                        .rsplit_once(':')
                        .and_then(|(host, port)| port.parse::<u16>().ok().map(|port| (host, port)));
                    ferricconf::HostPattern {
                        labels: {
                            let host = host_port.map_or(scope, |(host, _)| host);
                            let host = host
                                .strip_prefix('[')
                                .and_then(|host| host.strip_suffix(']'))
                                .unwrap_or(host);
                            if host == "*" || host.is_empty() {
                                ferricconf::HostLabels::Wildcard
                            } else if let Ok(ip) = host.parse::<std::net::IpAddr>() {
                                ferricconf::HostLabels::IpAddr(ip)
                            } else {
                                ferricconf::HostLabels::Hostname(
                                    host.trim_matches('.')
                                        .split('.')
                                        .map(ToString::to_string)
                                        .collect::<Vec<_>>(),
                                )
                            }
                        },
                        port: host_port.map(|(_, port)| port),
                        protocol: None, // Implicit default "http"
                        span: ferricconf::Span { line: 0, column: 0 },
                    }
                })
                .collect::<Vec<_>>(),
            block,
            span: ferricconf::Span { line: 0, column: 0 },
        })
    }
}

#[derive(Clone, Copy)]
enum DirectiveTranslator {
    Infallible(fn(&kdlite::dom::Node<'static>, &mut BlockContext<'_>)),
    Fallible(fn(&kdlite::dom::Node<'static>, &mut BlockContext<'_>) -> Result<(), anyhow::Error>),
}

impl DirectiveTranslator {
    fn run(
        self,
        node: &kdlite::dom::Node<'static>,
        ctx: &mut BlockContext<'_>,
    ) -> Result<(), anyhow::Error> {
        match self {
            Self::Infallible(translate) => {
                translate(node, ctx);
                Ok(())
            }
            Self::Fallible(translate) => translate(node, ctx),
        }
    }
}

/// State shared by the directive translators while one block is processed.
struct BlockContext<'ctx> {
    /// The directives of the block.
    nodes: &'ctx [kdlite::dom::Node<'static>],
    /// The access settings around the block.
    outer: &'ctx Access,
    /// The access settings for the blocks in it.
    access: Access,
    diagnostics: &'ctx mut MigrationDiagnostics,
    statements: Vec<ferricconf::Statement>,
    /// Blocks such as `basic_auth` that several directives add to. Sorted, so
    /// the output is the same on every run.
    nested_directives: BTreeMap<String, ferricconf::Block>,
    /// Value of `log_date_format`.
    date_format: Option<String>,
    observability_log: ferricconf::Block,
    observability_error_log: ferricconf::Block,
    observability_otlp: ferricconf::Block,
}

/// Appends `option` to the block of the first `circuit_breaker` directive in
/// `proxy_statements`, adding that directive (and its block) when missing.
fn push_circuit_breaker_option(
    proxy_statements: &mut Vec<ferricconf::Statement>,
    option: ferricconf::Statement,
) {
    let existing = proxy_statements
        .iter_mut()
        .find_map(|statement| match statement {
            ferricconf::Statement::Directive(directive) if directive.name == "circuit_breaker" => {
                Some(directive)
            }
            ferricconf::Statement::Directive(_)
            | ferricconf::Statement::HostBlock(_)
            | ferricconf::Statement::MatchBlock(_)
            | ferricconf::Statement::GlobalBlock(_)
            | ferricconf::Statement::SnippetBlock(_)
            | ferricconf::Statement::Comment(_, _) => None,
        });
    if let Some(circuit_breaker) = existing {
        circuit_breaker
            .block
            .get_or_insert_with(empty_block)
            .statements
            .push(option);
    } else {
        let mut block = empty_block();
        block.statements.push(option);
        proxy_statements.push(ferricconf::Statement::Directive(ferricconf::Directive {
            trailing_comment: None,
            name: "circuit_breaker".to_string(),
            args: vec![],
            span: ferricconf::Span { line: 0, column: 0 },
            block: Some(block),
        }));
    }
}

fn is_provider_directive(statement: &ferricconf::Statement) -> bool {
    match statement {
        ferricconf::Statement::Directive(directive) => directive.name == "provider",
        ferricconf::Statement::HostBlock(_)
        | ferricconf::Statement::MatchBlock(_)
        | ferricconf::Statement::GlobalBlock(_)
        | ferricconf::Statement::SnippetBlock(_)
        | ferricconf::Statement::Comment(_, _) => false,
    }
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn empty_block() -> ferricconf::Block {
    ferricconf::Block {
        trailing_comments: HashMap::new(),
        blank_lines_before: HashMap::new(),
        statements: vec![],
        span: ferricconf::Span { line: 0, column: 0 },
    }
}

/// Takes the `forward_proxy false` of a forward proxy that nobody may use. It has to
/// stay behind the `forward_proxy` of the file, as the last one counts.
fn take_forward_proxy(statements: &mut Vec<ferricconf::Statement>) -> Vec<ferricconf::Statement> {
    statements
        .extract_if(.., |statement| {
            matches!(statement, ferricconf::Statement::Directive(directive) if directive.name == "forward_proxy")
        })
        .collect()
}

fn process_block(
    nodes: &[kdlite::dom::Node<'static>],
    outer: &Access,
    diagnostics: &mut MigrationDiagnostics,
) -> Result<ferricconf::Block, anyhow::Error> {
    let mut statements = Vec::new();
    let access = outer.enter(nodes, &mut statements, diagnostics);
    let forward_proxy_off = take_forward_proxy(&mut statements);
    let mut ctx = BlockContext {
        nodes,
        outer,
        access,
        diagnostics,
        statements,
        nested_directives: BTreeMap::new(),
        date_format: None,
        observability_log: empty_block(),
        observability_error_log: empty_block(),
        observability_otlp: empty_block(),
    };

    for node in nodes {
        let name = node.name();
        let translator = tls_directive_translator(name)
            .or_else(|| backend_directive_translator(name))
            .or_else(|| proxy_directive_translator(name))
            .or_else(|| conditional_directive_translator(name))
            .or_else(|| http_protocol_directive_translator(name))
            .or_else(|| networking_directive_translator(name))
            .or_else(|| routing_directive_translator(name));
        if let Some(translate_directive) = translator {
            translate_directive.run(node, &mut ctx)?;
        } else {
            ctx.diagnostics
                .todo(format!("Unsupported directive: {name}"));
            ctx.diagnostics.warn(format!(
                "Directive '{name}' is not supported and was ignored."
            ));
        }
    }

    let BlockContext {
        mut statements,
        nested_directives,
        observability_log,
        observability_error_log,
        observability_otlp,
        ..
    } = ctx;
    statements.extend(forward_proxy_off);

    for (key, block) in nested_directives {
        statements.push(ferricconf::Statement::Directive(ferricconf::Directive {
            trailing_comment: None,
            name: key,
            args: vec![],
            block: Some(block),
            span: ferricconf::Span { line: 0, column: 0 },
        }));
    }

    if observability_log
        .statements
        .iter()
        .any(is_provider_directive)
    {
        statements.push(ferricconf::Statement::Directive(ferricconf::Directive {
            trailing_comment: None,
            name: "observability".to_string(),
            args: vec![],
            block: Some(observability_log),
            span: ferricconf::Span { line: 0, column: 0 },
        }));
    }
    if observability_error_log
        .statements
        .iter()
        .any(is_provider_directive)
    {
        statements.push(ferricconf::Statement::Directive(ferricconf::Directive {
            trailing_comment: None,
            name: "observability".to_string(),
            args: vec![],
            block: Some(observability_error_log),
            span: ferricconf::Span { line: 0, column: 0 },
        }));
    }
    if observability_otlp
        .statements
        .iter()
        .any(is_provider_directive)
    {
        statements.push(ferricconf::Statement::Directive(ferricconf::Directive {
            trailing_comment: None,
            name: "observability".to_string(),
            args: vec![],
            block: Some(observability_otlp),
            span: ferricconf::Span { line: 0, column: 0 },
        }));
    }

    Ok(ferricconf::Block {
        trailing_comments: HashMap::new(),
        blank_lines_before: HashMap::new(),
        statements,
        span: ferricconf::Span { line: 0, column: 0 },
    })
}

fn tls_directive_translator(name: &str) -> Option<DirectiveTranslator> {
    let translator: DirectiveTranslator = match name {
        "tls" => DirectiveTranslator::Infallible(translate_tls),
        "auto_tls" => DirectiveTranslator::Infallible(translate_auto_tls),
        "auto_tls_contact" => DirectiveTranslator::Infallible(translate_auto_tls_contact),
        "auto_tls_cache" => DirectiveTranslator::Infallible(translate_auto_tls_cache),
        "auto_tls_letsencrypt_production" | "auto_tls_directory" => {
            DirectiveTranslator::Infallible(translate_auto_tls_directory)
        }
        "auto_tls_challenge" => DirectiveTranslator::Infallible(translate_auto_tls_challenge),
        "auto_tls_no_verification" => DirectiveTranslator::Infallible(|node, ctx| {
            translate_auto_tls_option(node, ctx, AutoTlsOption::NoVerification);
        }),
        "auto_tls_profile" => DirectiveTranslator::Infallible(|node, ctx| {
            translate_auto_tls_option(node, ctx, AutoTlsOption::Profile);
        }),
        "auto_tls_on_demand" => DirectiveTranslator::Infallible(|node, ctx| {
            translate_auto_tls_option(node, ctx, AutoTlsOption::OnDemand);
        }),
        "auto_tls_on_demand_ask" => DirectiveTranslator::Infallible(|node, ctx| {
            translate_auto_tls_option(node, ctx, AutoTlsOption::OnDemandAsk);
        }),
        "auto_tls_on_demand_ask_no_verification" => DirectiveTranslator::Infallible(|node, ctx| {
            translate_auto_tls_option(node, ctx, AutoTlsOption::OnDemandAskNoVerification);
        }),
        "auto_tls_eab" => DirectiveTranslator::Infallible(translate_auto_tls_eab),
        "auto_tls_save_data" => DirectiveTranslator::Infallible(translate_auto_tls_save_data),
        "auto_tls_post_obtain_command" => {
            DirectiveTranslator::Infallible(translate_auto_tls_post_obtain_command)
        }
        "tls_cipher_suite" => DirectiveTranslator::Infallible(|node, ctx| {
            translate_tls_parameter(node, ctx, TlsParameter::CipherSuite);
        }),
        "tls_ecdh_curve" => DirectiveTranslator::Infallible(|node, ctx| {
            translate_tls_parameter(node, ctx, TlsParameter::EcdhCurve);
        }),
        "tls_min_version" => DirectiveTranslator::Infallible(|node, ctx| {
            translate_tls_parameter(node, ctx, TlsParameter::MinVersion);
        }),
        "tls_max_version" => DirectiveTranslator::Infallible(|node, ctx| {
            translate_tls_parameter(node, ctx, TlsParameter::MaxVersion);
        }),
        "tls_client_certificate" => {
            DirectiveTranslator::Infallible(translate_tls_client_certificate)
        }
        "ocsp_stapling" => DirectiveTranslator::Infallible(translate_ocsp_stapling),
        // Ferric 3 uses session tickets without a setting. `ticket_keys` is only
        // for keys in a file.
        "session_tickets" => DirectiveTranslator::Infallible(|_, _| {}),
        _ => return None,
    };
    Some(translator)
}

fn backend_directive_translator(name: &str) -> Option<DirectiveTranslator> {
    let translator: DirectiveTranslator = match name {
        // `Access::enter` writes them.
        "cgi" | "cgi_extension" | "cgi_interpreter" | "cgi_environment" => {
            DirectiveTranslator::Infallible(|_, _| {})
        }
        "scgi" => DirectiveTranslator::Infallible(translate_scgi),
        "scgi_environment" => DirectiveTranslator::Infallible(translate_scgi_environment),
        "fcgi" => DirectiveTranslator::Infallible(translate_fcgi),
        "fcgi_php" => DirectiveTranslator::Infallible(translate_fcgi_php),
        "fcgi_extension" => DirectiveTranslator::Infallible(translate_fcgi_extension),
        "fcgi_environment" => DirectiveTranslator::Infallible(translate_fcgi_environment),
        "trust_x_forwarded_for" => DirectiveTranslator::Infallible(|_, _| {}), // `Access::enter` writes it
        "status" => DirectiveTranslator::Fallible(translate_status),
        "user" => DirectiveTranslator::Infallible(|_, _| {}), // `Access::enter` writes it
        "block" | "allow" => DirectiveTranslator::Infallible(translate_address_list),
        "abort" => DirectiveTranslator::Infallible(translate_abort),
        "limit" => DirectiveTranslator::Infallible(translate_limit),
        "log" => DirectiveTranslator::Infallible(translate_log),
        "error_log" => DirectiveTranslator::Infallible(translate_error_log),
        "otlp_logs" | "otlp_metrics" | "otlp_traces" => {
            DirectiveTranslator::Infallible(translate_otlp_endpoints)
        }
        "log_date_format" => DirectiveTranslator::Infallible(translate_log_date_format),
        "log_format" => DirectiveTranslator::Infallible(translate_log_format),
        "log_json" => DirectiveTranslator::Infallible(translate_log_json),
        "otlp_service_name" => DirectiveTranslator::Infallible(|node, ctx| {
            translate_otlp_option(node, ctx, OtlpOption::ServiceName);
        }),
        "otlp_no_verification" => DirectiveTranslator::Infallible(|node, ctx| {
            translate_otlp_option(node, ctx, OtlpOption::NoVerification);
        }),
        "log_rotate_size" => DirectiveTranslator::Infallible(|node, ctx| {
            translate_log_rotation(node, ctx, LogKind::Access, RotationLimit::Size);
        }),
        "log_rotate_keep" => DirectiveTranslator::Infallible(|node, ctx| {
            translate_log_rotation(node, ctx, LogKind::Access, RotationLimit::Keep);
        }),
        "error_log_rotate_size" => DirectiveTranslator::Infallible(|node, ctx| {
            translate_log_rotation(node, ctx, LogKind::Error, RotationLimit::Size);
        }),
        "error_log_rotate_keep" => DirectiveTranslator::Infallible(|node, ctx| {
            translate_log_rotation(node, ctx, LogKind::Error, RotationLimit::Keep);
        }),
        _ => return None,
    };
    Some(translator)
}

fn proxy_directive_translator(name: &str) -> Option<DirectiveTranslator> {
    let translator: DirectiveTranslator = match name {
        "proxy" => DirectiveTranslator::Infallible(translate_proxy),
        "lb_health_check" => DirectiveTranslator::Infallible(translate_lb_health_check),
        "lb_health_check_max_fails" => {
            DirectiveTranslator::Infallible(translate_lb_health_check_max_fails)
        }
        "proxy_no_verification"
        | "proxy_intercept_errors"
        | "proxy_keepalive"
        | "proxy_http2"
        | "lb_retry_connection"
        | "proxy_http2_only" => DirectiveTranslator::Infallible(translate_proxy_flags),
        "lb_algorithm" => DirectiveTranslator::Infallible(translate_lb_algorithm),
        "lb_health_check_window" => {
            DirectiveTranslator::Infallible(translate_lb_health_check_window)
        }
        "proxy_proxy_header" => DirectiveTranslator::Infallible(translate_proxy_proxy_header),
        "proxy_srv" => DirectiveTranslator::Infallible(translate_proxy_srv),
        "forward_proxy" => DirectiveTranslator::Infallible(translate_forward_proxy),
        // `Access::enter` writes them.
        "auth_to" | "auth_to_no_verification" | "auth_to_copy" => {
            DirectiveTranslator::Infallible(|_, _| {})
        }
        "proxy_request_header" => DirectiveTranslator::Infallible(|node, ctx| {
            translate_proxy_request_headers(node, ctx, RequestHeaderEdit::Add);
        }),
        "proxy_request_header_remove" => DirectiveTranslator::Infallible(|node, ctx| {
            translate_proxy_request_headers(node, ctx, RequestHeaderEdit::Remove);
        }),
        "proxy_request_header_replace" => DirectiveTranslator::Infallible(|node, ctx| {
            translate_proxy_request_headers(node, ctx, RequestHeaderEdit::Replace);
        }),
        "proxy_concurrent_conns" | "auth_to_concurrent_conns" => {
            DirectiveTranslator::Infallible(translate_concurrent_conns)
        }
        "forward_proxy_auth" => DirectiveTranslator::Infallible(|_, _| {}), // `Access::enter` writes it
        "root" => DirectiveTranslator::Infallible(translate_root),
        "etag" | "compressed" | "precompressed" | "directory_listing" | "dynamic_compressed" => {
            DirectiveTranslator::Infallible(translate_static_file_flags)
        }
        "mime_type" => DirectiveTranslator::Infallible(translate_mime_type),
        "index" => DirectiveTranslator::Infallible(translate_index),
        "cache" => DirectiveTranslator::Infallible(translate_cache),
        "cache_max_entries" => DirectiveTranslator::Infallible(translate_cache_max_entries),
        "cache_max_response_size" => {
            DirectiveTranslator::Infallible(translate_cache_max_response_size)
        }
        "cache_vary" => DirectiveTranslator::Infallible(translate_cache_vary),
        "cache_ignore" => DirectiveTranslator::Infallible(translate_cache_ignore),
        "file_cache_control" => DirectiveTranslator::Infallible(translate_file_cache_control),
        "replace" => DirectiveTranslator::Infallible(translate_replace),
        "replace_last_modified" => DirectiveTranslator::Infallible(translate_replace_last_modified),
        "replace_filter_types" => DirectiveTranslator::Infallible(translate_replace_filter_types),
        _ => return None,
    };
    Some(translator)
}

fn conditional_directive_translator(name: &str) -> Option<DirectiveTranslator> {
    let translator: DirectiveTranslator = match name {
        "if" => DirectiveTranslator::Fallible(translate_if),
        "if_not" => DirectiveTranslator::Fallible(translate_if_not),
        "error_config" => DirectiveTranslator::Fallible(translate_error_config),
        "condition" => DirectiveTranslator::Fallible(translate_condition),
        "location" => DirectiveTranslator::Fallible(translate_location),
        _ => return None,
    };
    Some(translator)
}

fn http_protocol_directive_translator(name: &str) -> Option<DirectiveTranslator> {
    let translator: DirectiveTranslator = match name {
        "default_http_port" => DirectiveTranslator::Infallible(translate_default_http_port),
        "default_https_port" => DirectiveTranslator::Infallible(translate_default_https_port),
        "protocols" => DirectiveTranslator::Infallible(translate_protocols),
        "timeout" => DirectiveTranslator::Fallible(translate_timeout),
        "h2_initial_window_size"
        | "h2_max_frame_size"
        | "h2_max_concurrent_streams"
        | "h2_max_header_list_size" => DirectiveTranslator::Fallible(translate_h2_settings),
        "h2_enable_connect_protocol" | "protocol_proxy" => {
            DirectiveTranslator::Infallible(translate_protocol_flags)
        }
        "buffer_request" | "buffer_response" => {
            DirectiveTranslator::Fallible(translate_buffer_sizes)
        }
        _ => return None,
    };
    Some(translator)
}

fn networking_directive_translator(name: &str) -> Option<DirectiveTranslator> {
    let translator: DirectiveTranslator = match name {
        "listen_ip" => DirectiveTranslator::Fallible(translate_listen_ip),
        "io_uring" => DirectiveTranslator::Infallible(translate_io_uring),
        "tcp_send_buffer" => DirectiveTranslator::Fallible(translate_tcp_send_buffer),
        "tcp_recv_buffer" => DirectiveTranslator::Fallible(translate_tcp_recv_buffer),
        _ => return None,
    };
    Some(translator)
}

fn routing_directive_translator(name: &str) -> Option<DirectiveTranslator> {
    let translator: DirectiveTranslator = match name {
        "header" => DirectiveTranslator::Infallible(translate_header),
        "header_remove" => DirectiveTranslator::Infallible(translate_header_remove),
        "header_replace" => DirectiveTranslator::Infallible(translate_header_replace),
        "server_administrator_email" => {
            DirectiveTranslator::Infallible(translate_server_administrator_email)
        }
        "error_page" => DirectiveTranslator::Infallible(translate_error_page),
        "wwwredirect" => DirectiveTranslator::Infallible(translate_wwwredirect),
        "allow_double_slashes" => DirectiveTranslator::Infallible(|node, ctx| {
            translate_url_flag(node, ctx, UrlFlag::AllowDoubleSlashes);
        }),
        "no_redirect_to_https" => DirectiveTranslator::Infallible(|node, ctx| {
            translate_url_flag(node, ctx, UrlFlag::HttpsRedirect);
        }),
        "rewrite_log" => DirectiveTranslator::Infallible(|node, ctx| {
            translate_url_flag(node, ctx, UrlFlag::RewriteLog);
        }),
        "no_trailing_redirect" => DirectiveTranslator::Infallible(|node, ctx| {
            translate_url_flag(node, ctx, UrlFlag::TrailingSlashRedirect);
        }),
        "disable_url_sanitizer" => DirectiveTranslator::Infallible(|node, ctx| {
            translate_url_flag(node, ctx, UrlFlag::UrlSanitize);
        }),
        "rewrite" => DirectiveTranslator::Infallible(translate_rewrite),
        _ => return None,
    };
    Some(translator)
}

fn translate_tls(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext { statements, .. } = ctx;
    let cert = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    let key = node
        .entries
        .get(1)
        .and_then(|e| kdl_str(&e.value).map(str::to_string));

    let mut tls_block = ferricconf::Block {
        trailing_comments: HashMap::new(),
        blank_lines_before: HashMap::new(),
        statements: vec![],
        span: ferricconf::Span { line: 0, column: 0 },
    };
    if let (Some(cert), Some(key)) = (cert, key) {
        tls_block
            .statements
            .push(ferricconf::Statement::Directive(ferricconf::Directive {
                trailing_comment: None,
                name: "provider".to_string(),
                args: vec![ferricconf::Value::String(
                    "manual".to_string(),
                    ferricconf::Span { line: 0, column: 0 },
                )],
                block: None,
                span: ferricconf::Span { line: 0, column: 0 },
            }));
        tls_block
            .statements
            .push(ferricconf::Statement::Directive(ferricconf::Directive {
                trailing_comment: None,
                name: "cert".to_string(),
                args: vec![ferricconf::Value::String(
                    cert,
                    ferricconf::Span { line: 0, column: 0 },
                )],
                block: None,
                span: ferricconf::Span { line: 0, column: 0 },
            }));
        tls_block
            .statements
            .push(ferricconf::Statement::Directive(ferricconf::Directive {
                trailing_comment: None,
                name: "key".to_string(),
                args: vec![ferricconf::Value::String(
                    key,
                    ferricconf::Span { line: 0, column: 0 },
                )],
                block: None,
                span: ferricconf::Span { line: 0, column: 0 },
            }));
    }
    statements.push(ferricconf::Statement::Directive(ferricconf::Directive {
        trailing_comment: None,
        name: "tls".to_string(),
        args: vec![],
        block: Some(tls_block),
        span: ferricconf::Span { line: 0, column: 0 },
    }));
}

fn translate_auto_tls(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        nested_directives,
        statements,
        ..
    } = ctx;
    let enabled = node
        .entries
        .first()
        .is_none_or(|e| kdl_bool(&e.value).unwrap_or(true));
    if enabled {
        nested_directives
            .entry("tls".to_string())
            .or_insert_with(|| ferricconf::Block {
                trailing_comments: HashMap::new(),
                blank_lines_before: HashMap::new(),
                statements: vec![],
                span: ferricconf::Span { line: 0, column: 0 },
            })
            .statements
            .push(ferricconf::Statement::Directive(ferricconf::Directive {
                trailing_comment: None,
                name: "provider".to_string(),
                args: vec![ferricconf::Value::String(
                    "acme".to_string(),
                    ferricconf::Span { line: 0, column: 0 },
                )],
                block: None,
                span: ferricconf::Span { line: 0, column: 0 },
            }));
    } else {
        statements.push(ferricconf::Statement::Directive(ferricconf::Directive {
            trailing_comment: None,
            name: host_tls::AUTO_TLS_OFF.to_string(),
            args: vec![],
            block: None,
            span: ferricconf::Span { line: 0, column: 0 },
        }));
    }
}

fn translate_auto_tls_contact(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    let contact = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    if let Some(contact) = contact {
        nested_directives
            .entry("tls".to_string())
            .or_insert_with(|| ferricconf::Block {
                trailing_comments: HashMap::new(),
                blank_lines_before: HashMap::new(),
                statements: vec![],
                span: ferricconf::Span { line: 0, column: 0 },
            })
            .statements
            .push(ferricconf::Statement::Directive(ferricconf::Directive {
                trailing_comment: None,
                name: "contact".to_string(),
                args: vec![ferricconf::Value::String(
                    contact,
                    ferricconf::Span { line: 0, column: 0 },
                )],
                block: None,
                span: ferricconf::Span { line: 0, column: 0 },
            }));
    }
}

fn translate_auto_tls_cache(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    let cache = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    if let Some(cache) = cache {
        nested_directives
            .entry("tls".to_string())
            .or_insert_with(|| ferricconf::Block {
                trailing_comments: HashMap::new(),
                blank_lines_before: HashMap::new(),
                statements: vec![],
                span: ferricconf::Span { line: 0, column: 0 },
            })
            .statements
            .push(ferricconf::Statement::Directive(ferricconf::Directive {
                trailing_comment: None,
                name: "cache".to_string(),
                args: vec![ferricconf::Value::String(
                    cache,
                    ferricconf::Span { line: 0, column: 0 },
                )],
                block: None,
                span: ferricconf::Span { line: 0, column: 0 },
            }));
    }
}

fn translate_auto_tls_directory(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    let value = node.entries.first().and_then(|e| match &e.value {
        kdlite::dom::Value::String(s) => Some(s.to_string()),
        kdlite::dom::Value::Bool(b) => Some(if *b {
            LETS_ENCRYPT_PRODUCTION.to_string()
        } else {
            LETS_ENCRYPT_STAGING.to_string()
        }),
        kdlite::dom::Value::Integer(_)
        | kdlite::dom::Value::Float(_)
        | kdlite::dom::Value::Null => None,
    });
    let has_value = node.entries.iter().any(|e| e.key().is_none());
    let is_bare_flag = !has_value && node.name() == "auto_tls_letsencrypt_production";
    let value = value.or_else(|| is_bare_flag.then(|| LETS_ENCRYPT_PRODUCTION.to_string()));
    if let Some(value) = value {
        nested_directives
            .entry("tls".to_string())
            .or_insert_with(|| ferricconf::Block {
                trailing_comments: HashMap::new(),
                blank_lines_before: HashMap::new(),
                statements: vec![],
                span: ferricconf::Span { line: 0, column: 0 },
            })
            .statements
            .push(ferricconf::Statement::Directive(ferricconf::Directive {
                trailing_comment: None,
                name: "directory".to_string(),
                args: vec![ferricconf::Value::String(
                    value,
                    ferricconf::Span { line: 0, column: 0 },
                )],
                block: None,
                span: ferricconf::Span { line: 0, column: 0 },
            }));
    }
}

fn translate_auto_tls_challenge(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    let challenge = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    if let Some(challenge) = challenge {
        nested_directives
            .entry("tls".to_string())
            .or_insert_with(|| ferricconf::Block {
                trailing_comments: HashMap::new(),
                blank_lines_before: HashMap::new(),
                statements: vec![],
                span: ferricconf::Span { line: 0, column: 0 },
            })
            .statements
            .push(ferricconf::Statement::Directive(ferricconf::Directive {
                trailing_comment: None,
                name: "challenge".to_string(),
                args: vec![ferricconf::Value::String(
                    challenge,
                    ferricconf::Span { line: 0, column: 0 },
                )],
                block: None,
                span: ferricconf::Span { line: 0, column: 0 },
            }));
    }
}

#[derive(Clone, Copy)]
enum AutoTlsOption {
    NoVerification,
    Profile,
    OnDemand,
    OnDemandAsk,
    OnDemandAskNoVerification,
}

impl AutoTlsOption {
    const fn is_flag(self) -> bool {
        match self {
            Self::NoVerification | Self::OnDemand | Self::OnDemandAskNoVerification => true,
            Self::Profile | Self::OnDemandAsk => false,
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::NoVerification => "no_verification",
            Self::Profile => "profile",
            Self::OnDemand => "on_demand",
            Self::OnDemandAsk => "on_demand_ask",
            Self::OnDemandAskNoVerification => "on_demand_ask_no_verification",
        }
    }
}

fn translate_auto_tls_option(
    node: &kdlite::dom::Node<'static>,
    ctx: &mut BlockContext<'_>,
    option: AutoTlsOption,
) {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    let mut values = node.entries.iter().filter(|e| e.key().is_none());
    let value = values.next().map(|e| match &e.value {
        kdlite::dom::Value::String(s) => {
            ferricconf::Value::String(s.to_string(), ferricconf::Span { line: 0, column: 0 })
        }
        kdlite::dom::Value::Bool(b) => {
            ferricconf::Value::Boolean(*b, ferricconf::Span { line: 0, column: 0 })
        }
        kdlite::dom::Value::Integer(_)
        | kdlite::dom::Value::Float(_)
        | kdlite::dom::Value::Null => {
            ferricconf::Value::Boolean(true, ferricconf::Span { line: 0, column: 0 })
        }
    });
    let span = ferricconf::Span { line: 0, column: 0 };
    // Ferron 2 gave a directive without a value the value `#true`.
    let value = value.or_else(|| {
        option
            .is_flag()
            .then_some(ferricconf::Value::Boolean(true, span))
    });
    if let Some(value) = value {
        nested_directives
            .entry("tls".to_string())
            .or_insert_with(|| ferricconf::Block {
                trailing_comments: HashMap::new(),
                blank_lines_before: HashMap::new(),
                statements: vec![],
                span: ferricconf::Span { line: 0, column: 0 },
            })
            .statements
            .push(ferricconf::Statement::Directive(ferricconf::Directive {
                trailing_comment: None,
                name: option.name().to_string(),
                args: vec![value],
                block: None,
                span: ferricconf::Span { line: 0, column: 0 },
            }));
    }
}

fn translate_auto_tls_eab(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    let key_id = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    let hmac = node
        .entries
        .get(1)
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    if let (Some(key_id), Some(hmac)) = (key_id, hmac) {
        nested_directives
            .entry("tls".to_string())
            .or_insert_with(|| ferricconf::Block {
                trailing_comments: HashMap::new(),
                blank_lines_before: HashMap::new(),
                statements: vec![],
                span: ferricconf::Span { line: 0, column: 0 },
            })
            .statements
            .push(ferricconf::Statement::Directive(ferricconf::Directive {
                trailing_comment: None,
                name: "eab".to_string(),
                args: vec![
                    ferricconf::Value::String(key_id, ferricconf::Span { line: 0, column: 0 }),
                    ferricconf::Value::String(hmac, ferricconf::Span { line: 0, column: 0 }),
                ],
                block: None,
                span: ferricconf::Span { line: 0, column: 0 },
            }));
    }
}

fn translate_auto_tls_save_data(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    let cert = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    let key = node
        .entries
        .get(1)
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    if let (Some(cert), Some(key)) = (cert, key) {
        nested_directives
            .entry("tls".to_string())
            .or_insert_with(|| ferricconf::Block {
                trailing_comments: HashMap::new(),
                blank_lines_before: HashMap::new(),
                statements: vec![],
                span: ferricconf::Span { line: 0, column: 0 },
            })
            .statements
            .push(ferricconf::Statement::Directive(ferricconf::Directive {
                trailing_comment: None,
                name: "save".to_string(),
                args: vec![
                    ferricconf::Value::String(cert, ferricconf::Span { line: 0, column: 0 }),
                    ferricconf::Value::String(key, ferricconf::Span { line: 0, column: 0 }),
                ],
                block: None,
                span: ferricconf::Span { line: 0, column: 0 },
            }));
    }
}

fn translate_auto_tls_post_obtain_command(
    node: &kdlite::dom::Node<'static>,
    ctx: &mut BlockContext<'_>,
) {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    let cmd = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    if let Some(cmd) = cmd {
        nested_directives
            .entry("tls".to_string())
            .or_insert_with(|| ferricconf::Block {
                trailing_comments: HashMap::new(),
                blank_lines_before: HashMap::new(),
                statements: vec![],
                span: ferricconf::Span { line: 0, column: 0 },
            })
            .statements
            .push(ferricconf::Statement::Directive(ferricconf::Directive {
                trailing_comment: None,
                name: "post_obtain_command".to_string(),
                args: vec![ferricconf::Value::String(
                    cmd,
                    ferricconf::Span { line: 0, column: 0 },
                )],
                block: None,
                span: ferricconf::Span { line: 0, column: 0 },
            }));
    }
}

#[derive(Clone, Copy)]
enum TlsParameter {
    CipherSuite,
    EcdhCurve,
    MinVersion,
    MaxVersion,
}

impl TlsParameter {
    const fn name(self) -> &'static str {
        match self {
            Self::CipherSuite => "cipher_suite",
            Self::EcdhCurve => "ecdh_curve",
            Self::MinVersion => "min_version",
            Self::MaxVersion => "max_version",
        }
    }

    fn accepts(self, value: &str) -> bool {
        match self {
            Self::EcdhCurve => matches!(
                value,
                "x25519mlkem768"
                    | "secp256r1mlkem768"
                    | "secp384r1mlkem1024"
                    | "mlkem768"
                    | "mlkem1024"
            ),
            Self::CipherSuite => matches!(
                value,
                "TLS_AES_128_GCM_SHA256"
                    | "TLS_AES_256_GCM_SHA384"
                    | "TLS_CHACHA20_POLY1305_SHA256"
            ),
            Self::MinVersion | Self::MaxVersion => value == "TLSv1.3",
        }
    }
}

/// Ferric 3 negotiates TLS 1.3 with post-quantum key exchange only, so a
/// classical curve, a TLS 1.2 cipher suite or `TLSv1.2` is left out with a
/// warning instead of being written into a configuration that would fail
/// validation.
fn translate_tls_parameter(
    node: &kdlite::dom::Node<'static>,
    ctx: &mut BlockContext<'_>,
    parameter: TlsParameter,
) {
    let BlockContext {
        nested_directives,
        diagnostics,
        ..
    } = ctx;
    let value = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    if let Some(value) = value {
        if !parameter.accepts(&value) {
            diagnostics.warn(format!(
                "Directive '{} {value}' was dropped: Ferric 3 uses TLS 1.3 with post-quantum key exchange only.",
                node.name()
            ));
            return;
        }
        nested_directives
            .entry("tls".to_string())
            .or_insert_with(|| ferricconf::Block {
                trailing_comments: HashMap::new(),
                blank_lines_before: HashMap::new(),
                statements: vec![],
                span: ferricconf::Span { line: 0, column: 0 },
            })
            .statements
            .push(ferricconf::Statement::Directive(ferricconf::Directive {
                trailing_comment: None,
                name: parameter.name().to_string(),
                args: vec![ferricconf::Value::String(
                    value,
                    ferricconf::Span { line: 0, column: 0 },
                )],
                block: None,
                span: ferricconf::Span { line: 0, column: 0 },
            }));
    }
}

/// Ferron 2 checked client certificates against the certificate store of the
/// system for `#true`. Ferric 3 wants that choice to be stated.
/// Every client needs a certificate, as in Ferron 2.
fn translate_tls_client_certificate(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    // Ferron 2 gave a directive without a value the value `#true`.
    let mut values = node.entries.iter().filter(|entry| entry.key().is_none());
    let ca = match values.next().map(|entry| &entry.value) {
        Some(kdlite::dom::Value::Bool(true)) | None => Some("system".to_string()),
        Some(kdlite::dom::Value::Bool(false)) => None,
        // In Ferric 3, these names stand for CAs that are not in a file.
        Some(kdlite::dom::Value::String(path)) if matches!(&**path, "system" | "webpki") => {
            Some(format!("./{path}"))
        }
        Some(kdlite::dom::Value::String(path)) => Some(path.to_string()),
        Some(
            kdlite::dom::Value::Integer(_)
            | kdlite::dom::Value::Float(_)
            | kdlite::dom::Value::Null,
        ) => {
            client_certificates::report(
                "for `tls_client_certificate` with a value that is neither text nor a boolean",
                ctx.diagnostics,
            );
            return;
        }
    };
    let span = ferricconf::Span { line: 0, column: 0 };
    let client_auth = (
        "client_auth",
        ferricconf::Value::Boolean(ca.is_some(), span),
    );
    let ca = ca.map(|ca| ("client_auth_ca", ferricconf::Value::String(ca, span)));
    ctx.nested_directives
        .entry("tls".to_string())
        .or_insert_with(empty_block)
        .statements
        .extend(std::iter::once(client_auth).chain(ca).map(|(name, value)| {
            ferricconf::Statement::Directive(ferricconf::Directive {
                trailing_comment: None,
                name: name.to_string(),
                args: vec![value],
                block: None,
                span,
            })
        }));
}

fn translate_ocsp_stapling(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    let enabled = node
        .entries
        .first()
        .is_none_or(|e| kdl_bool(&e.value).unwrap_or(true));
    let mut ocsp_block = ferricconf::Block {
        trailing_comments: HashMap::new(),
        blank_lines_before: HashMap::new(),
        statements: vec![],
        span: ferricconf::Span { line: 0, column: 0 },
    };
    ocsp_block
        .statements
        .push(ferricconf::Statement::Directive(ferricconf::Directive {
            trailing_comment: None,
            name: "enabled".to_string(),
            args: vec![ferricconf::Value::Boolean(
                enabled,
                ferricconf::Span { line: 0, column: 0 },
            )],
            block: None,
            span: ferricconf::Span { line: 0, column: 0 },
        }));
    nested_directives
        .entry("tls".to_string())
        .or_insert_with(|| ferricconf::Block {
            trailing_comments: HashMap::new(),
            blank_lines_before: HashMap::new(),
            statements: vec![],
            span: ferricconf::Span { line: 0, column: 0 },
        })
        .statements
        .push(ferricconf::Statement::Directive(ferricconf::Directive {
            trailing_comment: None,
            name: "ocsp".to_string(),
            args: vec![],
            block: Some(ocsp_block),
            span: ferricconf::Span { line: 0, column: 0 },
        }));
}

fn translate_scgi(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext { statements, .. } = ctx;
    let to = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    if let Some(to) = to {
        statements.push(ferricconf::Statement::Directive(ferricconf::Directive {
            trailing_comment: None,
            name: "scgi".to_string(),
            args: vec![ferricconf::Value::String(
                to,
                ferricconf::Span { line: 0, column: 0 },
            )],
            block: None,
            span: ferricconf::Span { line: 0, column: 0 },
        }));
    }
}

fn translate_scgi_environment(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        nested_directives,
        diagnostics,
        ..
    } = ctx;
    let name = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    let value = node
        .entries
        .get(1)
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    if let (Some(name), Some(value)) = (name, value) {
        nested_directives
            .entry(
                node.name()
                    .strip_suffix("_environment")
                    .unwrap_or_else(|| node.name())
                    .to_string(),
            )
            .or_insert_with(|| ferricconf::Block {
                trailing_comments: HashMap::new(),
                blank_lines_before: HashMap::new(),
                statements: vec![],
                span: ferricconf::Span { line: 0, column: 0 },
            })
            .statements
            .push(ferricconf::Statement::Directive(ferricconf::Directive {
                trailing_comment: None,
                name: "environment".to_string(),
                args: vec![
                    ferricconf::Value::String(name, ferricconf::Span { line: 0, column: 0 }),
                    ferricconf::Value::String(value, ferricconf::Span { line: 0, column: 0 }),
                ],
                block: None,
                span: ferricconf::Span { line: 0, column: 0 },
            }));
    } else {
        diagnostics.warn(format!(
            "Directive '{}' was ignored because it is missing a name or value.",
            node.name()
        ));
    }
}

fn translate_fcgi(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext { statements, .. } = ctx;
    let to = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    let pass = node
        .entries
        .iter()
        .find(|e| e.key() == Some("pass"))
        .is_none_or(|e| match &e.value {
            kdlite::dom::Value::Bool(b) => *b,
            kdlite::dom::Value::String(_)
            | kdlite::dom::Value::Integer(_)
            | kdlite::dom::Value::Float(_)
            | kdlite::dom::Value::Null => true,
        });

    let mut fcgi_block = ferricconf::Block {
        trailing_comments: HashMap::new(),
        blank_lines_before: HashMap::new(),
        statements: vec![],
        span: ferricconf::Span { line: 0, column: 0 },
    };
    if let Some(to) = to {
        fcgi_block
            .statements
            .push(ferricconf::Statement::Directive(ferricconf::Directive {
                trailing_comment: None,
                name: "backend".to_string(),
                args: vec![ferricconf::Value::String(
                    to,
                    ferricconf::Span { line: 0, column: 0 },
                )],
                block: None,
                span: ferricconf::Span { line: 0, column: 0 },
            }));
    }
    fcgi_block
        .statements
        .push(ferricconf::Statement::Directive(ferricconf::Directive {
            trailing_comment: None,
            name: "pass".to_string(),
            args: vec![ferricconf::Value::Boolean(
                pass,
                ferricconf::Span { line: 0, column: 0 },
            )],
            block: None,
            span: ferricconf::Span { line: 0, column: 0 },
        }));

    statements.push(ferricconf::Statement::Directive(ferricconf::Directive {
        trailing_comment: None,
        name: "fcgi".to_string(),
        args: vec![],
        block: Some(fcgi_block),
        span: ferricconf::Span { line: 0, column: 0 },
    }));
}

fn translate_fcgi_php(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext { statements, .. } = ctx;
    let to = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    if let Some(to) = to {
        statements.push(ferricconf::Statement::Directive(ferricconf::Directive {
            trailing_comment: None,
            name: "fcgi_php".to_string(),
            args: vec![ferricconf::Value::String(
                to,
                ferricconf::Span { line: 0, column: 0 },
            )],
            block: None,
            span: ferricconf::Span { line: 0, column: 0 },
        }));
    }
}

fn translate_fcgi_extension(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    let extensions = node
        .entries
        .iter()
        .filter_map(|e| kdl_str(&e.value).map(str::to_string))
        .collect::<Vec<_>>();
    for ext in extensions {
        nested_directives
            .entry("fcgi".to_string())
            .or_insert_with(|| ferricconf::Block {
                trailing_comments: HashMap::new(),
                blank_lines_before: HashMap::new(),
                statements: vec![],
                span: ferricconf::Span { line: 0, column: 0 },
            })
            .statements
            .push(ferricconf::Statement::Directive(ferricconf::Directive {
                trailing_comment: None,
                name: "extension".to_string(),
                args: vec![ferricconf::Value::String(
                    ext,
                    ferricconf::Span { line: 0, column: 0 },
                )],
                block: None,
                span: ferricconf::Span { line: 0, column: 0 },
            }));
    }
}

fn translate_fcgi_environment(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        nested_directives,
        diagnostics,
        ..
    } = ctx;
    let name = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    let value = node
        .entries
        .get(1)
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    if let (Some(name), Some(value)) = (name, value) {
        nested_directives
            .entry(
                node.name()
                    .strip_suffix("_environment")
                    .unwrap_or_else(|| node.name())
                    .to_string(),
            )
            .or_insert_with(|| ferricconf::Block {
                trailing_comments: HashMap::new(),
                blank_lines_before: HashMap::new(),
                statements: vec![],
                span: ferricconf::Span { line: 0, column: 0 },
            })
            .statements
            .push(ferricconf::Statement::Directive(ferricconf::Directive {
                trailing_comment: None,
                name: "environment".to_string(),
                args: vec![
                    ferricconf::Value::String(name, ferricconf::Span { line: 0, column: 0 }),
                    ferricconf::Value::String(value, ferricconf::Span { line: 0, column: 0 }),
                ],
                block: None,
                span: ferricconf::Span { line: 0, column: 0 },
            }));
    } else {
        diagnostics.warn(format!(
            "Directive '{}' was ignored because it is missing a name or value.",
            node.name()
        ));
    }
}

fn translate_status(
    node: &kdlite::dom::Node<'static>,
    ctx: &mut BlockContext<'_>,
) -> Result<(), anyhow::Error> {
    let BlockContext {
        nodes,
        outer,
        statements,
        diagnostics,
        ..
    } = ctx;
    let code = node
        .entries
        .first()
        .and_then(|e| kdl_i64(&e.value))
        .ok_or_else(|| anyhow::anyhow!("status code must be an integer"))?;
    let is_written = translate_address_status(node, nodes, outer, statements, diagnostics);
    // `Access::enter` writes the logins.
    if code != 401 && !is_written {
        let status_block = status_options_block(node, diagnostics);
        statements.push(ferricconf::Statement::Directive(ferricconf::Directive {
            trailing_comment: None,
            name: "status".to_string(),
            args: vec![ferricconf::Value::Integer(
                code,
                ferricconf::Span { line: 0, column: 0 },
            )],
            // A status with no options is written as `status 403`, not `status 403 { }`.
            block: (!status_block.statements.is_empty()).then_some(status_block),
            span: ferricconf::Span { line: 0, column: 0 },
        }));
    }
    Ok(())
}

fn status_options_block(
    node: &kdlite::dom::Node<'static>,
    diagnostics: &mut MigrationDiagnostics,
) -> ferricconf::Block {
    let mut status_block = ferricconf::Block {
        trailing_comments: HashMap::new(),
        blank_lines_before: HashMap::new(),
        statements: vec![],
        span: ferricconf::Span { line: 0, column: 0 },
    };

    for entry in node.entries.iter().skip(1) {
        if let Some(key) = entry.key() {
            match key {
                "url" => {
                    if let kdlite::dom::Value::String(s) = &entry.value {
                        status_block
                            .statements
                            .push(ferricconf::Statement::Directive(ferricconf::Directive {
                                trailing_comment: None,
                                name: "url".to_string(),
                                args: vec![ferricconf::Value::String(
                                    s.to_string(),
                                    ferricconf::Span { line: 0, column: 0 },
                                )],
                                block: None,
                                span: ferricconf::Span { line: 0, column: 0 },
                            }));
                    }
                }
                "regex" => {
                    if let kdlite::dom::Value::String(s) = &entry.value {
                        if is_backtracking_regex(s) {
                            diagnostics.todo(
                                "Directive 'status' may not work correctly, \
                                as it uses backtracking regex syntax."
                                    .to_string(),
                            );
                        }
                        status_block
                            .statements
                            .push(ferricconf::Statement::Directive(ferricconf::Directive {
                                trailing_comment: None,
                                name: "regex".to_string(),
                                args: vec![ferricconf::Value::String(
                                    s.to_string(),
                                    ferricconf::Span { line: 0, column: 0 },
                                )],
                                block: None,
                                span: ferricconf::Span { line: 0, column: 0 },
                            }));
                    }
                }
                "body" => {
                    if let kdlite::dom::Value::String(s) = &entry.value {
                        status_block
                            .statements
                            .push(ferricconf::Statement::Directive(ferricconf::Directive {
                                trailing_comment: None,
                                name: "body".to_string(),
                                args: vec![ferricconf::Value::String(
                                    s.to_string(),
                                    ferricconf::Span { line: 0, column: 0 },
                                )],
                                block: None,
                                span: ferricconf::Span { line: 0, column: 0 },
                            }));
                    }
                }
                "location" => {
                    if let kdlite::dom::Value::String(s) = &entry.value {
                        status_block
                            .statements
                            .push(ferricconf::Statement::Directive(ferricconf::Directive {
                                trailing_comment: None,
                                name: "location".to_string(),
                                args: vec![convert_placeholders_into_interpolated_strings(
                                    s,
                                    diagnostics,
                                )],
                                block: None,
                                span: ferricconf::Span { line: 0, column: 0 },
                            }));
                    }
                }
                _ => {}
            }
        }
    }

    status_block
}

/// Translates `block` and `allow`.
fn translate_address_list(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    for entry in &node.entries {
        let Some((address, remark)) = kdl_str(&entry.value).map(canonical_address) else {
            continue;
        };
        if remark == RangeNote::UnusedInFerric2 {
            ctx.diagnostics.report(&format!(
                "`{} \"{address}\"` is for IPv4 clients. Ferron 2 used this range, with \
                 `::ffff:` before the address, for no client.",
                node.name()
            ));
        }
        ctx.statements
            .push(ferricconf::Statement::Directive(ferricconf::Directive {
                trailing_comment: None,
                name: node.name().to_owned(),
                args: vec![ferricconf::Value::String(
                    address,
                    ferricconf::Span { line: 0, column: 0 },
                )],
                block: None,
                span: ferricconf::Span { line: 0, column: 0 },
            }));
    }
}

fn translate_abort(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext { statements, .. } = ctx;
    let enabled = node
        .entries
        .first()
        .is_none_or(|e| kdl_bool(&e.value).unwrap_or(true));
    statements.push(ferricconf::Statement::Directive(ferricconf::Directive {
        trailing_comment: None,
        name: "abort".to_string(),
        args: vec![ferricconf::Value::Boolean(
            enabled,
            ferricconf::Span { line: 0, column: 0 },
        )],
        block: None,
        span: ferricconf::Span { line: 0, column: 0 },
    }));
}

fn translate_limit(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext { statements, .. } = ctx;
    let enabled = node
        .entries
        .first()
        .is_none_or(|e| kdl_bool(&e.value).unwrap_or(true));
    if enabled {
        let rate: Option<f64> = node
            .entries
            .iter()
            .find(|e| e.key() == Some("rate"))
            .and_then(|e| kdl_f64(&e.value));
        let burst: Option<f64> = node
            .entries
            .iter()
            .find(|e| e.key() == Some("burst"))
            .and_then(|e| kdl_f64(&e.value));

        let mut rl_block = ferricconf::Block {
            trailing_comments: HashMap::new(),
            blank_lines_before: HashMap::new(),
            statements: vec![],
            span: ferricconf::Span { line: 0, column: 0 },
        };
        if let Some(rate) = rate {
            rl_block
                .statements
                .push(ferricconf::Statement::Directive(ferricconf::Directive {
                    trailing_comment: None,
                    name: "rate".to_string(),
                    args: vec![ferricconf::Value::Float(
                        rate,
                        ferricconf::Span { line: 0, column: 0 },
                    )],
                    block: None,
                    span: ferricconf::Span { line: 0, column: 0 },
                }));
        }
        if let Some(burst) = burst {
            rl_block
                .statements
                .push(ferricconf::Statement::Directive(ferricconf::Directive {
                    trailing_comment: None,
                    name: "burst".to_string(),
                    args: vec![ferricconf::Value::Float(
                        burst,
                        ferricconf::Span { line: 0, column: 0 },
                    )],
                    block: None,
                    span: ferricconf::Span { line: 0, column: 0 },
                }));
        }
        statements.push(ferricconf::Statement::Directive(ferricconf::Directive {
            trailing_comment: None,
            name: "rate_limit".to_string(),
            args: vec![],
            block: Some(rl_block),
            span: ferricconf::Span { line: 0, column: 0 },
        }));
    } else {
        statements.push(ferricconf::Statement::Directive(ferricconf::Directive {
            trailing_comment: None,
            name: "rate_limit".to_string(),
            args: vec![ferricconf::Value::Boolean(
                false,
                ferricconf::Span { line: 0, column: 0 },
            )],
            block: None,
            span: ferricconf::Span { line: 0, column: 0 },
        }));
    }
}

fn translate_log(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        observability_log, ..
    } = ctx;
    let path = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    if let Some(path) = path {
        let mut log_block = ferricconf::Block {
            trailing_comments: HashMap::new(),
            blank_lines_before: HashMap::new(),
            statements: vec![],
            span: ferricconf::Span { line: 0, column: 0 },
        };
        log_block
            .statements
            .push(ferricconf::Statement::Directive(ferricconf::Directive {
                trailing_comment: None,
                name: "access_log".to_string(),
                args: vec![ferricconf::Value::String(
                    path,
                    ferricconf::Span { line: 0, column: 0 },
                )],
                block: None,
                span: ferricconf::Span { line: 0, column: 0 },
            }));
        let statements = &mut observability_log.statements;
        statements.push(ferricconf::Statement::Directive(ferricconf::Directive {
            trailing_comment: None,
            name: "provider".to_string(),
            args: vec![ferricconf::Value::String(
                "file".to_string(),
                ferricconf::Span { line: 0, column: 0 },
            )],
            block: None,
            span: ferricconf::Span { line: 0, column: 0 },
        }));
        statements.extend(log_block.statements);
    }
}

fn translate_error_log(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        observability_error_log,
        ..
    } = ctx;
    let path = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    if let Some(path) = path {
        let statements = &mut observability_error_log.statements;
        statements.push(ferricconf::Statement::Directive(ferricconf::Directive {
            trailing_comment: None,
            name: "provider".to_string(),
            args: vec![ferricconf::Value::String(
                "file".to_string(),
                ferricconf::Span { line: 0, column: 0 },
            )],
            block: None,
            span: ferricconf::Span { line: 0, column: 0 },
        }));
        statements.push(ferricconf::Statement::Directive(ferricconf::Directive {
            trailing_comment: None,
            name: "error_log".to_string(),
            args: vec![ferricconf::Value::String(
                path,
                ferricconf::Span { line: 0, column: 0 },
            )],
            block: None,
            span: ferricconf::Span { line: 0, column: 0 },
        }));
    }
}

fn translate_otlp_endpoints(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        observability_otlp, ..
    } = ctx;
    let endpoint = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    if let Some(endpoint) = endpoint {
        let mut signal_block = ferricconf::Block {
            trailing_comments: HashMap::new(),
            blank_lines_before: HashMap::new(),
            statements: vec![],
            span: ferricconf::Span { line: 0, column: 0 },
        };
        if let Some(proto) = node
            .entries
            .iter()
            .find(|e| e.key() == Some("protocol"))
            .and_then(|e| kdl_str(&e.value).map(str::to_string))
        {
            signal_block
                .statements
                .push(ferricconf::Statement::Directive(ferricconf::Directive {
                    trailing_comment: None,
                    name: "protocol".to_string(),
                    args: vec![ferricconf::Value::String(
                        proto,
                        ferricconf::Span { line: 0, column: 0 },
                    )],
                    block: None,
                    span: ferricconf::Span { line: 0, column: 0 },
                }));
        }
        if let Some(auth) = node
            .entries
            .iter()
            .find(|e| e.key() == Some("authorization"))
            .and_then(|e| kdl_str(&e.value).map(str::to_string))
        {
            signal_block
                .statements
                .push(ferricconf::Statement::Directive(ferricconf::Directive {
                    trailing_comment: None,
                    name: "authorization".to_string(),
                    args: vec![ferricconf::Value::String(
                        auth,
                        ferricconf::Span { line: 0, column: 0 },
                    )],
                    block: None,
                    span: ferricconf::Span { line: 0, column: 0 },
                }));
        }
        if !observability_otlp
            .statements
            .iter()
            .any(is_provider_directive)
        {
            observability_otlp
                .statements
                .push(ferricconf::Statement::Directive(ferricconf::Directive {
                    trailing_comment: None,
                    name: "provider".to_string(),
                    args: vec![ferricconf::Value::String(
                        "otlp".to_string(),
                        ferricconf::Span { line: 0, column: 0 },
                    )],
                    block: None,
                    span: ferricconf::Span { line: 0, column: 0 },
                }));
        }
        observability_otlp
            .statements
            .push(ferricconf::Statement::Directive(ferricconf::Directive {
                trailing_comment: None,
                name: node.name().replace("otlp_", ""),
                args: vec![ferricconf::Value::String(
                    endpoint,
                    ferricconf::Span { line: 0, column: 0 },
                )],
                block: Some(signal_block),
                span: ferricconf::Span { line: 0, column: 0 },
            }));
    }
}

fn translate_log_date_format(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        date_format,
        observability_log,
        observability_otlp,
        ..
    } = ctx;
    let value = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    if let Some(value) = value {
        observability_log.statements.iter_mut().for_each(|s| {
            if let ferricconf::Statement::Directive(d) = s
                && d.name == "access_pattern"
            {
                d.args.iter_mut().for_each(|a| {
                    if let ferricconf::Value::String(s, _) = a {
                        *s = s.replace("%t", &format!("%{{{value}}}t"));
                    }
                });
            }
        });
        observability_otlp.statements.iter_mut().for_each(|s| {
            if let ferricconf::Statement::Directive(d) = s
                && d.name == "access_pattern"
            {
                d.args.iter_mut().for_each(|a| {
                    if let ferricconf::Value::String(s, _) = a {
                        *s = s.replace("%t", &format!("%{{{value}}}t"));
                    }
                });
            }
        });
        *date_format = Some(value);
    }
}

/// Converts the `{name}` placeholders of a Ferron 2 log format into
/// Ferric 3 `%` fields. Unknown placeholders are removed, and text after an
/// unclosed `{` is kept as written.
fn convert_log_placeholders(format: &str, date_format: Option<&str>) -> String {
    let mut converted = String::with_capacity(format.len());
    let mut rest = format;
    while let Some((before, after_open)) = rest.split_once('{') {
        let Some((name, after_close)) = after_open.split_once('}') else {
            break;
        };
        converted.push_str(before);
        match name {
            "path"
            | "path_and_query"
            | "method"
            | "version"
            | "scheme"
            | "client_ip"
            | "client_port"
            | "client_ip_canonical"
            | "server_ip"
            | "server_port"
            | "server_ip_canonical"
            | "auth_user"
            | "content_length" => {
                converted.push('%');
                converted.push_str(name);
            }
            "status_code" => converted.push_str("%status"),
            "timestamp" => match date_format {
                Some(date_format) => {
                    converted.push_str("%{");
                    converted.push_str(date_format);
                    converted.push_str("}t");
                }
                None => converted.push_str("%t"),
            },
            _ => {
                if let Some(header) = name.strip_prefix("header:") {
                    converted.push_str("%{");
                    converted.push_str(header);
                    converted.push_str("}i");
                }
            }
        }
        rest = after_close;
    }
    converted.push_str(rest);
    converted
}

fn translate_log_format(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        date_format,
        observability_log,
        observability_otlp,
        ..
    } = ctx;
    let value = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string))
        .map(|value| convert_log_placeholders(&value, date_format.as_deref()));
    // FIXME: Ferric 3 takes a text pattern in `access_pattern`; `format` only
    // selects the formatter, such as `text` or `json`.
    if let Some(value) = value {
        observability_log
            .statements
            .push(ferricconf::Statement::Directive(ferricconf::Directive {
                trailing_comment: None,
                name: "format".to_string(),
                args: vec![ferricconf::Value::String(
                    value.clone(),
                    ferricconf::Span { line: 0, column: 0 },
                )],
                block: None,
                span: ferricconf::Span { line: 0, column: 0 },
            }));
        observability_otlp
            .statements
            .push(ferricconf::Statement::Directive(ferricconf::Directive {
                trailing_comment: None,
                name: "format".to_string(),
                args: vec![ferricconf::Value::String(
                    value,
                    ferricconf::Span { line: 0, column: 0 },
                )],
                block: None,
                span: ferricconf::Span { line: 0, column: 0 },
            }));
    }
}

fn translate_log_json(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        observability_log,
        observability_otlp,
        ..
    } = ctx;
    let mut log_block = ferricconf::Block {
        trailing_comments: HashMap::new(),
        blank_lines_before: HashMap::new(),
        statements: vec![],
        span: ferricconf::Span { line: 0, column: 0 },
    };
    log_block
        .statements
        .push(ferricconf::Statement::Directive(ferricconf::Directive {
            trailing_comment: None,
            name: "format".to_string(),
            args: vec![ferricconf::Value::String(
                "json".to_string(),
                ferricconf::Span { line: 0, column: 0 },
            )],
            block: None,
            span: ferricconf::Span { line: 0, column: 0 },
        }));
    for entry in &node.entries {
        if let Some(key) = entry.key()
            && let kdlite::dom::Value::String(s) = &entry.value
        {
            log_block
                .statements
                .push(ferricconf::Statement::Directive(ferricconf::Directive {
                    trailing_comment: None,
                    name: "field".to_string(),
                    args: vec![
                        ferricconf::Value::String(
                            key.to_string(),
                            ferricconf::Span { line: 0, column: 0 },
                        ),
                        ferricconf::Value::String(
                            s.to_string(),
                            ferricconf::Span { line: 0, column: 0 },
                        ),
                    ],
                    block: None,
                    span: ferricconf::Span { line: 0, column: 0 },
                }));
        }
    }
    observability_log
        .statements
        .extend(log_block.statements.clone());
    observability_otlp.statements.extend(log_block.statements);
}

#[derive(Clone, Copy)]
enum OtlpOption {
    ServiceName,
    NoVerification,
}

impl OtlpOption {
    const fn name(self) -> &'static str {
        match self {
            Self::ServiceName => "service_name",
            Self::NoVerification => "no_verification",
        }
    }
}

fn translate_otlp_option(
    node: &kdlite::dom::Node<'static>,
    ctx: &mut BlockContext<'_>,
    option: OtlpOption,
) {
    let BlockContext {
        observability_otlp, ..
    } = ctx;
    let value = node.entries.first().map(|e| match &e.value {
        kdlite::dom::Value::String(s) => {
            ferricconf::Value::String(s.to_string(), ferricconf::Span { line: 0, column: 0 })
        }
        kdlite::dom::Value::Bool(b) => {
            ferricconf::Value::Boolean(*b, ferricconf::Span { line: 0, column: 0 })
        }
        kdlite::dom::Value::Integer(_)
        | kdlite::dom::Value::Float(_)
        | kdlite::dom::Value::Null => {
            ferricconf::Value::Boolean(true, ferricconf::Span { line: 0, column: 0 })
        }
    });
    if let Some(value) = value {
        observability_otlp
            .statements
            .push(ferricconf::Statement::Directive(ferricconf::Directive {
                trailing_comment: None,
                name: option.name().to_string(),
                args: vec![value],
                block: None,
                span: ferricconf::Span { line: 0, column: 0 },
            }));
    }
}

#[derive(Clone, Copy)]
enum LogKind {
    Access,
    Error,
}

#[derive(Clone, Copy)]
enum RotationLimit {
    Size,
    Keep,
}

fn translate_log_rotation(
    node: &kdlite::dom::Node<'static>,
    ctx: &mut BlockContext<'_>,
    log: LogKind,
    limit: RotationLimit,
) {
    let BlockContext {
        observability_log,
        observability_error_log,
        ..
    } = ctx;
    let value = node.entries.first().and_then(|e| kdl_i64(&e.value));
    if let Some(value) = value {
        let (log_block, name) = match (log, limit) {
            (LogKind::Access, RotationLimit::Size) => (observability_log, "access_log_rotate_size"),
            (LogKind::Access, RotationLimit::Keep) => (observability_log, "access_log_rotate_keep"),
            (LogKind::Error, RotationLimit::Size) => {
                (observability_error_log, "error_log_rotate_size")
            }
            (LogKind::Error, RotationLimit::Keep) => {
                (observability_error_log, "error_log_rotate_keep")
            }
        };
        log_block
            .statements
            .push(ferricconf::Statement::Directive(ferricconf::Directive {
                trailing_comment: None,
                name: name.to_string(),
                args: vec![ferricconf::Value::Integer(
                    value,
                    ferricconf::Span { line: 0, column: 0 },
                )],
                block: None,
                span: ferricconf::Span { line: 0, column: 0 },
            }));
    }
}

fn translate_proxy(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        nested_directives,
        diagnostics,
        ..
    } = ctx;
    let to = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    let proxy_block = nested_directives
        .entry("proxy".to_string())
        .or_insert_with(|| ferricconf::Block {
            trailing_comments: HashMap::new(),
            blank_lines_before: HashMap::new(),
            statements: vec![],
            span: ferricconf::Span { line: 0, column: 0 },
        });
    if let Some(to) = to {
        proxy_block
            .statements
            .push(ferricconf::Statement::Directive(ferricconf::Directive {
                trailing_comment: None,
                name: "upstream".to_string(),
                args: vec![ferricconf::Value::String(
                    to,
                    ferricconf::Span { line: 0, column: 0 },
                )],
                block: None,
                span: ferricconf::Span { line: 0, column: 0 },
            }));
    } else {
        diagnostics.warn("Directive 'proxy' was ignored because it is missing a target.");
    }
    for entry in node.entries.iter().skip(1) {
        if let Some(option) = entry
            .key()
            .and_then(|key| proxy_entry_option(key, &entry.value))
        {
            proxy_block.statements.push(option);
        }
    }
}

/// Translates a `unix`, `limit` or `idle_timeout` property of a Ferron 2
/// `proxy` directive into a statement of the Ferric 3 `proxy` block. Returns
/// `None` for other keys and for values of the wrong kind.
fn proxy_entry_option(key: &str, value: &kdlite::dom::Value<'_>) -> Option<ferricconf::Statement> {
    let directive = match key {
        "unix" => ferricconf::Directive {
            trailing_comment: None,
            name: "upstream".to_string(),
            args: vec![ferricconf::Value::String(
                "http://backend".to_string(),
                ferricconf::Span { line: 0, column: 0 },
            )],
            block: Some(ferricconf::Block {
                trailing_comments: HashMap::new(),
                blank_lines_before: HashMap::new(),
                statements: vec![ferricconf::Statement::Directive(ferricconf::Directive {
                    trailing_comment: None,
                    name: "unix".to_string(),
                    args: vec![ferricconf::Value::String(
                        kdl_str(value)?.to_string(),
                        ferricconf::Span { line: 0, column: 0 },
                    )],
                    block: None,
                    span: ferricconf::Span { line: 0, column: 0 },
                })],
                span: ferricconf::Span { line: 0, column: 0 },
            }),
            span: ferricconf::Span { line: 0, column: 0 },
        },
        "limit" => ferricconf::Directive {
            trailing_comment: None,
            name: "limit".to_string(),
            args: vec![ferricconf::Value::Integer(
                kdl_i64(value)?,
                ferricconf::Span { line: 0, column: 0 },
            )],
            block: None,
            span: ferricconf::Span { line: 0, column: 0 },
        },
        "idle_timeout" => ferricconf::Directive {
            trailing_comment: None,
            name: "idle_timeout".to_string(),
            args: vec![ferricconf::Value::String(
                // FIXME: Ferric 3 durations have no `ms` suffix, so it rejects this value.
                format!("{}ms", kdl_integer(value)?),
                ferricconf::Span { line: 0, column: 0 },
            )],
            block: None,
            span: ferricconf::Span { line: 0, column: 0 },
        },
        _ => return None,
    };
    Some(ferricconf::Statement::Directive(directive))
}

fn translate_lb_health_check(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    let enabled = node
        .entries
        .first()
        .is_none_or(|e| kdl_bool(&e.value).unwrap_or(true));
    nested_directives
        .entry("proxy".to_string())
        .or_insert_with(|| ferricconf::Block {
            trailing_comments: HashMap::new(),
            blank_lines_before: HashMap::new(),
            statements: vec![],
            span: ferricconf::Span { line: 0, column: 0 },
        })
        .statements
        .push(ferricconf::Statement::Directive(ferricconf::Directive {
            trailing_comment: None,
            name: "circuit_breaker".to_string(),
            args: vec![ferricconf::Value::Boolean(
                enabled,
                ferricconf::Span { line: 0, column: 0 },
            )],
            block: None,
            span: ferricconf::Span { line: 0, column: 0 },
        }));
}

fn translate_lb_health_check_max_fails(
    node: &kdlite::dom::Node<'static>,
    ctx: &mut BlockContext<'_>,
) {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    if let Some(e) = node.entries.first()
        && let kdlite::dom::Value::Integer(i) = &e.value
    {
        let proxy_statements = &mut nested_directives
            .entry("proxy".to_string())
            .or_insert_with(|| ferricconf::Block {
                trailing_comments: HashMap::new(),
                blank_lines_before: HashMap::new(),
                statements: vec![],
                span: ferricconf::Span { line: 0, column: 0 },
            })
            .statements;
        push_circuit_breaker_option(
            proxy_statements,
            ferricconf::Statement::Directive(ferricconf::Directive {
                trailing_comment: None,
                name: "max_fails".to_string(),
                args: vec![ferricconf::Value::Integer(
                    i128_to_i64_saturating(*i),
                    ferricconf::Span { line: 0, column: 0 },
                )],
                block: None,
                span: ferricconf::Span { line: 0, column: 0 },
            }),
        );
    }
}

fn translate_proxy_flags(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    let enabled = node
        .entries
        .first()
        .is_none_or(|e| kdl_bool(&e.value).unwrap_or(true));
    nested_directives
        .entry("proxy".to_string())
        .or_insert_with(|| ferricconf::Block {
            trailing_comments: HashMap::new(),
            blank_lines_before: HashMap::new(),
            statements: vec![],
            span: ferricconf::Span { line: 0, column: 0 },
        })
        .statements
        .push(ferricconf::Statement::Directive(ferricconf::Directive {
            trailing_comment: None,
            name: node
                .name()
                .to_string()
                .strip_prefix("proxy_")
                .unwrap_or_else(|| {
                    node.name()
                        .strip_prefix("lb_")
                        .unwrap_or_else(|| node.name())
                })
                .to_string(),
            args: vec![ferricconf::Value::Boolean(
                enabled,
                ferricconf::Span { line: 0, column: 0 },
            )],
            block: None,
            span: ferricconf::Span { line: 0, column: 0 },
        }));
}

fn translate_lb_algorithm(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    let alg = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    if let Some(alg) = alg {
        nested_directives
            .entry("proxy".to_string())
            .or_insert_with(|| ferricconf::Block {
                trailing_comments: HashMap::new(),
                blank_lines_before: HashMap::new(),
                statements: vec![],
                span: ferricconf::Span { line: 0, column: 0 },
            })
            .statements
            .push(ferricconf::Statement::Directive(ferricconf::Directive {
                trailing_comment: None,
                name: "algorithm".to_string(),
                args: vec![ferricconf::Value::String(
                    alg,
                    ferricconf::Span { line: 0, column: 0 },
                )],
                block: None,
                span: ferricconf::Span { line: 0, column: 0 },
            }));
    }
}

fn translate_lb_health_check_window(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    if let Some(e) = node.entries.first()
        && let kdlite::dom::Value::Integer(i) = &e.value
    {
        let proxy_statements = &mut nested_directives
            .entry("proxy".to_string())
            .or_insert_with(|| ferricconf::Block {
                trailing_comments: HashMap::new(),
                blank_lines_before: HashMap::new(),
                statements: vec![],
                span: ferricconf::Span { line: 0, column: 0 },
            })
            .statements;
        push_circuit_breaker_option(
            proxy_statements,
            ferricconf::Statement::Directive(ferricconf::Directive {
                trailing_comment: None,
                name: "window".to_string(),
                args: vec![ferricconf::Value::String(
                    // FIXME: Ferric 3 durations have no `ms` suffix, so it rejects this value.
                    format!("{i}ms"),
                    ferricconf::Span { line: 0, column: 0 },
                )],
                block: None,
                span: ferricconf::Span { line: 0, column: 0 },
            }),
        );
    }
}

fn translate_proxy_proxy_header(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    let ver = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    if let Some(ver) = ver {
        nested_directives
            .entry("proxy".to_string())
            .or_insert_with(|| ferricconf::Block {
                trailing_comments: HashMap::new(),
                blank_lines_before: HashMap::new(),
                statements: vec![],
                span: ferricconf::Span { line: 0, column: 0 },
            })
            .statements
            .push(ferricconf::Statement::Directive(ferricconf::Directive {
                trailing_comment: None,
                name: "proxy_header".to_string(),
                args: vec![ferricconf::Value::String(
                    ver,
                    ferricconf::Span { line: 0, column: 0 },
                )],
                block: None,
                span: ferricconf::Span { line: 0, column: 0 },
            }));
    }
}

fn translate_proxy_srv(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext { statements, .. } = ctx;
    let to = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    if let Some(to) = to {
        statements.push(ferricconf::Statement::Directive(ferricconf::Directive {
            trailing_comment: None,
            name: "proxy".to_string(),
            args: vec![],
            block: Some(ferricconf::Block {
                trailing_comments: HashMap::new(),
                blank_lines_before: HashMap::new(),
                statements: vec![ferricconf::Statement::Directive(ferricconf::Directive {
                    trailing_comment: None,
                    name: "srv".to_string(),
                    args: vec![ferricconf::Value::String(
                        to,
                        ferricconf::Span { line: 0, column: 0 },
                    )],
                    block: None,
                    span: ferricconf::Span { line: 0, column: 0 },
                })],
                span: ferricconf::Span { line: 0, column: 0 },
            }),
            span: ferricconf::Span { line: 0, column: 0 },
        }));
    }
}

fn translate_forward_proxy(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext { statements, .. } = ctx;
    let enabled = node
        .entries
        .first()
        .is_none_or(|e| kdl_bool(&e.value).unwrap_or(true));
    if !enabled {
        statements.push(ferricconf::Statement::Directive(ferricconf::Directive {
            trailing_comment: None,
            name: "forward_proxy".to_string(),
            args: vec![ferricconf::Value::Boolean(
                false,
                ferricconf::Span { line: 0, column: 0 },
            )],
            block: None,
            span: ferricconf::Span { line: 0, column: 0 },
        }));
        return;
    }
    let mut fp_block = ferricconf::Block {
        trailing_comments: HashMap::new(),
        blank_lines_before: HashMap::new(),
        statements: vec![],
        span: ferricconf::Span { line: 0, column: 0 },
    };
    if let Some(children) = &node.children {
        for child in &children.nodes {
            match child.name() {
                "allow_domains" => {
                    let domains = child
                        .entries
                        .iter()
                        .filter_map(|e| match &e.value {
                            kdlite::dom::Value::String(s) => Some(ferricconf::Value::String(
                                s.to_string(),
                                ferricconf::Span { line: 0, column: 0 },
                            )),
                            kdlite::dom::Value::Integer(_)
                            | kdlite::dom::Value::Float(_)
                            | kdlite::dom::Value::Bool(_)
                            | kdlite::dom::Value::Null => None,
                        })
                        .collect::<Vec<_>>();
                    fp_block.statements.push(ferricconf::Statement::Directive(
                        ferricconf::Directive {
                            trailing_comment: None,
                            name: "allow_domains".to_string(),
                            args: domains,
                            block: None,
                            span: ferricconf::Span { line: 0, column: 0 },
                        },
                    ));
                }
                "allow_ports" => {
                    let ports = child
                        .entries
                        .iter()
                        .filter_map(|e| match &e.value {
                            kdlite::dom::Value::Integer(i) => Some(ferricconf::Value::Integer(
                                i128_to_i64_saturating(*i),
                                ferricconf::Span { line: 0, column: 0 },
                            )),
                            kdlite::dom::Value::String(_)
                            | kdlite::dom::Value::Float(_)
                            | kdlite::dom::Value::Bool(_)
                            | kdlite::dom::Value::Null => None,
                        })
                        .collect::<Vec<_>>();
                    fp_block.statements.push(ferricconf::Statement::Directive(
                        ferricconf::Directive {
                            trailing_comment: None,
                            name: "allow_ports".to_string(),
                            args: ports,
                            block: None,
                            span: ferricconf::Span { line: 0, column: 0 },
                        },
                    ));
                }
                _ => {}
            }
        }
    }
    statements.push(ferricconf::Statement::Directive(ferricconf::Directive {
        trailing_comment: None,
        name: "forward_proxy".to_string(),
        args: vec![],
        block: Some(fp_block),
        span: ferricconf::Span { line: 0, column: 0 },
    }));
}

#[derive(Clone, Copy)]
enum RequestHeaderEdit {
    Add,
    Remove,
    Replace,
}

fn translate_proxy_request_headers(
    node: &kdlite::dom::Node<'static>,
    ctx: &mut BlockContext<'_>,
    edit: RequestHeaderEdit,
) {
    let BlockContext {
        nested_directives,
        diagnostics,
        ..
    } = ctx;
    let name = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    let value = node.entries.get(1).and_then(|e| match &e.value {
        kdlite::dom::Value::String(s) => Some(convert_placeholders_into_interpolated_strings(
            s,
            diagnostics,
        )),
        kdlite::dom::Value::Integer(_)
        | kdlite::dom::Value::Float(_)
        | kdlite::dom::Value::Bool(_)
        | kdlite::dom::Value::Null => None,
    });

    let directive = match edit {
        RequestHeaderEdit::Add => {
            if let (Some(name), Some(value)) = (name, value) {
                ferricconf::Statement::Directive(ferricconf::Directive {
                    trailing_comment: None,
                    name: "request_header".to_string(),
                    args: vec![
                        ferricconf::Value::String(
                            format!("+{name}"),
                            ferricconf::Span { line: 0, column: 0 },
                        ),
                        value,
                    ],
                    block: None,
                    span: ferricconf::Span { line: 0, column: 0 },
                })
            } else {
                return;
            }
        }
        RequestHeaderEdit::Remove => {
            if let Some(name) = name {
                ferricconf::Statement::Directive(ferricconf::Directive {
                    trailing_comment: None,
                    name: "request_header".to_string(),
                    args: vec![ferricconf::Value::String(
                        format!("-{name}"),
                        ferricconf::Span { line: 0, column: 0 },
                    )],
                    block: None,
                    span: ferricconf::Span { line: 0, column: 0 },
                })
            } else {
                return;
            }
        }
        RequestHeaderEdit::Replace => {
            if let (Some(name), Some(value)) = (name, value) {
                ferricconf::Statement::Directive(ferricconf::Directive {
                    trailing_comment: None,
                    name: "request_header".to_string(),
                    args: vec![
                        ferricconf::Value::String(name, ferricconf::Span { line: 0, column: 0 }),
                        value,
                    ],
                    block: None,
                    span: ferricconf::Span { line: 0, column: 0 },
                })
            } else {
                return;
            }
        }
    };
    nested_directives
        .entry("proxy".to_string())
        .or_insert_with(|| ferricconf::Block {
            trailing_comments: HashMap::new(),
            blank_lines_before: HashMap::new(),
            statements: vec![],
            span: ferricconf::Span { line: 0, column: 0 },
        })
        .statements
        .push(directive);
}

fn translate_concurrent_conns(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        statements,
        diagnostics,
        ..
    } = ctx;
    let argument = node.entries.first().map(|entry| &entry.value);
    // Ferron 2 had no limit then.
    let is_unlimited = argument.is_some_and(|value| matches!(value, kdlite::dom::Value::Null));
    if is_unlimited && node.name() == "auth_to_concurrent_conns" {
        diagnostics.warn(
            "Directive 'auth_to_concurrent_conns #null' became 'auth_to_concurrent_conns false', which means no limit. Ferric 3 recommends a limit.",
        );
        statements.push(ferricconf::Statement::Directive(ferricconf::Directive {
            trailing_comment: None,
            name: node.name().to_string(),
            args: vec![ferricconf::Value::Boolean(
                false,
                ferricconf::Span { line: 0, column: 0 },
            )],
            block: None,
            span: ferricconf::Span { line: 0, column: 0 },
        }));
        return;
    }
    let value = if is_unlimited {
        diagnostics.warn(format!(
            "Directive '{} #null' became the highest limit, because Ferric 3 always has one. Set a limit that the server can handle, or remove the directive for the default.",
            node.name()
        ));
        Some(i64::MAX)
    } else {
        argument.and_then(kdl_i64)
    };
    if let Some(value) = value {
        if value < 1 {
            diagnostics.warn(format!(
                "Directive '{} {value}' was dropped: with it, Ferron 2 never connected to a backend, and Ferric 3 refuses it. The default limit applies.",
                node.name()
            ));
            return;
        }
        statements.push(ferricconf::Statement::Directive(ferricconf::Directive {
            trailing_comment: None,
            name: node.name().to_string(),
            args: vec![ferricconf::Value::Integer(
                value,
                ferricconf::Span { line: 0, column: 0 },
            )],
            block: None,
            span: ferricconf::Span { line: 0, column: 0 },
        }));
    }
}

fn translate_root(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        statements,
        diagnostics,
        ..
    } = ctx;
    let path = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    if let Some(path) = path {
        statements.push(ferricconf::Statement::Directive(ferricconf::Directive {
            trailing_comment: None,
            name: "root".to_string(),
            args: vec![ferricconf::Value::String(
                path,
                ferricconf::Span { line: 0, column: 0 },
            )],
            block: None,
            span: ferricconf::Span { line: 0, column: 0 },
        }));
    } else {
        diagnostics.warn("Directive 'root' was ignored because it is missing a path.");
    }
}

fn translate_static_file_flags(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext { statements, .. } = ctx;
    let enabled = node
        .entries
        .first()
        .is_none_or(|e| kdl_bool(&e.value).unwrap_or(true));
    statements.push(ferricconf::Statement::Directive(ferricconf::Directive {
        trailing_comment: None,
        name: node.name().to_string(),
        args: vec![ferricconf::Value::Boolean(
            enabled,
            ferricconf::Span { line: 0, column: 0 },
        )],
        block: None,
        span: ferricconf::Span { line: 0, column: 0 },
    }));
}

fn translate_mime_type(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext { statements, .. } = ctx;
    let ext = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    let mime = node
        .entries
        .get(1)
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    if let (Some(ext), Some(mime)) = (ext, mime) {
        statements.push(ferricconf::Statement::Directive(ferricconf::Directive {
            trailing_comment: None,
            name: "mime_type".to_string(),
            args: vec![
                ferricconf::Value::String(ext, ferricconf::Span { line: 0, column: 0 }),
                ferricconf::Value::String(mime, ferricconf::Span { line: 0, column: 0 }),
            ],
            block: None,
            span: ferricconf::Span { line: 0, column: 0 },
        }));
    }
}

fn translate_index(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext { statements, .. } = ctx;
    let files = node
        .entries
        .iter()
        .filter_map(|e| match &e.value {
            kdlite::dom::Value::String(s) => Some(ferricconf::Value::String(
                s.to_string(),
                ferricconf::Span { line: 0, column: 0 },
            )),
            kdlite::dom::Value::Integer(_)
            | kdlite::dom::Value::Float(_)
            | kdlite::dom::Value::Bool(_)
            | kdlite::dom::Value::Null => None,
        })
        .collect::<Vec<_>>();
    statements.push(ferricconf::Statement::Directive(ferricconf::Directive {
        trailing_comment: None,
        name: "index".to_string(),
        args: files,
        block: None,
        span: ferricconf::Span { line: 0, column: 0 },
    }));
}

fn translate_cache(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        statements,
        nested_directives,
        ..
    } = ctx;
    let enabled = node
        .entries
        .first()
        .is_none_or(|e| kdl_bool(&e.value).unwrap_or(true));
    if enabled {
        nested_directives
            .entry("cache".to_string())
            .or_insert_with(|| ferricconf::Block {
                trailing_comments: HashMap::new(),
                blank_lines_before: HashMap::new(),
                statements: vec![],
                span: ferricconf::Span { line: 0, column: 0 },
            });
    } else {
        statements.push(ferricconf::Statement::Directive(ferricconf::Directive {
            trailing_comment: None,
            name: "cache".to_string(),
            args: vec![ferricconf::Value::Boolean(
                enabled,
                ferricconf::Span { line: 0, column: 0 },
            )],
            block: None,
            span: ferricconf::Span { line: 0, column: 0 },
        }));
    }
}

fn translate_cache_max_entries(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    let value = node.entries.first().and_then(|e| kdl_i64(&e.value));
    if let Some(value) = value {
        nested_directives
            .entry("cache".to_string())
            .or_insert_with(|| ferricconf::Block {
                trailing_comments: HashMap::new(),
                blank_lines_before: HashMap::new(),
                statements: vec![],
                span: ferricconf::Span { line: 0, column: 0 },
            })
            .statements
            .push(ferricconf::Statement::Directive(ferricconf::Directive {
                trailing_comment: None,
                name: "max_entries".to_string(),
                args: vec![ferricconf::Value::Integer(
                    value,
                    ferricconf::Span { line: 0, column: 0 },
                )],
                block: None,
                span: ferricconf::Span { line: 0, column: 0 },
            }));
    }
}

fn translate_cache_max_response_size(
    node: &kdlite::dom::Node<'static>,
    ctx: &mut BlockContext<'_>,
) {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    let value = node.entries.first().and_then(|e| kdl_i64(&e.value));
    if let Some(value) = value {
        nested_directives
            .entry("cache".to_string())
            .or_insert_with(|| ferricconf::Block {
                trailing_comments: HashMap::new(),
                blank_lines_before: HashMap::new(),
                statements: vec![],
                span: ferricconf::Span { line: 0, column: 0 },
            })
            .statements
            .push(ferricconf::Statement::Directive(ferricconf::Directive {
                trailing_comment: None,
                name: "max_response_size".to_string(),
                args: vec![ferricconf::Value::Integer(
                    value,
                    ferricconf::Span { line: 0, column: 0 },
                )],
                block: None,
                span: ferricconf::Span { line: 0, column: 0 },
            }));
    }
}

fn translate_cache_vary(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    let headers = node
        .entries
        .iter()
        .filter_map(|e| match &e.value {
            kdlite::dom::Value::String(s) => Some(ferricconf::Value::String(
                s.to_string(),
                ferricconf::Span { line: 0, column: 0 },
            )),
            kdlite::dom::Value::Integer(_)
            | kdlite::dom::Value::Float(_)
            | kdlite::dom::Value::Bool(_)
            | kdlite::dom::Value::Null => None,
        })
        .collect::<Vec<_>>();
    nested_directives
        .entry("cache".to_string())
        .or_insert_with(|| ferricconf::Block {
            trailing_comments: HashMap::new(),
            blank_lines_before: HashMap::new(),
            statements: vec![],
            span: ferricconf::Span { line: 0, column: 0 },
        })
        .statements
        .push(ferricconf::Statement::Directive(ferricconf::Directive {
            trailing_comment: None,
            name: "vary".to_string(),
            args: headers,
            block: None,
            span: ferricconf::Span { line: 0, column: 0 },
        }));
}

fn translate_cache_ignore(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    let headers = node
        .entries
        .iter()
        .filter_map(|e| match &e.value {
            kdlite::dom::Value::String(s) => Some(ferricconf::Value::String(
                s.to_string(),
                ferricconf::Span { line: 0, column: 0 },
            )),
            kdlite::dom::Value::Integer(_)
            | kdlite::dom::Value::Float(_)
            | kdlite::dom::Value::Bool(_)
            | kdlite::dom::Value::Null => None,
        })
        .collect::<Vec<_>>();
    nested_directives
        .entry("cache".to_string())
        .or_insert_with(|| ferricconf::Block {
            trailing_comments: HashMap::new(),
            blank_lines_before: HashMap::new(),
            statements: vec![],
            span: ferricconf::Span { line: 0, column: 0 },
        })
        .statements
        .push(ferricconf::Statement::Directive(ferricconf::Directive {
            trailing_comment: None,
            name: "ignore".to_string(),
            args: headers,
            block: None,
            span: ferricconf::Span { line: 0, column: 0 },
        }));
}

fn translate_file_cache_control(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext { statements, .. } = ctx;
    let value = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    if let Some(value) = value {
        statements.push(ferricconf::Statement::Directive(ferricconf::Directive {
            trailing_comment: None,
            name: "file_cache_control".to_string(),
            args: vec![ferricconf::Value::String(
                value,
                ferricconf::Span { line: 0, column: 0 },
            )],
            block: None,
            span: ferricconf::Span { line: 0, column: 0 },
        }));
    }
}

fn translate_replace(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext { statements, .. } = ctx;
    let search = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    let replace = node
        .entries
        .get(1)
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    let once = node
        .entries
        .iter()
        .find(|e| e.key() == Some("once"))
        .and_then(|e| kdl_bool(&e.value))
        .unwrap_or(true);

    if let (Some(search), Some(replace)) = (search, replace) {
        let mut replace_block = ferricconf::Block {
            trailing_comments: HashMap::new(),
            blank_lines_before: HashMap::new(),
            statements: vec![],
            span: ferricconf::Span { line: 0, column: 0 },
        };
        if !once {
            replace_block
                .statements
                .push(ferricconf::Statement::Directive(ferricconf::Directive {
                    trailing_comment: None,
                    name: "once".to_string(),
                    args: vec![ferricconf::Value::Boolean(
                        false,
                        ferricconf::Span { line: 0, column: 0 },
                    )],
                    block: None,
                    span: ferricconf::Span { line: 0, column: 0 },
                }));
        }
        statements.push(ferricconf::Statement::Directive(ferricconf::Directive {
            trailing_comment: None,
            name: "replace".to_string(),
            args: vec![
                ferricconf::Value::String(search, ferricconf::Span { line: 0, column: 0 }),
                ferricconf::Value::String(replace, ferricconf::Span { line: 0, column: 0 }),
            ],
            block: (!once).then_some(replace_block),
            span: ferricconf::Span { line: 0, column: 0 },
        }));
    }
}

fn translate_replace_last_modified(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext { statements, .. } = ctx;
    let value = node
        .entries
        .first()
        .is_none_or(|e| kdl_bool(&e.value).unwrap_or(true));
    statements.push(ferricconf::Statement::Directive(ferricconf::Directive {
        trailing_comment: None,
        name: "replace_last_modified".to_string(),
        args: vec![ferricconf::Value::Boolean(
            value,
            ferricconf::Span { line: 0, column: 0 },
        )],
        block: None,
        span: ferricconf::Span { line: 0, column: 0 },
    }));
}

fn translate_replace_filter_types(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext { statements, .. } = ctx;
    let types = node
        .entries
        .iter()
        .filter_map(|e| match &e.value {
            kdlite::dom::Value::String(s) => Some(ferricconf::Value::String(
                s.to_string(),
                ferricconf::Span { line: 0, column: 0 },
            )),
            kdlite::dom::Value::Integer(_)
            | kdlite::dom::Value::Float(_)
            | kdlite::dom::Value::Bool(_)
            | kdlite::dom::Value::Null => None,
        })
        .collect::<Vec<_>>();
    statements.push(ferricconf::Statement::Directive(ferricconf::Directive {
        trailing_comment: None,
        name: "replace_filter_types".to_string(),
        args: types,
        block: None,
        span: ferricconf::Span { line: 0, column: 0 },
    }));
}

fn translate_if(
    node: &kdlite::dom::Node<'static>,
    ctx: &mut BlockContext<'_>,
) -> Result<(), anyhow::Error> {
    let BlockContext {
        statements,
        access,
        diagnostics,
        ..
    } = ctx;
    let condition_name = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value))
        .ok_or_else(|| anyhow::anyhow!("if condition must be a string name"))?;
    statements.push(ferricconf::Statement::Directive(ferricconf::Directive {
        trailing_comment: None,
        name: "if".to_string(),
        args: vec![ferricconf::Value::String(
            condition_name.to_string(),
            ferricconf::Span { line: 0, column: 0 },
        )],
        block: Some(process_block(
            &node
                .children
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("if block must have children"))?
                .nodes,
            access,
            diagnostics,
        )?),
        span: ferricconf::Span { line: 0, column: 0 },
    }));
    Ok(())
}

fn translate_if_not(
    node: &kdlite::dom::Node<'static>,
    ctx: &mut BlockContext<'_>,
) -> Result<(), anyhow::Error> {
    let BlockContext {
        statements,
        access,
        diagnostics,
        ..
    } = ctx;
    let condition_name = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value))
        .ok_or_else(|| anyhow::anyhow!("if_not condition must be a string name"))?;
    statements.push(ferricconf::Statement::Directive(ferricconf::Directive {
        trailing_comment: None,
        name: "if_not".to_string(),
        args: vec![ferricconf::Value::String(
            condition_name.to_string(),
            ferricconf::Span { line: 0, column: 0 },
        )],
        block: Some(process_block(
            &node
                .children
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("if_not block must have children"))?
                .nodes,
            access,
            diagnostics,
        )?),
        span: ferricconf::Span { line: 0, column: 0 },
    }));
    Ok(())
}

fn translate_error_config(
    node: &kdlite::dom::Node<'static>,
    ctx: &mut BlockContext<'_>,
) -> Result<(), anyhow::Error> {
    let BlockContext {
        statements,
        access,
        diagnostics,
        ..
    } = ctx;
    let condition_name = node.entries.first().and_then(|e| match &e.value {
        kdlite::dom::Value::Integer(v) => Some(*v),
        kdlite::dom::Value::String(_)
        | kdlite::dom::Value::Float(_)
        | kdlite::dom::Value::Bool(_)
        | kdlite::dom::Value::Null => None,
    });
    statements.push(ferricconf::Statement::Directive(ferricconf::Directive {
        trailing_comment: None,
        name: "handle_error".to_string(),
        args: condition_name
            .into_iter()
            .map(|condition_name| {
                ferricconf::Value::Integer(
                    i128_to_i64_saturating(condition_name),
                    ferricconf::Span { line: 0, column: 0 },
                )
            })
            .collect(),
        block: Some(process_block(
            &node
                .children
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("error_config block must have children"))?
                .nodes,
            access,
            diagnostics,
        )?),
        span: ferricconf::Span { line: 0, column: 0 },
    }));
    Ok(())
}

fn translate_condition(
    node: &kdlite::dom::Node<'static>,
    ctx: &mut BlockContext<'_>,
) -> Result<(), anyhow::Error> {
    let BlockContext {
        access,
        statements,
        diagnostics,
        ..
    } = ctx;
    let condition_name = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value))
        .ok_or_else(|| anyhow::anyhow!("condition must be a string name"))?;
    let mut ferric3_conditions: Vec<ferricconf::MatcherExpression> = vec![];
    if let Some(children) = &node.children {
        for child in &children.nodes {
            match translate_subcondition(child, diagnostics)? {
                Subcondition::Expression(expression) => ferric3_conditions.push(expression),
                Subcondition::AlwaysTrue => {}
                Subcondition::NeverTrue => ferric3_conditions.push(never()),
                Subcondition::Unsupported => {
                    let message = format!(
                        "The condition `{condition_name}` never holds in Ferric 3, as its \
                         subcondition '{}' cannot be converted. Its `if` blocks are never used, \
                         and its `if_not` blocks always are. Review the access to them.",
                        child.name()
                    );
                    diagnostics.warn(message.as_str());
                    diagnostics.todo(message);
                    ferric3_conditions.push(never());
                }
            }
        }
    }
    if access.trusts_forwarded_addresses() && ferric3_conditions.iter().any(has_client_address) {
        diagnostics.report(&format!(
            "The condition `{condition_name}` looks at the address of the connection in Ferron 2. \
             With `trust_x_forwarded_for`, Ferric 3 knows only the address in the header, which \
             clients can choose. The condition never holds, and the block that uses it refuses all \
             requests with `block \"0.0.0.0/0\" \"::/0\"`. Replace the condition, then remove this \
             `block`."
        ));
        ferric3_conditions = vec![never()];
        if access.uses_condition(condition_name) {
            let everyone = ["0.0.0.0/0", "::/0"].map(|range| {
                ferricconf::Value::String(range.to_owned(), ferricconf::Span { line: 0, column: 0 })
            });
            statements.push(ferricconf::Statement::Directive(ferricconf::Directive {
                trailing_comment: None,
                name: "block".to_string(),
                args: everyone.to_vec(),
                block: None,
                span: ferricconf::Span { line: 0, column: 0 },
            }));
        }
    }
    statements.push(ferricconf::Statement::MatchBlock(ferricconf::MatchBlock {
        trailing_comment: None,
        matcher: condition_name.to_string(),
        expr: ferric3_conditions,
        span: ferricconf::Span { line: 0, column: 0 },
    }));
    Ok(())
}

/// Whether `expression` compares the address or the port of the client.
fn has_client_address(expression: &ferricconf::MatcherExpression) -> bool {
    [&expression.left, &expression.right]
        .into_iter()
        .any(|operand| match operand {
            ferricconf::Operand::Identifier(path, _) => {
                path.first().is_some_and(|first| first == "remote")
            }
            ferricconf::Operand::String(text, _) => text.contains("remote."),
            ferricconf::Operand::Integer(..) | ferricconf::Operand::Float(..) => false,
        })
}

enum Subcondition {
    Expression(ferricconf::MatcherExpression),
    AlwaysTrue,
    NeverTrue,
    Unsupported,
}

/// Translates one subcondition of a Ferron 2 `condition` block into a Ferric 3
/// matcher expression.
///
/// # Errors
///
/// Returns an error when an operand of `is_equal`, `is_not_equal`,
/// `is_regex`, `is_not_regex` or `is_language` is missing or not a string.
fn translate_subcondition(
    child: &kdlite::dom::Node<'static>,
    diagnostics: &mut MigrationDiagnostics,
) -> Result<Subcondition, anyhow::Error> {
    let expression = match child.name() {
        "is_remote_ip" => return Ok(ip_condition(child, ClientAddress::Remote, false)),
        "is_not_remote_ip" => return Ok(ip_condition(child, ClientAddress::Remote, true)),
        "is_forwarded_for" | "is_not_forwarded_for" => {
            let is_negated = child.name() == "is_not_forwarded_for";
            diagnostics.report(&format!(
                "For a request without `X-Forwarded-For`, `{}` {} holds in Ferric 3. Ferron 2 \
                 looked at the address of the client then. Ferric 3 compares the text of the \
                 header, so an IPv6 address in another spelling, or a header that does not start \
                 with an address, can also give another result.",
                child.name(),
                if is_negated { "always" } else { "never" },
            ));
            return Ok(ip_condition(child, ClientAddress::Forwarded, is_negated));
        }
        "is_equal" => {
            let left = condition_operand(child.entries.first(), diagnostics)
                .ok_or_else(|| anyhow::anyhow!("left operand is not a string"))?;
            let right = condition_operand(child.entries.get(1), diagnostics)
                .ok_or_else(|| anyhow::anyhow!("right operand is not a string"))?;
            matcher_expression(left, right, ferricconf::Operator::Eq)
        }
        "is_not_equal" => {
            let left = condition_operand(child.entries.first(), diagnostics)
                .ok_or_else(|| anyhow::anyhow!("left operand is not a string"))?;
            let right = condition_operand(child.entries.get(1), diagnostics)
                .ok_or_else(|| anyhow::anyhow!("right operand is not a string"))?;
            matcher_expression(left, right, ferricconf::Operator::NotEq)
        }
        "is_regex" => regex_condition(child, ferricconf::Operator::Regex, "if_regex", diagnostics)?,
        "is_not_regex" => regex_condition(
            child,
            ferricconf::Operator::NotRegex,
            "if_not_regex",
            diagnostics,
        )?,
        "set_constant" => {
            // Only `is_language` and `is_rego` used the constant.
            diagnostics.todo(
                "Directive 'set_constant' was ignored as it is a no-op in Ferric 3.".to_owned(),
            );
            return Ok(Subcondition::AlwaysTrue);
        }
        "is_language" => {
            let language = child
                .entries
                .first()
                .and_then(|e| kdl_str(&e.value))
                .map(|language| {
                    ferricconf::Operand::String(
                        language.to_string(),
                        ferricconf::Span { line: 0, column: 0 },
                    )
                })
                .ok_or_else(|| anyhow::anyhow!("right operand is not a string"))?;
            matcher_expression(
                language,
                identifier_operand(&["request", "header", "accept_language"]),
                ferricconf::Operator::In,
            )
        }
        _ => return Ok(Subcondition::Unsupported), // Among them, `is_rego`
    };
    Ok(Subcondition::Expression(expression))
}

/// Ferric 3 reads a variable on the right only in quotes and braces, and other text
/// there as itself.
fn matcher_expression(
    left: ferricconf::Operand,
    right: ferricconf::Operand,
    op: ferricconf::Operator,
) -> ferricconf::MatcherExpression {
    let is_plain = |name: &String| {
        name.chars()
            .all(|character| character.is_alphanumeric() || matches!(character, '_' | '-'))
    };
    let right = match right {
        // Another name stays as it is, so that it is refused as a name.
        ferricconf::Operand::Identifier(path, span) if path.iter().all(is_plain) => {
            ferricconf::Operand::String(format!("{{{{{}}}}}", path.join(".")), span)
        }
        ferricconf::Operand::Identifier(..)
        | ferricconf::Operand::String(..)
        | ferricconf::Operand::Integer(..)
        | ferricconf::Operand::Float(..) => right,
    };
    ferricconf::MatcherExpression {
        left,
        right,
        op,
        span: ferricconf::Span { line: 0, column: 0 },
    }
}

fn identifier_operand(path: &[&str]) -> ferricconf::Operand {
    ferricconf::Operand::Identifier(
        path.iter().map(ToString::to_string).collect(),
        ferricconf::Span { line: 0, column: 0 },
    )
}

/// A condition that no request meets, as every request has a method.
fn never() -> ferricconf::MatcherExpression {
    matcher_expression(
        identifier_operand(&["request", "method"]),
        ferricconf::Operand::String(String::new(), ferricconf::Span { line: 0, column: 0 }),
        ferricconf::Operator::Eq,
    )
}

/// Which address of the client a condition looks at.
#[derive(Clone, Copy)]
enum ClientAddress {
    Remote,
    /// The first one in `X-Forwarded-For`.
    Forwarded,
}

/// Translates `is_remote_ip`, `is_forwarded_for` and their negations, which
/// compare the address of the client with the list in `child`.
fn ip_condition(
    child: &kdlite::dom::Node<'static>,
    client: ClientAddress,
    is_negated: bool,
) -> Subcondition {
    let list = child.entries.iter().filter(|entry| entry.key().is_none());
    let pattern = match Addresses::parse(list.filter_map(|entry| kdl_str(&entry.value))) {
        Ok(Addresses::Pattern(pattern)) => pattern,
        Ok(Addresses::None) if is_negated => return Subcondition::AlwaysTrue,
        Ok(Addresses::None) => return Subcondition::NeverTrue,
        Err(UnsupportedEntry) => return Subcondition::Unsupported,
    };
    let (variable, pattern) = match client {
        ClientAddress::Remote => (
            identifier_operand(&["remote", "ip"]),
            format!("^{pattern}$"),
        ),
        ClientAddress::Forwarded => (
            identifier_operand(&["request", "header", "x_forwarded_for"]),
            format!("(?i)^ *{pattern} *(?:,|$)"),
        ),
    };
    Subcondition::Expression(matcher_expression(
        variable,
        ferricconf::Operand::String(pattern, ferricconf::Span { line: 0, column: 0 }),
        if is_negated {
            ferricconf::Operator::NotRegex
        } else {
            ferricconf::Operator::Regex
        },
    ))
}

/// Translates `is_regex` and `is_not_regex`. `directive` names the condition
/// in the backtracking-regex diagnostic.
///
/// # Errors
///
/// Returns an error when the first or the second entry of `child` is missing
/// or not a string.
fn regex_condition(
    child: &kdlite::dom::Node<'static>,
    op: ferricconf::Operator,
    directive: &str,
    diagnostics: &mut MigrationDiagnostics,
) -> Result<ferricconf::MatcherExpression, anyhow::Error> {
    let left = condition_operand(child.entries.first(), diagnostics)
        .ok_or_else(|| anyhow::anyhow!("left operand is not a string"))?;
    let case_insensitive = child
        .entries
        .iter()
        .find(|e| e.key() == Some("case_insensitive"))
        .and_then(|e| kdl_bool(&e.value))
        .unwrap_or(false);
    let regex = child
        .entries
        .get(1)
        .and_then(|e| kdl_str(&e.value))
        .map(|regex| {
            if case_insensitive {
                format!("(?i){regex}")
            } else {
                regex.to_string()
            }
        })
        .ok_or_else(|| anyhow::anyhow!("right operand is not a string"))?;
    if is_backtracking_regex(&regex) {
        diagnostics.todo(format!(
            "Condition '{directive}' may not work correctly, \
            as it uses backtracking regex syntax."
        ));
    }
    Ok(matcher_expression(
        left,
        ferricconf::Operand::String(regex, ferricconf::Span { line: 0, column: 0 }),
        op,
    ))
}

/// Converts a string entry of a subcondition into a matcher operand. A string
/// that is a single `{placeholder}` becomes an identifier; any other string
/// becomes a string operand. Returns `None` when `entry` is missing or not a
/// string.
fn condition_operand(
    entry: Option<&kdlite::dom::Entry<'static>>,
    diagnostics: &mut MigrationDiagnostics,
) -> Option<ferricconf::Operand> {
    let text = kdl_str(&entry?.value)?;
    match convert_placeholders_into_interpolated_strings(text, diagnostics) {
        ferricconf::Value::String(text, span) => Some(ferricconf::Operand::String(text, span)),
        ferricconf::Value::InterpolatedString(parts, span) => {
            Some(match <[ferricconf::StringPart; 1]>::try_from(parts) {
                Ok([ferricconf::StringPart::Expression(path)]) => {
                    ferricconf::Operand::Identifier(path, span)
                }
                Ok([ferricconf::StringPart::Literal(text)]) => {
                    ferricconf::Operand::String(text, span)
                }
                Err(parts) => ferricconf::Operand::String(
                    parts.into_iter().map(|p| p.as_str()).collect::<String>(),
                    span,
                ),
            })
        }
        ferricconf::Value::Integer(..)
        | ferricconf::Value::Float(..)
        | ferricconf::Value::Boolean(..) => None,
    }
}

/// Translates a `location`, for which Ferron 2 used no settings of another one.
///
/// Ferric 3 uses those of every location that the path of a request begins with, so
/// a condition keeps requests for a longer location away from a shorter one.
fn translate_location(
    node: &kdlite::dom::Node<'static>,
    ctx: &mut BlockContext<'_>,
) -> Result<(), anyhow::Error> {
    let location_path = first_value(node)
        .and_then(text)
        .ok_or_else(|| anyhow::anyhow!("location condition must be a string name"))?;
    let children = node
        .children
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("location block must have children"))?;
    let removes_base = is_location_without_base(node);
    let path = hosts::path(&location_path);
    let longer: Vec<_> = ctx
        .nodes
        .iter()
        .filter(|other| other.name() == "location")
        .filter_map(|other| Some((hosts::path(&first_value(other).and_then(text)?), other)))
        .filter(|(other, _)| *other != path && is_below(other, &path))
        .collect();
    if removes_base {
        for (other, _) in longer
            .iter()
            .filter(|(_, node)| !is_location_without_base(node))
        {
            ctx.diagnostics.report(&format!(
                "Ferric 3 removes `{path}` from the URL of requests for `location \"{other}\"`, \
                 too, as `location \"{path}\"` has `remove_base=#true`. Ferron 2 did not. Check the \
                 URLs that `location \"{other}\"` uses."
            ));
        }
    }

    let mut expr = Vec::new();
    if !removes_base && !path.is_empty() {
        expr.push(path_expression(&path, ferricconf::Operator::Regex));
    }
    expr.extend(
        longer
            .iter()
            .map(|(other, _)| path_expression(other, ferricconf::Operator::NotRegex)),
    );
    let mut block = process_block(&children.nodes, &ctx.access, ctx.diagnostics)?;
    if !expr.is_empty() {
        let name = format!("ferric2__location_{:x}", rand::random::<u64>());
        let matcher = ferricconf::Statement::MatchBlock(ferricconf::MatchBlock {
            trailing_comment: None,
            matcher: name.clone(),
            expr,
            span: ferricconf::Span { line: 0, column: 0 },
        });
        let conditional = block_directive("if", name, block);
        if !removes_base {
            // A `location` of Ferric 3 always removes its path from the URL.
            ctx.diagnostics.todo(format!(
                "'location {location_path}' (with remove_base: false) is simulated using 'if' and \
                 'match' blocks in Ferric 3."
            ));
            ctx.statements.extend([matcher, conditional]);
            return Ok(());
        }
        block = empty_block();
        block.statements = vec![matcher, conditional];
    }
    ctx.statements
        .push(block_directive("location", location_path, block));
    Ok(())
}

fn block_directive(
    name: &str,
    argument: String,
    block: ferricconf::Block,
) -> ferricconf::Statement {
    ferricconf::Statement::Directive(ferricconf::Directive {
        trailing_comment: None,
        name: name.to_owned(),
        args: vec![ferricconf::Value::String(
            argument,
            ferricconf::Span { line: 0, column: 0 },
        )],
        block: Some(block),
        span: ferricconf::Span { line: 0, column: 0 },
    })
}

/// Compares the path of a request with that of a `location`, like Ferric 3 does:
/// by segments, and also if characters are escaped.
fn path_expression(location: &str, op: ferricconf::Operator) -> ferricconf::MatcherExpression {
    let mut pattern = "^".to_owned();
    for segment in location.split('/').filter(|segment| !segment.is_empty()) {
        pattern.push_str(r"(?:[/\\]|%2[fF]|%5[cC])+");
        let segment = urlencoding::decode(segment).unwrap_or_else(|_| segment.into());
        for character in segment.chars() {
            let literal = regex_syntax::escape(character.encode_utf8(&mut [0; 4]));
            pattern.push_str("(?:");
            pattern.push_str(&literal);
            pattern.push_str("|(?i:");
            let escapes = character.encode_utf8(&mut [0; 4]).to_owned().into_bytes();
            pattern.extend(escapes.iter().map(|byte| format!("%{byte:02X}")));
            pattern.push_str("))");
        }
    }
    pattern.push_str(r"(?:$|[/\\]|%2[fF]|%5[cC])");
    matcher_expression(
        identifier_operand(&["request", "uri", "path"]),
        ferricconf::Operand::String(pattern, ferricconf::Span { line: 0, column: 0 }),
        op,
    )
}

fn translate_default_http_port(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext { statements, .. } = ctx;
    let default_http_port = node.entries.first().and_then(|e| kdl_i64(&e.value));
    statements.push(ferricconf::Statement::Directive(ferricconf::Directive {
        trailing_comment: None,
        name: "default_http_port".to_string(),
        args: vec![default_http_port.map_or(
            ferricconf::Value::Boolean(false, ferricconf::Span { line: 0, column: 0 }),
            |port| ferricconf::Value::Integer(port, ferricconf::Span { line: 0, column: 0 }),
        )],
        block: None,
        span: ferricconf::Span { line: 0, column: 0 },
    }));
}

fn translate_default_https_port(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext { statements, .. } = ctx;
    let default_https_port = node.entries.first().and_then(|e| kdl_i64(&e.value));
    statements.push(ferricconf::Statement::Directive(ferricconf::Directive {
        trailing_comment: None,
        name: "default_https_port".to_string(),
        args: vec![default_https_port.map_or(
            ferricconf::Value::Boolean(false, ferricconf::Span { line: 0, column: 0 }),
            |port| ferricconf::Value::Integer(port, ferricconf::Span { line: 0, column: 0 }),
        )],
        block: None,
        span: ferricconf::Span { line: 0, column: 0 },
    }));
}

fn translate_protocols(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    let protocols = node
        .entries
        .iter()
        .filter_map(|e| kdl_str(&e.value))
        .map(|protocol| {
            ferricconf::Value::String(
                protocol.to_string(),
                ferricconf::Span { line: 0, column: 0 },
            )
        })
        .collect::<Vec<_>>();
    nested_directives
        .entry("http".to_string())
        .or_insert_with(|| ferricconf::Block {
            trailing_comments: HashMap::new(),
            blank_lines_before: HashMap::new(),
            statements: vec![],
            span: ferricconf::Span { line: 0, column: 0 },
        })
        .statements
        .push(ferricconf::Statement::Directive(ferricconf::Directive {
            trailing_comment: None,
            name: "protocols".to_string(),
            args: protocols,
            block: None,
            span: ferricconf::Span { line: 0, column: 0 },
        }));
}

fn translate_timeout(
    node: &kdlite::dom::Node<'static>,
    ctx: &mut BlockContext<'_>,
) -> Result<(), anyhow::Error> {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    let timeout = node
        .entries
        .first()
        .and_then(|e| duration_kdl_to_ferric(&e.value))
        .ok_or_else(|| anyhow::anyhow!("timeout directive must have timeout duration"))?;
    nested_directives
        .entry("http".to_string())
        .or_insert_with(|| ferricconf::Block {
            trailing_comments: HashMap::new(),
            blank_lines_before: HashMap::new(),
            statements: vec![],
            span: ferricconf::Span { line: 0, column: 0 },
        })
        .statements
        .push(ferricconf::Statement::Directive(ferricconf::Directive {
            trailing_comment: None,
            name: "timeout".to_string(),
            args: vec![timeout],
            block: None,
            span: ferricconf::Span { line: 0, column: 0 },
        }));
    Ok(())
}

fn translate_h2_settings(
    node: &kdlite::dom::Node<'static>,
    ctx: &mut BlockContext<'_>,
) -> Result<(), anyhow::Error> {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    // FIXME: these are byte sizes and counts, but they go through the
    // millisecond conversion: 65536 becomes "65s", which Ferric 3 rejects.
    let value = node
        .entries
        .first()
        .and_then(|e| duration_kdl_to_ferric(&e.value))
        .ok_or_else(|| anyhow::anyhow!("HTTP/2 integer directive must have integer value"))?;
    nested_directives
        .entry("http".to_string())
        .or_insert_with(|| ferricconf::Block {
            trailing_comments: HashMap::new(),
            blank_lines_before: HashMap::new(),
            statements: vec![],
            span: ferricconf::Span { line: 0, column: 0 },
        })
        .statements
        .push(ferricconf::Statement::Directive(ferricconf::Directive {
            trailing_comment: None,
            name: node.name().to_string(),
            args: vec![value],
            block: None,
            span: ferricconf::Span { line: 0, column: 0 },
        }));
    Ok(())
}

fn translate_protocol_flags(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    let value = node
        .entries
        .first()
        .is_some_and(|e| kdl_bool(&e.value).unwrap_or(true));
    nested_directives
        .entry("http".to_string())
        .or_insert_with(|| ferricconf::Block {
            trailing_comments: HashMap::new(),
            blank_lines_before: HashMap::new(),
            statements: vec![],
            span: ferricconf::Span { line: 0, column: 0 },
        })
        .statements
        .push(ferricconf::Statement::Directive(ferricconf::Directive {
            trailing_comment: None,
            name: node.name().to_string(),
            args: vec![ferricconf::Value::Boolean(
                value,
                ferricconf::Span { line: 0, column: 0 },
            )],
            block: None,
            span: ferricconf::Span { line: 0, column: 0 },
        }));
}

fn translate_buffer_sizes(
    node: &kdlite::dom::Node<'static>,
    ctx: &mut BlockContext<'_>,
) -> Result<(), anyhow::Error> {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    let value = node
        .entries
        .first()
        .and_then(|e| match e.value {
            kdlite::dom::Value::Integer(i) => Some(i),
            kdlite::dom::Value::String(_)
            | kdlite::dom::Value::Float(_)
            | kdlite::dom::Value::Bool(_)
            | kdlite::dom::Value::Null => None,
        })
        .ok_or_else(|| anyhow::anyhow!("Invalid value for buffer size"))?;
    nested_directives
        .entry("http".to_string())
        .or_insert_with(|| ferricconf::Block {
            trailing_comments: HashMap::new(),
            blank_lines_before: HashMap::new(),
            statements: vec![],
            span: ferricconf::Span { line: 0, column: 0 },
        })
        .statements
        .push(ferricconf::Statement::Directive(ferricconf::Directive {
            trailing_comment: None,
            name: node.name().to_string(),
            args: vec![ferricconf::Value::Integer(
                i128_to_i64_saturating(value),
                ferricconf::Span { line: 0, column: 0 },
            )],
            block: None,
            span: ferricconf::Span { line: 0, column: 0 },
        }));
    Ok(())
}

fn translate_listen_ip(
    node: &kdlite::dom::Node<'static>,
    ctx: &mut BlockContext<'_>,
) -> Result<(), anyhow::Error> {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    let listen_ip = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string))
        .ok_or_else(|| anyhow::anyhow!("listen_ip directive must have a string value"))?;
    nested_directives
        .entry("tcp".to_string())
        .or_insert_with(|| ferricconf::Block {
            trailing_comments: HashMap::new(),
            blank_lines_before: HashMap::new(),
            statements: vec![],
            span: ferricconf::Span { line: 0, column: 0 },
        })
        .statements
        .push(ferricconf::Statement::Directive(ferricconf::Directive {
            trailing_comment: None,
            name: "listen_ip".to_string(),
            args: vec![ferricconf::Value::String(
                listen_ip,
                ferricconf::Span { line: 0, column: 0 },
            )],
            block: None,
            span: ferricconf::Span { line: 0, column: 0 },
        }));
    Ok(())
}

fn translate_io_uring(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    let value = node
        .entries
        .first()
        .is_some_and(|e| kdl_bool(&e.value).unwrap_or(true));
    nested_directives
        .entry("runtime".to_string())
        .or_insert_with(|| ferricconf::Block {
            trailing_comments: HashMap::new(),
            blank_lines_before: HashMap::new(),
            statements: vec![],
            span: ferricconf::Span { line: 0, column: 0 },
        })
        .statements
        .push(ferricconf::Statement::Directive(ferricconf::Directive {
            trailing_comment: None,
            name: "io_uring".to_string(),
            args: vec![ferricconf::Value::Boolean(
                value,
                ferricconf::Span { line: 0, column: 0 },
            )],
            block: None,
            span: ferricconf::Span { line: 0, column: 0 },
        }));
}

fn translate_tcp_send_buffer(
    node: &kdlite::dom::Node<'static>,
    ctx: &mut BlockContext<'_>,
) -> Result<(), anyhow::Error> {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    let buffer_size = node
        .entries
        .first()
        .and_then(|e| kdl_i64(&e.value))
        .ok_or_else(|| anyhow::anyhow!("tcp_send_buffer directive must have a buffer size"))?;
    nested_directives
        .entry("tcp".to_string())
        .or_insert_with(|| ferricconf::Block {
            trailing_comments: HashMap::new(),
            blank_lines_before: HashMap::new(),
            statements: vec![],
            span: ferricconf::Span { line: 0, column: 0 },
        })
        .statements
        .push(ferricconf::Statement::Directive(ferricconf::Directive {
            trailing_comment: None,
            name: "send_buf".to_string(),
            args: vec![ferricconf::Value::Integer(
                buffer_size,
                ferricconf::Span { line: 0, column: 0 },
            )],
            block: None,
            span: ferricconf::Span { line: 0, column: 0 },
        }));
    Ok(())
}

fn translate_tcp_recv_buffer(
    node: &kdlite::dom::Node<'static>,
    ctx: &mut BlockContext<'_>,
) -> Result<(), anyhow::Error> {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    let buffer_size = node
        .entries
        .first()
        .and_then(|e| kdl_i64(&e.value))
        .ok_or_else(|| anyhow::anyhow!("tcp_recv_buffer directive must have a buffer size"))?;
    nested_directives
        .entry("tcp".to_string())
        .or_insert_with(|| ferricconf::Block {
            trailing_comments: HashMap::new(),
            blank_lines_before: HashMap::new(),
            statements: vec![],
            span: ferricconf::Span { line: 0, column: 0 },
        })
        .statements
        .push(ferricconf::Statement::Directive(ferricconf::Directive {
            trailing_comment: None,
            name: "recv_buf".to_string(),
            args: vec![ferricconf::Value::Integer(
                buffer_size,
                ferricconf::Span { line: 0, column: 0 },
            )],
            block: None,
            span: ferricconf::Span { line: 0, column: 0 },
        }));
    Ok(())
}

fn translate_header(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        statements,
        diagnostics,
        ..
    } = ctx;
    let name = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    let value = node.entries.get(1).and_then(|e| match &e.value {
        kdlite::dom::Value::String(s) => Some(convert_placeholders_into_interpolated_strings(
            s,
            diagnostics,
        )),
        kdlite::dom::Value::Integer(_)
        | kdlite::dom::Value::Float(_)
        | kdlite::dom::Value::Bool(_)
        | kdlite::dom::Value::Null => None,
    });
    if let (Some(name), Some(value)) = (name, value) {
        statements.push(ferricconf::Statement::Directive(ferricconf::Directive {
            trailing_comment: None,
            name: "header".to_string(),
            args: vec![
                ferricconf::Value::String(name, ferricconf::Span { line: 0, column: 0 }),
                value,
            ],
            block: None,
            span: ferricconf::Span { line: 0, column: 0 },
        }));
    } else {
        diagnostics.warn(format!(
            "Directive '{}' was ignored because it is missing a name or value.",
            node.name()
        ));
    }
}

fn translate_header_remove(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext { statements, .. } = ctx;
    let name = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    if let Some(name) = name {
        statements.push(ferricconf::Statement::Directive(ferricconf::Directive {
            trailing_comment: None,
            name: "header".to_string(),
            args: vec![ferricconf::Value::String(
                format!("-{name}"),
                ferricconf::Span { line: 0, column: 0 },
            )],
            block: None,
            span: ferricconf::Span { line: 0, column: 0 },
        }));
    }
}

fn translate_header_replace(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        statements,
        diagnostics,
        ..
    } = ctx;
    let name = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    let value = node.entries.get(1).and_then(|e| match &e.value {
        kdlite::dom::Value::String(s) => Some(convert_placeholders_into_interpolated_strings(
            s,
            diagnostics,
        )),
        kdlite::dom::Value::Integer(_)
        | kdlite::dom::Value::Float(_)
        | kdlite::dom::Value::Bool(_)
        | kdlite::dom::Value::Null => None,
    });
    if let (Some(name), Some(value)) = (name, value) {
        statements.push(ferricconf::Statement::Directive(ferricconf::Directive {
            trailing_comment: None,
            name: "header".to_string(),
            args: vec![
                ferricconf::Value::String(name, ferricconf::Span { line: 0, column: 0 }),
                value,
            ],
            block: None,
            span: ferricconf::Span { line: 0, column: 0 },
        }));
    } else {
        diagnostics.warn(format!(
            "Directive '{}' was ignored because it is missing a name or value.",
            node.name()
        ));
    }
}

fn translate_server_administrator_email(
    node: &kdlite::dom::Node<'static>,
    ctx: &mut BlockContext<'_>,
) {
    let BlockContext { statements, .. } = ctx;
    if let Some(e) = node.entries.first()
        && let kdlite::dom::Value::String(s) = &e.value
    {
        statements.push(ferricconf::Statement::Directive(ferricconf::Directive {
            trailing_comment: None,
            name: "admin_email".to_string(),
            args: vec![ferricconf::Value::String(
                s.to_string(),
                ferricconf::Span { line: 0, column: 0 },
            )],
            block: None,
            span: ferricconf::Span { line: 0, column: 0 },
        }));
    }
}

fn translate_error_page(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext { statements, .. } = ctx;
    let code = node.entries.first().and_then(|e| kdl_i64(&e.value));
    let path = node
        .entries
        .get(1)
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    if let (Some(code), Some(path)) = (code, path) {
        statements.push(ferricconf::Statement::Directive(ferricconf::Directive {
            trailing_comment: None,
            name: "error_page".to_string(),
            args: vec![
                ferricconf::Value::Integer(code, ferricconf::Span { line: 0, column: 0 }),
                ferricconf::Value::String(path, ferricconf::Span { line: 0, column: 0 }),
            ],
            block: None,
            span: ferricconf::Span { line: 0, column: 0 },
        }));
    }
}

fn translate_wwwredirect(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        statements,
        diagnostics,
        ..
    } = ctx;
    let enabled = node
        .entries
        .first()
        .is_none_or(|e| kdl_bool(&e.value).unwrap_or(true));
    if enabled {
        // There isn't a direct replacement for "wwwredirect",
        // so let's simulate it using "status" and "if"
        diagnostics
            .todo("'wwwredirect' is simulated using 'if' and 'status 301' blocks in Ferric 3.");
        let match_id = rand::random::<u64>();
        let match_id_str = format!("ferric2__wwwredirect_{match_id:x}");

        // match <match_id_str> {
        //   request.host !~ "^www\\."
        // }
        statements.push(ferricconf::Statement::MatchBlock(ferricconf::MatchBlock {
            trailing_comment: None,
            matcher: match_id_str.clone(),
            expr: vec![ferricconf::MatcherExpression {
                left: ferricconf::Operand::Identifier(
                    vec!["request".to_string(), "host".to_string()],
                    ferricconf::Span { line: 0, column: 0 },
                ),
                op: ferricconf::Operator::NotRegex,
                right: ferricconf::Operand::String(
                    "^www\\.".to_string(),
                    ferricconf::Span { line: 0, column: 0 },
                ),
                span: ferricconf::Span { line: 0, column: 0 },
            }],
            span: ferricconf::Span { line: 0, column: 0 },
        }));

        // if <match_id_str> {
        //   status 301 {
        //     location "{{request.scheme}}://www.{{request.host}}{{request.uri}}"
        //   }
        // }
        statements.push(ferricconf::Statement::Directive(ferricconf::Directive {
            trailing_comment: None,
            name: "if".to_string(),
            args: vec![ferricconf::Value::String(
                match_id_str,
                ferricconf::Span { line: 0, column: 0 },
            )],
            block: Some(ferricconf::Block {
                trailing_comments: HashMap::new(),
                blank_lines_before: HashMap::new(),
                statements: vec![ferricconf::Statement::Directive(ferricconf::Directive {
                    trailing_comment: None,
                    name: "status".to_string(),
                    args: vec![ferricconf::Value::Integer(
                        301,
                        ferricconf::Span { line: 0, column: 0 },
                    )],
                    block: Some(ferricconf::Block {
                        trailing_comments: HashMap::new(),
                        blank_lines_before: HashMap::new(),
                        statements: vec![ferricconf::Statement::Directive(ferricconf::Directive {
                            trailing_comment: None,
                            name: "location".to_string(),
                            args: vec![ferricconf::Value::InterpolatedString(
                                vec![
                                    ferricconf::StringPart::Expression(vec![
                                        "request".to_string(),
                                        "scheme".to_string(),
                                    ]),
                                    ferricconf::StringPart::Literal("://www.".to_string()),
                                    ferricconf::StringPart::Expression(vec![
                                        "request".to_string(),
                                        "host".to_string(),
                                    ]),
                                    ferricconf::StringPart::Expression(vec![
                                        "request".to_string(),
                                        "uri".to_string(),
                                    ]),
                                ],
                                ferricconf::Span { line: 0, column: 0 },
                            )],
                            block: None,
                            span: ferricconf::Span { line: 0, column: 0 },
                        })],
                        span: ferricconf::Span { line: 0, column: 0 },
                    }),
                    span: ferricconf::Span { line: 0, column: 0 },
                })],
                span: ferricconf::Span { line: 0, column: 0 },
            }),
            span: ferricconf::Span { line: 0, column: 0 },
        }));
    }
}

/// Named after the Ferric 3 directive. Ferron 2 spells the redirect and
/// sanitizer flags as their negation, for example `no_redirect_to_https`.
#[derive(Clone, Copy)]
enum UrlFlag {
    AllowDoubleSlashes,
    HttpsRedirect,
    RewriteLog,
    TrailingSlashRedirect,
    UrlSanitize,
}

fn translate_url_flag(
    node: &kdlite::dom::Node<'static>,
    ctx: &mut BlockContext<'_>,
    flag: UrlFlag,
) {
    let BlockContext { statements, .. } = ctx;
    let enabled = node
        .entries
        .first()
        .is_none_or(|e| kdl_bool(&e.value).unwrap_or(true));
    let (name, value) = match flag {
        UrlFlag::AllowDoubleSlashes => ("allow_double_slashes", enabled),
        UrlFlag::HttpsRedirect => ("https_redirect", !enabled),
        UrlFlag::RewriteLog => ("rewrite_log", enabled),
        UrlFlag::TrailingSlashRedirect => ("trailing_slash_redirect", !enabled),
        UrlFlag::UrlSanitize => ("url_sanitize", !enabled),
    };
    statements.push(ferricconf::Statement::Directive(ferricconf::Directive {
        trailing_comment: None,
        name: name.to_string(),
        args: vec![ferricconf::Value::Boolean(
            value,
            ferricconf::Span { line: 0, column: 0 },
        )],
        block: None,
        span: ferricconf::Span { line: 0, column: 0 },
    }));
}

fn translate_rewrite(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        statements,
        diagnostics,
        ..
    } = ctx;
    let regex = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    let replacement = node
        .entries
        .get(1)
        .and_then(|e| kdl_str(&e.value).map(str::to_string));

    if let (Some(regex), Some(replacement)) = (regex, replacement) {
        if is_backtracking_regex(&regex) {
            diagnostics.todo(
                "Directive 'rewrite' may not work correctly, \
                as it uses backtracking regex syntax."
                    .to_string(),
            );
        }
        let mut block = ferricconf::Block {
            trailing_comments: HashMap::new(),
            blank_lines_before: HashMap::new(),
            statements: vec![],
            span: ferricconf::Span { line: 0, column: 0 },
        };
        for entry in node.entries.iter().skip(2) {
            if let Some(key) = entry.key()
                && let kdlite::dom::Value::Bool(b) = &entry.value
            {
                block
                    .statements
                    .push(ferricconf::Statement::Directive(ferricconf::Directive {
                        trailing_comment: None,
                        name: key.to_string(),
                        args: vec![ferricconf::Value::Boolean(
                            *b,
                            ferricconf::Span { line: 0, column: 0 },
                        )],
                        block: None,
                        span: ferricconf::Span { line: 0, column: 0 },
                    }));
            }
        }
        statements.push(ferricconf::Statement::Directive(ferricconf::Directive {
            trailing_comment: None,
            name: "rewrite".to_string(),
            args: vec![
                ferricconf::Value::String(regex, ferricconf::Span { line: 0, column: 0 }),
                ferricconf::Value::String(replacement, ferricconf::Span { line: 0, column: 0 }),
            ],
            block: if block.statements.is_empty() {
                None
            } else {
                Some(block)
            },
            span: ferricconf::Span { line: 0, column: 0 },
        }));
    }
}

fn is_backtracking_regex(regex_str: &str) -> bool {
    regex_str.contains("(?=")
        || regex_str.contains("(?<")
        || regex_str.contains("(?!")
        || regex_str
            .chars()
            .zip(regex_str.chars().skip(1))
            .any(|(ch1, ch2)| ch1 == '\\' && ch2.is_ascii_digit())
}

fn duration_kdl_to_ferric(duration: &kdlite::dom::Value) -> Option<ferricconf::Value> {
    match duration {
        kdlite::dom::Value::Integer(i) => Some(ferricconf::Value::String(
            {
                // Ferric 3 support "h" (hours), "m" (minutes), "s" (seconds) and "d" (days) suffixes
                // Ferron 2 durations are in milliseconds
                // FIXME: the division drops the part below one second, so 500 becomes "0s".
                format!("{}s", i / 1000)
            },
            ferricconf::Span { line: 0, column: 0 },
        )),
        kdlite::dom::Value::String(s) => Some(ferricconf::Value::String(
            s.to_string(),
            ferricconf::Span { line: 0, column: 0 },
        )),
        kdlite::dom::Value::Float(_) | kdlite::dom::Value::Bool(_) | kdlite::dom::Value::Null => {
            None
        }
    }
}

fn convert_placeholders_into_interpolated_strings(
    templated: &str,
    diagnostics: &mut MigrationDiagnostics,
) -> ferricconf::Value {
    let mut parts: Vec<ferricconf::StringPart> = Vec::new();
    let mut remaining = templated.to_string();
    while let Some(start) = remaining.find('{') {
        if let Some(end) = remaining[start + 1..].find('}') {
            let placeholder = &remaining[(start + 1)..=(start + end)];
            if start > 0 {
                parts.push(ferricconf::StringPart::Literal(
                    remaining[..start].to_string(),
                ));
            }
            let resolved: Option<String> = match placeholder {
                "path" => Some("request.uri.path".to_string()),
                "path_and_query" => Some("request.uri".to_string()),
                "method" => Some("request.method".to_string()),
                "version" => Some("request.version".to_string()),
                "scheme" => Some("request.scheme".to_string()),
                // The canonical forms are canonicalized automatically in Ferric 3.
                "client_ip" | "client_ip_canonical" => Some("remote.ip".to_string()),
                "client_port" => Some("remote.port".to_string()),
                "server_ip" | "server_ip_canonical" => Some("server.ip".to_string()),
                "server_port" => Some("server.port".to_string()),
                _ => placeholder.strip_prefix("header:").map(|header| {
                    format!("request.header.{}", header.to_lowercase().replace('-', "_"))
                }),
            };
            if let Some(resolved) = resolved {
                parts.push(ferricconf::StringPart::Expression(
                    resolved.split('.').map(String::from).collect::<Vec<_>>(),
                ));
            } else {
                diagnostics.todo(format!("Unknown placeholder {{{placeholder}}} was ignored or kept as-is. Please verify manual conversion."));
                parts.push(ferricconf::StringPart::Literal(format!(
                    "{{{placeholder}}}",
                )));
            }
            remaining = remaining.split_off(start + end + 2);
        } else {
            break;
        }
    }
    if !remaining.is_empty() {
        parts.push(ferricconf::StringPart::Literal(remaining));
    }
    if parts.is_empty() {
        return ferricconf::Value::String(String::new(), ferricconf::Span { line: 0, column: 0 });
    } else if let [ferricconf::StringPart::Literal(literal)] = parts.as_slice() {
        return ferricconf::Value::String(literal.clone(), ferricconf::Span { line: 0, column: 0 });
    }

    ferricconf::Value::InterpolatedString(parts, ferricconf::Span { line: 0, column: 0 })
}

fn kdl_str<'value>(value: &'value kdlite::dom::Value<'_>) -> Option<&'value str> {
    match value {
        kdlite::dom::Value::String(text) => Some(text),
        kdlite::dom::Value::Integer(_)
        | kdlite::dom::Value::Float(_)
        | kdlite::dom::Value::Bool(_)
        | kdlite::dom::Value::Null => None,
    }
}

const fn kdl_bool(value: &kdlite::dom::Value<'_>) -> Option<bool> {
    match value {
        kdlite::dom::Value::Bool(flag) => Some(*flag),
        kdlite::dom::Value::String(_)
        | kdlite::dom::Value::Integer(_)
        | kdlite::dom::Value::Float(_)
        | kdlite::dom::Value::Null => None,
    }
}

const fn kdl_integer(value: &kdlite::dom::Value<'_>) -> Option<i128> {
    match value {
        kdlite::dom::Value::Integer(integer) => Some(*integer),
        kdlite::dom::Value::String(_)
        | kdlite::dom::Value::Float(_)
        | kdlite::dom::Value::Bool(_)
        | kdlite::dom::Value::Null => None,
    }
}

/// Returns a KDL integer value as `i64`, the integer type of Ferric 3
/// configuration, or `None` for any other kind. An integer outside the `i64`
/// range saturates to `i64::MIN` or `i64::MAX`.
fn kdl_i64(value: &kdlite::dom::Value<'_>) -> Option<i64> {
    kdl_integer(value).map(i128_to_i64_saturating)
}

fn i128_to_i64_saturating(integer: i128) -> i64 {
    i64::try_from(integer).unwrap_or(if integer < 0 { i64::MIN } else { i64::MAX })
}

#[expect(
    clippy::cast_precision_loss,
    reason = "the value becomes a Ferric 3 float directive argument; an integer past 2^53 rounds to the nearest f64, the same as if it had been written as a float"
)]
const fn kdl_f64(value: &kdlite::dom::Value<'_>) -> Option<f64> {
    match value {
        kdlite::dom::Value::Integer(integer) => Some(*integer as f64),
        kdlite::dom::Value::Float(float) => Some(*float),
        kdlite::dom::Value::String(_) | kdlite::dom::Value::Bool(_) | kdlite::dom::Value::Null => {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn translate_source(source: &str) -> String {
        let document = kdlite::dom::Document::parse(source).unwrap().into_owned();
        let mut diagnostics = MigrationDiagnostics::new();
        translate(&document, Path::new("ferron.kdl"), &mut diagnostics)
            .unwrap()
            .to_string()
    }

    #[test]
    fn i128_to_i64_saturates_at_both_bounds() {
        // Requirement: an out-of-range KDL integer becomes the nearest i64.
        assert_eq!(i128_to_i64_saturating(42), 42);
        assert_eq!(i128_to_i64_saturating(i128::from(i64::MAX)), i64::MAX);
        assert_eq!(i128_to_i64_saturating(i128::from(i64::MAX) + 1), i64::MAX);
        assert_eq!(i128_to_i64_saturating(i128::from(i64::MIN)), i64::MIN);
        assert_eq!(i128_to_i64_saturating(i128::from(i64::MIN) - 1), i64::MIN);
    }

    #[test]
    fn out_of_range_integer_saturates_in_output() {
        let output = translate_source("example.com {\n  tcp_send_buffer 99999999999999999999\n}\n");
        assert!(output.contains("send_buf 9223372036854775807"), "{output}");
    }

    #[test]
    fn proxy_without_entries_does_not_panic() {
        // Requirement: a `proxy` or `forward_proxy_auth` with no entries
        // translates without panicking.
        let output = translate_source("example.com {\n  proxy\n}\n");
        assert!(output.contains("proxy {"), "{output}");
        let output = translate_source("example.com {\n  forward_proxy_auth\n}\n");
        assert!(output.contains("forward_proxy false"), "{output}");
    }

    #[test]
    fn proxy_entry_options_keep_their_values() {
        let output = translate_source(
            "example.com {\n  proxy \"http://a:1\" unix=\"/run/a.sock\" limit=5 idle_timeout=60000\n}\n",
        );
        assert!(output.contains("upstream \"http://a:1\""), "{output}");
        assert!(output.contains("unix \"/run/a.sock\""), "{output}");
        assert!(output.contains("limit 5"), "{output}");
        assert!(output.contains("idle_timeout \"60000ms\""), "{output}");
    }

    // Requirement: the output has no limit that Ferric 3 refuses to load.
    #[test]
    fn a_connection_limit_of_zero_is_dropped_with_a_warning() {
        for name in ["proxy_concurrent_conns", "auth_to_concurrent_conns"] {
            let source = format!("globals {{\n  {name} 0\n}}\n");
            let document = kdlite::dom::Document::parse(&source).unwrap().into_owned();
            let mut diagnostics = MigrationDiagnostics::new();
            let output = translate(&document, Path::new("ferron.kdl"), &mut diagnostics)
                .unwrap()
                .to_string();
            assert!(!output.contains(name), "{output}");
            assert_eq!(diagnostics.warnings.len(), 1);
            assert!(diagnostics.warnings[0].contains(name));

            let output = translate_source(&format!("globals {{\n  {name} 1\n}}\n"));
            assert!(output.contains(&format!("{name} 1")), "{output}");
        }
    }

    // Requirement: no limit does not become the default limit unnoticed.
    #[test]
    fn a_missing_connection_limit_stays_out_of_the_way() {
        for (name, expected) in [
            ("proxy_concurrent_conns", "9223372036854775807"),
            ("auth_to_concurrent_conns", "false"),
        ] {
            let source = format!("globals {{\n  {name} #null\n}}\n");
            let document = kdlite::dom::Document::parse(&source).unwrap().into_owned();
            let mut diagnostics = MigrationDiagnostics::new();
            let output = translate(&document, Path::new("ferron.kdl"), &mut diagnostics)
                .unwrap()
                .to_string();
            assert!(output.contains(&format!("{name} {expected}")), "{output}");
            assert_eq!(diagnostics.warnings.len(), 1);
            assert!(diagnostics.warnings[0].contains(name));
        }
    }

    #[test]
    fn session_tickets_need_no_key_file() {
        // Requirement: the result has no `ticket_keys` without a `file`, which
        // Ferric 3 refuses.
        for value in ["", " #true", " #false"] {
            let source = format!("example.com {{\n  session_tickets{value}\n}}\n");
            let output = translate_source(&source);
            assert!(!output.contains("ticket_keys"), "{output}");
        }
    }

    #[test]
    fn default_ports_keep_their_own_names() {
        let output =
            translate_source("globals {\n  default_http_port 8080\n  default_https_port 8443\n}\n");
        assert!(output.contains("default_http_port 8080"), "{output}");
        assert!(output.contains("default_https_port 8443"), "{output}");
    }

    #[test]
    fn is_not_equal_compares_both_operands() {
        let output = translate_source(
            "example.com {\n  condition \"NOT_ADMIN\" {\n    is_not_equal \"{path}\" \"/admin\"\n  }\n  if \"NOT_ADMIN\" {\n    status 403\n  }\n}\n",
        );
        assert!(
            output.contains("request.uri.path != \"/admin\""),
            "{output}"
        );
    }

    #[test]
    fn use_in_a_condition_expands_in_place() {
        // Requirement: the subconditions of a snippet take the place of the
        // `use` that names it, before the subconditions that follow.
        let output = translate_source(
            "snippet \"METHODS\" {\n  is_equal \"{method}\" \"GET\"\n  is_equal \"{scheme}\" \"https\"\n}\nexample.com {\n  condition \"C\" {\n    is_equal \"{path}\" \"/first\"\n    use \"METHODS\"\n    is_equal \"{path}\" \"/last\"\n  }\n}\n",
        );
        let positions = ["\"/first\"", "\"GET\"", "\"https\"", "\"/last\""]
            .map(|operand| output.find(operand).unwrap());
        assert!(positions.is_sorted(), "{output}");
    }

    #[test]
    fn protocols_keep_their_order() {
        let output = translate_source("example.com {\n  protocols \"h1\" \"h2\"\n}\n");
        assert!(output.contains("protocols \"h1\" \"h2\""), "{output}");
    }

    #[test]
    fn log_json_fields_reach_both_the_file_and_the_otlp_block() {
        let output = translate_source(
            "example.com {\n  log \"/a.log\"\n  otlp_logs \"http://a:1\"\n  log_json user=\"x\"\n}\n",
        );
        assert_eq!(output.matches("format \"json\"").count(), 2, "{output}");
        assert_eq!(
            output.matches("field \"user\" \"x\"").count(),
            2,
            "{output}"
        );
    }

    #[test]
    fn header_placeholder_becomes_a_request_header_identifier() {
        let output = translate_source(
            "example.com {\n  condition \"C\" {\n    is_equal \"{header:X-Real-IP}\" \"a\"\n  }\n}\n",
        );
        assert!(
            output.contains("request.header.x_real_ip == \"a\""),
            "{output}"
        );
    }

    #[test]
    fn negated_url_flags_are_inverted() {
        // Requirement: the Ferric 3 directive has the opposite value of a
        // negated Ferron 2 flag, and the same value of the other flags.
        for (ferric2, ferric3, inverted) in [
            ("allow_double_slashes", "allow_double_slashes", false),
            ("no_redirect_to_https", "https_redirect", true),
            ("rewrite_log", "rewrite_log", false),
            ("no_trailing_redirect", "trailing_slash_redirect", true),
            ("disable_url_sanitizer", "url_sanitize", true),
        ] {
            for (argument, enabled) in [("", true), (" #true", true), (" #false", false)] {
                let output =
                    translate_source(&format!("example.com {{\n  {ferric2}{argument}\n}}\n"));
                let expected = format!("{ferric3} {}\n", enabled != inverted);
                assert!(output.contains(&expected), "{ferric2}{argument}: {output}");
            }
        }
    }

    #[test]
    fn log_rotation_limits_keep_their_log() {
        let output = translate_source(
            "example.com {\n  log \"/a.log\"\n  log_rotate_size 1\n  log_rotate_keep 2\n  error_log \"/e.log\"\n  error_log_rotate_size 3\n  error_log_rotate_keep 4\n}\n",
        );
        let (access, error) = output.split_once("error_log \"/e.log\"").unwrap();
        assert!(access.contains("access_log_rotate_size 1"), "{output}");
        assert!(access.contains("access_log_rotate_keep 2"), "{output}");
        assert!(error.contains("error_log_rotate_size 3"), "{output}");
        assert!(error.contains("error_log_rotate_keep 4"), "{output}");
    }

    #[test]
    fn auto_tls_options_map_to_the_tls_block() {
        for (ferric2, ferric3) in [
            ("auto_tls_no_verification #true", "no_verification true"),
            ("auto_tls_profile \"p\"", "profile \"p\""),
            ("auto_tls_on_demand #true", "on_demand true"),
            ("auto_tls_on_demand_ask \"u\"", "on_demand_ask \"u\""),
            (
                "auto_tls_on_demand_ask_no_verification #true",
                "on_demand_ask_no_verification true",
            ),
        ] {
            let output = translate_source(&format!("example.com {{\n  {ferric2}\n}}\n"));
            assert!(
                output.contains(&format!(" {ferric3}\n")),
                "{ferric2}: {output}"
            );
        }
    }

    #[test]
    fn tls_parameters_keep_only_post_quantum_tls13_values() {
        let output = translate_source(
            "example.com {\n  tls_ecdh_curve \"x25519\"\n  tls_ecdh_curve \"x25519mlkem768\"\n  tls_cipher_suite \"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256\"\n  tls_cipher_suite \"TLS_AES_256_GCM_SHA384\"\n  tls_min_version \"TLSv1.2\"\n}\n",
        );
        assert!(output.contains("ecdh_curve \"x25519mlkem768\""), "{output}");
        assert!(
            output.contains("cipher_suite \"TLS_AES_256_GCM_SHA384\""),
            "{output}"
        );
        assert!(!output.contains("\"x25519\""), "{output}");
        assert!(!output.contains("ECDHE"), "{output}");
        assert!(!output.contains("TLSv1.2"), "{output}");
    }

    #[test]
    fn status_without_options_has_no_block() {
        let output = translate_source("example.com {\n  status 403\n}\n");
        assert!(output.contains("status 403\n"), "{output}");
        assert!(!output.contains("status 403 {"), "{output}");
    }

    #[test]
    fn basic_auth_status_keeps_realm_and_disabled_brute_protection() {
        let output = translate_source(
            "example.com {\n  status 401 realm=\"Admins\" brute_protection=#false\n  user \"alice\" \"$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA\"\n}\n",
        );
        assert_eq!(output.matches("basic_auth").count(), 1, "{output}");
        assert!(output.contains("realm \"Admins\""), "{output}");
        assert!(output.contains("brute_force_protection false"), "{output}");
        assert!(output.contains("alice"), "{output}");
    }

    // Requirement: the tool reports a `status` that moved to the other side of the login.
    #[test]
    fn statuses_that_change_sides_of_the_login_are_reported() {
        let login = "status 401\n  user \"alice\" \"$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA\"";
        for (status, before, after) in [
            ("status 200 url=\"/a\" body=\"x\"", true, false),
            ("status 403 url=\"/a\" body=\"x\"", true, false),
            ("status 302 url=\"/a\" location=\"/b\"", false, true),
            ("status 404 url=\"/a\"", false, false),
        ] {
            let warnings = |directives: String| {
                let source = format!("example.com {{\n  {directives}\n}}\n");
                let document = kdlite::dom::Document::parse(&source).unwrap().into_owned();
                let mut diagnostics = MigrationDiagnostics::new();
                translate(&document, Path::new("ferron.kdl"), &mut diagnostics).unwrap();
                diagnostics.warnings.join("\n")
            };
            let first = warnings(format!("{status}\n  {login}"));
            assert_eq!(
                first.contains("everyone got it"),
                before,
                "{status}: {first}"
            );
            let last = warnings(format!("{login}\n  {status}"));
            assert_eq!(
                last.contains("had logged in got it"),
                after,
                "{status}: {last}"
            );
        }
    }

    // Requirement: the tool compares each `status` with every login that can be for the same
    // request, also with one in an inner block, and with `auth_to`.
    #[test]
    fn moved_statuses_are_compared_with_every_login() {
        let content = "asks for the login";
        let redirect = "before it asks for the login";
        let backend = "asks the backend of `auth_to`";
        for (directives, message, is_reported) in [
            // Not a body in Ferric 3, so it stays a redirect or a denial.
            ("status 302 url=\"/a\" body=1\nstatus 401", content, false),
            ("status 401\nstatus 302 url=\"/a\" body=1", redirect, true),
            // The first login is for other requests.
            (
                "status 401 url=\"/a\"\nstatus 200 url=\"/b\" body=\"x\"\nstatus 401",
                content,
                true,
            ),
            (
                "status 401\nstatus 200 url=\"/b\" body=\"x\"\nstatus 401 url=\"/b\"",
                content,
                false,
            ),
            (
                "status 200 url=\"/b\" body=\"x\"\nstatus 401 url=\"/a\"",
                content,
                false,
            ),
            (
                "status 401 url=\"/a\"\nstatus 302 url=\"/b\" location=\"/c\"",
                redirect,
                false,
            ),
            // The login is in an inner block.
            (
                "status 302 url=\"/a/x\" location=\"/t\"\nlocation \"/a\" {\nstatus 401\n}",
                redirect,
                true,
            ),
            (
                "status 302 url=\"/b\" location=\"/t\"\nlocation \"/a\" {\nstatus 401\n}",
                redirect,
                false,
            ),
            (
                "status 403 url=\"/a/x\"\nlocation \"/a\" {\nstatus 401\n}",
                redirect,
                false,
            ),
            (
                "auth_to \"http://a/\"\nstatus 200 body=\"x\"",
                backend,
                true,
            ),
            ("auth_to \"http://a/\"\nstatus 403", backend, false),
            ("auth_to #null\nstatus 200 body=\"x\"", backend, false),
        ] {
            let user = "user \"alice\" \"$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA\"";
            let source = format!("example.com {{\n{user}\n{directives}\n}}\n");
            let document = kdlite::dom::Document::parse(&source).unwrap().into_owned();
            let mut diagnostics = MigrationDiagnostics::new();
            translate(&document, Path::new("ferron.kdl"), &mut diagnostics).unwrap();
            let warnings = diagnostics.warnings.join("\n");
            assert_eq!(
                warnings.contains(message),
                is_reported,
                "{directives}: {warnings}"
            );
        }
    }

    #[test]
    fn log_placeholders_convert_in_place() {
        assert_eq!(
            convert_log_placeholders("{client_ip} {method} {path} {status_code}", None),
            "%client_ip %method %path %status"
        );
        assert_eq!(
            convert_log_placeholders("[{timestamp}] {header:User-Agent}", Some("%Y-%m-%d")),
            "[%{%Y-%m-%d}t] %{User-Agent}i"
        );
        assert_eq!(convert_log_placeholders("a {unknown} b", None), "a  b");
        assert_eq!(convert_log_placeholders("x}{path", None), "x}{path");
    }

    #[test]
    fn nested_blocks_come_out_in_a_fixed_order() {
        let source = "example.com {\n  user \"alice\" \"$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA\"\n  proxy \"http://a:1\"\n  lb_health_check\n}\n";
        let first = translate_source(source);
        for _ in 0..8 {
            assert_eq!(translate_source(source), first);
        }
    }

    #[test]
    fn circuit_breaker_options_share_one_directive() {
        let output = translate_source(
            "example.com {\n  lb_health_check\n  lb_health_check_max_fails 3\n  lb_health_check_window 5000\n}\n",
        );
        assert_eq!(output.matches("circuit_breaker").count(), 1, "{output}");
        assert!(output.contains("max_fails 3"), "{output}");
        assert!(output.contains("window \"5000ms\""), "{output}");
    }
}
