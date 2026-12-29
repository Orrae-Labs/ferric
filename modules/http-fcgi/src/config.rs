use std::collections::{HashMap, HashSet};

use ferric_core::config::{ServerConfigurationBlock, ServerConfigurationDirectiveEntry};
use ferric_http::HttpContext;

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct FcgiConfiguration {
    pub mode: Mode,
    pub backend_server: String,
    pub environment: HashMap<String, String>,
    pub keepalive: bool,
    pub local_limit: Option<usize>,
    /// The most bytes of a body without a length to keep in the memory.
    pub request_buffer: usize,
    /// Whether the program gets the `Authorization` that Ferric has accepted.
    pub passes_authorization: bool,
}

/// Which stage handles the requests of an `fcgi` or `fcgi_php` block.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum Mode {
    /// The pass stage sends every request to the backend.
    Pass,
    /// The file stage sends requests for files with these extensions (lowercase, with the dot).
    Scripts { extensions: HashSet<String> },
}

#[derive(Clone, Copy)]
enum DirectiveKind {
    Fcgi,
    FcgiPhp,
}

fn php_scripts() -> Mode {
    Mode::Scripts {
        extensions: HashSet::from([".php".into()]),
    }
}

impl FcgiConfiguration {
    fn from_config_entry(
        cgi_config: &ServerConfigurationDirectiveEntry,
        kind: DirectiveKind,
        ctx: &HttpContext,
    ) -> Option<Self> {
        let mut backend_server = cgi_config
            .get_value()
            .and_then(|v| v.as_string_with_interpolations(ctx));
        if backend_server.is_none() && !cgi_config.get_flag() {
            return None;
        }
        let Some(cgi_children) = cgi_config.children.as_ref() else {
            return Some(Self {
                mode: match kind {
                    DirectiveKind::Fcgi => Mode::Pass,
                    DirectiveKind::FcgiPhp => php_scripts(),
                },
                backend_server: backend_server?,
                environment: HashMap::new(),
                local_limit: None,
                keepalive: false,
                request_buffer: ferric_http::cgi::request_buffer(None),
                passes_authorization: ferric_http::cgi::passes_authorization(None),
            });
        };

        if backend_server.is_none() {
            backend_server = cgi_children
                .get_value("backend")
                .and_then(|v| v.as_string_with_interpolations(ctx));
        }

        let local_limit = if let Some(limit_entries) = cgi_children.directives.get("limit")
            && let Some(entry) = limit_entries.last()
            && let [limit_arg] = entry.args.as_slice()
            && let Some(limit) = limit_arg.as_number()
        {
            // Validation refuses a limit below 1.
            Some(usize::try_from(limit).unwrap_or(usize::MAX))
        } else {
            None
        };

        let mut environment = HashMap::new();
        if let Some(entries) = cgi_children.directives.get("environment") {
            for entry in entries {
                let mut args_iter = entry.args.iter();
                if let Some(name) = args_iter.next().and_then(|v| v.as_str())
                    && let Some(value) = args_iter
                        .next()
                        .and_then(|v| v.as_string_with_interpolations(ctx))
                {
                    environment.insert(name.to_string(), value);
                }
            }
        }

        let mode = match kind {
            DirectiveKind::FcgiPhp => php_scripts(),
            DirectiveKind::Fcgi => {
                let pass = cgi_children
                    .directives
                    .get("pass")
                    .and_then(|e| e.last())
                    .is_none_or(ferric_core::config::ServerConfigurationDirectiveEntry::get_flag);
                if pass {
                    Mode::Pass
                } else {
                    Mode::Scripts {
                        extensions: configured_extensions(cgi_children),
                    }
                }
            }
        };
        let keepalive = cgi_children.get_flag("keepalive");

        Some(Self {
            mode,
            backend_server: backend_server?,
            environment,
            local_limit,
            keepalive,
            request_buffer: ferric_http::cgi::request_buffer(Some(cgi_children)),
            passes_authorization: ferric_http::cgi::passes_authorization(Some(cgi_children)),
        })
    }

    pub(crate) fn from_http_ctx(ctx: &HttpContext) -> Vec<Self> {
        let mut result = Vec::new();
        for entry in ctx.configuration.get_entries("fcgi_php", false) {
            if let Some(config) = Self::from_config_entry(entry, DirectiveKind::FcgiPhp, ctx) {
                result.push(config);
            }
        }
        for entry in ctx.configuration.get_entries("fcgi", false) {
            if let Some(config) = Self::from_config_entry(entry, DirectiveKind::Fcgi, ctx) {
                result.push(config);
            }
        }
        result
    }
}

fn configured_extensions(cgi_children: &ServerConfigurationBlock) -> HashSet<String> {
    cgi_children
        .directives
        .get("extension")
        .into_iter()
        .flatten()
        .flat_map(|entry| &entry.args)
        .filter_map(|arg| arg.as_str())
        .map(str::to_lowercase)
        .collect()
}
