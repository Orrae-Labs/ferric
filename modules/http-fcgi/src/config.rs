use std::collections::{BTreeMap, HashSet};

use ferric_core::config::layer::LayeredConfiguration;
use ferric_core::config::{
    ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationValue,
};
use ferric_http::HttpContext;

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct FcgiConfiguration {
    pub mode: Mode,
    pub backend_server: String,
    pub environment: BTreeMap<String, String>,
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

impl DirectiveKind {
    const fn name(self) -> &'static str {
        match self {
            Self::Fcgi => "fcgi",
            Self::FcgiPhp => "fcgi_php",
        }
    }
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
        let Some(cgi_children) = cgi_config.children.as_ref() else {
            return Some(Self {
                mode: match kind {
                    DirectiveKind::Fcgi => Mode::Pass,
                    DirectiveKind::FcgiPhp => php_scripts(),
                },
                backend_server: backend_server?,
                environment: BTreeMap::new(),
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

        let mode = match kind {
            DirectiveKind::FcgiPhp => php_scripts(),
            DirectiveKind::Fcgi => fcgi_mode(cgi_children),
        };
        let keepalive = cgi_children.get_flag("keepalive");

        Some(Self {
            mode,
            backend_server: backend_server?,
            environment: ferric_http::cgi::environment(Some(cgi_children), ctx),
            local_limit,
            keepalive,
            request_buffer: ferric_http::cgi::request_buffer(Some(cgi_children)),
            passes_authorization: ferric_http::cgi::passes_authorization(Some(cgi_children)),
        })
    }

    /// The settings of the `fcgi_php` and `fcgi` directives that apply to the request.
    pub(crate) fn from_http_ctx(ctx: &HttpContext) -> Vec<Self> {
        [DirectiveKind::FcgiPhp, DirectiveKind::Fcgi]
            .into_iter()
            .flat_map(|kind| {
                applied_entries(&ctx.configuration, kind.name())
                    .iter()
                    .filter_map(move |entry| Self::from_config_entry(entry, kind, ctx))
            })
            .collect()
    }
}

/// The entries of the innermost scope with the directive, which replace those of the outer ones.
/// A `false` also turns off the entries before it, such as those of a snippet.
fn applied_entries<'a>(
    configuration: &'a LayeredConfiguration,
    directive: &str,
) -> &'a [ServerConfigurationDirectiveEntry] {
    let in_scope = configuration.get_entries(directive, false);
    let Some(&innermost) = in_scope.first() else {
        return &[];
    };
    let entries = configuration
        .layers
        .iter()
        .filter_map(|layer| layer.directives.get(directive))
        .find(|entries| entries.iter().any(|entry| std::ptr::eq(entry, innermost)));
    entries.map_or_default(|entries| after_last_off(entries))
}

/// The entries after the last `false`.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn after_last_off(
    entries: &[ServerConfigurationDirectiveEntry],
) -> &[ServerConfigurationDirectiveEntry] {
    entries.rsplit(is_off).next().unwrap_or_default()
}

/// Whether `entry` is the directive with `false`.
const fn is_off(entry: &ServerConfigurationDirectiveEntry) -> bool {
    matches!(
        entry.args.as_slice(),
        [ServerConfigurationValue::Boolean(false, _)]
    )
}

/// The mode that an `fcgi` block sets.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn fcgi_mode(block: &ServerConfigurationBlock) -> Mode {
    let passes_all = block
        .directives
        .get("pass")
        .and_then(|entries| entries.last())
        .is_none_or(ServerConfigurationDirectiveEntry::get_flag);
    if passes_all {
        Mode::Pass
    } else {
        Mode::Scripts {
            extensions: configured_extensions(block),
        }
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

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    fn layer(directives: Vec<(&str, ServerConfigurationValue)>) -> Arc<ServerConfigurationBlock> {
        let mut block = ServerConfigurationBlock::default();
        let map = Arc::make_mut(&mut block.directives);
        for (name, value) in directives {
            let entry = ServerConfigurationDirectiveEntry {
                args: vec![value],
                children: None,
                span: None,
            };
            map.entry(name.to_owned()).or_default().push(entry);
        }
        Arc::new(block)
    }

    // Requirement: a `location` inherits `fcgi` and `fcgi_php` from its host, replaces them with
    // its own ones, or turns them off with `false`.
    #[test]
    fn the_innermost_scope_decides() {
        let url = |url: &str| ServerConfigurationValue::String(url.to_owned(), None);
        let off = || ServerConfigurationValue::Boolean(false, None);
        for (name, other) in [("fcgi", "fcgi_php"), ("fcgi_php", "fcgi")] {
            for (location, expected) in [
                (vec![], &["host"][..]),
                (vec![(name, url("location"))], &["location"]),
                (vec![(name, off())], &[]),
                (vec![(other, off())], &["host"]),
                (vec![(name, url("a")), (name, off())], &[]),
                (vec![(name, off()), (name, url("a"))], &["a"]),
            ] {
                let mut ctx = HttpContext::default();
                ctx.configuration
                    .add_layer(layer(vec![(name, url("host"))]));
                ctx.configuration.mark_current_skip_noinherit();
                let case = format!("{location:?}");
                ctx.configuration.add_layer(layer(location));
                let backends: Vec<String> = FcgiConfiguration::from_http_ctx(&ctx)
                    .into_iter()
                    .map(|config| config.backend_server)
                    .collect();
                assert_eq!(backends, expected, "{case}");
            }
        }
    }
}
