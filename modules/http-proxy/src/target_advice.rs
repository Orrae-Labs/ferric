//! Advice about upstreams that the client can choose (SSRF).

use ferric_core::config::validator::{
    ConfigurationValidatorDiagnostic, ConfigurationValidatorDiagnosticKind,
};
use ferric_core::config::{
    ServerConfiguration, ServerConfigurationBlock, ServerConfigurationDirectiveEntry,
    ServerConfigurationHostFilters, ServerConfigurationInterpolatedStringPart,
    ServerConfigurationValue,
};
use ferric_http::variables::var;

/// Whether requests for more than one name can use the block, so that the
/// client chooses `request.host`.
fn takes_several_names(filters: &ServerConfigurationHostFilters) -> bool {
    filters
        .host
        .as_ref()
        .is_none_or(|host| host.starts_with('*'))
}

fn is_chosen_by_client(variable: &str, takes_several_names: bool) -> bool {
    [
        var::REQUEST_HEADER_PREFIX,
        var::REQUEST_COOKIE_PREFIX,
        var::REQUEST_URI,
        var::REQUEST_PATH_INFO,
    ]
    .iter()
    .any(|prefix| variable.starts_with(prefix))
        || (takes_several_names && variable == var::REQUEST_HOST)
}

/// The variable of `target` that lets the client choose the server to connect
/// to. The path of a URL does not matter.
fn client_chosen_variable(
    target: &ServerConfigurationValue,
    takes_several_names: bool,
) -> Option<&str> {
    let ServerConfigurationValue::InterpolatedString(parts, _) = target else {
        return None;
    };
    let mut before = String::new();
    for part in parts {
        match part {
            ServerConfigurationInterpolatedStringPart::String(text) => before.push_str(text),
            ServerConfigurationInterpolatedStringPart::Variable(variable) => {
                let authority = before.split_once("://").map_or("", |(_, rest)| rest);
                if authority.contains('/') {
                    return None;
                }
                if is_chosen_by_client(variable, takes_several_names) {
                    return Some(variable);
                }
            }
        }
    }
    None
}

fn entries<'a>(
    block: &'a ServerConfigurationBlock,
    directive: &str,
) -> impl Iterator<Item = &'a ServerConfigurationDirectiveEntry> {
    block.directives.get(directive).into_iter().flatten()
}

fn advise_on_block(
    block: &ServerConfigurationBlock,
    takes_several_names: bool,
    scope: Option<&str>,
    advice: &mut Vec<ConfigurationValidatorDiagnostic>,
) {
    for proxy in entries(block, "proxy") {
        let nested = proxy
            .children
            .iter()
            .flat_map(|children| entries(children, "upstream").chain(entries(children, "srv")));
        for entry in std::iter::once(proxy).chain(nested) {
            let Some(variable) = entry
                .args
                .first()
                .and_then(|target| client_chosen_variable(target, takes_several_names))
            else {
                continue;
            };
            let reason = if variable == var::REQUEST_HOST {
                "This block takes requests for more than one name. Use a host block for each \
                 name, or a fixed upstream"
            } else {
                "Use a fixed upstream, or variables that the client does not control"
            };
            advice.push(ConfigurationValidatorDiagnostic {
                kind: ConfigurationValidatorDiagnosticKind::BestPracticeViolation,
                message: format!(
                    "The client can choose the server that Ferric connects to, also an internal \
                     one (SSRF), because the upstream contains `{variable}`. {reason}"
                ),
                span: entry.span.clone().or_else(|| block.span.clone()),
                scope: scope.map(str::to_owned),
            });
        }
    }
    for directive in ["if", "if_not", "location", "handle_error"] {
        for children in entries(block, directive).filter_map(|entry| entry.children.as_ref()) {
            advise_on_block(children, takes_several_names, scope, advice);
        }
    }
}

/// Advice for every upstream of `config` whose server the client can choose.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn client_chosen_targets(
    config: &ServerConfiguration,
) -> Vec<ConfigurationValidatorDiagnostic> {
    let mut advice = Vec::new();
    advise_on_block(&config.global_config, true, None, &mut advice);
    let ports = config.ports.get("http").into_iter().flatten();
    for (filters, block) in ports.flat_map(|port| &port.hosts) {
        let scope = match (&filters.host, filters.ip) {
            (Some(host), Some(ip)) => format!("http host {host} ip {ip}"),
            (Some(host), None) => format!("http host {host}"),
            (None, Some(ip)) => format!("http ip {ip}"),
            (None, None) => "http host *".to_owned(),
        };
        advise_on_block(
            block,
            takes_several_names(filters),
            Some(&scope),
            &mut advice,
        );
    }
    advice
}

#[cfg(test)]
mod tests {
    use super::*;
    use ServerConfigurationInterpolatedStringPart::{String as Text, Variable};
    use std::sync::Arc;

    fn block(
        directive: &str,
        entry: ServerConfigurationDirectiveEntry,
    ) -> ServerConfigurationBlock {
        ServerConfigurationBlock {
            directives: Arc::new(std::iter::once((directive.to_owned(), vec![entry])).collect()),
            ..ServerConfigurationBlock::default()
        }
    }

    fn nested(directive: &str, children: ServerConfigurationBlock) -> ServerConfigurationBlock {
        block(
            directive,
            ServerConfigurationDirectiveEntry {
                children: Some(children),
                ..ServerConfigurationDirectiveEntry::default()
            },
        )
    }

    /// A directive with `before{{variable}}` as its value.
    fn target(directive: &str, before: &str, variable: &str) -> ServerConfigurationBlock {
        let parts = vec![Text(before.to_owned()), Variable(variable.to_owned())];
        let value = ServerConfigurationValue::InterpolatedString(parts, None);
        block(
            directive,
            ServerConfigurationDirectiveEntry {
                args: vec![value],
                ..ServerConfigurationDirectiveEntry::default()
            },
        )
    }

    fn count(host: Option<&str>, ip: Option<&str>, block: ServerConfigurationBlock) -> usize {
        let filters = ServerConfigurationHostFilters {
            host: host.map(str::to_owned),
            ip: ip.map(|ip| ip.parse().unwrap()),
        };
        let port = ferric_core::config::ServerConfigurationPort {
            port: None,
            hosts: vec![(filters, block)],
        };
        client_chosen_targets(&ServerConfiguration {
            ports: std::iter::once(("http".to_owned(), vec![port])).collect(),
            ..ServerConfiguration::default()
        })
        .len()
    }

    // Requirement: `request.host` is what the client sent. Only a block for one
    // name limits it.
    #[test]
    fn request_host_is_safe_only_in_a_block_for_one_name() {
        for (host, ip, expected) in [
            (Some("a.example"), None, 0),
            (Some("a.example"), Some("192.0.2.1"), 0),
            (Some("*.example"), None, 1),
            (Some("*"), None, 1),
            (None, Some("192.0.2.1"), 1),
            (None, None, 1),
        ] {
            let url = || target("proxy", "http://", "request.host");
            assert_eq!(count(host, ip, url()), expected, "{host:?} {ip:?}");
            assert_eq!(count(host, ip, nested("location", url())), expected);
            for directive in ["upstream", "srv"] {
                let proxy = nested("proxy", target(directive, "", "request.host"));
                assert_eq!(count(host, ip, proxy), expected, "{directive}");
            }
        }
        let global = ServerConfiguration {
            global_config: Arc::new(target("proxy", "http://", "request.host")),
            ..ServerConfiguration::default()
        };
        assert_eq!(client_chosen_targets(&global).len(), 1);
    }

    #[test]
    fn other_request_data_is_never_safe_as_a_target() {
        for (before, variable, expected) in [
            ("http://", "request.header.x_backend", 1),
            ("http://", "request.cookie.backend", 1),
            ("http://", "request.uri.query.backend", 1),
            ("http://a.example:", "request.header.x_port", 1),
            ("", "request.header.x_url", 1),
            ("http://a.example/", "request.header.x_path", 0),
            ("http://", "env.BACKEND", 0),
            ("", "request.scheme", 0),
        ] {
            assert_eq!(
                count(Some("a.example"), None, target("proxy", before, variable)),
                expected,
                "{before}{variable}"
            );
        }
    }
}
