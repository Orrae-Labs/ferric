use std::collections::HashMap;

use ferron_core::config::validator::{
    ConfigurationValidator, ConfigurationValidatorContext, entry_span,
};
use ferron_core::config::{
    ServerConfigurationBlock, ServerConfigurationSpan, ServerConfigurationValue,
};
use ferron_core::validate_directive;
use ferron_tls::validate_tls_common;

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct TlsHttpConfigurationValidator;

impl ConfigurationValidator for TlsHttpConfigurationValidator {
    fn validate_block(
        &self,
        config: &ferron_core::config::ServerConfigurationBlock,
        validator_ctx: &mut ferron_core::config::validator::ConfigurationValidatorContext,
    ) -> Result<(), ferron_core::config::validator::ConfigurationValidationError> {
        validate_tls_common!(config, validator_ctx);

        validate_directive!(config, validator_ctx.used_directives, url, optional args(1) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)], {});
        validate_directive!(config, validator_ctx.used_directives, refresh_interval, optional args(1) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _) | ServerConfigurationValue::Number(_, _)], {});
        validate_directive!(config, validator_ctx.used_directives, no_verification, optional args(1) => [ServerConfigurationValue::Boolean(_, _)] | args(0) => [ServerConfigurationValue::Boolean(_, _)], {});

        validate_directive!(config, validator_ctx.used_directives, on_demand, optional args(1) => [ServerConfigurationValue::Boolean(_, _)] | args(0) => [ServerConfigurationValue::Boolean(_, _)], {});
        validate_directive!(config, validator_ctx.used_directives, on_demand_ask, optional args(1) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)], {});
        ferron_tls::on_demand::validate_ask_url(config)?;
        validate_directive!(config, validator_ctx.used_directives, on_demand_ask_auth, optional args(1) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)], {});
        validate_directive!(config, validator_ctx.used_directives, on_demand_ask_no_verification, optional args(1) => [ServerConfigurationValue::Boolean(_, _)] | args(0) => [ServerConfigurationValue::Boolean(_, _)], {});

        add_http_tls_best_practice_diagnostics(config, validator_ctx);

        Ok(())
    }
}

fn directive_span(
    config: &ServerConfigurationBlock,
    name: &str,
) -> Option<ServerConfigurationSpan> {
    config
        .directives
        .get(name)
        .and_then(|entries| entries.first())
        .and_then(entry_span)
}

fn add_http_tls_best_practice_diagnostics(
    config: &ServerConfigurationBlock,
    ctx: &mut ConfigurationValidatorContext,
) {
    // An unknown variable stays in the text as a placeholder, so the scheme is still visible.
    let url = config
        .get_value("url")
        .and_then(|value| value.as_string_with_interpolations(&HashMap::new()));
    if url
        .as_deref()
        .and_then(|url| url.split_once("://"))
        .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("http"))
    {
        ctx.add_best_practice_violation(
            "`url` uses plain HTTP for a certificate endpoint that returns private keys; use HTTPS with authentication in production",
            directive_span(config, "url"),
        );
    }

    if config.get_flag("no_verification") {
        ctx.add_best_practice_violation(
            "`no_verification` disables TLS certificate verification for the certificate endpoint; keep verification enabled unless the endpoint is strictly internal and otherwise authenticated",
            directive_span(config, "no_verification"),
        );
    }

    if config.get_flag("on_demand") && !config.directives.contains_key("on_demand_ask") {
        ctx.add_best_practice_violation(
            "`on_demand` without `on_demand_ask` allows certificate fetching for arbitrary hostnames; configure `on_demand_ask` to approve requests",
            directive_span(config, "on_demand"),
        );
    }

    if config.get_flag("on_demand_ask_no_verification") {
        ctx.add_best_practice_violation(
            "`on_demand_ask_no_verification` disables TLS verification for the approval endpoint; keep verification enabled unless the endpoint is strictly internal and otherwise authenticated",
            directive_span(config, "on_demand_ask_no_verification"),
        );
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use ferron_core::config::{
        ServerConfigurationDirectiveEntry, ServerConfigurationInterpolatedStringPart,
    };

    use super::*;

    fn warnings(url: ServerConfigurationValue) -> usize {
        let config = ServerConfigurationBlock {
            directives: Arc::new(
                std::iter::once((
                    "url".to_string(),
                    vec![ServerConfigurationDirectiveEntry {
                        args: vec![url],
                        children: None,
                        span: None,
                    }],
                ))
                .collect(),
            ),
            ..Default::default()
        };
        let mut ctx = ConfigurationValidatorContext {
            used_directives: std::collections::HashSet::new(),
            is_global: false,
            scoped_validators: std::rc::Rc::default(),
            diagnostics: Vec::new(),
            scope: None,
        };
        add_http_tls_best_practice_diagnostics(&config, &mut ctx);
        ctx.diagnostics.len()
    }

    #[test]
    fn a_plain_http_endpoint_gives_a_warning() {
        for (url, expected) in [
            ("http://certs.internal", 1),
            ("HTTP://certs.internal", 1),
            ("https://certs.internal", 0),
        ] {
            let url = ServerConfigurationValue::String(url.to_string(), None);
            assert_eq!(warnings(url.clone()), expected, "{url:?}");
        }
        let with_variable = ServerConfigurationValue::InterpolatedString(
            vec![
                ServerConfigurationInterpolatedStringPart::String("http://".to_string()),
                ServerConfigurationInterpolatedStringPart::Variable("env.CERT_HOST".to_string()),
            ],
            None,
        );
        assert_eq!(warnings(with_variable), 1);
    }
}
