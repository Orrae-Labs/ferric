use std::collections::HashMap;

use ferric_core::config::validator::{
    ConfigurationValidator, ConfigurationValidatorContext, entry_span,
};
use ferric_core::config::{
    ServerConfigurationBlock, ServerConfigurationSpan, ServerConfigurationValue,
};
use ferric_core::validate_directive;
use ferric_tls::validate_tls_common;

use crate::config::TlsHttpConfig;

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct TlsHttpConfigurationValidator;

impl ConfigurationValidator for TlsHttpConfigurationValidator {
    fn validate_block(
        &self,
        config: &ferric_core::config::ServerConfigurationBlock,
        validator_ctx: &mut ferric_core::config::validator::ConfigurationValidatorContext,
    ) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
        validate_tls_common!(config, validator_ctx);

        validate_directive!(config, validator_ctx.used_directives, url, optional args(1) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)], {});
        validate_directive!(config, validator_ctx.used_directives, refresh_interval, optional args(1) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _) | ServerConfigurationValue::Number(_, _)], {});
        validate_directive!(config, validator_ctx.used_directives, no_verification, optional args(1) => [ServerConfigurationValue::Boolean(_, _)] | args(0) => [ServerConfigurationValue::Boolean(_, _)], {});

        validate_directive!(config, validator_ctx.used_directives, on_demand, optional args(1) => [ServerConfigurationValue::Boolean(_, _)] | args(0) => [ServerConfigurationValue::Boolean(_, _)], {});
        validate_directive!(config, validator_ctx.used_directives, on_demand_ask, optional args(1) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)], {});
        validate_directive!(config, validator_ctx.used_directives, on_demand_ask_auth, optional args(1) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)], {});
        validate_directive!(config, validator_ctx.used_directives, on_demand_ask_no_verification, optional args(1) => [ServerConfigurationValue::Boolean(_, _)] | args(0) => [ServerConfigurationValue::Boolean(_, _)], {});

        TlsHttpConfig::from_config(config).map_err(|error| error.into_validation_error(config))?;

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
        .and_then(|entries| entries.last())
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

    use ferric_core::config::{
        ServerConfigurationDirectiveEntry, ServerConfigurationInterpolatedStringPart,
    };

    use super::*;

    fn block(directives: &[(&str, ServerConfigurationValue)]) -> ServerConfigurationBlock {
        ServerConfigurationBlock {
            directives: Arc::new(
                directives
                    .iter()
                    .map(|(name, value)| {
                        let entry = ServerConfigurationDirectiveEntry {
                            args: vec![value.clone()],
                            ..Default::default()
                        };
                        ((*name).to_string(), vec![entry])
                    })
                    .collect(),
            ),
            ..Default::default()
        }
    }

    fn text(value: &str) -> ServerConfigurationValue {
        ServerConfigurationValue::String(value.to_string(), None)
    }

    fn context() -> ConfigurationValidatorContext {
        ConfigurationValidatorContext {
            used_directives: std::collections::HashSet::new(),
            is_global: false,
            scoped_validators: std::rc::Rc::default(),
            diagnostics: Vec::new(),
            scope: None,
        }
    }

    // Requirement: a value that cannot work is an error that names the directive.
    // The default does not take its place.
    #[test]
    fn unusable_settings_are_errors() {
        let validate = |extra: &[(&str, ServerConfigurationValue)]| {
            let mut directives = vec![("url", text("https://certs.internal/cert"))];
            directives.extend_from_slice(extra);
            TlsHttpConfigurationValidator.validate_block(&block(&directives), &mut context())
        };
        assert!(validate(&[]).is_ok());
        assert!(validate(&[("refresh_interval", text("30m"))]).is_ok());
        assert!(
            validate(&[(
                "refresh_interval",
                ServerConfigurationValue::Number(60, None)
            )])
            .is_ok()
        );
        for (directive, value) in [
            ("refresh_interval", text("5 minutes")),
            ("refresh_interval", text("0s")),
            (
                "refresh_interval",
                ServerConfigurationValue::Number(-1, None),
            ),
            ("on_demand_ask", text("ask.internal")),
            ("url", text("certs.internal/cert")),
            ("url", text("https://certs internal")),
        ] {
            let error = validate(&[(directive, value)]).unwrap_err().to_string();
            assert!(error.contains(&format!("Invalid `{directive}`")), "{error}");
        }
        let error = TlsHttpConfigurationValidator
            .validate_block(&block(&[]), &mut context())
            .unwrap_err()
            .to_string();
        assert!(error.contains("Missing `url`"), "{error}");
    }

    fn warnings(url: ServerConfigurationValue) -> usize {
        let mut ctx = context();
        add_http_tls_best_practice_diagnostics(&block(&[("url", url)]), &mut ctx);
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
