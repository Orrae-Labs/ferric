use ferric_core::config::ServerConfigurationValue;
use ferric_core::config::validator::{
    ConfigurationValidationError, ConfigurationValidator, ConfigurationValidatorDiagnosticKind,
    first_entry_span,
};
use ferric_core::validate_directive;
use ferric_observability::baggage::validate_baggage;

use crate::config::{port_from_number, resolved_text};

/// Characters that are not allowed in a `StatsD` metric name or prefix.
const INVALID_NAME_CHARS: &[char] = &[':', '|', '#', '@', ' ', '\t', '\n', '\r'];

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct StatsdObservabilityConfigurationValidator;

impl ConfigurationValidator for StatsdObservabilityConfigurationValidator {
    fn validate_block(
        &self,
        config: &ferric_core::config::ServerConfigurationBlock,
        validator_ctx: &mut ferric_core::config::validator::ConfigurationValidatorContext,
    ) -> Result<(), ConfigurationValidationError> {
        validate_directive!(config, validator_ctx.used_directives, host, optional args(1) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)], {});
        validate_directive!(config, validator_ctx.used_directives, port, optional args(1) => [ServerConfigurationValue::Number(_, _)], {});
        validate_directive!(config, validator_ctx.used_directives, prefix, optional args(1) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)], {});
        validate_directive!(config, validator_ctx.used_directives, datadog, optional args(1) => [ServerConfigurationValue::Boolean(_, _)], {});

        validate_baggage(config, validator_ctx, false)?;
        // Promoted baggage keys are only rendered as DogStatsD tags.
        if config.directives.contains_key("baggage") && !config.get_flag("datadog") {
            validator_ctx.add_best_practice_violation(
                "`baggage` promotion is configured but `datadog` is not enabled; promoted baggage keys are only emitted as DogStatsD tags, which require DogStatsD mode",
                first_entry_span(config, "baggage"),
            );
        }

        for directive in ["host", "prefix"] {
            let text = resolved_text(config, directive).unwrap_or_default();
            if text.contains("{{") {
                return Err(ConfigurationValidationError::from(format!(
                    "Invalid `{directive}` - `{text}` has a variable without a value; only variables of the environment, such as `{{{{env.NAME}}}}`, are known here"
                ))
                .with_span(first_entry_span(config, directive)));
            }
        }
        if resolved_text(config, "host").is_some_and(|host| host.is_empty()) {
            return Err(ConfigurationValidationError::from(
                "Invalid `host` - must not be empty".to_owned(),
            )
            .with_span(first_entry_span(config, "host")));
        }

        if let Some(port_value) = config.get_value("port")
            && let Some(port) = port_value.as_number()
            && port_from_number(port).is_none()
        {
            validator_ctx
                .diagnostics
                .push(validator_ctx.create_diagnostic(
                    ConfigurationValidatorDiagnosticKind::InvalidConfiguration,
                    format!("Invalid `port` value: must be between 1 and 65535, got {port}"),
                    port_value.span().cloned(),
                ));
        }

        if let Some(prefix_value) = config.get_value("prefix")
            && let Some(prefix) = resolved_text(config, "prefix")
            && let Some(bad) = prefix.chars().find(|c| INVALID_NAME_CHARS.contains(c))
        {
            validator_ctx
                        .diagnostics
                        .push(validator_ctx.create_diagnostic(
                            ConfigurationValidatorDiagnosticKind::InvalidConfiguration,
                            format!(
                                "Invalid `prefix` value: character `{bad}` is not allowed in StatsD metric names"
                            ),
                            prefix_value.span().cloned(),
                        ));
        }

        Ok(())
    }
}
