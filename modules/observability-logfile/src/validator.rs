use ferric_core::config::validator::{
    ConfigurationValidationError, ConfigurationValidator, first_entry_span,
    validate_scoped_block_flat,
};
use ferric_core::config::{ServerConfigurationBlock, ServerConfigurationValue};
use ferric_core::validate_directive;

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct LogFileObservabilityConfigurationValidator;

impl ConfigurationValidator for LogFileObservabilityConfigurationValidator {
    fn validate_block(
        &self,
        config: &ferric_core::config::ServerConfigurationBlock,
        validator_ctx: &mut ferric_core::config::validator::ConfigurationValidatorContext,
    ) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
        validate_scoped_block_flat(config, validator_ctx, "format", "logformat", Some("text"))?;
        validate_scoped_block_flat(
            config,
            validator_ctx,
            "error_format",
            "logformat_application",
            Some("text"),
        )?;

        validate_directive!(config, validator_ctx.used_directives, access_log, optional args(1) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)], {});
        validate_directive!(config, validator_ctx.used_directives, access_log_rotate_size, optional args(1) => [ServerConfigurationValue::Number(_, _)], {});
        validate_directive!(config, validator_ctx.used_directives, access_log_rotate_keep, optional args(1) => [ServerConfigurationValue::Number(_, _)], {});

        validate_directive!(config, validator_ctx.used_directives, error_log, optional args(1) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)], {});
        validate_directive!(config, validator_ctx.used_directives, error_log_rotate_size, optional args(1) => [ServerConfigurationValue::Number(_, _)], {});
        validate_directive!(config, validator_ctx.used_directives, error_log_rotate_keep, optional args(1) => [ServerConfigurationValue::Number(_, _)], {});

        if !config.directives.contains_key("access_log")
            && !config.directives.contains_key("error_log")
        {
            return Err(ConfigurationValidationError::from(
                "The `file` provider needs an `access_log` or an `error_log`".to_string(),
            )
            .with_span(first_entry_span(config, "provider")));
        }
        validate_rotation(
            config,
            "access_log",
            "access_log_rotate_size",
            "access_log_rotate_keep",
        )?;
        validate_rotation(
            config,
            "error_log",
            "error_log_rotate_size",
            "error_log_rotate_keep",
        )
    }
}

/// Refuses rotation settings that would do nothing, or something else than their value says.
fn validate_rotation(
    config: &ServerConfigurationBlock,
    log: &str,
    size: &str,
    keep: &str,
) -> Result<(), ConfigurationValidationError> {
    for (directive, needed, minimum) in [(size, log, 1), (keep, size, 0)] {
        if !config.directives.contains_key(directive) {
            continue;
        }
        let number = config
            .get_value(directive)
            .and_then(ServerConfigurationValue::as_number);
        let problem = if !config.directives.contains_key(needed) {
            format!("it has no effect without `{needed}`")
        } else if number.is_some_and(|number| number < minimum) {
            format!("must be at least {minimum}")
        } else {
            continue;
        };
        return Err(ConfigurationValidationError::from(format!(
            "Invalid `{directive}` - {problem}"
        ))
        .with_span(first_entry_span(config, directive)));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use ferric_core::config::ServerConfigurationDirectiveEntry;

    use super::*;

    // Requirement: a rotation setting that cannot do what it says is an error.
    #[test]
    fn rotation_settings_without_effect_are_refused() {
        let check = |directives: &[(&str, i64)]| {
            let directives = directives.iter().map(|(name, number)| {
                let entry = ServerConfigurationDirectiveEntry {
                    args: vec![ServerConfigurationValue::Number(*number, None)],
                    ..Default::default()
                };
                ((*name).to_owned(), vec![entry])
            });
            let config = ServerConfigurationBlock {
                directives: Arc::new(directives.collect()),
                ..Default::default()
            };
            validate_rotation(&config, "log", "size", "keep").map_err(|error| error.to_string())
        };
        for valid in [
            &[("log", 0)][..],
            &[("log", 0), ("size", 1)],
            &[("log", 0), ("size", 1), ("keep", 0)],
        ] {
            assert_eq!(check(valid), Ok(()), "{valid:?}");
        }
        for (invalid, culprit) in [
            (&[("log", 0), ("size", 0)][..], "`size`"),
            (&[("log", 0), ("size", -5)], "`size`"),
            (&[("log", 0), ("size", 1), ("keep", -1)], "`keep`"),
            (&[("log", 0), ("keep", 1)], "`keep`"),
            (&[("size", 1)], "`size`"),
        ] {
            let error = check(invalid).unwrap_err();
            assert!(error.contains(culprit), "{error}");
        }
    }
}
