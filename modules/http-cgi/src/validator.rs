use ferric_core::config::ServerConfigurationValue;
use ferric_core::config::validator::{ConfigurationValidationError, entry_span};

use crate::config::parse_output_timeout;

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct CgiConfigurationValidator;

impl ferric_core::config::validator::ConfigurationValidator for CgiConfigurationValidator {
    fn validate_block(
        &self,
        config: &ferric_core::config::ServerConfigurationBlock,
        ctx: &mut ferric_core::config::validator::ConfigurationValidatorContext,
    ) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
        let used_directives = &mut ctx.used_directives;
        ferric_core::validate_directive!(config, used_directives, cgi, optional args(1) => [ServerConfigurationValue::Boolean(_, _)], {
            let mut sub = std::collections::HashSet::new();
            ferric_core::validate_nested!(cgi, used(sub), extension, args(*) => [ServerConfigurationValue::String(_, _)]);

            if let Some(directives) = cgi.directives.get(stringify!(interpreter)) {
                sub.insert(stringify!(interpreter).to_string());
                for directive in directives {
                    let [first_arg, second_arg, ..] = directive.args.as_slice() else {
                        return Err(ConfigurationValidationError::from(format!(
                            "Invalid directive '{}': 'interpreter' subdirective requires at least two arguments",
                            stringify!(cgi)
                        )).with_span(entry_span(directive)));
                    };

                    let strings_only = directive
                        .args
                        .iter()
                        .all(|arg| matches!(arg, ServerConfigurationValue::String(_, _)));
                    if !strings_only {
                        if !matches!(first_arg, ServerConfigurationValue::String(_, _))
                        {
                            return Err(ConfigurationValidationError::from(format!(
                                "Invalid directive '{}': invalid type for '{}' subdirective at position {}",
                                stringify!(cgi),
                                stringify!(interpreter),
                                0
                            )).with_span(entry_span(directive)));
                        }
                        if !matches!(
                            second_arg,
                            ServerConfigurationValue::Boolean(false, _)
                        )
                        {
                            return Err(ConfigurationValidationError::from(format!(
                                "Invalid directive '{}': invalid type for '{}' subdirective at position {}",
                                stringify!(cgi),
                                stringify!(interpreter),
                                1
                            )).with_span(entry_span(directive)));
                        }
                    }
                }
            }

            ferric_core::validate_nested!(cgi, used(sub), environment, args(2) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _), ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)]);
            for entry in cgi.directives.get("output_timeout").into_iter().flatten() {
                sub.insert("output_timeout".to_string());
                let is_usable =
                    matches!(entry.args.as_slice(), [value] if parse_output_timeout(value).is_some());
                if !is_usable {
                    return Err(ConfigurationValidationError::from(
                        "Invalid `output_timeout` in the `cgi` block: expected a duration above zero and of at most 100 years, or `false`",
                    )
                    .with_span(entry_span(entry)));
                }
            }
            ferric_http::cgi::validate_request_buffer(cgi)?;
            sub.insert("request_buffer".to_string());
            ferric_http::cgi::validate_pass_authorization(cgi)?;
            sub.insert("pass_authorization".to_string());
            ferric_core::check_unused_subdirectives!(cgi, sub, &mut ctx.diagnostics, ctx.scope.clone());
        });

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::parse_output_timeout;
    use ferric_core::config::ServerConfigurationValue as Value;
    use std::time::Duration;

    // Requirement: a limit that cannot be applied is refused, and does not
    // turn the limit off.
    #[test]
    fn unusable_output_timeouts_are_refused() {
        let text = |value: &str| Value::String(value.to_string(), None);
        for (value, expected) in [
            (Value::Number(90, None), Some(Some(Duration::from_secs(90)))),
            (text("2h"), Some(Some(Duration::from_hours(2)))),
            (Value::Boolean(false, None), Some(None)),
            (Value::Boolean(true, None), None),
            (Value::Number(0, None), None),
            (Value::Number(-1, None), None),
            (Value::Number(i64::MAX, None), None),
            (text("0s"), None),
            (text("soon"), None),
        ] {
            assert_eq!(parse_output_timeout(&value), expected, "{value:?}");
        }
    }
}
