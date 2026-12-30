use ferric_core::config::ServerConfigurationValue;
use ferric_core::config::validator::{
    ConfigurationValidationError, entry_span, validate_single_entry_or_off,
};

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
            ferric_http::cgi::validate_extensions(cgi)?;
            sub.insert("extension".to_string());

            for entry in cgi.directives.get("interpreter").into_iter().flatten() {
                sub.insert("interpreter".to_string());
                if !is_interpreter(&entry.args) {
                    return Err(ConfigurationValidationError::from(
                        "Invalid `interpreter` in the `cgi` block: expected an extension with a dot at the start, such as \".php\", and a command or `false`",
                    )
                    .with_span(entry_span(entry)));
                }
            }

            ferric_http::cgi::validate_environment(cgi)?;
            sub.insert("environment".to_string());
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
        validate_single_entry_or_off(config, "cgi")
    }
}

/// Whether these are the arguments of an `interpreter` that a file can use.
fn is_interpreter(args: &[ServerConfigurationValue]) -> bool {
    let [ServerConfigurationValue::String(extension, _), command @ ..] = args else {
        return false;
    };
    let is_command = match command {
        [] => false,
        [ServerConfigurationValue::Boolean(false, _)] => true,
        command => command
            .iter()
            .all(|value| matches!(value, ServerConfigurationValue::String(..))),
    };
    is_command && ferric_http::cgi::is_extension(extension)
}

#[cfg(test)]
mod tests {
    use super::{is_interpreter, parse_output_timeout};
    use ferric_core::config::ServerConfigurationValue as Value;
    use std::time::Duration;

    // Requirement: an interpreter without a command or for no possible extension is refused.
    #[test]
    fn unusable_interpreters_are_refused() {
        let text = |value: &str| Value::String(value.to_string(), None);
        let flag = |value| Value::Boolean(value, None);
        for (args, expected) in [
            (vec![text(".PHP"), text("php-cgi")], true),
            (vec![text(".php"), text("php-cgi"), text("-c")], true),
            (vec![text(".php"), flag(false)], true),
            (vec![text(".php"), flag(true)], false),
            (vec![text(".php"), flag(false), text("php-cgi")], false),
            (vec![text("php"), text("php-cgi")], false),
            (vec![text(".php")], false),
            (vec![], false),
        ] {
            assert_eq!(is_interpreter(&args), expected, "{args:?}");
        }
    }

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
