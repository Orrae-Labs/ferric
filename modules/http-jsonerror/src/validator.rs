use ferric_core::config::validator::{
    ConfigurationValidationError, ConfigurationValidator, entry_span,
};
use ferric_core::config::{ServerConfigurationBlock, ServerConfigurationValue};

use crate::config::JsonErrorFormat;

/// Validator for the `json_errors` directive.
#[derive(Default)]
pub struct JsonErrorConfigurationValidator;

impl ConfigurationValidator for JsonErrorConfigurationValidator {
    fn validate_block(
        &self,
        config: &ServerConfigurationBlock,
        ctx: &mut ferric_core::config::validator::ConfigurationValidatorContext,
    ) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
        let used_directives = &mut ctx.used_directives;

        ferric_core::validate_directive!(config, used_directives, json_errors, optional args(1) => [ServerConfigurationValue::Boolean(_, _)] | args(0) => [ServerConfigurationValue::Boolean(_, _)], {
            let mut sub = std::collections::HashSet::new();
            ferric_core::validate_nested!(json_errors, used(sub), format, args(1) => [ServerConfigurationValue::String(_, _)]);
            for entry in json_errors.directives.get("format").into_iter().flatten() {
                if let Some(format) = entry.args.first().and_then(|value| value.as_str()) {
                    format.parse::<JsonErrorFormat>().map_err(|error| {
                        ConfigurationValidationError::from(format!(
                            "Invalid `format` in `json_errors`: {error}, not `{format}`"
                        ))
                        .with_span(entry_span(entry))
                    })?;
                }
            }
            ferric_core::validate_nested!(json_errors, used(sub), type_uri, args(1) => [ServerConfigurationValue::String(_, _)]);
            ferric_core::validate_nested!(json_errors, used(sub), trace_id, args(1) => [ServerConfigurationValue::Boolean(_, _)] | args(0) => [ServerConfigurationValue::Boolean(_, _)]);
            ferric_core::check_unused_subdirectives!(json_errors, sub, &mut ctx.diagnostics, ctx.scope.clone());
        });

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferric_core::config::ServerConfigurationDirectiveEntry;

    // Requirement (json-error.md): the format is `problem` or `simple`.
    #[test]
    fn unknown_formats_are_refused() {
        let block = |name: &str, args, children| ServerConfigurationBlock {
            directives: std::sync::Arc::new(
                std::iter::once((
                    name.to_string(),
                    vec![ServerConfigurationDirectiveEntry {
                        args,
                        children,
                        span: None,
                    }],
                ))
                .collect(),
            ),
            ..ServerConfigurationBlock::default()
        };
        for (format, is_valid) in [
            ("problem", true),
            ("simple", true),
            ("simpel", false),
            ("Simple", false),
        ] {
            let format = ServerConfigurationValue::String(format.to_string(), None);
            let options = block("format", vec![format.clone()], None);
            let config = block("json_errors", vec![], Some(options));
            let mut ctx = ferric_core::config::validator::ConfigurationValidatorContext {
                used_directives: std::collections::HashSet::new(),
                is_global: false,
                scoped_validators: std::rc::Rc::default(),
                diagnostics: Vec::new(),
                scope: None,
            };
            let result = JsonErrorConfigurationValidator.validate_block(&config, &mut ctx);
            assert_eq!(result.is_ok(), is_valid, "{format:?}");
        }
    }
}
