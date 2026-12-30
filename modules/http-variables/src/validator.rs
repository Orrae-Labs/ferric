use ferric_core::config::validator::{
    ConfigurationValidationError, ConfigurationValidator, entry_span, validate_flag,
};
use ferric_core::config::{ServerConfigurationBlock, ServerConfigurationValue};
use ferric_http::regexes::compile;
use ferric_http::variables::{check_custom_name, check_source};

use crate::config::{SetVarOption, UnknownSetVarOption, is_on};

#[derive(Default)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct VariablesValidator;

impl ConfigurationValidator for VariablesValidator {
    fn validate_block(
        &self,
        config: &ServerConfigurationBlock,
        ctx: &mut ferric_core::config::validator::ConfigurationValidatorContext,
    ) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
        if let Some(entries) = config.directives.get("set_var") {
            ctx.used_directives.insert("set_var".to_string());
            for entry in entries {
                Self::validate_set_var_entry(entry)?;
            }
        }

        if let Some(entries) = config.directives.get("log_field") {
            ctx.used_directives.insert("log_field".to_string());
            for entry in entries {
                Self::validate_log_field_entry(entry)?;
            }
        }

        Ok(())
    }
}

impl VariablesValidator {
    fn validate_set_var_entry(
        entry: &ferric_core::config::ServerConfigurationDirectiveEntry,
    ) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
        let [source, regex, variable] = entry.args.as_slice() else {
            return Err(ConfigurationValidationError::from(format!(
                "Invalid `set_var` — must have exactly three arguments (source, regex, variable), got {}",
                entry.args.len()
            ))
            .with_span(entry_span(entry)));
        };

        check_source(source).map_err(|error| {
            ConfigurationValidationError::from(format!("Invalid source of `set_var`: {error}"))
                .with_span(entry_span(entry))
        })?;
        let Some(pattern) = regex.as_str() else {
            return Err(ConfigurationValidationError::from(
                "Invalid `set_var`: the regex must be a string without variables. Write `r\"...\"` if `{{` belongs to it",
            )
            .with_span(entry_span(entry)));
        };
        let is_case_insensitive = is_on(entry, SetVarOption::CaseInsensitive);
        compile(pattern, is_case_insensitive).map_err(|error| {
            ConfigurationValidationError::from(format!(
                "Invalid `set_var`: failed to compile regular expression: {error}"
            ))
            .with_span(regex.span().cloned())
        })?;
        check_custom_name(variable).map_err(|error| {
            ConfigurationValidationError::from(format!("Invalid variable of `set_var`: {error}"))
                .with_span(entry_span(entry))
        })?;

        if let Some(children) = &entry.children {
            Self::validate_set_var_block(children)?;
        }

        Ok(())
    }

    fn validate_set_var_block(
        block: &ServerConfigurationBlock,
    ) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
        for (key, entries) in block.directives.iter() {
            let option =
                SetVarOption::try_from(key.as_str()).map_err(|UnknownSetVarOption| {
                    ConfigurationValidationError::from(format!(
                        "Invalid `set_var` — unknown sub-directive `{key}` inside set_var block (recognized: {})",
                        SetVarOption::ALL.map(SetVarOption::name).join(", ")
                    ))
                    .with_span(entries.first().and_then(entry_span))
                })?;
            for entry in entries {
                match option {
                    SetVarOption::Value => Self::validate_value_entry(entry)?,
                    SetVarOption::CaseInsensitive | SetVarOption::Negate => {
                        validate_flag(entry, option.name())?;
                    }
                }
            }
        }
        Ok(())
    }

    fn validate_value_entry(
        entry: &ferric_core::config::ServerConfigurationDirectiveEntry,
    ) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
        let [value] = entry.args.as_slice() else {
            return Err(ConfigurationValidationError::from(format!(
                "Invalid `value` inside set_var block — must have exactly one argument, got {}",
                entry.args.len()
            ))
            .with_span(entry_span(entry)));
        };

        if !matches!(
            value,
            ServerConfigurationValue::String(_, _)
                | ServerConfigurationValue::InterpolatedString(_, _)
        ) {
            return Err(ConfigurationValidationError::from(
                "Invalid `value` inside set_var block — the value must be a string",
            )
            .with_span(entry_span(entry)));
        }

        Ok(())
    }

    fn validate_log_field_entry(
        entry: &ferric_core::config::ServerConfigurationDirectiveEntry,
    ) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
        let [field_name, source] = entry.args.as_slice() else {
            return Err(ConfigurationValidationError::from(format!(
                "Invalid `log_field` — must have exactly two arguments (field name and source), got {}",
                entry.args.len()
            ))
            .with_span(entry_span(entry)));
        };

        if field_name.as_str().is_none() {
            return Err(ConfigurationValidationError::from(
                "Invalid `log_field` — the field name must be a string without variables",
            )
            .with_span(entry_span(entry)));
        }

        check_source(source).map_err(|error| {
            ConfigurationValidationError::from(format!("Invalid source of `log_field`: {error}"))
                .with_span(entry_span(entry))
        })
    }
}
