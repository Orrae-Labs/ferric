use ferric_core::config::validator::{
    ConfigurationValidationError, ConfigurationValidator, entry_span, validate_flag,
};
use ferric_core::config::{
    ServerConfigurationBlock, ServerConfigurationInterpolatedStringPart, ServerConfigurationValue,
};
use ferric_http::regexes::{compile, unknown_group};
use ferric_http::variables::{check_custom_name, check_source};

use crate::config::{
    CASE_INSENSITIVE, MapBlockDirective, UnknownMapBlockDirective, is_case_insensitive,
};

/// Validator for `map` configuration.
#[derive(Default)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct MapValidator;

impl ConfigurationValidator for MapValidator {
    fn validate_block(
        &self,
        config: &ServerConfigurationBlock,
        ctx: &mut ferric_core::config::validator::ConfigurationValidatorContext,
    ) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
        if let Some(entries) = config.directives.get("map") {
            ctx.used_directives.insert("map".to_string());
            for entry in entries {
                Self::validate_map_entry(entry)?;
            }
        }

        Ok(())
    }
}

impl MapValidator {
    fn validate_map_entry(
        entry: &ferric_core::config::ServerConfigurationDirectiveEntry,
    ) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
        let [source, destination] = entry.args.as_slice() else {
            return Err(ConfigurationValidationError::from(format!(
                "Invalid `map` — must have exactly two arguments (source variable and destination variable), got {}",
                entry.args.len()
            ))
            .with_span(entry_span(entry)));
        };

        check_source(source).map_err(|error| {
            ConfigurationValidationError::from(format!("Invalid source of `map`: {error}"))
                .with_span(entry_span(entry))
        })?;
        check_custom_name(destination).map_err(|error| {
            ConfigurationValidationError::from(format!("Invalid destination of `map`: {error}"))
                .with_span(entry_span(entry))
        })?;

        let Some(children) = &entry.children else {
            return Err(ConfigurationValidationError::from(
                "Invalid `map` — a nested block with mapping entries is required",
            )
            .with_span(entry_span(entry)));
        };

        Self::validate_map_block(children)
    }

    fn validate_map_block(
        block: &ServerConfigurationBlock,
    ) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
        for (key, entries) in block.directives.iter() {
            let directive = MapBlockDirective::try_from(key.as_str()).map_err(
                |UnknownMapBlockDirective| {
                    ConfigurationValidationError::from(format!(
                        "Invalid `map` — unknown sub-directive `{key}` inside map block (recognized: {})",
                        MapBlockDirective::ALL.map(MapBlockDirective::name).join(", ")
                    ))
                    .with_span(entries.first().and_then(entry_span))
                },
            )?;
            let validate_entry = match directive {
                MapBlockDirective::Default => Self::validate_default_entry,
                MapBlockDirective::Exact => Self::validate_exact_entry,
                MapBlockDirective::Regex => Self::validate_regex_entry,
            };
            entries.iter().try_for_each(validate_entry)?;
        }
        Ok(())
    }

    fn validate_default_entry(
        entry: &ferric_core::config::ServerConfigurationDirectiveEntry,
    ) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
        let [default_value] = entry.args.as_slice() else {
            return Err(ConfigurationValidationError::from(format!(
                "Invalid `default` inside map block — must have exactly one argument (the default value), got {}",
                entry.args.len()
            ))
            .with_span(entry_span(entry)));
        };

        if !matches!(
            default_value,
            ServerConfigurationValue::String(_, _)
                | ServerConfigurationValue::InterpolatedString(_, _)
        ) {
            return Err(ConfigurationValidationError::from(
                "Invalid `default` inside map block — the value must be a string",
            )
            .with_span(entry_span(entry)));
        }

        Ok(())
    }

    fn validate_exact_entry(
        entry: &ferric_core::config::ServerConfigurationDirectiveEntry,
    ) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
        let [pattern, result] = entry.args.as_slice() else {
            return Err(ConfigurationValidationError::from(format!(
                "Invalid `exact` inside map block — must have exactly two arguments (pattern and result), got {}",
                entry.args.len()
            ))
            .with_span(entry_span(entry)));
        };

        if pattern.as_str().is_none() {
            return Err(ConfigurationValidationError::from(
                "Invalid `exact` inside map block — the pattern must be a string without variables",
            )
            .with_span(entry_span(entry)));
        }

        if !matches!(
            result,
            ServerConfigurationValue::String(_, _)
                | ServerConfigurationValue::InterpolatedString(_, _)
        ) {
            return Err(ConfigurationValidationError::from(
                "Invalid `exact` inside map block — the result must be a string",
            )
            .with_span(entry_span(entry)));
        }

        Ok(())
    }

    fn validate_regex_entry(
        entry: &ferric_core::config::ServerConfigurationDirectiveEntry,
    ) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
        let [pattern, result] = entry.args.as_slice() else {
            return Err(ConfigurationValidationError::from(format!(
                "Invalid `regex` inside map block — must have exactly two arguments (pattern and result), got {}",
                entry.args.len()
            ))
            .with_span(entry_span(entry)));
        };

        let Some(pattern_text) = pattern.as_str() else {
            return Err(ConfigurationValidationError::from(
                "Invalid `regex` inside map block — the pattern must be a string without variables. Write `r\"...\"` if `{{` belongs to it",
            )
            .with_span(entry_span(entry)));
        };

        if !matches!(
            result,
            ServerConfigurationValue::String(_, _)
                | ServerConfigurationValue::InterpolatedString(_, _)
        ) {
            return Err(ConfigurationValidationError::from(
                "Invalid `regex` inside map block — the result must be a string",
            )
            .with_span(entry_span(entry)));
        }

        if let Some(ref children) = entry.children {
            Self::validate_regex_block_options(children)?;
        }

        let regex = compile(pattern_text, is_case_insensitive(entry)).map_err(|error| {
            ConfigurationValidationError::from(format!(
                "Invalid `regex` inside map block: failed to compile regular expression: {error}"
            ))
            .with_span(pattern.span().cloned())
        })?;
        let texts: Vec<&str> = match result {
            ServerConfigurationValue::InterpolatedString(parts, _) => parts
                .iter()
                .filter_map(|part| match part {
                    ServerConfigurationInterpolatedStringPart::String(text) => Some(text.as_str()),
                    ServerConfigurationInterpolatedStringPart::Variable(_) => None,
                })
                .collect(),
            ServerConfigurationValue::String(text, _) => vec![text.as_str()],
            // Refused above.
            ServerConfigurationValue::Number(..)
            | ServerConfigurationValue::Float(..)
            | ServerConfigurationValue::Boolean(..) => Vec::new(),
        };
        if let Some(group) = texts
            .into_iter()
            .find_map(|text| unknown_group(&regex, text))
        {
            return Err(ConfigurationValidationError::from(format!(
                "Invalid `regex` inside map block: the pattern has no group `{group}`. Write `${{1}}` if text follows the number of a group, and `$$` for the character itself"
            ))
            .with_span(entry_span(entry)));
        }

        Ok(())
    }

    fn validate_regex_block_options(
        children: &ServerConfigurationBlock,
    ) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
        for (key, nested_entries) in children.directives.iter() {
            if key != CASE_INSENSITIVE {
                return Err(ConfigurationValidationError::from(format!(
                    "Invalid `regex` inside map block — unknown option `{key}` (recognized options: {CASE_INSENSITIVE})"
                ))
                .with_span(nested_entries.first().and_then(entry_span)));
            }
            for nested_entry in nested_entries {
                validate_flag(nested_entry, key)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use ferric_core::config::ServerConfigurationDirectiveEntry;

    use super::*;

    // Requirement (map.md): a reference to a group that the pattern does not have is an error.
    #[test]
    fn a_result_refers_to_groups_of_its_pattern() {
        let text = |text: &str| ServerConfigurationInterpolatedStringPart::String(text.to_owned());
        let variable = ServerConfigurationInterpolatedStringPart::Variable("a".to_owned());
        for (result, is_valid) in [
            (vec![text("$0$1${name}$$3 $")], true),
            (vec![text("$1"), variable.clone(), text("a")], true),
            (vec![text("$3")], false),
            (vec![text("$1a")], false),
            (vec![text("a"), variable, text("$other")], false),
        ] {
            let entry = ServerConfigurationDirectiveEntry {
                args: vec![
                    ServerConfigurationValue::String("(a)(?P<name>b)".to_owned(), None),
                    ServerConfigurationValue::InterpolatedString(result.clone(), None),
                ],
                ..ServerConfigurationDirectiveEntry::default()
            };
            assert_eq!(
                MapValidator::validate_regex_entry(&entry).is_ok(),
                is_valid,
                "{result:?}"
            );
        }
    }
}
