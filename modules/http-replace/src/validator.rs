use ferric_core::config::validator::{
    ConfigurationValidationError, ConfigurationValidator, entry_span, validate_flag,
};
use ferric_core::config::{ServerConfigurationBlock, ServerConfigurationValue};

use crate::config::ANY_FILTER_TYPE;

#[derive(Default)]
pub struct ReplaceConfigurationValidator;

impl ConfigurationValidator for ReplaceConfigurationValidator {
    fn validate_block(
        &self,
        config: &ServerConfigurationBlock,
        ctx: &mut ferric_core::config::validator::ConfigurationValidatorContext,
    ) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
        let used_directives = &mut ctx.used_directives;
        // Validate `replace` directives manually (complex structure with children)
        if let Some(entries) = config.directives.get("replace") {
            for entry in entries {
                let [searched, replacement] = entry.args.as_slice() else {
                    return Err(ConfigurationValidationError::from(
                        "The `replace` directive must have exactly two arguments: the searched string and the replacement string",
                    )
                    .with_span(entry_span(entry)));
                };

                if !matches!(searched, ServerConfigurationValue::String(_, _)) {
                    Err(ConfigurationValidationError::from(
                        "The searched string in `replace` must be a string",
                    )
                    .with_span(entry_span(entry)))?;
                }

                if searched.as_str().is_some_and(str::is_empty) {
                    return Err(ConfigurationValidationError::from(
                        "The searched string in `replace` cannot be empty",
                    )
                    .with_span(entry_span(entry)));
                }

                if !matches!(replacement, ServerConfigurationValue::String(_, _)) {
                    Err(ConfigurationValidationError::from(
                        "The replacement string in `replace` must be a string",
                    )
                    .with_span(entry_span(entry)))?;
                }

                if let Some(children) = &entry.children {
                    let mut used_subdirectives = std::collections::HashSet::new();
                    if let Some(once_entries) = children.directives.get("once") {
                        used_subdirectives.insert("once".to_string());
                        for once_entry in once_entries {
                            validate_flag(once_entry, "once")?;
                        }
                    }
                    ferric_core::check_unused_subdirectives!(
                        children,
                        used_subdirectives,
                        &mut ctx.diagnostics,
                        ctx.scope.clone()
                    );
                }
            }
            used_directives.insert("replace".to_string());
        }

        if let Some(entries) = config.directives.get("replace_last_modified") {
            for entry in entries {
                validate_flag(entry, "replace_last_modified")?;
            }
            used_directives.insert("replace_last_modified".to_string());
        }

        if let Some(entries) = config.directives.get("replace_filter_types") {
            for entry in entries {
                if entry.args.is_empty() {
                    Err(ConfigurationValidationError::from(
                        "The `replace_filter_types` directive must have at least one MIME type argument",
                    )
                    .with_span(entry_span(entry)))?;
                }
                for arg in &entry.args {
                    let Some(mime_type) = arg.as_str() else {
                        return Err(ConfigurationValidationError::from(
                            "Each MIME type in `replace_filter_types` must be a string",
                        )
                        .with_span(entry_span(entry)));
                    };
                    if mime_type != ANY_FILTER_TYPE && !is_mime_type(mime_type) {
                        return Err(ConfigurationValidationError::from(format!(
                            "Invalid `replace_filter_types`: `{}` is neither a MIME type, such as `text/html`, nor `*`",
                            mime_type.escape_debug()
                        ))
                        .with_span(entry_span(entry)));
                    }
                }
            }
            used_directives.insert("replace_filter_types".to_string());
        }

        Ok(())
    }
}

/// Whether the text is a type and a subtype without parameters (RFC 9110 section 8.3.1).
fn is_mime_type(text: &str) -> bool {
    let is_name = |name: &str| {
        !name.is_empty()
            && name.bytes().all(|byte| {
                byte.is_ascii_alphanumeric()
                    || matches!(
                        byte,
                        b'!' | b'#' | b'$' | b'&' | b'-' | b'^' | b'_' | b'.' | b'+'
                    )
            })
    };
    text.split_once('/')
        .is_some_and(|(kind, subtype)| is_name(kind) && is_name(subtype))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferric_core::config::ServerConfigurationDirectiveEntry;

    fn block(
        name: &str,
        args: &[ServerConfigurationValue],
        children: Option<ServerConfigurationBlock>,
    ) -> ServerConfigurationBlock {
        let entry = ServerConfigurationDirectiveEntry {
            args: args.to_vec(),
            children,
            span: None,
        };
        ServerConfigurationBlock {
            directives: std::sync::Arc::new(
                std::iter::once((name.to_string(), vec![entry])).collect(),
            ),
            ..ServerConfigurationBlock::default()
        }
    }

    fn validate(config: &ServerConfigurationBlock) -> Result<(), String> {
        let mut ctx = ferric_core::config::validator::ConfigurationValidatorContext {
            used_directives: std::collections::HashSet::new(),
            is_global: false,
            scoped_validators: std::rc::Rc::default(),
            diagnostics: Vec::new(),
            scope: None,
        };
        ReplaceConfigurationValidator
            .validate_block(config, &mut ctx)
            .map_err(|error| error.to_string())
    }

    fn text(text: &str) -> ServerConfigurationValue {
        ServerConfigurationValue::String(text.to_string(), None)
    }

    // Requirement: an argument that would be ignored, or that can never match, is a
    // configuration error.
    #[test]
    fn arguments_without_effect_are_refused() {
        for (name, args, is_valid) in [
            ("replace", &["a", "b"][..], true),
            ("replace", &["a", ""], true),
            ("replace", &["a"], false),
            ("replace", &["a", "b", "c"], false),
            ("replace", &["", "b"], false),
            ("replace_filter_types", &["text/html", "*"], true),
            ("replace_filter_types", &["image/svg+xml"], true),
            ("replace_filter_types", &["html"], false),
            ("replace_filter_types", &["text/*"], false),
            ("replace_filter_types", &["text/html;charset=utf-8"], false),
        ] {
            let args: Vec<_> = args.iter().map(|arg| text(arg)).collect();
            let result = validate(&block(name, &args, None));
            assert_eq!(result.is_ok(), is_valid, "{name} {args:?}");
        }
    }

    #[test]
    fn switches_take_at_most_one_boolean() {
        let yes = ServerConfigurationValue::Boolean(true, None);
        for (args, is_valid) in [
            (vec![], true),
            (vec![yes.clone()], true),
            (vec![yes.clone(), yes], false),
            (vec![text("true")], false),
        ] {
            let last_modified = block("replace_last_modified", &args, None);
            assert_eq!(validate(&last_modified).is_ok(), is_valid, "{args:?}");
            let options = Some(block("once", &args, None));
            let replace = block("replace", &[text("a"), text("b")], options);
            assert_eq!(validate(&replace).is_ok(), is_valid, "{args:?}");
        }
    }
}
