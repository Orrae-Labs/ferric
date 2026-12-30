use std::collections::HashMap;
use std::str::FromStr;

use ferric_core::config::validator::{
    ConfigurationValidationError, ConfigurationValidator, entry_span, first_entry_span,
    validate_flag, validate_single_entry_or_off,
};
use ferric_core::config::{
    ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationValue,
};
use http::header::HeaderName;
use http::{HeaderValue, Method};

use crate::config::{HeaderOperation, split_header_target};

/// Configuration validator for the HTTP headers module.
pub struct HttpHeadersConfigurationValidator;

impl ConfigurationValidator for HttpHeadersConfigurationValidator {
    fn validate_block(
        &self,
        config: &ServerConfigurationBlock,
        ctx: &mut ferric_core::config::validator::ConfigurationValidatorContext,
    ) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
        let used_directives = &mut ctx.used_directives;
        if let Some(entries) = config.directives.get("header") {
            used_directives.insert("header".to_string());
            for e in entries {
                let Some(first_arg) = e.args.first() else {
                    return Err(ConfigurationValidationError::from(
                        "Invalid `header` — requires at least one argument",
                    )
                    .with_span(entry_span(e)));
                };
                let first = first_arg.as_str().ok_or_else(|| {
                    ConfigurationValidationError::from("Invalid `header` — name must be a string")
                        .with_span(entry_span(e))
                })?;
                let (operation, name) = split_header_target(first);
                let needs_value = match operation {
                    HeaderOperation::Append | HeaderOperation::Replace => true,
                    HeaderOperation::Remove => false,
                };
                HeaderName::from_str(name).map_err(|err| {
                    ConfigurationValidationError::from(format!(
                        "Invalid `header` — invalid header name '{name}': {err}"
                    ))
                    .with_span(entry_span(e))
                })?;
                let most_args = if needs_value { 2 } else { 1 };
                if e.args.len() > most_args {
                    return Err(ConfigurationValidationError::from(format!(
                        "Invalid `header`: `{first}` takes {}, got {}",
                        if needs_value { "one value" } else { "no value" },
                        e.args.len() - 1
                    ))
                    .with_span(entry_span(e)));
                }
                if needs_value
                    && e.args
                        .get(1)
                        .and_then(|v| v.as_string_with_interpolations(&HashMap::new()))
                        .is_none()
                {
                    return Err(ConfigurationValidationError::from(
                        "Invalid `header` — requires a value for add/replace operations",
                    )
                    .with_span(entry_span(e)));
                }
                for value in e.args.iter().skip(1).filter_map(|value| value.as_str()) {
                    HeaderValue::from_str(value).map_err(|error| {
                        ConfigurationValidationError::from(format!(
                            "Invalid `header`: the value of `{name}` cannot be in a header: {error}"
                        ))
                        .with_span(entry_span(e))
                    })?;
                }
            }
        }

        if let Some(entries) = config.directives.get("cors") {
            used_directives.insert("cors".to_string());
            validate_single_entry_or_off(config, "cors")?;
            for e in entries {
                validate_flag(e, "cors")?;
                if let Some(block) = &e.children {
                    validate_cors_block(block, ctx)?;
                }
            }
        }

        Ok(())
    }
}

fn validate_cors_block(
    block: &ServerConfigurationBlock,
    ctx: &mut ferric_core::config::validator::ConfigurationValidatorContext,
) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
    let mut sub = std::collections::HashSet::new();
    ferric_core::validate_nested!(block, used(sub), origins, args(*) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)]);
    ferric_core::validate_nested!(block, used(sub), methods, args(*) => [ServerConfigurationValue::String(_, _)]);
    ferric_core::validate_nested!(block, used(sub), headers, args(*) => [ServerConfigurationValue::String(_, _)]);
    ferric_core::validate_nested!(block, used(sub), credentials, optional args(1) => [ServerConfigurationValue::Boolean(_, _)] | args(0) => [ServerConfigurationValue::Boolean(_, _)]);
    ferric_core::validate_nested!(block, used(sub), max_age, optional args(1) => [ServerConfigurationValue::Number(_, _) | ServerConfigurationValue::Float(_, _) | ServerConfigurationValue::String(_, _)]);
    for entry in block.directives.get("max_age").into_iter().flatten() {
        if entry
            .args
            .first()
            .is_some_and(|value| value.as_duration().is_none())
        {
            return Err(ConfigurationValidationError::from(
                "Invalid `max_age` in `cors` - must be a duration of 0 seconds or more",
            )
            .with_span(entry_span(entry)));
        }
    }
    ferric_core::validate_nested!(block, used(sub), expose_headers, args(*) => [ServerConfigurationValue::String(_, _)]);

    if block_flag(block, "credentials") == Some(true) && origins_allow_all(block) {
        ctx.add_best_practice_violation(
            "`cors.credentials` is enabled while `origins \"*\"` allows every origin; use explicit trusted origins when credentials are allowed",
            first_entry_span(block, "credentials").or_else(|| first_entry_span(block, "origins")),
        );
    }

    check_values(
        block,
        "origins",
        "an origin, such as `https://example.com`",
        is_origin,
    )?;
    check_values(block, "methods", "a method", |method| {
        Method::from_bytes(method.as_bytes()).is_ok()
    })?;
    for directive in ["headers", "expose_headers"] {
        check_values(block, directive, "a header name", |name| {
            HeaderName::from_str(name).is_ok()
        })?;
    }

    ferric_core::check_unused_subdirectives!(block, sub, &mut ctx.diagnostics, ctx.scope.clone());
    Ok(())
}

/// Checks each value of the directive that has no variables.
fn check_values(
    block: &ServerConfigurationBlock,
    directive: &str,
    expected: &str,
    is_valid: fn(&str) -> bool,
) -> Result<(), ConfigurationValidationError> {
    for entry in block.directives.get(directive).into_iter().flatten() {
        let mut values = entry
            .args
            .iter()
            .filter_map(ServerConfigurationValue::as_str);
        if let Some(value) = values.find(|value| !is_valid(value)) {
            return Err(ConfigurationValidationError::from(format!(
                "Invalid `{directive}` in `cors`: `{}` is not {expected}",
                value.escape_debug()
            ))
            .with_span(entry_span(entry)));
        }
    }
    Ok(())
}

/// Whether a request can have this `Origin`, which is a scheme, a host and maybe a port in
/// lowercase (RFC 6454 section 6.2), or `null`. `*` stands for every origin.
fn is_origin(text: &str) -> bool {
    let is_scheme_and_host = text.split_once("://").is_some_and(|(scheme, authority)| {
        !scheme.is_empty()
            && !authority.is_empty()
            && !authority.contains(['/', '?', '#', '@', ',', '*'])
    });
    let has_valid_characters = text
        .bytes()
        .all(|byte| byte.is_ascii_graphic() && !byte.is_ascii_uppercase());
    matches!(text, "*" | "null") || (is_scheme_and_host && has_valid_characters)
}

fn origins_allow_all(block: &ServerConfigurationBlock) -> bool {
    block.directives.get("origins").is_some_and(|entries| {
        entries.iter().any(|entry| {
            entry
                .args
                .iter()
                .any(|value| value.as_str().is_some_and(|origin| origin == "*"))
        })
    })
}

fn block_flag(block: &ServerConfigurationBlock, directive: &str) -> Option<bool> {
    block
        .directives
        .get(directive)
        .and_then(|entries| entries.last())
        .map(ServerConfigurationDirectiveEntry::get_flag)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Requirement: a value that the directive cannot have is not ignored.
    #[test]
    fn cors_takes_only_a_boolean() {
        let validate = |args| {
            let entry = ServerConfigurationDirectiveEntry {
                args,
                ..ServerConfigurationDirectiveEntry::default()
            };
            let block = ServerConfigurationBlock {
                directives: std::sync::Arc::new(
                    std::iter::once(("cors".to_string(), vec![entry])).collect(),
                ),
                ..ServerConfigurationBlock::default()
            };
            let mut ctx = ferric_core::config::validator::ConfigurationValidatorContext {
                used_directives: std::collections::HashSet::new(),
                is_global: false,
                scoped_validators: std::rc::Rc::default(),
                diagnostics: Vec::new(),
                scope: None,
            };
            HttpHeadersConfigurationValidator.validate_block(&block, &mut ctx)
        };
        assert!(validate(vec![]).is_ok());
        assert!(validate(vec![ServerConfigurationValue::Boolean(false, None)]).is_ok());
        let text = ServerConfigurationValue::String("false".to_string(), None);
        let error = validate(vec![text]).unwrap_err().to_string();
        assert!(error.contains("`cors`"), "{error}");
    }

    #[test]
    fn max_age_must_be_a_duration() {
        let validate = |value: ServerConfigurationValue| {
            let entry = ServerConfigurationDirectiveEntry {
                args: vec![value],
                children: None,
                span: None,
            };
            let block = ServerConfigurationBlock {
                directives: std::sync::Arc::new(
                    std::iter::once(("max_age".to_string(), vec![entry])).collect(),
                ),
                matchers: HashMap::default(),
                span: None,
            };
            let mut ctx = ferric_core::config::validator::ConfigurationValidatorContext {
                used_directives: std::collections::HashSet::new(),
                is_global: false,
                scoped_validators: std::rc::Rc::default(),
                diagnostics: Vec::new(),
                scope: None,
            };
            validate_cors_block(&block, &mut ctx).map_err(|error| error.to_string())
        };
        for value in [
            ServerConfigurationValue::Number(0, None),
            ServerConfigurationValue::Float(1.5, None),
            ServerConfigurationValue::String("1h".to_string(), None),
        ] {
            assert_eq!(validate(value), Ok(()));
        }
        for value in [
            ServerConfigurationValue::Number(-1, None),
            ServerConfigurationValue::Float(-1.5, None),
            ServerConfigurationValue::String("soon".to_string(), None),
        ] {
            let error = validate(value).unwrap_err();
            assert!(error.contains("`max_age`"), "{error}");
        }
    }

    fn validate(
        name: &str,
        entry: ServerConfigurationDirectiveEntry,
        is_in_cors: bool,
    ) -> Result<(), String> {
        let block = |name: &str, entry| ServerConfigurationBlock {
            directives: std::sync::Arc::new(
                std::iter::once((name.to_string(), vec![entry])).collect(),
            ),
            ..ServerConfigurationBlock::default()
        };
        let config = if is_in_cors {
            let cors = ServerConfigurationDirectiveEntry {
                children: Some(block(name, entry)),
                ..ServerConfigurationDirectiveEntry::default()
            };
            block("cors", cors)
        } else {
            block(name, entry)
        };
        let mut ctx = ferric_core::config::validator::ConfigurationValidatorContext {
            used_directives: std::collections::HashSet::new(),
            is_global: false,
            scoped_validators: std::rc::Rc::default(),
            diagnostics: Vec::new(),
            scope: None,
        };
        HttpHeadersConfigurationValidator
            .validate_block(&config, &mut ctx)
            .map_err(|error| error.to_string())
    }

    fn entry(args: &[&str]) -> ServerConfigurationDirectiveEntry {
        ServerConfigurationDirectiveEntry {
            args: args
                .iter()
                .map(|arg| ServerConfigurationValue::String((*arg).to_string(), None))
                .collect(),
            ..ServerConfigurationDirectiveEntry::default()
        }
    }

    // Requirement: a value that would be ignored, or that would remove a CORS header from
    // each response, is a configuration error.
    #[test]
    fn cors_values_must_fit_their_header() {
        for (directive, valid, invalid) in [
            (
                "origins",
                &[
                    "*",
                    "null",
                    "https://a.example",
                    "http://[::1]:8080",
                    "app+x://a",
                ][..],
                &[
                    "",
                    "a.example",
                    "https://a.example/",
                    "https://A.example",
                    "https://a\n",
                ][..],
            ),
            (
                "methods",
                &["GET", "PROPFIND", "*"],
                &["", "GET POST", "GET,"],
            ),
            ("headers", &["X-A", "*"], &["", "X A", "X-A:"]),
            ("expose_headers", &["X-A", "*"], &["", "X A", "X\nA"]),
        ] {
            for value in valid {
                assert_eq!(
                    validate(directive, entry(&[value]), true),
                    Ok(()),
                    "{value}"
                );
            }
            for value in invalid {
                let error = validate(directive, entry(&[value]), true).unwrap_err();
                assert!(error.contains(&format!("Invalid `{directive}`")), "{error}");
            }
        }
    }

    // Requirement: `header` takes the arguments of its operation, and no others.
    #[test]
    fn header_arguments_must_fit_the_operation() {
        for args in [&["-X-A"][..], &["X-A", "one"], &["+X-A", "one"]] {
            assert_eq!(validate("header", entry(args), false), Ok(()), "{args:?}");
        }
        for args in [
            &["-X-A", "one"][..],
            &["X-A"],
            &["X-A", "one", "two"],
            &["+X-A", "one", "two"],
            &["X-A", "a\nb"],
        ] {
            assert!(validate("header", entry(args), false).is_err(), "{args:?}");
        }
    }
}
