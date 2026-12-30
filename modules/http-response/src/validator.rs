use std::collections::HashSet;

use cidr::IpCidr;
use ferric_core::config::validator::{
    ConfigurationValidationError, ConfigurationValidator, ConfigurationValidatorDiagnostic,
    entry_span, first_entry_span, validate_flag,
};
use ferric_core::config::{
    ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationValue,
};

use crate::config::parse_link;

fn validate_ip_directive(
    config: &ServerConfigurationBlock,
    used_directives: &mut HashSet<String>,
    directive: &str,
) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
    if let Some(entries) = config.directives.get(directive) {
        for entry in entries {
            if entry.args.is_empty() {
                return Err(ConfigurationValidationError::from(format!(
                    "Invalid `{directive}` — directive requires at least one IP or CIDR argument"
                ))
                .with_span(entry_span(entry)));
            }
            for arg in &entry.args {
                let Some(s) = arg.as_str() else {
                    return Err(ConfigurationValidationError::from(format!(
                        "Invalid `{directive}` — values must be strings (IP or CIDR)"
                    ))
                    .with_span(entry_span(entry)));
                };
                if s.parse::<IpCidr>().is_err() {
                    return Err(ConfigurationValidationError::from(format!(
                        "Invalid `{directive}` — invalid IP or CIDR: {s}"
                    ))
                    .with_span(entry_span(entry)));
                }
            }
        }
        used_directives.insert(directive.to_string());
    }

    Ok(())
}

/// The directives that a `status` block can have.
const STATUS_OPTIONS: [&str; 5] = ["name", "url", "regex", "location", "body"];

/// Validates one `status` directive entry and its child block.
///
/// # Errors
///
/// Returns an error when the status code is missing, not an integer or outside 200-599, when the
/// status cannot have the `location` or `body` in the block, or when a child directive fails
/// [`validate_status_children`].
fn validate_status_entry(
    entry: &ServerConfigurationDirectiveEntry,
    diagnostics: &mut Vec<ConfigurationValidatorDiagnostic>,
    scope: Option<&String>,
) -> Result<(), ConfigurationValidationError> {
    let Some(first_arg) = entry.args.first() else {
        return Err(ConfigurationValidationError::from(
            "Invalid `status` — directive requires a status code as its first argument",
        )
        .with_span(entry_span(entry)));
    };

    let status_code = first_arg.as_number().ok_or_else(|| {
        ConfigurationValidationError::from("Invalid `status` — code must be an integer")
            .with_span(entry_span(entry))
    })?;

    if entry.args.len() > 1 {
        return Err(ConfigurationValidationError::from(
            "Invalid `status` - only the status code is allowed before the block",
        )
        .with_span(entry_span(entry)));
    }

    // A 1xx status comes before the response, and is not one (RFC 9110 section 15.2).
    if !(200..=599).contains(&status_code) {
        return Err(ConfigurationValidationError::from(format!(
            "Invalid `status` - must be the status code of a response (200-599), got {status_code}"
        ))
        .with_span(entry_span(entry)));
    }

    let Some(children) = &entry.children else {
        return Ok(());
    };
    validate_status_children(children)?;
    if children.has_directive("location") && !(300..=399).contains(&status_code) {
        return Err(ConfigurationValidationError::from(format!(
            "Invalid `location` - only a redirect (300-399) has a destination, and the status is {status_code}"
        ))
        .with_span(first_entry_span(children, "location")));
    }
    if children.has_directive("body") && matches!(status_code, 204 | 205 | 304) {
        return Err(ConfigurationValidationError::from(format!(
            "Invalid `body` - a response with the status {status_code} has no body"
        ))
        .with_span(first_entry_span(children, "body")));
    }
    let used: HashSet<String> = STATUS_OPTIONS.iter().map(ToString::to_string).collect();
    ferric_core::check_unused_subdirectives!(children, used, diagnostics, scope.cloned());
    Ok(())
}

/// Validates the directives inside a `status` block.
///
/// # Errors
///
/// Returns an error when `url`, `regex`, `location` or `body` has no string value (`regex` must
/// be a plain string, the others may be interpolated), when `name` is not a plain string, when a
/// directive has several values, when a `regex` value is not a valid regular expression, or when
/// a `location` cannot be a header value.
fn validate_status_children(
    children: &ServerConfigurationBlock,
) -> Result<(), ConfigurationValidationError> {
    for (child_name, child_entries) in children.directives.iter() {
        if STATUS_OPTIONS.contains(&child_name.as_str())
            && let Some(extra) = child_entries.iter().find(|entry| entry.args.len() > 1)
        {
            return Err(ConfigurationValidationError::from(format!(
                "Invalid `{child_name}` - only one value is allowed"
            ))
            .with_span(entry_span(extra)));
        }
        match child_name.as_str() {
            "url" | "regex" | "location" | "body" => {
                for child_entry in child_entries {
                    let Some(first_arg) = child_entry.args.first() else {
                        return Err(ConfigurationValidationError::from(format!(
                            "Invalid `{child_name}` — requires a string value"
                        ))
                        .with_span(entry_span(child_entry)));
                    };
                    if first_arg.as_str().is_none()
                        && (child_name.as_str() == "regex"
                            || !matches!(
                                first_arg,
                                ServerConfigurationValue::InterpolatedString(_, _),
                            ))
                    {
                        return Err(ConfigurationValidationError::from(format!(
                            "Invalid `{child_name}` — value must be a string"
                        ))
                        .with_span(entry_span(child_entry)));
                    }
                }
            }
            "name" => {
                // Rule names are reused as metric labels, so only plain strings are allowed
                // here: interpolated values could vary per request.
                for child_entry in child_entries {
                    if child_entry
                        .args
                        .first()
                        .and_then(ServerConfigurationValue::as_str)
                        .is_none()
                    {
                        return Err(ConfigurationValidationError::from(format!(
                            "Invalid `{child_name}` — value must be a plain string"
                        ))
                        .with_span(entry_span(child_entry)));
                    }
                }
            }
            _ => (),
        }
    }

    for entry in children.directives.get("location").into_iter().flatten() {
        let location = entry
            .args
            .first()
            .and_then(ServerConfigurationValue::as_str);
        if location.is_some_and(|location| http::HeaderValue::from_str(location).is_err()) {
            return Err(ConfigurationValidationError::from(
                "Invalid `location` - control characters such as line breaks are not allowed; escape them, for example `%0A`",
            )
            .with_span(entry_span(entry)));
        }
    }

    if let Some(regex_entries) = children.directives.get("regex") {
        for regex_entry in regex_entries {
            let Some(regex_str) = regex_entry
                .args
                .first()
                .and_then(ServerConfigurationValue::as_str)
            else {
                continue;
            };
            if regex::Regex::new(regex_str).is_err() {
                return Err(ConfigurationValidationError::from(format!(
                    "Invalid `regex` — invalid regular expression: {regex_str}"
                ))
                .with_span(entry_span(regex_entry)));
            }
        }
    }
    Ok(())
}

/// Validates one `early_hints` directive entry.
///
/// # Errors
///
/// Returns an error when `early_hints` has links and is off, or neither, and when a `link` has
/// no value or one that a header cannot hold.
fn validate_early_hints_entry(
    entry: &ServerConfigurationDirectiveEntry,
) -> Result<(), ConfigurationValidationError> {
    validate_flag(entry, "early_hints")?;
    let links = entry
        .children
        .as_ref()
        .and_then(|children| children.directives.get("link"));
    let problem = match (entry.get_flag(), links) {
        (true, None) => "it needs a block with at least one `link`",
        (false, Some(_)) => "`early_hints false` cannot have a `link`",
        (true, Some(_)) | (false, None) => {
            for link in links.into_iter().flatten() {
                if link.args.is_empty() || link.args.iter().any(|arg| parse_link(arg).is_none()) {
                    return Err(ConfigurationValidationError::from(
                        "Invalid `link` - values must be strings without variables and without control characters such as line breaks",
                    )
                    .with_span(entry_span(link)));
                }
            }
            return Ok(());
        }
    };
    Err(
        ConfigurationValidationError::from(format!("Invalid `early_hints` - {problem}"))
            .with_span(entry_span(entry)),
    )
}

/// Validator for http-response related directives.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct HttpResponseValidator;

impl ConfigurationValidator for HttpResponseValidator {
    fn validate_block(
        &self,
        config: &ServerConfigurationBlock,
        ctx: &mut ferric_core::config::validator::ConfigurationValidatorContext,
    ) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
        let used_directives = &mut ctx.used_directives;
        ferric_core::validate_directive!(config, used_directives, abort, optional args(1) => [ServerConfigurationValue::Boolean(_, _)], {});

        validate_ip_directive(config, used_directives, "block")?;
        validate_ip_directive(config, used_directives, "allow")?;

        if let Some(entries) = config.directives.get("status") {
            used_directives.insert("status".to_string());
            for entry in entries {
                validate_status_entry(entry, &mut ctx.diagnostics, ctx.scope.as_ref())?;
            }
        }

        if let Some(entries) = config.directives.get("early_hints") {
            used_directives.insert("early_hints".to_string());
            for entry in entries {
                validate_early_hints_entry(entry)?;
                if let Some(children) = &entry.children {
                    let used: HashSet<String> = std::iter::once("link".to_string()).collect();
                    ferric_core::check_unused_subdirectives!(
                        children,
                        used,
                        &mut ctx.diagnostics,
                        ctx.scope.clone()
                    );
                }
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn text(text: &str) -> ServerConfigurationValue {
        ServerConfigurationValue::String(text.to_string(), None)
    }

    fn block(
        name: &str,
        args: Vec<ServerConfigurationValue>,
        children: Option<ServerConfigurationBlock>,
    ) -> ServerConfigurationBlock {
        let entry = ServerConfigurationDirectiveEntry {
            args,
            children,
            span: None,
        };
        ServerConfigurationBlock {
            directives: Arc::new(std::iter::once((name.to_string(), vec![entry])).collect()),
            ..ServerConfigurationBlock::default()
        }
    }

    /// The number of warnings, or the error.
    fn validate(config: &ServerConfigurationBlock) -> Result<usize, String> {
        let mut ctx = ferric_core::config::validator::ConfigurationValidatorContext {
            used_directives: HashSet::new(),
            is_global: false,
            scoped_validators: std::rc::Rc::default(),
            diagnostics: Vec::new(),
            scope: None,
        };
        HttpResponseValidator
            .validate_block(config, &mut ctx)
            .map_err(|error| error.to_string())?;
        Ok(ctx.diagnostics.len())
    }

    // Requirement: a `status` rule that cannot do what it says is a configuration error, and an
    // unknown directive in it is reported.
    #[test]
    fn a_status_has_only_what_it_can_send() {
        for (code, child, values, expected) in [
            (301, "location", &["/new"][..], Some(0)),
            (301, "location", &["/%C5%BC"], Some(0)),
            (301, "location", &["/a\nb"], None),
            (301, "location", &["/a", "/b"], None),
            (410, "location", &["/new"], None),
            (410, "body", &["gone"], Some(0)),
            (410, "boby", &["gone"], Some(1)),
            (204, "body", &["text"], None),
            (304, "body", &["text"], None),
            (204, "url", &["/a"], Some(0)),
            (100, "url", &["/a"], None),
        ] {
            let children = block(
                child,
                values.iter().map(|value| text(value)).collect(),
                None,
            );
            let code_value = ServerConfigurationValue::Number(code, None);
            let config = block("status", vec![code_value], Some(children));
            let result = validate(&config);
            assert_eq!(result.clone().ok(), expected, "{code} {child}: {result:?}");
        }
    }

    // Requirement: links that Ferric would not send are a configuration error.
    #[test]
    fn early_hints_have_links_or_are_off() {
        let link = |value: &str| Some(block("link", vec![text(value)], None));
        let off = || vec![ServerConfigurationValue::Boolean(false, None)];
        for (args, children, is_valid) in [
            (vec![], link("</a.css>; rel=preload"), true),
            (vec![], link("</a.css>\r\nx: y"), false),
            (vec![], Some(block("link", vec![], None)), false),
            (vec![], None, false),
            (off(), None, true),
            (off(), link("</a.css>"), false),
        ] {
            let result = validate(&block("early_hints", args.clone(), children));
            assert_eq!(result.is_ok(), is_valid, "{args:?} {result:?}");
        }
    }
}
