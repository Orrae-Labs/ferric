//! Configuration validator for the HTTP static file module

use std::collections::HashMap;

use ferric_core::config::validator::{ConfigurationValidationError, entry_span};
use ferric_core::config::{
    ServerConfigurationBlock, ServerConfigurationDirectiveEntry,
    ServerConfigurationInterpolatedStringPart, ServerConfigurationSpan, ServerConfigurationValue,
};
use ferric_core::validate_directive;
use ferric_http::variables::is_variable_name;

pub struct HttpStaticConfigurationValidator;

impl ferric_core::config::validator::ConfigurationValidator for HttpStaticConfigurationValidator {
    fn validate_block(
        &self,
        config: &ferric_core::config::ServerConfigurationBlock,
        ctx: &mut ferric_core::config::validator::ConfigurationValidatorContext,
    ) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
        {
            let used_directives = &mut ctx.used_directives;
            validate_directive!(config, used_directives, compressed, optional
                args(1) => [ServerConfigurationValue::Boolean(_, _)], {});

            validate_directive!(config, used_directives, precompressed, optional
                args(1) => [ServerConfigurationValue::Boolean(_, _)], {});

            validate_directive!(config, used_directives, precompressed_dictionaries, optional
                args(1) => [ServerConfigurationValue::Boolean(_, _)], {});

            validate_directive!(config, used_directives, etag, optional
                args(1) => [ServerConfigurationValue::Boolean(_, _)], {});

            validate_directive!(config, used_directives, directory_listing, optional
                args(1) => [ServerConfigurationValue::Boolean(_, _)], {});

            validate_directive!(config, used_directives, file_cache_control, optional
                args(1) => [
                    ServerConfigurationValue::String(_, _)
                        | ServerConfigurationValue::InterpolatedString(_, _)
                        | ServerConfigurationValue::Boolean(false, _)
                ], {});

            validate_directive!(config, used_directives, mime_type, optional
                args(2) => [
                    ServerConfigurationValue::String(_, _),
                    ServerConfigurationValue::String(_, _)
                ], {});

            validate_directive!(config, used_directives, error_page, optional args(*) => [
                ServerConfigurationValue::Number(_, _) | ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)
            ], {});

            validate_directive!(config, used_directives, error_page_placeholders, optional
                args(1) => [ServerConfigurationValue::Boolean(_, _)], {});
        }

        for entry in config
            .directives
            .get("file_cache_control")
            .into_iter()
            .flatten()
        {
            // The variables of the request are not known yet and stay as text.
            if let Some(cache_control) = entry
                .args
                .first()
                .and_then(|value| value.as_string_with_interpolations(&HashMap::new()))
            {
                check_header_value(
                    "`file_cache_control`",
                    &cache_control,
                    entry_span(entry),
                    "Cache-Control",
                )?;
            }
        }

        for entry in config.directives.get("error_page").into_iter().flatten() {
            check_error_page(entry)?;
        }

        // A `mime_type` value is sent as a `Content-Type` response header and is
        // written verbatim into `multipart/byteranges` part headers, so a value
        // that cannot be serialized as a header would otherwise break every
        // response for the matching extension.
        if let Some(entries) = config.directives.get("mime_type") {
            for entry in entries {
                if let Some(ServerConfigurationValue::String(mime_type, span)) = entry.args.get(1) {
                    check_header_value("`mime_type`", mime_type, span.clone(), "Content-Type")?;
                }
            }
        }

        if last_flag(config, "directory_listing") == Some(true) {
            ctx.add_best_practice_violation(
                "`directory_listing` exposes generated indexes for directories without index files; enable it only for intentionally public file listings",
                last_entry_span(config, "directory_listing"),
            );
        }

        Ok(())
    }
}

/// Checks that an `error_page` has status codes and then a path, so that it can
/// answer an error. `status` can send every code from 100 to 599.
///
/// # Errors
///
/// Returns what is missing or wrong.
fn check_error_page(
    entry: &ServerConfigurationDirectiveEntry,
) -> Result<(), ConfigurationValidationError> {
    let error = |message: &'static str| {
        Err(ConfigurationValidationError::from(message).with_span(entry_span(entry)))
    };
    let Some((path, codes)) = entry
        .args
        .split_last()
        .filter(|(_, codes)| !codes.is_empty())
    else {
        return error("`error_page` needs one or more status codes and then the path of a file");
    };
    if path.as_number().is_some() {
        return error("the last argument of `error_page` must be the path of a file");
    }
    if let ServerConfigurationValue::InterpolatedString(parts, _) = path
        && let Some(name) = parts.iter().find_map(|part| match part {
            ServerConfigurationInterpolatedStringPart::Variable(name) => {
                is_variable_name(name).then_some(name)
            }
            ServerConfigurationInterpolatedStringPart::String(_) => None,
        })
    {
        return Err(ConfigurationValidationError::from(format!(
            "the path of `error_page` can't use `{{{{{name}}}}}`, because it has no value while Ferric answers an error. Use a variable of `map`, `set_var` or the environment"
        ))
        .with_span(entry_span(entry)));
    }
    let is_status = |code: &ServerConfigurationValue| {
        code.as_number()
            .is_some_and(|code| (100..=599).contains(&code))
    };
    if !codes.iter().all(is_status) {
        return error(
            "the arguments of `error_page` before the path must be status codes from 100 to 599",
        );
    }
    Ok(())
}

/// Report a directive value that cannot be sent as the given response header.
///
/// The value reaches a response header verbatim, and the HTTP crate rejects
/// control bytes and line breaks. Treat that as a configuration error so the
/// server refuses to start instead of failing every matching request.
fn check_header_value(
    directive: &str,
    value: &str,
    span: Option<ServerConfigurationSpan>,
    header_name: &str,
) -> Result<(), ConfigurationValidationError> {
    if http::HeaderValue::from_str(value).is_ok() {
        return Ok(());
    }
    Err(ConfigurationValidationError::from(format!(
        "{directive} value is not a valid {header_name} header value; it must not contain \
             control bytes or line breaks"
    ))
    .with_span(span))
}

fn last_flag(block: &ServerConfigurationBlock, directive: &str) -> Option<bool> {
    block
        .directives
        .get(directive)
        .and_then(|entries| entries.last())
        .map(ServerConfigurationDirectiveEntry::get_flag)
}

fn last_entry_span(
    block: &ServerConfigurationBlock,
    directive: &str,
) -> Option<ServerConfigurationSpan> {
    block
        .directives
        .get(directive)
        .and_then(|entries| entries.last())
        .and_then(entry_span)
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::sync::Arc;

    use ferric_core::config::ServerConfigurationInterpolatedStringPart as Part;
    use ferric_core::config::validator::{ConfigurationValidator, ConfigurationValidatorContext};

    use super::*;

    /// The error for one directive with these arguments.
    fn error(directive: &str, args: Vec<ServerConfigurationValue>) -> Option<String> {
        let entry = ServerConfigurationDirectiveEntry {
            args,
            children: None,
            span: None,
        };
        let block = ServerConfigurationBlock {
            directives: Arc::new(std::iter::once((directive.to_owned(), vec![entry])).collect()),
            ..ServerConfigurationBlock::default()
        };
        let mut ctx = ConfigurationValidatorContext {
            used_directives: HashSet::new(),
            is_global: false,
            scoped_validators: std::rc::Rc::default(),
            diagnostics: Vec::new(),
            scope: None,
        };
        HttpStaticConfigurationValidator
            .validate_block(&block, &mut ctx)
            .err()
            .map(|error| error.to_string())
    }

    // Requirement: an `error_page` that can never answer an error is refused.
    #[test]
    fn an_error_page_needs_status_codes_and_a_path() {
        let code = |code| ServerConfigurationValue::Number(code, None);
        let text = |text: &str| ServerConfigurationValue::String(text.to_owned(), None);
        let variable = |name: &str| {
            let part = Part::Variable(name.to_owned());
            ServerConfigurationValue::InterpolatedString(vec![part], None)
        };
        for args in [
            vec![code(404), text("/x.html")],
            vec![code(404), variable("page")],
            vec![code(404), variable("env.PAGE")],
            vec![code(100), code(599), text("/x.html")],
        ] {
            assert_eq!(error("error_page", args), None);
        }
        for (args, message) in [
            (vec![], "needs one or more status codes"),
            (vec![code(404)], "needs one or more status codes"),
            (vec![text("/x.html")], "needs one or more status codes"),
            (vec![code(404), variable("request.host")], "no value while"),
            (vec![code(404), code(500)], "must be the path of a file"),
            (vec![text("abc"), text("/x.html")], "from 100 to 599"),
            (vec![text("404"), text("/x.html")], "from 100 to 599"),
            (vec![code(99), text("/x.html")], "from 100 to 599"),
            (vec![code(404), code(600), text("/x")], "from 100 to 599"),
        ] {
            let error = error("error_page", args.clone()).unwrap();
            assert!(error.contains(message), "{args:?}: {error}");
        }
    }

    // Requirement: a `file_cache_control` that cannot be a header is refused,
    // also when its text has a variable in it.
    #[test]
    fn a_cache_control_has_to_be_a_header_value() {
        let interpolated = |text: &str| {
            ServerConfigurationValue::InterpolatedString(
                vec![
                    Part::String(text.to_owned()),
                    Part::Variable("request.host".to_owned()),
                ],
                None,
            )
        };
        assert_eq!(error("file_cache_control", vec![interpolated("a")]), None);
        for value in [
            interpolated("a\n"),
            ServerConfigurationValue::String("a\n".to_owned(), None),
        ] {
            let error = error("file_cache_control", vec![value]).unwrap();
            assert!(error.contains("not a valid Cache-Control"), "{error}");
        }
    }
}
