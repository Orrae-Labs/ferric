use ferric_core::config::validator::{
    ConfigurationValidationError, ConfigurationValidator, entry_span, first_entry_span,
};
use ferric_core::config::{
    ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationSpan,
    ServerConfigurationValue,
};
use ferric_core::{check_unused_subdirectives, validate_directive, validate_nested};
use std::collections::HashMap;

use crate::config::{RequestHeaderSpec, parse_header_name, parse_method};

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ForwardedAuthenticationConfigurationValidator;

impl ConfigurationValidator for ForwardedAuthenticationConfigurationValidator {
    fn validate_block(
        &self,
        config: &ferric_core::config::ServerConfigurationBlock,
        ctx: &mut ferric_core::config::validator::ConfigurationValidatorContext,
    ) -> Result<(), ConfigurationValidationError> {
        let is_global = ctx.is_global;
        let mut concurrent_conns_warn: Option<ServerConfigurationSpan> = None;
        let mut no_verification_warn: Option<ServerConfigurationSpan> = None;
        {
            let used_directives = &mut ctx.used_directives;
            if is_global
                && let Some(directives) =
                    config.directives.get(stringify!(auth_to_concurrent_conns))
            {
                used_directives.insert(stringify!(auth_to_concurrent_conns).to_string());
                for directive in directives {
                    let [arg] = directive.args.as_slice() else {
                        return Err(ConfigurationValidationError::from(format!(
                            "Invalid directive '{}': expected {} argument(s), got {}",
                            stringify!(auth_to_concurrent_conns),
                            1,
                            directive.args.len()
                        ))
                        .with_span(entry_span(directive)));
                    };
                    match arg {
                        ServerConfigurationValue::Number(limit, _) if *limit > 0 => {}
                        ServerConfigurationValue::Boolean(false, _) => {
                            concurrent_conns_warn = entry_span(directive);
                        }
                        ServerConfigurationValue::Number(..)
                        | ServerConfigurationValue::String(..)
                        | ServerConfigurationValue::Float(..)
                        | ServerConfigurationValue::Boolean(true, _)
                        | ServerConfigurationValue::InterpolatedString(..) => {
                            return Err(ConfigurationValidationError::from(format!(
                                "Invalid directive '{}': invalid type",
                                stringify!(auth_to_concurrent_conns)
                            ))
                            .with_span(entry_span(directive)));
                        }
                    }
                }
            }

            for entry in config.directives.get("auth_to").into_iter().flatten() {
                let is_off = matches!(
                    entry.args.first(),
                    Some(ServerConfigurationValue::Boolean(false, _))
                );
                if is_off && entry.children.is_some() {
                    return Err(ConfigurationValidationError::from(
                        "Invalid `auth_to` - `auth_to false` turns authentication off, so it takes no block",
                    )
                    .with_span(entry_span(entry)));
                }
            }

            validate_directive!(config, used_directives, auth_to, optional args(1) => [ServerConfigurationValue::Boolean(_, _) | ServerConfigurationValue::InterpolatedString(_, _) | ServerConfigurationValue::String(_, _)], {
                let mut sub = std::collections::HashSet::new();
                validate_nested!(auth_to, used(sub), url, args(1) => [ServerConfigurationValue::InterpolatedString(_, _) | ServerConfigurationValue::String(_, _)]);
                validate_nested!(auth_to, used(sub), unix, args(1) => [ServerConfigurationValue::InterpolatedString(_, _) | ServerConfigurationValue::String(_, _)]);
                validate_nested!(auth_to, used(sub), limit, args(1) => [ServerConfigurationValue::Number(_, _) | ServerConfigurationValue::Boolean(false, _)]);
                validate_nested!(auth_to, used(sub), idle_timeout, args(1) => [ServerConfigurationValue::Number(_, _) | ServerConfigurationValue::Float(_, _) | ServerConfigurationValue::String(_, _)]);
                validate_nested!(auth_to, used(sub), no_verification, optional args(1) => [ServerConfigurationValue::Boolean(_, _)] | args(0) => [ServerConfigurationValue::Boolean(_, _)]);
                if block_flag(auth_to, "no_verification") == Some(true) {
                    no_verification_warn = first_entry_span(auth_to, "no_verification");
                }
                validate_nested!(auth_to, used(sub), copy, args(*) => [ServerConfigurationValue::String(_, _)]);
                validate_limit(auth_to)?;
                validate_idle_timeout(auth_to)?;
                validate_method(auth_to)?;
                validate_copy(auth_to)?;
                if auth_to.directives.contains_key("request_header") {
                    sub.insert("request_header".to_string());
                }
                validate_request_header(auth_to)?;
                validate_nested!(auth_to, used(sub), last, optional args(1) => [ServerConfigurationValue::Boolean(_, _)] | args(0) => [ServerConfigurationValue::Boolean(_, _)]);
                validate_nested!(auth_to, used(sub), intercept_errors, optional args(1) => [ServerConfigurationValue::Boolean(_, _)] | args(0) => [ServerConfigurationValue::Boolean(_, _)]);
                validate_nested!(auth_to, used(sub), append_uri, optional args(1) => [ServerConfigurationValue::Boolean(_, _)] | args(0) => [ServerConfigurationValue::Boolean(_, _)]);
                validate_nested!(auth_to, used(sub), method, args(1) => [ServerConfigurationValue::InterpolatedString(_, _) | ServerConfigurationValue::String(_, _)]);
                check_unused_subdirectives!(auth_to, sub, &mut ctx.diagnostics, ctx.scope.clone());
            });
        }

        if let Some(span) = concurrent_conns_warn {
            ctx.add_best_practice_violation(
                "`auth_to_concurrent_conns false` disables the global forwarded-auth connection limit; keep a bounded limit to protect authentication backends under load",
                Some(span),
            );
        }
        if let Some(span) = no_verification_warn {
            ctx.add_best_practice_violation(
                "`auth_to.no_verification` disables TLS certificate verification for the authentication backend; keep verification enabled outside tightly controlled internal test environments",
                Some(span),
            );
        }

        Ok(())
    }
}

fn block_flag(block: &ServerConfigurationBlock, directive: &str) -> Option<bool> {
    block
        .directives
        .get(directive)
        .and_then(|entries| entries.last())
        .map(ServerConfigurationDirectiveEntry::get_flag)
}

/// The pool panics for a negative limit, and a request would wait forever for a
/// connection with a limit of 0.
fn validate_limit(block: &ServerConfigurationBlock) -> Result<(), ConfigurationValidationError> {
    for entry in block.directives.get("limit").into_iter().flatten() {
        let is_valid = match entry.args.as_slice() {
            [ServerConfigurationValue::Number(limit, _)] => *limit > 0,
            [ServerConfigurationValue::Boolean(false, _)] => true,
            _ => false,
        };
        if !is_valid {
            return Err(ConfigurationValidationError::from(
                "Invalid `limit` - expected a positive number or `false`",
            )
            .with_span(entry_span(entry)));
        }
    }
    Ok(())
}

fn validate_idle_timeout(
    block: &ServerConfigurationBlock,
) -> Result<(), ConfigurationValidationError> {
    for entry in block.directives.get("idle_timeout").into_iter().flatten() {
        if entry
            .args
            .first()
            .and_then(ServerConfigurationValue::as_duration)
            .is_none()
        {
            return Err(ConfigurationValidationError::from(
                "Invalid `idle_timeout` - expected a duration such as `30s`",
            )
            .with_span(entry_span(entry)));
        }
    }
    Ok(())
}

/// Methods with variables are only known for a request.
fn validate_method(block: &ServerConfigurationBlock) -> Result<(), ConfigurationValidationError> {
    for entry in block.directives.get("method").into_iter().flatten() {
        if let Some(method) = entry.args.first().and_then(|arg| arg.as_str()) {
            parse_method(method).map_err(|error| {
                ConfigurationValidationError::from(error.to_string()).with_span(entry_span(entry))
            })?;
        }
    }
    Ok(())
}

/// An ignored `copy` name would let the client's own header through.
fn validate_copy(block: &ServerConfigurationBlock) -> Result<(), ConfigurationValidationError> {
    for entry in block.directives.get("copy").into_iter().flatten() {
        for name in entry
            .args
            .iter()
            .filter_map(ServerConfigurationValue::as_str)
        {
            parse_header_name(name).map_err(|error| {
                ConfigurationValidationError::from(format!("Invalid `copy` - {error}"))
                    .with_span(entry_span(entry))
            })?;
        }
    }
    Ok(())
}

fn validate_request_header(
    block: &ServerConfigurationBlock,
) -> Result<(), ConfigurationValidationError> {
    if let Some(entries) = block.directives.get("request_header") {
        for entry in entries {
            let Some(first) = entry.args.first() else {
                return Err(ConfigurationValidationError::from(
                    "request_header requires at least one argument",
                )
                .with_span(entry_span(entry)));
            };
            let first = first.as_str().ok_or_else(|| {
                ConfigurationValidationError::from("The header name must be a string")
                    .with_span(entry_span(entry))
            })?;
            let spec = RequestHeaderSpec::parse(first);
            spec.header_name().map_err(|error| {
                ConfigurationValidationError::from(error.to_string()).with_span(entry_span(entry))
            })?;
            if spec.needs_value()
                && entry
                    .args
                    .get(1)
                    .and_then(|v| v.as_string_with_interpolations(&HashMap::new()))
                    .is_none()
            {
                return Err(ConfigurationValidationError::from(
                    "request_header requires a value for add/replace operations",
                )
                .with_span(entry_span(entry)));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    fn directive(
        name: &str,
        args: &[&str],
        children: Option<ServerConfigurationBlock>,
    ) -> ServerConfigurationBlock {
        let entry = ServerConfigurationDirectiveEntry {
            args: args
                .iter()
                .map(|arg| ServerConfigurationValue::String((*arg).to_string(), None))
                .collect(),
            children,
            span: None,
        };
        ServerConfigurationBlock {
            directives: Arc::new(std::iter::once((name.to_string(), vec![entry])).collect()),
            ..Default::default()
        }
    }

    // Requirement: a block after `false`, which would have no effect, is refused.
    #[test]
    fn auth_to_false_takes_no_block() {
        for (is_on, has_block, is_valid) in [
            (false, true, false),
            (false, false, true),
            (true, true, true),
        ] {
            let url = directive("url", &["http://localhost/"], None);
            let mut config = directive("auth_to", &[], has_block.then_some(url));
            for entry in Arc::make_mut(&mut config.directives).values_mut().flatten() {
                entry.args = vec![ServerConfigurationValue::Boolean(is_on, None)];
            }
            let mut ctx = ferric_core::config::validator::ConfigurationValidatorContext {
                used_directives: std::collections::HashSet::new(),
                is_global: false,
                scoped_validators: std::rc::Rc::default(),
                diagnostics: Vec::new(),
                scope: None,
            };
            let result =
                ForwardedAuthenticationConfigurationValidator.validate_block(&config, &mut ctx);
            assert_eq!(result.is_ok(), is_valid, "{is_on} {has_block}");
        }
    }

    #[test]
    fn a_limit_must_be_positive() {
        for (limit, is_valid) in [(-1, false), (0, false), (1, true)] {
            let mut block = directive("limit", &[], None);
            for entry in Arc::make_mut(&mut block.directives).values_mut().flatten() {
                entry.args = vec![ServerConfigurationValue::Number(limit, None)];
            }
            assert_eq!(validate_limit(&block).is_ok(), is_valid, "{limit}");
        }
    }

    #[test]
    fn an_idle_timeout_and_a_method_must_be_usable() {
        for (name, value, is_valid) in [
            ("idle_timeout", "30s", true),
            ("idle_timeout", "soon", false),
            ("idle_timeout", "false", false),
            ("method", "head", true),
            ("method", "GET /", false),
            ("method", "CONNECT", false),
        ] {
            let block = directive(name, &[value], None);
            let config = directive("auth_to", &["http://localhost/"], Some(block));
            let mut ctx = ferric_core::config::validator::ConfigurationValidatorContext {
                used_directives: std::collections::HashSet::new(),
                is_global: false,
                scoped_validators: std::rc::Rc::default(),
                diagnostics: Vec::new(),
                scope: None,
            };
            let result =
                ForwardedAuthenticationConfigurationValidator.validate_block(&config, &mut ctx);
            assert_eq!(result.is_ok(), is_valid, "{name} {value}");
        }
    }

    #[test]
    fn copy_needs_valid_header_names() {
        let validate = |names: &[&str]| {
            let config = directive(
                "auth_to",
                &["http://localhost/"],
                Some(directive("copy", names, None)),
            );
            let mut ctx = ferric_core::config::validator::ConfigurationValidatorContext {
                used_directives: std::collections::HashSet::new(),
                is_global: false,
                scoped_validators: std::rc::Rc::default(),
                diagnostics: Vec::new(),
                scope: None,
            };
            ForwardedAuthenticationConfigurationValidator
                .validate_block(&config, &mut ctx)
                .map_err(|error| error.to_string())
        };
        assert_eq!(validate(&["Remote-User", "Remote-Groups"]), Ok(()));
        let error = validate(&["Remote-User", "Remote User"]).unwrap_err();
        assert!(error.contains("copy"), "{error}");
        assert!(error.contains("Remote User"), "{error}");
    }
}
