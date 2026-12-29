use ferric_core::config::validator::{ConfigurationValidationError, entry_span};
use ferric_core::config::{ServerConfigurationBlock, ServerConfigurationValue};

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct FcgiConfigurationValidator;

impl ferric_core::config::validator::ConfigurationValidator for FcgiConfigurationValidator {
    fn validate_block(
        &self,
        config: &ferric_core::config::ServerConfigurationBlock,
        ctx: &mut ferric_core::config::validator::ConfigurationValidatorContext,
    ) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
        let is_global = ctx.is_global;
        let used_directives = &mut ctx.used_directives;
        if is_global
            && let Some(directives) = config.directives.get(stringify!(fcgi_concurrent_conns))
        {
            used_directives.insert(stringify!(fcgi_concurrent_conns).to_string());
            for directive in directives {
                let [arg] = directive.args.as_slice() else {
                    return Err(ConfigurationValidationError::from(format!(
                        "Invalid directive '{}': expected {} argument(s), got {}",
                        stringify!(fcgi_concurrent_conns),
                        1,
                        directive.args.len()
                    ))
                    .with_span(entry_span(directive)));
                };
                if !matches!(arg, ServerConfigurationValue::Number(n,_) if *n > 0)
                    && !matches!(arg, ServerConfigurationValue::Boolean(false, _))
                {
                    return Err(ConfigurationValidationError::from(format!(
                        "Invalid directive '{}': invalid type",
                        stringify!(fcgi_concurrent_conns)
                    ))
                    .with_span(entry_span(directive)));
                }
            }
        }

        ferric_core::validate_directive!(config, used_directives, fcgi, optional args(1) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::Boolean(_, _)], {
            let mut sub = std::collections::HashSet::new();
            ferric_core::validate_nested!(fcgi, used(sub), backend, args(1) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)]);
            ferric_core::validate_nested!(fcgi, used(sub), extension, args(*) => [ServerConfigurationValue::String(_, _)]);
            ferric_core::validate_nested!(fcgi, used(sub), environment, args(2) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _), ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)]);
            ferric_core::validate_nested!(fcgi, used(sub), pass, optional args(1) => [ServerConfigurationValue::Boolean(_, _)] | args(0) => [ServerConfigurationValue::Boolean(_, _)]);
            ferric_core::validate_nested!(fcgi, used(sub), keepalive, optional args(1) => [ServerConfigurationValue::Boolean(_, _)] | args(0) => [ServerConfigurationValue::Boolean(_, _)]);
            if fcgi.directives.contains_key("limit") {
                sub.insert("limit".to_string());
            }
            validate_limit(fcgi)?;
            ferric_http::cgi::validate_request_buffer(fcgi)?;
            sub.insert("request_buffer".to_string());
            ferric_http::cgi::validate_pass_authorization(fcgi)?;
            sub.insert("pass_authorization".to_string());
            ferric_core::check_unused_subdirectives!(fcgi, sub, &mut ctx.diagnostics, ctx.scope.clone());
        });

        ferric_core::validate_directive!(config, used_directives, fcgi_php, args(1) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::Boolean(false, _)], {
            validate_limit(fcgi_php)?;
            ferric_http::cgi::validate_request_buffer(fcgi_php)?;
            ferric_http::cgi::validate_pass_authorization(fcgi_php)?;
        });

        Ok(())
    }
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

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use ferric_core::config::ServerConfigurationDirectiveEntry;
    use ferric_core::config::validator::{ConfigurationValidator, ConfigurationValidatorContext};

    use super::*;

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
            ..Default::default()
        }
    }

    // Requirement: `limit` is a known directive, and one that cannot work is refused.
    #[test]
    fn a_limit_must_be_positive() {
        for (limit, is_valid) in [(-1, false), (0, false), (1, true)] {
            let backend = ServerConfigurationValue::String("tcp://127.0.0.1:9000".into(), None);
            let limit = block(
                "limit",
                vec![ServerConfigurationValue::Number(limit, None)],
                None,
            );
            let mut ctx = ConfigurationValidatorContext {
                used_directives: std::collections::HashSet::new(),
                is_global: false,
                scoped_validators: std::rc::Rc::default(),
                diagnostics: Vec::new(),
                scope: None,
            };
            let result = FcgiConfigurationValidator
                .validate_block(&block("fcgi", vec![backend], Some(limit)), &mut ctx);
            assert_eq!(result.is_ok(), is_valid, "{result:?}");
            assert!(ctx.diagnostics.is_empty());
        }
    }
}
