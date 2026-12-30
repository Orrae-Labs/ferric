use std::str::FromStr;

use ferric_core::config::validator::{
    ConfigurationValidationError, ConfigurationValidator, entry_span,
};
use ferric_core::config::{ServerConfigurationBlock, ServerConfigurationValue};
use ferric_core::validate_directive;
use http::HeaderName;

/// Headers that say where a message ends, how to read it, or where it goes (RFC 9110 sections
/// 7.6 to 8.6 and 10.2.2, RFC 9112 section 6, RFC 9113 section 8.2.2).
const RESERVED_HEADERS: [&str; 14] = [
    "connection",
    "content-encoding",
    "content-length",
    "content-range",
    "content-type",
    "host",
    "keep-alive",
    "location",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "via",
];

#[derive(Default)]
pub struct HttpTraceIdConfigurationValidator;

impl ConfigurationValidator for HttpTraceIdConfigurationValidator {
    fn validate_block(
        &self,
        config: &ServerConfigurationBlock,
        ctx: &mut ferric_core::config::validator::ConfigurationValidatorContext,
    ) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
        let used_directives = &mut ctx.used_directives;
        validate_directive!(config, used_directives, trace_id_header, optional
          args(1) => [ServerConfigurationValue::Boolean(_, _)]
        | args(0) => [ServerConfigurationValue::Boolean(_, _)], {
            let mut sub = std::collections::HashSet::new();

            ferric_core::validate_nested!(trace_id_header, used(sub), reflect_request, optional args(1) => [ServerConfigurationValue::Boolean(_, _)] | args(0) => [ServerConfigurationValue::Boolean(_, _)]);
            ferric_core::validate_nested!(trace_id_header, used(sub), header_name, args(1) => [ServerConfigurationValue::String(_, _)]);

            for entry in trace_id_header.directives.get("header_name").into_iter().flatten() {
                let name = entry.args.first().and_then(ServerConfigurationValue::as_str);
                let Some(name) = name.and_then(|name| HeaderName::from_str(name).ok()) else {
                    return Err(ConfigurationValidationError::from(
                        "Invalid `header_name` - a header name has only letters, digits and characters such as `-` and `_`, without spaces",
                    )
                    .with_span(entry_span(entry)));
                };
                if RESERVED_HEADERS.contains(&name.as_str()) {
                    return Err(ConfigurationValidationError::from(format!(
                        "Invalid `header_name` - a trace ID in `{name}` would break the response, because clients and proxies act on this header"
                    ))
                    .with_span(entry_span(entry)));
                }
            }

            ferric_core::check_unused_subdirectives!(trace_id_header, sub, &mut ctx.diagnostics, ctx.scope.clone());
        });

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferric_core::config::ServerConfigurationDirectiveEntry;
    use ferric_core::config::validator::ConfigurationValidatorContext;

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
            directives: std::sync::Arc::new(
                std::iter::once((name.to_string(), vec![entry])).collect(),
            ),
            ..ServerConfigurationBlock::default()
        }
    }

    // Requirement: a name that no header can have is an error, and not the default name. So is a
    // header that frames a message, because a trace ID is no length (RFC 9112 section 6.3).
    #[test]
    fn a_header_name_is_free_for_the_trace_id() {
        for (name, is_valid) in [
            ("X-Request-Trace-Id", true),
            ("x trace", false),
            ("x:trace", false),
            ("", false),
            ("Content-Length", false),
            ("transfer-encoding", false),
        ] {
            let value = ServerConfigurationValue::String(name.to_string(), None);
            let children = block("header_name", vec![value], None);
            let config = block("trace_id_header", vec![], Some(children));
            let mut ctx = ConfigurationValidatorContext {
                used_directives: std::collections::HashSet::new(),
                is_global: false,
                scoped_validators: std::rc::Rc::default(),
                diagnostics: Vec::new(),
                scope: None,
            };
            let result = HttpTraceIdConfigurationValidator.validate_block(&config, &mut ctx);
            assert_eq!(result.is_ok(), is_valid, "{name:?}");
        }
    }
}
