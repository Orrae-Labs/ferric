use ferric_core::config::validator::{
    ConfigurationValidationError, ConfigurationValidator, entry_span, validate_flag,
    validate_single_entry,
};
use ferric_core::config::{
    ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationValue,
};
use ferric_core::{validate_directive, validate_nested};
use ferric_observability::baggage::BaggageKeyPromotion;

use crate::config::{Protocol, parse_endpoint};

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct OtlpObservabilityConfigurationValidator;

impl ConfigurationValidator for OtlpObservabilityConfigurationValidator {
    #[inline]
    fn validate_block(
        &self,
        config: &ferric_core::config::ServerConfigurationBlock,
        validator_ctx: &mut ferric_core::config::validator::ConfigurationValidatorContext,
    ) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
        validate_signal_directives(config, validator_ctx)?;
        validate_directive!(config, validator_ctx.used_directives, authorization, optional args(1) => [ServerConfigurationValue::String(_, _)], {});
        validate_authorization(config)?;

        validate_directive!(config, validator_ctx.used_directives, service_name, optional args(1) => [ServerConfigurationValue::String(_, _)], {});
        if !validator_ctx.used_directives.contains("service_name") {
            validator_ctx.add_best_practice_violation(
                "OTLP configured without an explicit `service_name`; \
                data might be attributed incorrectly for multi-service environments",
                config.span.clone(),
            );
        }

        validate_directive!(
            config,
            validator_ctx.used_directives,
            no_verification,
            optional,
            {}
        );
        for entry in config
            .directives
            .get("no_verification")
            .into_iter()
            .flatten()
        {
            validate_flag(entry, "no_verification")?;
        }
        if config.get_flag("no_verification") {
            let span = config
                .directives
                .get("no_verification")
                .and_then(|s| s.last())
                .and_then(|s| s.span.clone());
            validator_ctx.add_best_practice_violation(
                "`no_verification` disables TLS certificate verification for OTLP endpoints; \
                use it only for testing or tightly controlled internal OpenTelemetry services",
                span,
            );
        }

        validate_single_entry(config, "baggage")?;
        if let Some(baggage_entries) = config.directives.get("baggage") {
            validator_ctx.used_directives.insert("baggage".to_string());
            for baggage_entry in baggage_entries {
                if let Some(children) = &baggage_entry.children {
                    validate_baggage_block(children, validator_ctx)?;
                }
            }
        }

        Ok(())
    }
}

/// Refuses values of a signal that no exporter can use.
fn validate_signal(
    signal: &str,
    entry: &ServerConfigurationDirectiveEntry,
) -> Result<(), ConfigurationValidationError> {
    let endpoint = entry.args.first().and_then(|value| value.as_str());
    if let Err(error) = parse_endpoint(endpoint.unwrap_or_default()) {
        return Err(ConfigurationValidationError::from(format!(
            "Invalid `{signal}` endpoint - {error}"
        ))
        .with_span(entry_span(entry)));
    }
    let Some(settings) = &entry.children else {
        return Ok(());
    };
    validate_authorization(settings)?;
    let entries = |name| settings.directives.get(name).into_iter().flatten();
    for protocol in entries("protocol") {
        let name = protocol.get_value().and_then(|value| value.as_str());
        if name.and_then(Protocol::from_name).is_none() {
            return Err(ConfigurationValidationError::from(format!(
                "Invalid `protocol` of `{signal}` - must be `grpc`, `http/protobuf` or `http/json`"
            ))
            .with_span(entry_span(protocol)));
        }
    }
    for name in ["export_interval", "read_interval"] {
        for interval in entries(name) {
            let duration = interval
                .get_value()
                .and_then(ServerConfigurationValue::as_duration);
            if duration.is_none_or(|duration| duration.is_zero()) {
                return Err(ConfigurationValidationError::from(format!(
                    "Invalid `{name}` of `{signal}` - must be a duration of more than zero"
                ))
                .with_span(entry_span(interval)));
            }
        }
    }
    Ok(())
}

/// Refuses an `authorization` that cannot be sent in a header.
fn validate_authorization(
    settings: &ServerConfigurationBlock,
) -> Result<(), ConfigurationValidationError> {
    for entry in settings
        .directives
        .get("authorization")
        .into_iter()
        .flatten()
    {
        let value = entry.get_value().and_then(|value| value.as_str());
        if value.is_none_or(|value| http::HeaderValue::from_str(value).is_err()) {
            return Err(ConfigurationValidationError::from(
                "Invalid `authorization` - must be text without control characters".to_string(),
            )
            .with_span(entry_span(entry)));
        }
    }
    Ok(())
}

/// Validate the `logs`, `metrics` and `traces` signal blocks.
fn validate_signal_directives(
    config: &ferric_core::config::ServerConfigurationBlock,
    validator_ctx: &mut ferric_core::config::validator::ConfigurationValidatorContext,
) -> Result<(), ConfigurationValidationError> {
    validate_directive!(config, validator_ctx.used_directives, logs, optional args(1) => [ServerConfigurationValue::String(_, _)], {
        let mut sub = std::collections::HashSet::new();
        validate_nested!(logs, used(sub), protocol, optional args(1) => [ServerConfigurationValue::String(_, _)]);
        validate_nested!(logs, used(sub), authorization, optional args(1) => [ServerConfigurationValue::String(_, _)]);
        validate_nested!(logs, used(sub), export_interval, optional args(1) => [ServerConfigurationValue::Number(_, _) | ServerConfigurationValue::Float(_, _) | ServerConfigurationValue::String(_, _)]);
        validate_nested!(logs, used(sub), export_batch_size, optional args(1) => [ServerConfigurationValue::Number(_, _)]);
        if let Some(entries) = logs.directives.get("export_batch_size") {
            for entry in entries {
                if entry.get_value().and_then(ferric_core::config::ServerConfigurationValue::as_number).is_some_and(|n| n < 1) {
                    return Err(ConfigurationValidationError::from("Export batch size for OTLP logs cannot be smaller than 1".to_string())
                    .with_span(
                        entry.span.clone()
                    ));
                }
            }
        }
        validate_nested!(logs, used(sub), gzip, optional args(?) => [ServerConfigurationValue::Boolean(_, _)]);
        ferric_core::check_unused_subdirectives!(logs, sub, &mut validator_ctx.diagnostics, validator_ctx.scope.clone());
    });

    validate_directive!(config, validator_ctx.used_directives, metrics, optional args(1) => [ServerConfigurationValue::String(_, _)], {
        let mut sub = std::collections::HashSet::new();
        validate_nested!(metrics, used(sub), protocol, optional args(1) => [ServerConfigurationValue::String(_, _)]);
        validate_nested!(metrics, used(sub), authorization, optional args(1) => [ServerConfigurationValue::String(_, _)]);
        validate_nested!(metrics, used(sub), read_interval, optional args(1) => [ServerConfigurationValue::Number(_, _) | ServerConfigurationValue::Float(_, _) | ServerConfigurationValue::String(_, _)]);
        validate_nested!(metrics, used(sub), gzip, optional args(?) => [ServerConfigurationValue::Boolean(_, _)]);
        validate_nested!(metrics, used(sub), exemplars, optional args(?) => [ServerConfigurationValue::Boolean(_, _)]);
        validate_nested!(metrics, used(sub), native_histograms, optional args(?) => [ServerConfigurationValue::Boolean(_, _)]);
        ferric_core::check_unused_subdirectives!(metrics, sub, &mut validator_ctx.diagnostics, validator_ctx.scope.clone());
    });

    validate_directive!(config, validator_ctx.used_directives, traces, optional args(1) => [ServerConfigurationValue::String(_, _)], {
        let mut sub = std::collections::HashSet::new();
        validate_nested!(traces, used(sub), protocol, optional args(1) => [ServerConfigurationValue::String(_, _)]);
        validate_nested!(traces, used(sub), authorization, optional args(1) => [ServerConfigurationValue::String(_, _)]);
        validate_nested!(traces, used(sub), export_interval, optional args(1) => [ServerConfigurationValue::Number(_, _) | ServerConfigurationValue::Float(_, _) | ServerConfigurationValue::String(_, _)]);
        validate_nested!(traces, used(sub), export_batch_size, optional args(1) => [ServerConfigurationValue::Number(_, _)]);
        if let Some(entries) = traces.directives.get("export_batch_size") {
            for entry in entries {
                if entry.get_value().and_then(ferric_core::config::ServerConfigurationValue::as_number).is_some_and(|n| n < 1) {
                    return Err(ConfigurationValidationError::from("Export batch size for OTLP traces cannot be smaller than 1".to_string())
                    .with_span(
                        entry.span.clone()
                    ));
                }
            }
        }
        validate_nested!(traces, used(sub), gzip, optional args(?) => [ServerConfigurationValue::Boolean(_, _)]);
        ferric_core::check_unused_subdirectives!(traces, sub, &mut validator_ctx.diagnostics, validator_ctx.scope.clone());
    });

    for signal in ["logs", "metrics", "traces"] {
        for entry in config.directives.get(signal).into_iter().flatten() {
            validate_signal(signal, entry)?;
        }
    }

    Ok(())
}

#[inline]
fn validate_baggage_block(
    block: &ferric_core::config::ServerConfigurationBlock,
    validator_ctx: &mut ferric_core::config::validator::ConfigurationValidatorContext,
) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
    if let Some(key_entries) = block.directives.get("key") {
        for key_entry in key_entries {
            let [key_arg] = key_entry.args.as_slice() else {
                let err: ferric_core::config::validator::ConfigurationValidationError = format!(
                    "Invalid `baggage key` directive: \
                    expected 1 argument (the baggage key name), got {};",
                    key_entry.args.len()
                )
                .into();
                return Err(err.with_span(entry_span(key_entry)));
            };
            if !matches!(key_arg, ServerConfigurationValue::String(_, _)) {
                let err: ferric_core::config::validator::ConfigurationValidationError =
                    "Invalid `baggage key` directive: argument must be a string"
                        .to_string()
                        .into();
                Err(err.with_span(entry_span(key_entry)))?;
            }

            if let Some(children) = &key_entry.children {
                let mut sub = std::collections::HashSet::new();

                validate_nested!(children, used(sub), attribute, optional args(1) => [ServerConfigurationValue::String(_, _)]);

                validate_single_entry(children, "signals")?;
                if let Some(signal_entries) = children.directives.get("signals") {
                    sub.insert("signals".to_string());
                    for signal_entry in signal_entries {
                        for arg in &signal_entry.args {
                            if let Some(name) = arg.as_str() {
                                if name != "traces" && name != "logs" && name != "metrics" {
                                    let err: ferric_core::config::validator::ConfigurationValidationError = format!(
                                        "Invalid signal name '{name}' in `baggage key` block: must be one of 'traces', 'logs', 'metrics'"
                                    )
                                    .into();
                                    Err(err.with_span(entry_span(signal_entry)))?;
                                }
                            } else {
                                let err: ferric_core::config::validator::ConfigurationValidationError =
                                    "Invalid `signals` value: must be a string"
                                        .to_string()
                                        .into();
                                Err(err.with_span(entry_span(signal_entry)))?;
                            }
                        }
                    }
                }

                if let Some(max_entries) = children.directives.get("max_distinct") {
                    sub.insert("max_distinct".to_string());
                    for max_entry in max_entries {
                        let [max_arg] = max_entry.args.as_slice() else {
                            let err: ferric_core::config::validator::ConfigurationValidationError =
                                "Invalid `max_distinct` directive: expected exactly 1 argument"
                                    .to_string()
                                    .into();
                            return Err(err.with_span(entry_span(max_entry)));
                        };
                        if !matches!(
                            max_arg,
                            ServerConfigurationValue::Number(_, _)
                                | ServerConfigurationValue::Boolean(false, _)
                        ) {
                            let err: ferric_core::config::validator::ConfigurationValidationError =
                                "Invalid `max_distinct` value: must be a number or `false`"
                                    .to_string()
                                    .into();
                            Err(err.with_span(entry_span(max_entry)))?;
                        }
                        BaggageKeyPromotion::validate_max_distinct(max_entry)?;
                        if max_arg.as_boolean().is_some_and(|v| !v) {
                            validator_ctx.add_best_practice_violation(
                                "`max_distinct` set to `false`, high cardinality might be allowed.",
                                max_entry.span.clone(),
                            );
                        }
                    }
                }

                ferric_core::check_unused_subdirectives!(
                    children,
                    sub,
                    &mut validator_ctx.diagnostics,
                    validator_ctx.scope.clone()
                );
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use ferric_core::config::validator::ConfigurationValidatorContext;

    fn block(
        directives: Vec<(&str, ServerConfigurationDirectiveEntry)>,
    ) -> ServerConfigurationBlock {
        ServerConfigurationBlock {
            directives: Arc::new(
                directives
                    .into_iter()
                    .map(|(name, entry)| (name.to_owned(), vec![entry]))
                    .collect(),
            ),
            ..ServerConfigurationBlock::default()
        }
    }

    fn signal_with_batch_size(size: i64) -> ServerConfigurationDirectiveEntry {
        ServerConfigurationDirectiveEntry {
            args: vec![ServerConfigurationValue::String(
                "http://127.0.0.1:4318".to_owned(),
                None,
            )],
            children: Some(block(vec![(
                "export_batch_size",
                ServerConfigurationDirectiveEntry {
                    args: vec![ServerConfigurationValue::Number(size, None)],
                    ..ServerConfigurationDirectiveEntry::default()
                },
            )])),
            span: None,
        }
    }

    fn validate_signal(signal: &str, size: i64) -> Result<(), String> {
        let mut ctx = ConfigurationValidatorContext {
            used_directives: std::collections::HashSet::new(),
            is_global: true,
            scoped_validators: std::rc::Rc::default(),
            diagnostics: Vec::new(),
            scope: None,
        };
        validate_signal_directives(
            &block(vec![(signal, signal_with_batch_size(size))]),
            &mut ctx,
        )
        .map_err(|error| error.to_string())
    }

    #[test]
    fn a_zero_batch_size_names_its_own_signal() {
        let logs = validate_signal("logs", 0).unwrap_err();
        let traces = validate_signal("traces", 0).unwrap_err();
        assert!(logs.contains("OTLP logs"), "{logs}");
        assert!(traces.contains("OTLP traces"), "{traces}");
    }

    #[test]
    fn a_positive_batch_size_passes() {
        assert_eq!(validate_signal("traces", 1), Ok(()));
    }

    fn text(value: &str) -> ServerConfigurationDirectiveEntry {
        ServerConfigurationDirectiveEntry {
            args: vec![ServerConfigurationValue::String(value.to_owned(), None)],
            ..ServerConfigurationDirectiveEntry::default()
        }
    }

    // Requirement: a signal that could never be exported is a configuration error.
    #[test]
    fn a_signal_needs_a_usable_endpoint_and_protocol() {
        let validate = |endpoint: &str, setting: (&str, &str)| {
            let entry = ServerConfigurationDirectiveEntry {
                children: Some(block(vec![(setting.0, text(setting.1))])),
                ..text(endpoint)
            };
            super::validate_signal("logs", &entry).map_err(|error| error.to_string())
        };
        let url = "https://collector:4318/v1/logs";
        for setting in [
            ("protocol", "grpc"),
            ("protocol", "http/protobuf"),
            ("protocol", "http/json"),
            ("export_interval", "10s"),
            ("authorization", "Bearer token"),
        ] {
            assert_eq!(validate(url, setting), Ok(()), "{setting:?}");
        }
        for setting in [
            ("protocol", "http"),
            ("export_interval", "0s"),
            ("export_interval", "soon"),
            ("read_interval", "0s"),
            ("authorization", "Bearer\nX: y"),
        ] {
            let error = validate(url, setting).unwrap_err();
            assert!(error.contains(setting.0), "{error}");
        }
        for endpoint in [
            "",
            "collector:4318",
            "/v1/logs",
            "ftp://collector",
            "http://",
        ] {
            let error = validate(endpoint, ("protocol", "grpc")).unwrap_err();
            assert!(error.contains("endpoint"), "{endpoint}: {error}");
        }
    }

    // Requirement: no block or list of signals replaces another one without an error.
    #[test]
    fn repeated_signals_and_baggage_are_refused() {
        let context = || ConfigurationValidatorContext {
            used_directives: std::collections::HashSet::new(),
            is_global: true,
            scoped_validators: std::rc::Rc::default(),
            diagnostics: Vec::new(),
            scope: None,
        };
        let repeated = |name: &str, entry: &ServerConfigurationDirectiveEntry, count| {
            ServerConfigurationBlock {
                directives: Arc::new(
                    std::iter::once((name.to_owned(), vec![entry.clone(); count])).collect(),
                ),
                ..ServerConfigurationBlock::default()
            }
        };
        for (count, is_valid) in [(1, true), (2, false)] {
            let key = ServerConfigurationDirectiveEntry {
                children: Some(repeated("signals", &text("logs"), count)),
                ..text("tenant")
            };
            let result = validate_baggage_block(&block(vec![("key", key)]), &mut context());
            assert_eq!(result.is_ok(), is_valid, "signals, {count}");

            let baggage = ServerConfigurationDirectiveEntry {
                children: Some(ServerConfigurationBlock::default()),
                ..ServerConfigurationDirectiveEntry::default()
            };
            let config = repeated("baggage", &baggage, count);
            let result =
                OtlpObservabilityConfigurationValidator.validate_block(&config, &mut context());
            assert_eq!(result.is_ok(), is_valid, "baggage, {count}");
        }
    }

    #[test]
    fn a_negative_max_distinct_is_refused() {
        let entry = |args, children| ServerConfigurationDirectiveEntry {
            args,
            children,
            span: None,
        };
        let limit = entry(vec![ServerConfigurationValue::Number(-1, None)], None);
        let key = entry(
            vec![ServerConfigurationValue::String("tenant".to_owned(), None)],
            Some(block(vec![("max_distinct", limit)])),
        );
        let mut ctx = ConfigurationValidatorContext {
            used_directives: std::collections::HashSet::new(),
            is_global: true,
            scoped_validators: std::rc::Rc::default(),
            diagnostics: Vec::new(),
            scope: None,
        };
        let error = validate_baggage_block(&block(vec![("key", key)]), &mut ctx).unwrap_err();
        assert!(error.to_string().contains("`max_distinct`"), "{error}");
    }
}
