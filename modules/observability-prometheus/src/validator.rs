use std::collections::HashMap;

use ferric_core::config::validator::{
    ConfigurationValidationError, ConfigurationValidator, ConfigurationValidatorDiagnosticKind,
    first_entry_span, validate_flag, validate_single_entry,
};
use ferric_core::config::{
    ServerConfiguration, ServerConfigurationBlock, ServerConfigurationValue,
};
use ferric_core::{validate_directive, validate_nested};
use ferric_observability::ObservabilityConfigExtractor;
use ferric_observability::baggage::BaggageKeyPromotion;

use crate::config::PrometheusBackendConfig;

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct PrometheusObservabilityConfigurationValidator;

impl ConfigurationValidator for PrometheusObservabilityConfigurationValidator {
    fn validate_block(
        &self,
        config: &ferric_core::config::ServerConfigurationBlock,
        validator_ctx: &mut ferric_core::config::validator::ConfigurationValidatorContext,
    ) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
        validate_directive!(config, validator_ctx.used_directives, endpoint_listen, optional args(1) => [ServerConfigurationValue::String(_, _)], {});
        validate_directive!(config, validator_ctx.used_directives, endpoint_format, optional args(1) => [ServerConfigurationValue::String(_, _)], {});
        validate_directive!(config, validator_ctx.used_directives, endpoint_auth_token, optional args(1) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)], {});
        validate_directive!(
            config,
            validator_ctx.used_directives,
            endpoint_native_histograms,
            optional,
            {}
        );

        for entry in config
            .directives
            .get("endpoint_native_histograms")
            .into_iter()
            .flatten()
        {
            validate_flag(entry, "endpoint_native_histograms")?;
        }

        let endpoint = parse_endpoint(config)?;
        if !endpoint.listen.ip().is_loopback() && endpoint.auth_token.is_none() {
            validator_ctx.add_best_practice_violation(
                "`observability.prometheus.endpoint_listen` is not bound to a loopback address and no `endpoint_auth_token` is configured; the metrics endpoint is unauthenticated and should only be reachable through a trusted local or protected management path",
                first_entry_span(config, "endpoint_listen"),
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

fn parse_endpoint(
    block: &ServerConfigurationBlock,
) -> Result<PrometheusBackendConfig, ConfigurationValidationError> {
    PrometheusBackendConfig::parse(block).map_err(|error| {
        ConfigurationValidationError::from(error.to_string()).with_span(error.span(block))
    })
}

/// Refuses blocks that ask for different things of one listener, which has one
/// token and one format for the metrics of every block.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn validate_shared_listeners(
    config: &ServerConfiguration,
) -> Result<(), ConfigurationValidationError> {
    let hosts = config
        .ports
        .values()
        .flatten()
        .flat_map(|port| port.hosts.iter().map(|(_, block)| block));
    let mut endpoints = HashMap::new();
    for block in std::iter::once(&*config.global_config).chain(hosts) {
        for observability in ObservabilityConfigExtractor::new(block)
            .extract_observability_blocks()
            .iter()
            .filter(|block| {
                block.get_value("provider").and_then(|v| v.as_str()) == Some("prometheus")
            })
        {
            let endpoint = parse_endpoint(observability)?;
            let listen = endpoint.listen;
            let settings = (endpoint.auth_token, endpoint.format);
            let shared = endpoints.entry(listen).or_insert_with(|| settings.clone());
            let directive = if shared.0 != settings.0 {
                "endpoint_auth_token"
            } else if shared.1.has_native_histograms() != settings.1.has_native_histograms() {
                "endpoint_native_histograms"
            } else if shared.1 != settings.1 {
                "endpoint_format"
            } else {
                continue;
            };
            return Err(ConfigurationValidationError::from(format!(
                "Invalid `{directive}` - Prometheus blocks with the same `endpoint_listen` ({listen}) must all have the same one"
            ))
            .with_span(
                first_entry_span(observability, directive)
                    .or_else(|| first_entry_span(observability, "provider")),
            ));
        }
    }
    Ok(())
}

fn validate_baggage_block(
    block: &ferric_core::config::ServerConfigurationBlock,
    validator_ctx: &mut ferric_core::config::validator::ConfigurationValidatorContext,
) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
    if let Some(key_entries) = block.directives.get("key") {
        for key_entry in key_entries {
            let [key_arg] = key_entry.args.as_slice() else {
                validator_ctx.diagnostics.push(validator_ctx.create_diagnostic(
                    ConfigurationValidatorDiagnosticKind::InvalidConfiguration,
                    format!(
                        "Invalid `baggage key` directive: expected 1 argument (the baggage key name), got {}",
                        key_entry.args.len()
                    ),
                    key_entry.span.clone(),
                ));
                continue;
            };
            if !matches!(key_arg, ServerConfigurationValue::String(_, _)) {
                validator_ctx
                    .diagnostics
                    .push(validator_ctx.create_diagnostic(
                        ConfigurationValidatorDiagnosticKind::InvalidConfiguration,
                        "Invalid `baggage key` directive: argument must be a string".to_string(),
                        key_entry.span.clone(),
                    ));
                continue;
            }

            if let Some(children) = &key_entry.children {
                let mut sub = std::collections::HashSet::new();

                validate_nested!(children, used(sub), attribute, optional args(1) => [ServerConfigurationValue::String(_, _)]);

                if let Some(max_entries) = children.directives.get("max_distinct") {
                    sub.insert("max_distinct".to_string());
                    for max_entry in max_entries {
                        let [max_arg] = max_entry.args.as_slice() else {
                            validator_ctx.diagnostics.push(
                                validator_ctx.create_diagnostic(
                                    ConfigurationValidatorDiagnosticKind::InvalidConfiguration,
                                    "Invalid `max_distinct` directive: expected exactly 1 argument"
                                        .to_string(),
                                    max_entry.span.clone(),
                                ),
                            );
                            continue;
                        };
                        if !matches!(
                            max_arg,
                            ServerConfigurationValue::Number(_, _)
                                | ServerConfigurationValue::Boolean(false, _)
                        ) {
                            validator_ctx.diagnostics.push(
                                validator_ctx.create_diagnostic(
                                    ConfigurationValidatorDiagnosticKind::InvalidConfiguration,
                                    "Invalid `max_distinct` value: must be a number or `false`"
                                        .to_string(),
                                    max_entry.span.clone(),
                                ),
                            );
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
    use super::*;
    use ferric_core::config::validator::ConfigurationValidatorContext;
    use ferric_core::config::{
        ServerConfigurationDirectiveEntry, ServerConfigurationHostFilters,
        ServerConfigurationInterpolatedStringPart, ServerConfigurationPort,
    };

    fn block(directive: &str, args: Vec<ServerConfigurationValue>) -> ServerConfigurationBlock {
        let entry = ServerConfigurationDirectiveEntry {
            args,
            children: None,
            span: None,
        };
        ServerConfigurationBlock {
            directives: std::sync::Arc::new(
                std::iter::once((directive.to_string(), vec![entry])).collect(),
            ),
            matchers: HashMap::default(),
            span: None,
        }
    }

    fn variable(name: &str) -> ServerConfigurationValue {
        ServerConfigurationValue::InterpolatedString(
            vec![ServerConfigurationInterpolatedStringPart::Variable(
                name.to_string(),
            )],
            None,
        )
    }

    fn validate(config: &ServerConfigurationBlock) -> Result<(), String> {
        let mut ctx = ConfigurationValidatorContext {
            used_directives: std::collections::HashSet::new(),
            is_global: false,
            scoped_validators: std::rc::Rc::default(),
            diagnostics: Vec::new(),
            scope: None,
        };
        PrometheusObservabilityConfigurationValidator
            .validate_block(config, &mut ctx)
            .map_err(|error| error.to_string())
    }

    #[test]
    fn a_configured_token_is_used_or_refused_but_never_dropped() {
        // Cargo sets `CARGO_MANIFEST_DIR` for every test run.
        let from_env = block(
            "endpoint_auth_token",
            vec![variable("env.CARGO_MANIFEST_DIR")],
        );
        assert_eq!(validate(&from_env), Ok(()));
        let token = PrometheusBackendConfig::parse(&from_env)
            .ok()
            .and_then(|config| config.auth_token);
        assert_eq!(token, std::env::var("CARGO_MANIFEST_DIR").ok());

        for args in [
            vec![],
            vec![ServerConfigurationValue::String(String::new(), None)],
            vec![variable("env.FERRIC_TEST_UNSET_TOKEN")],
        ] {
            let config = block("endpoint_auth_token", args);
            let error = validate(&config).unwrap_err();
            assert!(error.contains("`endpoint_auth_token`"), "{error}");
            assert!(PrometheusBackendConfig::parse(&config).is_err());
        }
    }

    #[test]
    fn blocks_on_one_listener_must_share_its_settings() {
        let text = |value: &str| ServerConfigurationValue::String(value.to_string(), None);
        let host_with = |listen: &str, name: &str, value: Option<&str>| {
            let directives = [
                ("provider", Some("prometheus")),
                ("endpoint_listen", Some(listen)),
                (name, value),
            ];
            let children = ServerConfigurationBlock {
                directives: std::sync::Arc::new(
                    directives
                        .into_iter()
                        .filter_map(|(name, value)| Some((name, value?)))
                        .flat_map(|(name, value)| {
                            block(name, vec![text(value)]).directives.as_ref().clone()
                        })
                        .collect(),
                ),
                matchers: HashMap::default(),
                span: None,
            };
            let mut host = block("observability", vec![]);
            let directives = std::sync::Arc::make_mut(&mut host.directives);
            directives.get_mut("observability").unwrap()[0].children = Some(children);
            (ServerConfigurationHostFilters::default(), host)
        };
        let host = |listen: &str, token| host_with(listen, "endpoint_auth_token", token);
        let validate = |hosts| {
            let port = ServerConfigurationPort { port: None, hosts };
            validate_shared_listeners(&ServerConfiguration {
                global_config: std::sync::Arc::default(),
                ports: [("http".to_string(), vec![port])].into(),
            })
            .map_err(|error| error.to_string())
        };

        let (a, b) = ("127.0.0.1:8889", "127.0.0.1:8890");
        assert_eq!(
            validate(vec![host(a, Some("x")), host(a, Some("x"))]),
            Ok(())
        );
        assert_eq!(validate(vec![host(a, Some("x")), host(b, None)]), Ok(()));
        for other in [None, Some("secret-y")] {
            let error = validate(vec![host(a, Some("secret-x")), host(a, other)]).unwrap_err();
            assert!(error.contains("`endpoint_auth_token`"), "{error}");
            assert!(!error.contains("secret-"), "{error}");
        }

        let format = |value| host_with(a, "endpoint_format", value);
        assert_eq!(validate(vec![format(None), format(Some("text"))]), Ok(()));
        let error = validate(vec![format(None), format(Some("protobuf"))]).unwrap_err();
        assert!(error.contains("`endpoint_format`"), "{error}");
    }

    // Requirement: an endpoint that cannot be as the block says is a configuration error.
    #[test]
    fn an_endpoint_needs_a_usable_address_and_format() {
        let text = |value: &str| vec![ServerConfigurationValue::String(value.to_string(), None)];
        for (directive, value, is_valid) in [
            ("endpoint_listen", "127.0.0.1:8889", true),
            ("endpoint_listen", "[::]:8889", true),
            ("endpoint_listen", ":8889", false),
            ("endpoint_listen", "0.0.0.0:88889", false),
            ("endpoint_listen", "localhost:8889", false),
            ("endpoint_format", "text", true),
            ("endpoint_format", "protobuf", true),
            ("endpoint_format", "Protobuf", false),
        ] {
            let result = validate(&block(directive, text(value)));
            assert_eq!(result.is_ok(), is_valid, "{value}: {result:?}");
            if let Err(error) = result {
                assert!(error.contains(directive), "{error}");
            }
        }

        // `OpenMetrics` 1.0 text has no native histograms.
        for (flag, format, is_valid) in [
            (vec![], "protobuf", true),
            (vec![], "text", false),
            (
                vec![ServerConfigurationValue::Boolean(false, None)],
                "text",
                true,
            ),
        ] {
            let mut config = block("endpoint_native_histograms", flag);
            let format = block("endpoint_format", text(format));
            std::sync::Arc::make_mut(&mut config.directives)
                .extend(format.directives.as_ref().clone());
            let result = validate(&config);
            assert_eq!(result.is_ok(), is_valid, "{result:?}");
            let has_native_histograms = PrometheusBackendConfig::parse(&config)
                .is_ok_and(|endpoint| endpoint.format.has_native_histograms());
            assert_eq!(
                has_native_histograms,
                is_valid && config.get_flag("endpoint_native_histograms")
            );
        }
    }

    // Requirement: no `baggage` block replaces another one without an error.
    #[test]
    fn a_repeated_baggage_block_is_refused() {
        let mut config = block("baggage", vec![]);
        assert_eq!(validate(&config), Ok(()));
        let entries = std::sync::Arc::make_mut(&mut config.directives)
            .get_mut("baggage")
            .unwrap();
        entries.push(entries[0].clone());
        let error = validate(&config).unwrap_err();
        assert!(error.contains("`baggage`"), "{error}");
    }

    #[test]
    fn a_negative_max_distinct_is_refused() {
        let mut key = block(
            "key",
            vec![ServerConfigurationValue::String("tenant".to_string(), None)],
        );
        for (limit, is_valid) in [(-1, false), (1, true)] {
            let limit = block(
                "max_distinct",
                vec![ServerConfigurationValue::Number(limit, None)],
            );
            let entries = std::sync::Arc::make_mut(&mut key.directives)
                .get_mut("key")
                .unwrap();
            entries.first_mut().unwrap().children = Some(limit);
            let mut config = block("baggage", vec![]);
            let entries = std::sync::Arc::make_mut(&mut config.directives)
                .get_mut("baggage")
                .unwrap();
            entries.first_mut().unwrap().children = Some(key.clone());
            let result = validate(&config);
            assert_eq!(result.is_ok(), is_valid, "{result:?}");
        }
    }
}
