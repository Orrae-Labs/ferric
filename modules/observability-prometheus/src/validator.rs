use std::collections::HashMap;

use ferron_core::config::validator::{
    ConfigurationValidationError, ConfigurationValidator, ConfigurationValidatorDiagnosticKind,
    entry_span, first_entry_span,
};
use ferron_core::config::{ServerConfiguration, ServerConfigurationValue};
use ferron_core::{validate_directive, validate_nested};
use ferron_observability::ObservabilityConfigExtractor;
use ferron_observability::baggage::BaggageKeyPromotion;

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct PrometheusObservabilityConfigurationValidator;

impl ConfigurationValidator for PrometheusObservabilityConfigurationValidator {
    fn validate_block(
        &self,
        config: &ferron_core::config::ServerConfigurationBlock,
        validator_ctx: &mut ferron_core::config::validator::ConfigurationValidatorContext,
    ) -> Result<(), ferron_core::config::validator::ConfigurationValidationError> {
        validate_directive!(config, validator_ctx.used_directives, endpoint_listen, optional args(1) => [ServerConfigurationValue::String(_, _)], {});
        validate_directive!(config, validator_ctx.used_directives, endpoint_format, optional args(1) => [ServerConfigurationValue::String(_, _)], {});
        validate_directive!(config, validator_ctx.used_directives, endpoint_auth_token, optional args(1) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)], {});
        validate_directive!(config, validator_ctx.used_directives, endpoint_native_histograms, optional args(1) => [ServerConfigurationValue::Boolean(_, _)], {});

        let endpoint_listen_value = config.get_value("endpoint_listen");
        let auth_token_entries = config.directives.get("endpoint_auth_token");
        for entry in auth_token_entries.into_iter().flatten() {
            entry.get_secret().map_err(|error| {
                ConfigurationValidationError::from(format!(
                    "Invalid `endpoint_auth_token` - {error}"
                ))
                .with_span(entry_span(entry))
            })?;
        }
        let has_auth_token = auth_token_entries.is_some();

        if let Some(endpoint_listen) = endpoint_listen_value.and_then(|value| value.as_str()) {
            let Ok(addr) = endpoint_listen.parse::<std::net::SocketAddr>() else {
                return Ok(());
            };

            if !addr.ip().is_loopback() && !has_auth_token {
                validator_ctx.add_best_practice_violation(
                    "`observability.prometheus.endpoint_listen` is not bound to a loopback address and no `endpoint_auth_token` is configured; the metrics endpoint is unauthenticated and should only be reachable through a trusted local or protected management path",
                    endpoint_listen_value.and_then(|v| v.span().cloned()),
                );
            }
        }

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

/// Refuses blocks that ask for different tokens on one listener. The first
/// block to emit a metric starts the listener, so its token, or the lack of
/// one, would apply to the metrics of every block.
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
    let mut tokens = HashMap::new();
    for block in std::iter::once(&*config.global_config).chain(hosts) {
        for observability in ObservabilityConfigExtractor::new(block)
            .extract_observability_blocks()?
            .iter()
            .filter(|block| {
                block.get_value("provider").and_then(|v| v.as_str()) == Some("prometheus")
            })
        {
            let endpoint = crate::parse_prometheus_config(observability).map_err(|error| {
                ConfigurationValidationError::from(format!(
                    "Invalid `endpoint_auth_token` - {error}"
                ))
            })?;
            let token = tokens
                .entry(endpoint.listen)
                .or_insert_with(|| endpoint.auth_token.clone());
            if *token != endpoint.auth_token {
                return Err(ConfigurationValidationError::from(format!(
                    "Invalid `endpoint_auth_token` - Prometheus blocks with the same `endpoint_listen` ({}) must all use the same token",
                    endpoint.listen
                ))
                .with_span(
                    first_entry_span(observability, "endpoint_auth_token")
                        .or_else(|| first_entry_span(observability, "provider")),
                ));
            }
        }
    }
    Ok(())
}

fn validate_baggage_block(
    block: &ferron_core::config::ServerConfigurationBlock,
    validator_ctx: &mut ferron_core::config::validator::ConfigurationValidatorContext,
) -> Result<(), ferron_core::config::validator::ConfigurationValidationError> {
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

                ferron_core::check_unused_subdirectives!(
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
    use ferron_core::config::validator::ConfigurationValidatorContext;
    use ferron_core::config::{
        ServerConfigurationBlock, ServerConfigurationDirectiveEntry,
        ServerConfigurationHostFilters, ServerConfigurationInterpolatedStringPart,
        ServerConfigurationPort,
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
        let token = crate::parse_prometheus_config(&from_env)
            .ok()
            .and_then(|config| config.auth_token);
        assert_eq!(token, std::env::var("CARGO_MANIFEST_DIR").ok());

        for args in [
            vec![],
            vec![ServerConfigurationValue::String(String::new(), None)],
            vec![variable("env.FERRON_TEST_UNSET_TOKEN")],
        ] {
            let config = block("endpoint_auth_token", args);
            let error = validate(&config).unwrap_err();
            assert!(error.contains("`endpoint_auth_token`"), "{error}");
            assert!(crate::parse_prometheus_config(&config).is_err());
        }
    }

    #[test]
    fn blocks_on_one_listener_must_share_the_token() {
        let text = |value: &str| ServerConfigurationValue::String(value.to_string(), None);
        let host = |listen: &str, token: Option<&str>| {
            let directives = [
                ("provider", Some("prometheus")),
                ("endpoint_listen", Some(listen)),
                ("endpoint_auth_token", token),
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
