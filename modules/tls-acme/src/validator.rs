use ferric_core::config::validator::{
    ConfigurationValidationError, ConfigurationValidator, ConfigurationValidatorContext,
    entry_span, validate_scoped_block,
};
use ferric_core::config::{
    ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationSpan,
    ServerConfigurationValue,
};
use ferric_core::validate_directive;
use ferric_tls::validate_tls_common;

use crate::config::AcmeProviderConfig;
use crate::merkle_tree::MerkleTreeConfig;

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct TlsAcmeConfigurationValidator;

impl ConfigurationValidator for TlsAcmeConfigurationValidator {
    fn validate_block(
        &self,
        config: &ferric_core::config::ServerConfigurationBlock,
        validator_ctx: &mut ferric_core::config::validator::ConfigurationValidatorContext,
    ) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
        validate_tls_common!(config, validator_ctx);

        validate_directive!(config, validator_ctx.used_directives, challenge, optional args(1) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)], {});
        validate_directive!(config, validator_ctx.used_directives, contact, optional args(1) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)], {});
        validate_directive!(config, validator_ctx.used_directives, directory, optional args(1) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)], {});
        validate_directive!(config, validator_ctx.used_directives, profile, optional args(1) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)], {});
        validate_directive!(config, validator_ctx.used_directives, eab, optional args(2) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _), ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)], {});
        crate::config::parse_challenge(config)
            .map_err(|error| error.into_validation_error(config))?;
        let primary = AcmeProviderConfig::from_block(config, &[])
            .map_err(|error| error.into_validation_error(config))?;
        validate_directive!(config, validator_ctx.used_directives, cache, optional args(1) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)], {});
        validate_directive!(config, validator_ctx.used_directives, save, optional args(*) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)], {});
        validate_save(config)?;
        validate_directive!(config, validator_ctx.used_directives, post_obtain_command, optional args(1) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)], {});
        validate_directive!(config, validator_ctx.used_directives, no_verification, optional args(1) => [ServerConfigurationValue::Boolean(_, _)] | args(0) => [ServerConfigurationValue::Boolean(_, _)], {});

        // Automatic TLS on demand
        validate_directive!(config, validator_ctx.used_directives, on_demand, optional args(1) => [ServerConfigurationValue::Boolean(_, _)] | args(0) => [ServerConfigurationValue::Boolean(_, _)], {});
        validate_directive!(config, validator_ctx.used_directives, on_demand_ask, optional args(1) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)], {});
        ferric_tls::endpoint::AskEndpoint::validate(config)?;
        validate_directive!(config, validator_ctx.used_directives, on_demand_ask_auth, optional args(1) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)], {});
        validate_directive!(config, validator_ctx.used_directives, on_demand_ask_no_verification, optional args(1) => [ServerConfigurationValue::Boolean(_, _)] | args(0) => [ServerConfigurationValue::Boolean(_, _)], {});

        // DNS
        validate_directive!(config, validator_ctx.used_directives, dns, optional args(1) => [ServerConfigurationValue::Boolean(_, _)] | args(0) => [ServerConfigurationValue::Boolean(_, _)], {
            validate_scoped_block(dns, validator_ctx, "provider", "dns", None)?;
        });

        // TLS certificate params
        validate_directive!(config, validator_ctx.used_directives, key_algo, optional args(1) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)], {});
        validate_directive!(config, validator_ctx.used_directives, key_size, optional args(1) => [ServerConfigurationValue::Number(_, _)], {});
        if let Err(e) = crate::config::parse_cert_key_spec(config) {
            let span = config
                .directives
                .get(e.directive())
                .and_then(|e| e.last())
                .and_then(|e| e.span.clone());
            return Err(
                ferric_core::config::validator::ConfigurationValidationError::from(e.to_string())
                    .with_span(span),
            );
        }

        // Fallback ACME providers
        validate_directive!(config, validator_ctx.used_directives, fallback, no_args, {
            validate_provider_block(fallback, "fallback", &[], validator_ctx)?;
            AcmeProviderConfig::from_block(fallback, &[])
                .map_err(|error| error.into_validation_error(fallback))?;
        });

        // The provider of Merkle Tree Certificates
        validate_directive!(
            config,
            validator_ctx.used_directives,
            merkle_tree,
            no_args,
            {
                validate_provider_block(
                    merkle_tree,
                    "merkle_tree",
                    &["key_algo", "key_size"],
                    validator_ctx,
                )?;
                MerkleTreeConfig::from_block(merkle_tree, &primary)
                    .map_err(|error| error.into_validation_error(merkle_tree))?;
            }
        );

        add_acme_best_practice_diagnostics(config, validator_ctx);

        Ok(())
    }
}

/// Checks the directives of a block for another ACME provider, which can also have those in
/// `more`.
fn validate_provider_block(
    block: &ServerConfigurationBlock,
    name: &str,
    more: &[&str],
    validator_ctx: &mut ConfigurationValidatorContext,
) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
    let mut used = std::collections::HashSet::new();
    validate_directive!(block, used, directory, optional args(1) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)], {});
    validate_directive!(block, used, contact, optional args(1) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)], {});
    validate_directive!(block, used, profile, optional args(1) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)], {});
    validate_directive!(block, used, eab, optional args(2) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _), ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)], {});
    validate_directive!(block, used, key_algo, optional args(1) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)], {});
    validate_directive!(block, used, key_size, optional args(1) => [ServerConfigurationValue::Number(_, _)], {});
    used.retain(|directive| {
        !["key_algo", "key_size"].contains(&directive.as_str())
            || more.contains(&directive.as_str())
    });
    for unused in block
        .directives
        .keys()
        .filter(|directive| !used.contains(*directive))
    {
        let diagnostic = validator_ctx.create_diagnostic(
            ferric_core::config::validator::ConfigurationValidatorDiagnosticKind::UnknownDirective,
            format!("`{unused}` is not a valid `{name}` provider directive"),
            block.span.clone(),
        );
        validator_ctx.diagnostics.push(diagnostic);
    }
    Ok(())
}

fn directive_span(
    config: &ServerConfigurationBlock,
    name: &str,
) -> Option<ServerConfigurationSpan> {
    config
        .directives
        .get(name)
        .and_then(|entries| entries.last())
        .and_then(entry_span)
}

fn flag_enabled(config: &ServerConfigurationBlock, name: &str) -> bool {
    config.directives.get(name).is_some_and(|entries| {
        entries
            .last()
            .is_some_and(ServerConfigurationDirectiveEntry::get_flag)
    })
}

fn has_non_empty_string_value(config: &ServerConfigurationBlock, name: &str) -> bool {
    config.get_value(name).is_some_and(|value| {
        value
            .as_string_with_interpolations(&std::collections::HashMap::new())
            .is_some_and(|value| !value.trim().is_empty())
    })
}

fn add_acme_best_practice_diagnostics(
    config: &ServerConfigurationBlock,
    ctx: &mut ConfigurationValidatorContext,
) {
    if flag_enabled(config, "no_verification") {
        ctx.add_best_practice_violation(
            "`no_verification` disables TLS certificate verification for the ACME directory; use it only for testing or tightly controlled internal ACME services",
            directive_span(config, "no_verification"),
        );
    }

    if flag_enabled(config, "on_demand") && !has_non_empty_string_value(config, "on_demand_ask") {
        ctx.add_best_practice_violation(
            "`on_demand` is enabled without `on_demand_ask`; configure an approval endpoint to prevent certificate issuance for arbitrary hostnames",
            directive_span(config, "on_demand"),
        );
    }

    if flag_enabled(config, "on_demand_ask_no_verification") {
        ctx.add_best_practice_violation(
            "`on_demand_ask_no_verification` disables TLS verification for the approval endpoint; keep verification enabled unless the endpoint is strictly internal and otherwise authenticated",
            directive_span(config, "on_demand_ask_no_verification"),
        );
    }

    if !has_non_empty_string_value(config, "contact") {
        ctx.add_best_practice_violation(
            "`contact` is not configured; set an ACME account email so the certificate authority can send expiry or account notices",
            config.span.clone(),
        );
    }

    add_non_public_domain_diagnostics(config, ctx);
}

/// Check if a domain name uses a non-public TLD that is unlikely to be resolvable
/// by ACME certificate authorities.
fn is_non_public_domain(domain: &str) -> bool {
    let normalized = domain.trim_end_matches('.').to_ascii_lowercase();
    let extracted_tld = normalized
        .rsplit_once('.')
        .map_or(normalized.as_str(), |(_, tld)| tld);
    !tld::exist(extracted_tld)
}

/// Emit diagnostics for domains that are unlikely to be publicly resolvable,
/// which would cause ACME certificate issuance to fail.
fn add_non_public_domain_diagnostics(
    config: &ServerConfigurationBlock,
    ctx: &mut ConfigurationValidatorContext,
) {
    if let Some(entries) = config.directives.get("domains") {
        for entry in entries {
            for arg in &entry.args {
                if let Some(domain) = arg.as_str()
                    && is_non_public_domain(domain)
                {
                    ctx.add_best_practice_violation(
                            format!(
                                "Domain `{domain}` is unlikely to be publicly resolvable; automatic TLS certificate issuance may fail"
                            ),
                            entry_span(entry),
                        );
                }
            }
        }
    }

    if let Some(scope) = &ctx.scope
        && let Some(hostname) = extract_hostname_from_scope(scope)
        && is_non_public_domain(hostname)
        // Any hostname can arrive at such a host.
        && !(hostname == "*" && flag_enabled(config, "on_demand"))
    {
        ctx.add_best_practice_violation(
                    format!(
                        "Domain `{hostname}` is unlikely to be publicly resolvable; automatic TLS certificate issuance may fail"
                    ),
                    config.span.clone(),
                );
    }
}

/// Extracts the hostname from a scope such as `http port 80 host example.com ip 192.0.2.1`.
fn extract_hostname_from_scope(scope: &str) -> Option<&str> {
    let mut words = scope.split_whitespace();
    words.find(|word| *word == "host")?;
    words.next()
}

/// Checks that the `save` directives of a block have one or two paths together, as others would
/// be ignored.
fn validate_save(config: &ServerConfigurationBlock) -> Result<(), ConfigurationValidationError> {
    let Some(last) = config
        .directives
        .get("save")
        .and_then(|entries| entries.last())
    else {
        return Ok(());
    };
    match crate::config::save_values(config).count() {
        1 | 2 => Ok(()),
        count => Err(ConfigurationValidationError::from(format!(
            "Invalid `save` — expected the path of the certificate and at most one for the key, \
             got {count} paths in all `save` directives of the block"
        ))
        .with_span(entry_span(last))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn validate(
        config: &ServerConfigurationBlock,
        scope: Option<&str>,
    ) -> Result<Vec<String>, ConfigurationValidationError> {
        let mut ctx = ConfigurationValidatorContext {
            used_directives: std::collections::HashSet::new(),
            is_global: false,
            scoped_validators: std::rc::Rc::default(),
            diagnostics: Vec::new(),
            scope: scope.map(ToString::to_string),
        };
        TlsAcmeConfigurationValidator.validate_block(config, &mut ctx)?;
        let messages = ctx.diagnostics.into_iter().map(|it| it.message);
        Ok(messages.collect())
    }

    fn block(
        directives: Vec<(&str, ServerConfigurationDirectiveEntry)>,
    ) -> ServerConfigurationBlock {
        ServerConfigurationBlock {
            directives: std::sync::Arc::new(
                directives
                    .into_iter()
                    .map(|(name, entry)| (name.to_string(), vec![entry]))
                    .collect(),
            ),
            ..ServerConfigurationBlock::default()
        }
    }

    fn text(value: &str) -> ServerConfigurationDirectiveEntry {
        ServerConfigurationDirectiveEntry {
            args: vec![ServerConfigurationValue::String(value.to_string(), None)],
            ..ServerConfigurationDirectiveEntry::default()
        }
    }

    // Requirement: a value that has no effect is an error, also in a fallback.
    #[test]
    fn unusable_values_are_errors() {
        let fallback = |entry| ServerConfigurationDirectiveEntry {
            children: Some(block(vec![entry])),
            ..ServerConfigurationDirectiveEntry::default()
        };
        assert!(validate(&block(vec![("challenge", text("dns-01"))]), None).is_ok());
        let directory = || ("directory", text("https://acme.test/directory"));
        assert!(validate(&block(vec![directory()]), None).is_ok());
        assert!(validate(&block(vec![("fallback", fallback(directory()))]), None).is_ok());

        let eab = || ServerConfigurationDirectiveEntry {
            args: ["id", "not base64"]
                .map(|it| ServerConfigurationValue::String(it.to_string(), None))
                .to_vec(),
            ..ServerConfigurationDirectiveEntry::default()
        };
        for (entry, directive) in [
            (("challenge", text("dns-1")), "challenge"),
            (("directory", text("acme.test/directory")), "directory"),
            (("eab", eab()), "eab"),
            (("on_demand_ask", text("ask.test")), "on_demand_ask"),
            (("fallback", fallback(("eab", eab()))), "eab"),
            (
                ("fallback", fallback(("directory", text("x")))),
                "directory",
            ),
            (
                ("merkle_tree", fallback(("directory", text("x")))),
                "directory",
            ),
            (
                ("merkle_tree", fallback(("key_algo", text("x")))),
                "key_algo",
            ),
        ] {
            let error = validate(&block(vec![entry]), None).unwrap_err().to_string();
            assert!(error.contains(&format!("`{directive}`")), "{error}");
        }
    }

    // Requirement: a block for another provider has only the directives that have an effect there.
    #[test]
    fn provider_blocks_have_their_own_directives() {
        for (name, directive, is_known) in [
            ("fallback", "profile", true),
            ("fallback", "key_algo", false),
            ("fallback", "save", false),
            ("merkle_tree", "profile", true),
            ("merkle_tree", "key_algo", true),
            ("merkle_tree", "save", false),
        ] {
            let children = block(vec![(directive, text("PKCS_ML_DSA_65"))]);
            let entry = ServerConfigurationDirectiveEntry {
                children: Some(children),
                ..ServerConfigurationDirectiveEntry::default()
            };
            let config = block(vec![("contact", text("admin@example.com")), (name, entry)]);
            let messages = validate(&config, None).unwrap();
            assert_eq!(messages.is_empty(), is_known, "{messages:?}");
        }
    }

    // Requirement: a host whose name no public certificate authority can resolve
    // gives a warning.
    #[test]
    fn a_host_that_is_not_public_gives_a_warning() {
        for (scope, hostname) in [
            ("http port 443 host app.internal", Some("app.internal")),
            (
                "http port 443 host app.internal ip 192.0.2.1",
                Some("app.internal"),
            ),
            ("http unix host app.internal", Some("app.internal")),
            ("http port 443 host example.com", None),
            ("http port 443 ip 192.0.2.1", None),
            ("http port 443", None),
        ] {
            let messages = validate(&block(vec![]), Some(scope)).unwrap();
            let warned: Vec<_> = messages
                .iter()
                .filter(|it| it.contains("publicly resolvable"))
                .collect();
            assert_eq!(warned.len(), usize::from(hostname.is_some()), "{scope}");
            if let Some(hostname) = hostname {
                assert!(warned[0].contains(&format!("`{hostname}`")), "{warned:?}");
            }
        }
    }

    // Requirement: a path that would be ignored is an error.
    #[test]
    fn save_takes_one_or_two_paths() {
        for (counts, is_valid) in [
            (&[1][..], true),
            (&[2], true),
            (&[1, 1], true),
            (&[0], false),
            (&[3], false),
            (&[2, 1], false),
            (&[1, 1, 1], false),
        ] {
            let entries = counts
                .iter()
                .map(|&count| ServerConfigurationDirectiveEntry {
                    args: vec![ServerConfigurationValue::String("/a".to_string(), None); count],
                    ..ServerConfigurationDirectiveEntry::default()
                })
                .collect();
            let config = ServerConfigurationBlock {
                directives: std::sync::Arc::new(
                    std::iter::once(("save".to_string(), entries)).collect(),
                ),
                ..ServerConfigurationBlock::default()
            };
            let mut ctx = ConfigurationValidatorContext {
                used_directives: std::collections::HashSet::new(),
                is_global: false,
                scoped_validators: std::rc::Rc::default(),
                diagnostics: Vec::new(),
                scope: None,
            };
            let result = TlsAcmeConfigurationValidator.validate_block(&config, &mut ctx);
            assert_eq!(result.is_ok(), is_valid, "{counts:?}");
        }
    }
}
