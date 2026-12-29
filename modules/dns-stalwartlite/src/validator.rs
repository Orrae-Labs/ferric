use ferric_core::config::validator::{
    ConfigurationValidationError, ConfigurationValidator, ConfigurationValidatorContext,
    entry_span, first_entry_span, validate_flag,
};
use ferric_core::config::{ServerConfigurationBlock, ServerConfigurationValue};

use crate::providers::tsig_algorithm;

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct DnsStalwartConfigurationValidator;

#[derive(Clone, Copy)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum DnsProviderKind {
    Bunny,
    Cloudflare,
    Desec,
    DigitalOcean,
    Dnsimple,
    GoogleCloud,
    Ovh,
    Porkbun,
    Rfc2136,
    Route53,
    Spaceship,
}

impl DnsProviderKind {
    pub(crate) const ALL: [Self; 11] = [
        Self::Bunny,
        Self::Cloudflare,
        Self::Desec,
        Self::DigitalOcean,
        Self::Dnsimple,
        Self::GoogleCloud,
        Self::Ovh,
        Self::Porkbun,
        Self::Rfc2136,
        Self::Route53,
        Self::Spaceship,
    ];

    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Bunny => "bunny",
            Self::Cloudflare => "cloudflare",
            Self::Desec => "desec",
            Self::DigitalOcean => "digitalocean",
            Self::Dnsimple => "dnsimple",
            Self::GoogleCloud => "googlecloud",
            Self::Ovh => "ovh",
            Self::Porkbun => "porkbun",
            Self::Rfc2136 => "rfc2136",
            Self::Route53 => "route53",
            Self::Spaceship => "spaceship",
        }
    }

    fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.name() == name)
    }
}

impl ConfigurationValidator for DnsStalwartConfigurationValidator {
    fn validate_block(
        &self,
        config: &ServerConfigurationBlock,
        ctx: &mut ConfigurationValidatorContext,
    ) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
        let provider = config
            .get_value("provider")
            .and_then(|v| v.as_str())
            .unwrap_or("");

        validate_provider(config, ctx, provider)?;

        Ok(())
    }
}

fn validate_provider(
    config: &ServerConfigurationBlock,
    ctx: &mut ConfigurationValidatorContext,
    provider: &str,
) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
    ctx.used_directives.insert("provider".to_string());

    if let Some(kind) = DnsProviderKind::from_name(provider) {
        validate_provider_directives(config, ctx, kind)?;
    }

    add_dns_secret_best_practice_diagnostics(config, ctx);

    Ok(())
}

fn validate_provider_directives(
    config: &ServerConfigurationBlock,
    ctx: &mut ConfigurationValidatorContext,
    kind: DnsProviderKind,
) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
    let provider = kind.name();
    match kind {
        DnsProviderKind::Bunny | DnsProviderKind::Cloudflare => {
            req_str(config, ctx, provider, "api_key")?;
        }
        DnsProviderKind::Desec | DnsProviderKind::DigitalOcean => {
            req_str(config, ctx, provider, "auth_token")?;
        }
        DnsProviderKind::Dnsimple => {
            req_str(config, ctx, provider, "oauth_token")?;
            req_str(config, ctx, provider, "account_id")?;
        }
        DnsProviderKind::Porkbun => {
            req_str(config, ctx, provider, "api_key")?;
            req_str(config, ctx, provider, "secret_key")?;
        }
        DnsProviderKind::Spaceship => {
            req_str(config, ctx, provider, "api_key")?;
            req_str(config, ctx, provider, "api_secret")?;
        }
        DnsProviderKind::GoogleCloud => {
            req_str(config, ctx, provider, "service_account_json")?;
            req_str(config, ctx, provider, "project_id")?;
            opt_str(config, ctx, provider, "managed_zone")?;
            opt_flag(config, ctx, "private_zone")?;
            opt_str(config, ctx, provider, "impersonate_service_account")?;
        }
        DnsProviderKind::Ovh => {
            req_str(config, ctx, provider, "application_key")?;
            req_str(config, ctx, provider, "application_secret")?;
            req_str(config, ctx, provider, "consumer_key")?;
            req_enum(
                config,
                ctx,
                provider,
                "endpoint",
                &[
                    "ovh-eu",
                    "ovh-ca",
                    "kimsufi-eu",
                    "kimsufi-ca",
                    "soyoustart-eu",
                    "soyoustart-ca",
                ],
            )?;
        }
        DnsProviderKind::Route53 => {
            req_str(config, ctx, provider, "access_key_id")?;
            req_str(config, ctx, provider, "secret_access_key")?;
            opt_str(config, ctx, provider, "region")?;
            opt_str(config, ctx, provider, "session_token")?;
            opt_str(config, ctx, provider, "hosted_zone_id")?;
            opt_flag(config, ctx, "private_zone_only")?;
            opt_str(config, ctx, provider, "endpoint")?;
        }
        DnsProviderKind::Rfc2136 => {
            req_str(config, ctx, provider, "server")?;
            req_str(config, ctx, provider, "key_name")?;
            req_str(config, ctx, provider, "key_secret")?;
            req_str(config, ctx, provider, "key_algorithm")?;
            // The value of an interpolated string is checked when the
            // provider is created.
            if let Some(name) = config
                .get_value("key_algorithm")
                .and_then(ServerConfigurationValue::as_str)
            {
                tsig_algorithm(name).map_err(|error| {
                    ConfigurationValidationError::from(error)
                        .with_span(first_entry_span(config, "key_algorithm"))
                })?;
            }
        }
    }
    Ok(())
}

/// Validate that a required string directive is present and is a String or `InterpolatedString`.
fn req_str(
    config: &ServerConfigurationBlock,
    ctx: &mut ConfigurationValidatorContext,
    provider: &str,
    key: &str,
) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
    ctx.used_directives.insert(key.to_string());
    match config.get_value(key) {
        Some(
            ServerConfigurationValue::String(_, _)
            | ServerConfigurationValue::InterpolatedString(_, _),
        ) => Ok(()),
        _ => Err(ConfigurationValidationError::from(format!(
            "Missing or invalid directive '{key}' for '{provider}' DNS provider"
        ))
        .with_span(first_entry_span(config, key))),
    }
}

/// Validate that a string directive is absent or valid for [`req_str`].
fn opt_str(
    config: &ServerConfigurationBlock,
    ctx: &mut ConfigurationValidatorContext,
    provider: &str,
    key: &str,
) -> Result<(), ConfigurationValidationError> {
    if config.directives.contains_key(key) {
        req_str(config, ctx, provider, key)?;
    }
    Ok(())
}

/// Validate that each entry of a directive turns something on or off.
fn opt_flag(
    config: &ServerConfigurationBlock,
    ctx: &mut ConfigurationValidatorContext,
    key: &str,
) -> Result<(), ConfigurationValidationError> {
    ctx.used_directives.insert(key.to_string());
    config
        .directives
        .get(key)
        .into_iter()
        .flatten()
        .try_for_each(|entry| validate_flag(entry, key))
}

/// Validate that a required directive is present and its string value is one of the allowed values.
fn req_enum(
    config: &ServerConfigurationBlock,
    ctx: &mut ConfigurationValidatorContext,
    provider: &str,
    key: &str,
    allowed: &[&str],
) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
    ctx.used_directives.insert(key.to_string());
    let value = match config.get_value(key) {
        Some(ServerConfigurationValue::String(s, _)) => s.as_str(),
        Some(ServerConfigurationValue::InterpolatedString(_, _)) => {
            // Interpolated strings are validated at runtime
            return Ok(());
        }
        _ => {
            return Err(ConfigurationValidationError::from(format!(
                "Missing or invalid directive '{key}' for '{provider}' DNS provider"
            ))
            .with_span(first_entry_span(config, key)));
        }
    };
    if !allowed.contains(&value) {
        return Err(ConfigurationValidationError::from(format!(
            "Invalid value '{value}' for directive '{key}' in '{provider}' DNS provider: must be one of {}",
            allowed
                .iter()
                .map(|v| format!("'{v}'"))
                .collect::<Vec<_>>()
                .join(", ")
        ))
        .with_span(first_entry_span(config, key)));
    }
    Ok(())
}

fn add_dns_secret_best_practice_diagnostics(
    config: &ServerConfigurationBlock,
    ctx: &mut ConfigurationValidatorContext,
) {
    for (key, entries) in config.directives.iter() {
        if !is_sensitive_dns_key(key) {
            continue;
        }

        for entry in entries {
            if entry
                .args
                .iter()
                .any(|value| matches!(value, ServerConfigurationValue::String(_, _)))
            {
                ctx.add_best_practice_violation(
                    format!(
                        "`{key}` appears to contain a DNS provider secret directly in configuration; prefer environment variable interpolation or another secret-management path"
                    ),
                    entry_span(entry),
                );
            }
        }
    }
}

fn is_sensitive_dns_key(key: &str) -> bool {
    matches!(
        key,
        "access_key"
            | "access_key_id"
            | "access_key_secret"
            | "access_token"
            | "api_key"
            | "api_password"
            | "api_secret"
            | "api_token"
            | "application_key"
            | "application_secret"
            | "auth_token"
            | "client_secret"
            | "client_token"
            | "consumer_key"
            | "credentials"
            | "iam_token_b64"
            | "key"
            | "oauth_token"
            | "password"
            | "personal_access_token"
            | "private_key_password"
            | "private_key_pem"
            | "secret"
            | "secret_access_key"
            | "secret_key"
            | "security_token"
            | "session_token"
            | "token"
    )
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Arc;

    use ferric_core::config::ServerConfigurationDirectiveEntry;

    use super::*;

    /// Validates a block with string directives and `extra`.
    fn validate(
        strings: &[(&str, &str)],
        extra: Option<(&str, ServerConfigurationValue)>,
    ) -> Result<(), ConfigurationValidationError> {
        let strings = strings.iter().map(|&(name, value)| {
            let value = ServerConfigurationValue::String(value.to_string(), None);
            (name, value)
        });
        let directives: HashMap<_, _> = strings
            .chain(extra)
            .map(|(name, value)| {
                let entry = ServerConfigurationDirectiveEntry {
                    args: vec![value],
                    children: None,
                    span: None,
                };
                (name.to_string(), vec![entry])
            })
            .collect();
        let config = ServerConfigurationBlock {
            directives: Arc::new(directives.into_iter().collect()),
            ..Default::default()
        };
        let mut ctx = ConfigurationValidatorContext {
            used_directives: std::collections::HashSet::new(),
            is_global: false,
            scoped_validators: std::rc::Rc::default(),
            diagnostics: Vec::new(),
            scope: None,
        };
        DnsStalwartConfigurationValidator.validate_block(&config, &mut ctx)
    }

    // Requirement (RFC 8945 section 6): the validator refuses what the provider
    // refuses, and accepts the names of TSIG algorithms in any case.
    #[test]
    fn the_validator_checks_the_tsig_algorithm() {
        let validate_key_algorithm = |name| {
            let directives = [
                ("provider", "rfc2136"),
                ("server", "udp://192.0.2.1:53"),
                ("key_name", "acme."),
                ("key_secret", "c2VjcmV0"),
                ("key_algorithm", name),
            ];
            validate(&directives, None)
        };
        for name in ["HMAC-SHA256", "hmac-sha256", "HMAC-SHA512"] {
            assert!(validate_key_algorithm(name).is_ok(), "{name}");
        }
        for name in ["HMAC-MD5", "HMAC-SHA1", "HMAC-SHA224", "GSS"] {
            assert!(validate_key_algorithm(name).is_err(), "{name}");
        }
    }

    // Requirement: a setting that would be ignored is refused.
    #[test]
    fn optional_directives_are_checked() {
        let route53 = [
            ("provider", "route53"),
            ("access_key_id", "id"),
            ("secret_access_key", "secret"),
        ];
        let string = |text: &str| ServerConfigurationValue::String(text.to_string(), None);
        let number = || ServerConfigurationValue::Number(1, None);
        for (name, value) in [
            (
                "private_zone_only",
                ServerConfigurationValue::Boolean(true, None),
            ),
            ("region", string("eu-west-1")),
        ] {
            assert!(validate(&route53, Some((name, value))).is_ok(), "{name}");
        }
        for (name, value) in [
            ("private_zone_only", string("true")),
            ("private_zone_only", number()),
            ("region", number()),
        ] {
            assert!(validate(&route53, Some((name, value))).is_err(), "{name}");
        }
    }

    // Requirement: the validator covers the providers bunny, cloudflare, desec, digitalocean,
    // dnsimple, googlecloud, ovh, porkbun, rfc2136, route53 and spaceship, by exact name.
    #[test]
    fn provider_names_round_trip() {
        let names: Vec<&str> = DnsProviderKind::ALL
            .into_iter()
            .map(DnsProviderKind::name)
            .collect();
        assert_eq!(
            names,
            [
                "bunny",
                "cloudflare",
                "desec",
                "digitalocean",
                "dnsimple",
                "googlecloud",
                "ovh",
                "porkbun",
                "rfc2136",
                "route53",
                "spaceship",
            ]
        );
        for name in names {
            assert_eq!(
                DnsProviderKind::from_name(name).map(DnsProviderKind::name),
                Some(name)
            );
        }
        assert!(DnsProviderKind::from_name("").is_none());
        assert!(DnsProviderKind::from_name("Cloudflare").is_none());
    }
}
