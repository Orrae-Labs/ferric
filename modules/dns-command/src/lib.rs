//! External-command DNS provider for the ACME DNS-01 challenge.
//!
//! The `command` provider runs an external program for every DNS record change
//! and passes the record details through environment variables. The program must
//! exit with status `0` to signal success. This lets operators delegate DNS
//! updates to any DNS server or automation that Ferric does not support natively.

#![forbid(unsafe_code)]

mod client;

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use ferric_core::config::validator::{
    ConfigurationValidationError, ConfigurationValidator, ConfigurationValidatorContext,
    ConfigurationValidatorScopedKey, first_entry_span,
};
use ferric_core::config::{ServerConfigurationBlock, ServerConfigurationValue};
use ferric_core::config_validator_scoped_key;
use ferric_core::loader::ModuleLoader;
use ferric_core::providers::Provider;
use ferric_core::registry::RegistryBuilder;
use ferric_dns::DnsContext;

pub struct CommandDnsModuleLoader;

impl ModuleLoader for CommandDnsModuleLoader {
    fn register_providers(&mut self, registry: RegistryBuilder) -> RegistryBuilder {
        registry.with_provider::<DnsContext, _>(|| Arc::new(CommandDnsProvider))
    }

    fn register_scoped_configuration_validators(
        &mut self,
        registry: &mut HashMap<ConfigurationValidatorScopedKey, Box<dyn ConfigurationValidator>>,
    ) {
        registry.insert(
            config_validator_scoped_key!("dns", "command"),
            Box::new(CommandDnsConfigurationValidator),
        );
    }
}

/// The minimum TTL of a block without `min_ttl`.
const DEFAULT_MIN_TTL: u32 = 60;

/// The largest TTL (RFC 2181 section 8).
const MAX_TTL: u32 = i32::MAX.unsigned_abs();

/// The `min_ttl` of a `dns` block.
///
/// # Errors
///
/// Returns an error when the value is missing or is not a possible TTL.
fn min_ttl(config: &ServerConfigurationBlock) -> anyhow::Result<u32> {
    if !config.directives.contains_key("min_ttl") {
        return Ok(DEFAULT_MIN_TTL);
    }
    config
        .get_value("min_ttl")
        .and_then(ServerConfigurationValue::as_number)
        .and_then(|value| u32::try_from(value).ok())
        .filter(|value| *value <= MAX_TTL)
        .ok_or_else(|| {
            anyhow::anyhow!("Invalid `min_ttl` - expected a number of seconds from 0 to {MAX_TTL}")
        })
}

struct CommandDnsProvider;

impl Provider<DnsContext> for CommandDnsProvider {
    fn name(&self) -> &'static str {
        "command"
    }

    fn execute(&self, ctx: &mut DnsContext) -> Result<(), Box<dyn std::error::Error>> {
        let program = ctx
            .config
            .get_value("command")
            .and_then(|v| v.as_string_with_interpolations(&HashMap::new()))
            .ok_or_else(|| {
                anyhow::anyhow!("Missing or invalid `command` for 'command' DNS provider")
            })?;

        let min_ttl = min_ttl(&ctx.config)?;

        ctx.client = Some(Arc::new(client::CommandDnsClient::new(program, min_ttl)));
        Ok(())
    }
}

struct CommandDnsConfigurationValidator;

impl ConfigurationValidator for CommandDnsConfigurationValidator {
    fn validate_block(
        &self,
        config: &ServerConfigurationBlock,
        validator_ctx: &mut ConfigurationValidatorContext,
    ) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
        validator_ctx.used_directives.insert("command".to_string());
        validator_ctx.used_directives.insert("min_ttl".to_string());

        let command = config
            .get_value("command")
            .and_then(|v| v.as_string_with_interpolations(&HashMap::new()))
            .ok_or_else(|| {
                ConfigurationValidationError::from(anyhow::anyhow!(
                    "Missing or invalid `command` for 'command' DNS provider"
                ))
            })?;
        min_ttl(config).map_err(|error| {
            ConfigurationValidationError::from(error).with_span(first_entry_span(config, "min_ttl"))
        })?;

        if !Path::new(&command).is_absolute() {
            validator_ctx.add_best_practice_violation(
                    "The `command` DNS provider executes an external program; prefer an absolute, trusted path to avoid running untrusted binaries from PATH.",
                    None,
                );
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use ferric_core::config::ServerConfigurationDirectiveEntry;

    use super::*;

    /// The messages of the validator about a block with `command` and `min_ttl`.
    fn validate(
        command: &str,
        min_ttl: Option<ServerConfigurationValue>,
    ) -> Result<usize, ConfigurationValidationError> {
        let command = ServerConfigurationValue::String(command.to_string(), None);
        let config = ServerConfigurationBlock {
            directives: Arc::new(
                [("command", Some(command)), ("min_ttl", min_ttl)]
                    .into_iter()
                    .filter_map(|(name, value)| {
                        let entry = ServerConfigurationDirectiveEntry {
                            args: vec![value?],
                            children: None,
                            span: None,
                        };
                        Some((name.to_string(), vec![entry]))
                    })
                    .collect(),
            ),
            ..Default::default()
        };
        let mut ctx = ConfigurationValidatorContext {
            used_directives: std::collections::HashSet::new(),
            is_global: false,
            scoped_validators: std::rc::Rc::default(),
            diagnostics: Vec::new(),
            scope: None,
        };
        CommandDnsConfigurationValidator.validate_block(&config, &mut ctx)?;
        let mut dns_ctx = DnsContext {
            config,
            client: None,
        };
        CommandDnsProvider.execute(&mut dns_ctx).unwrap();
        assert!(dns_ctx.client.is_some());
        Ok(ctx.diagnostics.len())
    }

    // Requirement (RFC 2181 section 8): a TTL is a number from 0 to 2^31 - 1.
    // Another `min_ttl` is an error, not the default.
    #[test]
    fn an_impossible_min_ttl_is_refused() {
        let number = |value| ServerConfigurationValue::Number(value, None);
        for min_ttl in [None, Some(number(0)), Some(number(2_147_483_647))] {
            assert!(
                validate("/bin/true", min_ttl.clone()).is_ok(),
                "{min_ttl:?}"
            );
        }
        for min_ttl in [
            number(-1),
            number(2_147_483_648),
            ServerConfigurationValue::String("30".to_string(), None),
        ] {
            let error = validate("/bin/true", Some(min_ttl)).unwrap_err();
            assert!(error.to_string().contains("min_ttl"), "{error}");
        }
    }

    // Requirement: only a relative path gets the warning, also on Windows.
    #[test]
    fn only_a_relative_command_gets_a_warning() {
        let absolute = std::env::current_exe().unwrap();
        assert_eq!(validate(absolute.to_str().unwrap(), None).unwrap(), 0);
        assert_eq!(validate("dns-hook", None).unwrap(), 1);
    }
}
