use ferric_core::config::ServerConfigurationValue;
use ferric_core::config::validator::{
    ConfigurationValidationError, ConfigurationValidator, first_entry_span,
};
use ferric_core::validate_directive;
use ferric_tls::validate_tls_common;

use crate::provision::{NO_NAME, is_loopback};

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct TlsLocalConfigurationValidator;

impl ConfigurationValidator for TlsLocalConfigurationValidator {
    fn validate_block(
        &self,
        config: &ferric_core::config::ServerConfigurationBlock,
        validator_ctx: &mut ferric_core::config::validator::ConfigurationValidatorContext,
    ) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
        validate_tls_common!(config, validator_ctx);
        validate_directive!(config, validator_ctx.used_directives, cache, optional args(1) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)], {});
        crate::cache_path(config).map_err(|error| {
            ConfigurationValidationError::from(error.to_string())
                .with_span(first_entry_span(config, "cache"))
        })?;

        match scope_name(validator_ctx.scope.as_deref()) {
            ScopeName::Unknown => {}
            ScopeName::AllHosts => {
                return Err(ConfigurationValidationError::from(NO_NAME.to_string())
                    .with_span(first_entry_span(config, "provider")));
            }
            ScopeName::Host(name) if is_loopback(name) => {}
            ScopeName::Host(_) => validator_ctx.add_best_practice_violation(
                "`provider local` is intended for loopback development and testing; use ACME or manual certificates for production hostnames",
                config.span.clone(),
            ),
        }

        Ok(())
    }
}

enum ScopeName<'a> {
    /// Not the block of a host.
    Unknown,
    AllHosts,
    Host(&'a str),
}

/// Reads the host of a scope such as `http port 443 host localhost ip 127.0.0.1`.
fn scope_name(scope: Option<&str>) -> ScopeName<'_> {
    let Some(scope) = scope.filter(|scope| scope.starts_with("http ")) else {
        return ScopeName::Unknown;
    };
    let after = |word: &str| {
        let mut words = scope.split_whitespace();
        words.find(|candidate| *candidate == word)?;
        words.next()
    };
    after("host")
        .filter(|host| *host != "*")
        .or_else(|| after("ip"))
        .map_or(ScopeName::AllHosts, ScopeName::Host)
}

#[cfg(test)]
mod tests {
    use ferric_core::config::ServerConfigurationBlock;
    use ferric_core::config::validator::ConfigurationValidatorContext;

    use super::*;

    /// The number of warnings, or `None` for an error.
    fn warnings(scope: Option<&str>) -> Option<usize> {
        let mut ctx = ConfigurationValidatorContext {
            used_directives: std::collections::HashSet::new(),
            is_global: false,
            scoped_validators: std::rc::Rc::default(),
            diagnostics: Vec::new(),
            scope: scope.map(ToString::to_string),
        };
        TlsLocalConfigurationValidator
            .validate_block(&ServerConfigurationBlock::default(), &mut ctx)
            .ok()?;
        Some(ctx.diagnostics.len())
    }

    // Requirement: the local provider is for loopback hosts. Another host gives a
    // warning, and a block for all hosts is an error, as its certificate would
    // name none.
    #[test]
    fn the_host_has_to_be_a_loopback_one() {
        for (scope, expected) in [
            (None, Some(0)),
            (Some("http port 443 host localhost"), Some(0)),
            (Some("http port 443 host app.localhost"), Some(0)),
            (Some("http port 443 ip 127.0.0.1"), Some(0)),
            (Some("http port 443 ip ::1"), Some(0)),
            (Some("http unix host localhost"), Some(0)),
            (Some("http port 443 host localhost.example.com"), Some(1)),
            (Some("http port 443 host example.com"), Some(1)),
            (Some("http port 443 ip 192.0.2.1"), Some(1)),
            (Some("http port 443 host *"), None),
            (Some("http port 443"), None),
        ] {
            assert_eq!(warnings(scope), expected, "{scope:?}");
        }
    }
}
