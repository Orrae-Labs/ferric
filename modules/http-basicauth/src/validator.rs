use std::collections::HashMap;

use ferron_core::config::validator::{
    ConfigurationValidationError, ConfigurationValidator, entry_span, first_entry_span,
    validate_flag,
};
use ferron_core::config::{
    ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationValue,
};
use ferron_core::validate_directive;

use crate::brute_force::BruteForceLimits;
use crate::config::turns_login_off;

/// Recognized directives inside a `basic_auth { ... }` block.
const BASICAUTH_DIRECTIVES: &[&str] = &["realm", "users", "brute_force_protection"];

/// Recognized directives inside a `brute_force_protection { ... }` block.
const BRUTE_FORCE_DIRECTIVES: &[&str] = &["max_attempts", "lockout_duration", "window"];

#[derive(Default)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct BasicAuthValidator;

impl ConfigurationValidator for BasicAuthValidator {
    fn validate_block(
        &self,
        config: &ServerConfigurationBlock,
        ctx: &mut ferron_core::config::validator::ConfigurationValidatorContext,
    ) -> Result<(), ferron_core::config::validator::ConfigurationValidationError> {
        let is_global = ctx.is_global;
        if is_global {
            validate_directive!(config, ctx.used_directives, basic_auth_concurrency, args(1) => [ServerConfigurationValue::Number(_, _) | ServerConfigurationValue::Boolean(false, _)], {});
            if let Some(entries) = config.directives.get("basic_auth_concurrency") {
                for entry in entries {
                    if matches!(
                        entry.args.first(),
                        Some(ServerConfigurationValue::Boolean(false, _))
                    ) {
                        ctx.add_best_practice_violation(
                            "`basic_auth_concurrency false` disables the global password-verification concurrency limit; keep a bounded limit to prevent expensive hash checks from exhausting resources",
                            entry_span(entry),
                        );
                    }
                }
            }
        }

        if let Some(entries) = config.directives.get("basic_auth") {
            ctx.used_directives.insert("basic_auth".to_string());
            for entry in entries {
                if turns_login_off(entry) {
                    continue;
                }
                let is_false = matches!(
                    entry.args.first(),
                    Some(ServerConfigurationValue::Boolean(false, _))
                );
                let Some(children) = entry.children.as_ref().filter(|_| !is_false) else {
                    return Err(ConfigurationValidationError::from(
                        "Invalid `basic_auth` - expected a block with a `users` block, or `false`",
                    )
                    .with_span(entry_span(entry)));
                };
                Self::validate_basic_auth_block(children, ctx)?;
            }
        }

        Ok(())
    }
}

/// Returns `true` when `value` can be sent as an HTTP header value.
///
/// A `realm` is interpolated into an authentication challenge, so it must not
/// contain control bytes or line breaks.
#[inline]
fn is_valid_header_value(value: &str) -> bool {
    http::HeaderValue::from_str(value).is_ok()
}

impl BasicAuthValidator {
    fn validate_basic_auth_block(
        block: &ServerConfigurationBlock,
        ctx: &mut ferron_core::config::validator::ConfigurationValidatorContext,
    ) -> Result<(), ferron_core::config::validator::ConfigurationValidationError> {
        let mut used_subdirectives = std::collections::HashSet::new();

        for directive_name in block.directives.keys() {
            if !BASICAUTH_DIRECTIVES.contains(&directive_name.as_str()) {
                return Err(ConfigurationValidationError::from(format!(
                    "Invalid `{directive_name}` — unknown directive in basic_auth block. \
                     Recognized directives: realm, users, brute_force_protection"
                ))
                .with_span(first_entry_span(block, directive_name)));
            }
        }

        if let Some(entries) = block.directives.get("realm") {
            used_subdirectives.insert("realm".to_string());
            for entry in entries {
                Self::validate_single_string_entry(entry, "realm")?;
            }
        }

        let users_entries = block.directives.get("users");
        if users_entries.is_none() {
            return Err(ConfigurationValidationError::from(
                "Invalid `basic_auth` — missing required `users` block",
            )
            .with_span(block.span.clone()));
        }

        for users_entry in users_entries.into_iter().flatten() {
            if let Some(ref users_block) = users_entry.children {
                Self::validate_users_block(users_block, ctx)?;
            } else {
                return Err(ConfigurationValidationError::from(
                    "Invalid `basic_auth` — `users` must be a block form: `users {{ ... }}`",
                )
                .with_span(entry_span(users_entry)));
            }
        }
        used_subdirectives.insert("users".to_string());

        if let Some(protection_entries) = block.directives.get("brute_force_protection") {
            used_subdirectives.insert("brute_force_protection".to_string());
            for protection_entry in protection_entries {
                validate_flag(protection_entry, "brute_force_protection")?;
                let enabled = protection_entry.get_flag();
                if !enabled {
                    ctx.add_best_practice_violation(
                        "`brute_force_protection false` disables credential-guessing protection; \
                        only disable it when equivalent protection exists at another layer",
                        entry_span(protection_entry),
                    );
                }
                if let Some(ref protection_block) = protection_entry.children {
                    Self::validate_brute_force_block(protection_block, ctx)?;
                }
            }
        }

        ferron_core::check_unused_subdirectives!(
            block,
            used_subdirectives,
            &mut ctx.diagnostics,
            ctx.scope.clone()
        );
        Ok(())
    }

    fn validate_users_block(
        block: &ServerConfigurationBlock,
        ctx: &mut ferron_core::config::validator::ConfigurationValidatorContext,
    ) -> Result<(), ferron_core::config::validator::ConfigurationValidationError> {
        if block.directives.is_empty() {
            return Err(ConfigurationValidationError::from(
                "Invalid `basic_auth` — `users` block must contain at least one user",
            )
            .with_span(block.span.clone()));
        }

        for (username, entries) in block.directives.iter() {
            for entry in entries {
                Self::validate_single_string_entry(entry, &format!("user '{username}'"))?;

                if let Some(value) = entry.args.first()
                    && let Some(hash_str) = value.as_str()
                {
                    Self::validate_password_hash(hash_str, username)?;
                    if !hash_str.starts_with("$argon2id$") {
                        ctx.add_best_practice_violation(
                                format!(
                                    "Password hash for user '{username}' does not use Argon2id; prefer Argon2id for new Basic Auth credentials"
                                ),
                                entry_span(entry),
                            );
                    }
                }
            }
        }

        Ok(())
    }

    fn validate_password_hash(
        hash: &str,
        username: &str,
    ) -> Result<(), ferron_core::config::validator::ConfigurationValidationError> {
        // FIXME: this checks only the prefix, and `validate_users_block` skips
        // interpolated values, so a truncated hash or a plaintext value from the
        // environment passes validation and then fails at every login. Parse into
        // a typed hash that `password_hash::verify_password` also takes.
        #[cfg(not(feature = "fips"))]
        let is_valid = hash.starts_with("$argon2id$")
            || hash.starts_with("$argon2i$")
            || hash.starts_with("$argon2d$")
            || hash.starts_with("$pbkdf2$")
            || hash.starts_with("$pbkdf2-sha256$")
            || hash.starts_with("$pbkdf2-sha384$")
            || hash.starts_with("$pbkdf2-sha512$")
            || hash.starts_with("$scrypt$")
            || hash.starts_with("$2a$")
            || hash.starts_with("$2b$")
            || hash.starts_with("$2x$")
            || hash.starts_with("$2y$");
        // STUB: Intentional FIPS stub allowlist. Only FIPS-compliant PBKDF2 variants
        // are accepted under `fips`; the full allowlist is the `#[cfg(not(feature = "fips"))]`
        // variant above.
        #[cfg(feature = "fips")]
        let is_valid = hash.starts_with("$pbkdf2-sha256$")
            || hash.starts_with("$pbkdf2-sha384$")
            || hash.starts_with("$pbkdf2-sha512$");

        if !is_valid {
            #[cfg(not(feature = "fips"))]
            return Err(ConfigurationValidationError::from(format!(
                "Invalid `basic_auth` — password for user '{username}' must be a hashed value. \
                 Supported formats: Argon2 ($argon2id$, $argon2i$, $argon2d$), \
                 PBKDF2 ($pbkdf2$, $pbkdf2-sha256$, $pbkdf2-sha384$, $pbkdf2-sha512$), \
                 bcrypt ($2a$, $2b$, $2x$, $2y$), \
                 or scrypt ($scrypt$). \
                 Plaintext passwords are not allowed for security reasons."
            )));
            #[cfg(feature = "fips")]
            return Err(ConfigurationValidationError::from(format!(
                "Invalid `basic_auth` — password for user '{username}' must be a hashed value. \
                 Supported formats: PBKDF2 ($pbkdf2-sha256$, $pbkdf2-sha384$, $pbkdf2-sha512$). \
                 Plaintext passwords are not allowed for security reasons."
            )));
        }

        Ok(())
    }

    fn validate_brute_force_block(
        block: &ServerConfigurationBlock,
        ctx: &mut ferron_core::config::validator::ConfigurationValidatorContext,
    ) -> Result<(), ferron_core::config::validator::ConfigurationValidationError> {
        let mut used_subdirectives = std::collections::HashSet::new();

        for directive_name in block.directives.keys() {
            if !BRUTE_FORCE_DIRECTIVES.contains(&directive_name.as_str()) {
                return Err(ConfigurationValidationError::from(format!(
                    "Invalid `{directive_name}` — unknown directive in brute_force_protection block. \
                     Recognized directives: max_attempts, lockout_duration, window"
                ))
                .with_span(first_entry_span(block, directive_name)));
            }
        }

        if let Some(entries) = block.directives.get("max_attempts") {
            used_subdirectives.insert("max_attempts".to_string());
            for entry in entries {
                Self::validate_positive_number_entry(entry, "max_attempts")?;
            }
        }

        if let Some(entries) = block.directives.get("lockout_duration") {
            used_subdirectives.insert("lockout_duration".to_string());
            for entry in entries {
                Self::validate_duration_entry(entry, "lockout_duration")?;
            }
        }

        if let Some(entries) = block.directives.get("window") {
            used_subdirectives.insert("window".to_string());
            for entry in entries {
                Self::validate_duration_entry(entry, "window")?;
            }
        }

        ferron_core::check_unused_subdirectives!(
            block,
            used_subdirectives,
            &mut ctx.diagnostics,
            ctx.scope.clone()
        );
        Ok(())
    }

    fn validate_single_string_entry(
        entry: &ServerConfigurationDirectiveEntry,
        name: &str,
    ) -> Result<(), ferron_core::config::validator::ConfigurationValidationError> {
        let value = entry.args.first().ok_or_else(|| {
            ConfigurationValidationError::from(format!(
                "Invalid `basic_auth` — {name} must have a value"
            ))
            .with_span(entry_span(entry))
        })?;

        let Some(resolved) = value.as_string_with_interpolations(&HashMap::new()) else {
            return Err(ConfigurationValidationError::from(format!(
                "Invalid `basic_auth` — {name} must be a string value"
            ))
            .with_span(entry_span(entry)));
        };

        // The value is embedded in a `WWW-Authenticate` or `Proxy-Authenticate`
        // challenge, so it must be usable as a header value.
        if !is_valid_header_value(&resolved) {
            return Err(ConfigurationValidationError::from(format!(
                "Invalid `basic_auth` — {name} is not a valid authentication challenge header \
                 value; it must not contain control bytes or line breaks"
            ))
            .with_span(entry_span(entry)));
        }

        Ok(())
    }

    fn validate_positive_number_entry(
        entry: &ServerConfigurationDirectiveEntry,
        name: &str,
    ) -> Result<(), ferron_core::config::validator::ConfigurationValidationError> {
        let value = entry.args.first().ok_or_else(|| {
            ConfigurationValidationError::from(format!(
                "Invalid `basic_auth` — {name} must have a value"
            ))
            .with_span(entry_span(entry))
        })?;

        let number = value.as_number().ok_or_else(|| {
            ConfigurationValidationError::from(format!(
                "Invalid `basic_auth` — {name} must be an integer value"
            ))
            .with_span(entry_span(entry))
        })?;

        if number <= 0 {
            return Err(ConfigurationValidationError::from(format!(
                "Invalid `basic_auth` — {name} must be a positive integer"
            ))
            .with_span(entry_span(entry)));
        }

        Ok(())
    }

    fn validate_duration_entry(
        entry: &ServerConfigurationDirectiveEntry,
        name: &str,
    ) -> Result<(), ferron_core::config::validator::ConfigurationValidationError> {
        let value = entry.args.first().ok_or_else(|| {
            ConfigurationValidationError::from(format!(
                "Invalid `basic_auth` — {name} must have a value"
            ))
            .with_span(entry_span(entry))
        })?;

        // A float was never accepted here.
        let duration = match value {
            ServerConfigurationValue::Number(..) | ServerConfigurationValue::String(..) => {
                value.as_duration()
            }
            ServerConfigurationValue::Float(..)
            | ServerConfigurationValue::Boolean(..)
            | ServerConfigurationValue::InterpolatedString(..) => None,
        };
        let is_usable = duration
            .is_some_and(|d| (1..=BruteForceLimits::MAX_DURATION_SECS).contains(&d.as_secs()));
        if !is_usable {
            return Err(ConfigurationValidationError::from(format!(
                "Invalid `basic_auth` - {name} must be a duration from 1 second to 100 years \
                 (e.g., '15m', '1h', or a number of seconds)"
            ))
            .with_span(entry_span(entry)));
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use ferron_core::config::validator::ConfigurationValidatorContext;

    use super::*;

    fn directive(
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

    fn validate(config: &ServerConfigurationBlock) -> Result<(), String> {
        let mut ctx = ConfigurationValidatorContext {
            used_directives: std::collections::HashSet::new(),
            is_global: false,
            scoped_validators: std::rc::Rc::default(),
            diagnostics: Vec::new(),
            scope: None,
        };
        BasicAuthValidator
            .validate_block(config, &mut ctx)
            .map_err(|error| error.to_string())
    }

    #[test]
    fn basic_auth_needs_a_block() {
        for args in [vec![], vec![ServerConfigurationValue::Boolean(true, None)]] {
            let error = validate(&directive("basic_auth", args, None)).unwrap_err();
            assert!(error.contains("`basic_auth`"), "{error}");
        }
    }

    #[test]
    fn basic_auth_false_takes_no_block() {
        let off = || vec![ServerConfigurationValue::Boolean(false, None)];
        assert_eq!(validate(&directive("basic_auth", off(), None)), Ok(()));
        let error = validate(&directive(
            "basic_auth",
            off(),
            Some(ServerConfigurationBlock::default()),
        ))
        .unwrap_err();
        assert!(error.contains("or `false`"), "{error}");
    }

    #[test]
    fn brute_force_protection_takes_only_a_boolean() {
        let validate = |value| {
            let users = directive(
                "alice",
                vec![ServerConfigurationValue::String(
                    "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNo"
                        .to_owned(),
                    None,
                )],
                None,
            );
            let mut settings = directive("users", vec![], Some(users));
            let protection = directive("brute_force_protection", vec![value], None);
            Arc::make_mut(&mut settings.directives).extend(
                protection
                    .directives
                    .iter()
                    .map(|(name, entries)| (name.clone(), entries.clone())),
            );
            validate(&directive("basic_auth", vec![], Some(settings)))
        };
        assert_eq!(
            validate(ServerConfigurationValue::Boolean(false, None)),
            Ok(())
        );
        for value in [
            ServerConfigurationValue::String("false".to_owned(), None),
            ServerConfigurationValue::Number(0, None),
        ] {
            let error = validate(value).unwrap_err();
            assert!(error.contains("`brute_force_protection`"), "{error}");
        }
    }

    #[test]
    fn brute_force_durations_must_be_usable() {
        let string = |value: &str| ServerConfigurationValue::String(value.to_string(), None);
        let number = |value| ServerConfigurationValue::Number(value, None);
        let validate_duration = |name, value| {
            BasicAuthValidator::validate_duration_entry(
                &ServerConfigurationDirectiveEntry {
                    args: vec![value],
                    children: None,
                    span: None,
                },
                name,
            )
            .map_err(|error| error.to_string())
        };
        for name in ["lockout_duration", "window"] {
            for value in [string("15m"), string("1"), number(1), string("36500d")] {
                assert_eq!(validate_duration(name, value), Ok(()));
            }
            for value in [
                string("soon"),
                string("0"),
                string("0.5s"),
                string("-1m"),
                string("36501d"),
                number(0),
                number(-5),
                number(i64::MAX),
            ] {
                let error = validate_duration(name, value).unwrap_err();
                assert!(error.contains(name), "{error}");
            }
        }
    }
}
