use ferric_core::config::validator::{
    ConfigurationValidationError, ConfigurationValidator, ConfigurationValidatorContext,
    ConfigurationValidatorDiagnosticKind, entry_span, first_entry_span,
};
use ferric_core::config::{
    ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationValue,
};

use crate::config::BackendType;
use crate::key_extractor::KeyExtractor;
use crate::valkey::Server;

/// Directives allowed inside a `rate_limit_backend { ... }` block.
const BACKEND_DIRECTIVES: &[&str] = &[
    "type",
    "url",
    "ca",
    "cert",
    "key",
    "key_prefix",
    "timeout",
    "fail_open",
];

/// Directives allowed inside a `rate_limit { ... }` block.
const RATE_LIMIT_DIRECTIVES: &[&str] = &[
    "rate",
    "burst",
    "key",
    "deny_status",
    "bucket_ttl",
    "max_buckets",
    "zone",
    "throttle",
    "log_rejections",
];

/// Validator for `rate_limit` configuration blocks.
#[derive(Default)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct RateLimitValidator;

impl ConfigurationValidator for RateLimitValidator {
    fn validate_block(
        &self,
        config: &ServerConfigurationBlock,
        ctx: &mut ferric_core::config::validator::ConfigurationValidatorContext,
    ) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
        let is_global = ctx.is_global;

        if let Some(entries) = config.directives.get("rate_limit") {
            ctx.used_directives.insert("rate_limit".to_string());
            for entry in entries {
                let Some(ref children) = entry.children else {
                    return Err(ConfigurationValidationError::from(
                        "Invalid `rate_limit` - requires a block with at least `rate`",
                    )
                    .with_span(entry_span(entry)));
                };
                if !entry.args.is_empty() {
                    return Err(ConfigurationValidationError::from(
                        "Invalid `rate_limit` - expected no arguments, only a block",
                    )
                    .with_span(entry_span(entry)));
                }
                // A global block with nothing but a zone only names it for the hosts.
                let is_zone_name = is_global
                    && children.directives.contains_key("zone")
                    && children.directives.len() == 1;
                if is_zone_name {
                    Self::validate_zone_reference(children, &mut SeenDirectives::new())?;
                } else {
                    Self::validate_rate_limit_block(children, ctx)?;
                }
            }
            if !is_global {
                warn_about_unused_zone(entries, ctx);
            }
        }

        if let Some(entries) = config.directives.get("rate_limit_backend") {
            ctx.used_directives.insert("rate_limit_backend".to_string());
            for entry in entries {
                let Some(ref children) = entry.children else {
                    return Err(ConfigurationValidationError::from(
                        "Invalid `rate_limit_backend` — expected a block with `type`, `url`, `key_prefix`, `timeout` and `fail_open` directives",
                    )
                    .with_span(entry_span(entry)));
                };
                // `rate_limit_backend` as a flag without args or with no children is invalid;
                // an empty block means explicit memory defaults.
                if !entry.args.is_empty() {
                    return Err(ConfigurationValidationError::from(
                        "Invalid `rate_limit_backend` — expected no arguments, only a block",
                    )
                    .with_span(entry_span(entry)));
                }
                Self::validate_backend_block(children, ctx)?;
            }
        }

        Ok(())
    }
}

/// Reports a rule whose zone is not used, because an earlier rule of the block has another one.
fn warn_about_unused_zone(
    entries: &[ServerConfigurationDirectiveEntry],
    ctx: &mut ConfigurationValidatorContext,
) {
    let mut zones = entries.iter().filter_map(|entry| {
        let zone = entry.children.as_ref()?.get_value("zone")?.as_str()?;
        Some((zone, entry))
    });
    let Some((used, _)) = zones.next() else {
        return;
    };
    if let Some((unused, entry)) = zones.find(|(zone, _)| *zone != used) {
        ctx.add_best_practice_violation(
            format!(
                "`zone {unused}` has no effect: all `rate_limit` rules of this block use the first zone, `{used}`"
            ),
            entry_span(entry),
        );
    }
}

/// The only argument of `entry`.
///
/// # Errors
///
/// Returns an error for no argument and for several.
fn single_argument<'entry>(
    entry: &'entry ServerConfigurationDirectiveEntry,
    name: &str,
) -> Result<&'entry ServerConfigurationValue, ConfigurationValidationError> {
    let [value] = entry.args.as_slice() else {
        return Err(ConfigurationValidationError::from(format!(
            "Invalid `{name}` - expected exactly one value"
        ))
        .with_span(entry_span(entry)));
    };
    Ok(value)
}

/// Directive names seen in a block, for the unused-subdirective check.
type SeenDirectives = std::collections::HashSet<String>;

/// Backend block validation.
impl RateLimitValidator {
    fn validate_backend_block(
        block: &ServerConfigurationBlock,
        ctx: &mut ferric_core::config::validator::ConfigurationValidatorContext,
    ) -> Result<(), ConfigurationValidationError> {
        let mut sub = SeenDirectives::new();

        for directive_name in block.directives.keys() {
            if !BACKEND_DIRECTIVES.contains(&directive_name.as_str()) {
                return Err(ConfigurationValidationError::from(format!(
                    "Invalid `{directive_name}` — unknown directive in rate_limit_backend block"
                ))
                .with_span(first_entry_span(block, directive_name)));
            }
        }

        let backend_type = Self::validate_backend_type(block, &mut sub)?;
        Self::validate_backend_url(block, &mut sub)?;

        if backend_type == Some(BackendType::Valkey) && !block.directives.contains_key("url") {
            return Err(ConfigurationValidationError::from(
                "Invalid `rate_limit_backend` — `url` is required when `type valkey` is set",
            )
            .with_span(block.span.clone()));
        }

        Self::validate_backend_tls(block, &mut sub)?;

        if let Some(entries) = block.directives.get("key_prefix") {
            sub.insert("key_prefix".to_string());
            for entry in entries {
                if entry.args.len() != 1 || entry.args.first().and_then(|v| v.as_str()).is_none() {
                    return Err(ConfigurationValidationError::from(
                        "Invalid `key_prefix` — expected exactly one string argument",
                    )
                    .with_span(entry_span(entry)));
                }
            }
        }

        Self::validate_backend_timeout(block, &mut sub)?;
        Self::validate_optional_boolean(block, &mut sub, "fail_open")?;

        ferric_core::check_unused_subdirectives!(
            block,
            sub,
            &mut ctx.diagnostics,
            ctx.scope.clone()
        );
        Ok(())
    }

    /// Validate the backend `type` directive and return the last valid type.
    ///
    /// # Errors
    ///
    /// Returns an error if a `type` entry has no argument, a non-string argument,
    /// an unknown backend name, or a nested block.
    fn validate_backend_type(
        block: &ServerConfigurationBlock,
        sub: &mut SeenDirectives,
    ) -> Result<Option<BackendType>, ConfigurationValidationError> {
        let mut backend_type: Option<BackendType> = None;
        if let Some(entries) = block.directives.get("type") {
            sub.insert("type".to_string());
            for entry in entries {
                let value = single_argument(entry, "type")?;
                let type_name = value.as_str().ok_or_else(|| {
                    ConfigurationValidationError::from("Invalid `type` — must be a string value")
                        .with_span(entry_span(entry))
                })?;
                backend_type = Some(BackendType::parse(type_name).ok_or_else(|| {
                    ConfigurationValidationError::from(format!(
                        "Invalid `type` — must be one of: memory, valkey (got '{type_name}')"
                    ))
                    .with_span(entry_span(entry))
                })?);
                if entry.children.is_some() {
                    return Err(ConfigurationValidationError::from(
                        "Invalid `type` — expected a string argument, not a block",
                    )
                    .with_span(entry_span(entry)));
                }
            }
        }
        Ok(backend_type)
    }

    /// Validate the backend `url` directive.
    ///
    /// # Errors
    ///
    /// Returns an error if a `url` entry is not exactly one string, has a nested block,
    /// or can't be used.
    fn validate_backend_url(
        block: &ServerConfigurationBlock,
        sub: &mut SeenDirectives,
    ) -> Result<(), ConfigurationValidationError> {
        let Some(entries) = block.directives.get("url") else {
            return Ok(());
        };
        sub.insert("url".to_string());
        for entry in entries {
            if entry.args.len() != 1 || entry.args.first().and_then(|v| v.as_str()).is_none() {
                return Err(ConfigurationValidationError::from(
                    "Invalid `url` — expected exactly one string argument (the Valkey URL)",
                )
                .with_span(entry_span(entry)));
            }
            if entry.children.is_some() {
                return Err(ConfigurationValidationError::from(
                    "Invalid `url` — expected a string argument, not a block",
                )
                .with_span(entry_span(entry)));
            }
            if let Some(url) = entry.args.first().and_then(|v| v.as_str()) {
                Server::from_url(url).map_err(|error| {
                    ConfigurationValidationError::from(format!(
                        "Invalid `url` in `rate_limit_backend` - {error}"
                    ))
                    .with_span(entry_span(entry))
                })?;
            }
        }
        Ok(())
    }

    /// Validate the files for TLS. Whether they can be used is checked when they are read.
    ///
    /// # Errors
    ///
    /// Returns an error if an entry is not exactly one string, if the URL is not for TLS,
    /// or if only one of `cert` and `key` is there.
    fn validate_backend_tls(
        block: &ServerConfigurationBlock,
        sub: &mut SeenDirectives,
    ) -> Result<(), ConfigurationValidationError> {
        let has_tls = block
            .get_value("url")
            .and_then(ServerConfigurationValue::as_str)
            .and_then(|url| Server::from_url(url).ok())
            .is_some_and(|server| server.has_tls());
        for name in ["ca", "cert", "key"] {
            let Some(entries) = block.directives.get(name) else {
                continue;
            };
            sub.insert(name.to_string());
            for entry in entries {
                let problem = if single_argument(entry, name)?.as_str().is_none() {
                    "expected the path of a PEM file"
                } else if !has_tls {
                    "it only has an effect with a `valkeys://` URL"
                } else {
                    continue;
                };
                return Err(ConfigurationValidationError::from(format!(
                    "Invalid `{name}` in `rate_limit_backend` - {problem}"
                ))
                .with_span(entry_span(entry)));
            }
        }
        for (name, missing) in [("cert", "key"), ("key", "cert")] {
            if block.directives.contains_key(name) && !block.directives.contains_key(missing) {
                return Err(ConfigurationValidationError::from(format!(
                    "Invalid `rate_limit_backend` - `{name}` needs `{missing}` next to it"
                ))
                .with_span(first_entry_span(block, name)));
            }
        }
        Ok(())
    }

    /// Validate the backend `timeout` directive.
    ///
    /// # Errors
    ///
    /// Returns an error if a `timeout` entry is neither a positive number of
    /// milliseconds nor a duration above zero.
    fn validate_backend_timeout(
        block: &ServerConfigurationBlock,
        sub: &mut SeenDirectives,
    ) -> Result<(), ConfigurationValidationError> {
        let Some(entries) = block.directives.get("timeout") else {
            return Ok(());
        };
        sub.insert("timeout".to_string());
        for entry in entries {
            let value = single_argument(entry, "timeout")?;
            // Plain numbers are milliseconds; otherwise use shared duration parser.
            let valid = value.as_number().map_or_else(
                || {
                    value
                        .as_duration()
                        .is_some_and(|timeout| !timeout.is_zero())
                },
                |millis| millis > 0,
            );
            if !valid {
                return Err(ConfigurationValidationError::from(
                    "Invalid `timeout` — must be positive: milliseconds (like 200) or a duration (like \"2s\")",
                )
                .with_span(entry_span(entry)));
            }
        }
        Ok(())
    }

    /// Validate a directive that takes no argument or one boolean argument.
    ///
    /// # Errors
    ///
    /// Returns an error if an entry has another argument or several.
    fn validate_optional_boolean(
        block: &ServerConfigurationBlock,
        sub: &mut SeenDirectives,
        name: &str,
    ) -> Result<(), ConfigurationValidationError> {
        let Some(entries) = block.directives.get(name) else {
            return Ok(());
        };
        sub.insert(name.to_string());
        for entry in entries {
            if !matches!(
                entry.args.as_slice(),
                [] | [ServerConfigurationValue::Boolean(..)]
            ) {
                return Err(ConfigurationValidationError::from(format!(
                    "Invalid `{name}` — expected a boolean value"
                ))
                .with_span(entry_span(entry)));
            }
        }
        Ok(())
    }
}

impl RateLimitValidator {
    fn validate_rate_limit_block(
        block: &ServerConfigurationBlock,
        ctx: &mut ferric_core::config::validator::ConfigurationValidatorContext,
    ) -> Result<(), ConfigurationValidationError> {
        let mut sub = SeenDirectives::new();

        for directive_name in block.directives.keys() {
            if !RATE_LIMIT_DIRECTIVES.contains(&directive_name.as_str()) {
                return Err(ConfigurationValidationError::from(format!(
                    "Invalid `{directive_name}` — unknown directive in rate_limit block"
                ))
                .with_span(first_entry_span(block, directive_name)));
            }
        }

        let Some(rate_entries) = block.directives.get("rate") else {
            return Err(ConfigurationValidationError::from(
                "Invalid `rate_limit` — missing required `rate` directive",
            )
            .with_span(block.span.clone()));
        };
        for entry in rate_entries {
            Self::validate_number_entry(entry, "rate", 1)?;
        }
        sub.insert("rate".to_string());

        Self::validate_number_directive(block, &mut sub, "burst", 0)?;
        Self::validate_key(block, ctx, &mut sub)?;
        Self::validate_deny_status(block, &mut sub)?;
        Self::validate_bucket_ttl(block, &mut sub)?;
        Self::validate_number_directive(block, &mut sub, "max_buckets", 1)?;
        Self::validate_optional_boolean(block, &mut sub, "throttle")?;
        Self::validate_optional_boolean(block, &mut sub, "log_rejections")?;
        Self::validate_zone_reference(block, &mut sub)?;

        ferric_core::check_unused_subdirectives!(
            block,
            sub,
            &mut ctx.diagnostics,
            ctx.scope.clone()
        );
        Ok(())
    }

    /// Validate the `key` directive of a `rate_limit` block.
    ///
    /// # Errors
    ///
    /// Returns an error if a `key` argument is not a string or not a known key type.
    fn validate_key(
        block: &ServerConfigurationBlock,
        ctx: &mut ferric_core::config::validator::ConfigurationValidatorContext,
        sub: &mut SeenDirectives,
    ) -> Result<(), ConfigurationValidationError> {
        let Some(entries) = block.directives.get("key") else {
            return Ok(());
        };
        sub.insert("key".to_string());
        for entry in entries {
            let key_str = single_argument(entry, "key")?.as_str().ok_or_else(|| {
                ConfigurationValidationError::from("Invalid `key` — must be a string value")
                    .with_span(entry_span(entry))
            })?;
            let Some(key) = KeyExtractor::parse(key_str) else {
                return Err(ConfigurationValidationError::from(format!(
                    "Invalid `key` — must be one of: remote_address, uri, request.header.<name> (got '{key_str}')"
                ))
                .with_span(entry_span(entry)));
            };
            if let KeyExtractor::Header(name) = key
                && [http::header::FORWARDED.as_str(), "x-forwarded-for"].contains(&name.as_str())
            {
                ctx.diagnostics.push(ctx.create_diagnostic(
                    ConfigurationValidatorDiagnosticKind::SecurityWarning,
                    format!(
                        "`key {key_str}` limits by the text of the header, which clients can choose and in which a proxy can add the same line for all of them; use `client_ip_from_header` and `key remote_address` instead"
                    ),
                    entry_span(entry),
                ));
            }
        }
        Ok(())
    }

    /// Validate the `deny_status` directive of a `rate_limit` block.
    ///
    /// # Errors
    ///
    /// Returns an error if a `deny_status` argument is not an integer in 100-599.
    fn validate_deny_status(
        block: &ServerConfigurationBlock,
        sub: &mut SeenDirectives,
    ) -> Result<(), ConfigurationValidationError> {
        let Some(entries) = block.directives.get("deny_status") else {
            return Ok(());
        };
        sub.insert("deny_status".to_string());
        for entry in entries {
            let status = single_argument(entry, "deny_status")?.as_number();
            if !status.is_some_and(|status| (100..=599).contains(&status)) {
                return Err(ConfigurationValidationError::from(
                    "Invalid `deny_status` — must be a valid HTTP status code (100-599)",
                )
                .with_span(entry_span(entry)));
            }
        }
        Ok(())
    }

    /// Validate the `bucket_ttl` directive of a `rate_limit` block.
    ///
    /// # Errors
    ///
    /// Returns an error if an entry is not one duration of at least a second.
    fn validate_bucket_ttl(
        block: &ServerConfigurationBlock,
        sub: &mut SeenDirectives,
    ) -> Result<(), ConfigurationValidationError> {
        let Some(entries) = block.directives.get("bucket_ttl") else {
            return Ok(());
        };
        sub.insert("bucket_ttl".to_string());
        for entry in entries {
            let ttl = single_argument(entry, "bucket_ttl")?.as_duration();
            if ttl.is_none_or(|ttl| ttl.as_secs() == 0) {
                return Err(ConfigurationValidationError::from(
                    "Invalid `bucket_ttl` - must be at least 1 second (like 600 or \"10m\")",
                )
                .with_span(entry_span(entry)));
            }
        }
        Ok(())
    }

    /// Validate the `zone` directive of a `rate_limit` block.
    ///
    /// # Errors
    ///
    /// Returns an error if a `zone` entry has a nested block or is not exactly one string.
    fn validate_zone_reference(
        block: &ServerConfigurationBlock,
        sub: &mut SeenDirectives,
    ) -> Result<(), ConfigurationValidationError> {
        let Some(entries) = block.directives.get("zone") else {
            return Ok(());
        };
        sub.insert("zone".to_string());
        for entry in entries {
            if entry.children.is_some() {
                return Err(ConfigurationValidationError::from(
                    "Invalid `zone` — expected a string argument, not a block",
                )
                .with_span(entry_span(entry)));
            }
            if entry.args.len() != 1 {
                return Err(ConfigurationValidationError::from(
                    "Invalid `zone` — expected exactly one string argument (the zone name)",
                )
                .with_span(entry_span(entry)));
            }
            if entry.args.first().and_then(|v| v.as_str()).is_none() {
                return Err(ConfigurationValidationError::from(
                    "Invalid `zone` — expected a string value",
                )
                .with_span(entry_span(entry)));
            }
        }
        Ok(())
    }

    /// Validate every entry of an optional number directive with [`Self::validate_number_entry`].
    ///
    /// # Errors
    ///
    /// Returns the first entry error.
    fn validate_number_directive(
        block: &ServerConfigurationBlock,
        sub: &mut SeenDirectives,
        name: &str,
        min: i64,
    ) -> Result<(), ConfigurationValidationError> {
        let Some(entries) = block.directives.get(name) else {
            return Ok(());
        };
        sub.insert(name.to_string());
        for entry in entries {
            Self::validate_number_entry(entry, name, min)?;
        }
        Ok(())
    }

    /// Validate that an entry has exactly one number argument >= `min`.
    fn validate_number_entry(
        entry: &ServerConfigurationDirectiveEntry,
        name: &str,
        min: i64,
    ) -> Result<(), ConfigurationValidationError> {
        let n = single_argument(entry, name)?.as_number().ok_or_else(|| {
            ConfigurationValidationError::from(format!(
                "Invalid `{name}` — must be an integer value"
            ))
            .with_span(entry_span(entry))
        })?;
        if n < min {
            return Err(ConfigurationValidationError::from(format!(
                "Invalid `{name}` — must be >= {min}"
            ))
            .with_span(entry_span(entry)));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustc_hash::FxHashMap;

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

    fn validate(config: &ServerConfigurationBlock, is_global: bool) -> Result<(), String> {
        warnings(config, is_global).map(drop)
    }

    /// The messages of the diagnostics.
    fn warnings(config: &ServerConfigurationBlock, is_global: bool) -> Result<Vec<String>, String> {
        let mut ctx = ConfigurationValidatorContext {
            used_directives: std::collections::HashSet::new(),
            is_global,
            scoped_validators: std::rc::Rc::default(),
            diagnostics: Vec::new(),
            scope: None,
        };
        RateLimitValidator
            .validate_block(config, &mut ctx)
            .map_err(|error| error.to_string())?;
        Ok(ctx.diagnostics.into_iter().map(|d| d.message).collect())
    }

    // Requirement: `ferric doctor` tells that a zone of a block is not used.
    #[test]
    fn a_second_zone_in_a_block_is_reported() {
        for (zones, reports) in [
            (&["a"][..], 0),
            (&["a", "a"], 0),
            (&["a", "b"], 1),
            (&["a", "a", "b", "c"], 1),
        ] {
            let rules = zones.iter().map(|zone| {
                let rate = block(
                    "rate",
                    vec![ServerConfigurationValue::Number(1, None)],
                    None,
                );
                let zone = ServerConfigurationValue::String((*zone).to_owned(), None);
                let mut rule = (*block("zone", vec![zone], None).directives).clone();
                rule.extend((*rate.directives).clone());
                ServerConfigurationDirectiveEntry {
                    children: Some(ServerConfigurationBlock {
                        directives: std::sync::Arc::new(rule),
                        ..ServerConfigurationBlock::default()
                    }),
                    ..ServerConfigurationDirectiveEntry::default()
                }
            });
            let directives = std::iter::once(("rate_limit".to_owned(), rules.collect()));
            let config = ServerConfigurationBlock {
                directives: std::sync::Arc::new(directives.collect()),
                ..ServerConfigurationBlock::default()
            };
            assert_eq!(
                warnings(&config, false).unwrap().len(),
                reports,
                "{zones:?}"
            );
        }
    }

    // Requirement: `ferric validate` tells that the lines of a header with
    // client addresses are no good keys.
    #[test]
    fn a_header_with_client_addresses_as_key_is_reported() {
        for (key, warned) in [
            ("request.header.X-Forwarded-For", true),
            ("request.header.forwarded", true),
            ("request.header.X-Api-Key", false),
            ("remote_address", false),
        ] {
            let mut rule = FxHashMap::default();
            for (name, value) in [
                ("rate", ServerConfigurationValue::Number(1, None)),
                (
                    "key",
                    ServerConfigurationValue::String(key.to_string(), None),
                ),
            ] {
                let entry = ServerConfigurationDirectiveEntry {
                    args: vec![value],
                    children: None,
                    span: None,
                };
                rule.insert(name.to_string(), vec![entry]);
            }
            let rule = ServerConfigurationBlock {
                directives: std::sync::Arc::new(rule),
                ..Default::default()
            };
            let config = block("rate_limit", vec![], Some(rule));
            for is_global in [false, true] {
                let messages = warnings(&config, is_global).unwrap();
                let is_reported = messages
                    .iter()
                    .any(|message| message.contains("`client_ip_from_header`"));
                assert_eq!(is_reported, warned, "{key}: {messages:?}");
            }
        }
    }

    /// A `rate_limit` block with these directives.
    fn rule(directives: &[(&str, &[ServerConfigurationValue])]) -> ServerConfigurationBlock {
        let directives = directives.iter().map(|(name, args)| {
            let entry = ServerConfigurationDirectiveEntry {
                args: args.to_vec(),
                ..ServerConfigurationDirectiveEntry::default()
            };
            ((*name).to_string(), vec![entry])
        });
        let children = ServerConfigurationBlock {
            directives: std::sync::Arc::new(directives.collect()),
            ..ServerConfigurationBlock::default()
        };
        block("rate_limit", vec![], Some(children))
    }

    // Requirement: a value that Ferric would ignore or replace is an error, in a global block
    // with a zone as well.
    #[test]
    fn every_directive_takes_one_usable_value() {
        let number = |number| ServerConfigurationValue::Number(number, None);
        let string = |text: &str| ServerConfigurationValue::String(text.to_string(), None);
        let is_on = || ServerConfigurationValue::Boolean(true, None);
        for (name, args, is_valid) in [
            ("burst", vec![number(5)], true),
            ("burst", vec![number(5), number(6)], false),
            ("bucket_ttl", vec![number(600)], true),
            ("bucket_ttl", vec![string("10m")], true),
            ("bucket_ttl", vec![string("soon")], false),
            ("bucket_ttl", vec![number(0)], false),
            ("key", vec![], false),
            ("key", vec![string("uri"), string("uri")], false),
            ("deny_status", vec![], false),
            ("deny_status", vec![number(9999)], false),
            ("deny_status", vec![number(503)], true),
            ("throttle", vec![], true),
            ("throttle", vec![is_on(), is_on()], false),
            ("unknown", vec![], false),
        ] {
            let rate = [number(1)];
            let zone = [string("a")];
            let without_zone = rule(&[("rate", &rate), (name, &args)]);
            let with_zone = rule(&[("rate", &rate), ("zone", &zone), (name, &args)]);
            for config in [without_zone, with_zone] {
                for is_global in [false, true] {
                    let result = validate(&config, is_global);
                    assert_eq!(result.is_ok(), is_valid, "{name} {args:?} {result:?}");
                }
            }
        }
        // Only a global block can name a zone without a rule.
        let zone = rule(&[("zone", &[string("a")])]);
        assert!(validate(&zone, true).is_ok());
        assert!(validate(&zone, false).is_err());
        let zone_without_rate = rule(&[("zone", &[string("a")]), ("burst", &[number(5)])]);
        assert!(validate(&zone_without_rate, true).is_err());
    }

    // Requirement: a timeout of zero would make every check fail.
    #[test]
    fn a_backend_timeout_is_positive() {
        let number = |number| ServerConfigurationValue::Number(number, None);
        let string = |text: &str| ServerConfigurationValue::String(text.to_string(), None);
        for (args, is_valid) in [
            (vec![number(200)], true),
            (vec![string("2s")], true),
            (vec![number(0)], false),
            (vec![string("0s")], false),
            (vec![number(200), number(300)], false),
            (vec![], false),
        ] {
            let children = block("timeout", args.clone(), None);
            let config = block("rate_limit_backend", vec![], Some(children));
            assert_eq!(validate(&config, true).is_ok(), is_valid, "{args:?}");
        }
    }

    #[test]
    fn rate_limit_needs_a_block() {
        let number = ServerConfigurationValue::Number(100, None);
        for is_global in [false, true] {
            for args in [vec![], vec![number.clone()]] {
                let error = validate(&block("rate_limit", args, None), is_global).unwrap_err();
                assert!(error.contains("`rate_limit`"), "{error}");
            }
            let rate = block("rate", vec![number.clone()], None);
            let config = block("rate_limit", vec![], Some(rate.clone()));
            assert_eq!(validate(&config, is_global), Ok(()));
            let config = block("rate_limit", vec![number.clone()], Some(rate));
            assert!(validate(&config, is_global).is_err());
        }
    }

    // Requirement: a URL that the Valkey client cannot use is refused.
    #[test]
    fn accepted_url_schemes_work_and_others_are_refused() {
        let validate_url = |url: &str| {
            let url = ServerConfigurationValue::String(url.to_string(), None);
            let children = block("url", vec![url], None);
            validate(&block("rate_limit_backend", vec![], Some(children)), true)
        };
        for url in ["valkey://127.0.0.1:6379/0", "valkeys://cache"] {
            assert_eq!(validate_url(url), Ok(()));
        }
        for url in ["http://cache", "valkey://127.0.0.1:port"] {
            let error = validate_url(url).unwrap_err();
            assert!(error.contains("`url`"), "{error}");
        }
    }

    // Requirement: settings for TLS that would have no effect are refused.
    #[test]
    fn tls_files_need_a_url_for_tls_and_their_counterpart() {
        let validate_files = |url: &str, names: &[&str]| {
            let string = |text: &str| ServerConfigurationValue::String(text.to_string(), None);
            let mut children = block("url", vec![string(url)], None);
            for name in names {
                let file = block(name, vec![string("/file.pem")], None);
                std::sync::Arc::make_mut(&mut children.directives)
                    .extend((*file.directives).clone());
            }
            validate(&block("rate_limit_backend", vec![], Some(children)), true)
        };
        for names in [&["ca"][..], &["cert", "key"], &["ca", "cert", "key"]] {
            assert_eq!(validate_files("valkeys://cache", names), Ok(()));
            let error = validate_files("valkey://cache", names).unwrap_err();
            assert!(error.contains("`valkeys://`"), "{error}");
        }
        for name in ["cert", "key"] {
            let error = validate_files("valkeys://cache", &[name]).unwrap_err();
            assert!(error.contains("next to it"), "{error}");
        }
    }
}
