use cidr::IpCidr;
use ferron_core::config::validator::{
    ConfigurationValidationError, ConfigurationValidator, entry_span, validate_flag,
    validate_single_entry,
};
use ferron_core::config::{
    ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationValue,
};

use crate::config::EVENT_THRESHOLD_DIRECTIVES;
use crate::registry::AbuseRegistryConfig;

const NON_EVENT_DIRECTIVES: &[&str] = &[
    "ban_duration",
    "error_rate_threshold",
    "allowlist",
    "log_rejections",
];

fn is_recognized_directive(name: &str) -> bool {
    NON_EVENT_DIRECTIVES.contains(&name)
        || EVENT_THRESHOLD_DIRECTIVES
            .iter()
            .any(|&(directive, _)| directive == name)
}

const THRESHOLD_DIRECTIVES: &[&str] = &["events", "window"];

const ERROR_RATE_THRESHOLD_DIRECTIVES: &[&str] = &["events", "window", "status_codes"];

#[derive(Default)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct AbuseProtectionValidator;

impl ConfigurationValidator for AbuseProtectionValidator {
    fn validate_block(
        &self,
        config: &ServerConfigurationBlock,
        ctx: &mut ferron_core::config::validator::ConfigurationValidatorContext,
    ) -> Result<(), ferron_core::config::validator::ConfigurationValidationError> {
        if let Some(entries) = config.directives.get("abuse_protection") {
            ctx.used_directives.insert("abuse_protection".to_string());
            validate_single_entry(config, "abuse_protection")?;
            for entry in entries {
                validate_flag(entry, "abuse_protection")?;
                if !entry.get_flag() {
                    ctx.add_best_practice_violation(
                        "`abuse_protection false` disables IP banning for repeated abuse events; keep it enabled unless another layer handles abusive clients",
                        entry_span(entry),
                    );
                }
                if let Some(ref children) = entry.children {
                    Self::validate_abuse_protection_block(children, ctx)?;
                }
            }
        }

        ferron_core::validate_directive!(config, ctx.used_directives, abuse_event, args(1) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::Boolean(false, _)], {});

        Ok(())
    }
}

impl AbuseProtectionValidator {
    fn validate_abuse_protection_block(
        block: &ServerConfigurationBlock,
        ctx: &mut ferron_core::config::validator::ConfigurationValidatorContext,
    ) -> Result<(), ferron_core::config::validator::ConfigurationValidationError> {
        let mut sub = std::collections::HashSet::new();

        for (directive_name, entries) in block.directives.iter() {
            if !is_recognized_directive(directive_name) {
                return Err(ConfigurationValidationError::from(format!(
                    "Invalid `{directive_name}` — unknown directive in abuse_protection block"
                ))
                .with_span(entries.first().and_then(entry_span)));
            }
        }

        if let Some(entries) = block.directives.get("ban_duration") {
            sub.insert("ban_duration".to_string());
            for entry in entries {
                Self::validate_duration_entry(entry, "ban_duration")?;
            }
        }

        if let Some(entries) = block.directives.get("log_rejections") {
            sub.insert("log_rejections".to_string());
            for entry in entries {
                if !entry.args.is_empty()
                    && entry
                        .args
                        .first()
                        .and_then(ferron_core::config::ServerConfigurationValue::as_boolean)
                        .is_none()
                {
                    return Err(ConfigurationValidationError::from(
                        "Invalid `log_rejections` — expected a boolean value",
                    )
                    .with_span(entry_span(entry)));
                }
            }
        }

        for (threshold_name, _) in EVENT_THRESHOLD_DIRECTIVES {
            if let Some(entries) = block.directives.get(threshold_name) {
                sub.insert(threshold_name.to_string());
                for entry in entries {
                    let children = Self::required_block(entry, threshold_name)?;
                    Self::validate_threshold_block(children, threshold_name)?;
                }
            }
        }

        if let Some(entries) = block.directives.get("error_rate_threshold") {
            sub.insert("error_rate_threshold".to_string());
            for entry in entries {
                let children = Self::required_block(entry, "error_rate_threshold")?;
                Self::validate_error_rate_threshold_block(children)?;
            }
        }

        if let Some(entries) = block.directives.get("allowlist") {
            sub.insert("allowlist".to_string());
            for entry in entries {
                if entry.args.is_empty() {
                    return Err(ConfigurationValidationError::from(
                        "Invalid `allowlist` — expected at least one IP or CIDR",
                    )
                    .with_span(entry_span(entry)));
                }
                for arg in &entry.args {
                    let value = arg.as_str().ok_or_else(|| {
                        ConfigurationValidationError::from(
                            "Invalid `allowlist` — expected string IP/CIDR values",
                        )
                        .with_span(entry_span(entry))
                    })?;
                    let network = value.parse::<IpCidr>().map_err(|_| {
                        ConfigurationValidationError::from(format!(
                            "Invalid `allowlist` — invalid IP or CIDR `{value}`"
                        ))
                        .with_span(entry_span(entry))
                    })?;
                    if ferron_http::client_ip::canonical_cidr(network).network_length() == 0 {
                        ctx.add_best_practice_violation(
                            "`allowlist` exempts every source address from abuse protection; restrict it to known trusted clients",
                            entry_span(entry),
                        );
                    }
                }
            }
        }

        ferron_core::check_unused_subdirectives!(
            block,
            sub,
            &mut ctx.diagnostics,
            ctx.scope.clone()
        );
        Ok(())
    }

    /// A threshold without a block would count nothing.
    fn required_block<'a>(
        entry: &'a ServerConfigurationDirectiveEntry,
        name: &str,
    ) -> Result<&'a ServerConfigurationBlock, ConfigurationValidationError> {
        entry.children.as_ref().ok_or_else(|| {
            ConfigurationValidationError::from(format!(
                "Invalid `{name}` - requires a block with `events` and `window`"
            ))
            .with_span(entry_span(entry))
        })
    }

    fn validate_threshold_block(
        block: &ServerConfigurationBlock,
        threshold_name: &str,
    ) -> Result<(), ferron_core::config::validator::ConfigurationValidationError> {
        for (directive_name, entries) in block.directives.iter() {
            if !THRESHOLD_DIRECTIVES.contains(&directive_name.as_str()) {
                return Err(ConfigurationValidationError::from(format!(
                    "Invalid `{directive_name}` — unknown directive in {threshold_name} block"
                ))
                .with_span(entries.first().and_then(entry_span)));
            }
        }

        let Some(events_entries) = block.directives.get("events") else {
            return Err(ConfigurationValidationError::from(format!(
                "Invalid `{threshold_name}` — missing required `events` directive"
            )));
        };

        for entry in events_entries {
            Self::validate_number_entry(entry, "events", 1)?;
        }

        let Some(window_entries) = block.directives.get("window") else {
            return Err(ConfigurationValidationError::from(format!(
                "Invalid `{threshold_name}` — missing required `window` directive"
            )));
        };

        for entry in window_entries {
            Self::validate_duration_entry(entry, "window")?;
        }

        Ok(())
    }

    fn validate_error_rate_threshold_block(
        block: &ServerConfigurationBlock,
    ) -> Result<(), ferron_core::config::validator::ConfigurationValidationError> {
        for (directive_name, entries) in block.directives.iter() {
            if !ERROR_RATE_THRESHOLD_DIRECTIVES.contains(&directive_name.as_str()) {
                return Err(ConfigurationValidationError::from(format!(
                    "Invalid `{directive_name}` — unknown directive in error_rate_threshold block"
                ))
                .with_span(entries.first().and_then(entry_span)));
            }
        }

        if let Some(entries) = block.directives.get("events") {
            for entry in entries {
                Self::validate_number_entry(entry, "events", 1)?;
            }
        }

        if let Some(entries) = block.directives.get("window") {
            for entry in entries {
                Self::validate_duration_entry(entry, "window")?;
            }
        }

        if let Some(entries) = block.directives.get("status_codes") {
            for entry in entries {
                if entry.args.is_empty() {
                    return Err(ConfigurationValidationError::from(
                        "Invalid `status_codes` — expected at least one status code",
                    )
                    .with_span(entry_span(entry)));
                }
                for arg in &entry.args {
                    let value = arg.as_str().ok_or_else(|| {
                        ConfigurationValidationError::from(
                            "Invalid `status_codes` — expected string status code values",
                        )
                        .with_span(entry_span(entry))
                    })?;
                    let code: u16 = value.parse().map_err(|_| {
                        ConfigurationValidationError::from(format!(
                            "Invalid `status_codes` — invalid status code `{value}`"
                        ))
                        .with_span(entry_span(entry))
                    })?;
                    if !(100..=599).contains(&code) {
                        return Err(ConfigurationValidationError::from(format!(
                            "Invalid `status_codes` — status code `{value}` must be between 100 and 599"
                        ))
                        .with_span(entry_span(entry)));
                    }
                }
            }
        }

        Ok(())
    }

    fn validate_number_entry(
        entry: &ServerConfigurationDirectiveEntry,
        name: &str,
        min: i64,
    ) -> Result<(), ferron_core::config::validator::ConfigurationValidationError> {
        let value = entry.args.first().ok_or_else(|| {
            ConfigurationValidationError::from(format!(
                "Invalid `{name}` — must be an integer value"
            ))
            .with_span(entry_span(entry))
        })?;
        let n = value.as_number().ok_or_else(|| {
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

    fn validate_duration_entry(
        entry: &ServerConfigurationDirectiveEntry,
        name: &str,
    ) -> Result<(), ferron_core::config::validator::ConfigurationValidationError> {
        let is_usable = entry
            .args
            .first()
            .and_then(ServerConfigurationValue::as_duration)
            .is_some_and(|duration| {
                (1..=AbuseRegistryConfig::MAX_DURATION_SECS).contains(&duration.as_secs())
            });
        if !is_usable {
            return Err(ConfigurationValidationError::from(format!(
                "Invalid `{name}` - must be a duration from 1 second to 100 years"
            ))
            .with_span(entry_span(entry)));
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferron_core::config::validator::ConfigurationValidatorContext;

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

    fn validate(children: ServerConfigurationBlock) -> Result<(), String> {
        warnings(children).map(drop)
    }

    fn warnings(children: ServerConfigurationBlock) -> Result<usize, String> {
        let mut ctx = ConfigurationValidatorContext {
            used_directives: std::collections::HashSet::new(),
            is_global: false,
            scoped_validators: std::rc::Rc::default(),
            diagnostics: Vec::new(),
            scope: None,
        };
        AbuseProtectionValidator
            .validate_block(&block("abuse_protection", vec![], Some(children)), &mut ctx)
            .map_err(|error| error.to_string())?;
        Ok(ctx.diagnostics.len())
    }

    #[test]
    fn the_directive_itself_takes_only_a_boolean() {
        let validate = |value| {
            let mut ctx = ConfigurationValidatorContext {
                used_directives: std::collections::HashSet::new(),
                is_global: false,
                scoped_validators: std::rc::Rc::default(),
                diagnostics: Vec::new(),
                scope: None,
            };
            let config = block("abuse_protection", vec![value], None);
            AbuseProtectionValidator.validate_block(&config, &mut ctx)
        };
        assert!(validate(ServerConfigurationValue::Boolean(false, None)).is_ok());
        assert!(validate(ServerConfigurationValue::String("false".to_owned(), None)).is_err());
    }

    #[test]
    fn an_allowlist_with_every_address_gives_a_warning() {
        for (network, expected) in [
            ("0.0.0.0/0", 1),
            ("::/0", 1),
            ("::0/0", 1),
            ("0:0:0:0:0:0:0:0/0", 1),
            ("10.0.0.0/8", 0),
        ] {
            let value = ServerConfigurationValue::String(network.to_string(), None);
            assert_eq!(
                warnings(block("allowlist", vec![value], None)),
                Ok(expected),
                "{network}"
            );
        }
    }

    #[test]
    fn a_threshold_needs_a_block() {
        for name in [
            "rate_limit_threshold",
            "brute_force_threshold",
            "custom_threshold",
            "error_rate_threshold",
        ] {
            let error = validate(block(name, vec![], None)).unwrap_err();
            assert!(error.contains(&format!("`{name}`")), "{error}");
        }
        assert_eq!(
            validate(block(
                "error_rate_threshold",
                vec![],
                Some(ServerConfigurationBlock::default())
            )),
            Ok(())
        );
    }

    #[test]
    fn durations_must_be_usable() {
        let string = |value: &str| ServerConfigurationValue::String(value.to_string(), None);
        let number = |value| ServerConfigurationValue::Number(value, None);
        for value in [string("15m"), number(1), string("36500d")] {
            assert_eq!(validate(block("ban_duration", vec![value], None)), Ok(()));
        }
        for value in [
            string("soon"),
            string("0"),
            string("0.5s"),
            string("36501d"),
            number(i64::MAX),
        ] {
            let error = validate(block("ban_duration", vec![value.clone()], None)).unwrap_err();
            assert!(error.contains("`ban_duration`"), "{error}");
            let window = block("window", vec![value], None);
            let error = validate(block("error_rate_threshold", vec![], Some(window))).unwrap_err();
            assert!(error.contains("`window`"), "{error}");
        }
    }
}
