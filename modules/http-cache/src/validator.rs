use cidr::IpCidr;
use ferric_core::config::parse_duration;
use ferric_core::config::validator::{
    ConfigurationValidationError, ConfigurationValidator, entry_span, validate_flag,
};
use ferric_core::config::{
    ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationValue,
};
use http::header::HeaderName;

use crate::config::MIN_PERSIST_INTERVAL;

const CACHE_DIRECTIVES: &[&str] = &[
    "max_response_size",
    "litespeed_override_cache_control",
    "emit_litespeed_headers",
    "purge_method",
    "purge_allowed_ips",
    "purge_propagation",
    "vary",
    "vary_cookies",
    "ignore",
    "ignore_request_cache_control",
    "enable_stale_while_revalidate",
    "enable_stale_if_error",
    "coalesce_timeout",
    "zone",
    "max_entries",
    "persist",
    "persist_interval",
    "persist_private",
];

#[derive(Clone, Copy)]
enum CacheBlockScope {
    Global,
    Host { has_basic_auth: bool },
}

impl CacheBlockScope {
    const fn has_basic_auth(self) -> bool {
        match self {
            Self::Global => false,
            Self::Host { has_basic_auth } => has_basic_auth,
        }
    }

    const fn defines_zones(self) -> bool {
        match self {
            Self::Global => true,
            Self::Host { has_basic_auth: _ } => false,
        }
    }
}

#[derive(Default)]
pub struct HttpCacheConfigurationValidator;

impl ConfigurationValidator for HttpCacheConfigurationValidator {
    #[inline]
    fn validate_block(
        &self,
        config: &ServerConfigurationBlock,
        ctx: &mut ferric_core::config::validator::ConfigurationValidatorContext,
    ) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
        let is_global = ctx.is_global;
        validate_single_purge_propagation(config)?;
        let used_directives = &mut ctx.used_directives;
        if is_global {
            if let Some(entries) = config.directives.get("cache") {
                used_directives.insert("cache".to_string());
                for entry in entries {
                    if !entry.args.is_empty() {
                        return Err(ConfigurationValidationError::from(
                            "Invalid `cache` - global cache configuration only supports block form",
                        )
                        .with_span(entry_span(entry)));
                    }

                    let Some(children) = &entry.children else {
                        return Err(ConfigurationValidationError::from(
                            "Invalid `cache` - global cache configuration requires a block",
                        )
                        .with_span(entry_span(entry)));
                    };

                    validate_cache_block(children, ctx, CacheBlockScope::Global)?;
                    if !children.directives.contains_key("max_entries") {
                        return Err(ConfigurationValidationError::from(
                            "Invalid `cache` - global cache configuration requires `max_entries`",
                        )
                        .with_span(children.span.clone()));
                    }

                    if let Some(nested_entries) = children.directives.get("max_entries") {
                        for nested_entry in nested_entries {
                            validate_single_non_negative_integer(nested_entry, "max_entries")?;
                        }
                    }

                    if let Some(zone_entries) = children.directives.get("zone") {
                        for zone_entry in zone_entries {
                            validate_global_zone_block(zone_entry, ctx)?;
                        }
                    }
                }
            }
            return Ok(());
        }

        if let Some(entries) = config.directives.get("cache") {
            used_directives.insert("cache".to_string());
            for entry in entries {
                if let Some(children) = &entry.children {
                    if !entry.args.is_empty() {
                        return Err(ConfigurationValidationError::from(
                            "Invalid `cache` - block form does not accept boolean arguments",
                        )
                        .with_span(entry_span(entry)));
                    }

                    validate_cache_block(
                        children,
                        ctx,
                        CacheBlockScope::Host {
                            has_basic_auth: config.directives.contains_key("basic_auth"),
                        },
                    )?;
                } else {
                    if entry.args.len() > 1 {
                        return Err(ConfigurationValidationError::from(
                            "Invalid `cache` - expected at most one boolean argument",
                        )
                        .with_span(entry_span(entry)));
                    }
                    if let Some(value) = entry.args.first()
                        && value.as_boolean().is_none()
                    {
                        return Err(ConfigurationValidationError::from(
                            "Invalid `cache` - expected a boolean value",
                        )
                        .with_span(entry_span(entry)));
                    }
                }
            }
        }

        Ok(())
    }
}

fn validate_cache_block(
    block: &ServerConfigurationBlock,
    ctx: &mut ferric_core::config::validator::ConfigurationValidatorContext,
    scope: CacheBlockScope,
) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
    let mut sub = std::collections::HashSet::new();

    for allowed in CACHE_DIRECTIVES {
        if let Some(entries) = block.directives.get(*allowed) {
            sub.insert(allowed.to_string());
            if *allowed == "purge_propagation" || *allowed == "zone" {
                continue;
            }
            for entry in entries {
                if entry.children.is_some() {
                    return Err(ConfigurationValidationError::from(format!(
                        "Invalid `{allowed}` - nested blocks are not supported"
                    ))
                    .with_span(entry_span(entry)));
                }
            }
        }
    }

    ferric_core::check_unused_subdirectives!(block, sub, &mut ctx.diagnostics, ctx.scope.clone());

    validate_size_and_policy_directives(block, ctx)?;
    validate_purge_access_directives(block, ctx, scope)?;
    validate_header_list_directives(block)?;
    validate_propagation_zone_and_persist_directives(block, ctx, scope)
}

fn validate_size_and_policy_directives(
    block: &ServerConfigurationBlock,
    ctx: &mut ferric_core::config::validator::ConfigurationValidatorContext,
) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
    if let Some(entries) = block.directives.get("max_entries") {
        for entry in entries {
            validate_single_non_negative_integer(entry, "max_entries")?;
        }
    }

    if let Some(entries) = block.directives.get("max_response_size") {
        for entry in entries {
            validate_single_non_negative_integer(entry, "max_response_size")?;
        }
    }

    if let Some(entries) = block.directives.get("coalesce_timeout") {
        for entry in entries {
            validate_single_non_negative_integer(entry, "coalesce_timeout")?;
        }
    }

    if let Some(entries) = block.directives.get("litespeed_override_cache_control") {
        for entry in entries {
            validate_flag(entry, "litespeed_override_cache_control")?;
            if entry.get_flag() {
                ctx.add_best_practice_violation(
                    "`litespeed_override_cache_control` makes LiteSpeed cache headers override standard HTTP cache policy; enable it only for applications that require LiteSpeed-compatible semantics",
                    entry_span(entry),
                );
            }
        }
    }

    if let Some(entries) = block.directives.get("ignore_request_cache_control") {
        for entry in entries {
            validate_flag(entry, "ignore_request_cache_control")?;
            if entry.get_flag() {
                ctx.add_best_practice_violation(
                    "`ignore_request_cache_control` is enabled - cache policy will be ignored based on request headers",
                    entry_span(entry),
                );
            }
        }
    }

    for name in [
        "emit_litespeed_headers",
        "enable_stale_while_revalidate",
        "enable_stale_if_error",
    ] {
        for entry in block.directives.get(name).into_iter().flatten() {
            validate_flag(entry, name)?;
        }
    }

    Ok(())
}

fn validate_purge_access_directives(
    block: &ServerConfigurationBlock,
    ctx: &mut ferric_core::config::validator::ConfigurationValidatorContext,
    scope: CacheBlockScope,
) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
    if let Some(entries) = block.directives.get("purge_method") {
        for entry in entries {
            validate_flag(entry, "purge_method")?;
            if entry.get_flag()
                && !scope.has_basic_auth()
                && !block.directives.contains_key("purge_allowed_ips")
            {
                ctx.add_best_practice_violation(
                    "`purge_method` is enabled without `purge_allowed_ips` or a `basic_auth` block in the same scope; add an explicit purge access control before relying on cache purging",
                    entry_span(entry),
                );
            }
        }
    }

    if let Some(entries) = block.directives.get("purge_allowed_ips") {
        validate_cidr_list(entries, "purge_allowed_ips")?;
        for entry in entries {
            for arg in &entry.args {
                if arg
                    .as_str()
                    .and_then(|value| value.parse::<IpCidr>().ok())
                    .is_some_and(|network| network.network_length() == 0)
                {
                    ctx.add_best_practice_violation(
                        "`purge_allowed_ips` allows every source address; restrict cache purging to trusted operators or internal networks",
                        entry_span(entry),
                    );
                }
            }
        }
    }

    Ok(())
}

fn validate_header_list_directives(
    block: &ServerConfigurationBlock,
) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
    if let Some(entries) = block.directives.get("vary") {
        validate_header_name_list(entries, "vary")?;
    }

    if let Some(entries) = block.directives.get("ignore") {
        validate_header_name_list(entries, "ignore")?;
    }

    for entry in block.directives.get("vary_cookies").into_iter().flatten() {
        validate_cookie_names(entry, "vary_cookies")?;
    }

    Ok(())
}

/// A name that no cookie can have would leave the cookie out of the cache key, so
/// that clients with different values share a response.
fn validate_cookie_names(
    entry: &ServerConfigurationDirectiveEntry,
    directive: &str,
) -> Result<(), ConfigurationValidationError> {
    let invalid = |reason: &str| {
        Err(
            ConfigurationValidationError::from(format!("Invalid `{directive}` - {reason}"))
                .with_span(entry_span(entry)),
        )
    };
    if entry.args.is_empty() {
        return invalid("expected at least one cookie name");
    }
    for arg in &entry.args {
        let Some(name) = arg.as_str() else {
            return invalid("expected string values");
        };
        if name.is_empty()
            || name.contains(|c: char| c.is_whitespace() || c.is_control() || "=;,".contains(c))
        {
            return invalid(&format!("`{}` is not a cookie name", name.escape_debug()));
        }
    }
    Ok(())
}

/// Refuses a `purge_propagation` in another `cache` block of `config`, as only one of them would
/// count and the `shared_secret` of the other one would be lost.
fn validate_single_purge_propagation(
    config: &ServerConfigurationBlock,
) -> Result<(), ConfigurationValidationError> {
    let cache_blocks = config.directives.get("cache").into_iter().flatten();
    let mut propagations = cache_blocks
        .filter_map(|cache| cache.children.as_ref())
        .filter_map(|children| children.directives.get("purge_propagation"))
        .flatten();
    propagations.nth(1).map_or(Ok(()), |second| {
        Err(ConfigurationValidationError::from(
            "Invalid directive 'purge_propagation': only one `purge_propagation` block is allowed in all `cache` blocks here; put all settings in it",
        )
        .with_span(entry_span(second)))
    })
}

fn validate_propagation_zone_and_persist_directives(
    block: &ServerConfigurationBlock,
    ctx: &mut ferric_core::config::validator::ConfigurationValidatorContext,
    scope: CacheBlockScope,
) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
    if let Some(entries) = block.directives.get("purge_propagation") {
        for entry in entries {
            if let Some(children) = &entry.children {
                validate_purge_propagation_block(children, ctx)?;
            } else {
                return Err(ConfigurationValidationError::from(
                    "Invalid `purge_propagation` - expected a block with nested directives",
                )
                .with_span(entry_span(entry)));
            }
        }
    }

    if let Some(entries) = block.directives.get("zone") {
        for entry in entries {
            if !scope.defines_zones() && entry.children.is_some() {
                return Err(ConfigurationValidationError::from(
                    "Invalid `zone` - expected a string argument, not a block",
                )
                .with_span(entry_span(entry)));
            }
            if entry.args.len() != 1 {
                return Err(ConfigurationValidationError::from(
                    "Invalid `zone` - expected exactly one string argument (the zone name)",
                )
                .with_span(entry_span(entry)));
            }
            if entry.args.first().and_then(|v| v.as_str()).is_none() {
                return Err(ConfigurationValidationError::from(
                    "Invalid `zone` - expected a string value",
                )
                .with_span(entry_span(entry)));
            }
        }
    }

    validate_persist_directives(block, ctx)
}

fn validate_persist_directives(
    block: &ServerConfigurationBlock,
    ctx: &mut ferric_core::config::validator::ConfigurationValidatorContext,
) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
    if let Some(entries) = block.directives.get("persist") {
        for entry in entries {
            validate_persist_dir(entry)?;
        }
    }

    if let Some(entries) = block.directives.get("persist_interval") {
        for entry in entries {
            validate_persist_interval(entry)?;
        }
    }

    if let Some(entries) = block.directives.get("persist_private") {
        for entry in entries {
            validate_flag(entry, "persist_private")?;
            if entry.get_flag() {
                ctx.add_best_practice_violation(
                    "`persist_private` writes private cache entries to disk; make sure the persistence directory is protected and required by your privacy policy",
                    entry_span(entry),
                );
            }
        }
    }

    Ok(())
}

const PURGE_PROPAGATION_DIRECTIVES: &[&str] = &["control_plane_url", "shared_secret", "node_id"];

fn validate_purge_propagation_block(
    block: &ServerConfigurationBlock,
    ctx: &mut ferric_core::config::validator::ConfigurationValidatorContext,
) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
    let mut sub = std::collections::HashSet::new();

    for allowed in PURGE_PROPAGATION_DIRECTIVES {
        if let Some(entries) = block.directives.get(*allowed) {
            sub.insert(allowed.to_string());
            for entry in entries {
                if entry.children.is_some() {
                    return Err(ConfigurationValidationError::from(format!(
                        "Invalid `{allowed}` - nested blocks are not supported"
                    ))
                    .with_span(entry_span(entry)));
                }
                if entry.args.len() != 1 {
                    return Err(ConfigurationValidationError::from(format!(
                        "Invalid `{allowed}` - expected exactly one string argument"
                    ))
                    .with_span(entry_span(entry)));
                }
                if entry.args.first().and_then(|v| v.as_str()).is_none() {
                    return Err(ConfigurationValidationError::from(format!(
                        "Invalid `{allowed}` - expected a string value"
                    ))
                    .with_span(entry_span(entry)));
                }
            }
        }
    }

    ferric_core::check_unused_subdirectives!(block, sub, &mut ctx.diagnostics, ctx.scope.clone());

    if let Some(entries) = block.directives.get("shared_secret") {
        for entry in entries {
            if entry
                .args
                .first()
                .and_then(|value| value.as_str())
                .is_some_and(|secret| secret.trim().is_empty())
            {
                return Err(ConfigurationValidationError::from(
                    "Invalid `shared_secret` - the secret must not be empty",
                )
                .with_span(entry_span(entry)));
            }
        }
    }

    if let Some(entries) = block.directives.get("control_plane_url") {
        for entry in entries {
            if let Some(url) = entry.args.first().and_then(|v| v.as_str())
                && !url
                    .split_once("://")
                    .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("https"))
            {
                ctx.add_best_practice_violation(
                    "`control_plane_url` should use HTTPS in production environments",
                    entry_span(entry),
                );
            }
        }
    }

    if block.directives.contains_key("control_plane_url")
        && !block.directives.contains_key("shared_secret")
    {
        ctx.add_best_practice_violation(
            "`purge_propagation` has `control_plane_url` but no `shared_secret`; add a shared secret to authenticate purge webhooks",
            None,
        );
    }

    Ok(())
}

fn validate_persist_dir(
    entry: &ServerConfigurationDirectiveEntry,
) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
    if entry.args.len() != 1 {
        return Err(ConfigurationValidationError::from(
            "Invalid `persist` - expected exactly one string argument (the directory path)",
        )
        .with_span(entry_span(entry)));
    }
    if entry.args.first().and_then(|v| v.as_str()).is_none() {
        return Err(ConfigurationValidationError::from(
            "Invalid `persist` - expected a string value",
        )
        .with_span(entry_span(entry)));
    }
    Ok(())
}

fn validate_persist_interval(
    entry: &ServerConfigurationDirectiveEntry,
) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
    if entry.args.len() != 1 {
        return Err(ConfigurationValidationError::from(
            "Invalid `persist_interval` - expected exactly one duration argument",
        )
        .with_span(entry_span(entry)));
    }
    let value = entry.args.first().and_then(|v| v.as_str()).ok_or_else(|| {
        ConfigurationValidationError::from(
            "Invalid `persist_interval` - expected a duration string",
        )
        .with_span(entry_span(entry))
    })?;
    let duration = parse_duration(value).map_err(|parse_err| {
        ConfigurationValidationError::from(format!(
            "Invalid `persist_interval` duration: {parse_err}"
        ))
        .with_span(entry_span(entry))
    })?;
    if duration < MIN_PERSIST_INTERVAL {
        return Err(ConfigurationValidationError::from(format!(
            "Invalid `persist_interval` - minimum is {} second(s)",
            MIN_PERSIST_INTERVAL.as_secs()
        ))
        .with_span(entry_span(entry)));
    }
    Ok(())
}

fn validate_single_non_negative_integer(
    entry: &ServerConfigurationDirectiveEntry,
    name: &str,
) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
    if entry.args.len() != 1 {
        return Err(ConfigurationValidationError::from(format!(
            "Invalid `{name}` - expected exactly one integer argument"
        ))
        .with_span(entry_span(entry)));
    }
    let value = entry
        .args
        .first()
        .and_then(ServerConfigurationValue::as_number)
        .ok_or_else(|| {
            ConfigurationValidationError::from(format!(
                "Invalid `{name}` - expected an integer value"
            ))
            .with_span(entry_span(entry))
        })?;
    if value < 0 {
        return Err(ConfigurationValidationError::from(format!(
            "Invalid `{name}` - expected a non-negative integer"
        ))
        .with_span(entry_span(entry)));
    }
    Ok(())
}

fn validate_cidr_list(
    entries: &[ServerConfigurationDirectiveEntry],
    name: &str,
) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
    for entry in entries {
        if entry.args.is_empty() {
            return Err(ConfigurationValidationError::from(format!(
                "Invalid `{name}` - expected at least one IP or CIDR"
            ))
            .with_span(entry_span(entry)));
        }
        for arg in &entry.args {
            let value = arg.as_str().ok_or_else(|| {
                ConfigurationValidationError::from(format!(
                    "Invalid `{name}` - expected string IP/CIDR values"
                ))
                .with_span(entry_span(entry))
            })?;
            value.parse::<IpCidr>().map_err(|_| {
                ConfigurationValidationError::from(format!(
                    "Invalid `{name}` - invalid IP or CIDR `{value}`"
                ))
                .with_span(entry_span(entry))
            })?;
        }
    }
    Ok(())
}

fn validate_header_name_list(
    entries: &[ServerConfigurationDirectiveEntry],
    name: &str,
) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
    for entry in entries {
        if entry.args.is_empty() {
            return Err(ConfigurationValidationError::from(format!(
                "Invalid `{name}` - expected at least one header name"
            ))
            .with_span(entry_span(entry)));
        }
        for arg in &entry.args {
            let value = arg.as_str().ok_or_else(|| {
                ConfigurationValidationError::from(format!(
                    "Invalid `{name}` - expected string header names"
                ))
                .with_span(entry_span(entry))
            })?;
            HeaderName::from_bytes(value.trim().as_bytes()).map_err(|_| {
                ConfigurationValidationError::from(format!(
                    "Invalid `{name}` - invalid header name `{value}`"
                ))
                .with_span(entry_span(entry))
            })?;
        }
    }
    Ok(())
}

const GLOBAL_ZONE_DIRECTIVES: &[&str] = &[
    "max_entries",
    "persist",
    "persist_interval",
    "persist_private",
];

fn validate_global_zone_block(
    entry: &ServerConfigurationDirectiveEntry,
    ctx: &mut ferric_core::config::validator::ConfigurationValidatorContext,
) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
    if entry.args.len() != 1 {
        return Err(ConfigurationValidationError::from(
            "Invalid `zone` - expected exactly one string argument (the zone name)",
        )
        .with_span(entry_span(entry)));
    }
    if entry.args.first().and_then(|v| v.as_str()).is_none() {
        return Err(
            ConfigurationValidationError::from("Invalid `zone` - expected a string value")
                .with_span(entry_span(entry)),
        );
    }

    let Some(children) = &entry.children else {
        return Err(ConfigurationValidationError::from(
            "Invalid `zone` - expected a block with nested directives",
        )
        .with_span(entry_span(entry)));
    };

    let mut sub = std::collections::HashSet::new();
    for allowed in GLOBAL_ZONE_DIRECTIVES {
        if let Some(entries) = children.directives.get(*allowed) {
            sub.insert(allowed.to_string());
            for entry in entries {
                if entry.children.is_some() {
                    return Err(ConfigurationValidationError::from(format!(
                        "Invalid `{allowed}` - nested blocks are not supported"
                    ))
                    .with_span(entry_span(entry)));
                }
            }
        }
    }

    ferric_core::check_unused_subdirectives!(
        children,
        sub,
        &mut ctx.diagnostics,
        ctx.scope.clone()
    );

    if let Some(entries) = children.directives.get("max_entries") {
        for entry in entries {
            validate_single_non_negative_integer(entry, "max_entries")?;
        }
    }

    validate_persist_directives(children, ctx)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use ferric_core::config::validator::ConfigurationValidatorContext;
    use rustc_hash::FxHashMap;

    use super::*;

    fn string(value: &str) -> ServerConfigurationValue {
        ServerConfigurationValue::String(value.to_string(), None)
    }

    fn block(
        name: &str,
        args: Vec<ServerConfigurationValue>,
        children: Option<ServerConfigurationBlock>,
    ) -> ServerConfigurationBlock {
        ServerConfigurationBlock {
            directives: Arc::new(FxHashMap::from_iter([(
                name.to_string(),
                vec![ServerConfigurationDirectiveEntry {
                    args,
                    children,
                    span: None,
                }],
            )])),
            matchers: FxHashMap::default(),
            span: None,
        }
    }

    /// Validates a `cache` block with `children`. Returns the number of warnings.
    fn validate(children: ServerConfigurationBlock) -> Result<usize, String> {
        validate_host(&block("cache", vec![], Some(children)))
    }

    fn validate_host(host: &ServerConfigurationBlock) -> Result<usize, String> {
        let mut ctx = ConfigurationValidatorContext {
            used_directives: std::collections::HashSet::new(),
            is_global: false,
            scoped_validators: std::rc::Rc::default(),
            diagnostics: Vec::new(),
            scope: None,
        };
        HttpCacheConfigurationValidator
            .validate_block(host, &mut ctx)
            .map_err(|error| error.to_string())?;
        Ok(ctx.diagnostics.len())
    }

    // Requirement: a switch takes a boolean or nothing. A string would turn it on,
    // whatever it says.
    #[test]
    fn a_switch_that_is_not_a_boolean_is_refused() {
        for name in [
            "litespeed_override_cache_control",
            "ignore_request_cache_control",
            "emit_litespeed_headers",
            "enable_stale_while_revalidate",
            "enable_stale_if_error",
            "purge_method",
            "persist_private",
        ] {
            let error = validate(block(name, vec![string("false")], None)).unwrap_err();
            assert!(error.contains(name), "{error}");
            for args in [vec![], vec![ServerConfigurationValue::Boolean(false, None)]] {
                validate(block(name, args, None)).unwrap();
            }
        }
    }

    // Requirement: the documentation says that `ferric doctor` warns about
    // `persist_private`. This counts wherever it is set.
    #[test]
    fn persisted_private_responses_give_a_warning() {
        for (is_private, warnings) in [(true, 1), (false, 0)] {
            let flag = ServerConfigurationValue::Boolean(is_private, None);
            let persist_private = block("persist_private", vec![flag], None);
            assert_eq!(validate(persist_private.clone()), Ok(warnings));

            let mut children = block("zone", vec![string("shared")], Some(persist_private));
            let count = ServerConfigurationValue::Number(16, None);
            let max_entries = block("max_entries", vec![count], None);
            Arc::make_mut(&mut children.directives).extend((*max_entries.directives).clone());
            let global = block("cache", vec![], Some(children));
            let mut ctx = ConfigurationValidatorContext {
                used_directives: std::collections::HashSet::new(),
                is_global: true,
                scoped_validators: std::rc::Rc::default(),
                diagnostics: Vec::new(),
                scope: None,
            };
            HttpCacheConfigurationValidator
                .validate_block(&global, &mut ctx)
                .unwrap();
            assert_eq!(ctx.diagnostics.len(), warnings);
        }
    }

    // Requirement: `ferric directives` lists every directive that a `cache` block
    // takes.
    #[test]
    fn every_directive_of_the_block_is_registered() {
        use ferric_core::directives::{DirectiveRegistry, DirectiveSubblock};
        use ferric_core::loader::ModuleLoader;

        let mut registry = DirectiveRegistry::new();
        crate::HttpCacheModuleLoader::default().register_directives(&mut registry);
        let registered = &registry.directives[&DirectiveSubblock::custom("http_cache")];
        for name in CACHE_DIRECTIVES.iter().chain(GLOBAL_ZONE_DIRECTIVES) {
            assert!(
                registered.iter().any(|directive| directive.name == *name),
                "{name}"
            );
        }
    }

    // Requirement: the `shared_secret` of one block is not lost because of another one.
    #[test]
    fn a_second_purge_propagation_block_is_refused() {
        let secret = block("shared_secret", vec![string("s3cret")], None);
        let single = block("purge_propagation", vec![], Some(secret));
        assert!(validate(single.clone()).is_ok());
        let node = block("node_id", vec![string("a")], None);
        let second = block("purge_propagation", vec![], Some(node));
        let append = |config: &mut ServerConfigurationBlock,
                      name: &str,
                      added: &ServerConfigurationBlock| {
            Arc::make_mut(&mut config.directives)
                .get_mut(name)
                .unwrap()
                .extend(added.directives[name].iter().cloned());
        };
        let mut repeated = single.clone();
        append(&mut repeated, "purge_propagation", &second);

        let cache = |children| block("cache", vec![], Some(children));
        let mut without_another = cache(single.clone());
        append(
            &mut without_another,
            "cache",
            &cache(block("purge_method", vec![], None)),
        );
        assert!(validate_host(&without_another).is_ok());
        let mut with_another = cache(single);
        append(&mut with_another, "cache", &cache(second));

        for error in [validate(repeated), validate_host(&with_another)] {
            let error = error.unwrap_err();
            assert!(
                error.contains("only one `purge_propagation` block"),
                "{error}"
            );
        }
    }

    // Requirement: every cookie name in `vary_cookies` becomes part of the
    // cache key, so one that cannot is refused.
    #[test]
    fn unusable_vary_cookies_are_refused() {
        for args in [
            vec![],
            vec![string("")],
            vec![string("  ")],
            vec![
                string("lang"),
                ServerConfigurationValue::Boolean(true, None),
            ],
            vec![string("lang=en")],
            vec![string("lang;theme")],
            vec![string("lang\n")],
        ] {
            let error = validate(block("vary_cookies", args.clone(), None)).unwrap_err();
            assert!(error.contains("`vary_cookies`"), "{args:?}: {error}");
        }
        assert_eq!(
            validate(block(
                "vary_cookies",
                vec![string("lang"), string("prefs[theme]")],
                None
            )),
            Ok(0)
        );
    }

    #[test]
    fn a_control_plane_without_https_gives_a_warning() {
        for (url, warnings) in [
            ("http://control-plane/purge", 2),
            ("HTTP://control-plane/purge", 2),
            ("https://control-plane/purge", 1),
            ("HTTPS://control-plane/purge", 1),
        ] {
            // The missing `shared_secret` gives the other warning.
            let propagation = block("control_plane_url", vec![string(url)], None);
            assert_eq!(
                validate(block("purge_propagation", vec![], Some(propagation))),
                Ok(warnings),
                "{url}"
            );
        }
    }

    #[test]
    fn purge_access_for_every_address_gives_a_warning() {
        for (network, warnings) in [
            ("0.0.0.0/0", 1),
            ("::/0", 1),
            ("::0/0", 1),
            ("0:0:0:0:0:0:0:0/0", 1),
            ("10.0.0.0/8", 0),
        ] {
            assert_eq!(
                validate(block("purge_allowed_ips", vec![string(network)], None)),
                Ok(warnings),
                "{network}"
            );
        }
    }
}
