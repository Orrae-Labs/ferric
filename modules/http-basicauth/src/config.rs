//! Configuration parsing for `basic_auth` blocks.
//!
//! Parses `basic_auth { ... }` directive entries from the layered configuration
//! into typed `BasicAuthConfig` structures. Only hashed passwords are supported.

use std::collections::HashMap;

use ferron_core::config::layer::LayeredConfiguration;
use ferron_core::config::{ServerConfigurationBlock, ServerConfigurationDirectiveEntry, Variables};

use crate::brute_force::BruteForceLimits;

/// The settings of all `basic_auth` blocks that apply to a request, merged.
#[derive(Debug, Clone)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct BasicAuthConfig {
    pub realm: String,
    /// Map of username -> hashed password (Argon2, PBKDF2, scrypt or bcrypt).
    pub users: HashMap<String, String>,
    /// `None` if brute-force protection is disabled.
    pub brute_force: Option<BruteForceLimits>,
}

impl BasicAuthConfig {
    const DEFAULT_REALM: &str = "Restricted Access";
}

/// Merges all `basic_auth` blocks of the layered configuration.
///
/// Returns `None` if no block configures a user.
// FIXME: `get_entries` yields the highest-priority layer first and each later
// block overwrites the `realm`, the brute-force settings and a user of the same
// name, so a global `basic_auth` block overrides that of a host or location.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn parse_basicauth_config(
    config: &LayeredConfiguration,
    vars: &impl Variables,
) -> Option<BasicAuthConfig> {
    let entries = config.get_entries("basic_auth", false);
    if entries.is_empty() {
        return None;
    }

    let mut merged_config = BasicAuthConfig {
        realm: BasicAuthConfig::DEFAULT_REALM.to_string(),
        users: HashMap::new(),
        brute_force: parse_brute_force_limits(&entries),
    };

    for entry in entries {
        if let Some(children) = &entry.children {
            parse_basicauth_block(children, &mut merged_config, vars);
        }
    }

    if merged_config.users.is_empty() {
        None
    } else {
        Some(merged_config)
    }
}

fn parse_basicauth_block(
    block: &ServerConfigurationBlock,
    config: &mut BasicAuthConfig,
    vars: &impl Variables,
) {
    if let Some(realm_val) = block.get_value("realm")
        && let Some(realm_str) = realm_val.as_str()
    {
        config.realm = realm_str.to_string();
    }

    if let Some(users_entries) = block.directives.get("users") {
        for users_entry in users_entries {
            if let Some(ref users_block) = users_entry.children {
                parse_users_block(users_block, &mut config.users, vars);
            }
        }
    }
}

/// The last `brute_force_protection` directive decides whether protection is on. The
/// limits accumulate over all of them, those that disable protection included.
fn parse_brute_force_limits(
    basic_auth_entries: &[&ServerConfigurationDirectiveEntry],
) -> Option<BruteForceLimits> {
    let mut is_enabled = true;
    let mut limits = BruteForceLimits::default();
    for protection_entry in basic_auth_entries
        .iter()
        .filter_map(|entry| entry.children.as_ref())
        .filter_map(|block| block.directives.get("brute_force_protection"))
        .flatten()
    {
        is_enabled = protection_entry.get_flag();
        if let Some(ref protection_block) = protection_entry.children {
            parse_brute_force_block(protection_block, &mut limits);
        }
    }
    is_enabled.then_some(limits)
}

fn parse_users_block(
    block: &ServerConfigurationBlock,
    users: &mut HashMap<String, String>,
    vars: &impl Variables,
) {
    // Each directive inside `users { ... }` is a username with the hash as its argument.
    // e.g.: `alice "$argon2id$..."`
    for (username, entries) in block.directives.iter() {
        for entry in entries {
            if let Some(hash_val) = entry.args.first()
                && let Some(hash_str) = hash_val.as_string_with_interpolations(vars)
            {
                users.insert(username.clone(), hash_str);
            }
        }
    }
}

fn parse_brute_force_block(block: &ServerConfigurationBlock, limits: &mut BruteForceLimits) {
    if let Some(max_attempts_val) = block.get_value("max_attempts")
        && let Some(max_attempts) = max_attempts_val.as_number()
        && max_attempts > 0
    {
        limits.max_attempts = usize::try_from(max_attempts).unwrap_or(usize::MAX);
    }

    if let Some(secs) = block
        .get_value("lockout_duration")
        .and_then(ferron_core::config::ServerConfigurationValue::as_duration)
        .map(|d| d.as_secs())
        && secs > 0
    {
        limits.lockout_duration_secs = secs;
    }

    if let Some(secs) = block
        .get_value("window")
        .and_then(ferron_core::config::ServerConfigurationValue::as_duration)
        .map(|d| d.as_secs())
        && secs > 0
    {
        limits.window_secs = secs;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferron_core::config::ServerConfigurationValue;
    use rustc_hash::FxHashMap;
    use std::sync::Arc;

    fn block(
        directives: Vec<(&str, ServerConfigurationDirectiveEntry)>,
    ) -> ServerConfigurationBlock {
        let mut entries: FxHashMap<String, Vec<ServerConfigurationDirectiveEntry>> =
            FxHashMap::default();
        for (name, entry) in directives {
            entries.entry(name.to_string()).or_default().push(entry);
        }
        ServerConfigurationBlock {
            directives: Arc::new(entries),
            matchers: FxHashMap::default(),
            span: None,
        }
    }

    const fn entry(
        args: Vec<ServerConfigurationValue>,
        children: Option<ServerConfigurationBlock>,
    ) -> ServerConfigurationDirectiveEntry {
        ServerConfigurationDirectiveEntry {
            args,
            children,
            span: None,
        }
    }

    fn protection(value: Option<bool>, max_attempts: i64) -> ServerConfigurationDirectiveEntry {
        entry(
            value
                .map(|value| ServerConfigurationValue::Boolean(value, None))
                .into_iter()
                .collect(),
            Some(block(vec![(
                "max_attempts",
                entry(
                    vec![ServerConfigurationValue::Number(max_attempts, None)],
                    None,
                ),
            )])),
        )
    }

    fn brute_force_limits(
        protection_entries: Vec<ServerConfigurationDirectiveEntry>,
    ) -> Option<BruteForceLimits> {
        let basic_auth = entry(
            vec![],
            Some(block(
                protection_entries
                    .into_iter()
                    .map(|entry| ("brute_force_protection", entry))
                    .collect(),
            )),
        );
        parse_brute_force_limits(&[&basic_auth])
    }

    #[test]
    fn brute_force_protection_is_on_by_default() {
        assert_eq!(
            brute_force_limits(vec![]),
            Some(BruteForceLimits {
                max_attempts: 5,
                lockout_duration_secs: 900,
                window_secs: 300,
            })
        );
    }

    #[test]
    fn brute_force_protection_block_sets_the_limits() {
        assert_eq!(
            brute_force_limits(vec![protection(None, 3)]),
            Some(BruteForceLimits {
                max_attempts: 3,
                ..BruteForceLimits::default()
            })
        );
    }

    #[test]
    fn brute_force_protection_false_disables_it() {
        assert_eq!(brute_force_limits(vec![protection(Some(false), 3)]), None);
    }
}
