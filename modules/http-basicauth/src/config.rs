//! Configuration parsing for `basic_auth` blocks.
//!
//! Parses `basic_auth { ... }` directive entries from the layered configuration
//! into typed `BasicAuthConfig` structures. Only hashed passwords are supported.

use ferric_core::config::layer::LayeredConfiguration;
use ferric_core::config::{
    ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationValue,
    Variables,
};

use crate::brute_force::BruteForceLimits;

/// The settings of all `basic_auth` blocks that apply to a request, merged.
#[derive(Debug, Clone)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct BasicAuthConfig<'a> {
    pub realm: String,
    /// Later blocks override a user of the same name.
    blocks: Vec<&'a ServerConfigurationBlock>,
    /// `None` if brute-force protection is disabled.
    pub brute_force: Option<BruteForceLimits>,
}

impl BasicAuthConfig<'_> {
    const DEFAULT_REALM: &'static str = "Restricted Access";

    /// The hashed password (Argon2, PBKDF2, scrypt or bcrypt) of `username`, with
    /// variables resolved.
    pub(crate) fn password_hash(&self, username: &str, vars: &impl Variables) -> Option<String> {
        self.users_blocks()
            .rev()
            .filter_map(|users_block| users_block.directives.get(username))
            .flat_map(|entries| entries.iter().rev())
            .find_map(|entry| resolve_password_hash(entry, vars))
    }

    fn users_blocks(&self) -> impl DoubleEndedIterator<Item = &ServerConfigurationBlock> {
        self.blocks
            .iter()
            .filter_map(|block| block.directives.get("users"))
            .flatten()
            .filter_map(|users_entry| users_entry.children.as_ref())
    }
}

/// Resolves a user entry such as `alice "$argon2id$..."`. `None` if its argument is not
/// a string.
fn resolve_password_hash(
    user_entry: &ServerConfigurationDirectiveEntry,
    vars: &impl Variables,
) -> Option<String> {
    user_entry.args.first()?.as_string_with_interpolations(vars)
}

/// Merges all `basic_auth` blocks of the layered configuration. An inner scope
/// overrides an outer one, and within a scope the last block wins.
///
/// `basic_auth false` turns off the blocks of the scopes outside its own.
///
/// Resolves the variables in the realm with `vars`.
///
/// Returns `None` if no `basic_auth` block applies. Validation requires at
/// least one user, and without any usable one every login fails, so a broken
/// configuration never leaves the host open.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn parse_basicauth_config<'config>(
    config: &'config LayeredConfiguration,
    vars: &impl Variables,
) -> Option<BasicAuthConfig<'config>> {
    let entries = config.get_entries("basic_auth", false);
    let is_in_scope = |entry: &ServerConfigurationDirectiveEntry| {
        entries.iter().any(|&used| std::ptr::eq(used, entry))
    };
    let innermost_off = config.layers.iter().rposition(|layer| {
        layer
            .directives
            .get("basic_auth")
            .into_iter()
            .flatten()
            .any(|entry| turns_login_off(entry) && is_in_scope(entry))
    });
    // `get_entries` puts the highest-priority layer first but keeps the source
    // order within a layer. Walking the layers gives one order, in which later
    // blocks always override earlier ones.
    let applied: Vec<&ServerConfigurationDirectiveEntry> = config
        .layers
        .iter()
        .skip(innermost_off.unwrap_or(0))
        .filter_map(|layer| layer.directives.get("basic_auth"))
        .flatten()
        .filter(|entry| is_in_scope(entry) && !turns_login_off(entry))
        .collect();
    if applied.is_empty() {
        return None;
    }
    let blocks: Vec<&ServerConfigurationBlock> = applied
        .iter()
        .filter_map(|entry| entry.children.as_ref())
        .collect();

    let realm = blocks
        .iter()
        .rev()
        .find_map(|block| {
            block
                .get_value("realm")?
                .as_string_with_interpolations(vars)
        })
        .unwrap_or_else(|| BasicAuthConfig::DEFAULT_REALM.to_owned());
    let brute_force = parse_brute_force_limits(&blocks);

    Some(BasicAuthConfig {
        realm,
        blocks,
        brute_force,
    })
}

/// Whether `entry` is `basic_auth false`.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) const fn turns_login_off(entry: &ServerConfigurationDirectiveEntry) -> bool {
    entry.children.is_none()
        && matches!(
            entry.args.as_slice(),
            [ServerConfigurationValue::Boolean(false, _)]
        )
}

/// The last `brute_force_protection` directive decides whether protection is on. The
/// limits accumulate over all of them, those that disable protection included.
fn parse_brute_force_limits(
    basic_auth_blocks: &[&ServerConfigurationBlock],
) -> Option<BruteForceLimits> {
    let mut is_enabled = true;
    let mut limits = BruteForceLimits::default();
    for protection_entry in basic_auth_blocks
        .iter()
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

fn parse_brute_force_block(block: &ServerConfigurationBlock, limits: &mut BruteForceLimits) {
    if let Some(max_attempts_val) = block.get_value("max_attempts")
        && let Some(max_attempts) = max_attempts_val.as_number()
        && max_attempts > 0
    {
        limits.max_attempts = usize::try_from(max_attempts).unwrap_or(usize::MAX);
    }

    if let Some(secs) = block
        .get_value("lockout_duration")
        .and_then(ferric_core::config::ServerConfigurationValue::as_duration)
        .map(|d| d.as_secs())
        && secs > 0
    {
        limits.lockout_duration_secs = secs;
    }

    if let Some(secs) = block
        .get_value("window")
        .and_then(ferric_core::config::ServerConfigurationValue::as_duration)
        .map(|d| d.as_secs())
        && secs > 0
    {
        limits.window_secs = secs;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferric_core::config::ServerConfigurationInterpolatedStringPart;
    use rustc_hash::FxHashMap;
    use std::collections::HashMap;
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
        let basic_auth = block(
            protection_entries
                .into_iter()
                .map(|entry| ("brute_force_protection", entry))
                .collect(),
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

    fn string(value: &str) -> ServerConfigurationDirectiveEntry {
        entry(
            vec![ServerConfigurationValue::String(value.to_string(), None)],
            None,
        )
    }

    /// One layer whose `basic_auth` blocks hold the given directives.
    fn layered(
        basic_auth_blocks: Vec<Vec<(&str, ServerConfigurationDirectiveEntry)>>,
    ) -> LayeredConfiguration {
        let mut config = LayeredConfiguration::new();
        config.add_layer(Arc::new(block(
            basic_auth_blocks
                .into_iter()
                .map(|directives| ("basic_auth", entry(vec![], Some(block(directives)))))
                .collect(),
        )));
        config
    }

    fn users(
        users: Vec<(&str, ServerConfigurationDirectiveEntry)>,
    ) -> (&'static str, ServerConfigurationDirectiveEntry) {
        ("users", entry(vec![], Some(block(users))))
    }

    // Requirement: Ferric merges the users from all `basic_auth` blocks.
    #[test]
    fn users_of_all_blocks_are_merged() {
        let config = layered(vec![
            vec![users(vec![("alice", string("hash-a"))])],
            vec![
                users(vec![("bob", string("hash-b"))]),
                users(vec![("carol", string("hash-c"))]),
            ],
        ]);
        let vars = HashMap::new();
        let config = parse_basicauth_config(&config, &HashMap::new()).unwrap();

        let hash = |username| config.password_hash(username, &vars);
        assert_eq!(hash("alice").as_deref(), Some("hash-a"));
        assert_eq!(hash("bob").as_deref(), Some("hash-b"));
        assert_eq!(hash("carol").as_deref(), Some("hash-c"));
        assert_eq!(hash("dave"), None);
    }

    #[test]
    fn last_entry_of_a_user_in_a_layer_wins() {
        let config = layered(vec![
            vec![users(vec![("alice", string("first"))])],
            vec![users(vec![
                ("alice", string("second")),
                ("alice", string("third")),
            ])],
        ]);
        let vars = HashMap::new();
        let config = parse_basicauth_config(&config, &HashMap::new()).unwrap();

        assert_eq!(
            config.password_hash("alice", &vars).as_deref(),
            Some("third")
        );
    }

    #[test]
    fn an_inner_scope_overrides_an_outer_one() {
        let outer = layered(vec![vec![
            ("realm", string("Outer")),
            users(vec![("alice", string("outer")), ("bob", string("outer"))]),
            ("brute_force_protection", protection(Some(false), 100)),
        ]]);
        let inner = layered(vec![vec![
            ("realm", string("Inner")),
            users(vec![("alice", string("inner"))]),
            ("brute_force_protection", protection(None, 3)),
        ]]);
        let mut config = LayeredConfiguration::new();
        // A host layer, then a nested `location`.
        config.add_layer(Arc::clone(&outer.layers[0]));
        config.mark_current_skip_noinherit();
        config.add_layer(Arc::clone(&inner.layers[0]));
        let vars = HashMap::new();
        let config = parse_basicauth_config(&config, &HashMap::new()).unwrap();

        assert_eq!(config.realm, "Inner");
        let hash = |username| config.password_hash(username, &vars);
        assert_eq!(hash("alice").as_deref(), Some("inner"));
        assert_eq!(hash("bob").as_deref(), Some("outer"));
        assert_eq!(
            config.brute_force.map(|limits| limits.max_attempts),
            Some(3)
        );
    }

    // Requirement: `basic_auth false` turns off the logins of the outer scopes only.
    #[test]
    fn false_turns_off_the_outer_blocks() {
        let login = |user| {
            let users = users(vec![(user, string("hash"))]);
            ("basic_auth", entry(vec![], Some(block(vec![users]))))
        };
        let off = || {
            let value = ServerConfigurationValue::Boolean(false, None);
            ("basic_auth", entry(vec![value], None))
        };
        // The users that can log in, or `None` without a login.
        let accepted = |outer, inner| {
            let mut config = LayeredConfiguration::new();
            config.add_layer(Arc::new(block(outer)));
            config.mark_current_skip_noinherit();
            config.add_layer(Arc::new(block(inner)));
            let vars = HashMap::new();
            parse_basicauth_config(&config, &HashMap::new()).map(|config| {
                let mut names = vec!["alice", "bob"];
                names.retain(|name| config.password_hash(name, &vars).is_some());
                names
            })
        };

        assert_eq!(accepted(vec![login("alice")], vec![off()]), None);
        assert_eq!(accepted(vec![off()], vec![login("bob")]), Some(vec!["bob"]));
        for own in [vec![off(), login("bob")], vec![login("bob"), off()]] {
            assert_eq!(accepted(vec![login("alice")], own), Some(vec!["bob"]));
        }
        assert_eq!(
            accepted(vec![login("alice")], vec![login("bob")]),
            Some(vec!["alice", "bob"])
        );
    }

    #[test]
    fn password_hash_variables_are_resolved() {
        let hash = ServerConfigurationValue::InterpolatedString(
            vec![ServerConfigurationInterpolatedStringPart::Variable(
                "alice_hash".to_string(),
            )],
            None,
        );
        let config = layered(vec![vec![users(vec![("alice", entry(vec![hash], None))])]]);
        let vars = HashMap::from([("alice_hash".to_string(), "resolved".to_string())]);
        let config = parse_basicauth_config(&config, &HashMap::new()).unwrap();

        assert_eq!(
            config.password_hash("alice", &vars).as_deref(),
            Some("resolved")
        );
    }

    #[test]
    fn realm_defaults_when_it_is_not_configured() {
        let alice = || users(vec![("alice", string("hash"))]);

        let config = layered(vec![vec![alice()]]);
        let config = parse_basicauth_config(&config, &HashMap::new()).unwrap();
        assert_eq!(config.realm, "Restricted Access");

        let config = layered(vec![vec![alice(), ("realm", string("Staff"))]]);
        let config = parse_basicauth_config(&config, &HashMap::new()).unwrap();
        assert_eq!(config.realm, "Staff");
    }

    #[test]
    fn realm_variables_are_resolved() {
        let realm = ServerConfigurationValue::InterpolatedString(
            vec![
                ServerConfigurationInterpolatedStringPart::String("Staff of ".to_string()),
                ServerConfigurationInterpolatedStringPart::Variable("company".to_string()),
            ],
            None,
        );
        let config = layered(vec![vec![("realm", entry(vec![realm], None))]]);
        let vars = HashMap::from([("company".to_string(), "Example".to_string())]);
        let config = parse_basicauth_config(&config, &vars).unwrap();
        assert_eq!(config.realm, "Staff of Example");
    }

    #[test]
    fn only_a_missing_directive_is_no_configuration() {
        let mut empty = LayeredConfiguration::new();
        empty.add_layer(Arc::new(ServerConfigurationBlock::default()));
        assert!(parse_basicauth_config(&empty, &HashMap::new()).is_none());

        let config = layered(vec![vec![("realm", string("Staff"))]]);
        let config = parse_basicauth_config(&config, &HashMap::new()).unwrap();
        assert_eq!(config.password_hash("alice", &HashMap::new()), None);
    }
}
