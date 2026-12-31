//! Configuration parsing for `rate_limit` blocks.
//!
//! Parses `rate_limit { ... }` directive entries from the layered configuration
//! into typed `RateLimitConfig` structures.

use crate::valkey::{IdentityFiles, TlsFiles};
use std::num::NonZeroU64;

use ferric_core::config::{ServerConfiguration, ServerConfigurationBlock};

use crate::key_extractor::KeyExtractor;

/// Identifies a rate limit zone, a sharing scope for token bucket registries.
///
/// Zones allow multiple hostnames to share the same rate limit registries,
/// or to isolate them into separate per-host registries.
#[derive(Debug, Clone, Hash, Eq, PartialEq, Ord, PartialOrd)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum RateLimitZoneId {
    /// Shared global zone: all hosts without explicit zones share registries.
    Global,
    /// Named zone: hosts explicitly referencing the same name share registries.
    Named(String),
    /// Per-host zone: host has its own isolated registries.
    Host(String),
    /// Per-host zone of the requests that name no host.
    NoHost,
}

/// Backend type for rate limiting state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum BackendType {
    /// Single-node in-memory buckets (default).
    #[default]
    Memory,
    /// Distributed Valkey buckets.
    Valkey,
}

impl BackendType {
    #[must_use]
    pub(crate) fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "memory" => Some(Self::Memory),
            "valkey" => Some(Self::Valkey),
            _ => None,
        }
    }
}

/// Backend configuration resolved from the layered `rate_limit_backend { ... }` block.
///
/// The block is a sibling of `rate_limit` (not nested inside it) and is
/// inherited like other directives: a host/location without its own
/// `rate_limit_backend` block inherits the global one. Absent entirely means memory.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum BackendConfig {
    /// Single-node in-memory buckets.
    #[default]
    Memory,
    /// Distributed Valkey buckets.
    Valkey(ValkeyConfig),
}

impl BackendConfig {
    /// Stable label for metrics.
    #[must_use]
    pub(crate) const fn label(&self) -> &'static str {
        match self {
            Self::Memory => "memory",
            Self::Valkey(_) => "valkey",
        }
    }
}

/// Settings of a Valkey backend.
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ValkeyConfig {
    /// Valkey URL (`valkey://`, `valkeys://`).
    pub url: String,
    /// The files for a `valkeys://` URL.
    pub tls: TlsFiles,
    /// Prefix prepended to every Valkey key.
    pub key_prefix: String,
    /// Per-request Valkey timeout.
    pub timeout: std::time::Duration,
    /// On Valkey errors, allow (`true`) or deny (`false`) the request.
    pub fail_open: bool,
}

impl ValkeyConfig {
    const DEFAULT_KEY_PREFIX: &'static str = "ferric:rl:";
    const DEFAULT_TIMEOUT_MS: u64 = 200;

    /// Stable fingerprint for engine cache keys.
    #[must_use]
    pub(crate) fn fingerprint(&self) -> String {
        format!(
            "backend:valkey|url:{}|tls:{:?}|prefix:{}|timeout:{}|fail_open:{}",
            self.url,
            self.tls,
            self.key_prefix,
            self.timeout.as_millis(),
            self.fail_open
        )
    }
}

/// Parse the effective `rate_limit_backend { ... }` block from layered configuration.
///
/// Uses the highest-priority `rate_limit_backend` entry (host/location overrides
/// global). Returns the default memory config when no block exists.
#[must_use]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn parse_backend_config(
    config: &ferric_core::config::layer::LayeredConfiguration,
) -> BackendConfig {
    let Some(entry) = config.get_entry("rate_limit_backend", false) else {
        return BackendConfig::default();
    };
    let Some(children) = entry.children.as_ref() else {
        return BackendConfig::default();
    };
    parse_backend_block(children)
}

/// What the rules of a configuration use.
#[derive(Debug, Default)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ConfiguredLimits {
    pub rules: Vec<RateLimitConfig>,
    /// The Valkey servers, each once. Empty if there is no rule.
    pub valkey: Vec<ValkeyConfig>,
}

/// All rules and Valkey servers of a configuration, those of nested blocks too.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn configured_limits(config: &ServerConfiguration) -> ConfiguredLimits {
    let hosts = config.ports.values().flatten().flat_map(|port| &port.hosts);
    let mut blocks: Vec<_> = hosts.map(|(_, block)| block).collect();
    blocks.push(&config.global_config);

    let mut limits = ConfiguredLimits::default();
    while let Some(block) = blocks.pop() {
        for (name, entries) in block.directives.iter() {
            for children in entries.iter().filter_map(|entry| entry.children.as_ref()) {
                if name == "rate_limit" {
                    limits.rules.extend(parse_rate_limit_block(children));
                } else if name != "rate_limit_backend" {
                    blocks.push(children);
                } else if let BackendConfig::Valkey(valkey) = parse_backend_block(children)
                    && !limits.valkey.contains(&valkey)
                {
                    limits.valkey.push(valkey);
                }
            }
        }
    }
    if limits.rules.is_empty() {
        limits.valkey.clear();
    }
    limits
}

fn parse_backend_block(block: &ServerConfigurationBlock) -> BackendConfig {
    let backend_type = block
        .get_value("type")
        .and_then(|v| v.as_str())
        .and_then(BackendType::parse)
        .unwrap_or_default();

    match backend_type {
        BackendType::Memory => BackendConfig::Memory,
        BackendType::Valkey => BackendConfig::Valkey(parse_valkey_config(block)),
    }
}

fn parse_valkey_config(block: &ServerConfigurationBlock) -> ValkeyConfig {
    let url = block
        .get_value("url")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();

    let path = |name| Some(block.get_value(name)?.as_str()?.to_string());
    let tls = TlsFiles {
        ca: path("ca"),
        identity: path("cert")
            .zip(path("key"))
            .map(|(cert, key)| IdentityFiles { cert, key }),
    };

    let key_prefix = block
        .get_value("key_prefix")
        .and_then(|v| v.as_str())
        .unwrap_or(ValkeyConfig::DEFAULT_KEY_PREFIX)
        .to_string();

    let timeout = block
        .get_value("timeout")
        .and_then(parse_timeout_value)
        .unwrap_or_else(|| std::time::Duration::from_millis(ValkeyConfig::DEFAULT_TIMEOUT_MS));

    // `fail_open` defaults to true. Absent means true; present flag without
    // args means true; explicit boolean is honored.
    let fail_open = if block.directives.contains_key("fail_open") {
        block.get_flag("fail_open")
    } else {
        true
    };

    ValkeyConfig {
        url,
        tls,
        key_prefix,
        timeout,
        fail_open,
    }
}

/// Parse a `timeout` value.
///
/// Accepts an integer as milliseconds (e.g. `timeout 200`), a float as
/// seconds, or a duration string (e.g. `timeout "2s"`, `timeout "1m"`).
/// Note: millisecond strings like `"200ms"` are not supported by the shared
/// duration parser; use a plain number for milliseconds.
fn parse_timeout_value(
    value: &ferric_core::config::ServerConfigurationValue,
) -> Option<std::time::Duration> {
    if let Some(millis) = value.as_number() {
        // A negative number of milliseconds is invalid.
        return u64::try_from(millis)
            .ok()
            .map(std::time::Duration::from_millis);
    }
    // Floats and duration strings fall through to the shared parser
    // (float = seconds, string = e.g. "2s").
    value.as_duration()
}

/// A single rate limit rule parsed from configuration.
#[derive(Debug, Clone)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct RateLimitConfig {
    /// Sustained requests per second.
    pub rate: NonZeroU64,
    /// Extra tokens above `rate` (bucket capacity = `rate + burst`).
    pub burst: u64,
    /// Strategy for extracting the rate limit key.
    pub key: KeyExtractor,
    /// HTTP status code to return when rate is exceeded.
    pub deny_status: u16,
    /// TTL for evicting stale buckets (seconds).
    pub bucket_ttl_secs: u64,
    /// Maximum number of buckets per rule (prevents unbounded memory growth).
    pub max_buckets: usize,
    /// Whether to throttle requests instead of rejecting them.
    pub throttle: bool,
    /// Opt back into per-request rejection debug logs (for forensics).
    /// Defaults to `false`: only the first rejection per key per suppression
    /// window is logged, since per-request logs can exhaust the
    /// observability pipeline under rejection storms.
    pub log_rejections: bool,
}

impl RateLimitZoneId {
    /// Return a stable string label for use in metric attributes. Different zones can
    /// have the same label.
    #[must_use]
    pub(crate) const fn label(&self) -> &str {
        match self {
            Self::Global => "global",
            Self::Named(name) => name.as_str(),
            Self::Host(host) => host.as_str(),
            Self::NoHost => "_default",
        }
    }

    fn of_host(hostname: Option<&str>) -> Self {
        hostname.map_or(Self::NoHost, |host| Self::Host(host.to_owned()))
    }
}

/// Unlike the label, this is different for different zones, and none is the start of
/// another. The length ends a name, which can have any character.
impl std::fmt::Display for RateLimitZoneId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Global => f.write_str("global"),
            Self::Named(name) => write!(f, "zone:{}:{name}", name.len()),
            Self::Host(host) => write!(f, "host:{}:{host}", host.len()),
            Self::NoHost => f.write_str("nohost"),
        }
    }
}

impl RateLimitConfig {
    const DEFAULT_BURST: u64 = 0;
    const DEFAULT_DENY_STATUS: u16 = 429;
    const DEFAULT_BUCKET_TTL_SECS: u64 = 600; // 10 minutes
    const DEFAULT_MAX_BUCKETS: usize = 100_000;
}

/// Parse all `rate_limit` directives from the layered configuration.
///
/// Each `rate_limit { ... }` block becomes a `RateLimitConfig`.
/// If no `rate_limit` blocks are present, returns an empty vec.
#[must_use]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn parse_rate_limit_config(
    config: &ferric_core::config::layer::LayeredConfiguration,
) -> Vec<RateLimitConfig> {
    let mut rules = Vec::new();

    // rate_limit can appear as:
    // 1. A block: `rate_limit { rate 100; burst 50 }`
    // 2. Multiple blocks (repeatable, like `upstream`)
    let entries = config.get_entries("rate_limit", true);

    for entry in entries {
        if let Some(children) = &entry.children
            && let Some(rule) = parse_rate_limit_block(children)
        {
            rules.push(rule);
        }
    }

    rules
}

/// Parse a single `rate_limit { ... }` block into a `RateLimitConfig`.
fn parse_rate_limit_block(block: &ServerConfigurationBlock) -> Option<RateLimitConfig> {
    // `rate` is required
    let rate = block
        .get_value("rate")
        .and_then(ferric_core::config::ServerConfigurationValue::as_number)
        .and_then(|n| u64::try_from(n).ok())
        .and_then(NonZeroU64::new)?;

    let burst = block
        .get_value("burst")
        .and_then(ferric_core::config::ServerConfigurationValue::as_number)
        .and_then(|n| u64::try_from(n).ok())
        .unwrap_or(RateLimitConfig::DEFAULT_BURST);

    let key_str = block
        .get_value("key")
        .and_then(|v| v.as_str())
        .unwrap_or("remote_address");

    let key = KeyExtractor::parse(key_str).unwrap_or(KeyExtractor::RemoteAddress);

    let deny_status = block
        .get_value("deny_status")
        .and_then(ferric_core::config::ServerConfigurationValue::as_number)
        .filter(|&n| (100..=599).contains(&n))
        .and_then(|n| u16::try_from(n).ok())
        .unwrap_or(RateLimitConfig::DEFAULT_DENY_STATUS);

    let bucket_ttl_secs = block
        .get_value("bucket_ttl")
        .and_then(ferric_core::config::ServerConfigurationValue::as_duration)
        .map_or(RateLimitConfig::DEFAULT_BUCKET_TTL_SECS, |d| d.as_secs());

    let max_buckets = block
        .get_value("max_buckets")
        .and_then(ferric_core::config::ServerConfigurationValue::as_number)
        .filter(|&n| n > 0)
        .and_then(|n| usize::try_from(n).ok())
        .unwrap_or(RateLimitConfig::DEFAULT_MAX_BUCKETS);

    let throttle = block.get_flag("throttle");

    let log_rejections = block.get_flag("log_rejections");

    Some(RateLimitConfig {
        rate,
        burst,
        key,
        deny_status,
        bucket_ttl_secs,
        max_buckets,
        throttle,
        log_rejections,
    })
}

/// Parse the `zone` directive from a host-level `rate_limit` block.
///
/// Returns `Some(name)` if the block contains `zone "name"`, or `None` otherwise.
fn parse_zone_name(block: &ServerConfigurationBlock) -> Option<String> {
    block
        .get_value("zone")
        .and_then(|v| v.as_str())
        .map(std::string::ToString::to_string)
}

/// Check if a global `rate_limit` block exists without zone definitions.
///
/// Returns `true` if the global (first) layer has a `rate_limit` block
/// that does NOT contain any `zone` directives, meaning all hosts share
/// a global zone by default.
fn has_global_zone(configuration: &ferric_core::config::layer::LayeredConfiguration) -> bool {
    // Only check the global layer (first layer), not host layers
    if let Some(global_layer) = configuration.layers.first()
        && let Some(entries) = global_layer.directives.get("rate_limit")
    {
        for entry in entries {
            if let Some(children) = &entry.children
                && !children.directives.contains_key("zone")
            {
                return true;
            }
        }
    }
    false
}

/// Check if a host has its own `rate_limit` block (not inherited from global).
///
/// Returns `true` if the host-level configuration has a `rate_limit` block
/// without a `zone` directive, meaning the host opts out of the global zone.
fn has_own_rate_limit_block(
    configuration: &ferric_core::config::layer::LayeredConfiguration,
) -> bool {
    // The host can have several layers, with locations above them.
    configuration
        .get_host_chain_entries("rate_limit")
        .iter()
        .filter_map(|entry| entry.children.as_ref())
        .any(|children| !children.directives.contains_key("zone"))
}

/// Resolve the rate limit zone ID for a request based on configuration.
///
/// Resolution order:
/// 1. Explicit `zone "name"` in host `rate_limit` block -> `Named(name)`
/// 2. Host has its own `rate_limit` block (without zone) -> `Host(hostname)` (opt-out)
/// 3. Global `rate_limit` block without zone definitions -> `Global`
/// 4. Fallback -> `Host(hostname)`
#[must_use]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn resolve_zone_id(
    configuration: &ferric_core::config::layer::LayeredConfiguration,
    hostname: Option<&str>,
) -> RateLimitZoneId {
    for entry in configuration.get_entries("rate_limit", false) {
        if let Some(children) = &entry.children
            && let Some(name) = parse_zone_name(children)
        {
            return RateLimitZoneId::Named(name);
        }
    }

    if has_own_rate_limit_block(configuration) {
        return RateLimitZoneId::of_host(hostname);
    }

    if has_global_zone(configuration) {
        RateLimitZoneId::Global
    } else {
        RateLimitZoneId::of_host(hostname)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use ferric_core::config::{
        ServerConfigurationDirectiveEntry, ServerConfigurationHostFilters, ServerConfigurationPort,
        ServerConfigurationValue,
    };

    use super::*;

    fn block(
        entries: Vec<(&str, Option<&str>, Option<ServerConfigurationBlock>)>,
    ) -> ServerConfigurationBlock {
        let directives = entries.into_iter().map(|(name, value, children)| {
            let args = value
                .map(|value| ServerConfigurationValue::String(value.to_string(), None))
                .into_iter()
                .collect();
            let entry = ServerConfigurationDirectiveEntry {
                args,
                children,
                span: None,
            };
            (name.to_string(), vec![entry])
        });
        ServerConfigurationBlock {
            directives: Arc::new(directives.collect()),
            ..Default::default()
        }
    }

    fn valkey(url: &str) -> ServerConfigurationBlock {
        block(vec![
            ("type", Some("valkey"), None),
            ("url", Some(url), None),
        ])
    }

    // Requirement: every Valkey server that a rule can use is checked once at startup.
    #[test]
    fn all_valkey_servers_are_found_once() {
        let rule = || {
            let mut rule = block(vec![("rate", None, None)]);
            for entry in Arc::make_mut(&mut rule.directives).values_mut().flatten() {
                entry.args = vec![ServerConfigurationValue::Number(7, None)];
            }
            Some(rule)
        };
        let location = |name| {
            Some(block(vec![(
                "rate_limit_backend",
                None,
                Some(valkey(name)),
            )]))
        };
        let host = |rule| {
            let host = block(vec![
                ("rate_limit_backend", None, Some(valkey("valkey://a"))),
                ("location", None, location("valkey://b")),
                ("rate_limit", None, rule),
            ]);
            ServerConfigurationPort {
                port: None,
                hosts: vec![(ServerConfigurationHostFilters::default(), host)],
            }
        };
        let mut config = ServerConfiguration {
            global_config: Arc::new(block(vec![(
                "rate_limit_backend",
                None,
                Some(valkey("valkey://a")),
            )])),
            ports: std::iter::once(("http".to_string(), vec![host(rule())])).collect(),
        };
        let limits = configured_limits(&config);
        assert_eq!(limits.rules.len(), 1);
        let mut urls: Vec<_> = limits.valkey.into_iter().map(|c| c.url).collect();
        urls.sort_unstable();
        assert_eq!(urls, ["valkey://a", "valkey://b"]);

        // Without a rule, no request needs the server.
        config.ports.clear();
        assert_eq!(configured_limits(&config).valkey, []);
    }
}
