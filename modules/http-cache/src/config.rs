use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use cidr::IpCidr;
use http::header::HeaderName;

use ferric_core::config::layer::LayeredConfiguration;
use ferric_core::config::parse_duration;
use ferric_core::config::{ServerConfiguration, ServerConfigurationBlock};

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) const DEFAULT_MAX_CACHE_ENTRIES: usize = 1024;
/// The name in the zone of requests that match no hostname.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) const DEFAULT_HOST_ZONE: &str = "_default";
const DEFAULT_MAX_CACHE_RESPONSE_SIZE: usize = 2 * 1024 * 1024;
const DEFAULT_COALESCE_TIMEOUT_SECS: u64 = 5;
const DEFAULT_PERSIST_INTERVAL: Duration = Duration::from_secs(30);
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) const MIN_PERSIST_INTERVAL: Duration = Duration::from_secs(1);

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum CacheZoneId {
    /// The global zone, used when a global `cache { max_entries = N }` block
    /// exists without explicit `zone` blocks. All hosts share this store.
    Global,
    /// A named zone defined at global scope via `zone "name" { ... }`.
    /// Multiple hostnames can reference the same named zone.
    Named(String),
    /// An implicit per-host zone keyed by hostname. Used when no global zone
    /// exists and the host does not specify an explicit `zone` directive.
    Host(String),
}

impl CacheZoneId {
    #[must_use]
    pub(crate) const fn label(&self) -> &str {
        match self {
            Self::Global => "global",
            Self::Named(name) => name.as_str(),
            Self::Host(host) => host.as_str(),
        }
    }

    /// The name of the directory for this zone. No two zones have the same one,
    /// and it names a directory inside the persistence directory.
    ///
    /// A usual hostname stays as it is. `@` keeps the other kinds apart from it. A
    /// name that a file system could refuse ends with its hash instead.
    #[must_use]
    pub(crate) fn directory_name(&self) -> String {
        /// Most file systems accept 255 bytes.
        const MAX_LENGTH: usize = 200;
        let name = match self {
            Self::Global => "@global".to_owned(),
            Self::Named(name) => format!("zone@{}", escape_file_name(name)),
            Self::Host(host) => escape_file_name(host),
        };
        // The name is ASCII, so it can be split anywhere.
        let Some((start, _)) = name.split_at_checked(MAX_LENGTH) else {
            return name;
        };
        let hash = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, name.as_bytes());
        let digits = hash.as_ref().iter().map(|byte| format!("{byte:02x}"));
        let digits = digits.collect::<Vec<_>>().concat();
        let start = start.get(..128).unwrap_or(start);
        format!("{start}@{digits}")
    }
}

/// Writes the bytes of `name` that are not safe in a file name as `%` and two
/// digits. Upper-case letters are among them, as some file systems ignore case,
/// and so is a dot at the end, because of `..` and because Windows removes it.
fn escape_file_name(name: &str) -> String {
    let last = name.len().saturating_sub(1);
    let escaped = name.bytes().enumerate().map(|(index, byte)| match byte {
        b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' => char::from(byte).to_string(),
        b'.' if index != last => ".".to_owned(),
        _ => format!("%{byte:02x}"),
    });
    escaped.collect::<Vec<_>>().concat()
}

/// Configuration for multi-instance cache purge propagation via an external
/// control-plane service.
#[derive(Clone, Default)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct PurgePropagationConfig {
    /// URL of the external control-plane endpoint to POST purge events to.
    pub control_plane_url: Option<String>,
    /// Shared secret included as `X-Purge-Secret` header when pushing purge
    /// events to the control-plane.
    pub shared_secret: Option<String>,
    /// Sent as the `origin` JSON field of purge webhooks.
    pub node_id: Option<String>,
}

#[derive(Clone)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each bool mirrors one independent on/off directive; no combination is invalid, so there is no state to model as an enum"
)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct CacheConfig {
    pub enabled: bool,
    pub max_response_size: usize,
    pub litespeed_override_cache_control: bool,
    pub ignore_request_cache_control: bool,
    pub emit_litespeed_headers: bool,
    pub enable_stale_while_revalidate: bool,
    pub enable_stale_if_error: bool,
    /// How long a singleflight follower waits for the leader before it stops
    /// coalescing and fetches from the upstream itself.
    pub coalesce_timeout: std::time::Duration,
    pub vary_headers: Vec<HeaderName>,
    pub vary_cookies: Vec<String>,
    pub ignored_store_headers: Vec<HeaderName>,
    pub purge_method: bool,
    pub purge_allowed_ips: Vec<IpCidr>,
    pub purge_propagation: PurgePropagationConfig,
    /// Cache zone this host belongs to. Determines which physical cache store
    /// is used. Resolved by `resolve_zone_id()` based on the host directive
    /// and global configuration.
    pub zone: Option<CacheZoneId>,
}

impl Default for CacheConfig {
    #[inline]
    fn default() -> Self {
        Self {
            enabled: false,
            max_response_size: DEFAULT_MAX_CACHE_RESPONSE_SIZE,
            litespeed_override_cache_control: false,
            ignore_request_cache_control: false,
            emit_litespeed_headers: false,
            enable_stale_while_revalidate: true,
            enable_stale_if_error: true,
            coalesce_timeout: std::time::Duration::from_secs(DEFAULT_COALESCE_TIMEOUT_SECS),
            vary_headers: Vec::new(),
            vary_cookies: Vec::new(),
            ignored_store_headers: Vec::new(),
            purge_method: false,
            purge_allowed_ips: Vec::new(),
            purge_propagation: PurgePropagationConfig::default(),
            zone: None,
        }
    }
}

#[must_use]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn parse_cache_config(configuration: &LayeredConfiguration) -> CacheConfig {
    let enabled = parse_cache_enabled(configuration);
    let max_response_size = get_nested_non_negative_usize(
        configuration,
        "max_response_size",
        DEFAULT_MAX_CACHE_RESPONSE_SIZE,
    );
    let litespeed_override_cache_control =
        get_nested_bool(configuration, "litespeed_override_cache_control", false);
    let emit_litespeed_headers = get_nested_bool(configuration, "emit_litespeed_headers", false);
    let ignore_request_cache_control =
        get_nested_bool(configuration, "ignore_request_cache_control", false);

    let enable_stale_while_revalidate =
        get_nested_bool(configuration, "enable_stale_while_revalidate", true);
    let enable_stale_if_error = get_nested_bool(configuration, "enable_stale_if_error", true);
    let coalesce_timeout = std::time::Duration::from_secs(get_nested_non_negative_u64(
        configuration,
        "coalesce_timeout",
        DEFAULT_COALESCE_TIMEOUT_SECS,
    ));

    let vary_headers = collect_header_names(configuration, "vary");
    let vary_cookies = collect_string_values(configuration, "vary_cookies");
    let ignored_store_headers = collect_header_names(configuration, "ignore");
    let purge_method = get_nested_bool(configuration, "purge_method", false);
    let purge_allowed_ips = collect_purge_allowed_ips(configuration);
    let purge_propagation = parse_purge_propagation(configuration);
    let zone = parse_zone_name(configuration);

    CacheConfig {
        enabled,
        max_response_size,
        litespeed_override_cache_control,
        ignore_request_cache_control,
        emit_litespeed_headers,
        enable_stale_while_revalidate,
        enable_stale_if_error,
        coalesce_timeout,
        vary_headers,
        vary_cookies,
        ignored_store_headers,
        purge_method,
        purge_allowed_ips,
        purge_propagation,
        zone,
    }
}

#[inline]
#[must_use]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn parse_max_entries(configuration: &LayeredConfiguration) -> usize {
    get_nested_non_negative_usize(configuration, "max_entries", DEFAULT_MAX_CACHE_ENTRIES)
}

/// Check whether the host-level cache block explicitly specifies `max_entries`.
///
/// This is distinct from `parse_max_entries()` which reads from any layer
/// (including inherited global values). This function only checks the host
/// chain (the matched host plus nested `location`/`if` layers), excluding
/// both less-specific hosts and global scope, using `get_host_chain_entries`.
#[inline]
#[must_use]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn has_host_max_entries(configuration: &LayeredConfiguration) -> bool {
    for entry in configuration.get_host_chain_entries("cache") {
        if let Some(children) = &entry.children
            && children.directives.contains_key("max_entries")
        {
            return true;
        }
    }
    false
}

/// Whether a host, `location` or `if` scope turns caching on; the innermost
/// one that mentions `cache` decides.
///
/// The global block, always the first layer, only sets up zones and
/// persistence, so it does not enable caching for any host.
fn parse_cache_enabled(configuration: &LayeredConfiguration) -> bool {
    configuration
        .layers
        .iter()
        .skip(1)
        .rev()
        .find_map(|layer| layer.directives.get("cache")?.last())
        .is_some_and(|entry| {
            entry
                .args
                .first()
                .and_then(ferric_core::config::ServerConfigurationValue::as_boolean)
                .unwrap_or(true)
        })
}

fn get_nested_non_negative_usize(
    configuration: &LayeredConfiguration,
    directive: &str,
    default: usize,
) -> usize {
    find_nested_value(configuration, directive)
        .and_then(ferric_core::config::ServerConfigurationValue::as_number)
        .map_or(default, non_negative_usize)
}

fn get_nested_non_negative_u64(
    configuration: &LayeredConfiguration,
    directive: &str,
    default: u64,
) -> u64 {
    find_nested_value(configuration, directive)
        .and_then(ferric_core::config::ServerConfigurationValue::as_number)
        .map_or(default, |value| u64::try_from(value).unwrap_or(0))
}

/// A configured count as `usize`: negative values become 0, and values
/// too large for the target saturate.
fn non_negative_usize(value: i64) -> usize {
    if value < 0 {
        0
    } else {
        usize::try_from(value).unwrap_or(usize::MAX)
    }
}

fn get_nested_bool(configuration: &LayeredConfiguration, directive: &str, default: bool) -> bool {
    cache_blocks(configuration)
        .into_iter()
        .find_map(|block| {
            block.directives.get(directive).and_then(|entries| {
                entries.last().map(|entry| {
                    entry
                        .args
                        .first()
                        .and_then(ferric_core::config::ServerConfigurationValue::as_boolean)
                        .unwrap_or(true)
                })
            })
        })
        .unwrap_or(default)
}

fn find_nested_value<'a>(
    configuration: &'a LayeredConfiguration,
    directive: &str,
) -> Option<&'a ferric_core::config::ServerConfigurationValue> {
    cache_blocks(configuration)
        .into_iter()
        .find_map(|block| block.get_value(directive))
}

fn collect_header_names(configuration: &LayeredConfiguration, directive: &str) -> Vec<HeaderName> {
    let mut names = Vec::new();
    for block in cache_blocks(configuration) {
        if let Some(entries) = block.directives.get(directive) {
            for entry in entries {
                for arg in &entry.args {
                    if let Some(value) = arg.as_str()
                        && let Ok(name) = HeaderName::from_bytes(value.trim().as_bytes())
                        && !names.contains(&name)
                    {
                        names.push(name);
                    }
                }
            }
        }
    }
    names
}

fn collect_string_values(configuration: &LayeredConfiguration, directive: &str) -> Vec<String> {
    let mut values = Vec::new();
    for block in cache_blocks(configuration) {
        if let Some(entries) = block.directives.get(directive) {
            for entry in entries {
                for arg in &entry.args {
                    if let Some(value) = arg.as_str() {
                        let trimmed = value.trim().to_string();
                        if !trimmed.is_empty() && !values.contains(&trimmed) {
                            values.push(trimmed);
                        }
                    }
                }
            }
        }
    }
    values
}

fn collect_purge_allowed_ips(configuration: &LayeredConfiguration) -> Vec<IpCidr> {
    let mut ips = Vec::new();
    for block in cache_blocks(configuration) {
        if let Some(entries) = block.directives.get("purge_allowed_ips") {
            for entry in entries {
                for arg in &entry.args {
                    if let Some(value) = arg.as_str()
                        && let Ok(cidr) = value.parse::<IpCidr>()
                    {
                        ips.push(ferric_http::client_ip::canonical_cidr(cidr));
                    }
                }
            }
        }
    }
    ips
}

/// The `cache` blocks, from the one with the most weight: more specific scopes come first,
/// and in a scope the last block does.
fn cache_blocks(configuration: &LayeredConfiguration) -> Vec<&ServerConfigurationBlock> {
    configuration
        .get_entries_in_application_order("cache", true)
        .into_iter()
        .rev()
        .filter_map(|entry| entry.children.as_ref())
        .collect()
}

fn parse_purge_propagation(configuration: &LayeredConfiguration) -> PurgePropagationConfig {
    let propagation_block = cache_blocks(configuration).into_iter().find_map(|block| {
        block
            .directives
            .get("purge_propagation")
            .and_then(|entries| entries.last())
            .and_then(|entry| entry.children.as_ref())
    });

    let Some(block) = propagation_block else {
        return PurgePropagationConfig::default();
    };

    let control_plane_url = block
        .directives
        .get("control_plane_url")
        .and_then(|entries| entries.last())
        .and_then(|entry| entry.args.first())
        .and_then(|value| value.as_str())
        .map(std::string::ToString::to_string);

    let shared_secret = block
        .directives
        .get("shared_secret")
        .and_then(|entries| entries.last())
        .and_then(|entry| entry.args.first())
        .and_then(|value| value.as_str())
        // Validation rejects a blank secret. It must not count as one here
        // either, since every client can send an empty header.
        .filter(|secret| !secret.trim().is_empty())
        .map(std::string::ToString::to_string);

    let node_id = block
        .directives
        .get("node_id")
        .and_then(|entries| entries.last())
        .and_then(|entry| entry.args.first())
        .and_then(|value| value.as_str())
        .map(std::string::ToString::to_string);

    PurgePropagationConfig {
        control_plane_url,
        shared_secret,
        node_id,
    }
}

/// The zone that a host-level cache block joins with `zone "name"`, if any.
///
/// A `zone` with a block defines a zone at global scope, and nothing joins it by
/// that.
fn parse_zone_name(configuration: &LayeredConfiguration) -> Option<CacheZoneId> {
    cache_blocks(configuration).into_iter().find_map(|block| {
        block
            .directives
            .get("zone")?
            .iter()
            .rev()
            .filter(|entry| entry.children.is_none())
            .find_map(|entry| entry.args.first()?.as_str())
            .map(|name| CacheZoneId::Named(name.to_owned()))
    })
}

/// Parse `max_entries` for a named zone from the global `cache` block.
///
/// Looks for `zone "name" { max_entries = N }` inside the global cache block.
/// Returns `Some(max_entries)` if the zone is defined, `None` otherwise.
#[must_use]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn parse_global_zone_max_entries(
    configuration: &LayeredConfiguration,
    zone_name: &str,
) -> Option<usize> {
    for children in cache_blocks(configuration) {
        if let Some(zone_entries) = children.directives.get("zone") {
            for zone_entry in zone_entries.iter().rev() {
                if zone_entry
                    .args
                    .first()
                    .and_then(|v| v.as_str())
                    .is_some_and(|name| name == zone_name)
                    && let Some(zone_block) = &zone_entry.children
                    && let Some(max_entries_directives) = zone_block.directives.get("max_entries")
                    && let Some(directive) = max_entries_directives.last()
                    && let Some(value) = directive.args.first()
                    && let Some(max_entries) = value.as_number()
                {
                    return Some(non_negative_usize(max_entries));
                }
            }
        }
    }
    None
}

/// Detect whether a global zone exists in the configuration.
///
/// A global zone exists when the global `cache` block contains `max_entries`
/// but does NOT contain any explicit `zone` blocks. In this case, all hosts
/// without an explicit `zone` directive share the global cache store. The blocks
/// of a wildcard host that others inherit from are not global.
#[must_use]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn has_global_zone(configuration: &LayeredConfiguration) -> bool {
    let has = |directive| {
        global_blocks(configuration).any(|block| block.directives.contains_key(directive))
    };
    has("max_entries") && !has("zone")
}

/// The capacity of the global zone, which must not depend on the host whose
/// request comes first.
#[must_use]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn parse_global_max_entries(configuration: &LayeredConfiguration) -> usize {
    global_blocks(configuration)
        .filter_map(|block| block.directives.get("max_entries")?.last())
        .last()
        .and_then(|entry| entry.args.first()?.as_number())
        .map_or(DEFAULT_MAX_CACHE_ENTRIES, non_negative_usize)
}

/// The zones that a request to one of the hosts in `configuration` can use.
#[must_use]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn configured_zones(configuration: &ServerConfiguration) -> HashSet<CacheZoneId> {
    let caches = configuration.entries_in_all_blocks("cache");
    let global_caches = configuration.global_config.directives.get("cache");
    // The global blocks have defaults, but don't turn the cache on.
    if caches.len() <= global_caches.map_or(0, Vec::len) {
        return HashSet::new();
    }
    let named = caches
        .iter()
        .filter_map(|cache| cache.children.as_ref()?.directives.get("zone"))
        .flatten()
        .filter_map(|zone| zone.args.first()?.as_str())
        .map(|name| CacheZoneId::Named(name.to_owned()));
    // A host can also use the `cache` of a block for all hosts.
    let hosts = configuration
        .ports
        .values()
        .flatten()
        .flat_map(|port| &port.hosts)
        .filter_map(|(filters, _)| filters.host.as_deref())
        .chain([DEFAULT_HOST_ZONE])
        .map(|host| CacheZoneId::Host(host.to_owned()));
    let mut global = LayeredConfiguration::new();
    global.add_layer(Arc::clone(&configuration.global_config));
    named
        .chain(hosts)
        .chain(has_global_zone(&global).then_some(CacheZoneId::Global))
        .collect()
}

/// The `cache` blocks at global scope. The global layer is always added first
/// (see the http-server resolver).
fn global_blocks(
    configuration: &LayeredConfiguration,
) -> impl Iterator<Item = &ServerConfigurationBlock> {
    configuration
        .layers
        .first()
        .into_iter()
        .flat_map(|layer| cache_block_children(layer))
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct PersistConfig {
    /// Parent of the zone's own directory, which holds its snapshot and
    /// journal.
    pub dir: PathBuf,
    /// How often queued mutations are flushed to the journal.
    pub interval: Duration,
    /// Whether private-scoped entries are written to disk.
    pub include_private: bool,
}

/// Resolve persistence settings for `zone` from the layered configuration, or
/// `None` when no block sets `persist` and the zone stays in memory only.
///
/// Each directive is taken from the first block, in precedence order, that
/// defines it:
///
/// 1. The host-level `cache` block (never for the global zone, whose store is
///    shared and must not depend on any single host's block).
/// 2. The named zone's `zone "name" { ... }` block inside the global cache.
/// 3. The global `cache` block.
///
/// Durations below `MIN_PERSIST_INTERVAL` are clamped up to it.
#[must_use]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn resolve_persist_config(
    zone: &CacheZoneId,
    configuration: &LayeredConfiguration,
) -> Option<PersistConfig> {
    // The first layer is the global one, see `global_blocks`. Any later layers
    // are host/path scopes.
    let layers = &configuration.layers;

    let mut blocks: Vec<&ServerConfigurationBlock> = Vec::new();
    match zone {
        CacheZoneId::Global => {
            blocks.extend(global_blocks(configuration));
        }
        CacheZoneId::Host(_) => {
            for layer in layers.iter().rev() {
                blocks.extend(cache_block_children(layer));
            }
        }
        CacheZoneId::Named(name) => {
            // Host/path scopes first (everything but the global layer at
            // index 0), in priority order.
            for layer in layers.iter().skip(1).rev() {
                blocks.extend(cache_block_children(layer));
            }
            if let Some(block) = named_zone_block(configuration, name) {
                blocks.push(block);
            }
            blocks.extend(global_blocks(configuration));
        }
    }

    Some(PersistConfig {
        dir: blocks.iter().find_map(|block| block_persist_dir(block))?,
        interval: blocks
            .iter()
            .find_map(|block| block_persist_interval(block))
            .unwrap_or(DEFAULT_PERSIST_INTERVAL)
            .max(MIN_PERSIST_INTERVAL),
        include_private: blocks
            .iter()
            .find_map(|block| block_persist_private(block))
            .unwrap_or(false),
    })
}

fn cache_block_children(
    layer: &ServerConfigurationBlock,
) -> impl Iterator<Item = &ServerConfigurationBlock> + '_ {
    layer
        .directives
        .get("cache")
        .into_iter()
        .flatten()
        .filter_map(|entry| entry.children.as_ref())
}

fn named_zone_block<'a>(
    configuration: &'a LayeredConfiguration,
    zone_name: &str,
) -> Option<&'a ServerConfigurationBlock> {
    for children in cache_blocks(configuration) {
        let Some(zone_entries) = children.directives.get("zone") else {
            continue;
        };
        for zone_entry in zone_entries.iter().rev() {
            if zone_entry
                .args
                .first()
                .and_then(|v| v.as_str())
                .is_some_and(|name| name == zone_name)
            {
                return zone_entry.children.as_ref();
            }
        }
    }
    None
}

fn block_persist_dir(block: &ServerConfigurationBlock) -> Option<PathBuf> {
    block
        .directives
        .get("persist")?
        .last()?
        .args
        .first()?
        .as_str()
        .map(PathBuf::from)
}

fn block_persist_interval(block: &ServerConfigurationBlock) -> Option<Duration> {
    let value = block
        .directives
        .get("persist_interval")?
        .last()?
        .args
        .first()?
        .as_str()?;
    parse_duration(value).ok()
}

fn block_persist_private(block: &ServerConfigurationBlock) -> Option<bool> {
    block
        .directives
        .get("persist_private")?
        .last()?
        .args
        .first()
        .and_then(ferric_core::config::ServerConfigurationValue::as_boolean)
        .or(Some(true))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use ferric_core::config::{ServerConfigurationDirectiveEntry, ServerConfigurationValue};
    use rustc_hash::FxHashMap;

    use super::*;

    fn cache_layer(directives: &[(&str, &str)]) -> Arc<ServerConfigurationBlock> {
        let block = |directives| ServerConfigurationBlock {
            directives: Arc::new(directives),
            matchers: FxHashMap::default(),
            span: None,
        };
        let cache_directives: FxHashMap<_, _> = directives
            .iter()
            .map(|(name, value)| {
                let entry = ServerConfigurationDirectiveEntry {
                    args: vec![ServerConfigurationValue::String((*value).to_owned(), None)],
                    children: None,
                    span: None,
                };
                ((*name).to_owned(), vec![entry])
            })
            .collect();
        let cache = ServerConfigurationDirectiveEntry {
            args: Vec::new(),
            children: Some(block(cache_directives)),
            span: None,
        };
        Arc::new(block(FxHashMap::from_iter([(
            "cache".to_owned(),
            vec![cache],
        )])))
    }

    fn layered(global: &[(&str, &str)], host: &[(&str, &str)]) -> LayeredConfiguration {
        let mut configuration = LayeredConfiguration::new();
        configuration.add_layer(cache_layer(global));
        configuration.add_layer(cache_layer(host));
        configuration
    }

    // Requirement: an entry for an IPv4-mapped IPv6 address or range allows the IPv4
    // clients, which are compared in that form.
    #[test]
    fn mapped_addresses_that_may_purge_are_ipv4_addresses() {
        for (value, expected) in [
            ("::ffff:192.0.2.0/120", "192.0.2.0/24"),
            ("::ffff:192.0.2.1", "192.0.2.1"),
        ] {
            let configuration = layered(&[], &[("purge_allowed_ips", value)]);
            let expected: IpCidr = expected.parse().unwrap();
            assert_eq!(collect_purge_allowed_ips(&configuration), [expected]);
        }
    }

    // Requirement: zones do not share their files, and these stay inside the
    // persistence directory, whatever the names are.
    #[test]
    fn every_zone_has_a_directory_of_its_own() {
        let host = |name: &str| CacheZoneId::Host(name.to_owned());
        let named = |name: &str| CacheZoneId::Named(name.to_owned());
        for (zone, directory) in [
            (host("example.com"), "example.com"),
            (host("_default"), "_default"),
            (host(".."), ".%2e"),
            (host("."), "%2e"),
            (host("[::1]"), "%5b%3a%3a1%5d"),
            (CacheZoneId::Global, "@global"),
            (named("shared"), "zone@shared"),
            (named("../x"), "zone@..%2fx"),
        ] {
            assert_eq!(zone.directory_name(), directory);
        }

        let mut directories =
            std::collections::HashSet::from([CacheZoneId::Global.directory_name()]);
        let long = "ü".repeat(300);
        let other_long = format!("{long}x");
        for label in [
            "global",
            "@global",
            "a b",
            "a_b",
            "a%20b",
            "A_b",
            "a_b.",
            "ü",
            "zone@a_b",
            "",
            &long,
            &other_long,
        ] {
            for zone in [host(label), named(label)] {
                let name = zone.directory_name();
                assert!(name.len() <= 200, "{name}");
                assert!(directories.insert(name.to_lowercase()), "{name}");
            }
        }
    }

    #[test]
    fn a_zone_without_a_persist_directory_is_not_persisted() {
        let configuration = layered(&[("persist_interval", "5s")], &[]);
        let zone = CacheZoneId::Host("example.com".to_owned());
        assert_eq!(resolve_persist_config(&zone, &configuration), None);
    }

    #[test]
    fn each_persist_directive_comes_from_the_first_block_that_sets_it() {
        let configuration = layered(
            &[("persist", "/global"), ("persist_interval", "5s")],
            &[("persist", "/host")],
        );
        let zone = CacheZoneId::Host("example.com".to_owned());
        assert_eq!(
            resolve_persist_config(&zone, &configuration),
            Some(PersistConfig {
                dir: PathBuf::from("/host"),
                interval: Duration::from_secs(5),
                include_private: false,
            })
        );
    }

    #[test]
    fn the_global_zone_ignores_the_host_block() {
        let configuration = layered(&[], &[("persist", "/host")]);
        assert_eq!(
            resolve_persist_config(&CacheZoneId::Global, &configuration),
            None
        );

        let configuration = layered(&[("persist", "/global")], &[("persist", "/host")]);
        assert_eq!(
            resolve_persist_config(&CacheZoneId::Global, &configuration),
            Some(PersistConfig {
                dir: PathBuf::from("/global"),
                interval: DEFAULT_PERSIST_INTERVAL,
                include_private: false,
            })
        );
    }

    #[test]
    fn only_a_host_block_enables_caching() {
        let global = [
            ("max_entries", "16"),
            ("zone", "shared"),
            ("persist", "/global"),
        ];
        let without_host_block = |global: &[(&str, &str)]| {
            let mut configuration = LayeredConfiguration::new();
            configuration.add_layer(cache_layer(global));
            configuration.add_layer(Arc::new(ServerConfigurationBlock {
                directives: Arc::new(FxHashMap::default()),
                matchers: FxHashMap::default(),
                span: None,
            }));
            configuration
        };
        for directive in global {
            assert!(
                !parse_cache_config(&without_host_block(&[directive])).enabled,
                "global {directive:?}"
            );
            assert!(
                parse_cache_config(&layered(&global, &[directive])).enabled,
                "host {directive:?}"
            );
        }
        assert!(parse_cache_config(&layered(&global, &[])).enabled);
    }

    fn propagation_layer(shared_secret: &str) -> ServerConfigurationBlock {
        let layer = cache_layer(&[("shared_secret", shared_secret)]);
        let mut propagation = layer.directives["cache"][0].clone();
        propagation.args.clear();
        let block = |name: &str, entry| ServerConfigurationBlock {
            directives: Arc::new(FxHashMap::from_iter([(name.to_owned(), vec![entry])])),
            matchers: FxHashMap::default(),
            span: None,
        };
        let cache = ServerConfigurationDirectiveEntry {
            args: Vec::new(),
            children: Some(block("purge_propagation", propagation)),
            span: None,
        };
        block("cache", cache)
    }

    #[test]
    fn an_empty_purge_secret_is_rejected_and_never_used() {
        use ferric_core::config::validator::{
            ConfigurationValidator, ConfigurationValidatorContext,
        };

        let mut ctx = ConfigurationValidatorContext {
            used_directives: std::collections::HashSet::new(),
            is_global: false,
            scoped_validators: std::rc::Rc::default(),
            diagnostics: Vec::new(),
            scope: None,
        };
        for (secret, usable) in [("", false), (" \t", false), ("hunter2", true)] {
            let layer = propagation_layer(secret);
            let result = crate::HttpCacheConfigurationValidator.validate_block(&layer, &mut ctx);
            assert_eq!(result.is_ok(), usable, "{secret:?}: {result:?}");
            if let Err(error) = result {
                assert!(error.to_string().contains("shared_secret"), "{error}");
            }

            let mut configuration = LayeredConfiguration::new();
            configuration.add_layer(Arc::new(layer));
            let parsed = parse_purge_propagation(&configuration).shared_secret;
            assert_eq!(parsed.is_some(), usable, "{secret:?}");
        }
    }
}
