//! Upstream resolution and load balancing logic.

mod affinity;
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) mod circuit;
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) mod flapping;
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) mod lb;
mod resolution;
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) mod unused;

#[cfg(test)]
mod tests;

use ferric_observability::LogAttributeValue;

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) use affinity::AffinityMap;
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) use resolution::{BackendSet, SelectionOutcome, resolve_upstreams};

/// The hash that places affinity keys and backends.
///
/// XXH3 gives every build of Ferric on every CPU the same value. Several
/// instances behind one load balancer so send a client to the same backend.
#[inline]
fn stable_hash(bytes: &[u8], seed: u64) -> u64 {
    xxhash_rust::xxh3::xxh3_64_with_seed(bytes, seed)
}

/// Obtains log attributes and upstream log ID for health checking
#[inline]
#[must_use]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn health_upstream_attrs(
    upstream: &std::sync::Arc<crate::types::upstream::ResolvedUpstream>,
) -> (Vec<(&'static str, LogAttributeValue)>, String) {
    let mut health_attrs = Vec::with_capacity(8);
    let upstream_url = upstream.proxy_to.clone();
    health_attrs.push((
        "upstream.address",
        LogAttributeValue::String(upstream_url.clone()),
    ));
    health_attrs.push((
        "ferric.proxy.backend_url",
        LogAttributeValue::String(upstream_url.clone()),
    ));
    if let Some(ref unix_path) = upstream.proxy_unix {
        health_attrs.push((
            "ferric.proxy.backend_unix_path",
            LogAttributeValue::String(unix_path.clone()),
        ));
    }
    if let Some(ref connect_to) = upstream.connect_to {
        health_attrs.push((
            "ferric.proxy.backend_resolved_ip",
            LogAttributeValue::String(connect_to.to_string()),
        ));
    }
    let upstream_log_id = if let Some(ref connect_to) = upstream.connect_to {
        format!("{upstream_url} (at {connect_to})")
    } else {
        upstream_url
    };

    (health_attrs, upstream_log_id)
}
