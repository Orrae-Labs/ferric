use std::sync::OnceLock;
use std::time::Duration;

use ferric_http::HttpContext;
use ferric_http::trace_context;
use ferric_observability::{Event, LogAttributeValue, LogEvent, LogLevel};
use http::header::HeaderName;

use crate::config::{CacheZoneId, PurgePropagationConfig};
use crate::lscache::{PurgeMode, PurgeOperation, PurgeSelector};
use crate::policy::CacheScope;
use crate::store::{CacheStore, PrivatePurge, Purged, ScopeCounts};
use ferric_observability::{
    Measurement, MetricAttributeValue, MetricEvent, MetricValue, UnsignedOrFloat,
};

pub(super) const PURGE_SOURCE_HEADER: HeaderName = HeaderName::from_static("x-purge-source");
pub(super) const PURGE_SECRET_HEADER: HeaderName = HeaderName::from_static("x-purge-secret");

const LOG_TARGET: &str = "ferric-http-cache";

pub(super) type PropagationClient = hyper_util::client::legacy::Client<
    hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>,
    http_body_util::Full<bytes::Bytes>,
>;

/// Get a value from a `OnceLock`, building it on first use.
///
/// A failed build is **not** cached, so the next call retries. Only a
/// successful value is stored, so the builder runs at most once in the
/// success path (modulo a benign race between concurrent first calls).
pub(super) fn get_or_build<T, E>(
    cell: &OnceLock<T>,
    build: impl Fn() -> Result<T, E>,
) -> Result<&T, E> {
    if let Some(value) = cell.get() {
        return Ok(value);
    }
    let value = build()?;
    // A concurrent first call may have stored a value meanwhile; that one
    // is kept and `value` is dropped.
    Ok(cell.get_or_init(|| value))
}

#[derive(Clone, Copy)]
pub(super) struct PurgePropagation<'a> {
    pub(super) config: &'a PurgePropagationConfig,
    pub(super) secondary_runtime: &'a OnceLock<tokio::runtime::Handle>,
    pub(super) client: &'a OnceLock<PropagationClient>,
}

/// Reports how many entries of each scope were purged, and how many are left.
fn emit_purge_metrics<const N: usize>(
    ctx: &HttpContext,
    zone_id: &CacheZoneId,
    store: &CacheStore,
    counts: [ScopeCounts; N],
) {
    let of_scope = |count: fn(ScopeCounts) -> usize| counts.into_iter().map(count).sum();
    for (scope, purged) in [
        (CacheScope::Public, of_scope(|counts| counts.public)),
        (CacheScope::Private, of_scope(|counts| counts.private)),
    ] {
        emit_purge_metric(ctx, zone_id, scope, purged, store.len());
    }
}

/// Emit the purge metric for one cache scope, together with the entries
/// gauge reflecting the store size after the purge.
#[inline]
fn emit_purge_metric(
    ctx: &HttpContext,
    zone_id: &CacheZoneId,
    scope: CacheScope,
    purged: usize,
    items: usize,
) {
    if purged == 0 {
        return;
    }
    ctx.events.emit(Event::Metric(MetricEvent {
        name: "ferric.cache.purges",
        attributes: vec![
            (
                "ferric.cache.zone",
                MetricAttributeValue::String(zone_id.label().to_string()),
            ),
            (
                "ferric.cache.scope",
                MetricAttributeValue::StaticStr(scope.as_str()),
            ),
        ],
        measurement: Measurement::Counter(UnsignedOrFloat::U64(purged as u64)),
        unit: Some("{entry}"),
        description: Some("Number of cache entries removed by a purge or a write request."),
        trace_context: trace_context::current_event_trace_context(ctx),
    }));
    ctx.events.emit(Event::Metric(MetricEvent {
        name: "ferric.cache.entries",
        attributes: vec![(
            "ferric.cache.zone",
            MetricAttributeValue::String(zone_id.label().to_string()),
        )],
        measurement: Measurement::Gauge(MetricValue::U64(items as u64)),
        unit: Some("{entry}"),
        description: Some("Number of entries currently stored in the HTTP cache."),
        trace_context: trace_context::current_event_trace_context(ctx),
    }));
}

/// Purge the store for the given operations and report the outcome.
///
/// This is the single seam through which every purge flows. It owns the
/// store purge, the per-scope purge metrics, the purge debug log, and the
/// optional control-plane webhook fan-out (deriving the propagated paths
/// from the operations' selectors and deduplicating them).
///
/// `propagation` is `Some` when the purge should be sent on to the
/// control-plane, and `None` for a purge that must stay local.
pub(super) fn purge(
    ctx: &HttpContext,
    zone_id: &CacheZoneId,
    store: &CacheStore,
    operations: &[PurgeOperation],
    private: PrivatePurge<'_>,
    requesting_host: Option<&str>,
    propagation: Option<PurgePropagation<'_>>,
) -> Purged {
    let purged = store.purge(operations, private, requesting_host);
    emit_purge_metrics(ctx, zone_id, store, [purged.deleted, purged.expired]);
    let total_stale = purged.expired.total();
    let total_purged = purged.deleted.total() + total_stale;

    if total_purged > 0 {
        ctx.events.emit(Event::Log(LogEvent {
            level: LogLevel::Debug,
            target: LOG_TARGET,
            message: if total_stale > 0 {
                format!("Purged {total_purged} cache entries ({total_stale} stale; served stale until revalidated)")
            } else {
                format!("Purged {total_purged} cache entries")
            },
            summary: "Cache purged".into(),
            attributes: vec![(
                "cache.purged.count",
                LogAttributeValue::I64(i64::try_from(total_purged).unwrap_or(i64::MAX)),
            )],
            trace_context: trace_context::current_event_trace_context(ctx),
        }));
    } else {
        // Keeps a purge that matched nothing visible in the metrics.
        ctx.events.emit(Event::Metric(MetricEvent {
            name: "ferric.cache.zero_purge",
            attributes: vec![
                (
                    "ferric.cache.zone",
                    MetricAttributeValue::String(zone_id.label().to_string()),
                ),
                ("ferric.cache.scope", MetricAttributeValue::StaticStr("all")),
            ],
            measurement: Measurement::Counter(UnsignedOrFloat::U64(1)),
            unit: Some("{purge}"),
            description: Some("Number of cache purge requests that did not match any entries."),
            trace_context: trace_context::current_event_trace_context(ctx),
        }));
    }

    // Also without a match here: the other nodes can have entries that this one
    // does not have.
    if let Some(propagation) = propagation
        && let Some(url) = &propagation.config.control_plane_url
    {
        let paths = collect_propagation_paths(operations);
        if !paths.is_empty() {
            spawn_propagation_webhooks(propagation, url.clone(), paths, ctx);
        }
    }

    purged
}

/// Removes the stored responses for the URL of a successful write request, and
/// reports them like a purge. This stays local: other nodes have not seen the
/// request.
pub(super) fn invalidate_url(
    ctx: &HttpContext,
    zone_id: &CacheZoneId,
    store: &CacheStore,
    host: &str,
    base_key: &str,
) {
    let removed = store.invalidate_url(host, base_key);
    let total = removed.total();
    if total == 0 {
        return;
    }
    emit_purge_metrics(ctx, zone_id, store, [removed]);
    ctx.events.emit(Event::Log(LogEvent {
        level: LogLevel::Debug,
        target: LOG_TARGET,
        message: format!("Removed {total} cache entries for the URL of a write request"),
        summary: "Cache invalidated by a write request".into(),
        attributes: vec![(
            "cache.purged.count",
            LogAttributeValue::I64(i64::try_from(total).unwrap_or(i64::MAX)),
        )],
        trace_context: trace_context::current_event_trace_context(ctx),
    }));
}

/// Removes the stored responses in the cache groups that the answer to a write request names
/// (RFC 9875 section 3), for all clients. Like [`invalidate_url`], this stays local.
pub(super) fn invalidate_groups(
    ctx: &HttpContext,
    zone_id: &CacheZoneId,
    store: &CacheStore,
    host: &str,
    base_key: &str,
    names: Vec<String>,
) {
    let Some(origin) = crate::store::origin_of(base_key) else {
        return;
    };
    let operation = PurgeOperation {
        // The groups of private responses count too.
        scope: CacheScope::Public,
        selectors: vec![PurgeSelector::Groups { origin, names }],
        mode: PurgeMode::Delete,
    };
    purge(
        ctx,
        zone_id,
        store,
        &[operation],
        PrivatePurge::AllClients,
        Some(host),
        None,
    );
}

/// Map purge selectors to the paths sent to the control-plane, deduplicated.
///
/// Operations on private entries are left out. They are about one client, which
/// the webhook can't name, and another node would purge the path for everyone.
pub(super) fn collect_propagation_paths(operations: &[PurgeOperation]) -> Vec<String> {
    let mut paths: Vec<String> = Vec::new();
    let public = operations
        .iter()
        .filter(|operation| operation.scope == CacheScope::Public);
    for operation in public {
        for selector in &operation.selectors {
            let path = match selector {
                PurgeSelector::All => "*".to_string(),
                PurgeSelector::Url(url) => url.clone(),
                PurgeSelector::UrlPath(path) => path.clone(),
                PurgeSelector::Tag(tag) => format!("tag={tag}"),
                // Other nodes have not seen the write, see `invalidate_url`.
                PurgeSelector::Groups { .. } => continue,
            };
            if !paths.contains(&path) {
                paths.push(path);
            }
        }
    }
    paths
}

fn spawn_propagation_webhooks(
    propagation: PurgePropagation<'_>,
    url: String,
    paths: Vec<String>,
    ctx: &HttpContext,
) {
    let Some(handle) = propagation.secondary_runtime.get() else {
        ctx.events.emit(Event::Log(LogEvent {
            level: LogLevel::Warn,
            target: LOG_TARGET,
            message: "Distributed cache purge not yet available".to_string(),
            summary: "Distributed cache purge not yet available".into(),
            attributes: Vec::new(),
            trace_context: trace_context::current_event_trace_context(ctx),
        }));
        return;
    };

    let client = match get_or_build(propagation.client, build_propagation_client) {
        Ok(client) => client.clone(),
        Err(error) => {
            ctx.events.emit(Event::Log(LogEvent {
                level: LogLevel::Warn,
                target: LOG_TARGET,
                message: format!("Purge propagation to control-plane failed: {error}"),
                summary: "Purge propagation failed".into(),
                attributes: vec![(
                    "error.message",
                    LogAttributeValue::String(error.to_string()),
                )],
                trace_context: trace_context::current_event_trace_context(ctx),
            }));
            return;
        }
    };

    let shared_secret = propagation.config.shared_secret.clone();
    let node_id = propagation.config.node_id.clone();
    let events = ctx.events.clone();
    let trace_context = trace_context::current_event_trace_context(ctx);
    handle.spawn(async move {
        for path in &paths {
            if let Err(error) = send_propagation_webhook(
                &client,
                &url,
                shared_secret.as_deref(),
                node_id.as_deref(),
                path,
            )
            .await
            {
                events.emit(Event::Log(LogEvent {
                    level: LogLevel::Warn,
                    target: LOG_TARGET,
                    message: format!("Purge propagation to control-plane failed: {error}"),
                    summary: "Purge propagation failed".into(),
                    attributes: vec![(
                        "error.message",
                        LogAttributeValue::String(error.to_string()),
                    )],
                    trace_context: trace_context.clone(),
                }));
            }
        }
    });
}

/// Build an HTTPS client for outbound purge propagation webhooks.
fn build_propagation_client() -> Result<PropagationClient, Box<dyn std::error::Error + Send + Sync>>
{
    use hyper_rustls::HttpsConnectorBuilder;

    let root_store = ferric_tls::config::default_server_roots()?;

    let tls_config = ferric_tls::builder::client_config_builder()?
        .with_root_certificates(root_store)
        .with_no_client_auth();

    let https = HttpsConnectorBuilder::new()
        .with_tls_config(tls_config)
        .https_or_http()
        .enable_http1()
        .enable_http2()
        .build();

    Ok(
        hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
            .build(https),
    )
}

/// Send a purge webhook to the external control-plane service.
///
/// The webhook is a `POST` with a JSON body containing the purged path and the
/// originating node ID. The control-plane is expected to fan out `PURGE`
/// requests to all other registered edges.
async fn send_propagation_webhook(
    client: &PropagationClient,
    url: &str,
    shared_secret: Option<&str>,
    node_id: Option<&str>,
    path: &str,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let body = serde_json::json!({
        "path": path,
        "origin": node_id.unwrap_or("unknown"),
    });

    let mut request = http::Request::builder()
        .method(http::Method::POST)
        .uri(url)
        .header(http::header::CONTENT_TYPE, "application/json");

    if let Some(secret) = shared_secret {
        request = request.header(&PURGE_SECRET_HEADER, secret);
    }

    let request = request.body(http_body_util::Full::new(bytes::Bytes::from(
        serde_json::to_vec(&body)?,
    )))?;

    let response = tokio::time::timeout(Duration::from_secs(5), client.request(request)).await??;

    if !response.status().is_success() {
        return Err(format!("control-plane returned HTTP {}", response.status()).into());
    }

    Ok(())
}
