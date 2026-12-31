mod helpers;
mod key;
mod outcome;
mod purge;
mod response_helpers;
mod revalidation;
mod run_helpers;
mod served;
#[cfg(test)]
mod tests;

use std::collections::HashSet;
use std::hash::{Hash, Hasher};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use ahash::AHashMap;
use async_trait::async_trait;
use dashmap::DashMap;
use ferric_core::config::ServerConfigurationBlock;
use ferric_core::config::layer::LayeredConfiguration;
use ferric_core::pipeline::{PipelineError, Stage, StageOutcome};
use ferric_core::registry::StageConstraint;
use ferric_http::HttpContext;
use http::{HeaderMap, Method, StatusCode, header};
use rustc_hash::FxHashMap;
use typemap_rev::TypeMapKey;

use crate::config::{
    CacheConfig, CacheZoneId, PurgePropagationConfig, parse_cache_config, parse_max_entries,
    resolve_persist_config,
};
use crate::policy::{RequestCachePolicy, RequestReason};
use crate::store::persist::writer::{PersistManager, RestoreStop, restore_zone};
use crate::store::{CacheStore, StoreStats};

use self::helpers::active_config_generation;
use self::key::RequestHost;
use self::purge::{PropagationClient, PurgePropagation};
use self::response_helpers::ForwardReason;
use self::revalidation::Nominated;
use self::served::ClientRequest;

const STAGE_NAME: &str = "cache";

struct RequestStateKey;

impl TypeMapKey for RequestStateKey {
    type Value = RequestState;
}

/// The state of a request that this stage runs in the background, until it runs.
struct BackgroundStateKey;

impl TypeMapKey for BackgroundStateKey {
    type Value = RequestState;
}

/// Who gets the response of the upstream.
#[derive(Clone, Copy)]
enum Recipient {
    Client,
    /// Only the cache. The client already got the stale response.
    Cache,
}

struct RequestState {
    recipient: Recipient,
    config: Arc<CacheConfig>,
    zone_id: CacheZoneId,
    base_key: String,
    host: RequestHost,
    request_headers: HeaderMap,
    request_cookies: AHashMap<String, String>,
    request_variables: FxHashMap<String, String>,
    private_key: Option<String>,
    purge_url: String,
    request_policy: RequestCachePolicy,
    has_authorization: bool,
    method: Method,
    /// When the request was handed on, which is the earliest that the upstream
    /// can have answered it.
    request_time: Instant,
    lookup_result: LookupResult,
    store: Arc<CacheStore>,
    /// When present, notifies coalesced waiters when the leader completes.
    _inflight_guard: Option<InflightGuard>,
}

impl RequestState {
    fn head_only(&self) -> bool {
        self.method == Method::HEAD
    }

    const fn client(&self) -> ClientRequest<'_> {
        ClientRequest {
            method: &self.method,
            headers: &self.request_headers,
        }
    }

    /// Whether a stored response may answer the request when the upstream
    /// answers with `status`. Only the statuses that RFC 5861 section 4 calls
    /// an error count. Only `GET` responses are stored, and they answer only
    /// `GET` and `HEAD`: a failed write must be reported as failed (RFC 9111
    /// section 4).
    fn may_use_stale_on_error(&self, status: StatusCode) -> bool {
        matches!(self.recipient, Recipient::Client)
            && matches!(status.as_u16(), 500 | 502 | 503 | 504)
            && self.config.enable_stale_if_error
            && !self.request_policy.reason.excludes_cache()
            && matches!(self.method, Method::GET | Method::HEAD)
            && !self.request_headers.contains_key(header::UPGRADE)
    }

    /// The host whose stored responses for the request URL are out of date
    /// after an answer with `status`.
    ///
    /// Every method that is not known to be safe counts, if its answer is not
    /// an error (RFC 9111 section 4.4). `QUERY` is safe (RFC 10008 section 2).
    /// `CONNECT` names no resource, only an address. `Location` and
    /// `Content-Location` are not followed, so an answer never removes entries of
    /// another URL.
    fn invalidated_host(&self, status: StatusCode) -> Option<&str> {
        self.written_host()
            .filter(|_| status.is_success() || status.is_redirection())
    }

    /// The host of a write request, unless a `handle_error` block answers it.
    fn written_host(&self) -> Option<&str> {
        let is_unsafe = !matches!(
            self.method.as_str(),
            "GET" | "HEAD" | "OPTIONS" | "TRACE" | "QUERY" | "CONNECT"
        );
        let is_error_page = matches!(self.request_policy.reason, RequestReason::ErrorHandling);
        self.host.name().filter(|_| is_unsafe && !is_error_page)
    }
}

enum LookupResult {
    /// The request is answered.
    Hit,
    /// A response is stored that can answer the request once the upstream has
    /// confirmed or replaced it.
    Revalidate {
        nominated: Nominated,
        stats: StoreStats,
        forward: ForwardReason,
        /// The key of the fetch that this request leads for others.
        inflight_key: Option<String>,
    },
    Miss {
        stats: StoreStats,
        forward: ForwardReason,
        /// The key of the fetch that this request leads for others.
        inflight_key: Option<String>,
    },
    Bypass {
        reason: RequestReason,
    },
}

/// RAII guard that calls `complete_fetch` when dropped, notifying coalesced waiters.
struct InflightGuard {
    store: Arc<CacheStore>,
    cache_key: String,
}

impl Drop for InflightGuard {
    #[inline]
    fn drop(&mut self) {
        self.store.complete_fetch(&self.cache_key);
    }
}

/// Configuration layers, compared by identity.
///
/// It owns the layers, so the address of one cannot be reused by another
/// configuration while it is a key.
struct LayerSet(Vec<Arc<ServerConfigurationBlock>>);

impl LayerSet {
    /// The layers that define `cache`.
    fn with_cache(configuration: &LayeredConfiguration) -> Self {
        Self(
            configuration
                .layers
                .iter()
                .filter(|layer| layer.has_directive("cache"))
                .map(Arc::clone)
                .collect(),
        )
    }
}

impl PartialEq for LayerSet {
    fn eq(&self, other: &Self) -> bool {
        self.0.len() == other.0.len()
            && self
                .0
                .iter()
                .zip(&other.0)
                .all(|(left, right)| Arc::ptr_eq(left, right))
    }
}

impl Eq for LayerSet {}

impl Hash for LayerSet {
    fn hash<H: Hasher>(&self, state: &mut H) {
        for layer in &self.0 {
            Arc::as_ptr(layer).hash(state);
        }
    }
}

/// The configured `max_entries` of a zone.
fn zone_max_entries(
    zone_id: &CacheZoneId,
    configuration: &ferric_core::config::layer::LayeredConfiguration,
) -> usize {
    match zone_id {
        CacheZoneId::Named(name) => {
            crate::config::parse_global_zone_max_entries(configuration, name)
                .unwrap_or(crate::config::DEFAULT_MAX_CACHE_ENTRIES)
        }
        CacheZoneId::Global => crate::config::parse_global_max_entries(configuration),
        CacheZoneId::Host(_) => parse_max_entries(configuration),
    }
}

/// Tracks the config generation at which a zone's `max_entries` was last applied.
struct ZoneGeneration {
    generation: AtomicU64,
}

pub struct HttpCacheStage {
    /// Cache stores keyed by `CacheZoneId`.
    zones: Arc<DashMap<CacheZoneId, Arc<CacheStore>>>,
    /// Config generation at which each zone's `max_entries` was last applied.
    zone_generations: Arc<DashMap<CacheZoneId, ZoneGeneration>>,
    /// Parsed cache configs, cleared on config reload.
    configs: Arc<DashMap<LayerSet, Arc<CacheConfig>>>,
    /// Config generation at which `configs` was last filled.
    config_generation: Arc<AtomicU64>,
    /// Process-wide persistence manager (journal writer task).
    persist: Arc<PersistManager>,
    /// Empty until the module starts.
    secondary_runtime: Arc<OnceLock<tokio::runtime::Handle>>,
    /// Empty until the first purge webhook. A failed build leaves it empty, so
    /// the next purge retries.
    propagation_client: OnceLock<PropagationClient>,
    /// Serializes zone creation, so a zone is restored from disk once and
    /// no `zones` shard lock is held while the restore awaits.
    zone_init: Arc<tokio::sync::Mutex<()>>,
}

impl HttpCacheStage {
    #[inline]
    pub fn new(
        persist: Arc<PersistManager>,
        secondary_runtime: Arc<OnceLock<tokio::runtime::Handle>>,
    ) -> Self {
        Self {
            zones: Arc::new(DashMap::new()),
            zone_generations: Arc::new(DashMap::new()),
            configs: Arc::new(DashMap::new()),
            config_generation: Arc::new(AtomicU64::new(0)),
            persist,
            secondary_runtime,
            propagation_client: OnceLock::new(),
            zone_init: Arc::new(tokio::sync::Mutex::new(())),
        }
    }

    fn purge_propagation<'a>(&'a self, config: &'a PurgePropagationConfig) -> PurgePropagation<'a> {
        PurgePropagation {
            config,
            secondary_runtime: &self.secondary_runtime,
            client: &self.propagation_client,
        }
    }

    /// Get the cache config for the request, parsing it once per set of layers
    /// that define `cache`. A `location` or `if` block can change the settings
    /// within one host, so the hostname does not identify them.
    #[inline]
    fn get_config(&self, ctx: &HttpContext) -> Arc<CacheConfig> {
        let current_gen = active_config_generation();
        if self.config_generation.load(Ordering::Relaxed) != current_gen {
            self.configs.clear();
            self.config_generation.store(current_gen, Ordering::Relaxed);
        }
        let layers = LayerSet::with_cache(&ctx.configuration);
        if let Some(config) = self.configs.get(&layers) {
            // Fast path (read lock instead of write lock)
            return config.clone();
        }
        self.configs
            .entry(layers)
            .or_insert_with(|| Arc::new(parse_cache_config(&ctx.configuration)))
            .clone()
    }

    /// Get or create a `CacheStore` for the given zone, updating `max_entries`
    /// only when the configuration generation changes (not on every request).
    #[expect(
        clippy::future_not_send,
        reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
    )]
    pub(crate) async fn get_or_create_zone(
        &self,
        zone_id: &CacheZoneId,
        configuration: &ferric_core::config::layer::LayeredConfiguration,
    ) -> Arc<CacheStore> {
        let existing = self.zones.get(zone_id).map(|e| Arc::clone(&e));
        let store = match existing {
            Some(store) => store,
            None => self.create_zone(zone_id, configuration).await,
        };
        if !store.is_cleanup_active() {
            self.ensure_cleanup_task(&store);
        }

        let current_gen = active_config_generation();

        let should_update = match self.zone_generations.get(zone_id) {
            Some(entry) => entry.generation.load(Ordering::Relaxed) != current_gen,
            None => true,
        };

        if should_update {
            store.set_max_entries(zone_max_entries(zone_id, configuration));
            self.zone_generations
                .entry(zone_id.clone())
                .or_insert_with(|| ZoneGeneration {
                    generation: AtomicU64::new(current_gen),
                })
                .generation
                .store(current_gen, Ordering::Relaxed);
        }

        store
    }

    /// Creates a zone, restoring it from disk when persistence is set.
    ///
    /// Holds `zone_init` instead of a `zones` entry while the restore awaits:
    /// a shard lock held across an await blocks every task on the same
    /// worker thread that touches that shard.
    #[expect(
        clippy::future_not_send,
        reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
    )]
    async fn create_zone(
        &self,
        zone_id: &CacheZoneId,
        configuration: &ferric_core::config::layer::LayeredConfiguration,
    ) -> Arc<CacheStore> {
        let _zone_init = self.zone_init.lock().await;
        if let Some(existing) = self.zones.get(zone_id) {
            return Arc::clone(&existing);
        }
        let store = Arc::new(CacheStore::new(zone_max_entries(zone_id, configuration)));
        if let Some(persist_config) = resolve_persist_config(zone_id, configuration) {
            let label = zone_id.label().to_string();
            let zone_dir = persist_config.dir.join(zone_id.directory_name());
            // Replay the on-disk state before registering the zone with the
            // writer: once registered, the writer can compact (and truncate)
            // the journal at any time.
            self.restore_zone_from_disk(&store, &label, &zone_dir).await;
            let persist = self.persist.register_zone(
                label,
                zone_dir,
                persist_config.include_private,
                persist_config.interval,
            );
            store.attach_persistence(persist);
        }
        self.zones.insert(zone_id.clone(), Arc::clone(&store));
        self.ensure_cleanup_task(&store);
        store
    }

    /// Drops the zones that are not in `configured`, after their waiting changes
    /// are on disk.
    pub(crate) async fn release_zones_except(&self, configured: &HashSet<CacheZoneId>) {
        // So that no zone is restored from files that are not complete yet.
        let _zone_init = self.zone_init.lock().await;
        let unused: Vec<CacheZoneId> = self
            .zones
            .iter()
            .map(|zone| zone.key().clone())
            .filter(|zone_id| !configured.contains(zone_id))
            .collect();
        for zone_id in unused {
            self.zone_generations.remove(&zone_id);
            if let Some((_, store)) = self.zones.remove(&zone_id)
                && let Some(zone) = store.persistence()
            {
                self.persist.release_zone(zone);
            }
        }
    }

    fn ensure_cleanup_task(&self, store: &Arc<CacheStore>) {
        if let Some(secondary_runtime) = self.secondary_runtime.get() {
            store.ensure_cleanup_task(secondary_runtime);
        }
    }

    /// Replay a zone's snapshot and journal into a freshly created store.
    #[expect(
        clippy::future_not_send,
        reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
    )]
    async fn restore_zone_from_disk(&self, store: &Arc<CacheStore>, label: &str, zone_dir: &Path) {
        let stats = restore_zone(
            zone_dir,
            |key, entry| store.restore_entry(key, entry),
            |key| store.restore_delete(&key),
        )
        .await;
        self.persist.emit_log(
            ferric_observability::LogLevel::Debug,
            format!(
                "cache persistence: restored zone `{label}`: {} records, {} entries, {} tombstones",
                stats.records, stats.puts, stats.deletes,
            ),
            "Cache entries restored from disk at startup",
            vec![(
                "ferric.cache.zone",
                ferric_observability::LogAttributeValue::String(label.to_string()),
            )],
        );
        match stats.stopped {
            None => {}
            Some(RestoreStop::SnapshotIo | RestoreStop::JournalIo) => {
                self.persist.emit_log(
                    ferric_observability::LogLevel::Warn,
                    format!("cache persistence: could not read on-disk state for `{label}`"),
                    "Could not read the persistence files on disk",
                    vec![(
                        "ferric.cache.zone",
                        ferric_observability::LogAttributeValue::String(label.to_string()),
                    )],
                );
            }
            Some(RestoreStop::OtherFormat) => {
                self.persist.emit_log(
                    ferric_observability::LogLevel::Warn,
                    format!(
                        "cache persistence: the files of `{label}` have another format; starting with an empty cache"
                    ),
                    "Persistence files have another format; starting with an empty cache",
                    vec![(
                        "ferric.cache.zone",
                        ferric_observability::LogAttributeValue::String(label.to_string()),
                    )],
                );
            }
            Some(RestoreStop::SnapshotCorrupt | RestoreStop::JournalCorrupt) => {
                self.persist.emit_log(
                    ferric_observability::LogLevel::Warn,
                    format!(
                        "cache persistence: corrupted record in `{label}`; replay stopped, newer records were ignored"
                    ),
                    "Corrupted record in the persistence files; replay stopped",
                    vec![(
                        "ferric.cache.zone",
                        ferric_observability::LogAttributeValue::String(label.to_string()),
                    )],
                );
            }
            Some(RestoreStop::SnapshotTruncated | RestoreStop::JournalTruncated) => {
                self.persist.emit_log(
                    ferric_observability::LogLevel::Debug,
                    format!(
                        "cache persistence: truncated tail in `{label}`; treating as a clean crash stop"
                    ),
                    "Truncated tail in the persistence files, treated as a clean stop",
                    vec![(
                        "ferric.cache.zone",
                        ferric_observability::LogAttributeValue::String(label.to_string()),
                    )],
                );
            }
        }
    }
}

#[async_trait(?Send)]
impl Stage<HttpContext> for HttpCacheStage {
    #[inline]
    fn name(&self) -> &'static str {
        STAGE_NAME
    }

    #[inline]
    fn constraints(&self) -> Vec<StageConstraint> {
        vec![
            StageConstraint::After("https_redirect".to_string()),
            StageConstraint::After("rewrite".to_string()),
            StageConstraint::After("rate_limit".to_string()),
            StageConstraint::After("http_response".to_string()),
            StageConstraint::After("abuse_protection".to_string()),
            StageConstraint::After("basicauth".to_string()),
            StageConstraint::After("forwarded_auth".to_string()),
            // `set_var` variables feed `X-LiteSpeed-Vary: value=<name>`, so the
            // variables stage must run before cache lookups capture them.
            StageConstraint::After("variables".to_string()),
            StageConstraint::Before("forward_proxy".to_string()),
            StageConstraint::Before("reverse_proxy".to_string()),
        ]
    }

    #[inline]
    fn is_applicable(
        &self,
        config: Option<&ferric_core::config::ServerConfigurationBlock>,
    ) -> bool {
        config.is_some_and(|config| config.has_directive("cache"))
    }

    #[inline]
    async fn run(&self, ctx: &mut HttpContext) -> Result<StageOutcome, PipelineError> {
        if let Some(state) = ctx.extensions.remove::<BackgroundStateKey>() {
            ctx.extensions.insert::<RequestStateKey>(state);
            return Ok(StageOutcome::Continue);
        }
        run_helpers::run_forward(self, ctx).await
    }

    #[inline]
    async fn run_inverse(&self, ctx: &mut HttpContext) -> Result<(), PipelineError> {
        run_helpers::run_inverse_handler(self, ctx).await
    }
}
