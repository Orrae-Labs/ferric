//! ACME TLS provider module for Ferric.
//!
//! Supports eager and on-demand TLS certificate issuance via the ACME protocol.
//!
//! Supported challenge types:
//! - HTTP-01
//! - TLS-ALPN-01
//! - DNS-01
//!
//! # Example Configuration
//!
//! ```text
//! example.com:443 {
//!     tls {
//!         provider acme
//!         challenge http-01
//!         contact "admin@example.com"
//!     }
//!     root "/var/www/example.com"
//! }
//! ```

pub mod cache;
pub mod challenge;
pub mod challenge_sync;
pub mod config;
pub mod errors;
pub mod on_demand;
pub mod provision;
pub mod resolver;
pub mod stages;
mod validator;

use std::collections::HashMap;
use std::sync::Arc;

use ferric_core::config::validator::ConfigurationValidationError;
use ferric_core::loader::ModuleLoader;
use ferric_core::providers::Provider;
use ferric_core::registry::{ProviderRegistry, RegistryBuilder};
use ferric_core::runtime::Runtime;
use ferric_core::{Module, config_validator_scoped_key};
use ferric_dns::{DnsClient, DnsContext};
use ferric_observability::{
    CompositeEventSink, Event, LogAttributeValue, LogEvent, LogLevel, Measurement,
    MetricAttributeValue, MetricEvent, UnsignedOrFloat, build_composite_sink,
};
use ferric_tls::TlsContext;
use ferric_tls::on_demand::{MAX_CONCURRENT_REQUESTS, REQUEST_QUEUE_LEN, RequestLog};
use futures_util::StreamExt;
use tokio::sync::RwLock;
use tokio_util::sync::CancellationToken;

use crate::challenge::ConfiguredChallenge;
use crate::config::{AcmeConfigOrOnDemand, ServedCertificate, parse_acme_config};
use crate::on_demand::{OnDemandRequest, get_cached_domains};
use crate::provision::ProvisionOutcome;
use crate::resolver::{AcmeResolverInner, TlsAcmeResolver, TlsServingOptions};

/// Shared runtime state for the ACME module.
///
/// Configuration-scoped state lives in `AcmeGeneration`. A configuration
/// load builds a staging generation; [`TlsAcmeModule::start`] promotes it and
/// only then retires the previous generation. A failed load therefore leaves
/// the active generation and its background task untouched.
pub struct AcmeTaskState {
    /// Generation currently being built by the configuration loader.
    staging: parking_lot::Mutex<Option<Arc<AcmeGeneration>>>,
    /// Generation whose background task is currently running.
    active: arc_swap::ArcSwapOption<AcmeGeneration>,
    /// Handles of the running background task, used when it is retired.
    active_task: parking_lot::Mutex<Option<ActiveTask>>,
    /// Channel sender for on-demand certificate requests.
    pub on_demand_tx: async_channel::Sender<OnDemandRequest>,
    /// Channel receiver for on-demand certificate requests.
    pub on_demand_rx: async_channel::Receiver<OnDemandRequest>,
    /// Shared TLS-ALPN-01 resolver locks.
    pub tls_alpn_01_resolvers: Arc<parking_lot::RwLock<Vec<crate::challenge::TlsAlpn01DataLock>>>,
    /// Shared HTTP-01 resolver locks.
    pub http_01_resolvers: Arc<parking_lot::RwLock<Vec<crate::challenge::Http01DataLock>>>,
    /// Shared memory account cache.
    pub memory_account_cache: Arc<RwLock<HashMap<String, Vec<u8>>>>,
    /// Event sink for observability.
    pub event_sink: Arc<parking_lot::RwLock<Option<Arc<ferric_observability::CompositeEventSink>>>>,
}

/// One configuration generation's ACME state.
///
/// A reload builds a new generation before the previous one is retired, so the
/// two never share configuration-scoped state during the transition.
struct AcmeGeneration {
    /// Token identifying the configuration load this generation belongs to.
    configuration_token: Arc<CancellationToken>,
    /// ACME configs (both eager and dynamically added on-demand).
    configs: Arc<RwLock<Vec<crate::config::AcmeConfig>>>,
    /// On-demand configurations for lazy certificate issuance.
    on_demand_configs: Arc<RwLock<Vec<crate::config::AcmeOnDemandConfigData>>>,
    /// Challenge cache directories (file-backed `cache` paths).
    ///
    /// Peers publish HTTP-01 / TLS-ALPN-01 challenge files here so any node
    /// behind a load balancer can answer CA validation. Populated from each
    /// config's file `cache` path (deduplicated). Empty when only in-memory
    /// caching is used.
    challenge_cache_dirs: Arc<parking_lot::RwLock<Vec<std::path::PathBuf>>>,
}

impl AcmeGeneration {
    fn new(configuration_token: Arc<CancellationToken>) -> Self {
        Self {
            configuration_token,
            configs: Arc::new(RwLock::new(Vec::new())),
            on_demand_configs: Arc::new(RwLock::new(Vec::new())),
            challenge_cache_dirs: Arc::default(),
        }
    }

    /// Registers a file cache directory for distributed challenge fallback (deduplicated).
    fn register_challenge_cache_dir(&self, dir: std::path::PathBuf) {
        let mut dirs = self.challenge_cache_dirs.write();
        if !dirs.contains(&dir) {
            dirs.push(dir);
        }
    }
}

/// Handles for one running ACME background task.
struct ActiveTask {
    generation: Arc<AcmeGeneration>,
    /// Hard cancel, used when draining takes too long.
    cancel: CancellationToken,
    /// Graceful drain: stop starting new orders.
    drain: CancellationToken,
    /// Cancelled when the background task exits.
    done: CancellationToken,
}

impl Default for AcmeTaskState {
    fn default() -> Self {
        Self::new()
    }
}

impl AcmeTaskState {
    #[must_use]
    pub fn new() -> Self {
        let (tx, rx) = async_channel::bounded(REQUEST_QUEUE_LEN);
        Self {
            staging: parking_lot::Mutex::new(None),
            active: arc_swap::ArcSwapOption::empty(),
            active_task: parking_lot::Mutex::new(None),
            on_demand_tx: tx,
            on_demand_rx: rx,
            tls_alpn_01_resolvers: Arc::default(),
            http_01_resolvers: Arc::default(),
            memory_account_cache: Arc::new(RwLock::new(HashMap::new())),
            event_sink: Arc::new(parking_lot::RwLock::new(None)),
        }
    }

    fn set_event_sink(&self, event_sink: Arc<ferric_observability::CompositeEventSink>) {
        *self.event_sink.write() = Some(event_sink);
    }

    /// The generation for the configuration load currently in progress.
    fn staging_generation(&self) -> Arc<AcmeGeneration> {
        self.staging_generation_for(ferric_core::shutdown::CONFIGURATION_TOKEN.load_full())
    }

    fn staging_generation_for(
        &self,
        configuration_token: Arc<CancellationToken>,
    ) -> Arc<AcmeGeneration> {
        let mut staging = self.staging.lock();
        if let Some(generation) = staging.as_ref()
            && Arc::ptr_eq(&generation.configuration_token, &configuration_token)
        {
            return generation.clone();
        }

        let generation = Arc::new(AcmeGeneration::new(configuration_token));
        *staging = Some(generation.clone());
        generation
    }

    /// Promotes the staging generation of the current load attempt.
    ///
    /// If no staging generation was built for this attempt (for example because
    /// all ACME configuration was removed), an empty generation is promoted.
    fn promote_generation(&self) -> Arc<AcmeGeneration> {
        self.promote_generation_for(ferric_core::shutdown::CONFIGURATION_TOKEN.load_full())
    }

    fn promote_generation_for(
        &self,
        configuration_token: Arc<CancellationToken>,
    ) -> Arc<AcmeGeneration> {
        let mut staging = self.staging.lock();
        match staging.take() {
            Some(generation)
                if Arc::ptr_eq(&generation.configuration_token, &configuration_token) =>
            {
                generation
            }
            _ => Arc::new(AcmeGeneration::new(configuration_token)),
        }
    }

    /// Installs a new active generation and returns the previous task, if any.
    fn install_active(&self, task: ActiveTask) -> Option<ActiveTask> {
        let mut slot = self.active_task.lock();
        self.active.store(Some(task.generation.clone()));
        slot.replace(task)
    }

    /// Installs an active generation without a background task.
    fn install_empty_active(&self, generation: Arc<AcmeGeneration>) -> Option<ActiveTask> {
        let mut slot = self.active_task.lock();
        self.active.store(Some(generation));
        slot.take()
    }

    /// Challenge cache directories of the active generation.
    fn active_challenge_cache_dirs(&self) -> Vec<std::path::PathBuf> {
        self.active.load_full().map_or_else(Vec::new, |generation| {
            generation.challenge_cache_dirs.read().clone()
        })
    }

    /// Drops challenge data locks that no live config refers to any more.
    fn prune_challenge_locks(&self) {
        self.tls_alpn_01_resolvers
            .write()
            .retain(|lock| Arc::strong_count(lock) > 1);
        self.http_01_resolvers
            .write()
            .retain(|lock| Arc::strong_count(lock) > 1);
    }
}

/// Retires a previous generation's background task without blocking the caller.
fn spawn_retirement(runtime: &Runtime, state: Arc<AcmeTaskState>, previous: ActiveTask) {
    runtime.spawn_secondary_task(async move {
        // Give the previous generation's in-flight order a chance to finish.
        // A hung order is cancelled after `RELOAD_DRAIN_TIMEOUT`.
        previous.drain.cancel();
        if tokio::time::timeout(RELOAD_DRAIN_TIMEOUT, previous.done.cancelled())
            .await
            .is_err()
        {
            previous.cancel.cancel();
            previous.done.cancelled().await;
        }

        // Drop the generation before pruning so only challenge data still
        // referenced by live configs survives.
        drop(previous.generation);
        state.prune_challenge_locks();
    });
}

static GLOBAL_TASK_STATE: std::sync::OnceLock<Arc<AcmeTaskState>> = std::sync::OnceLock::new();

/// Set the event sink for the ACME module. Call during module initialization.
pub fn set_event_sink(event_sink: Arc<ferric_observability::CompositeEventSink>) {
    get_or_init_task_state().set_event_sink(event_sink);
}

fn get_or_init_task_state() -> Arc<AcmeTaskState> {
    GLOBAL_TASK_STATE
        .get_or_init(|| Arc::new(AcmeTaskState::new()))
        .clone()
}

/// ACME TLS provider.
///
/// Implements `Provider<TlsContext>` to handle `tls { provider acme; ... }` blocks.
pub struct TlsAcmeProvider;

impl Provider<TlsContext> for TlsAcmeProvider {
    fn name(&self) -> &'static str {
        "acme"
    }

    fn execute(&self, ctx: &mut TlsContext) -> Result<(), Box<dyn std::error::Error>> {
        let domain = ctx
            .domain
            .host
            .clone()
            .or_else(|| ctx.domain.ip.map(|i| i.to_canonical().to_string()))
            .ok_or("ACME TLS provider requires a domain name or IP address")?;
        let port: u16 = ctx.port;

        // Resolve DNS client from nested dns { } block if present
        let dns_client = resolve_dns_client_from_config(&ctx.config, &ctx.registry)?;

        let task_state = get_or_init_task_state();
        let generation = task_state.staging_generation();

        let acme_result = parse_acme_config(
            &ctx.config,
            &domain,
            ctx.domain.ip,
            port,
            shared_handles(&task_state),
            dns_client,
        )
        .map_err(|e| format!("Failed to parse ACME config: {e}"))?;

        let tls_config = ferric_tls::config::TlsServerConfig::from_config(&ctx.config)?;
        let tls_config_builder = ferric_tls::builder::build_server_config_builder(
            &tls_config.crypto,
            &tls_config.client_auth,
        )?;
        let serving_options = serving_options(ctx)?;

        match acme_result {
            AcmeConfigOrOnDemand::Eager(acme_config) => {
                let certificate = ServedCertificate {
                    key: acme_config.certified_key_lock.clone(),
                    error_message: acme_config.error_message.clone(),
                };
                let challenge_type = acme_config.challenge_type;
                // Register the file cache dir so peers' challenge files are visible.
                if let Some(dir) = crate::challenge_sync::shared_cache_dir(&acme_config) {
                    generation.register_challenge_cache_dir(dir);
                }

                // Add to configs list
                generation.configs.blocking_write().push(*acme_config);

                let tls_alpn_resolvers = match challenge_type {
                    ConfiguredChallenge::TlsAlpn01 => {
                        Some(task_state.tls_alpn_01_resolvers.clone())
                    }
                    ConfiguredChallenge::Http01 | ConfiguredChallenge::Dns01 => None,
                };

                let acme_resolver = TlsAcmeResolver::new(
                    tls_config_builder,
                    AcmeResolverInner::Eager(certificate),
                    tls_alpn_resolvers,
                    serving_options,
                    None,
                    generation.challenge_cache_dirs.clone(),
                );

                ctx.resolver = Some(Arc::new(acme_resolver));
            }
            AcmeConfigOrOnDemand::OnDemand(on_demand_config) => {
                let sni_resolver_lock = on_demand_config.sni_resolver_lock.clone();
                let challenge_type = on_demand_config.challenge_type;
                if let Some(ref dir) = on_demand_config.cache_path {
                    generation.register_challenge_cache_dir(dir.clone());
                }

                // Store on-demand config for later use by the background task
                generation
                    .on_demand_configs
                    .blocking_write()
                    .push(on_demand_config.clone_for_state());

                let tls_alpn_resolvers = match challenge_type {
                    ConfiguredChallenge::TlsAlpn01 => {
                        Some(task_state.tls_alpn_01_resolvers.clone())
                    }
                    ConfiguredChallenge::Http01 | ConfiguredChallenge::Dns01 => None,
                };

                let acme_resolver = TlsAcmeResolver::new(
                    tls_config_builder,
                    AcmeResolverInner::OnDemand(sni_resolver_lock),
                    tls_alpn_resolvers,
                    serving_options,
                    Some((task_state.on_demand_tx.clone(), on_demand_config.block)),
                    generation.challenge_cache_dirs.clone(),
                );
                ctx.resolver = Some(Arc::new(acme_resolver));
            }
        }

        Ok(())
    }
}

/// Collects the shared resolver state that parsed configurations register into.
fn shared_handles(task_state: &AcmeTaskState) -> crate::config::AcmeSharedHandles {
    crate::config::AcmeSharedHandles {
        memory_account_cache: task_state.memory_account_cache.clone(),
        tls_alpn_01_resolvers: task_state.tls_alpn_01_resolvers.clone(),
        http_01_resolvers: task_state.http_01_resolvers.clone(),
    }
}

/// Reads the ALPN, OCSP and session ticket settings for this listener.
fn serving_options(ctx: &TlsContext) -> Result<TlsServingOptions, ConfigurationValidationError> {
    let ocsp_config = ferric_tls::config::OcspConfig::from_config(&ctx.config);
    let ocsp_handle = crate::resolver::get_ocsp_handle_if_enabled(&ocsp_config);
    Ok(TlsServingOptions {
        alpn_protocols: ctx.alpn.clone().unwrap_or_default(),
        ocsp_handle,
        resumption: ferric_tls::builder::SessionResumption::from_config(
            &ctx.config,
            &ctx.registry,
        )?,
    })
}

/// The ACME TLS module that spawns the background provisioning task.
pub struct TlsAcmeModule {
    task_state: Arc<AcmeTaskState>,
}

impl TlsAcmeModule {
    const fn new(task_state: Arc<AcmeTaskState>) -> Self {
        Self { task_state }
    }
}

impl Module for TlsAcmeModule {
    fn name(&self) -> &'static str {
        "tls-acme"
    }

    fn start(&self, runtime: &mut Runtime) -> Result<(), Box<dyn std::error::Error>> {
        let generation = self.task_state.promote_generation();
        let configs = generation.configs.clone();
        let configs_guard = configs.blocking_read();
        let configs_count = configs_guard.len();
        let on_demand_empty = generation.on_demand_configs.blocking_read().is_empty();
        let domains: Vec<_> = configs_guard
            .iter()
            .flat_map(|c| c.domains.iter())
            .cloned()
            .collect();
        drop(configs_guard);

        if configs_count == 0 && on_demand_empty {
            // No eager or on-demand configs. Retire any task left over from the
            // previous generation and make the empty generation visible to
            // challenge handling.
            if let Some(previous) = self.task_state.install_empty_active(generation) {
                spawn_retirement(runtime, self.task_state.clone(), previous);
            }
            return Ok(());
        }

        let event_sink = self
            .task_state
            .event_sink
            .read()
            .clone()
            .unwrap_or_else(|| Arc::new(CompositeEventSink::new(vec![])));
        emit_log(
            &event_sink,
            LogLevel::Info,
            "ACME background task started",
            &format!(
                "ACME background task started with {} configuration(s) for domains: {}",
                configs_count,
                domains.join(", ")
            ),
            "ferric-tls-acme",
            vec![
                (
                    "ferric.acme.config_count",
                    LogAttributeValue::I64(i64::try_from(configs_count).unwrap_or(i64::MAX)),
                ),
                (
                    "ferric.acme.domains",
                    LogAttributeValue::String(domains.join(", ")),
                ),
            ],
        );

        // Clone all state needed for the background task
        let on_demand_configs = generation.on_demand_configs.blocking_read().clone();
        let on_demand_rx = self.task_state.on_demand_rx.clone();
        let shared = shared_handles(&self.task_state);
        let challenge_cache_dirs = generation.challenge_cache_dirs.clone();

        let cancel_token = CancellationToken::new();
        let drain_token = CancellationToken::new();
        let done_token = CancellationToken::new();
        let done_guard = done_token.clone();
        let task_cancel = cancel_token.clone();

        // Install the new generation before retiring the old one, so the old
        // generation stays fully functional if the reload failed.
        let previous = self.task_state.install_active(ActiveTask {
            generation,
            cancel: cancel_token,
            drain: drain_token.clone(),
            done: done_token,
        });

        runtime.spawn_secondary_task(async move {
            // Tells the retirement watcher the task has ended, even by panicking.
            let _done = done_guard.drop_guard();
            task_cancel
                .run_until_cancelled(run_acme_background_task(
                    configs,
                    on_demand_rx,
                    on_demand_configs,
                    shared,
                    challenge_cache_dirs,
                    drain_token,
                    event_sink,
                ))
                .await;
        });

        if let Some(previous) = previous {
            spawn_retirement(runtime, self.task_state.clone(), previous);
        }

        Ok(())
    }
}

/// How long an order in progress may run on after a reload before it's cancelled.
const RELOAD_DRAIN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);

/// How many certificates the background task provisions at once.
const MAX_CONCURRENT_ORDERS: usize = 4;

/// Runs the ACME provisioning loop for both eager and on-demand configs.
///
/// Once `drain` is cancelled (on reload), it starts no new orders and returns
/// after those in progress, also those of on-demand requests.
async fn run_acme_background_task(
    configs: Arc<RwLock<Vec<crate::config::AcmeConfig>>>,
    on_demand_rx: async_channel::Receiver<OnDemandRequest>,
    on_demand_configs: Vec<crate::config::AcmeOnDemandConfigData>,
    shared: crate::config::AcmeSharedHandles,
    challenge_cache_dirs: Arc<parking_lot::RwLock<Vec<std::path::PathBuf>>>,
    drain: CancellationToken,
    event_sink: Arc<ferric_observability::CompositeEventSink>,
) {
    // The eager and preloaded on-demand configs count as handled, so an
    // on-demand request for one of them doesn't order a second certificate.
    let mut handled = Vec::new();
    for config in configs.read().await.iter() {
        for on_demand_config in &on_demand_configs {
            if on_demand_config.block.port == config.port {
                handled.extend(config.domains.iter().map(|domain| OnDemandRequest {
                    sni_hostname: domain.clone(),
                    block: on_demand_config.block.clone(),
                }));
            }
        }
    }
    handled.extend(
        preload_cached_on_demand_domains(&on_demand_configs, &shared, &configs, &event_sink).await,
    );
    let requests = RequestLog::new(handled);

    emit_log(
        &event_sink,
        LogLevel::Debug,
        "ACME provisioning cycle started",
        "ACME provisioning cycle started",
        "ferric-tls-acme",
        Vec::new(),
    );

    install_cached_certificates(&configs, &event_sink).await;

    let accepted = AcceptedConfigs::default();

    let on_demand = async {
        if on_demand_configs.is_empty() {
            return;
        }
        let context = OnDemandContext {
            on_demand_configs,
            shared,
            accepted: accepted.clone(),
            cache_writes: tokio::sync::Mutex::new(()),
            drain: drain.clone(),
            event_sink: event_sink.clone(),
        };
        run_on_demand_request_loop(on_demand_rx, requests, context).await;
    };
    let provisioning = run_provisioning_loop(
        &configs,
        &accepted,
        &challenge_cache_dirs,
        &drain,
        &event_sink,
    );
    tokio::join!(on_demand, provisioning);
}

/// Provisions the certificates of all configs in cycles, until `drain` is
/// cancelled. A cycle takes over the `accepted` configs of on-demand requests.
async fn run_provisioning_loop(
    configs: &RwLock<Vec<crate::config::AcmeConfig>>,
    accepted: &AcceptedConfigs,
    challenge_cache_dirs: &parking_lot::RwLock<Vec<std::path::PathBuf>>,
    drain: &CancellationToken,
    event_sink: &Arc<ferric_observability::CompositeEventSink>,
) {
    let mut old_config_count = 0;

    loop {
        {
            let mut configs_guard = configs.write().await;
            configs_guard.append(&mut accepted.lock());
            if old_config_count != configs_guard.len() {
                old_config_count = configs_guard.len();

                emit_log(
                    event_sink,
                    LogLevel::Debug,
                    "ACME provisioning cycle started",
                    &format!(
                        "ACME provisioning cycle started — checking {} configurations",
                        configs_guard.len()
                    ),
                    "ferric-tls-acme",
                    vec![(
                        "ferric.acme.config_count",
                        LogAttributeValue::I64(
                            i64::try_from(configs_guard.len()).unwrap_or(i64::MAX),
                        ),
                    )],
                );
            }

            futures_util::stream::iter(
                configs_guard
                    .iter_mut()
                    .filter(|config| !config.domains.is_empty()),
            )
            .for_each_concurrent(MAX_CONCURRENT_ORDERS, |config| async {
                if drain.is_cancelled() {
                    return;
                }
                provision_and_report(config, event_sink).await;
            })
            .await;
            drop(configs_guard);
        }

        // Drop expired peer challenge files so the shared dir doesn't grow
        // unboundedly when a node crashes mid-order (TTL is the backstop).
        let dirs = challenge_cache_dirs.read().clone();
        for dir in dirs {
            crate::challenge_sync::prune_expired_challenges(&dir).await;
        }

        // Stagger cycles with deterministic jitter (pid + time based, no `rand`
        // dependency) so nodes restarted together desynchronize and don't wake
        // in lockstep every 10s (thundering-herd damping; the lock is the
        // primary serialization).
        let jitter_ms = (std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| u64::from(d.subsec_millis()))
            + u64::from(std::process::id()))
            % 2000;
        let cycle_delay = std::time::Duration::from_millis(10_000 + jitter_ms);
        if drain
            .run_until_cancelled(tokio::time::sleep(cycle_delay))
            .await
            .is_none()
        {
            return;
        }
    }
}

/// Registers the hostnames that on-demand configs issued certificates for
/// before (from the hostname cache) as eager configs, and returns them.
async fn preload_cached_on_demand_domains(
    on_demand_configs: &[crate::config::AcmeOnDemandConfigData],
    shared: &crate::config::AcmeSharedHandles,
    configs: &RwLock<Vec<crate::config::AcmeConfig>>,
    event_sink: &Arc<ferric_observability::CompositeEventSink>,
) -> Vec<OnDemandRequest> {
    let mut preloaded = Vec::new();
    // Insert cached on-demand config domains
    for config in on_demand_configs {
        let domains = get_cached_domains(
            config.block.port,
            Some(&config.block.cache_name()),
            config.cache_path.as_deref(),
        )
        .await
        .unwrap_or_else(|error| {
            crate::cache::log_read_failure(event_sink, &error);
            Vec::new()
        });

        for domain in domains {
            emit_log(
                event_sink,
                LogLevel::Info,
                "On-demand certificate pre-loaded",
                &format!(
                    "On-demand certificate pre-loaded for SNI {domain}:{}",
                    config.block.port
                ),
                "ferric-tls-acme",
                vec![
                    ("tls.sni", LogAttributeValue::String(domain.clone())),
                    (
                        "tls.port",
                        LogAttributeValue::I64(i64::from(config.block.port)),
                    ),
                ],
            );
            emit_metric(
                event_sink,
                "ferric.acme.on_demand_requests_total",
                Measurement::Counter(UnsignedOrFloat::U64(1)),
                Some("{request}"),
                Some("Total on-demand certificate requests"),
                vec![],
            );

            preloaded.push(OnDemandRequest {
                sni_hostname: domain.clone(),
                block: config.block.clone(),
            });
            let acme_config = crate::on_demand::convert_on_demand_config(config, domain, shared);

            configs.write().await.push(acme_config);
        }
    }
    preloaded
}

/// Installs certificates found in the certificate cache before any order is
/// placed. Best-effort: entries that fail to parse or install are skipped.
async fn install_cached_certificates(
    configs: &RwLock<Vec<crate::config::AcmeConfig>>,
    event_sink: &Arc<ferric_observability::CompositeEventSink>,
) {
    for config in configs.read().await.iter() {
        let cached =
            match crate::provision::validity::load_cached_certificate(config, event_sink).await {
                Ok(Some(cached)) => cached,
                Ok(None) => continue,
                Err(error) => {
                    crate::cache::log_read_failure(event_sink, &error);
                    continue;
                }
            };
        if let Err(error) = crate::provision::cert_install::install_certified_key(
            config,
            cached.certs,
            cached.private_key,
            &cached.data,
            event_sink,
        )
        .await
        {
            // The provisioning cycle handles the certificate again, so
            // the other certificates can go ahead.
            let domains = config.domains.join(", ");
            emit_log(
                event_sink,
                LogLevel::Warn,
                "ACME cached certificate not installed",
                &format!(
                    "Failed to install or save the cached ACME certificate for {domains}: {error}"
                ),
                "ferric-tls-acme",
                vec![
                    ("ferric.acme.domains", LogAttributeValue::String(domains)),
                    (
                        "error.message",
                        LogAttributeValue::String(error.to_string()),
                    ),
                ],
            );
        }
    }
}

/// Configurations of accepted on-demand hostnames that the next provisioning
/// cycle picks up. A cycle holds the lock of the main list until its slowest
/// order ends, so a request that waited for that lock would block the ones after
/// it.
type AcceptedConfigs = Arc<parking_lot::Mutex<Vec<crate::config::AcmeConfig>>>;

/// What it takes to turn an on-demand request into an ACME configuration.
struct OnDemandContext {
    on_demand_configs: Vec<crate::config::AcmeOnDemandConfigData>,
    shared: crate::config::AcmeSharedHandles,
    accepted: AcceptedConfigs,
    /// Held while a hostname is added to the domain cache. The requests of this
    /// process would otherwise compete for the lock file and could time out.
    cache_writes: tokio::sync::Mutex<()>,
    drain: CancellationToken,
    event_sink: Arc<ferric_observability::CompositeEventSink>,
}

/// Handles on-demand certificate requests until `drain` is cancelled or the
/// channel closes. After a reload, the next generation's loop receives the
/// requests, and drops those for a configuration of this one. The client's next
/// handshake asks again. Requests are handled at the same time, up to
/// [`MAX_CONCURRENT_REQUESTS`].
async fn run_on_demand_request_loop(
    on_demand_rx: async_channel::Receiver<OnDemandRequest>,
    requests: RequestLog<OnDemandRequest>,
    context: OnDemandContext,
) {
    let context = &context;
    futures_util::stream::unfold(on_demand_rx, |on_demand_rx| async {
        let received = context
            .drain
            .run_until_cancelled(on_demand_rx.recv())
            .await?;
        Some((received.ok()?, on_demand_rx))
    })
    .for_each_concurrent(MAX_CONCURRENT_REQUESTS, |requested| {
        handle_on_demand_request(requested, &requests, context)
    })
    .await;
}

/// Adds an ACME configuration for the requested hostname when the
/// configuration that it reached is still in use and the approval endpoint of that block, if any, allows it.
async fn handle_on_demand_request(
    requested: OnDemandRequest,
    requests: &RequestLog<OnDemandRequest>,
    context: &OnDemandContext,
) {
    let OnDemandContext {
        on_demand_configs,
        shared,
        accepted,
        cache_writes,
        drain,
        event_sink,
    } = context;
    let OnDemandRequest {
        sni_hostname,
        block,
    } = &requested;
    let port = block.port;

    emit_log(
        event_sink,
        LogLevel::Info,
        "On-demand certificate requested",
        &format!("On-demand certificate requested for SNI {sni_hostname}:{port}"),
        "ferric-tls-acme",
        vec![
            ("tls.sni", LogAttributeValue::String(sni_hostname.clone())),
            ("tls.port", LogAttributeValue::I64(i64::from(port))),
        ],
    );
    emit_metric(
        event_sink,
        "ferric.acme.on_demand_requests_total",
        Measurement::Counter(UnsignedOrFloat::U64(1)),
        Some("{request}"),
        Some("Total on-demand certificate requests"),
        vec![],
    );

    let Some(on_demand_data) = on_demand_configs.iter().find(|data| data.block == *block) else {
        return;
    };
    if !crate::on_demand::match_hostname(&block.pattern, sni_hostname) {
        return;
    }
    let Some(claim) = requests.begin(&requested) else {
        return;
    };

    if !is_issuance_allowed(sni_hostname, on_demand_data, event_sink).await {
        return;
    }

    {
        let _cache_write = cache_writes.lock().await;
        if let Err(error) = crate::on_demand::add_domain_to_cache(
            port,
            Some(&block.cache_name()),
            on_demand_data.cache_path.as_deref(),
            sni_hostname,
            event_sink,
        )
        .await
        {
            emit_log(
                event_sink,
                LogLevel::Warn,
                "On-demand hostname not cached",
                &format!(
                    "Failed to cache the on-demand hostname {sni_hostname}, so its certificate \
                     is not loaded at the next start, but at the first handshake: {error}"
                ),
                "ferric-tls-acme",
                vec![
                    ("tls.sni", LogAttributeValue::String(sni_hostname.clone())),
                    (
                        "error.message",
                        LogAttributeValue::String(error.to_string()),
                    ),
                ],
            );
        }
    }

    // After a reload, leave the hostname to the next
    // generation, which loads it from the domain cache
    // or receives the next request for it.
    if drain.is_cancelled() {
        return;
    }

    let acme_config =
        crate::on_demand::convert_on_demand_config(on_demand_data, sni_hostname.clone(), shared);

    accepted.lock().push(acme_config);
    claim.accept();
}

/// Asks the on-demand approval endpoint whether a certificate may be issued
/// for `sni_hostname`. A denial or an endpoint error is logged and counts as
/// not allowed.
async fn is_issuance_allowed(
    sni_hostname: &str,
    on_demand_data: &crate::config::AcmeOnDemandConfigData,
    event_sink: &Arc<ferric_observability::CompositeEventSink>,
) -> bool {
    let Some(ask) = &on_demand_data.on_demand_ask else {
        return true;
    };
    match ask.is_allowed(sni_hostname).await {
        Ok(true) => true,
        Ok(false) => {
            emit_log(
                event_sink,
                LogLevel::Error,
                "Certificate issuance denied",
                &format!(
                    "The TLS certificate cannot be issued for \"{sni_hostname}\" \
                    hostname"
                ),
                "ferric-tls-acme",
                vec![(
                    "tls.sni",
                    LogAttributeValue::String(sni_hostname.to_string()),
                )],
            );
            false
        }
        Err(err) => {
            emit_log(
                event_sink,
                LogLevel::Error,
                "Ask endpoint error",
                &format!(
                    "Error while determining if the TLS certificate \
                    can be issued for \"{sni_hostname}\" hostname: {err}"
                ),
                "ferric-tls-acme",
                vec![
                    (
                        "tls.sni",
                        LogAttributeValue::String(sni_hostname.to_string()),
                    ),
                    ("error.message", LogAttributeValue::String(err.to_string())),
                ],
            );
            false
        }
    }
}

/// Provisions a certificate for one configuration and reports the outcome.
async fn provision_and_report(
    config: &mut crate::config::AcmeConfig,
    event_sink: &Arc<ferric_observability::CompositeEventSink>,
) {
    let domains = config.domains.join(", ");
    let challenge_type = format!("{:?}", config.challenge_type).to_lowercase();

    match crate::provision::provision_certificate(config, event_sink).await {
        Ok(ProvisionOutcome::Issued) => {
            emit_log(
                event_sink,
                LogLevel::Info,
                "ACME certificate issued",
                &format!("ACME certificate issued for domains: {domains}"),
                "ferric-tls-acme",
                vec![("ferric.acme.domains", LogAttributeValue::String(domains))],
            );
            emit_metric(
                event_sink,
                "ferric.acme.certificates_issued_total",
                Measurement::Counter(UnsignedOrFloat::U64(1)),
                Some("{certificate}"),
                Some("Total ACME certificate issuance outcomes"),
                vec![
                    (
                        "ferric.acme.status",
                        MetricAttributeValue::StaticStr("success"),
                    ),
                    (
                        "ferric.acme.challenge_type",
                        MetricAttributeValue::String(challenge_type),
                    ),
                ],
            );
        }
        Ok(ProvisionOutcome::AlreadyValid) => *config.error_message.write() = None,
        Ok(ProvisionOutcome::LeftToPeer | ProvisionOutcome::Delayed) => {}
        Err(e) => {
            let next_order = config
                .renewal
                .orders
                .delay_after_failure()
                .map_or_default(|delay| format!(" (next order in {} seconds)", delay.as_secs()));
            *config.error_message.write() = Some(format!(
                "ACME certificate provisioning error for {domains}: {e}"
            ));
            emit_log(
                event_sink,
                LogLevel::Warn,
                "ACME certificate provisioning error",
                &format!("ACME certificate provisioning error for {domains}: {e}{next_order}"),
                "ferric-tls-acme",
                vec![
                    ("ferric.acme.domains", LogAttributeValue::String(domains)),
                    ("error.message", LogAttributeValue::String(e.to_string())),
                ],
            );
            emit_metric(
                event_sink,
                "ferric.acme.certificates_issued_total",
                Measurement::Counter(UnsignedOrFloat::U64(1)),
                Some("{certificate}"),
                Some("Total ACME certificate issuance outcomes"),
                vec![
                    (
                        "ferric.acme.status",
                        MetricAttributeValue::StaticStr("error"),
                    ),
                    (
                        "ferric.acme.challenge_type",
                        MetricAttributeValue::String(challenge_type),
                    ),
                ],
            );
        }
    }
}

pub fn emit_log(
    event_sink: &Arc<ferric_observability::CompositeEventSink>,
    level: LogLevel,
    summary: &'static str,
    message: &str,
    target: &'static str,
    attributes: Vec<(&'static str, LogAttributeValue)>,
) {
    event_sink.emit(Event::Log(LogEvent {
        level,
        message: message.to_string(),
        summary: summary.into(),
        target,
        attributes,
        trace_context: None,
    }));
}

pub(crate) fn emit_metric(
    event_sink: &Arc<ferric_observability::CompositeEventSink>,
    name: &'static str,
    measurement: Measurement,
    unit: Option<&'static str>,
    description: Option<&'static str>,
    attributes: Vec<(&'static str, MetricAttributeValue)>,
) {
    event_sink.emit(Event::Metric(MetricEvent {
        name,
        attributes,
        measurement,
        unit,
        description,
        trace_context: None,
    }));
}

/// Module loader for the ACME TLS provider.
#[derive(Clone, Default)]
pub struct TlsAcmeModuleLoader;

impl ModuleLoader for TlsAcmeModuleLoader {
    fn register_providers(&mut self, registry: RegistryBuilder) -> RegistryBuilder {
        registry.with_provider::<TlsContext, _>(|| Arc::new(TlsAcmeProvider))
    }

    fn register_stages(&mut self, registry: RegistryBuilder) -> RegistryBuilder {
        registry.with_stage::<ferric_http::HttpContext, _>(|| {
            Arc::new(stages::http01_stage::AcmeHttp01ChallengeStage::new(
                get_or_init_task_state(),
            ))
        })
    }

    fn register_modules(
        &mut self,
        registry: Arc<ferric_core::registry::Registry>,
        modules: &mut Vec<Arc<dyn ferric_core::Module>>,
        config: Arc<ferric_core::config::ServerConfiguration>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let event_sink = build_composite_sink(&registry, &config.global_config, None);
        set_event_sink(event_sink);

        // The actual task spawning happens in start()
        let task_state = get_or_init_task_state();
        modules.push(Arc::new(TlsAcmeModule::new(task_state)));

        Ok(())
    }

    fn register_directives(&mut self, registry: &mut ferric_core::directives::DirectiveRegistry) {
        let tls = ferric_core::directives::DirectiveSubblock::custom("tls");
        for &(name, usage, description) in ACME_DIRECTIVES {
            register_acme_directive(registry, name, usage, description, tls);
        }
    }

    fn register_scoped_configuration_validators(
        &mut self,
        registry: &mut std::collections::HashMap<
            ferric_core::config::validator::ConfigurationValidatorScopedKey,
            Box<dyn ferric_core::config::validator::ConfigurationValidator>,
        >,
    ) {
        registry.insert(
            config_validator_scoped_key!("tls", "acme"),
            Box::new(validator::TlsAcmeConfigurationValidator),
        );
    }
}

/// `(name, usage, description)` of each directive in an ACME `tls` block.
const ACME_DIRECTIVES: &[(&str, &str, &str)] = &[
    (
        "challenge",
        "challenge <type>",
        "This directive specifies the ACME challenge type. Supported: http-01, tls-alpn-01, dns-01.",
    ),
    (
        "contact",
        "contact <email>",
        "This directive specifies the ACME account contact email address for certificate expiry and account notices.",
    ),
    (
        "directory",
        "directory <uri>",
        "This directive specifies the ACME directory URI.",
    ),
    (
        "profile",
        "profile <name>",
        "This directive specifies the ACME profile name.",
    ),
    (
        "eab",
        "eab <key_id> <mac_key>",
        "This directive specifies External Account Binding credentials for the ACME account.",
    ),
    (
        "cache",
        "cache <path>",
        "This directive specifies the directory path for the ACME certificate cache.",
    ),
    (
        "save",
        "save <cert> [key]",
        "This directive specifies the paths to save an obtained ACME certificate and its key.",
    ),
    (
        "post_obtain_command",
        "post_obtain_command <command>",
        "This directive specifies a command to run after obtaining an ACME certificate.",
    ),
    (
        "no_verification",
        "no_verification [bool]",
        "This directive disables TLS certificate verification for the ACME directory.",
    ),
    (
        "on_demand",
        "on_demand [bool]",
        "This directive enables automatic certificate issuance on demand for unknown hostnames.",
    ),
    (
        "on_demand_ask",
        "on_demand_ask <url>",
        "This directive specifies the approval endpoint URL for on-demand certificate requests.",
    ),
    (
        "on_demand_ask_auth",
        "on_demand_ask_auth <header>",
        "This directive sets the Authorization header value for the on-demand approval endpoint.",
    ),
    (
        "on_demand_ask_no_verification",
        "on_demand_ask_no_verification [bool]",
        "This directive disables TLS verification for the on-demand approval endpoint.",
    ),
    (
        "dns",
        "dns [bool] | dns { ... }",
        "This directive enables DNS-01 challenges or specifies a DNS provider block for ACME.",
    ),
    (
        "fallback",
        "fallback { ... }",
        "This directive defines fallback ACME provider settings including directory, contact, profile, and eab.",
    ),
    (
        "key_algo",
        "key_algo <key_algo>",
        "This directive specifies the private key signature algorithm for the certificate \
            signing request for ACME. Default is ECDSA, unless RSA key size is specified which \
            would set the default to RSA",
    ),
    (
        "key_size",
        "key_size <key_size>",
        "This directive specifies the RSA private key size for the certificate signing \
            request for ACME. Not supported when using non-RSA key signature algorithms",
    ),
];

fn register_acme_directive(
    registry: &mut ferric_core::directives::DirectiveRegistry,
    name: &'static str,
    usage: &'static str,
    description: &'static str,
    parent: ferric_core::directives::DirectiveSubblock,
) {
    use ferric_core::directives::Directive;
    registry.register(
        Directive {
            name,
            usage,
            description,
            applicable_protocols: None,
            global_only: false,
            subblock_link: None,
        },
        parent,
    );
}

/// Resolve a DNS client from a nested `dns { ... }` block inside the TLS config.
///
/// The block should contain a `provider` directive naming the DNS provider,
/// along with any provider-specific configuration.
///
/// # Example
///
/// ```text
/// tls {
///     provider acme
///     challenge dns-01
///     dns {
///         provider "cloudflare"
///         api_token "xxx"
///     }
/// }
/// ```
fn resolve_dns_client_from_config(
    config: &ferric_core::config::ServerConfigurationBlock,
    registry: &ferric_core::registry::Registry,
) -> Result<Option<Arc<dyn DnsClient>>, Box<dyn std::error::Error + 'static>> {
    // Look for nested dns { ... } block
    let Some(dns_entries) = config.directives.get("dns") else {
        return Ok(None);
    };
    let Some(dns_entry) = dns_entries.last() else {
        return Ok(None);
    };
    let Some(dns_block) = dns_entry.children.as_ref() else {
        return Ok(None);
    };

    let provider_name = dns_block
        .get_value("provider")
        .and_then(|v| v.as_string_with_interpolations(&std::collections::HashMap::new()))
        .ok_or_else(|| anyhow::anyhow!("DNS provider name not specified."))?;

    let dns_registry: Arc<ProviderRegistry<DnsContext>> = registry
        .get_provider_registry::<DnsContext>()
        .ok_or_else(|| {
            anyhow::anyhow!("DNS provider registry not found for ACME DNS-01 challenge.")
        })?;
    let provider = dns_registry.get(&provider_name).ok_or_else(|| {
        anyhow::anyhow!(
            "DNS provider not found for ACME DNS-01 challenge (provider: {provider_name})."
        )
    })?;

    // Execute the provider with the dns block as config to get the client.
    let mut dns_ctx = DnsContext {
        config: dns_block.clone(),
        client: None,
    };
    provider
        .execute(&mut dns_ctx)
        .map_err(|e| anyhow::anyhow!("Error initializing '{provider_name}' DNS provider: {e}"))?;
    let client = dns_ctx.client;
    Ok(Some(client.ok_or_else(|| {
        anyhow::anyhow!(
            "No DNS client configured for ACME DNS-01 challenge (provider: {provider_name})."
        )
    })?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::on_demand::OnDemandBlock;

    fn token() -> Arc<CancellationToken> {
        Arc::new(CancellationToken::new())
    }

    #[test]
    fn staging_generation_is_reused_within_one_load_attempt() {
        let state = AcmeTaskState::new();
        let configuration_token = token();

        let first = state.staging_generation_for(configuration_token.clone());
        let second = state.staging_generation_for(configuration_token);

        assert!(Arc::ptr_eq(&first, &second));
    }

    #[test]
    fn staging_generation_rotates_for_a_new_load_attempt() {
        let state = AcmeTaskState::new();

        let first = state.staging_generation_for(token());
        let second = state.staging_generation_for(token());

        assert!(!Arc::ptr_eq(&first, &second));
        assert!(!Arc::ptr_eq(&first.configs, &second.configs));
        assert!(!Arc::ptr_eq(
            &first.on_demand_configs,
            &second.on_demand_configs
        ));
        assert!(!Arc::ptr_eq(
            &first.challenge_cache_dirs,
            &second.challenge_cache_dirs
        ));
    }

    #[test]
    fn promotion_takes_the_staging_generation() {
        let state = AcmeTaskState::new();
        let configuration_token = token();

        let staging = state.staging_generation_for(configuration_token.clone());
        let active = state.promote_generation_for(configuration_token);

        assert!(Arc::ptr_eq(&staging, &active));
    }

    #[test]
    fn failed_load_does_not_touch_the_active_generation() {
        let state = AcmeTaskState::new();
        let active = state.promote_generation_for(token());
        state.active.store(Some(active.clone()));

        // A failed load only builds a staging generation. It must not reach the
        // generation whose background task is still running.
        let failed = state.staging_generation_for(token());
        failed.register_challenge_cache_dir(std::path::PathBuf::from("/tmp/failed"));
        assert!(active.challenge_cache_dirs.read().is_empty());

        let current = state.active.load_full().expect("active generation");
        assert!(Arc::ptr_eq(&current, &active));
    }

    #[test]
    fn promotion_without_staging_yields_an_empty_generation() {
        let state = AcmeTaskState::new();

        // A previous load attempt left a staging generation behind.
        let leftover = state.staging_generation_for(token());
        leftover.register_challenge_cache_dir(std::path::PathBuf::from("/tmp/stale"));

        // The next attempt removed all ACME configuration, so no provider built
        // a staging generation for its token.
        let promoted = state.promote_generation_for(token());

        assert!(!Arc::ptr_eq(&leftover, &promoted));
        assert!(promoted.configs.blocking_read().is_empty());
        assert!(promoted.on_demand_configs.blocking_read().is_empty());
        assert!(promoted.challenge_cache_dirs.read().is_empty());
    }

    #[test]
    fn installing_a_new_active_task_returns_the_previous_one() {
        let state = AcmeTaskState::new();

        let task = |generation_token| ActiveTask {
            generation: Arc::new(AcmeGeneration::new(generation_token)),
            cancel: CancellationToken::new(),
            drain: CancellationToken::new(),
            done: CancellationToken::new(),
        };

        assert!(state.install_active(task(token())).is_none());
        assert!(state.install_active(task(token())).is_some());
    }

    #[test]
    fn prune_challenge_locks_keeps_data_referenced_by_live_configs() {
        let state = AcmeTaskState::new();
        let live: crate::challenge::Http01DataLock = Arc::default();
        state.http_01_resolvers.write().push(live.clone());
        state.http_01_resolvers.write().push(Arc::default());

        state.prune_challenge_locks();

        let resolvers = state.http_01_resolvers.read();
        assert_eq!(resolvers.len(), 1);
        assert!(Arc::ptr_eq(&resolvers[0], &live));
        drop(resolvers);

        drop(live);
        state.prune_challenge_locks();
        assert!(state.http_01_resolvers.read().is_empty());
    }

    /// Reads one HTTP request. Requests for `slow.example.com` get no answer,
    /// `refused.example.com` is refused, and other hostnames are allowed.
    async fn answer_ask_request(stream: tokio::net::TcpStream) {
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            let mut chunk = [0; 1024];
            match stream.try_read(&mut chunk) {
                Ok(0) => return,
                Ok(len) => request.extend_from_slice(&chunk[..len]),
                Err(_) => tokio::time::sleep(std::time::Duration::from_millis(1)).await,
            }
        }
        let request = String::from_utf8_lossy(&request);
        if request.contains("domain=slow.example.com") {
            return std::future::pending().await;
        }
        let status =
            if request.contains("domain=refused.example.com") || request.starts_with("GET /deny") {
                "403 Forbidden"
            } else {
                "200 OK"
            };
        let response = format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n");
        let _client_gone = stream.try_write(response.as_bytes());
    }

    /// Starts an approval endpoint and returns its address.
    async fn start_ask_endpoint() -> std::io::Result<std::net::SocketAddr> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(answer_ask_request(stream));
            }
        });
        Ok(address)
    }

    fn on_demand_block(pattern: &str, port: u16) -> OnDemandBlock {
        OnDemandBlock::new(pattern.to_string(), None, port)
    }

    fn on_demand_config(
        block: OnDemandBlock,
        ask_url: &str,
    ) -> crate::config::AcmeOnDemandConfigData {
        let template = crate::cache::tests::test_config(&[], crate::config::CertKeySpec::Default);
        crate::config::AcmeOnDemandConfigData {
            rustls_client_config: template.rustls_client_config,
            challenge_type: template.challenge_type,
            contact: template.contact,
            provider_list: template.provider_list,
            cache_path: None,
            dns_client: None,
            block,
            sni_resolver_lock: Arc::default(),
            profile: None,
            directory: template.directory,
            eab_key: None,
            on_demand_ask: Some(Arc::new(crate::on_demand::tests::ask_client(ask_url))),
            cert_key: template.cert_key,
            ocsp_handle: None,
        }
    }

    fn on_demand_context(
        on_demand_configs: Vec<crate::config::AcmeOnDemandConfigData>,
    ) -> OnDemandContext {
        OnDemandContext {
            on_demand_configs,
            shared: crate::config::AcmeSharedHandles {
                memory_account_cache: Arc::new(RwLock::new(HashMap::new())),
                tls_alpn_01_resolvers: Arc::default(),
                http_01_resolvers: Arc::default(),
            },
            accepted: AcceptedConfigs::default(),
            cache_writes: tokio::sync::Mutex::new(()),
            drain: CancellationToken::new(),
            event_sink: Arc::new(CompositeEventSink::new(vec![])),
        }
    }

    // Requirement: a hostname uses the approval endpoint of the host block that
    // its handshake reached, also when a wildcard block matches it, and the
    // certificate serves only that block.
    #[tokio::test]
    async fn overlapping_hosts_use_their_own_ask_endpoint() {
        let address = start_ask_endpoint().await.unwrap();
        let wildcard = on_demand_block("*.example.com", 443);
        let strict = on_demand_block("a.example.com", 443);
        let other_port = on_demand_block("*.example.com", 8443);
        let bound = OnDemandBlock::new(
            "*.example.com".to_string(),
            Some(std::net::Ipv4Addr::LOCALHOST.into()),
            443,
        );
        let removed = on_demand_block("*.example.com", 9443);
        let context = on_demand_context(vec![
            on_demand_config(wildcard.clone(), &format!("http://{address}/allow")),
            on_demand_config(strict.clone(), &format!("http://{address}/deny")),
            on_demand_config(other_port.clone(), &format!("http://{address}/deny")),
            on_demand_config(bound.clone(), &format!("http://{address}/deny")),
        ]);
        let requests = RequestLog::new([]);
        let request = |block: &OnDemandBlock| {
            let requested = OnDemandRequest {
                sni_hostname: "a.example.com".to_string(),
                block: block.clone(),
            };
            handle_on_demand_request(requested, &requests, &context)
        };

        for block in [&strict, &other_port, &bound, &removed] {
            request(block).await;
            assert!(context.accepted.lock().is_empty(), "{block:?}");
        }
        request(&wildcard).await;
        assert_eq!(context.accepted.lock().len(), 1);

        let mut names_per_block = Vec::new();
        for config in &context.on_demand_configs {
            names_per_block.push(config.sni_resolver_lock.read().len());
        }
        assert_eq!(names_per_block, [1, 0, 0, 0]);
    }

    // Requirement: with two configurations for the same host and port, as from a
    // Unix socket and port 443, the one that the handshake reached asks its own
    // approval endpoint and gets the certificate.
    #[tokio::test]
    async fn equal_hosts_use_the_configuration_that_was_reached() {
        let address = start_ask_endpoint().await.unwrap();
        let denied = on_demand_block("*.example.com", 443);
        let allowed = on_demand_block("*.example.com", 443);
        let context = on_demand_context(vec![
            on_demand_config(denied.clone(), &format!("http://{address}/deny")),
            on_demand_config(allowed.clone(), &format!("http://{address}/allow")),
        ]);
        let requests = RequestLog::new([]);

        for block in [denied, allowed] {
            let requested = OnDemandRequest {
                sni_hostname: "a.example.com".to_string(),
                block,
            };
            handle_on_demand_request(requested, &requests, &context).await;
        }

        let mut names_per_config = Vec::new();
        for config in &context.on_demand_configs {
            names_per_config.push(config.sni_resolver_lock.read().len());
        }
        assert_eq!(names_per_config, [0, 1]);
    }

    // Requirement: an approval endpoint that hangs for one hostname does not
    // hold up others, and only allowed hostnames that match get a configuration.
    #[tokio::test]
    async fn a_hanging_ask_endpoint_does_not_block_other_hostnames() {
        let address = start_ask_endpoint().await.unwrap();
        let block = on_demand_block("*.example.com", 443);
        let context = on_demand_context(vec![on_demand_config(
            block.clone(),
            &format!("http://{address}/ask"),
        )]);
        let accepted = context.accepted.clone();
        let (tx, rx) = async_channel::bounded(8);
        for sni_hostname in [
            "slow.example.com",
            "refused.example.com",
            "other.test",
            "good.example.com",
        ] {
            tx.try_send(OnDemandRequest {
                sni_hostname: sni_hostname.to_string(),
                block: block.clone(),
            })
            .unwrap();
        }
        let request_loop =
            tokio::spawn(run_on_demand_request_loop(rx, RequestLog::new([]), context));

        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while accepted.lock().is_empty() {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        let domains: Vec<_> = accepted
            .lock()
            .iter()
            .flat_map(|config| config.domains.clone())
            .collect();
        assert_eq!(domains, ["good.example.com"]);
        request_loop.abort();
    }

    // Requirement: slow orders hold up a provisioning cycle, but not the
    // approval of more hostnames than are handled at once.
    #[tokio::test]
    async fn on_demand_requests_do_not_wait_for_the_provisioning_cycle() {
        let address = start_ask_endpoint().await.unwrap();
        let block = on_demand_block("*.example.com", 443);
        let on_demand_config = on_demand_config(block.clone(), &format!("http://{address}/allow"));
        let resolvers = on_demand_config.sni_resolver_lock.clone();
        let shared = on_demand_context(vec![]).shared;
        let configs = Arc::new(RwLock::new(Vec::new()));
        let hostnames = MAX_CONCURRENT_REQUESTS + 1;
        let (tx, rx) = async_channel::bounded(hostnames);
        for index in 0..hostnames {
            tx.try_send(OnDemandRequest {
                sni_hostname: format!("host{index}.example.com"),
                block: block.clone(),
            })
            .unwrap();
        }

        // The cycle cannot start while this is held, as if an order still ran.
        let busy_cycle = configs.read().await;
        let task = tokio::spawn(run_acme_background_task(
            configs.clone(),
            rx,
            vec![on_demand_config],
            shared,
            Arc::default(),
            CancellationToken::new(),
            Arc::new(CompositeEventSink::new(vec![])),
        ));
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while resolvers.read().len() < hostnames {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        drop(busy_cycle);

        // The next cycle takes over the accepted hostnames.
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while configs.read().await.is_empty() {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        task.abort();
    }

    // Requirement: the background task ends after the on-demand requests that it
    // already handles, so that a reload waits for them and can cancel them.
    #[tokio::test]
    async fn a_drain_waits_for_running_on_demand_requests() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let block = on_demand_block("*.example.com", 443);
        let on_demand_config = on_demand_config(block.clone(), &format!("http://{address}/ask"));
        let shared = on_demand_context(vec![]).shared;
        let (tx, rx) = async_channel::bounded(1);
        tx.try_send(OnDemandRequest {
            sni_hostname: "host.example.com".to_string(),
            block,
        })
        .unwrap();
        let drain = CancellationToken::new();
        let task = tokio::spawn(run_acme_background_task(
            Arc::new(RwLock::new(Vec::new())),
            rx,
            vec![on_demand_config],
            shared,
            Arc::default(),
            drain.clone(),
            Arc::new(CompositeEventSink::new(vec![])),
        ));

        let (request, _) = listener.accept().await.unwrap();
        drain.cancel();
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(!task.is_finished());

        // The approval request fails without an answer.
        drop(request);
        drop(listener);
        tokio::time::timeout(std::time::Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap();
    }
}
