//! HTTP reverse proxy module for Ferric.
mod backend_message;
mod config;
mod connections;
mod directives;
mod first_settings;
mod health_check;
mod http2;
mod http3;
mod metrics;
mod per_config;
mod proxy;
mod recent;
mod runtime_handle;
mod send_net_io;
mod send_request;
mod stage;
mod streams;
mod target_advice;
mod types;
mod upstream;
mod validator;

/// Items the fuzz targets in `fuzz/` reach. Built only with the `fuzz` feature; not a stable API.
#[cfg(feature = "fuzz")]
#[doc(hidden)]
pub mod fuzz {
    pub use crate::config::P2cEwmaParams;
    pub use crate::types::ConnectionsTrackState;
    pub use crate::types::upstream::{
        BackendSettings, DnsResolutionStatus, ResolvedUpstream, UpstreamInner,
    };
    pub use crate::upstream::lb::p2c_ewma::{
        EwmaStateMap, compute_score, get_decayed_ewma, is_warming_up, update_ewma,
    };
    pub use crate::upstream::lb::selector::select_backend_index;
    pub use crate::upstream::lb::{
        ConsistentHashRing, LoadBalancerAlgorithmInner, WeightedRoundRobinState,
    };
}

use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, OnceLock};

use arc_swap::ArcSwap;
use dashmap::DashMap;
use ferric_observability::build_composite_sink;
use rustc_hash::FxBuildHasher;
use types::retry_budget::SharedRetryBudget;

use crate::per_config::{PerConfigCache, TaskRegistry};
use crate::stage::ReverseProxyStage;
use crate::types::ConnectionsTrackState;
use crate::types::dns_cache::DnsCaches;
use crate::upstream::AffinityMap;
use crate::upstream::lb::{EwmaStateMap, LoadBalancerAlgorithmInner};
use crate::upstream::unused::{BackendMemory, Sweeper};
use crate::validator::ProxyConfigurationValidator;

use ferric_core::Module;
use ferric_core::config::validator::ConfigurationValidator;
use ferric_core::loader::ModuleLoader;
use ferric_core::registry::RegistryBuilder;
use ferric_core::runtime::Runtime;
use ferric_http::HttpContext;
#[cfg(unix)]
pub use send_net_io::SendUnixStreamPoll;
pub use send_net_io::{SendTcpStreamPoll, SendTcpStreamPollDropGuard};

pub use metrics::ProxyMetrics;

const DEFAULT_CONCURRENT_CONNECTIONS: usize = 16384;
const LOG_TARGET: &str = "ferric-http-proxy";

/// Global concurrent connections limit, read from config during `register_modules`.
static GLOBAL_CONCURRENT_CONNECTIONS: AtomicUsize =
    AtomicUsize::new(DEFAULT_CONCURRENT_CONNECTIONS);

/// The value of `proxy_concurrent_conns`. The validator refuses other numbers.
fn concurrent_connection_limit(
    global_config: &ferric_core::config::ServerConfigurationBlock,
) -> usize {
    global_config
        .get_value("proxy_concurrent_conns")
        .and_then(ferric_core::config::ServerConfigurationValue::as_number)
        .filter(|limit| *limit > 0)
        .map_or(DEFAULT_CONCURRENT_CONNECTIONS, |limit| {
            usize::try_from(limit).unwrap_or(usize::MAX)
        })
}

/// Load balancing algorithms per resolved configuration key, each with its
/// affinity map.
type AlgorithmCache =
    DashMap<Vec<usize>, (Arc<LoadBalancerAlgorithmInner>, Arc<AffinityMap>), FxBuildHasher>;

/// Shared state for the reverse proxy stage.
///
/// It is constructed once and reused across all requests to preserve
/// connection pools, health tracking, and the load balancer algorithm (which
/// must be shared for `RoundRobin` to work).
pub struct ProxyState {
    tls: Arc<self::proxy::UpstreamTls>,
    conn_manager: OnceLock<Arc<crate::connections::ConnectionManager>>,
    dns_caches: Arc<DnsCaches>,
    circuit_breaker_state: types::circuit::CircuitBreakerStateMap,
    conn_state: ConnectionsTrackState,
    ewma_state: EwmaStateMap,
    /// Round-robin counters must remain shared for a given config key.
    algorithms: ArcSwap<AlgorithmCache>,
    /// The results of the active health checks of this configuration load.
    active_health_check_state: ArcSwap<types::health::HealthCheckStates>,
    flapping_state: types::flapping::FlappingStateMap,
    health_check_tasks: TaskRegistry<Arc<health_check::ProbeTargets>>,
    retry_budget_states: PerConfigCache<SharedRetryBudget>,
    sweeper: Sweeper,
}

impl ProxyState {
    #[inline]
    fn new(dns_caches: Arc<DnsCaches>) -> Self {
        Self {
            tls: Arc::default(),
            conn_manager: OnceLock::new(),
            dns_caches,
            circuit_breaker_state: Arc::new(DashMap::with_hasher(FxBuildHasher)),
            conn_state: Arc::new(DashMap::with_hasher(FxBuildHasher)),
            ewma_state: Arc::new(DashMap::with_hasher(FxBuildHasher)),
            algorithms: ArcSwap::from_pointee(DashMap::with_hasher(FxBuildHasher)),
            active_health_check_state: ArcSwap::default(),
            flapping_state: Arc::new(DashMap::with_hasher(FxBuildHasher)),
            health_check_tasks: TaskRegistry::new(),
            retry_budget_states: PerConfigCache::new(),
            sweeper: Sweeper::new(),
        }
    }

    /// Invalidate all per-config state on config reload.
    ///
    /// A reloaded config arrives under fresh layer Arc pointer keys, so the
    /// previous generation must be discarded here: health check probe loops
    /// are aborted first (no task keeps probing after its config is gone),
    /// then the caches are cleared, then the load-balancer algorithms are
    /// swapped for the new generation.
    #[inline]
    fn on_reload(&self) {
        self.health_check_tasks.abort_all();
        self.retry_budget_states.clear();
        // An aborted probe can still be storing its result. It goes to the map
        // that it started with, which the new configuration does not use.
        self.active_health_check_state.store(Arc::default());
        self.algorithms.swap(Arc::default());
    }

    #[inline]
    fn get_conn_manager(&self) -> Arc<crate::connections::ConnectionManager> {
        Arc::clone(self.conn_manager.get_or_init(|| {
            let limit = GLOBAL_CONCURRENT_CONNECTIONS.load(std::sync::atomic::Ordering::Relaxed);
            Arc::new(crate::connections::ConnectionManager::with_global_limit(
                limit,
            ))
        }))
    }

    /// Applies the limit of a configuration load to all pools.
    fn set_connection_limit(&self, limit: usize) {
        GLOBAL_CONCURRENT_CONNECTIONS.store(limit, std::sync::atomic::Ordering::Relaxed);
        self.get_conn_manager().update_global_limit(limit);
    }

    /// Limits what is kept about backends that no request uses any more.
    fn forget_unused_backends(&self) {
        self.sweeper.sweep_if_due(BackendMemory {
            circuits: &self.circuit_breaker_state,
            flapping: &self.flapping_state,
            connections: &self.conn_state,
            ewma: &self.ewma_state,
        });
    }

    fn ensure_health_check_task(
        &self,
        config_keys: &[usize],
        config: &crate::config::ProxyConfig,
        ctx: &HttpContext,
    ) {
        if let Some(targets) = self.health_check_tasks.running(config_keys) {
            targets.add_from_request(&config.upstreams);
            return;
        }
        let has_health_checks = config
            .upstreams
            .iter()
            .any(|upstream| upstream.inner().settings.health_check.enabled);

        if !has_health_checks {
            return;
        }

        // Only the runtime handle comes from the module level accessor. Probe
        // metrics use the sink of the host that owns the upstream, so a host
        // that configures its own observability providers receives them.
        let Some((runtime_handle, _)) = runtime_handle::try_get_secondary_runtime_handle() else {
            ferric_core::log_warn!(
                "Health check task not spawned — secondary runtime not yet available"
            );
            return;
        };

        let targets = self.health_check_tasks.get_or_spawn(config_keys, || {
            let targets = Arc::new(health_check::ProbeTargets::new(
                &config.upstreams,
                crate::config::backends_depend_on_request(ctx),
                Arc::clone(&self.tls),
            ));
            let task = health_check::spawn_health_check_task(
                Arc::clone(&targets),
                self.active_health_check_state.load_full(),
                Arc::clone(&self.dns_caches),
                &runtime_handle,
                Arc::new(ctx.events.clone()),
                config.metrics_resolved_ip,
                health_check::ProbedConfiguration::new(
                    config.generation,
                    stage::proxy_layers(&ctx.configuration),
                ),
            );
            (task.abort_handle(), targets)
        });
        // Another request can have started the task meanwhile.
        targets.add_from_request(&config.upstreams);
    }
}

#[derive(Default)]
pub struct ReverseProxyModuleLoader {
    /// Shared proxy state, set during `register_stages` and used in `register_modules`.
    state: Option<Arc<ProxyState>>,
    /// Outlives a reload, like the proxy state.
    dns_caches: Arc<DnsCaches>,
    /// The certificate files of the configuration that is being loaded.
    tls_files: self::config::tls_files::TlsFiles,
}

impl ModuleLoader for ReverseProxyModuleLoader {
    #[inline]
    fn register_directives(&mut self, registry: &mut ferric_core::directives::DirectiveRegistry) {
        directives::register_core_proxy_directives(registry);
        directives::register_health_check_directives(registry);
        directives::register_upstream_connection_directives(registry);
        directives::register_circuit_breaker_directives(registry);
        directives::register_retry_budget_directives(registry);
        directives::register_connection_feature_directives(registry);
        directives::register_affinity_directives(registry);
        directives::register_algorithm_directives(registry);
    }

    #[inline]
    fn register_global_configuration_validators(
        &mut self,
        registry: &mut Vec<Box<dyn ConfigurationValidator>>,
    ) {
        registry.push(Box::new(ProxyConfigurationValidator));
    }

    #[inline]
    fn register_per_protocol_configuration_validators(
        &mut self,
        registry: &mut std::collections::HashMap<
            &'static str,
            Vec<Box<dyn ferric_core::config::validator::ConfigurationValidator>>,
        >,
    ) {
        registry
            .entry("http")
            .or_default()
            .push(Box::new(ProxyConfigurationValidator));
    }

    #[inline]
    fn validate_configuration(
        &self,
        config: &ferric_core::config::ServerConfiguration,
    ) -> Result<
        Vec<ferric_core::config::validator::ConfigurationValidatorDiagnostic>,
        ferric_core::config::validator::ConfigurationValidationError,
    > {
        Ok(target_advice::client_chosen_targets(config))
    }

    #[inline]
    fn register_stages(&mut self, registry: RegistryBuilder) -> RegistryBuilder {
        let state = Arc::new(ProxyState::new(Arc::clone(&self.dns_caches)));
        self.state = Some(Arc::clone(&state));
        registry.with_stage::<HttpContext, _>(move || {
            // Every configuration gets a new stage while it loads.
            Arc::new(ReverseProxyStage {
                state: Arc::clone(&state),
                configuration: ferric_core::shutdown::CONFIGURATION_TOKEN.load_full(),
            })
        })
    }

    #[inline]
    fn prepare_configuration(
        &mut self,
        config: &ferric_core::config::ServerConfiguration,
    ) -> Result<(), Box<dyn std::error::Error>> {
        self.tls_files = self::config::tls_files::TlsFiles::load(config)?;
        Ok(())
    }

    fn register_modules(
        &mut self,
        registry: Arc<ferric_core::registry::Registry>,
        modules: &mut Vec<Arc<dyn Module>>,
        config: Arc<ferric_core::config::ServerConfiguration>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        if let Some(ref state) = self.state {
            state.set_connection_limit(concurrent_connection_limit(&config.global_config));
        }

        if let Some(ref state) = self.state {
            state.tls.on_reload(std::mem::take(&mut self.tls_files));
        }
        self::connections::retire_pooled_connections();

        if let Some(ref state) = self.state {
            state.on_reload();
        }

        modules.push(Arc::new(ReverseProxyModule {
            configuration: ferric_core::shutdown::CONFIGURATION_TOKEN.load_full(),
            sink: build_composite_sink(&registry, &config.global_config, None),
            dns_caches: Arc::clone(&self.dns_caches),
            circuits: self
                .state
                .as_ref()
                .map(|state| Arc::clone(&state.circuit_breaker_state)),
        }));
        Ok(())
    }
}

struct ReverseProxyModule {
    /// The token of the configuration that the module was made for.
    configuration: Arc<tokio_util::sync::CancellationToken>,
    sink: Arc<ferric_observability::CompositeEventSink>,
    dns_caches: Arc<DnsCaches>,
    circuits: Option<types::circuit::CircuitBreakerStateMap>,
}

impl Module for ReverseProxyModule {
    #[inline]
    fn name(&self) -> &'static str {
        "http-proxy"
    }

    #[inline]
    fn start(&self, runtime: &mut Runtime) -> Result<(), Box<dyn std::error::Error>> {
        let (secondary_handle, pool_sink) =
            runtime_handle::get_secondary_runtime_handle(runtime, self.sink.clone())?;

        secondary_handle.spawn(metrics::maintain_pools_and_dns(
            pool_sink,
            Arc::clone(&self.dns_caches),
            Arc::clone(&self.configuration),
        ));
        if let Some(circuits) = &self.circuits {
            secondary_handle.spawn(upstream::circuit::drop_ended_counts(Arc::clone(circuits)));
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use ferric_core::config::{
        ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationValue,
    };

    use super::*;

    // Requirement: a reload applies `proxy_concurrent_conns` as it is now, and
    // the default if it is gone.
    #[test]
    fn the_connection_limit_follows_each_load() {
        let with_limit = |limit: i64| {
            let entry = ServerConfigurationDirectiveEntry {
                args: vec![ServerConfigurationValue::Number(limit, None)],
                ..ServerConfigurationDirectiveEntry::default()
            };
            let directives = std::iter::once(("proxy_concurrent_conns".to_owned(), vec![entry]));
            ServerConfigurationBlock {
                directives: Arc::new(directives.collect()),
                ..ServerConfigurationBlock::default()
            }
        };
        let state = ProxyState::new(Arc::default());
        let manager = state.get_conn_manager();
        for (config, limit) in [
            (with_limit(10), 10),
            (with_limit(20), 20),
            (
                ServerConfigurationBlock::default(),
                DEFAULT_CONCURRENT_CONNECTIONS,
            ),
        ] {
            state.set_connection_limit(concurrent_connection_limit(&config));
            let expected = connections::ConnectionManager::with_global_limit(limit);
            assert_eq!(manager.limit_per_thread(), expected.limit_per_thread());
        }
    }

    // Requirement: a probe of the old configuration that ends during a reload
    // does not decide about a backend of the new one.
    #[test]
    fn a_reload_separates_the_results_of_old_probes() {
        let state = ProxyState::new(Arc::default());
        let used_by_old_probe = state.active_health_check_state.load_full();
        state.on_reload();
        let used_by_new_requests = state.active_health_check_state.load_full();
        assert!(!Arc::ptr_eq(&used_by_old_probe, &used_by_new_requests));
    }
}
