#![forbid(unsafe_code)]

mod config;
mod pipeline;
#[expect(
    clippy::allow_attributes,
    clippy::doc_markdown,
    clippy::missing_const_for_fn,
    clippy::struct_field_names,
    clippy::too_many_lines,
    clippy::trivially_copy_pass_by_ref,
    clippy::use_self,
    clippy::useless_borrows_in_formatting,
    dead_code,
    unreachable_pub,
    reason = "prost and pbjson generate this module in build.rs; it is not edited by hand"
)]
#[cfg_attr(
    test,
    expect(
        clippy::default_trait_access,
        reason = "the test-only tonic server code is generated in build.rs"
    )
)]
#[cfg_attr(
    not(feature = "fuzz"),
    expect(
        clippy::enum_variant_names,
        reason = "prost names `AnyValue` variants after their types; the `fuzz` facade exports the enum, which exempts it"
    )
)]
mod proto;
mod transport;
mod validator;

mod convert;

/// Items the fuzz targets in `fuzz/` reach. Built only with the `fuzz` feature; not a stable API.
#[cfg(feature = "fuzz")]
#[doc(hidden)]
pub mod fuzz {
    pub use crate::pipeline::metrics::histogram::{EXPO_MAX_SCALE, EXPO_MIN_SCALE, ExpoHistogram};
    pub use crate::proto::opentelemetry::proto::collector::trace::v1::ExportTraceServiceRequest;
    pub use crate::proto::opentelemetry::proto::common::v1::any_value;
    pub use crate::transport::json::{hexify_id_fields, request_to_json};
}

use std::collections::{HashMap, HashSet};
use std::error::Error;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::SystemTime;

use ferric_core::config::ServerConfigurationBlock;
use ferric_core::loader::ModuleLoader;
use ferric_core::providers::Provider;
use ferric_core::registry::{Registry, RegistryBuilder};
use ferric_core::shutdown::PerConfiguration;
use ferric_core::{Module, config_validator_scoped_key};
use ferric_observability::baggage::{BaggageKeyPromotion, DistinctValueTracker};
use ferric_observability::log_output::with_causes;
use ferric_observability::module::{
    ConfiguredEvent, EventSender, SharedEventChannel, TargetEvent, TargetEvents, Targets,
    finish_before_exit, provider_blocks,
};
use ferric_observability::{Event, EventSink, LevelStore, LevelStores, ObservabilityContext};

use tokio_util::sync::CancellationToken;

use crate::config::{OtlpBackendConfig, SignalConfig};
use crate::convert::{
    CorrelationContext, build_access_log_record, build_log_record, convert_trace_event,
};
use crate::pipeline::logs::{LogExporter, LogPipeline, LogScope};
use crate::pipeline::metrics::{
    ExemplarCapture, HistogramLayout, LevelSource, MetricExporter, MetricPipeline, MetricStore,
};
use crate::pipeline::traces::{TraceExporter, TracePipeline};
use crate::pipeline::{
    BatchConfig, DEFAULT_BATCH_SIZE, DEFAULT_EXPORT_TIMEOUT, DEFAULT_FLUSH_INTERVAL,
    DEFAULT_READ_INTERVAL,
};
use crate::transport::client::OtlpTransport;

/// The OTLP event sink that emits events to an OTLP collector
struct OtlpEventSink {
    events: EventSender,
    has_logs: bool,
    has_metrics: bool,
    has_traces: bool,
}

impl OtlpEventSink {
    /// Whether this sink exports the signal `event` belongs to.
    #[inline]
    const fn accepts(&self, event: &Event) -> bool {
        match event {
            Event::Access(_) | Event::Log(_) => self.has_logs,
            Event::Metric(_) => self.has_metrics,
            Event::Trace(_) => self.has_traces,
        }
    }
}

impl EventSink for OtlpEventSink {
    #[inline]
    fn emit(&self, event: Event) {
        if self.accepts(&event) {
            self.events.send(Arc::new(event));
        }
    }

    #[inline]
    fn emit_arc(&self, event: std::sync::Arc<Event>) {
        if self.accepts(&event) {
            self.events.send(event);
        }
    }

    #[inline]
    fn processes_traces(&self) -> bool {
        self.has_traces
    }

    #[inline]
    fn processes_access(&self) -> bool {
        self.has_logs
    }

    #[inline]
    fn levels(&self) -> Option<&Arc<LevelStore>> {
        self.has_metrics.then(|| self.events.levels())
    }
}

struct OtlpObservabilityModule {
    inner: async_channel::Receiver<ConfiguredEvent>,
    levels: LevelStores,
    cancel_token: CancellationToken,
    /// The [`config_cache_key`] of every `otlp` block in a configuration.
    pipeline_keys: Arc<PerConfiguration<Targets<String>>>,
}

/// Per-config state for the trace pipeline: the exporter handle, the
/// correlation context for parent resolution, and the config-derived
/// attributes the conversion needs.
struct TracePipelineEntry {
    pipeline: Option<TracePipeline>,
    correlation: CorrelationContext,
    baggage_promotions: Vec<BaggageKeyPromotion>,
}

impl TracePipelineEntry {
    #[inline]
    fn init(config: &OtlpBackendConfig, cancel_token: CancellationToken) -> Self {
        let pipeline =
            config
                .traces
                .as_ref()
                .and_then(|signal| match OtlpTransport::from_config(config) {
                    Ok(transport) => {
                        let exporter: Arc<dyn TraceExporter> = Arc::new(transport);
                        Some(TracePipeline::spawn_with_config(
                            exporter,
                            config.service_name.clone(),
                            cancel_token,
                            batch_config(signal),
                        ))
                    }
                    Err(err) => {
                        report_pipeline_error("traces", &*err);
                        None
                    }
                });
        Self {
            pipeline,
            correlation: CorrelationContext::new(),
            baggage_promotions: config.baggage_promotions.clone(),
        }
    }
}

/// Per-config state for the log pipeline: the exporter handle and the
/// config-derived values the conversion needs.
struct LogPipelineEntry {
    pipeline: Option<LogPipeline>,
    baggage_promotions: Vec<BaggageKeyPromotion>,
}

impl LogPipelineEntry {
    #[inline]
    fn init(config: &OtlpBackendConfig, cancel_token: CancellationToken) -> Self {
        let pipeline =
            config
                .logs
                .as_ref()
                .and_then(|signal| match OtlpTransport::from_config(config) {
                    Ok(transport) => {
                        let exporter: Arc<dyn LogExporter> = Arc::new(transport);
                        Some(LogPipeline::spawn_with_config(
                            exporter,
                            config.service_name.clone(),
                            cancel_token,
                            batch_config(signal),
                        ))
                    }
                    Err(err) => {
                        report_pipeline_error("logs", &*err);
                        None
                    }
                });
        Self {
            pipeline,
            baggage_promotions: config.baggage_promotions.clone(),
        }
    }
}

/// Per-config state for the metric pipeline: the reader handle, the baggage
/// promotions, and the cardinality-limiting tracker shared by all series.
struct MetricPipelineEntry {
    pipeline: Option<MetricPipeline>,
    baggage_promotions: Vec<BaggageKeyPromotion>,
    baggage_tracker: DistinctValueTracker,
}

impl MetricPipelineEntry {
    #[inline]
    fn init(
        config: &OtlpBackendConfig,
        cancel_token: CancellationToken,
        levels: LevelSource,
    ) -> Self {
        let pipeline = config
            .metrics
            .as_ref()
            .and_then(|signal| match OtlpTransport::from_config(config) {
                Ok(transport) => {
                    let exporter: Arc<dyn MetricExporter> = Arc::new(transport);
                    Some(MetricPipeline::spawn_with_config(
                        exporter,
                        config.service_name.clone(),
                        cancel_token,
                        signal.read_interval.unwrap_or(DEFAULT_READ_INTERVAL),
                        DEFAULT_EXPORT_TIMEOUT,
                        MetricStore::new(
                            if signal.exemplars.unwrap_or(true) {
                                ExemplarCapture::Enabled
                            } else {
                                ExemplarCapture::Disabled
                            },
                            if signal.native_histograms.unwrap_or(true) {
                                HistogramLayout::Exponential
                            } else {
                                HistogramLayout::Explicit
                            },
                            levels,
                        ),
                    ))
                }
                Err(err) => {
                    report_pipeline_error("metrics", &*err);
                    None
                }
            });
        Self {
            pipeline,
            baggage_promotions: config.baggage_promotions.clone(),
            baggage_tracker: DistinctValueTracker::new(),
        }
    }
}

/// Reads the levels of the blocks with this [`config_cache_key`].
fn level_source(stores: LevelStores, key: String) -> LevelSource {
    Box::new(move || {
        stores
            .in_use()
            .iter()
            .filter(|store| config_with_cache_key(store.log_config()).1 == key)
            .flat_map(|store| store.readings())
            .collect()
    })
}

/// The pipelines of one OTLP configuration, one per signal.
struct PipelineEntries {
    trace: TracePipelineEntry,
    log: LogPipelineEntry,
    metrics: MetricPipelineEntry,
    /// Makes the pipelines export what they have and end.
    cancel_token: CancellationToken,
}

impl PipelineEntries {
    fn init(config: &OtlpBackendConfig, levels: LevelSource) -> Self {
        let cancel_token = CancellationToken::new();
        Self {
            trace: TracePipelineEntry::init(config, cancel_token.clone()),
            log: LogPipelineEntry::init(config, cancel_token.clone()),
            metrics: MetricPipelineEntry::init(config, cancel_token.clone(), levels),
            cancel_token,
        }
    }

    fn is_done(&self) -> bool {
        self.trace
            .pipeline
            .as_ref()
            .is_none_or(TracePipeline::is_done)
            && self.log.pipeline.as_ref().is_none_or(LogPipeline::is_done)
            && self
                .metrics
                .pipeline
                .as_ref()
                .is_none_or(MetricPipeline::is_done)
    }

    /// Waits until the pipelines have exported what they have. They need to be
    /// cancelled.
    async fn wait_done(self) {
        if let Some(pipeline) = self.trace.pipeline {
            pipeline.wait_done().await;
        }
        if let Some(pipeline) = self.log.pipeline {
            pipeline.wait_done().await;
        }
        if let Some(pipeline) = self.metrics.pipeline {
            pipeline.wait_done().await;
        }
    }
}

/// The running pipelines of the module.
#[derive(Default)]
struct Pipelines {
    /// By the [`config_cache_key`] of their configuration.
    in_use: HashMap<String, PipelineEntries, foldhash::fast::RandomState>,
    /// Those that a reload ended, while they export what they have left.
    ending: Vec<PipelineEntries>,
}

impl Pipelines {
    /// Ends the pipelines that the configuration in use does not have. They keep
    /// their endpoint and credentials, so they must not outlive a reload.
    fn end_unused(&mut self, keys_in_use: &HashSet<String>) {
        self.ending.retain(|entries| !entries.is_done());
        let unused = self.in_use.extract_if(|key, _| !keys_in_use.contains(key));
        self.ending.extend(unused.map(|(_, entries)| {
            entries.cancel_token.cancel();
            entries
        }));
    }

    /// Ends all pipelines, and waits for their last exports.
    async fn finish(mut self) {
        self.end_unused(&HashSet::new());
        for entries in self.ending {
            entries.wait_done().await;
        }
    }
}

/// Logs that a signal pipeline could not be set up.
fn report_pipeline_error(signal: &'static str, error: &(dyn Error + 'static)) {
    ferric_core::log_error!(
        "OTLP cannot export {signal}, because the exporter could not be set up: {}",
        with_causes(error)
    );
}

/// Hand one event to the pipeline for its signal.
fn route_event(msg: &ConfiguredEvent, entries: &mut PipelineEntries) {
    let PipelineEntries {
        trace,
        log,
        metrics,
        cancel_token: _,
    } = entries;
    match &*msg.event {
        Event::Log(log_event) => {
            if let Some(pipeline) = &log.pipeline {
                let record =
                    build_log_record(log_event, &log.baggage_promotions, SystemTime::now());
                pipeline.buffer.push(LogScope::Application, record);
            }
        }
        Event::Metric(metric_event) => {
            if let Some(metric) = &metrics.pipeline {
                metric.store.record(
                    metric_event,
                    &metrics.baggage_promotions,
                    &mut metrics.baggage_tracker,
                );
            }
        }
        Event::Trace(trace_event) => {
            let finished = convert_trace_event(
                trace_event,
                &mut trace.correlation,
                &trace.baggage_promotions,
                msg.control_plane_metadata.as_ref(),
                SystemTime::now(),
            );
            if let Some(span) = finished
                && let Some(pipeline) = &trace.pipeline
            {
                pipeline.buffer.push(span);
            }
        }
        Event::Access(access_event) => {
            if let Some(pipeline) = &log.pipeline {
                let record = build_access_log_record(
                    access_event,
                    &log.baggage_promotions,
                    msg.control_plane_metadata.as_ref(),
                    SystemTime::now(),
                );
                pipeline.buffer.push(LogScope::Access, record);
            }
        }
    }
}

impl Module for OtlpObservabilityModule {
    #[inline]
    fn name(&self) -> &'static str {
        "observability-otlp"
    }

    #[inline]
    fn start(
        &self,
        runtime: &mut ferric_core::runtime::Runtime,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let cancel_token = self.cancel_token.clone();
        let mut events = TargetEvents::new(self.inner.clone(), Arc::clone(&self.pipeline_keys));
        let queue = self.inner.clone();
        let levels = self.levels.clone();
        let unfinished = finish_before_exit("otlp", cancel_token.clone());

        runtime.spawn_secondary_task(async move {
            let mut pipelines = Pipelines::default();
            // How many of the queued events are left once the server shuts down.
            let mut left = None;

            // FIXME: every event re-parses its configuration block and
            // re-formats the cache key, although both are a function of the
            // same `Arc<ServerConfigurationBlock>`. Parsing once per
            // configuration needs a per-backend payload on the
            // `ConfiguredEvent` that all observability backends share.
            loop {
                if cancel_token.is_cancelled() {
                    let left = left.get_or_insert_with(|| queue.len());
                    if *left == 0 {
                        break;
                    }
                    *left -= 1;
                }
                let event = tokio::select! {
                    // The queued events come before the end.
                    biased;
                    event = events.recv(config_with_cache_key) => event,
                    () = cancel_token.cancelled() => None,
                };
                let Some(event) = event else {
                    break;
                };
                let (msg, config, key) = match event {
                    TargetEvent::Event(msg, config, key) => (msg, config, key),
                    TargetEvent::Reloaded(keys) => {
                        pipelines.end_unused(&keys);
                        continue;
                    }
                };

                let entries = pipelines.in_use.entry(key).or_insert_with_key(|key| {
                    PipelineEntries::init(&config, level_source(levels.clone(), key.clone()))
                });

                route_event(&msg, entries);
            }

            pipelines.finish().await;
            drop(unfinished);
        });

        Ok(())
    }
}

impl Drop for OtlpObservabilityModule {
    #[inline]
    fn drop(&mut self) {
        self.cancel_token.cancel();
    }
}

/// Batch tuning for a logs/traces signal, falling back to the SDK-default
/// values for anything the configuration does not override.
#[inline]
fn batch_config(signal: &SignalConfig) -> BatchConfig {
    BatchConfig {
        batch_size: signal
            .export_batch_size
            .map_or(DEFAULT_BATCH_SIZE, NonZeroUsize::get),
        interval: signal.export_interval.unwrap_or(DEFAULT_FLUSH_INTERVAL),
        ..BatchConfig::default()
    }
}

/// Identifies the pipelines that `config` needs. Every setting that reaches a
/// pipeline must be part of it, because configurations with the same key share
/// the pipelines, and with them the endpoint and credentials.
#[inline]
fn config_cache_key(config: &OtlpBackendConfig) -> String {
    let logs_key = config.logs.as_ref().map_or_default(|s| {
        format!(
            "{}|{:?}|{}|{:?}|{:?}|{}",
            s.endpoint,
            s.protocol,
            s.authorization.as_deref().unwrap_or(""),
            s.export_interval,
            s.export_batch_size,
            s.gzip
        )
    });
    let metrics_key = config.metrics.as_ref().map_or_default(|s| {
        format!(
            "{}|{:?}|{}|{:?}|{}|{:?}|{:?}",
            s.endpoint,
            s.protocol,
            s.authorization.as_deref().unwrap_or(""),
            s.read_interval,
            s.gzip,
            s.exemplars,
            s.native_histograms
        )
    });
    let traces_key = config.traces.as_ref().map_or_default(|s| {
        format!(
            "{}|{:?}|{}|{:?}|{:?}|{}",
            s.endpoint,
            s.protocol,
            s.authorization.as_deref().unwrap_or(""),
            s.export_interval,
            s.export_batch_size,
            s.gzip
        )
    });
    format!(
        "{}|{}|{}|{}|{}|{:?}|{:?}",
        config.service_name,
        logs_key,
        metrics_key,
        traces_key,
        config.no_verify,
        config.authorization,
        config.baggage_promotions
    )
}

/// Parses an `otlp` block. Returns its [`config_cache_key`] too.
fn config_with_cache_key(block: &ServerConfigurationBlock) -> (OtlpBackendConfig, String) {
    let config = OtlpBackendConfig::parse_config(block);
    let key = config_cache_key(&config);
    (config, key)
}

struct OtlpObservabilityProvider {
    shared: Arc<SharedEventChannel>,
}

impl Provider<ObservabilityContext> for OtlpObservabilityProvider {
    #[inline]
    fn name(&self) -> &'static str {
        "otlp"
    }

    #[inline]
    fn execute(&self, ctx: &mut ObservabilityContext) -> Result<(), Box<dyn Error>> {
        // Heuristics based on configuration directives
        let has_logs = ctx.log_config.has_directive("logs");
        let has_metrics = ctx.log_config.has_directive("metrics");
        let has_traces = ctx.log_config.has_directive("traces");

        ctx.sink = Some(Arc::new(OtlpEventSink {
            events: self.shared.sender(ctx, "otlp"),
            has_logs,
            has_metrics,
            has_traces,
        }));
        Ok(())
    }
}

pub struct OtlpObservabilityModuleLoader {
    cache: Option<Arc<OtlpObservabilityModule>>,
    shared: Arc<SharedEventChannel>,
}

impl Default for OtlpObservabilityModuleLoader {
    #[inline]
    fn default() -> Self {
        Self {
            cache: None,
            // Allocated lazily once the backend is selected by the
            // configuration, avoiding ~4 MB of idle memory when unused.
            shared: Arc::new(SharedEventChannel::new()),
        }
    }
}

impl ModuleLoader for OtlpObservabilityModuleLoader {
    #[inline]
    fn register_providers(&mut self, registry: RegistryBuilder) -> RegistryBuilder {
        let shared = self.shared.clone();

        registry.with_provider::<ObservabilityContext, _>(move || {
            Arc::new(OtlpObservabilityProvider {
                shared: shared.clone(),
            })
        })
    }

    #[inline]
    fn register_modules(
        &mut self,
        _registry: Arc<Registry>,
        modules: &mut Vec<Arc<dyn Module>>,
        config: Arc<ferric_core::config::ServerConfiguration>,
    ) -> Result<(), Box<dyn Error>> {
        let pipeline_keys: Targets<String> = Arc::new(
            provider_blocks(&config, "otlp")
                .iter()
                .map(|block| config_with_cache_key(block).1)
                .collect(),
        );
        if let Some(module) = &self.cache {
            module.pipeline_keys.set(pipeline_keys);
        } else if !pipeline_keys.is_empty() {
            let module = Arc::new(OtlpObservabilityModule {
                inner: self.shared.receiver(),
                levels: self.shared.levels().clone(),
                cancel_token: CancellationToken::new(),
                pipeline_keys: Arc::default(),
            });
            module.pipeline_keys.set(pipeline_keys);

            self.cache = Some(module.clone());
            modules.push(module);
        }

        Ok(())
    }

    #[inline]
    fn register_directives(&mut self, registry: &mut ferric_core::directives::DirectiveRegistry) {
        use ferric_core::directives::{Directive, DirectiveSubblock};
        registry
            .register(
                Directive {
                    name: "logs",
                    usage: "logs <endpoint>",
                    description: "This directive specifies the OTLP logs endpoint. Contains optional protocol, authorization, export_interval, export_batch_size, and gzip sub-directives.",
                    applicable_protocols: None,
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("observability"),
            )
            .register(
                Directive {
                    name: "metrics",
                    usage: "metrics <endpoint>",
                    description: "This directive specifies the OTLP metrics endpoint. Contains optional protocol, authorization, read_interval, gzip, native_histograms, and exemplars sub-directives.",
                    applicable_protocols: None,
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("observability"),
            )
            .register(
                Directive {
                    name: "traces",
                    usage: "traces <endpoint>",
                    description: "This directive specifies the OTLP traces endpoint. Contains optional protocol, authorization, export_interval, export_batch_size, and gzip sub-directives.",
                    applicable_protocols: None,
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("observability"),
            )
            .register(
                Directive {
                    name: "service_name",
                    usage: "service_name <name>",
                    description: "This directive specifies the service name for OTLP telemetry data.",
                    applicable_protocols: None,
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("observability"),
            )
            .register(
                Directive {
                    name: "no_verification",
                    usage: "no_verification",
                    description: "This directive disables TLS certificate verification for OTLP endpoints.",
                    applicable_protocols: None,
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("observability"),
            )
            .register(
                Directive {
                    name: "baggage",
                    usage: "baggage { ... }",
                    description: "This directive configures baggage key promotion for OTLP. Contains key blocks with attribute, signals, and max_distinct.",
                    applicable_protocols: None,
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("observability"),
            );
    }

    #[inline]
    fn register_scoped_configuration_validators(
        &mut self,
        registry: &mut std::collections::HashMap<
            ferric_core::config::validator::ConfigurationValidatorScopedKey,
            Box<dyn ferric_core::config::validator::ConfigurationValidator>,
        >,
    ) {
        registry.insert(
            config_validator_scoped_key!("observability", "otlp"),
            Box::new(validator::OtlpObservabilityConfigurationValidator),
        );
    }
}

#[cfg(test)]
mod tests;
