#![forbid(unsafe_code)]

mod endpoint;
mod mutex;
mod validator;

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::error::Error;
use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use ferric_core::cast::{f64_to_i64_saturating, f64_to_u64_saturating, u64_to_f64};
use ferric_core::config::{
    SecretError, ServerConfigurationBlock, ServerConfigurationDirectiveEntry,
};
use ferric_core::loader::ModuleLoader;
use ferric_core::providers::Provider;
use ferric_core::registry::{Registry, RegistryBuilder};
use ferric_core::shutdown::CONFIGURATION_TOKEN;
use ferric_core::{Module, config_validator_scoped_key};
use ferric_observability::baggage::{self, BaggageKeyPromotion, DistinctValueTracker, SignalSet};
use ferric_observability::module::{
    ConfiguredEvent, SharedEventChannel, provider_blocks, try_send_event,
};
use ferric_observability::{
    Event, EventSink, Measurement, MetricAttributeValue, MetricEvent, MetricValue,
    ObservabilityContext, SignedOrFloat, UnsignedOrFloat,
};
use prometheus_client::encoding::{EncodeLabelKey, EncodeLabelSet, EncodeLabelValue};
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::exemplar::{CounterWithExemplar, HistogramWithExemplars};
use prometheus_client::metrics::family::{Family, MetricConstructor};
use prometheus_client::metrics::gauge::Gauge;
use prometheus_client::metrics::histogram::{self, Histogram, NativeHistogramConfig};
use tokio_util::sync::CancellationToken;

use crate::endpoint::{EndpointState, endpoint_listener_fn};
use crate::mutex::ListenerMutexGuard;

const DEFAULT_BUCKETS: [f64; 11] = [
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
];

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
struct DynamicLabels(Vec<(String, String)>);

impl EncodeLabelSet for DynamicLabels {
    fn encode(
        &self,
        encoder: &mut prometheus_client::encoding::LabelSetEncoder,
    ) -> Result<(), fmt::Error> {
        for (key, value) in &self.0 {
            let mut label_encoder = encoder.encode_label();
            let mut label_key_encoder = label_encoder.encode_label_key()?;
            EncodeLabelKey::encode(key, &mut label_key_encoder)?;
            let mut label_value_encoder = label_key_encoder.encode_label_value()?;
            EncodeLabelValue::encode(value, &mut label_value_encoder)?;
            label_value_encoder.finish()?;
        }
        Ok(())
    }
}

struct PrometheusBackendConfig {
    listen: SocketAddr,
    format: String,
    auth_token: Option<String>,
    native_histograms: bool,
    baggage_promotions: Vec<BaggageKeyPromotion>,
}

struct PrometheusEventSink {
    inner: async_channel::Sender<ConfiguredEvent>,
    log_config: Arc<ServerConfigurationBlock>,
    control_plane_metadata: Option<Arc<BTreeMap<String, String>>>,
}

impl EventSink for PrometheusEventSink {
    #[inline]
    fn emit(&self, event: Event) {
        if matches!(event, Event::Metric(_)) {
            try_send_event(
                &self.inner,
                Arc::new(event),
                &self.log_config,
                &self.control_plane_metadata,
                "prometheus",
            );
        }
    }

    #[inline]
    fn emit_arc(&self, event: std::sync::Arc<Event>) {
        if matches!(&*event, Event::Metric(_)) {
            try_send_event(
                &self.inner,
                event,
                &self.log_config,
                &self.control_plane_metadata,
                "prometheus",
            );
        }
    }
}

/// # Errors
///
/// Returns an error when `endpoint_auth_token` holds no usable token. The
/// endpoint must not start then, since it would be open to everyone.
fn parse_prometheus_config(
    config: &ServerConfigurationBlock,
) -> Result<PrometheusBackendConfig, SecretError> {
    let listen = config
        .get_value("endpoint_listen")
        .and_then(|v| v.as_str())
        .and_then(|s| s.parse::<SocketAddr>().ok())
        .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 8889)));

    let format = config
        .get_value("endpoint_format")
        .and_then(|v| v.as_str())
        .unwrap_or("text")
        .to_string();

    let auth_token = config
        .directives
        .get("endpoint_auth_token")
        .and_then(|entries| entries.last())
        .map(ServerConfigurationDirectiveEntry::get_secret)
        .transpose()?;

    let native_histograms = config
        .get_value("endpoint_native_histograms")
        .and_then(ferric_core::config::ServerConfigurationValue::as_boolean)
        .unwrap_or(false);

    let baggage_promotions = parse_baggage_promotions(config);

    Ok(PrometheusBackendConfig {
        listen,
        format,
        auth_token,
        native_histograms,
        baggage_promotions,
    })
}

fn parse_baggage_promotions(config: &ServerConfigurationBlock) -> Vec<BaggageKeyPromotion> {
    let Some(baggage_entries) = config.directives.get("baggage") else {
        return Vec::new();
    };
    let Some(baggage_block) = baggage_entries.last().and_then(|e| e.children.as_ref()) else {
        return Vec::new();
    };

    let Some(key_entries) = baggage_block.directives.get("key") else {
        return Vec::new();
    };

    let mut promotions = Vec::new();
    for key_entry in key_entries {
        let Some(baggage_key) = key_entry.args.first().and_then(|v| v.as_str()) else {
            continue;
        };

        let children = key_entry.children.as_ref();

        let attribute_name = children
            .and_then(|c| c.get_value("attribute"))
            .and_then(|v| v.as_str())
            .map(std::string::ToString::to_string);

        let max_distinct = BaggageKeyPromotion::parse_max_distinct(children);

        promotions.push(BaggageKeyPromotion {
            baggage_key: baggage_key.to_string(),
            attribute_name,
            signals: SignalSet::METRICS,
            max_distinct,
        });
    }

    promotions
}

struct PrometheusObservabilityModule {
    inner: async_channel::Receiver<ConfiguredEvent>,
    /// The endpoints of this configuration.
    configs: Arc<[PrometheusBackendConfig]>,
    /// Cancelled once another configuration has replaced this one.
    configuration_token: Arc<tokio_util::sync::CancellationToken>,
}

impl Module for PrometheusObservabilityModule {
    fn name(&self) -> &'static str {
        "observability-prometheus"
    }

    fn start(
        &self,
        runtime: &mut ferric_core::runtime::Runtime,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let configuration_token = self.configuration_token.clone();
        let rx = self.inner.clone();
        let configs = Arc::clone(&self.configs);

        runtime.spawn_secondary_task(async move {
            let mut providers: HashMap<String, PrometheusProviderCache> = HashMap::new();
            let listener_mutex = ListenerMutexGuard::acquire().await;
            for config in &*configs {
                providers
                    .entry(config_cache_key(config))
                    .or_insert_with(|| {
                        init_provider(config, configuration_token.clone(), &listener_mutex)
                    });
            }

            while let Some(msg) = tokio::select! {
                // The events that are left are for the next configuration.
                biased;
                () = configuration_token.cancelled() => None,
                result = rx.recv() => result.ok(),
            } {
                ferric_core::admin::ADMIN_METRICS
                    .observability_event_queue_len
                    .fetch_sub(1, Ordering::Relaxed);

                // Validation refuses such a configuration, so no event gets here.
                let Ok(config) = parse_prometheus_config(&msg.log_config) else {
                    continue;
                };

                // A request that a replaced configuration still serves reports to
                // the endpoint of that one, which must not open again.
                let Some(entry) = providers.get_mut(&config_cache_key(&config)) else {
                    continue;
                };

                if let Event::Metric(metric_event) = &*msg.event {
                    emit_metric(
                        &entry.registry,
                        metric_event,
                        &mut entry.metrics_cache,
                        &entry.baggage_promotions,
                        &mut entry.baggage_tracker,
                        msg.control_plane_metadata.as_ref(),
                        entry.native_histograms,
                    )
                    .await;
                }
            }
        });

        Ok(())
    }
}

struct PrometheusProviderCache {
    registry: Arc<tokio::sync::RwLock<prometheus_client::registry::Registry>>,
    metrics_cache: MetricCache,
    baggage_promotions: Vec<BaggageKeyPromotion>,
    baggage_tracker: DistinctValueTracker,
    native_histograms: bool,
}

type MetricCache = HashMap<&'static str, CachedMetric>;

enum CachedMetric {
    BareCounter(CounterWithExemplar<Vec<(String, String)>>),
    BareGauge(Gauge),
    BareHistogram(Histogram),
    BareHistogramWithExemplars(HistogramWithExemplars<Vec<(String, String)>>),
    FamilyCounter(Family<DynamicLabels, CounterWithExemplar<Vec<(String, String)>>>),
    FamilyGauge(Family<DynamicLabels, Gauge>),
    FamilyHistogram(Family<DynamicLabels, Histogram, NativeHistogramConstructor>),
    FamilyHistogramWithExemplars(
        Family<
            DynamicLabels,
            HistogramWithExemplars<Vec<(String, String)>>,
            ExemplarHistogramConstructor,
        >,
    ),
}

fn config_cache_key(config: &PrometheusBackendConfig) -> String {
    format!("{}|{}", config.listen, config.format)
}

fn init_provider(
    config: &PrometheusBackendConfig,
    configuration_token: Arc<CancellationToken>,
    listener_mutex: &ListenerMutexGuard,
) -> PrometheusProviderCache {
    let mut registry = prometheus_client::registry::Registry::default();
    let baggage_promotions = config.baggage_promotions.clone();
    let native_histograms = config.native_histograms;

    let scrape_duration = Histogram::new(histogram::exponential_buckets(0.001, 2.0, 14));
    registry.register(
        "ferric_prometheus_scrape_duration_seconds",
        "Duration of Prometheus scrape requests in seconds",
        scrape_duration.clone(),
    );

    let scrape_total = Counter::default();
    registry.register(
        "ferric_prometheus_scrape",
        "Total number of Prometheus scrape requests",
        scrape_total.clone(),
    );

    let scrape_errors = Counter::default();
    registry.register(
        "ferric_prometheus_scrape_errors",
        "Total number of failed Prometheus scrape requests",
        scrape_errors.clone(),
    );

    let registry = Arc::new(tokio::sync::RwLock::new(registry));

    let endpoint_state = EndpointState {
        registry: registry.clone(),
        format: config.format.clone(),
        scrape_duration,
        scrape_total,
        scrape_errors,
    };
    let socket_addr = config.listen;
    let auth_token = config.auth_token.as_deref().map(Arc::from);
    let listener_mutex = listener_mutex.clone();
    tokio::spawn(async move {
        if let Err(err) = endpoint_listener_fn(
            socket_addr,
            auth_token,
            configuration_token,
            endpoint_state,
            listener_mutex,
        )
        .await
        {
            ferric_core::log_warn!("Prometheus endpoint listener at {socket_addr} failed: {err}");
        }
    });

    PrometheusProviderCache {
        registry,
        metrics_cache: HashMap::new(),
        baggage_promotions,
        baggage_tracker: DistinctValueTracker::new(),
        native_histograms,
    }
}

fn classic_buckets(buckets: Option<&Cow<'static, [f64]>>) -> Vec<f64> {
    buckets.map_or_else(|| DEFAULT_BUCKETS.to_vec(), |buckets| buckets.to_vec())
}

#[derive(Clone)]
struct NativeHistogramConstructor {
    buckets: Option<Cow<'static, [f64]>>,
}

impl MetricConstructor<Histogram> for NativeHistogramConstructor {
    fn new_metric(&self) -> Histogram {
        Histogram::new_classic_and_native(
            classic_buckets(self.buckets.as_ref()),
            NativeHistogramConfig::new(1.1),
        )
    }
}

#[derive(Clone)]
struct ExemplarHistogramConstructor {
    buckets: Option<Cow<'static, [f64]>>,
}

impl MetricConstructor<HistogramWithExemplars<Vec<(String, String)>>>
    for ExemplarHistogramConstructor
{
    fn new_metric(&self) -> HistogramWithExemplars<Vec<(String, String)>> {
        HistogramWithExemplars::new(classic_buckets(self.buckets.as_ref()).into_iter())
    }
}

fn exemplar_labels(event: &MetricEvent) -> Option<Vec<(String, String)>> {
    event
        .trace_context
        .as_ref()
        .filter(|tc| tc.sampled != Some(false))
        .map(|tc| {
            vec![
                ("trace_id".to_string(), tc.trace_id.to_string()),
                ("span_id".to_string(), tc.span_id.to_string()),
            ]
        })
}

/// How one metric event changes its Prometheus metric.
#[derive(Clone, Copy)]
enum MetricUpdate {
    CounterInc(u64),
    GaugeInc(i64),
    GaugeSet(i64),
    Observe(f64),
}

impl MetricUpdate {
    /// Returns `None` for a negative float counter increment, which the exporter
    /// does not record.
    fn plan(measurement: &Measurement) -> Option<Self> {
        match measurement {
            Measurement::Counter(UnsignedOrFloat::F64(amount)) => {
                if *amount < 0.0 {
                    None
                } else {
                    Some(Self::CounterInc(f64_to_u64_saturating(*amount)))
                }
            }
            Measurement::Counter(UnsignedOrFloat::U64(amount)) => Some(Self::CounterInc(*amount)),
            Measurement::UpDownCounter(SignedOrFloat::F64(delta)) => {
                Some(Self::GaugeInc(f64_to_i64_saturating(*delta)))
            }
            Measurement::UpDownCounter(SignedOrFloat::I64(delta)) => Some(Self::GaugeInc(*delta)),
            Measurement::Gauge(MetricValue::F64(level)) => {
                Some(Self::GaugeSet(f64_to_i64_saturating(*level)))
            }
            Measurement::Gauge(MetricValue::I64(level)) => Some(Self::GaugeSet(*level)),
            Measurement::Gauge(MetricValue::U64(level)) => {
                Some(Self::GaugeSet(i64::try_from(*level).unwrap_or(i64::MAX)))
            }
            Measurement::Histogram {
                sample: UnsignedOrFloat::F64(sample),
                ..
            } => Some(Self::Observe(*sample)),
            Measurement::Histogram {
                sample: UnsignedOrFloat::U64(sample),
                ..
            } => Some(Self::Observe(u64_to_f64(*sample))),
        }
    }
}

/// The label name for an attribute, a baggage key or a metadata key.
///
/// A name has only ASCII letters, digits and `_`, and starts with a letter, because names that
/// start with `_` are reserved (`OpenMetrics`, "Label"). `le` is the label of histogram buckets.
fn label_name(attribute: &str) -> String {
    let name: String = attribute
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() {
                character
            } else {
                '_'
            }
        })
        .collect();
    let starts_with_letter = name.starts_with(|first: char| first.is_ascii_alphabetic());
    if starts_with_letter && name != "le" {
        name
    } else {
        format!("exported_{name}")
    }
}

/// Adds a label unless the set has one with this name, because one duplicate makes a scraper refuse
/// the metrics of the whole endpoint.
fn add_label(labels: &mut Vec<(String, String)>, name: String, value: String) {
    if !labels.iter().any(|(existing, _)| *existing == name) {
        labels.push((name, value));
    }
}

/// Build the label set for one event: its own attributes, promoted W3C
/// Baggage keys (capped by `tracker`), and control plane metadata. Of several
/// labels with one name, the first in this order stays.
fn build_labels(
    event: &MetricEvent,
    promotions: &[BaggageKeyPromotion],
    tracker: &mut DistinctValueTracker,
    control_plane_metadata: Option<&Arc<BTreeMap<String, String>>>,
) -> DynamicLabels {
    let mut labels: Vec<(String, String)> = Vec::with_capacity(event.attributes.len());
    for (attribute, value) in &event.attributes {
        let raw = match value {
            MetricAttributeValue::F64(number) => number.to_string(),
            MetricAttributeValue::I64(number) => number.to_string(),
            MetricAttributeValue::String(text) => text.to_owned(),
            MetricAttributeValue::StaticStr(text) => (*text).to_string(),
            MetricAttributeValue::Bool(flag) => {
                if *flag {
                    "1".to_string()
                } else {
                    "0".to_string()
                }
            }
        };
        let value = baggage::sanitize_attribute_value(&raw);
        add_label(&mut labels, label_name(attribute), value);
    }

    if let Some(baggage_str) = event
        .trace_context
        .as_ref()
        .and_then(|c| c.baggage.as_deref())
    {
        let extracted = baggage::extract_promoted_keys(baggage_str, promotions, SignalSet::METRICS);
        // The client chooses the order of its baggage, so the configuration has to decide which of
        // two keys with one label name counts.
        for promotion in promotions {
            let attribute = promotion.effective_attribute_name();
            let value = extracted
                .iter()
                .find(|attr| attr.attribute_name == attribute)
                .and_then(|attr| {
                    tracker.canonicalize(attribute, &attr.value, promotion.max_distinct)
                });
            if let Some(value) = value {
                add_label(&mut labels, label_name(attribute), value);
            }
        }
    }

    if let Some(metadata) = control_plane_metadata {
        for (key, value) in metadata.iter() {
            let name = label_name(&format!("ferric_control_plane_{key}"));
            add_label(&mut labels, name, value.clone());
        }
    }

    DynamicLabels(labels)
}

/// Create the Prometheus metric for a name seen for the first time.
///
/// `labelled` picks a `Family` over a bare metric. Histograms use the event's
/// classic buckets (or the defaults when it has none), with native buckets
/// added when `native_histograms` is set and exemplars otherwise.
fn new_cached_metric(
    measurement: &Measurement,
    native_histograms: bool,
    labelled: bool,
) -> CachedMetric {
    match (measurement, labelled) {
        (Measurement::Counter(_), false) => {
            CachedMetric::BareCounter(CounterWithExemplar::default())
        }
        (Measurement::Counter(_), true) => CachedMetric::FamilyCounter(Family::default()),
        (Measurement::Gauge(_) | Measurement::UpDownCounter(_), false) => {
            CachedMetric::BareGauge(Gauge::default())
        }
        (Measurement::Gauge(_) | Measurement::UpDownCounter(_), true) => {
            CachedMetric::FamilyGauge(Family::default())
        }
        (Measurement::Histogram { buckets, .. }, labelled) => {
            if native_histograms {
                let constructor = NativeHistogramConstructor {
                    buckets: buckets.clone(),
                };
                if labelled {
                    CachedMetric::FamilyHistogram(Family::new_with_constructor(constructor))
                } else {
                    let metric: Histogram = constructor.new_metric();
                    CachedMetric::BareHistogram(metric)
                }
            } else {
                let constructor = ExemplarHistogramConstructor {
                    buckets: buckets.clone(),
                };
                if labelled {
                    CachedMetric::FamilyHistogramWithExemplars(Family::new_with_constructor(
                        constructor,
                    ))
                } else {
                    let metric: HistogramWithExemplars<Vec<(String, String)>> =
                        constructor.new_metric();
                    CachedMetric::BareHistogramWithExemplars(metric)
                }
            }
        }
    }
}

fn register_cached_metric(
    registry: &mut prometheus_client::registry::Registry,
    event: &MetricEvent,
    metric: &CachedMetric,
) {
    let name = event.name.replace('.', "_");
    let help = format_description(event);
    match metric {
        CachedMetric::BareCounter(m) => registry.register(name, help, m.clone()),
        CachedMetric::BareGauge(m) => registry.register(name, help, m.clone()),
        CachedMetric::BareHistogram(m) => registry.register(name, help, m.clone()),
        CachedMetric::BareHistogramWithExemplars(m) => registry.register(name, help, m.clone()),
        CachedMetric::FamilyCounter(m) => registry.register(name, help, m.clone()),
        CachedMetric::FamilyGauge(m) => registry.register(name, help, m.clone()),
        CachedMetric::FamilyHistogram(m) => registry.register(name, help, m.clone()),
        CachedMetric::FamilyHistogramWithExemplars(m) => registry.register(name, help, m.clone()),
    }
}

/// Apply an update to the cached metric. An update whose kind does not match
/// the metric already registered under that name is dropped.
fn apply_update(
    cached: &CachedMetric,
    labels: &DynamicLabels,
    update: MetricUpdate,
    event: &MetricEvent,
) {
    match (cached, update) {
        (CachedMetric::BareCounter(c), MetricUpdate::CounterInc(amount)) => {
            c.inc_by(amount, exemplar_labels(event), None);
        }
        (CachedMetric::FamilyCounter(f), MetricUpdate::CounterInc(amount)) => {
            f.get_or_create(labels)
                .inc_by(amount, exemplar_labels(event), None);
        }
        (CachedMetric::BareGauge(g), MetricUpdate::GaugeInc(delta)) => {
            g.inc_by(delta);
        }
        (CachedMetric::FamilyGauge(f), MetricUpdate::GaugeInc(delta)) => {
            f.get_or_create(labels).inc_by(delta);
        }
        (CachedMetric::BareGauge(g), MetricUpdate::GaugeSet(level)) => {
            g.set(level);
        }
        (CachedMetric::FamilyGauge(f), MetricUpdate::GaugeSet(level)) => {
            f.get_or_create(labels).set(level);
        }
        (CachedMetric::BareHistogram(h), MetricUpdate::Observe(sample)) => {
            h.observe(sample);
        }
        (CachedMetric::FamilyHistogram(f), MetricUpdate::Observe(sample)) => {
            f.get_or_create(labels).observe(sample);
        }
        (CachedMetric::BareHistogramWithExemplars(h), MetricUpdate::Observe(sample)) => {
            h.observe(sample, exemplar_labels(event), None);
        }
        (CachedMetric::FamilyHistogramWithExemplars(f), MetricUpdate::Observe(sample)) => {
            f.get_or_create(labels)
                .observe(sample, exemplar_labels(event), None);
        }
        (
            CachedMetric::BareCounter(_) | CachedMetric::FamilyCounter(_),
            MetricUpdate::GaugeInc(_) | MetricUpdate::GaugeSet(_) | MetricUpdate::Observe(_),
        )
        | (
            CachedMetric::BareGauge(_) | CachedMetric::FamilyGauge(_),
            MetricUpdate::CounterInc(_) | MetricUpdate::Observe(_),
        )
        | (
            CachedMetric::BareHistogram(_)
            | CachedMetric::FamilyHistogram(_)
            | CachedMetric::BareHistogramWithExemplars(_)
            | CachedMetric::FamilyHistogramWithExemplars(_),
            MetricUpdate::CounterInc(_) | MetricUpdate::GaugeInc(_) | MetricUpdate::GaugeSet(_),
        ) => {}
    }
}

async fn emit_metric(
    registry: &tokio::sync::RwLock<prometheus_client::registry::Registry>,
    event: &MetricEvent,
    cache: &mut MetricCache,
    promotions: &[BaggageKeyPromotion],
    tracker: &mut DistinctValueTracker,
    control_plane_metadata: Option<&Arc<BTreeMap<String, String>>>,
    native_histograms: bool,
) {
    let labels = build_labels(event, promotions, tracker, control_plane_metadata);

    let Some(update) = MetricUpdate::plan(&event.measurement) else {
        return;
    };

    let cached = match cache.entry(event.name) {
        std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
        std::collections::hash_map::Entry::Vacant(e) => {
            let metric =
                new_cached_metric(&event.measurement, native_histograms, !labels.0.is_empty());
            register_cached_metric(&mut *registry.write().await, event, &metric);
            e.insert(metric)
        }
    };
    apply_update(cached, &labels, update, event);
}

fn format_description(event: &MetricEvent) -> String {
    let base = event.description.as_ref().map_or_else(
        || "No description provided".to_string(),
        |d| d.to_string().trim_end_matches('.').to_string(),
    );
    let unit_suffix = event
        .unit
        .as_ref()
        .map_or_else(String::new, |unit| format!(" (unit: {unit})"));
    format!("{base}{unit_suffix}")
}

struct PrometheusObservabilityProvider {
    shared: Arc<SharedEventChannel>,
}

impl Provider<ObservabilityContext> for PrometheusObservabilityProvider {
    fn name(&self) -> &'static str {
        "prometheus"
    }

    fn execute(&self, ctx: &mut ObservabilityContext) -> Result<(), Box<dyn Error>> {
        ctx.sink = Some(Arc::new(PrometheusEventSink {
            inner: self.shared.get_or_init().0.clone(),
            log_config: ctx.log_config.clone(),
            control_plane_metadata: ctx.control_plane_metadata.clone(),
        }));
        Ok(())
    }
}

pub struct PrometheusObservabilityModuleLoader {
    shared: Arc<SharedEventChannel>,
}

impl Default for PrometheusObservabilityModuleLoader {
    fn default() -> Self {
        Self {
            // Allocated lazily once the backend is selected by the
            // configuration, avoiding ~4 MB of idle memory when unused.
            shared: Arc::new(SharedEventChannel::new()),
        }
    }
}

impl ModuleLoader for PrometheusObservabilityModuleLoader {
    fn register_providers(&mut self, registry: RegistryBuilder) -> RegistryBuilder {
        let shared = self.shared.clone();

        registry.with_provider::<ObservabilityContext, _>(move || {
            Arc::new(PrometheusObservabilityProvider {
                shared: shared.clone(),
            })
        })
    }

    fn register_modules(
        &mut self,
        _registry: Arc<Registry>,
        modules: &mut Vec<Arc<dyn Module>>,
        config: Arc<ferric_core::config::ServerConfiguration>,
    ) -> Result<(), Box<dyn Error>> {
        let configs = provider_blocks(&config, "prometheus")
            .iter()
            .map(parse_prometheus_config)
            .collect::<Result<Arc<[_]>, _>>()?;
        if configs.is_empty() {
            return Ok(());
        }

        modules.push(Arc::new(PrometheusObservabilityModule {
            inner: self.shared.get_or_init().1.clone(),
            configs,
            configuration_token: CONFIGURATION_TOKEN.load_full(),
        }));

        Ok(())
    }

    fn register_directives(&mut self, registry: &mut ferric_core::directives::DirectiveRegistry) {
        use ferric_core::directives::{Directive, DirectiveSubblock};
        registry
            .register(
                Directive {
                    name: "endpoint_listen",
                    usage: "endpoint_listen <address>",
                    description: "This directive specifies the listen address for the Prometheus metrics endpoint.",
                    applicable_protocols: None,
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("observability"),
            )
            .register(
                Directive {
                    name: "endpoint_format",
                    usage: "endpoint_format <format>",
                    description: "This directive specifies the format of the Prometheus metrics endpoint.",
                    applicable_protocols: None,
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("observability"),
            )
            .register(
                Directive {
                    name: "endpoint_auth_token",
                    usage: "endpoint_auth_token <token>",
                    description: "This directive sets the authentication token for the Prometheus metrics endpoint.",
                    applicable_protocols: None,
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("observability"),
            )
            .register(
                Directive {
                    name: "endpoint_native_histograms",
                    usage: "endpoint_native_histograms [bool]",
                    description: "This directive enables native histograms on the Prometheus metrics endpoint.",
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
                    description: "This directive configures baggage key promotion for Prometheus. Contains key blocks with attribute and max_distinct.",
                    applicable_protocols: None,
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("observability"),
            );
    }

    fn validate_configuration(
        &self,
        config: &ferric_core::config::ServerConfiguration,
    ) -> Result<
        Vec<ferric_core::config::validator::ConfigurationValidatorDiagnostic>,
        ferric_core::config::validator::ConfigurationValidationError,
    > {
        validator::validate_shared_listeners(config)?;
        Ok(Vec::new())
    }

    fn register_scoped_configuration_validators(
        &mut self,
        registry: &mut HashMap<
            ferric_core::config::validator::ConfigurationValidatorScopedKey,
            Box<dyn ferric_core::config::validator::ConfigurationValidator>,
        >,
    ) {
        registry.insert(
            config_validator_scoped_key!("observability", "prometheus"),
            Box::new(validator::PrometheusObservabilityConfigurationValidator),
        );
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::net::TcpStream;
    use std::time::{Duration, Instant};

    use ferric_core::config::{ServerConfiguration, ServerConfigurationValue};
    use ferric_core::runtime::{Runtime, RuntimeSettings};

    use super::*;

    fn free_address() -> SocketAddr {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap()
    }

    fn endpoint_block(listen: SocketAddr, token: &str) -> ServerConfigurationBlock {
        let directives = [
            ("provider", "prometheus"),
            ("endpoint_listen", &listen.to_string()),
            ("endpoint_auth_token", token),
        ]
        .map(|(name, value)| {
            let entry = ServerConfigurationDirectiveEntry {
                args: vec![ServerConfigurationValue::String(value.to_string(), None)],
                ..ServerConfigurationDirectiveEntry::default()
            };
            (name.to_string(), vec![entry])
        });
        ServerConfigurationBlock {
            directives: Arc::new(directives.into_iter().collect()),
            ..ServerConfigurationBlock::default()
        }
    }

    fn scrape(address: SocketAddr, token: &str) -> std::io::Result<String> {
        let mut stream = TcpStream::connect(address)?;
        write!(
            stream,
            "GET /metrics HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\
             Authorization: Bearer {token}\r\n\r\n"
        )?;
        let mut response = String::new();
        stream.read_to_string(&mut response)?;
        Ok(response)
    }

    // Requirement: only the endpoints of the configuration in use are open, with
    // its tokens, whatever the requests of a replaced configuration report.
    #[test]
    fn an_event_does_not_open_an_endpoint() {
        let [listen, old_listen] = [(); 2].map(|()| free_address());
        let shared = Arc::new(SharedEventChannel::new());
        let report = |listen, token, name| {
            let provider = PrometheusObservabilityProvider {
                shared: Arc::clone(&shared),
            };
            let block = Arc::new(endpoint_block(listen, token));
            let mut context = ObservabilityContext::new(block);
            provider.execute(&mut context).unwrap();
            let metric = event(name, Measurement::Counter(UnsignedOrFloat::U64(1)), vec![]);
            context.sink.unwrap().emit(Event::Metric(metric));
        };
        report(old_listen, "old", "old.address");
        report(listen, "old", "old.token");

        let global_config = ServerConfigurationBlock {
            directives: Arc::new(
                std::iter::once((
                    "observability".to_string(),
                    vec![ServerConfigurationDirectiveEntry {
                        children: Some(endpoint_block(listen, "new")),
                        ..ServerConfigurationDirectiveEntry::default()
                    }],
                ))
                .collect(),
            ),
            ..ServerConfigurationBlock::default()
        };
        let config = Arc::new(ServerConfiguration {
            global_config: Arc::new(global_config),
            ..ServerConfiguration::default()
        });
        let mut loader = PrometheusObservabilityModuleLoader { shared };
        let mut modules = Vec::new();
        loader
            .register_modules(RegistryBuilder::new().build(), &mut modules, config)
            .unwrap();
        let mut runtime = Runtime::new(&RuntimeSettings::default()).unwrap();
        for module in &modules {
            module.start(&mut runtime).unwrap();
        }

        let start = Instant::now();
        // The events are handled in order, so the other one was handled as well.
        while !scrape(listen, "new").is_ok_and(|text| text.contains("old_token_total 1")) {
            assert!(start.elapsed() < Duration::from_secs(5), "no metrics");
            std::thread::sleep(Duration::from_millis(10));
        }
        let refused = scrape(listen, "old").unwrap();
        assert!(refused.starts_with("HTTP/1.1 401 "), "{refused}");
        assert!(TcpStream::connect(old_listen).is_err());
    }

    fn event(
        name: &'static str,
        measurement: Measurement,
        attributes: Vec<(&'static str, MetricAttributeValue)>,
    ) -> MetricEvent {
        MetricEvent {
            name,
            attributes,
            measurement,
            unit: None,
            description: None,
            trace_context: None,
        }
    }

    fn promotion(key: &str, attribute: Option<&str>) -> BaggageKeyPromotion {
        BaggageKeyPromotion {
            baggage_key: key.to_string(),
            attribute_name: attribute.map(str::to_string),
            signals: SignalSet::METRICS,
            max_distinct: None,
        }
    }

    /// The labels of a counter with the attribute `http.method`, for a client that sends `baggage`.
    fn labels(baggage: &str, promotions: &[BaggageKeyPromotion], metadata: &[&str]) -> String {
        let method = ("http.method", MetricAttributeValue::StaticStr("GET"));
        let one = Measurement::Counter(UnsignedOrFloat::U64(1));
        let mut event = event("a", one, vec![method]);
        event.trace_context = Some(ferric_observability::EventTraceContext {
            trace_id: "4bf92f3577b34da6a3ce929d0e0e4736".parse().unwrap(),
            span_id: "00f067aa0ba902b7".parse().unwrap(),
            baggage: Some(baggage.to_string()),
            tracestate: None,
            sampled: None,
        });
        let metadata = metadata
            .iter()
            .map(|key| (key.to_string(), format!("value of {key}")))
            .collect();
        let mut tracker = DistinctValueTracker::new();
        let labels = build_labels(&event, promotions, &mut tracker, Some(&Arc::new(metadata)));
        labels
            .0
            .iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect::<Vec<_>>()
            .join(",")
    }

    // Requirement: OpenMetrics, "Label": a name has only letters, digits and `_`, and does not
    // start with a digit or, as such names are reserved, with `_`. Buckets have the label `le`.
    #[test]
    fn a_configured_name_becomes_a_valid_label() {
        for (key, name) in [
            ("tenant.id", "tenant_id"),
            ("user-tier", "user_tier"),
            ("a/b:c", "a_b_c"),
            ("caf\u{e9}", "caf_"),
            ("2fa", "exported_2fa"),
            ("__name__", "exported___name__"),
            ("le", "exported_le"),
            ("level", "level"),
        ] {
            let labels = labels("k=1", &[promotion("k", Some(key))], &[]);
            assert_eq!(labels, format!("http_method=GET,{name}=1"), "{key}");
        }
        assert_eq!(
            labels("", &[], &["data-center"]),
            "http_method=GET,ferric_control_plane_data_center=value of data-center"
        );
    }

    // Requirement: OpenMetrics, "Label": a name is unique within a set of labels. Neither the
    // client nor the order of its baggage decides which value counts.
    #[test]
    fn one_label_stays_of_several_with_the_same_name() {
        let promotions = [
            promotion("user-tier", None),
            promotion("user.tier", None),
            promotion("http-method", None),
        ];
        for baggage in [
            "user-tier=a,user.tier=b,http-method=c",
            "http-method=c,user.tier=b,user-tier=a,user-tier=d",
        ] {
            assert_eq!(
                labels(baggage, &promotions, &["a-b", "a.b"]),
                "http_method=GET,user_tier=a,ferric_control_plane_a_b=value of a-b"
            );
        }
    }

    /// Feed events through `emit_metric` and return the text exposition.
    async fn render(events: &[MetricEvent]) -> String {
        render_with_native_histograms(events, false).await
    }

    async fn render_with_native_histograms(
        events: &[MetricEvent],
        native_histograms: bool,
    ) -> String {
        let registry = tokio::sync::RwLock::new(prometheus_client::registry::Registry::default());
        let mut cache = MetricCache::new();
        let mut tracker = DistinctValueTracker::new();
        for event in events {
            emit_metric(
                &registry,
                event,
                &mut cache,
                &[],
                &mut tracker,
                None,
                native_histograms,
            )
            .await;
        }
        let mut text = String::new();
        prometheus_client::encoding::text::encode(&mut text, &*registry.read().await).unwrap();
        text
    }

    #[tokio::test]
    async fn counter_adds_integer_and_float_increments() {
        let text = render(&[
            event(
                "req.count",
                Measurement::Counter(UnsignedOrFloat::U64(2)),
                vec![],
            ),
            event(
                "req.count",
                Measurement::Counter(UnsignedOrFloat::F64(3.7)),
                vec![],
            ),
        ])
        .await;
        // A float increment is truncated toward zero, so 3.7 adds 3.
        assert!(text.contains("req_count_total 5"), "{text}");
    }

    #[tokio::test]
    async fn negative_float_counter_is_not_registered() {
        let text = render(&[event(
            "neg.count",
            Measurement::Counter(UnsignedOrFloat::F64(-1.0)),
            vec![],
        )])
        .await;
        assert!(!text.contains("neg_count"), "{text}");
    }

    #[tokio::test]
    async fn gauge_set_saturates_large_unsigned_values() {
        let text = render(&[event(
            "big.gauge",
            Measurement::Gauge(MetricValue::U64(u64::MAX)),
            vec![],
        )])
        .await;
        assert!(text.contains(&format!("big_gauge {}", i64::MAX)), "{text}");
    }

    #[tokio::test]
    async fn up_down_counter_accumulates_signed_deltas_per_label() {
        let label = || vec![("cpu.mode", MetricAttributeValue::StaticStr("user"))];
        let text = render(&[
            event(
                "mem.use",
                Measurement::UpDownCounter(SignedOrFloat::I64(10)),
                label(),
            ),
            event(
                "mem.use",
                Measurement::UpDownCounter(SignedOrFloat::F64(-4.0)),
                label(),
            ),
        ])
        .await;
        assert!(text.contains("mem_use{cpu_mode=\"user\"} 6"), "{text}");
    }

    #[tokio::test]
    async fn classic_histogram_uses_the_event_buckets() {
        for labels in [
            vec![],
            vec![("route", MetricAttributeValue::StaticStr("a"))],
        ] {
            let text = render(&[event(
                "custom.lat",
                Measurement::Histogram {
                    buckets: Some(Cow::Borrowed(&[0.5, 7.0])),
                    sample: UnsignedOrFloat::F64(3.0),
                },
                labels,
            )])
            .await;
            assert!(text.contains("le=\"7.0\""), "{text}");
            assert!(!text.contains("le=\"0.005\""), "{text}");
        }
    }

    #[tokio::test]
    async fn native_histogram_keeps_the_event_classic_buckets() {
        // Requirement: with native histograms on, a histogram still exports
        // the event's classic buckets, labelled or not.
        for labels in [
            vec![],
            vec![("route", MetricAttributeValue::StaticStr("a"))],
        ] {
            let text = render_with_native_histograms(
                &[event(
                    "custom.lat",
                    Measurement::Histogram {
                        buckets: Some(Cow::Borrowed(&[0.5, 7.0])),
                        sample: UnsignedOrFloat::F64(3.0),
                    },
                    labels,
                )],
                true,
            )
            .await;
            assert!(text.contains("le=\"7.0\""), "{text}");
            assert!(!text.contains("le=\"0.005\""), "{text}");
            assert!(text.contains("custom_lat_count"), "{text}");
        }
    }

    #[tokio::test]
    async fn histogram_records_and_mismatched_kind_is_dropped() {
        let text = render(&[
            event(
                "lat",
                Measurement::Histogram {
                    buckets: None,
                    sample: UnsignedOrFloat::U64(1),
                },
                vec![],
            ),
            // Same name, different kind: dropped, the histogram stays.
            event("lat", Measurement::Gauge(MetricValue::I64(7)), vec![]),
        ])
        .await;
        assert!(text.contains("lat_count 1"), "{text}");
        assert!(text.contains("lat_sum 1.0"), "{text}");
        assert!(!text.contains("lat 7"), "{text}");
    }
}
