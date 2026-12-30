#![forbid(unsafe_code)]

mod config;
mod endpoint;
mod levels;
mod mutex;
mod validator;

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::error::Error;
use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use ferric_core::cast::{i64_to_f64, u64_to_f64};
use ferric_core::config::validator::ConfigurationValidationError;
use ferric_core::listeners::{ListenAddress, bind_early};
use ferric_core::loader::ModuleLoader;
use ferric_core::providers::Provider;
use ferric_core::registry::{Registry, RegistryBuilder};
use ferric_core::shutdown::CONFIGURATION_TOKEN;
use ferric_core::{Module, config_validator_scoped_key};
use ferric_observability::baggage::{self, BaggageKeyPromotion, DistinctValueTracker, SignalSet};
use ferric_observability::module::{
    ConfiguredEvent, EventSender, SharedEventChannel, provider_blocks,
};
use ferric_observability::{
    Event, EventSink, LevelStore, LevelStores, Measurement, MetricAttributeValue, MetricEvent,
    MetricValue, ObservabilityContext, UnsignedOrFloat,
};
use prometheus_client::encoding::{
    EncodeLabelKey, EncodeLabelSet, EncodeLabelValue, EncodeMetric, MetricEncoder,
};
use prometheus_client::metrics::counter::Atomic;
use prometheus_client::metrics::exemplar::{CounterWithExemplar, HistogramWithExemplars};
use prometheus_client::metrics::family::{Family, MetricConstructor};
use prometheus_client::metrics::gauge::Gauge;
use prometheus_client::metrics::histogram::{Histogram, NativeHistogramConfig};
use prometheus_client::metrics::{MetricType, TypedMetric};
use prometheus_client::registry::Unit;
use tokio_util::sync::CancellationToken;

use crate::config::{PrometheusBackendConfig, listen_address, parse_baggage_promotions};
use crate::endpoint::{EndpointState, ScrapeMetrics, endpoint_listener_fn};
use crate::levels::LevelCollector;
use crate::mutex::ListenerMutexGuard;

const DEFAULT_BUCKETS: [f64; 11] = [
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
];

/// The labels of a time series, sorted so that their order in an event does not
/// make another series.
#[derive(Clone, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
struct DynamicLabels(Vec<(String, String)>);

impl From<Vec<(String, String)>> for DynamicLabels {
    fn from(mut labels: Vec<(String, String)>) -> Self {
        labels.sort_unstable();
        Self(labels)
    }
}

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

struct PrometheusEventSink {
    events: EventSender,
}

impl EventSink for PrometheusEventSink {
    #[inline]
    fn emit(&self, event: Event) {
        if matches!(event, Event::Metric(_)) {
            self.events.send(Arc::new(event));
        }
    }

    #[inline]
    fn emit_arc(&self, event: std::sync::Arc<Event>) {
        if matches!(&*event, Event::Metric(_)) {
            self.events.send(event);
        }
    }

    #[inline]
    fn levels(&self) -> Option<&Arc<LevelStore>> {
        Some(self.events.levels())
    }
}

struct PrometheusObservabilityModule {
    inner: async_channel::Receiver<ConfiguredEvent>,
    /// The endpoints of this configuration.
    configs: Arc<[PrometheusBackendConfig]>,
    stores: EndpointStores,
    levels: LevelStores,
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
        let stores = Arc::clone(&self.stores);
        let levels = self.levels.clone();

        runtime.spawn_secondary_task(async move {
            // The task of the previous configuration has the metrics until it ends.
            let stores = configuration_token.run_until_cancelled(stores.lock()).await;
            // Tasks can start in another order than their configurations. One
            // that was replaced or refused must not touch the metrics.
            let Some(mut stores) = stores.filter(|_| !configuration_token.is_cancelled()) else {
                return;
            };
            stores.retain(|listen, _| configs.iter().any(|config| config.listen == *listen));
            let listener_mutex = ListenerMutexGuard::acquire().await;
            let mut listening = HashSet::new();
            for config in &*configs {
                if !listening.insert(config.listen) {
                    continue;
                }
                let native_histograms = config.format.has_native_histograms();
                let store = match stores.entry(config.listen) {
                    std::collections::hash_map::Entry::Occupied(entry) => {
                        let store = entry.into_mut();
                        store.set_native_histograms(native_histograms);
                        store
                    }
                    std::collections::hash_map::Entry::Vacant(entry) => {
                        let levels = LevelCollector {
                            stores: levels.clone(),
                            listen: config.listen,
                        };
                        entry.insert(EndpointMetrics::new(native_histograms, levels))
                    }
                };
                open_endpoint(config, configuration_token.clone(), store, &listener_mutex);
            }
            drop(listener_mutex);

            while let Some(msg) = tokio::select! {
                // The events that are left are for the next configuration.
                biased;
                () = configuration_token.cancelled() => None,
                result = rx.recv() => result.ok(),
            } {
                ferric_core::admin::ADMIN_METRICS
                    .observability_event_queue_len
                    .fetch_sub(1, Ordering::Relaxed);

                // A request that a replaced configuration still serves reports to
                // the endpoint of that one, which must not open again.
                // Validation refuses an invalid address, so no event has one.
                let store = listen_address(&msg.log_config)
                    .ok()
                    .and_then(|listen| stores.get_mut(&listen));
                let Some(store) = store else {
                    continue;
                };

                if let Event::Metric(metric_event) = &*msg.event {
                    emit_metric(
                        store,
                        metric_event,
                        &parse_baggage_promotions(&msg.log_config),
                        msg.control_plane_metadata.as_ref(),
                    )
                    .await;
                }
            }
            drop(stores);
        });

        Ok(())
    }
}

/// The metrics of the endpoints by address. They outlive a configuration, so that
/// a reload does not reset the counters.
type EndpointStores = Arc<tokio::sync::Mutex<HashMap<SocketAddr, EndpointMetrics>>>;

/// The metrics of one endpoint.
struct EndpointMetrics {
    registry: Arc<tokio::sync::RwLock<prometheus_client::registry::Registry>>,
    scrapes: ScrapeMetrics,
    metrics: HashMap<&'static str, RegisteredMetric>,
    baggage_tracker: DistinctValueTracker,
    native_histograms: bool,
    levels: Arc<LevelCollector>,
}

impl EndpointMetrics {
    fn new(native_histograms: bool, levels: LevelCollector) -> Self {
        let levels = Arc::new(levels);
        let scrapes = ScrapeMetrics::default();
        let mut registry = prometheus_client::registry::Registry::default();
        scrapes.register(&mut registry);
        registry.register_collector(Box::new(Arc::clone(&levels)));
        Self {
            registry: Arc::new(tokio::sync::RwLock::new(registry)),
            scrapes,
            metrics: HashMap::new(),
            baggage_tracker: DistinctValueTracker::new(),
            native_histograms,
            levels,
        }
    }

    /// Changes the kind of the histograms. They start again without samples,
    /// since the buckets of one kind do not give those of the other.
    fn set_native_histograms(&mut self, native_histograms: bool) {
        if self.native_histograms == native_histograms {
            return;
        }
        self.native_histograms = native_histograms;
        self.metrics
            .retain(|_, registered| match registered.metric {
                CachedMetric::Counter(_) | CachedMetric::Gauge(_) => true,
                CachedMetric::NativeHistogram(_) | CachedMetric::Histogram(_) => false,
            });
        // A registry cannot remove a metric.
        let mut registry = prometheus_client::registry::Registry::default();
        self.scrapes.register(&mut registry);
        registry.register_collector(Box::new(Arc::clone(&self.levels)));
        for registered in self.metrics.values() {
            registered.register(&mut registry);
        }
        self.registry = Arc::new(tokio::sync::RwLock::new(registry));
    }
}

/// A metric with what the registry needs to know about it.
struct RegisteredMetric {
    name: String,
    unit: Option<Unit>,
    help: String,
    metric: CachedMetric,
}

impl RegisteredMetric {
    fn new(event: &MetricEvent, native_histograms: bool) -> Self {
        let suffixes = match event.measurement {
            Measurement::Counter(_) => Suffixes::Counter,
            Measurement::Gauge(_) => Suffixes::Gauge,
            Measurement::Histogram { .. } => Suffixes::Unit,
        };
        let (name, unit) = name_and_unit(event.name, event.unit, suffixes);
        Self {
            name,
            unit,
            help: help_text(event.description, event.unit),
            metric: new_cached_metric(&event.measurement, native_histograms),
        }
    }

    fn register(&self, registry: &mut prometheus_client::registry::Registry) {
        match &self.metric {
            CachedMetric::Counter(family) => self.register_family(registry, family.clone()),
            CachedMetric::Gauge(family) => self.register_family(registry, family.clone()),
            CachedMetric::NativeHistogram(family) => self.register_family(registry, family.clone()),
            CachedMetric::Histogram(family) => self.register_family(registry, family.clone()),
        }
    }

    fn register_family(
        &self,
        registry: &mut prometheus_client::registry::Registry,
        family: impl prometheus_client::registry::Metric,
    ) {
        let (name, help) = (self.name.as_str(), self.help.as_str());
        match &self.unit {
            Some(unit) => registry.register_with_unit(name, help, unit.clone(), family),
            None => registry.register(name, help, family),
        }
    }
}

type LabelPairs = Vec<(String, String)>;

/// A counter of fractions with an exemplar. `prometheus_client` has a family
/// only of its integer counterpart.
#[derive(Clone, Debug, Default)]
struct ExemplarCounter(CounterWithExemplar<LabelPairs, f64, AtomicU64>);

impl TypedMetric for ExemplarCounter {
    const TYPE: MetricType = MetricType::Counter;
}

impl EncodeMetric for ExemplarCounter {
    fn encode(&self, encoder: MetricEncoder<'_>) -> Result<(), fmt::Error> {
        self.0.encode(encoder)
    }

    fn metric_type(&self) -> MetricType {
        Self::TYPE
    }
}

/// The time series of one metric. Which labels an event has can depend on the
/// request, so a metric without labels is a family as well.
enum CachedMetric {
    Counter(Family<DynamicLabels, ExemplarCounter>),
    Gauge(Family<DynamicLabels, Gauge<f64, AtomicU64>>),
    NativeHistogram(Family<DynamicLabels, Histogram, NativeHistogramConstructor>),
    Histogram(
        Family<DynamicLabels, HistogramWithExemplars<LabelPairs>, ExemplarHistogramConstructor>,
    ),
}

fn open_endpoint(
    config: &PrometheusBackendConfig,
    configuration_token: Arc<CancellationToken>,
    store: &EndpointMetrics,
    listener_mutex: &ListenerMutexGuard,
) {
    let endpoint_state = EndpointState {
        registry: Arc::clone(&store.registry),
        format: config.format,
        scrapes: store.scrapes.clone(),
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

impl MetricConstructor<HistogramWithExemplars<LabelPairs>> for ExemplarHistogramConstructor {
    fn new_metric(&self) -> HistogramWithExemplars<LabelPairs> {
        HistogramWithExemplars::new(classic_buckets(self.buckets.as_ref()).into_iter())
    }
}

fn exemplar_labels(event: &MetricEvent) -> Option<LabelPairs> {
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
    CounterInc(f64),
    GaugeSet(f64),
    Observe(f64),
}

impl MetricUpdate {
    /// Returns `None` for an amount that would spoil a sum for good: one that is
    /// not finite, or a negative increment of a counter.
    fn plan(measurement: &Measurement) -> Option<Self> {
        let unsigned = |amount: &UnsignedOrFloat| match amount {
            UnsignedOrFloat::F64(amount) => *amount,
            UnsignedOrFloat::U64(amount) => u64_to_f64(*amount),
        };
        match measurement {
            Measurement::Counter(amount) => {
                let amount = unsigned(amount);
                (amount.is_finite() && amount >= 0.0).then_some(Self::CounterInc(amount))
            }
            Measurement::Gauge(level) => Some(Self::GaugeSet(match level {
                MetricValue::F64(level) => *level,
                MetricValue::I64(level) => i64_to_f64(*level),
                MetricValue::U64(level) => u64_to_f64(*level),
            })),
            Measurement::Histogram { sample, .. } => {
                let sample = unsigned(sample);
                sample.is_finite().then_some(Self::Observe(sample))
            }
        }
    }
}

/// The suffixes that the kind of a metric gives its name.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Suffixes {
    /// `_total`, and the unit.
    Counter,
    /// The unit, or `_ratio` for `1`.
    Gauge,
    /// The unit.
    Unit,
}

/// The name and the unit of a metric for Prometheus. The registry appends the
/// unit to the name, and `_total` to the name of a counter.
///
/// This follows the specification "Prometheus and `OpenMetrics` Compatibility" of
/// `OpenTelemetry`: a unit becomes a suffix in words, unless the name has it. An
/// annotation in braces, such as `{request}`, is no unit, and `1` is a ratio only
/// for a gauge.
fn name_and_unit(name: &str, unit: Option<&str>, suffixes: Suffixes) -> (String, Option<Unit>) {
    let mut name = name.replace('.', "_");
    if suffixes == Suffixes::Counter
        && let Some(stem) = name.strip_suffix("_total")
    {
        name.truncate(stem.len());
    }
    let unit = match unit {
        Some("s") => Unit::Seconds,
        Some("By") => Unit::Bytes,
        Some("1") if suffixes == Suffixes::Gauge => Unit::Other("ratio".to_string()),
        Some(_) | None => return (name, None),
    };
    let stem = name.strip_suffix(unit.as_str());
    if let Some(stem) = stem.and_then(|stem| stem.strip_suffix('_')) {
        name.truncate(stem.len());
    }
    (name, Some(unit))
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

fn attribute_labels(attributes: &[(&'static str, MetricAttributeValue)]) -> LabelPairs {
    let mut labels: LabelPairs = Vec::with_capacity(attributes.len());
    for (attribute, value) in attributes {
        let raw = match value {
            MetricAttributeValue::F64(number) => number.to_string(),
            MetricAttributeValue::I64(number) => number.to_string(),
            MetricAttributeValue::String(text) => text.to_owned(),
            MetricAttributeValue::StaticStr(text) => (*text).to_string(),
            MetricAttributeValue::Bool(flag) => u8::from(*flag).to_string(),
        };
        let value = baggage::sanitize_attribute_value(&raw);
        add_label(&mut labels, label_name(attribute), value);
    }
    labels
}

fn add_metadata(labels: &mut LabelPairs, metadata: Option<&Arc<BTreeMap<String, String>>>) {
    for (key, value) in metadata.into_iter().flat_map(|metadata| metadata.iter()) {
        let name = label_name(&format!("ferric_control_plane_{key}"));
        add_label(labels, name, value.clone());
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
) -> LabelPairs {
    let mut labels = attribute_labels(&event.attributes);

    if let Some(baggage_str) = event
        .trace_context
        .as_ref()
        .and_then(|c| c.baggage.as_deref())
    {
        let extracted = baggage::extract_promoted_keys(baggage_str, promotions, SignalSet::METRICS);
        for attribute in extracted {
            let name = &attribute.attribute_name;
            let value = tracker.canonicalize(name, &attribute.value, attribute.max_distinct);
            if let Some(value) = value {
                add_label(&mut labels, label_name(name), value);
            }
        }
    }

    add_metadata(&mut labels, control_plane_metadata);
    labels
}

/// Create the Prometheus metric for a name seen for the first time.
///
/// Histograms use the event's classic buckets (or the defaults when it has
/// none), with native buckets added when `native_histograms` is set and exemplars
/// otherwise.
fn new_cached_metric(measurement: &Measurement, native_histograms: bool) -> CachedMetric {
    match measurement {
        Measurement::Counter(_) => CachedMetric::Counter(Family::default()),
        Measurement::Gauge(_) => CachedMetric::Gauge(Family::default()),
        Measurement::Histogram { buckets, .. } => {
            let buckets = buckets.clone();
            if native_histograms {
                let constructor = NativeHistogramConstructor { buckets };
                CachedMetric::NativeHistogram(Family::new_with_constructor(constructor))
            } else {
                let constructor = ExemplarHistogramConstructor { buckets };
                CachedMetric::Histogram(Family::new_with_constructor(constructor))
            }
        }
    }
}

/// Apply an update to the time series with these labels. An update whose kind
/// does not match the metric already registered under that name is dropped, and
/// its labels are not built, since they would count for `max_distinct`.
fn apply_update(
    cached: &CachedMetric,
    labels: impl FnOnce() -> LabelPairs,
    update: MetricUpdate,
    event: &MetricEvent,
) {
    let labels = || DynamicLabels::from(labels());
    match (cached, update) {
        (CachedMetric::Counter(family), MetricUpdate::CounterInc(amount)) => {
            if let Some(exemplar) = exemplar_labels(event) {
                let counter = family.get_or_create(&labels());
                counter.0.inc_by(amount, Some(exemplar), None);
            } else {
                // `CounterWithExemplar::inc_by` removes the exemplar without a new one.
                family.get_or_create(&labels()).0.inner().inc_by(amount);
            }
        }
        (CachedMetric::Gauge(family), MetricUpdate::GaugeSet(level)) => {
            family.get_or_create(&labels()).set(level);
        }
        (CachedMetric::NativeHistogram(family), MetricUpdate::Observe(sample)) => {
            family.get_or_create(&labels()).observe(sample);
        }
        (CachedMetric::Histogram(family), MetricUpdate::Observe(sample)) => {
            let histogram = family.get_or_create(&labels());
            histogram.observe(sample, exemplar_labels(event), None);
        }
        (CachedMetric::Counter(_), MetricUpdate::GaugeSet(_) | MetricUpdate::Observe(_))
        | (CachedMetric::Gauge(_), MetricUpdate::CounterInc(_) | MetricUpdate::Observe(_))
        | (
            CachedMetric::NativeHistogram(_) | CachedMetric::Histogram(_),
            MetricUpdate::CounterInc(_) | MetricUpdate::GaugeSet(_),
        ) => {}
    }
}

async fn emit_metric(
    store: &mut EndpointMetrics,
    event: &MetricEvent,
    promotions: &[BaggageKeyPromotion],
    control_plane_metadata: Option<&Arc<BTreeMap<String, String>>>,
) {
    let Some(update) = MetricUpdate::plan(&event.measurement) else {
        return;
    };

    let registered = match store.metrics.entry(event.name) {
        std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
        std::collections::hash_map::Entry::Vacant(entry) => {
            let registered = RegisteredMetric::new(event, store.native_histograms);
            registered.register(&mut *store.registry.write().await);
            entry.insert(registered)
        }
    };
    let tracker = &mut store.baggage_tracker;
    let labels = || build_labels(event, promotions, tracker, control_plane_metadata);
    apply_update(&registered.metric, labels, update, event);
}

fn help_text(description: Option<&str>, unit: Option<&str>) -> String {
    let base = description.map_or("No description provided", |text| text.trim_end_matches('.'));
    let unit = unit.map_or_else(String::new, |unit| format!(" (unit: {unit})"));
    format!("{base}{unit}")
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
            events: self.shared.sender(ctx, "prometheus"),
        }));
        Ok(())
    }
}

pub struct PrometheusObservabilityModuleLoader {
    shared: Arc<SharedEventChannel>,
    stores: EndpointStores,
    /// Whether a configuration had an endpoint. The module of the next one then
    /// removes the metrics of the endpoints that it does not have.
    was_used: bool,
}

impl Default for PrometheusObservabilityModuleLoader {
    fn default() -> Self {
        Self {
            // Allocated lazily once the backend is selected by the
            // configuration, avoiding ~4 MB of idle memory when unused.
            shared: Arc::new(SharedEventChannel::new()),
            stores: EndpointStores::default(),
            was_used: false,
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

    fn listen_addresses(
        &self,
        config: &ferric_core::config::ServerConfiguration,
    ) -> Result<Vec<ListenAddress>, ConfigurationValidationError> {
        provider_blocks(config, "prometheus")
            .iter()
            .map(|block| {
                let address = listen_address(block).map_err(|error| {
                    ConfigurationValidationError::from(error.to_string())
                        .with_span(error.span(block))
                })?;
                Ok(ListenAddress {
                    address,
                    user: "the Prometheus endpoint",
                })
            })
            .collect()
    }

    fn prepare_configuration(
        &mut self,
        config: &ferric_core::config::ServerConfiguration,
    ) -> Result<(), Box<dyn Error>> {
        for block in &provider_blocks(config, "prometheus") {
            let listen = listen_address(block)?;
            bind_early(listen).map_err(|error| {
                format!("The Prometheus endpoint cannot listen on {listen}: {error}")
            })?;
        }
        Ok(())
    }

    fn register_modules(
        &mut self,
        _registry: Arc<Registry>,
        modules: &mut Vec<Arc<dyn Module>>,
        config: Arc<ferric_core::config::ServerConfiguration>,
    ) -> Result<(), Box<dyn Error>> {
        let configs = provider_blocks(&config, "prometheus")
            .iter()
            .map(PrometheusBackendConfig::parse)
            .collect::<Result<Arc<[_]>, _>>()?;
        if configs.is_empty() && !self.was_used {
            return Ok(());
        }
        self.was_used = true;

        modules.push(Arc::new(PrometheusObservabilityModule {
            inner: self.shared.receiver(),
            configs,
            stores: Arc::clone(&self.stores),
            levels: self.shared.levels().clone(),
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

    use ferric_core::config::{
        ServerConfiguration, ServerConfigurationBlock, ServerConfigurationDirectiveEntry,
        ServerConfigurationValue,
    };
    use ferric_core::runtime::{Runtime, RuntimeSettings};
    use ferric_observability::{CompositeEventSink, LevelEnd, LevelMetric};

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

    /// A configuration with these `observability` blocks.
    fn configuration(blocks: Vec<ServerConfigurationBlock>) -> Arc<ServerConfiguration> {
        let entries = blocks
            .into_iter()
            .map(|block| ServerConfigurationDirectiveEntry {
                children: Some(block),
                ..ServerConfigurationDirectiveEntry::default()
            })
            .collect();
        let directives = std::iter::once(("observability".to_string(), entries)).collect();
        Arc::new(ServerConfiguration {
            global_config: Arc::new(ServerConfigurationBlock {
                directives: Arc::new(directives),
                ..ServerConfigurationBlock::default()
            }),
            ..ServerConfiguration::default()
        })
    }

    /// Runs the endpoints of a configuration until the token is cancelled.
    fn start(
        loader: &PrometheusObservabilityModuleLoader,
        runtime: &mut Runtime,
        blocks: Vec<ServerConfigurationBlock>,
    ) -> Arc<CancellationToken> {
        let configuration_token = Arc::new(CancellationToken::new());
        start_with(loader, runtime, blocks, &configuration_token);
        configuration_token
    }

    fn start_with(
        loader: &PrometheusObservabilityModuleLoader,
        runtime: &mut Runtime,
        blocks: Vec<ServerConfigurationBlock>,
        configuration_token: &Arc<CancellationToken>,
    ) {
        let config = configuration(blocks);
        let configs = provider_blocks(&config, "prometheus")
            .iter()
            .map(|block| PrometheusBackendConfig::parse(block).unwrap())
            .collect();
        let module = PrometheusObservabilityModule {
            inner: loader.shared.receiver(),
            configs,
            stores: Arc::clone(&loader.stores),
            levels: loader.shared.levels().clone(),
            configuration_token: Arc::clone(configuration_token),
        };
        module.start(runtime).unwrap();
    }

    fn wait_until(what: &str, condition: impl Fn() -> bool) {
        let start = Instant::now();
        while !condition() {
            assert!(start.elapsed() < Duration::from_secs(5), "{what}");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// Reports one to the counter `count` of an endpoint.
    fn count(loader: &PrometheusObservabilityModuleLoader, listen: SocketAddr, token: &str) {
        let one = Measurement::Counter(UnsignedOrFloat::U64(1));
        sink(loader, listen, token).emit(Event::Metric(event("count", one, vec![])));
    }

    fn sink(
        loader: &PrometheusObservabilityModuleLoader,
        listen: SocketAddr,
        token: &str,
    ) -> CompositeEventSink {
        let provider = PrometheusObservabilityProvider {
            shared: Arc::clone(&loader.shared),
        };
        let mut context = ObservabilityContext::new(Arc::new(endpoint_block(listen, token)));
        provider.execute(&mut context).unwrap();
        CompositeEventSink::new(vec![context.sink.unwrap()])
    }

    fn wait_for(address: SocketAddr, token: &str, sample: &str) {
        let start = Instant::now();
        loop {
            let text = scrape(address, token).unwrap_or_default();
            if text.lines().any(|line| line == sample) {
                return;
            }
            assert!(start.elapsed() < Duration::from_secs(5), "{sample}: {text}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    // Requirement: the counters of an address go on after a reload, and an address that a
    // configuration does not have loses its metrics. A level is the same in every endpoint that has
    // it, whether a reload keeps or adds the endpoint, and goes with its last holder.
    #[test]
    fn metrics_are_right_after_a_reload() {
        static ACTIVE: LevelMetric = LevelMetric {
            name: "active.memory",
            unit: "By",
            description: "In use.",
        };
        let [listen, added] = [(); 2].map(|()| free_address());
        let loader = PrometheusObservabilityModuleLoader::default();
        let mut runtime = Runtime::new(&RuntimeSettings::default()).unwrap();
        let hold = |listen, token, amount| {
            sink(&loader, listen, token).hold_level(&ACTIVE, vec![], amount, LevelEnd::Zero)
        };

        let first = start(&loader, &mut runtime, vec![endpoint_block(listen, "a")]);
        count(&loader, listen, "a");
        let old_request = hold(listen, "a", 3);
        wait_for(listen, "a", "active_memory_bytes 3");
        wait_for(listen, "a", "count_total 1.0");

        first.cancel();
        let blocks = [listen, added].map(|listen| endpoint_block(listen, "b"));
        let second = start(&loader, &mut runtime, blocks.into());
        count(&loader, listen, "a");
        wait_for(listen, "b", "count_total 2.0");
        let requests = [listen, added].map(|listen| hold(listen, "b", 2));
        wait_for(listen, "b", "active_memory_bytes 5");
        wait_for(added, "b", "active_memory_bytes 2");
        drop(old_request);
        wait_for(listen, "b", "active_memory_bytes 2");
        drop(requests);
        assert!(!scrape(listen, "b").unwrap().contains("active_memory"));

        second.cancel();
        let third = start(&loader, &mut runtime, vec![]);
        // The second configuration reads no more events, so the third one has begun.
        count(&loader, listen, "b");
        let events = loader.shared.receiver();
        wait_until("the third configuration did not start", || {
            events.is_empty()
        });
        third.cancel();
        let _fourth = start(&loader, &mut runtime, vec![endpoint_block(listen, "c")]);
        count(&loader, listen, "c");
        wait_for(listen, "c", "count_total 1.0");
    }

    // Requirement: a configuration that was replaced or refused before its task
    // ran does not touch the metrics.
    #[test]
    fn a_late_task_of_a_replaced_configuration_changes_nothing() {
        let listen = free_address();
        let loader = PrometheusObservabilityModuleLoader::default();
        let mut runtime = Runtime::new(&RuntimeSettings::default()).unwrap();
        let first = start(&loader, &mut runtime, vec![endpoint_block(listen, "a")]);
        count(&loader, listen, "a");
        wait_for(listen, "a", "count_total 1.0");
        first.cancel();

        let late = Arc::new(CancellationToken::new());
        late.cancel();
        start_with(&loader, &mut runtime, vec![], &late);
        wait_until("the tasks did not end", || {
            Arc::strong_count(&loader.stores) == 1
        });

        let _third = start(&loader, &mut runtime, vec![endpoint_block(listen, "a")]);
        count(&loader, listen, "a");
        wait_for(listen, "a", "count_total 2.0");
    }

    // Requirement: another kind of histograms does not change what counters and gauges say.
    #[tokio::test]
    async fn only_histograms_start_again_with_another_kind() {
        let one = UnsignedOrFloat::U64(1);
        let events = [
            event("count", Measurement::Counter(one), vec![]),
            event("level", Measurement::Gauge(MetricValue::I64(2)), vec![]),
            event(
                "duration",
                Measurement::Histogram {
                    buckets: None,
                    sample: one,
                },
                vec![],
            ),
        ];
        let mut store = new_metrics(false);
        for event in &events {
            emit_metric(&mut store, event, &[], None).await;
        }
        store.set_native_histograms(true);
        let text = encode(&store).await;
        assert!(text.contains("count_total 1.0"), "{text}");
        assert!(text.contains("level 2.0"), "{text}");
        assert!(!text.contains("duration_count"), "{text}");

        for event in &events {
            emit_metric(&mut store, event, &[], None).await;
        }
        let text = encode(&store).await;
        assert!(text.contains("count_total 2.0"), "{text}");
        assert!(text.contains("duration_count 1"), "{text}");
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

        let config = configuration(vec![endpoint_block(listen, "new")]);
        let mut loader = PrometheusObservabilityModuleLoader {
            shared,
            ..PrometheusObservabilityModuleLoader::default()
        };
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
        while !scrape(listen, "new").is_ok_and(|text| text.contains("old_token_total 1.0")) {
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
        render_as(events, false).await
    }

    async fn render_as(events: &[MetricEvent], native_histograms: bool) -> String {
        let mut store = new_metrics(native_histograms);
        for event in events {
            emit_metric(&mut store, event, &[], None).await;
        }
        encode(&store).await
    }

    fn new_metrics(native_histograms: bool) -> EndpointMetrics {
        let levels = LevelCollector {
            stores: LevelStores::default(),
            listen: ([127, 0, 0, 1], 1).into(),
        };
        EndpointMetrics::new(native_histograms, levels)
    }

    async fn encode(store: &EndpointMetrics) -> String {
        let mut text = String::new();
        prometheus_client::encoding::text::encode(&mut text, &*store.registry.read().await)
            .unwrap();
        text
    }

    // Requirement: an event without a sampled trace counts, but leaves the
    // exemplar that points to the last trace.
    #[tokio::test]
    async fn a_counter_keeps_its_exemplar() {
        let one = || {
            event(
                "n",
                Measurement::Counter(UnsignedOrFloat::U64(1)),
                Vec::new(),
            )
        };
        let mut traced = one();
        traced.trace_context = Some(ferric_observability::EventTraceContext {
            trace_id: "4bf92f3577b34da6a3ce929d0e0e4736".parse().unwrap(),
            span_id: "00f067aa0ba902b7".parse().unwrap(),
            baggage: None,
            tracestate: None,
            sampled: Some(true),
        });
        let mut store = new_metrics(false);
        for event in [traced, one()] {
            emit_metric(&mut store, &event, &[], None).await;
        }
        let text = encode(&store).await;
        let exemplar = "n_total 2.0 # {trace_id=\"4bf92f3577b34da6a3ce929d0e0e4736\",";
        assert!(text.contains(exemplar), "{text}");
    }

    fn with_unit(mut event: MetricEvent, unit: &'static str) -> MetricEvent {
        event.unit = Some(unit);
        event
    }

    // Requirement: OpenTelemetry, "Prometheus and OpenMetrics Compatibility": the unit is a suffix
    // in words that does not repeat, `{...}` is no unit, `1` is a ratio for gauges, and counters
    // end with one `_total`.
    #[tokio::test]
    async fn names_have_the_suffix_of_the_unit_and_the_type() {
        let one = UnsignedOrFloat::U64(1);
        let counter = || Measurement::Counter(one);
        let gauge = || Measurement::Gauge(MetricValue::F64(0.5));
        let histogram = || Measurement::Histogram {
            buckets: None,
            sample: one,
        };
        for (name, measurement, unit, sample) in [
            (
                "process.cpu.time",
                counter(),
                "s",
                "process_cpu_time_seconds_total 1.0",
            ),
            ("a.duration", histogram(), "s", "a_duration_seconds_count 1"),
            ("a.ttl_seconds", gauge(), "s", "a_ttl_seconds 0.5"),
            ("a.memory", gauge(), "By", "a_memory_bytes 0.5"),
            ("a.utilization", gauge(), "1", "a_utilization_ratio 0.5"),
            ("a.parts", counter(), "1", "a_parts_total 1.0"),
            ("a.requests", counter(), "{request}", "a_requests_total 1.0"),
            (
                "a.requests_total",
                counter(),
                "{request}",
                "a_requests_total 1.0",
            ),
            (
                "a.handshake.total",
                counter(),
                "{handshake}",
                "a_handshake_total 1.0",
            ),
        ] {
            let text = render(&[with_unit(event(name, measurement, vec![]), unit)]).await;
            assert!(text.lines().any(|line| line == sample), "{sample}: {text}");
        }
    }

    // Requirement: a time series is its set of labels, so the exported series do not depend on
    // which event comes first or on the order of its labels.
    #[tokio::test]
    async fn series_do_not_depend_on_the_order_of_events_and_labels() {
        let count = |labels: &[&'static str]| {
            let labels = labels
                .iter()
                .map(|name| (*name, MetricAttributeValue::Bool(true)));
            event(
                "n",
                Measurement::Counter(UnsignedOrFloat::U64(1)),
                labels.collect(),
            )
        };
        let events = [count(&[]), count(&["a", "b"]), count(&["b", "a"])];
        let mut reversed = events.clone();
        reversed.reverse();
        for events in [events, reversed] {
            let text = render(&events).await;
            for sample in ["n_total 1.0", "n_total{a=\"1\",b=\"1\"} 2.0"] {
                assert!(text.lines().any(|line| line == sample), "{sample}: {text}");
            }
        }
    }

    // Requirement: `max_distinct` limits the values that are exported, so an event that is not
    // recorded does not use one up.
    #[tokio::test]
    async fn a_dropped_event_does_not_count_for_max_distinct() {
        let mut store = new_metrics(false);
        let promotions = [BaggageKeyPromotion {
            max_distinct: Some(1),
            ..promotion("tenant", None)
        }];
        for (measurement, tenant) in [
            (Measurement::Counter(UnsignedOrFloat::F64(-1.0)), "first"),
            (Measurement::Counter(UnsignedOrFloat::U64(1)), "second"),
            (Measurement::Gauge(MetricValue::I64(1)), "third"),
        ] {
            let mut event = event("n", measurement, vec![]);
            event.trace_context = Some(ferric_observability::EventTraceContext {
                trace_id: "4bf92f3577b34da6a3ce929d0e0e4736".parse().unwrap(),
                span_id: "00f067aa0ba902b7".parse().unwrap(),
                baggage: Some(format!("tenant={tenant}")),
                tracestate: None,
                sampled: Some(false),
            });
            emit_metric(&mut store, &event, &promotions, None).await;
        }
        let text = encode(&store).await;
        assert!(text.contains("n_total{tenant=\"second\"} 1.0"), "{text}");
        let tracker = &mut store.baggage_tracker;
        assert_eq!(tracker.canonicalize("tenant", "third", Some(1)), None);
        let second = tracker.canonicalize("tenant", "second", Some(1));
        assert_eq!(second.as_deref(), Some("second"));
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
        assert!(text.contains("req_count_total 5.7"), "{text}");
    }

    // Requirement: `OpenMetrics`, "Counter": a counter never decreases. An amount that is not
    // finite would spoil a sum until the end of the process.
    #[tokio::test]
    async fn an_unusable_amount_is_not_recorded() {
        for amount in [-1.0, f64::NAN, f64::INFINITY] {
            let mut measurements = vec![Measurement::Counter(UnsignedOrFloat::F64(amount))];
            if !amount.is_finite() {
                measurements.push(Measurement::Histogram {
                    buckets: None,
                    sample: UnsignedOrFloat::F64(amount),
                });
            }
            for measurement in measurements {
                let text = render(&[event("bad", measurement, vec![])]).await;
                assert!(!text.contains("bad"), "{text}");
            }
        }
    }

    #[tokio::test]
    async fn gauges_keep_fractions_and_large_values() {
        for (level, sample) in [
            (MetricValue::F64(0.25), "load 0.25"),
            (MetricValue::U64(u64::MAX), "load 18446744073709553000.0"),
        ] {
            let text = render(&[event("load", Measurement::Gauge(level), vec![])]).await;
            assert!(text.lines().any(|line| line == sample), "{text}");
        }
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
            let text = render_as(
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
