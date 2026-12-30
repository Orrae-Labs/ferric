#![forbid(unsafe_code)]

mod config;
mod validator;

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::error::Error;
use std::net::SocketAddr;
use std::num::NonZeroU16;
use std::sync::{Arc, Once};
use std::time::Duration;

use ferric_core::config::ServerConfigurationBlock;
use ferric_core::loader::ModuleLoader;
use ferric_core::providers::Provider;
use ferric_core::registry::{Registry, RegistryBuilder};
use ferric_core::shutdown::PerConfiguration;
use ferric_core::{Module, config_validator_scoped_key};
use ferric_observability::baggage::{self, BaggageKeyPromotion, DistinctValueTracker, SignalSet};
use ferric_observability::module::{
    ConfiguredEvent, EventSender, SharedEventChannel, TargetEvent, TargetEvents, Targets,
    provider_blocks,
};
use ferric_observability::{
    Event, EventSink, LevelStore, LevelStores, Measurement, MetricAttributeValue, MetricEvent,
    MetricValue, ObservabilityContext,
};

use crate::config::{Dialect, StatsdBackendConfig};

/// The host and port of a `StatsD` server.
type Server = (String, NonZeroU16);

static FAILED_DATAGRAM_SEND: Once = Once::new();

/// Maximum length of a UDP datagram carrying `StatsD` metrics. 1432 bytes stays
/// safely below the typical 1500-byte MTU even with IP and UDP headers.
const MAX_DATAGRAM_LEN: usize = 1432;

struct StatsdEventSink {
    events: EventSender,
}

impl EventSink for StatsdEventSink {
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

fn format_metric_name(name: &str, config: &StatsdBackendConfig) -> String {
    config
        .prefix
        .as_ref()
        .map_or_else(|| name.to_string(), |prefix| format!("{prefix}.{name}"))
}

/// Format a numeric metric value for the `StatsD` protocol.
///
/// Returns `None` when the value cannot be represented (NaN or infinity).
fn format_value(value: MetricValue) -> Option<String> {
    let rendered = match value {
        MetricValue::U64(v) => v.to_string(),
        MetricValue::I64(v) => v.to_string(),
        MetricValue::F64(v) => {
            if !v.is_finite() {
                return None;
            }
            v.to_string()
        }
    };
    Some(rendered)
}

/// Sanitize a tag value for the `DogStatsD` tag syntax.
///
/// Control characters and the `DogStatsD` reserved characters (`,`, `#`, `:`, `|`)
/// are replaced with `?`.
fn sanitize_tag_value(s: &str) -> String {
    let s = s.trim();
    let cleaned: String = s
        .chars()
        .map(|c| {
            if c.is_control() || matches!(c, ',' | '#' | ':' | '|') {
                '?'
            } else {
                c
            }
        })
        .collect();
    cleaned
}

type Tags = Vec<(String, String)>;

fn attribute_tags(attributes: &[(&'static str, MetricAttributeValue)]) -> Tags {
    let render = |value: &MetricAttributeValue| {
        let rendered: Cow<'_, str> = match value {
            MetricAttributeValue::String(s) => Cow::Borrowed(s),
            MetricAttributeValue::StaticStr(s) => Cow::Borrowed(s),
            MetricAttributeValue::Bool(b) => Cow::Borrowed(if *b { "true" } else { "false" }),
            MetricAttributeValue::I64(i) => Cow::Owned(i.to_string()),
            MetricAttributeValue::F64(f) => Cow::Owned(f.to_string()),
        };
        sanitize_tag_value(&rendered)
    };
    attributes
        .iter()
        .map(|(key, value)| ((*key).to_string(), render(value)))
        .collect()
}

fn add_metadata_tags(tags: &mut Tags, metadata: Option<&Arc<BTreeMap<String, String>>>) {
    for (key, value) in metadata.into_iter().flat_map(|metadata| metadata.iter()) {
        tags.push((
            format!("ferric_control_plane_{key}"),
            sanitize_tag_value(value),
        ));
    }
}

/// The tags as the end of a datagram, which is empty without tags.
fn join_tags(tags: &Tags) -> String {
    let mut out = String::new();
    for (key, value) in tags {
        out.push_str(if out.is_empty() { "|#" } else { "," });
        out.push_str(key);
        out.push(':');
        out.push_str(value);
    }
    out
}

/// Render the metric attributes as `DogStatsD` tags (`|#key:value,key:value`).
///
/// The text is empty when there are no attributes. Control plane metadata is
/// included with the `ferric_control_plane_` key prefix. Promoted W3C Baggage
/// keys are added as tags using `tracker` to cap distinct values.
fn format_tags(
    event: &MetricEvent,
    control_plane_metadata: Option<&Arc<BTreeMap<String, String>>>,
    promotions: &[BaggageKeyPromotion],
    tracker: &mut DistinctValueTracker,
) -> String {
    let mut tags = attribute_tags(&event.attributes);

    if let Some(baggage_str) = event
        .trace_context
        .as_ref()
        .and_then(|c| c.baggage.as_deref())
    {
        let extracted = baggage::extract_promoted_keys(baggage_str, promotions, SignalSet::METRICS);
        for attr in extracted {
            let max_distinct = promotions
                .iter()
                .find(|p| p.effective_attribute_name() == attr.attribute_name)
                .and_then(|p| p.max_distinct);
            let Some(value) = tracker.canonicalize(&attr.attribute_name, &attr.value, max_distinct)
            else {
                continue;
            };
            tags.push((attr.attribute_name, sanitize_tag_value(&value)));
        }
    }

    add_metadata_tags(&mut tags, control_plane_metadata);
    join_tags(&tags)
}

/// Format a metric event as a `StatsD` datagram string.
///
/// Returns `None` when the event cannot be represented (for example, a
/// non-finite histogram or gauge value).
fn format_metric_datagram(
    event: &MetricEvent,
    config: &StatsdBackendConfig,
    control_plane_metadata: Option<&Arc<BTreeMap<String, String>>>,
    tracker: &mut DistinctValueTracker,
) -> Option<String> {
    let name = format_metric_name(event.name, config);

    let (type_suffix, scale) = match &event.measurement {
        Measurement::Counter(_) => ("c", 1.0),
        Measurement::Gauge(_) => ("g", 1.0),
        Measurement::Histogram { .. } => match &config.dialect {
            Dialect::Vanilla => {
                // Vanilla StatsD has no histogram type; timers use `ms`. Values
                // with a seconds unit are converted to milliseconds.
                let scale = if event.unit == Some("s") { 1000.0 } else { 1.0 };
                ("ms", scale)
            }
            Dialect::DogStatsd { .. } => {
                // DogStatsD histogram type. No unit conversion is applied.
                ("h", 1.0)
            }
        },
    };

    let scaled = match event.measurement.value() {
        MetricValue::F64(v) => MetricValue::F64(v * scale),
        other @ (MetricValue::U64(_) | MetricValue::I64(_)) => other,
    };

    let value = format_value(scaled)?;

    let mut datagram = format!("{name}:{value}|{type_suffix}");

    match &config.dialect {
        Dialect::Vanilla => {}
        Dialect::DogStatsd { baggage_promotions } => {
            datagram.push_str(&format_tags(
                event,
                control_plane_metadata,
                baggage_promotions,
                tracker,
            ));
        }
    }

    Some(datagram)
}

struct StatsdObservabilityModule {
    inner: async_channel::Receiver<ConfiguredEvent>,
    cancel_token: tokio_util::sync::CancellationToken,
    /// The servers of every `statsd` block in a configuration.
    servers: Arc<PerConfiguration<Targets<Server>>>,
    levels: LevelStores,
}

impl Module for StatsdObservabilityModule {
    fn name(&self) -> &'static str {
        "observability-statsd"
    }

    fn start(
        &self,
        runtime: &mut ferric_core::runtime::Runtime,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let cancel_token = self.cancel_token.clone();
        let events = TargetEvents::new(self.inner.clone(), Arc::clone(&self.servers));
        let levels = LevelReports::new(self.levels.clone(), Arc::clone(&self.servers));

        runtime.spawn_secondary_task(async move {
            cancel_token
                .run_until_cancelled(run_statsd_consumer(events, levels))
                .await;
        });

        Ok(())
    }
}

impl Drop for StatsdObservabilityModule {
    fn drop(&mut self) {
        self.cancel_token.cancel();
    }
}

/// Parses a `statsd` block. Returns its server too.
fn config_with_server(block: &ServerConfigurationBlock) -> (StatsdBackendConfig, Server) {
    let config = StatsdBackendConfig::parse_config(block);
    let server = (config.host.clone(), config.port);
    (config, server)
}

/// The connection to the server that got the last datagram.
#[derive(Default)]
struct Connection(Option<(Server, tokio::net::UdpSocket)>);

impl Connection {
    /// Sends a datagram, and connects before that if the server is another one.
    async fn send(&mut self, server: &Server, metric: &str, datagram: &str) {
        if datagram.len() > MAX_DATAGRAM_LEN {
            ferric_core::log_warn!(
                "StatsD datagram for metric `{}` exceeds {} bytes and was dropped",
                metric,
                MAX_DATAGRAM_LEN
            );
            return;
        }
        if self.0.as_ref().is_none_or(|(current, _)| current != server) {
            self.0 = connect(server).await.map(|socket| (server.clone(), socket));
        }
        let Some((_, socket)) = &self.0 else {
            return;
        };
        if let Err(err) = socket.send(datagram.as_bytes()).await {
            FAILED_DATAGRAM_SEND.call_once(move || {
                ferric_core::log_warn!(
                    "Failed to send StatsD datagram to {} (further errors suppressed): {}",
                    socket
                        .peer_addr()
                        .map_or_else(|_| "<unknown address>".into(), |s| s.to_string()),
                    err
                );
            });
        }
    }
}

/// Logs why there is no connection if it returns `None`.
async fn connect((host, port): &Server) -> Option<tokio::net::UdpSocket> {
    let Some(addr) = resolve_target(host, *port).await else {
        ferric_core::log_warn!(
            "Failed to resolve StatsD server address `{}:{}`, dropping metric event",
            host,
            port
        );
        return None;
    };
    let socket = tokio::net::UdpSocket::bind("0.0.0.0:0")
        .await
        .inspect_err(|err| {
            ferric_core::log_warn!("Failed to create UDP socket for StatsD: {}", err);
        })
        .ok()?;
    socket
        .connect(addr)
        .await
        .inspect_err(|err| {
            ferric_core::log_warn!("Failed to connect to StatsD server at `{}`: {}", addr, err);
        })
        .ok()?;
    Some(socket)
}

/// How often the servers get the levels. This is the default flush interval of
/// `StatsD`, which has no use for more than one value of a gauge in between.
const LEVEL_REPORT_INTERVAL: Duration = Duration::from_secs(10);

/// A gauge of a `StatsD` server.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct LevelSeries {
    server: Server,
    name: String,
    /// The end of the datagram.
    tags: String,
}

/// Sends the levels as gauges.
struct LevelReports {
    stores: LevelStores,
    servers: Arc<PerConfiguration<Targets<Server>>>,
    /// What the last report had. A server keeps a gauge until it gets a new one.
    reported: BTreeSet<LevelSeries>,
}

impl LevelReports {
    const fn new(stores: LevelStores, servers: Arc<PerConfiguration<Targets<Server>>>) -> Self {
        Self {
            stores,
            servers,
            reported: BTreeSet::new(),
        }
    }

    /// The levels for the servers of the configuration in use. Those of several
    /// blocks with the same name and tags are one gauge.
    fn read(&self, servers: &Targets<Server>) -> BTreeMap<LevelSeries, u64> {
        let mut levels: BTreeMap<LevelSeries, u64> = BTreeMap::new();
        for store in self.stores.in_use() {
            let (config, server) = config_with_server(store.log_config());
            if !servers.contains(&server) {
                continue;
            }
            for reading in store.readings() {
                let tags = match &config.dialect {
                    Dialect::Vanilla => String::new(),
                    Dialect::DogStatsd { .. } => {
                        let mut tags = attribute_tags(&reading.attributes);
                        add_metadata_tags(&mut tags, store.control_plane_metadata());
                        join_tags(&tags)
                    }
                };
                let series = LevelSeries {
                    server: server.clone(),
                    name: format_metric_name(reading.metric.name, &config),
                    tags,
                };
                let sum = levels.entry(series).or_default();
                *sum = sum.saturating_add(reading.amount);
            }
        }
        levels
    }

    async fn send(&mut self, connection: &mut Connection) {
        let Some((_, servers)) = self.servers.get() else {
            return;
        };
        let mut levels = self.read(&servers);
        let present: BTreeSet<_> = levels.keys().cloned().collect();
        for gone in std::mem::replace(&mut self.reported, present) {
            if servers.contains(&gone.server) {
                levels.entry(gone).or_insert(0);
            }
        }
        for (LevelSeries { server, name, tags }, amount) in levels {
            let datagram = format!("{name}:{amount}|g{tags}");
            connection.send(&server, &name, &datagram).await;
        }
    }
}

/// Consume metric events from the channel and send them to the `StatsD` server
/// as UDP datagrams, and report the levels now and then. The UDP socket is
/// recreated when the target address changes, and after a reload.
async fn run_statsd_consumer(mut events: TargetEvents<Server>, mut levels: LevelReports) {
    let mut connection = Connection::default();
    let mut baggage_tracker = DistinctValueTracker::new();
    let mut level_reports = tokio::time::interval(LEVEL_REPORT_INTERVAL);
    level_reports.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    // FIXME: the whole config is parsed again for every metric event, and
    // the consumer keeps one socket and one distinct-value tracker for all
    // observability blocks. Two blocks with different targets rebind the
    // socket on alternating events and share `max_distinct` caps. Parse once
    // per config generation and keep a socket and tracker per target.
    loop {
        let event = tokio::select! {
            event = events.recv(config_with_server) => event,
            _ = level_reports.tick() => {
                levels.send(&mut connection).await;
                continue;
            }
        };
        let (msg, config, server) = match event {
            Some(TargetEvent::Event(msg, config, server)) => (msg, config, server),
            Some(TargetEvent::Reloaded(_servers)) => {
                connection = Connection::default();
                baggage_tracker = DistinctValueTracker::new();
                continue;
            }
            None => break,
        };
        let Event::Metric(metric_event) = &*msg.event else {
            continue;
        };
        let datagram = format_metric_datagram(
            metric_event,
            &config,
            msg.control_plane_metadata.as_ref(),
            &mut baggage_tracker,
        );
        if let Some(datagram) = datagram {
            connection.send(&server, metric_event.name, &datagram).await;
        }
    }
}

async fn resolve_target(host: &str, port: NonZeroU16) -> Option<SocketAddr> {
    tokio::net::lookup_host((host, port.get()))
        .await
        .map_or(None, |mut addrs| addrs.next())
}

struct StatsdObservabilityProvider {
    shared: Arc<SharedEventChannel>,
}

impl Provider<ObservabilityContext> for StatsdObservabilityProvider {
    fn name(&self) -> &'static str {
        "statsd"
    }

    fn execute(&self, ctx: &mut ObservabilityContext) -> Result<(), Box<dyn Error>> {
        ctx.sink = Some(Arc::new(StatsdEventSink {
            events: self.shared.sender(ctx, "statsd"),
        }));
        Ok(())
    }
}

pub struct StatsdObservabilityModuleLoader {
    cache: Option<Arc<StatsdObservabilityModule>>,
    shared: Arc<SharedEventChannel>,
}

impl Default for StatsdObservabilityModuleLoader {
    fn default() -> Self {
        Self {
            cache: None,
            // Allocated lazily once the backend is selected by the
            // configuration, avoiding ~4 MB of idle memory when unused.
            shared: Arc::new(SharedEventChannel::new()),
        }
    }
}

impl ModuleLoader for StatsdObservabilityModuleLoader {
    fn register_providers(&mut self, registry: RegistryBuilder) -> RegistryBuilder {
        let shared = self.shared.clone();

        registry.with_provider::<ObservabilityContext, _>(move || {
            Arc::new(StatsdObservabilityProvider {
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
        let servers: Targets<Server> = Arc::new(
            provider_blocks(&config, "statsd")
                .iter()
                .map(|block| config_with_server(block).1)
                .collect(),
        );
        if let Some(module) = &self.cache {
            module.servers.set(servers);
        } else if !servers.is_empty() {
            let module = Arc::new(StatsdObservabilityModule {
                inner: self.shared.receiver(),
                cancel_token: tokio_util::sync::CancellationToken::new(),
                servers: Arc::default(),
                levels: self.shared.levels().clone(),
            });
            module.servers.set(servers);

            self.cache = Some(Arc::clone(&module));
            modules.push(module);
        }

        Ok(())
    }

    fn register_directives(&mut self, registry: &mut ferric_core::directives::DirectiveRegistry) {
        use ferric_core::directives::{Directive, DirectiveSubblock};
        registry
            .register(
                Directive {
                    name: "host",
                    usage: "host <hostname>",
                    description: "This directive specifies the hostname or IP address of the StatsD server.",
                    applicable_protocols: None,
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("observability"),
            )
            .register(
                Directive {
                    name: "port",
                    usage: "port <number>",
                    description: "This directive specifies the UDP port of the StatsD server.",
                    applicable_protocols: None,
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("observability"),
            )
            .register(
                Directive {
                    name: "prefix",
                    usage: "prefix <string>",
                    description: "This directive prepends a prefix to all StatsD metric names.",
                    applicable_protocols: None,
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("observability"),
            )
            .register(
                Directive {
                    name: "datadog",
                    usage: "datadog [bool]",
                    description: "This directive enables DogStatsD extensions (tags and the histogram metric type).",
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
                    description: "This directive configures baggage key promotion for StatsD. Contains key blocks with attribute and max_distinct. Promoted keys are rendered as DogStatsD tags.",
                    applicable_protocols: None,
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("observability"),
            );
    }

    fn register_scoped_configuration_validators(
        &mut self,
        registry: &mut HashMap<
            ferric_core::config::validator::ConfigurationValidatorScopedKey,
            Box<dyn ferric_core::config::validator::ConfigurationValidator>,
        >,
    ) {
        registry.insert(
            config_validator_scoped_key!("observability", "statsd"),
            Box::new(validator::StatsdObservabilityConfigurationValidator),
        );
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use ferric_observability::MetricAttributeValue;
    use rustc_hash::FxHashMap;

    use ferric_core::config::validator::ConfigurationValidatorDiagnosticKind;
    use ferric_observability::baggage::SignalSet;
    use ferric_observability::{CompositeEventSink, LevelEnd, LevelMetric, UnsignedOrFloat};

    use super::*;
    use crate::config::StatsdBackendConfig;

    fn config(prefix: Option<&str>, dialect: Dialect) -> StatsdBackendConfig {
        StatsdBackendConfig {
            host: "127.0.0.1".to_string(),
            port: NonZeroU16::new(8125).unwrap(),
            prefix: prefix.map(std::string::ToString::to_string),
            dialect,
        }
    }

    fn dogstatsd() -> Dialect {
        Dialect::DogStatsd {
            baggage_promotions: Vec::new(),
        }
    }

    fn entry(
        args: Vec<ferric_core::config::ServerConfigurationValue>,
        children: Option<ServerConfigurationBlock>,
    ) -> ferric_core::config::ServerConfigurationDirectiveEntry {
        ferric_core::config::ServerConfigurationDirectiveEntry {
            args,
            children,
            span: None,
        }
    }

    fn block(
        directives: Vec<(&str, ferric_core::config::ServerConfigurationDirectiveEntry)>,
    ) -> ServerConfigurationBlock {
        let mut map: FxHashMap<String, Vec<_>> = FxHashMap::default();
        for (name, directive) in directives {
            map.entry(name.to_string()).or_default().push(directive);
        }
        ServerConfigurationBlock {
            directives: Arc::new(map),
            matchers: FxHashMap::default(),
            span: None,
        }
    }

    fn string(s: &str) -> ferric_core::config::ServerConfigurationValue {
        ferric_core::config::ServerConfigurationValue::String(s.to_string(), None)
    }

    fn metric(
        name: &'static str,
        measurement: Measurement,
        unit: Option<&'static str>,
        attributes: Vec<(&'static str, MetricAttributeValue)>,
    ) -> MetricEvent {
        MetricEvent {
            name,
            attributes,
            measurement,
            unit,
            description: None,
            trace_context: None,
        }
    }

    #[test]
    fn counter_formats_as_delta() {
        let event = metric(
            "ferric.http.server.request_count",
            Measurement::Counter(UnsignedOrFloat::U64(1)),
            Some("{request}"),
            vec![],
        );
        let datagram = format_metric_datagram(
            &event,
            &config(None, Dialect::Vanilla),
            None,
            &mut DistinctValueTracker::new(),
        )
        .unwrap();
        assert_eq!(datagram, "ferric.http.server.request_count:1|c");
    }

    #[test]
    fn counter_float_value() {
        let event = metric(
            "ferric.test.counter",
            Measurement::Counter(UnsignedOrFloat::F64(1.5)),
            None,
            vec![],
        );
        let datagram = format_metric_datagram(
            &event,
            &config(None, Dialect::Vanilla),
            None,
            &mut DistinctValueTracker::new(),
        )
        .unwrap();
        assert_eq!(datagram, "ferric.test.counter:1.5|c");
    }

    #[test]
    fn gauge_formats_absolute() {
        let event = metric(
            "ferric.admin.connections_active",
            Measurement::Gauge(MetricValue::I64(42)),
            None,
            vec![],
        );
        let datagram = format_metric_datagram(
            &event,
            &config(None, Dialect::Vanilla),
            None,
            &mut DistinctValueTracker::new(),
        )
        .unwrap();
        assert_eq!(datagram, "ferric.admin.connections_active:42|g");
    }

    #[test]
    fn histogram_uses_ms_type_vanilla() {
        let event = metric(
            "http.server.request.duration",
            Measurement::Histogram {
                buckets: None,
                sample: UnsignedOrFloat::F64(0.25),
            },
            Some("s"),
            vec![],
        );
        let datagram = format_metric_datagram(
            &event,
            &config(None, Dialect::Vanilla),
            None,
            &mut DistinctValueTracker::new(),
        )
        .unwrap();
        assert_eq!(datagram, "http.server.request.duration:250|ms");
    }

    #[test]
    fn histogram_without_seconds_unit_is_not_scaled() {
        let event = metric(
            "ferric.test.histogram",
            Measurement::Histogram {
                buckets: None,
                sample: UnsignedOrFloat::F64(12.5),
            },
            None,
            vec![],
        );
        let datagram = format_metric_datagram(
            &event,
            &config(None, Dialect::Vanilla),
            None,
            &mut DistinctValueTracker::new(),
        )
        .unwrap();
        assert_eq!(datagram, "ferric.test.histogram:12.5|ms");
    }

    #[test]
    fn histogram_uses_h_type_in_datadog_mode() {
        let event = metric(
            "http.server.request.duration",
            Measurement::Histogram {
                buckets: None,
                sample: UnsignedOrFloat::F64(0.25),
            },
            Some("s"),
            vec![],
        );
        let datagram = format_metric_datagram(
            &event,
            &config(None, dogstatsd()),
            None,
            &mut DistinctValueTracker::new(),
        )
        .unwrap();
        assert_eq!(datagram, "http.server.request.duration:0.25|h");
    }

    #[test]
    fn prefix_is_prepended() {
        let event = metric(
            "ferric.http.server.request_count",
            Measurement::Counter(UnsignedOrFloat::U64(1)),
            None,
            vec![],
        );
        let datagram = format_metric_datagram(
            &event,
            &config(Some("myapp"), Dialect::Vanilla),
            None,
            &mut DistinctValueTracker::new(),
        )
        .unwrap();
        assert_eq!(datagram, "myapp.ferric.http.server.request_count:1|c");
    }

    #[test]
    fn non_finite_values_are_skipped() {
        let nan = metric(
            "ferric.test.gauge",
            Measurement::Gauge(MetricValue::F64(f64::NAN)),
            None,
            vec![],
        );
        assert!(
            format_metric_datagram(
                &nan,
                &config(None, Dialect::Vanilla),
                None,
                &mut DistinctValueTracker::new()
            )
            .is_none()
        );

        let inf = metric(
            "ferric.test.gauge",
            Measurement::Gauge(MetricValue::F64(f64::INFINITY)),
            None,
            vec![],
        );
        assert!(
            format_metric_datagram(
                &inf,
                &config(None, Dialect::Vanilla),
                None,
                &mut DistinctValueTracker::new()
            )
            .is_none()
        );
    }

    #[test]
    fn no_tags_in_vanilla_mode() {
        let event = metric(
            "ferric.test.counter",
            Measurement::Counter(UnsignedOrFloat::U64(1)),
            None,
            vec![("ferric.host", MetricAttributeValue::StaticStr("localhost"))],
        );
        let datagram = format_metric_datagram(
            &event,
            &config(None, Dialect::Vanilla),
            None,
            &mut DistinctValueTracker::new(),
        )
        .unwrap();
        assert_eq!(datagram, "ferric.test.counter:1|c");
    }

    #[test]
    fn tags_rendered_in_datadog_mode() {
        let event = metric(
            "ferric.test.counter",
            Measurement::Counter(UnsignedOrFloat::U64(1)),
            None,
            vec![
                ("ferric.host", MetricAttributeValue::StaticStr("localhost")),
                ("http.response.status_code", MetricAttributeValue::I64(200)),
                ("ferric.upstream.is_tls", MetricAttributeValue::Bool(true)),
            ],
        );
        let datagram = format_metric_datagram(
            &event,
            &config(None, dogstatsd()),
            None,
            &mut DistinctValueTracker::new(),
        )
        .unwrap();
        assert_eq!(
            datagram,
            "ferric.test.counter:1|c|#ferric.host:localhost,http.response.status_code:200,ferric.upstream.is_tls:true"
        );
    }

    #[test]
    fn control_plane_metadata_becomes_tags() {
        let event = metric(
            "ferric.test.counter",
            Measurement::Counter(UnsignedOrFloat::U64(1)),
            None,
            vec![],
        );
        let mut metadata = BTreeMap::new();
        metadata.insert("region".to_string(), "eu-west".to_string());
        let metadata = Some(Arc::new(metadata));
        let datagram = format_metric_datagram(
            &event,
            &config(None, dogstatsd()),
            metadata.as_ref(),
            &mut DistinctValueTracker::new(),
        )
        .unwrap();
        assert_eq!(
            datagram,
            "ferric.test.counter:1|c|#ferric_control_plane_region:eu-west"
        );
    }

    #[test]
    fn tag_values_are_sanitized() {
        let event = metric(
            "ferric.test.counter",
            Measurement::Counter(UnsignedOrFloat::U64(1)),
            None,
            vec![(
                "ferric.host",
                MetricAttributeValue::String("a,b#c:d|e".to_string()),
            )],
        );
        let datagram = format_metric_datagram(
            &event,
            &config(None, dogstatsd()),
            None,
            &mut DistinctValueTracker::new(),
        )
        .unwrap();
        assert_eq!(datagram, "ferric.test.counter:1|c|#ferric.host:a?b?c?d?e");
    }

    #[test]
    fn baggage_keys_promoted_to_tags_in_datadog_mode() {
        use ferric_observability::baggage::{BaggageKeyPromotion, SignalSet};

        let cfg = StatsdBackendConfig {
            host: "127.0.0.1".to_string(),
            port: NonZeroU16::new(8125).unwrap(),
            prefix: None,
            dialect: Dialect::DogStatsd {
                baggage_promotions: vec![BaggageKeyPromotion {
                    baggage_key: "tenant.id".to_string(),
                    attribute_name: None,
                    signals: SignalSet::METRICS,
                    max_distinct: None,
                }],
            },
        };

        let mut event = metric(
            "ferric.test.counter",
            Measurement::Counter(UnsignedOrFloat::U64(1)),
            None,
            vec![("ferric.host", MetricAttributeValue::StaticStr("localhost"))],
        );
        event.trace_context = Some(ferric_observability::EventTraceContext {
            trace_id: "0".repeat(32).parse().unwrap(),
            span_id: "0".repeat(16).parse().unwrap(),
            baggage: Some("tenant.id=acme,other=skip".to_string()),
            sampled: None,
            tracestate: None,
        });

        let mut tracker = DistinctValueTracker::new();
        let datagram = format_metric_datagram(&event, &cfg, None, &mut tracker).unwrap();
        assert_eq!(
            datagram,
            "ferric.test.counter:1|c|#ferric.host:localhost,tenant.id:acme"
        );
    }

    #[test]
    fn baggage_promotion_ignored_without_datadog() {
        let cfg = StatsdBackendConfig::parse_config(&block(vec![(
            "baggage",
            entry(
                vec![],
                Some(block(vec![("key", entry(vec![string("tenant.id")], None))])),
            ),
        )]));
        std::assert_matches!(cfg.dialect, Dialect::Vanilla);

        let mut event = metric(
            "ferric.test.counter",
            Measurement::Counter(UnsignedOrFloat::U64(1)),
            None,
            vec![],
        );
        event.trace_context = Some(ferric_observability::EventTraceContext {
            trace_id: "0".repeat(32).parse().unwrap(),
            span_id: "0".repeat(16).parse().unwrap(),
            baggage: Some("tenant.id=acme".to_string()),
            sampled: None,
            tracestate: None,
        });

        let mut tracker = DistinctValueTracker::new();
        let datagram = format_metric_datagram(&event, &cfg, None, &mut tracker).unwrap();
        assert_eq!(datagram, "ferric.test.counter:1|c");
    }

    fn servers(port: u16) -> Arc<PerConfiguration<Targets<Server>>> {
        let server = ("127.0.0.1".to_string(), NonZeroU16::new(port).unwrap());
        let servers = PerConfiguration::new();
        servers.set(Arc::new([server].into()));
        Arc::new(servers)
    }

    // Requirement: the server of a replaced configuration gets no metrics, even
    // from the requests that it still serves.
    #[tokio::test]
    async fn only_configured_servers_get_metrics() {
        let [server, old_server] = [(); 2].map(|()| {
            let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            socket.set_nonblocking(true).unwrap();
            socket
        });
        let port = |server: &std::net::UdpSocket| server.local_addr().unwrap().port();
        let events = SharedEventChannel::new();
        let received = events.receiver();
        for port in [port(&old_server), port(&server)] {
            let context = ObservabilityContext::new(Arc::new(block(vec![
                ("host", entry(vec![string("127.0.0.1")], None)),
                ("port", entry(vec![number(i64::from(port))], None)),
            ])));
            let sink = StatsdEventSink {
                events: events.sender(&context, "statsd"),
            };
            sink.emit(Event::Metric(metric(
                "requests",
                Measurement::Counter(UnsignedOrFloat::U64(1)),
                None,
                vec![],
            )));
        }
        let servers = servers(port(&server));
        let levels = LevelReports::new(events.levels().clone(), Arc::clone(&servers));
        drop(events);

        run_statsd_consumer(TargetEvents::new(received, servers), levels).await;

        let mut datagram = [0; 64];
        let length = server.recv(&mut datagram).unwrap();
        assert_eq!(&datagram[..length], b"requests:1|c");
        let nothing = old_server.recv(&mut datagram).unwrap_err();
        assert_eq!(nothing.kind(), std::io::ErrorKind::WouldBlock);
    }

    // Requirement: a level is a gauge with its present value in each report. A server keeps the last
    // value of a gauge, so one that is gone is set to 0 once. Without tags, all attributes share one
    // gauge. A server that the configuration in use does not have gets nothing.
    #[tokio::test]
    async fn levels_are_gauges() {
        static ACTIVE: LevelMetric = LevelMetric {
            name: "active",
            unit: "{request}",
            description: "",
        };
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        let port = socket.local_addr().unwrap().port();
        let received = || {
            let mut datagram = [0; 64];
            let next = || {
                socket
                    .recv(&mut datagram)
                    .ok()
                    .map(|length| String::from_utf8(datagram[..length].to_vec()).unwrap())
            };
            std::iter::from_fn(next).collect::<Vec<_>>()
        };
        for (is_datadog, with_both, with_one) in [
            (false, vec!["active:5|g"], vec!["active:3|g"]),
            (
                true,
                vec!["active:3|g|#method:GET", "active:2|g|#method:PUT"],
                vec!["active:3|g|#method:GET", "active:0|g|#method:PUT"],
            ),
        ] {
            let events = SharedEventChannel::new();
            let context = ObservabilityContext::new(Arc::new(block(vec![
                ("host", entry(vec![string("127.0.0.1")], None)),
                ("port", entry(vec![number(i64::from(port))], None)),
                ("datadog", entry(vec![boolean(is_datadog)], None)),
            ])));
            let sink = CompositeEventSink::new(vec![Arc::new(StatsdEventSink {
                events: events.sender(&context, "statsd"),
            })]);
            let hold = |method, amount| {
                let attributes = vec![("method", MetricAttributeValue::StaticStr(method))];
                sink.hold_level(&ACTIVE, attributes, amount, LevelEnd::Gone)
            };
            let mut connection = Connection::default();
            let mut reports = LevelReports::new(events.levels().clone(), servers(port));
            let _get = hold("GET", 3);
            let put = hold("PUT", 2);
            reports.send(&mut connection).await;
            assert_eq!(received(), with_both);
            drop(put);
            reports.send(&mut connection).await;
            assert_eq!(received(), with_one);
            reports.send(&mut connection).await;
            assert_eq!(received(), with_one[..1]);

            reports.servers = servers(1);
            reports.send(&mut connection).await;
            assert_eq!(received(), [""; 0]);
        }
    }

    #[tokio::test]
    async fn round_trip_sends_datagram_over_udp() {
        let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = receiver.local_addr().unwrap();

        let events = SharedEventChannel::new();
        let servers = servers(target.port());
        let levels = LevelReports::new(events.levels().clone(), Arc::clone(&servers));
        let consumer = tokio::spawn(run_statsd_consumer(
            TargetEvents::new(events.receiver(), servers),
            levels,
        ));

        // Feed a metric event through the sink machinery. The consumer parses
        // the target address from the event's log configuration.
        let mut directives = FxHashMap::default();
        directives.insert(
            "host".to_string(),
            vec![ferric_core::config::ServerConfigurationDirectiveEntry {
                args: vec![ferric_core::config::ServerConfigurationValue::String(
                    "127.0.0.1".to_string(),
                    None,
                )],
                children: None,
                span: None,
            }],
        );
        directives.insert(
            "port".to_string(),
            vec![ferric_core::config::ServerConfigurationDirectiveEntry {
                args: vec![ferric_core::config::ServerConfigurationValue::Number(
                    i64::from(target.port()),
                    None,
                )],
                children: None,
                span: None,
            }],
        );
        directives.insert(
            "prefix".to_string(),
            vec![ferric_core::config::ServerConfigurationDirectiveEntry {
                args: vec![ferric_core::config::ServerConfigurationValue::String(
                    "e2e".to_string(),
                    None,
                )],
                children: None,
                span: None,
            }],
        );
        directives.insert(
            "datadog".to_string(),
            vec![ferric_core::config::ServerConfigurationDirectiveEntry {
                args: vec![ferric_core::config::ServerConfigurationValue::Boolean(
                    true, None,
                )],
                children: None,
                span: None,
            }],
        );
        let block = ServerConfigurationBlock {
            directives: Arc::new(directives),
            matchers: FxHashMap::default(),
            span: None,
        };
        let context = ObservabilityContext::new(Arc::new(block));
        let sink = StatsdEventSink {
            events: events.sender(&context, "statsd"),
        };
        drop(events);

        sink.emit(Event::Metric(metric(
            "ferric.http.server.request_count",
            Measurement::Counter(UnsignedOrFloat::U64(1)),
            None,
            vec![("ferric.host", MetricAttributeValue::StaticStr("localhost"))],
        )));

        let mut buf = [0u8; 512];
        let (len, from) = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            receiver.recv_from(&mut buf),
        )
        .await
        .expect("timed out waiting for datagram")
        .unwrap();
        assert_eq!(from.ip(), target.ip());
        assert_eq!(
            &buf[..len],
            b"e2e.ferric.http.server.request_count:1|c|#ferric.host:localhost"
        );

        drop(sink);
        consumer.await.unwrap();
    }

    fn number(n: i64) -> ferric_core::config::ServerConfigurationValue {
        ferric_core::config::ServerConfigurationValue::Number(n, None)
    }

    fn boolean(b: bool) -> ferric_core::config::ServerConfigurationValue {
        ferric_core::config::ServerConfigurationValue::Boolean(b, None)
    }

    fn validate(
        config: &ServerConfigurationBlock,
    ) -> Vec<ferric_core::config::validator::ConfigurationValidatorDiagnostic> {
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
        validator::StatsdObservabilityConfigurationValidator
            .validate_block(config, &mut ctx)
            .unwrap();
        ctx.diagnostics
    }

    #[test]
    fn parse_uses_documented_defaults() {
        let cfg = StatsdBackendConfig::parse_config(&block(vec![]));
        assert_eq!(cfg.host, "127.0.0.1");
        assert_eq!(cfg.port.get(), 8125);
        assert_eq!(cfg.prefix, None);
        std::assert_matches!(cfg.dialect, Dialect::Vanilla);
    }

    #[test]
    fn parse_reads_explicit_values() {
        let cfg = StatsdBackendConfig::parse_config(&block(vec![
            (
                "host",
                entry(vec![string("statsd.internal.example.com")], None),
            ),
            ("port", entry(vec![number(9125)], None)),
            ("prefix", entry(vec![string("web")], None)),
            ("datadog", entry(vec![boolean(true)], None)),
        ]));
        assert_eq!(cfg.host, "statsd.internal.example.com");
        assert_eq!(cfg.port.get(), 9125);
        assert_eq!(cfg.prefix.as_deref(), Some("web"));
        std::assert_matches!(
            cfg.dialect,
            Dialect::DogStatsd { baggage_promotions } if baggage_promotions.is_empty()
        );
    }

    #[test]
    fn parse_reads_baggage_promotions_in_dogstatsd_mode() {
        let cfg = StatsdBackendConfig::parse_config(&block(vec![
            ("datadog", entry(vec![boolean(true)], None)),
            (
                "baggage",
                entry(
                    vec![],
                    Some(block(vec![
                        (
                            "key",
                            entry(
                                vec![string("tenant.id")],
                                Some(block(vec![
                                    ("attribute", entry(vec![string("tenant")], None)),
                                    ("max_distinct", entry(vec![number(5)], None)),
                                ])),
                            ),
                        ),
                        (
                            "key",
                            entry(
                                vec![string("user.role")],
                                Some(block(vec![(
                                    "max_distinct",
                                    entry(vec![boolean(false)], None),
                                )])),
                            ),
                        ),
                    ])),
                ),
            ),
        ]));
        let baggage_promotions = match cfg.dialect {
            Dialect::DogStatsd { baggage_promotions } => baggage_promotions,
            Dialect::Vanilla => panic!("expected the DogStatsD dialect"),
        };
        let [tenant, role] = baggage_promotions.as_slice() else {
            panic!("expected 2 promotions, got {baggage_promotions:?}");
        };
        assert_eq!(tenant.baggage_key, "tenant.id");
        assert_eq!(tenant.attribute_name.as_deref(), Some("tenant"));
        assert_eq!(tenant.signals, SignalSet::METRICS);
        assert_eq!(tenant.max_distinct, Some(5));
        assert_eq!(role.baggage_key, "user.role");
        assert_eq!(role.attribute_name, None);
        assert_eq!(role.signals, SignalSet::METRICS);
        assert_eq!(role.max_distinct, None);
    }

    #[test]
    fn validate_accepts_explicit_datadog_with_baggage() {
        let diagnostics = validate(&block(vec![
            ("host", entry(vec![string("127.0.0.1")], None)),
            ("port", entry(vec![number(8125)], None)),
            ("prefix", entry(vec![string("myapp")], None)),
            ("datadog", entry(vec![boolean(true)], None)),
            (
                "baggage",
                entry(
                    vec![],
                    Some(block(vec![(
                        "key",
                        entry(
                            vec![string("tenant.id")],
                            Some(block(vec![
                                ("attribute", entry(vec![string("tenant.id")], None)),
                                ("max_distinct", entry(vec![number(100)], None)),
                            ])),
                        ),
                    )])),
                ),
            ),
        ]));
        assert!(diagnostics.is_empty(), "{diagnostics:?}");
    }

    #[test]
    fn validate_rejects_port_out_of_range() {
        for port in [0, 65536, -1] {
            let diagnostics = validate(&block(vec![("port", entry(vec![number(port)], None))]));
            let [diagnostic] = diagnostics.as_slice() else {
                panic!("expected 1 diagnostic for port {port}, got {diagnostics:?}");
            };
            std::assert_matches!(
                diagnostic.kind,
                ConfigurationValidatorDiagnosticKind::InvalidConfiguration
            );
        }
        for port in [1, 65535] {
            let diagnostics = validate(&block(vec![("port", entry(vec![number(port)], None))]));
            assert!(diagnostics.is_empty(), "port {port}: {diagnostics:?}");
        }
    }

    #[test]
    fn validate_rejects_reserved_prefix_characters() {
        for prefix in ["my:app", "my|app", "my#app", "my@app"] {
            let diagnostics = validate(&block(vec![("prefix", entry(vec![string(prefix)], None))]));
            let [diagnostic] = diagnostics.as_slice() else {
                panic!("expected 1 diagnostic for prefix {prefix}, got {diagnostics:?}");
            };
            std::assert_matches!(
                diagnostic.kind,
                ConfigurationValidatorDiagnosticKind::InvalidConfiguration
            );
        }
    }

    #[test]
    fn validate_warns_on_baggage_without_datadog() {
        let diagnostics = validate(&block(vec![(
            "baggage",
            entry(
                vec![],
                Some(block(vec![("key", entry(vec![string("tenant.id")], None))])),
            ),
        )]));
        let [diagnostic] = diagnostics.as_slice() else {
            panic!("expected 1 diagnostic, got {diagnostics:?}");
        };
        std::assert_matches!(
            diagnostic.kind,
            ConfigurationValidatorDiagnosticKind::BestPracticeViolation
        );
    }

    fn baggage_key_with(
        children: Vec<(&str, ferric_core::config::ServerConfigurationDirectiveEntry)>,
    ) -> ServerConfigurationBlock {
        block(vec![
            ("datadog", entry(vec![boolean(true)], None)),
            (
                "baggage",
                entry(
                    vec![],
                    Some(block(vec![(
                        "key",
                        entry(vec![string("tenant.id")], Some(block(children))),
                    )])),
                ),
            ),
        ])
    }

    #[test]
    fn validate_warns_on_max_distinct_false() {
        let diagnostics = validate(&baggage_key_with(vec![(
            "max_distinct",
            entry(vec![boolean(false)], None),
        )]));
        let [diagnostic] = diagnostics.as_slice() else {
            panic!("expected 1 diagnostic, got {diagnostics:?}");
        };
        std::assert_matches!(
            diagnostic.kind,
            ConfigurationValidatorDiagnosticKind::BestPracticeViolation
        );
    }

    #[test]
    fn validate_refuses_a_negative_max_distinct() {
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
        let config = baggage_key_with(vec![("max_distinct", entry(vec![number(-1)], None))]);
        let error = validator::StatsdObservabilityConfigurationValidator
            .validate_block(&config, &mut ctx)
            .unwrap_err();
        assert!(error.to_string().contains("`max_distinct`"), "{error}");
    }

    #[test]
    fn validate_rejects_non_numeric_max_distinct() {
        let diagnostics = validate(&baggage_key_with(vec![(
            "max_distinct",
            entry(vec![string("many")], None),
        )]));
        let [diagnostic] = diagnostics.as_slice() else {
            panic!("expected 1 diagnostic, got {diagnostics:?}");
        };
        std::assert_matches!(
            diagnostic.kind,
            ConfigurationValidatorDiagnosticKind::InvalidConfiguration
        );
    }

    #[test]
    fn validate_reports_unknown_directive_in_baggage_key() {
        let diagnostics = validate(&baggage_key_with(vec![(
            "unknown",
            entry(vec![string("value")], None),
        )]));
        let [diagnostic] = diagnostics.as_slice() else {
            panic!("expected 1 diagnostic, got {diagnostics:?}");
        };
        std::assert_matches!(
            diagnostic.kind,
            ConfigurationValidatorDiagnosticKind::UnknownDirective
        );
    }

    #[test]
    fn validate_rejects_baggage_key_without_name() {
        let diagnostics = validate(&block(vec![
            ("datadog", entry(vec![boolean(true)], None)),
            (
                "baggage",
                entry(vec![], Some(block(vec![("key", entry(vec![], None))]))),
            ),
        ]));
        let [diagnostic] = diagnostics.as_slice() else {
            panic!("expected 1 diagnostic, got {diagnostics:?}");
        };
        std::assert_matches!(
            diagnostic.kind,
            ConfigurationValidatorDiagnosticKind::InvalidConfiguration
        );
    }
}
