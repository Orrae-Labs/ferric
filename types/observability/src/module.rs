//! Types used by observability sink modules.

use std::collections::{BTreeMap, HashSet};
use std::hash::Hash;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Once};

use ferron_core::config::ServerConfigurationBlock;
use ferron_core::shutdown::{CONFIGURATION_TOKEN, PerConfiguration};
use tokio_util::sync::CancellationToken;

use crate::Event;

/// An event bundled with its configuration for channel transport.
///
/// Observability backend modules (console, file, Prometheus, `StatsD`, OTLP)
/// receive events through an `async_channel`. This wrapper carries the event
/// along with the configuration block and control plane metadata needed
/// to format and emit it.
pub struct ConfiguredEvent {
    pub event: Arc<Event>,
    /// The observability configuration block for the target backend.
    pub log_config: Arc<ferron_core::config::ServerConfigurationBlock>,
    /// Control plane metadata to include as attributes.
    pub control_plane_metadata: Option<Arc<BTreeMap<String, String>>>,
}

/// Capacity of the bounded event channel for observability backends.
///
/// Each queue slot holds a `ConfiguredEvent` envelope; the events themselves
/// are reference-counted so payloads are shared between sender and receiver.
pub const EVENT_CHANNEL_CAPACITY: usize = 131_072;

/// Lazily-initialized bounded event channel shared between an observability
/// backend's provider factory and its background module.
///
/// Module loaders are constructed for every backend in `default_profile()`
/// before the configuration is known, so allocating the channel eagerly in
/// `Default` wastes ~4 MB per backend when it is never configured. Holding
/// this shared cell instead defers the allocation until the backend is
/// actually selected by the configuration.
pub struct SharedEventChannel {
    cell: std::sync::OnceLock<(
        async_channel::Sender<ConfiguredEvent>,
        async_channel::Receiver<ConfiguredEvent>,
    )>,
}

impl SharedEventChannel {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            cell: std::sync::OnceLock::new(),
        }
    }

    pub fn get_or_init(
        &self,
    ) -> &(
        async_channel::Sender<ConfiguredEvent>,
        async_channel::Receiver<ConfiguredEvent>,
    ) {
        self.cell
            .get_or_init(|| async_channel::bounded(EVENT_CHANNEL_CAPACITY))
    }
}

impl Default for SharedEventChannel {
    fn default() -> Self {
        Self::new()
    }
}

/// The targets that a backend sends events to in one configuration. A target is
/// an endpoint with everything that must not outlive a reload, such as its
/// credentials.
pub type Targets<T> = Arc<HashSet<T>>;

/// The events for the [`Targets`] of the configuration in use, for a backend
/// that runs on after a reload.
///
/// A reload loses no event that is queued. Once it is done, a request that the
/// replaced configuration still serves gets no event to a target that is gone.
pub struct TargetEvents<T> {
    events: async_channel::Receiver<ConfiguredEvent>,
    targets: Arc<PerConfiguration<Targets<T>>>,
    phase: Phase<T>,
}

/// Where a [`TargetEvents`] is in the life of a configuration.
enum Phase<T> {
    /// No configuration has been seen yet.
    Start,
    /// Events go to the targets of one configuration.
    Steady {
        targets: Targets<T>,
        /// An event for a target that only the configuration being loaded can
        /// have.
        held: Option<ConfiguredEvent>,
    },
    /// A reload has replaced the targets, and events from before it are left.
    Draining(Reload<T>),
}

struct Reload<T> {
    previous: Targets<T>,
    current: Targets<T>,
    /// The held event of the phase before, which precedes the queued ones.
    held: Option<ConfiguredEvent>,
    queued: usize,
}

impl<T> Reload<T> {
    /// Takes the next event from before the reload.
    fn next_event(
        &mut self,
        events: &async_channel::Receiver<ConfiguredEvent>,
    ) -> Option<ConfiguredEvent> {
        self.held.take().or_else(|| {
            self.queued = self.queued.checked_sub(1)?;
            events.try_recv().ok().map(count_received)
        })
    }
}

/// What [`TargetEvents::recv`] returns.
pub enum TargetEvent<C, T> {
    /// An event with its parsed configuration block and its target.
    Event(ConfiguredEvent, C, T),
    /// A reload has set these targets. No more events follow for others.
    Reloaded(Targets<T>),
}

impl<T: Eq + Hash + Send + Sync> TargetEvents<T> {
    /// Takes `events` for the `targets` that each configuration sets.
    #[must_use]
    pub const fn new(
        events: async_channel::Receiver<ConfiguredEvent>,
        targets: Arc<PerConfiguration<Targets<T>>>,
    ) -> Self {
        Self {
            events,
            targets,
            phase: Phase::Start,
        }
    }

    /// Waits for the next event or reload. `parse` returns the configuration
    /// and the target of a block. `None` means that no event can follow.
    pub async fn recv<C: Send>(
        &mut self,
        parse: impl Fn(&ServerConfigurationBlock) -> (C, T) + Send,
    ) -> Option<TargetEvent<C, T>> {
        loop {
            match &mut self.phase {
                Phase::Start => {
                    let (_, targets) = in_use(&self.targets)?;
                    self.phase = Phase::Steady {
                        targets,
                        held: None,
                    };
                }
                Phase::Draining(reload) => {
                    let Some(event) = reload.next_event(&self.events) else {
                        let current = Arc::clone(&reload.current);
                        self.phase = Phase::Steady {
                            targets: Arc::clone(&current),
                            held: None,
                        };
                        return Some(TargetEvent::Reloaded(current));
                    };
                    let (config, target) = parse(&event.log_config);
                    if reload.current.contains(&target) || reload.previous.contains(&target) {
                        return Some(TargetEvent::Event(event, config, target));
                    }
                }
                Phase::Steady { targets, held } => {
                    let (configuration, latest) = in_use(&self.targets)?;
                    if !Arc::ptr_eq(targets, &latest) {
                        self.phase = Phase::Draining(Reload {
                            previous: Arc::clone(targets),
                            current: latest,
                            held: held.take(),
                            queued: self.events.len(),
                        });
                        continue;
                    }

                    let event = match (held.take(), &configuration) {
                        (Some(event), _) => event,
                        (None, None) => count_received(self.events.recv().await.ok()?),
                        (None, Some(token)) => {
                            match token.run_until_cancelled(self.events.recv()).await {
                                Some(event) => count_received(event.ok()?),
                                None => continue,
                            }
                        }
                    };
                    let (config, target) = parse(&event.log_config);
                    if targets.contains(&target) {
                        return Some(TargetEvent::Event(event, config, target));
                    }
                    // A listener serves requests with a new configuration shortly
                    // before all of that configuration is accepted or refused.
                    let loading = CONFIGURATION_TOKEN.load_full();
                    if let Some(token) = configuration.filter(|token| !Arc::ptr_eq(token, &loading))
                    {
                        *held = Some(event);
                        token.run_until_cancelled(loading.cancelled()).await;
                    }
                }
            }
        }
    }
}

/// The token and the targets of the configuration in use, without the token if
/// it is cancelled although no configuration has followed.
fn in_use<T: Send + Sync>(
    configurations: &PerConfiguration<Targets<T>>,
) -> Option<(Option<Arc<CancellationToken>>, Targets<T>)> {
    let (mut token, mut targets) = configurations.get()?;
    while token.is_cancelled() {
        let latest = configurations.get()?;
        if Arc::ptr_eq(&latest.0, &token) {
            return Some((None, targets));
        }
        (token, targets) = latest;
    }
    Some((Some(token), targets))
}

/// Counts an event that was taken from the channel of a backend.
fn count_received(event: ConfiguredEvent) -> ConfiguredEvent {
    ferron_core::admin::ADMIN_METRICS
        .observability_event_queue_len
        .fetch_sub(1, Ordering::Relaxed);
    event
}

/// Returns the observability blocks of the global configuration and of the
/// hosts that select `provider_name`.
///
/// This covers both explicit `observability { provider <name>; ... }` blocks
/// and alias directives (`log`/`error_log` map to `file`, `console_log`
/// maps to `console`).
///
/// A backend takes its endpoints from here, not from the events it receives.
/// Those can come from a request that a replaced configuration still serves.
#[must_use]
pub fn provider_blocks(
    config: &ferron_core::config::ServerConfiguration,
    provider_name: &str,
) -> Vec<ferron_core::config::ServerConfigurationBlock> {
    use crate::config::ObservabilityConfigExtractor;

    let hosts = config
        .ports
        .values()
        .flatten()
        .flat_map(|port| port.hosts.iter().map(|(_, host_block)| host_block));
    std::iter::once(config.global_config.as_ref())
        .chain(hosts)
        .flat_map(|block| ObservabilityConfigExtractor::new(block).extract_observability_blocks())
        .filter(|block| block.get_value("provider").and_then(|v| v.as_str()) == Some(provider_name))
        .collect()
}

/// Returns true if any of the [`provider_blocks`] selects `provider_name`.
#[must_use]
pub fn config_uses_provider(
    config: &ferron_core::config::ServerConfiguration,
    provider_name: &str,
) -> bool {
    !provider_blocks(config, provider_name).is_empty()
}

/// Once guard shared by all observability backends for warn-once dropped-event
/// logging. The warning text includes the backend name, so the single guard is
/// sufficient.
static DROPPED_EVENT: Once = Once::new();

/// Send an event through the channel, updating queue and drop metrics.
///
/// If the channel is full, the event is dropped and a warn-once log is emitted.
pub fn try_send_event(
    sender: &async_channel::Sender<ConfiguredEvent>,
    event: Arc<Event>,
    log_config: &Arc<ferron_core::config::ServerConfigurationBlock>,
    control_plane_metadata: &Option<Arc<BTreeMap<String, String>>>,
    backend_name: &str,
) {
    if matches!(
        sender.try_send(ConfiguredEvent {
            event,
            log_config: log_config.clone(),
            control_plane_metadata: control_plane_metadata.clone(),
        }),
        Ok(())
    ) {
        ferron_core::admin::ADMIN_METRICS
            .observability_event_queue_len
            .fetch_add(1, Ordering::Relaxed);
    } else {
        ferron_core::admin::ADMIN_METRICS
            .observability_events_dropped
            .fetch_add(1, Ordering::Relaxed);

        DROPPED_EVENT.call_once(|| {
            ferron_core::log_warn!(
                "Observability event dropped (`{}` observability backend). \
                 This may be caused by high server load.",
                backend_name
            );
        });
    }
}

/// Format control-plane metadata as a `[k=v ...] ` prefix for log lines.
///
/// Returns an empty string when there is no metadata.
#[must_use]
pub fn format_metadata_prefix(metadata: Option<&BTreeMap<String, String>>) -> String {
    match metadata {
        Some(meta) if !meta.is_empty() => {
            let parts: Vec<String> = meta.iter().map(|(k, v)| format!("{k}={v}")).collect();
            format!("[{}] ", parts.join(" "))
        }
        _ => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};

    use ferron_core::config::{ServerConfigurationDirectiveEntry, ServerConfigurationValue};
    use ferron_core::shutdown::ConfigurationLoad;

    use super::*;
    use crate::{MetricEvent, MetricType, MetricValue};

    fn send(sender: &async_channel::Sender<ConfiguredEvent>, target: &str, name: &'static str) {
        let entry = ServerConfigurationDirectiveEntry {
            args: vec![ServerConfigurationValue::String(target.to_owned(), None)],
            ..ServerConfigurationDirectiveEntry::default()
        };
        let block = ServerConfigurationBlock {
            directives: Arc::new(std::iter::once(("target".to_owned(), vec![entry])).collect()),
            ..ServerConfigurationBlock::default()
        };
        let event = Event::Metric(MetricEvent {
            name,
            attributes: Vec::new(),
            ty: MetricType::Counter,
            value: MetricValue::U64(1),
            unit: None,
            description: None,
            trace_context: None,
        });
        try_send_event(sender, Arc::new(event), &Arc::new(block), &None, "test");
    }

    /// The next event or reload, or `None` if the backend would wait for one.
    fn next(events: &mut TargetEvents<String>) -> Option<String> {
        let received = pin!(events.recv(|block| {
            let target = block.get_value("target").unwrap();
            ((), target.as_str().unwrap().to_owned())
        }));
        match received.poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Pending => None,
            Poll::Ready(received) => Some(match received.unwrap() {
                TargetEvent::Event(event, (), target) => match &*event.event {
                    Event::Metric(metric) => format!("{} to {target}", metric.name),
                    Event::Access(_) | Event::Log(_) | Event::Trace(_) => target,
                },
                TargetEvent::Reloaded(targets) => format!("reloaded {targets:?}"),
            }),
        }
    }

    // Requirement: a reload loses no event that was reported before it was
    // done, and a target that is gone gets none that was reported after it. The
    // target of a refused configuration gets none at all.
    #[test]
    fn a_reload_changes_the_targets_after_the_queued_events() {
        let _loads = crate::CONFIGURATION_LOADS.lock();
        let (sender, receiver) = async_channel::unbounded();
        let targets: Arc<PerConfiguration<Targets<String>>> = Arc::default();
        let set = |target: &str| targets.set(Arc::new([target.to_owned()].into()));
        let mut events = TargetEvents::new(receiver, Arc::clone(&targets));

        let first = ConfigurationLoad::begin();
        set("old");
        first.accept();
        send(&sender, "old", "1");
        assert_eq!(next(&mut events).as_deref(), Some("1 to old"));

        // A listener can use the new configuration before the backend has it.
        let second = ConfigurationLoad::begin();
        send(&sender, "new", "2");
        send(&sender, "old", "3");
        assert_eq!(next(&mut events), None);
        set("new");
        assert_eq!(next(&mut events), None);
        second.accept();
        send(&sender, "new", "4");
        for expected in ["2 to new", "3 to old", "4 to new", "reloaded {\"new\"}"] {
            assert_eq!(next(&mut events).as_deref(), Some(expected));
        }
        send(&sender, "old", "5");
        assert_eq!(next(&mut events), None);

        let refused = ConfigurationLoad::begin();
        set("refused");
        send(&sender, "refused", "6");
        send(&sender, "new", "7");
        assert_eq!(next(&mut events), None);
        drop(refused);
        assert_eq!(next(&mut events).as_deref(), Some("7 to new"));
        assert_eq!(next(&mut events), None);
    }
}
