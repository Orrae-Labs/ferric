//! Types used by observability sink modules.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::hash::Hash;
use std::pin::pin;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Once};
use std::task::Poll;
use std::time::Duration;

use ferric_core::config::ServerConfigurationBlock;
use ferric_core::shutdown::{CONFIGURATION_TOKEN, PerConfiguration};
use parking_lot::Mutex;
use tokio_util::sync::CancellationToken;

use crate::{Event, LevelStore, LevelStores, ObservabilityContext};

/// An event bundled with its configuration for channel transport.
///
/// Observability backend modules (console, file, Prometheus, `StatsD`, OTLP)
/// receive events through an `async_channel`. This wrapper carries the event
/// along with the configuration block and control plane metadata needed
/// to format and emit it.
pub struct ConfiguredEvent {
    pub event: Arc<Event>,
    /// The observability configuration block for the target backend.
    pub log_config: Arc<ferric_core::config::ServerConfigurationBlock>,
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
    /// The configuration that took a sender last, with its warning about lost
    /// events.
    drop_warning: Mutex<Option<(Arc<CancellationToken>, Arc<Once>)>>,
    levels: LevelStores,
}

impl SharedEventChannel {
    #[must_use]
    pub fn new() -> Self {
        Self {
            cell: std::sync::OnceLock::new(),
            drop_warning: Mutex::new(None),
            levels: LevelStores::default(),
        }
    }

    fn get_or_init(
        &self,
    ) -> &(
        async_channel::Sender<ConfiguredEvent>,
        async_channel::Receiver<ConfiguredEvent>,
    ) {
        self.cell
            .get_or_init(|| async_channel::bounded(EVENT_CHANNEL_CAPACITY))
    }

    /// The sender for an event sink of `backend` in the configuration that is
    /// being loaded, with the block and the metadata of `ctx`.
    pub fn sender(&self, ctx: &ObservabilityContext, backend: &'static str) -> EventSender {
        EventSender {
            channel: self.get_or_init().0.clone(),
            log_config: Arc::clone(&ctx.log_config),
            control_plane_metadata: ctx.control_plane_metadata.clone(),
            backend,
            drop_warning: self.drop_warning(),
            levels: self
                .levels
                .of_block(&ctx.log_config, ctx.control_plane_metadata.as_ref()),
        }
    }

    pub fn receiver(&self) -> async_channel::Receiver<ConfiguredEvent> {
        self.get_or_init().1.clone()
    }

    /// The levels that the sinks of this backend hold, for its exports.
    #[must_use]
    pub const fn levels(&self) -> &LevelStores {
        &self.levels
    }

    /// The warning of the configuration that is being loaded.
    fn drop_warning(&self) -> Arc<Once> {
        let loading = CONFIGURATION_TOKEN.load_full();
        let mut current = self.drop_warning.lock();
        if let Some((configuration, warning)) = &*current
            && Arc::ptr_eq(configuration, &loading)
        {
            return Arc::clone(warning);
        }
        let warning = Arc::new(Once::new());
        *current = Some((loading, Arc::clone(&warning)));
        warning
    }
}

impl Default for SharedEventChannel {
    fn default() -> Self {
        Self::new()
    }
}

/// Sends the events of one observability block to its backend.
pub struct EventSender {
    channel: async_channel::Sender<ConfiguredEvent>,
    log_config: Arc<ServerConfigurationBlock>,
    control_plane_metadata: Option<Arc<BTreeMap<String, String>>>,
    backend: &'static str,
    /// Shared by the senders of one backend in one configuration, so that the
    /// first event that each of them loses is in the log.
    drop_warning: Arc<Once>,
    levels: Arc<LevelStore>,
}

impl EventSender {
    /// The levels of the observability block.
    #[must_use]
    pub const fn levels(&self) -> &Arc<LevelStore> {
        &self.levels
    }

    /// Queues the event, or drops it if the backend is too far behind.
    pub fn send(&self, event: Arc<Event>) {
        let event = ConfiguredEvent {
            event,
            log_config: Arc::clone(&self.log_config),
            control_plane_metadata: self.control_plane_metadata.clone(),
        };
        if matches!(self.channel.try_send(event), Ok(())) {
            ferric_core::admin::ADMIN_METRICS
                .observability_event_queue_len
                .fetch_add(1, Ordering::Relaxed);
        } else {
            ferric_core::admin::ADMIN_METRICS
                .observability_events_dropped
                .fetch_add(1, Ordering::Relaxed);

            self.drop_warning.call_once(|| {
                ferric_core::log_warn!(
                    "Observability event dropped (`{}` observability backend). \
                     This may be caused by high server load.",
                    self.backend
                );
            });
        }
    }
}

/// How long a shutdown waits for a backend that has events left. It ends the wait for all exit
/// hooks soon after this.
const EXIT_TIMEOUT: Duration = Duration::from_secs(3);

/// Held by a backend until it has no events left. See [`finish_before_exit`].
pub struct UnfinishedBackend {
    _finished_when_dropped: std::sync::mpsc::Sender<()>,
}

/// Makes a shutdown of the server cancel `cancel_token`, then wait until the backend drops the
/// returned value.
#[must_use]
pub fn finish_before_exit(
    backend: &'static str,
    cancel_token: CancellationToken,
) -> UnfinishedBackend {
    let (sender, finished) = std::sync::mpsc::channel();
    ferric_core::shutdown::before_exit(move || {
        cancel_token.cancel();
        if finished.recv_timeout(EXIT_TIMEOUT) == Err(std::sync::mpsc::RecvTimeoutError::Timeout) {
            ferric_core::log_warn!(
                "The `{backend}` observability backend did not finish in time, so the last \
                 events may be lost"
            );
        }
    });
    UnfinishedBackend {
        _finished_when_dropped: sender,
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
pub struct TargetEvents<C, T> {
    events: async_channel::Receiver<ConfiguredEvent>,
    targets: Arc<PerConfiguration<Targets<T>>>,
    phase: Phase<T>,
    blocks: ParsedBlocks<C, T>,
    /// How many events from before the shutdown are left, once it has begun.
    left: Option<usize>,
}

/// What a backend needs of an observability block.
pub struct ParsedBlock<C, T> {
    pub config: C,
    pub target: T,
}

/// The parsed blocks of the events, so that only the first event of a block has
/// it parsed.
struct ParsedBlocks<C, T> {
    parse: fn(&ServerConfigurationBlock) -> ParsedBlock<C, T>,
    /// By the address of the block. An entry keeps its block, so no other one
    /// gets the address.
    by_address: HashMap<usize, KnownBlock<C, T>>,
}

struct KnownBlock<C, T> {
    block: Arc<ServerConfigurationBlock>,
    parsed: Arc<ParsedBlock<C, T>>,
}

impl<C, T> ParsedBlocks<C, T> {
    fn get(&mut self, block: &Arc<ServerConfigurationBlock>) -> Arc<ParsedBlock<C, T>> {
        let address = Arc::as_ptr(block).addr();
        if let Some(known) = self.by_address.get(&address) {
            return Arc::clone(&known.parsed);
        }
        // Blocks of replaced configurations, which can have credentials.
        self.by_address
            .retain(|_, known| Arc::strong_count(&known.block) > 1);
        let parsed = Arc::new((self.parse)(block));
        let known = KnownBlock {
            block: Arc::clone(block),
            parsed: Arc::clone(&parsed),
        };
        self.by_address.insert(address, known);
        parsed
    }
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
    /// An event with its parsed configuration block.
    Event(ConfiguredEvent, Arc<ParsedBlock<C, T>>),
    /// A reload has set these targets. No more events follow for others.
    Reloaded(Targets<T>),
}

impl<C: Send + Sync, T: Eq + Hash + Send + Sync> TargetEvents<C, T> {
    /// Takes `events` for the `targets` that each configuration sets. `parse`
    /// reads the block of an event.
    #[must_use]
    pub fn new(
        events: async_channel::Receiver<ConfiguredEvent>,
        targets: Arc<PerConfiguration<Targets<T>>>,
        parse: fn(&ServerConfigurationBlock) -> ParsedBlock<C, T>,
    ) -> Self {
        Self {
            events,
            targets,
            phase: Phase::Start,
            blocks: ParsedBlocks {
                parse,
                by_address: HashMap::new(),
            },
            left: None,
        }
    }

    /// Like [`recv`](Self::recv), but returns `None` once `shutdown` is cancelled
    /// and the events that were queued by then are received.
    pub async fn recv_until(&mut self, shutdown: &CancellationToken) -> Option<TargetEvent<C, T>> {
        if shutdown.is_cancelled() && *self.left.get_or_insert(self.events.len()) == 0 {
            return None;
        }
        let event = {
            let mut received = pin!(self.recv());
            let mut cancelled = pin!(shutdown.cancelled());
            std::future::poll_fn(|context| {
                // The queued events come before the end.
                if let Poll::Ready(event) = received.as_mut().poll(context) {
                    return Poll::Ready(event);
                }
                cancelled.as_mut().poll(context).map(|()| None)
            })
            .await
        };
        if let (Some(left), Some(TargetEvent::Event(..))) = (&mut self.left, &event) {
            *left = left.saturating_sub(1);
        }
        event
    }

    /// Waits for the next event or reload. `None` means that no event can follow.
    pub async fn recv(&mut self) -> Option<TargetEvent<C, T>> {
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
                        self.blocks.by_address.clear();
                        return Some(TargetEvent::Reloaded(current));
                    };
                    let parsed = self.blocks.get(&event.log_config);
                    if reload.current.contains(&parsed.target)
                        || reload.previous.contains(&parsed.target)
                    {
                        return Some(TargetEvent::Event(event, parsed));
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
                    let parsed = self.blocks.get(&event.log_config);
                    if targets.contains(&parsed.target) {
                        return Some(TargetEvent::Event(event, parsed));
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
#[must_use]
pub fn count_received(event: ConfiguredEvent) -> ConfiguredEvent {
    ferric_core::admin::ADMIN_METRICS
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
    config: &ferric_core::config::ServerConfiguration,
    provider_name: &str,
) -> Vec<ferric_core::config::ServerConfigurationBlock> {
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
    config: &ferric_core::config::ServerConfiguration,
    provider_name: &str,
) -> bool {
    !provider_blocks(config, provider_name).is_empty()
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
    use std::task::{Context, Waker};

    use ferric_core::config::{ServerConfigurationDirectiveEntry, ServerConfigurationValue};
    use ferric_core::shutdown::ConfigurationLoad;

    use super::*;
    use crate::{Measurement, MetricEvent, UnsignedOrFloat};

    fn send(channel: &SharedEventChannel, target: &str, name: &'static str) {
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
            measurement: Measurement::Counter(UnsignedOrFloat::U64(1)),
            unit: None,
            description: None,
            trace_context: None,
        });
        let context = ObservabilityContext::new(Arc::new(block));
        channel.sender(&context, "test").send(Arc::new(event));
    }

    fn parse(block: &ServerConfigurationBlock) -> ParsedBlock<(), String> {
        let target = block.get_value("target").unwrap();
        ParsedBlock {
            config: (),
            target: target.as_str().unwrap().to_owned(),
        }
    }

    /// The next event or reload, or `None` if the backend would wait for one.
    fn next(events: &mut TargetEvents<(), String>) -> Option<String> {
        let received = pin!(events.recv());
        match received.poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Pending => None,
            Poll::Ready(received) => Some(match received.unwrap() {
                TargetEvent::Event(event, parsed) => match &*event.event {
                    Event::Metric(metric) => format!("{} to {}", metric.name, parsed.target),
                    Event::Access(_) | Event::Log(_) | Event::Trace(_) => parsed.target.clone(),
                },
                TargetEvent::Reloaded(targets) => format!("reloaded {targets:?}"),
            }),
        }
    }

    // Requirement: each backend warns about the first event that it loses in each configuration.
    #[test]
    fn a_backend_warns_about_lost_events_in_each_configuration() {
        let _loads = crate::CONFIGURATION_LOADS.lock();
        let [console, file] = [(); 2].map(|()| SharedEventChannel::new());
        let context = ObservabilityContext::new(Arc::default());
        let warning = |channel: &SharedEventChannel| channel.sender(&context, "test").drop_warning;

        let first = ConfigurationLoad::begin();
        let console_warning = warning(&console);
        assert!(Arc::ptr_eq(&console_warning, &warning(&console)));
        assert!(!Arc::ptr_eq(&console_warning, &warning(&file)));
        first.accept();

        let second = ConfigurationLoad::begin();
        assert!(!Arc::ptr_eq(&console_warning, &warning(&console)));
        second.accept();
    }

    // Requirement: a shutdown ends a backend after the events that were queued
    // before it, also when others follow.
    #[test]
    fn a_shutdown_leaves_no_queued_event() {
        let _loads = crate::CONFIGURATION_LOADS.lock();
        let sender = SharedEventChannel::new();
        let targets: Arc<PerConfiguration<Targets<String>>> = Arc::default();
        let load = ConfigurationLoad::begin();
        targets.set(Arc::new(["target".to_owned()].into()));
        load.accept();
        let mut events = TargetEvents::new(sender.receiver(), Arc::clone(&targets), parse);
        let shutdown = CancellationToken::new();
        let mut is_event = || match pin!(events.recv_until(&shutdown))
            .poll(&mut Context::from_waker(Waker::noop()))
        {
            Poll::Pending => None,
            Poll::Ready(event) => Some(event.is_some()),
        };

        assert_eq!(is_event(), None);
        send(&sender, "target", "1");
        send(&sender, "target", "2");
        shutdown.cancel();
        assert_eq!(is_event(), Some(true));
        send(&sender, "target", "3");
        assert_eq!(is_event(), Some(true));
        assert_eq!(is_event(), Some(false));
    }

    // Requirement: the events of one block have it parsed once, and a block that is
    // no longer in use does not stay in memory.
    #[test]
    fn a_block_is_parsed_once() {
        let mut blocks = ParsedBlocks {
            parse: |_| ParsedBlock {
                config: (),
                target: (),
            },
            by_address: HashMap::new(),
        };
        let [first, second] = [(); 2].map(|()| Arc::new(ServerConfigurationBlock::default()));
        let parsed = blocks.get(&first);
        assert!(Arc::ptr_eq(&parsed, &blocks.get(&first)));
        assert!(!Arc::ptr_eq(&parsed, &blocks.get(&second)));

        let unused = Arc::downgrade(&first);
        drop(first);
        blocks.get(&Arc::default());
        assert!(unused.upgrade().is_none());
    }

    // Requirement: a reload loses no event that was reported before it was
    // done, and a target that is gone gets none that was reported after it. The
    // target of a refused configuration gets none at all.
    #[test]
    fn a_reload_changes_the_targets_after_the_queued_events() {
        let _loads = crate::CONFIGURATION_LOADS.lock();
        let sender = SharedEventChannel::new();
        let targets: Arc<PerConfiguration<Targets<String>>> = Arc::default();
        let set = |target: &str| targets.set(Arc::new([target.to_owned()].into()));
        let mut events = TargetEvents::new(sender.receiver(), Arc::clone(&targets), parse);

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
