use std::sync::Arc;

use ferric_core::shutdown::{CONFIGURATION_TOKEN, PerConfiguration};
use tokio_util::sync::CancellationToken;

use crate::sampler::TraceSampler;
use crate::{
    Event, LevelEnd, LevelGuard, LevelMetric, LevelStore, MetricAttributeValue, TraceEvent,
};

/// A sink that receives and processes observability events.
///
/// Implement this trait to create a new observability backend (console,
/// file, OTLP, Prometheus, etc.). The server calls [`emit`](EventSink::emit)
/// for every event that should be processed by this sink.
///
/// Override [`emit_arc`](EventSink::emit_arc) when your sink can work with
/// a shared reference to avoid cloning the full `Event` for multi-sink dispatch.
pub trait EventSink: Send + Sync {
    /// Receive and process a single event.
    fn emit(&self, event: Event);

    /// Emit an event shared via `Arc`. Override this to avoid cloning the full
    /// `Event` when your sink can work with a shared reference. The default
    /// implementation clones the event.
    #[inline]
    fn emit_arc(&self, event: Arc<Event>) {
        let event = Arc::unwrap_or_clone(event);
        self.emit(event);
    }

    /// Returns `true` if this sink processes `Event::Trace` events.
    /// Used to skip expensive trace event construction when no sink will use them.
    #[inline]
    fn processes_traces(&self) -> bool {
        false
    }

    /// Returns `true` if this sink processes `Event::Access` events.
    /// Used to skip expensive header collection when no access log sink is configured.
    #[inline]
    fn processes_access(&self) -> bool {
        false
    }

    /// The levels for the target of this sink, `None` if it has no metrics.
    #[inline]
    fn levels(&self) -> Option<&Arc<LevelStore>> {
        None
    }
}

/// The sinks of the global configuration.
static GLOBAL_SINK: PerConfiguration<Arc<CompositeEventSink>> = PerConfiguration::new();

/// An event sink that dispatches events to multiple inner sinks.
///
/// The composite sink is the per-host event hub. It evaluates trace sampling
/// before dispatching and uses `Arc` wrapping to avoid cloning events when
/// multiple sinks are registered.
#[derive(Clone)]
pub struct CompositeEventSink {
    sinks: Vec<Arc<dyn EventSink>>,
    /// Cached flag: whether any sink processes `Event::Trace` events.
    has_trace_sinks: bool,
    /// Cached flag: whether any sink processes `Event::Access` events.
    has_access_sinks: bool,
    /// Optional trace sampler applied before dispatching trace events.
    trace_sampler: Option<TraceSampler>,
    /// Set for a sink of the global configuration, whose events go to the sink
    /// of the configuration in use once this token is cancelled.
    configuration_token: Option<Arc<CancellationToken>>,
}

impl CompositeEventSink {
    /// Creates the sink of the global configuration that is being loaded.
    ///
    /// Many modules keep it for work that a reload does not stop. After a
    /// reload, their events therefore go to the sinks of the new configuration.
    pub(crate) fn for_global_configuration(
        sinks: Vec<Arc<dyn EventSink>>,
        sampler: Option<TraceSampler>,
    ) -> Arc<Self> {
        let sink = Arc::new(Self {
            configuration_token: Some(CONFIGURATION_TOKEN.load_full()),
            ..Self::with_sampler(sinks, sampler)
        });
        GLOBAL_SINK.set(Arc::clone(&sink));
        sink
    }

    /// The sink that replaces this one, if a reload has replaced it.
    #[inline]
    fn successor(&self) -> Option<Arc<Self>> {
        self.configuration_token
            .as_ref()
            .filter(|token| token.is_cancelled())
            .and_then(|_| GLOBAL_SINK.get())
            .map(|(_, sink)| sink)
    }

    /// This sink, or the one that has replaced it after a reload.
    ///
    /// A [`LevelGuard`] stays with the sinks that it was made for, so a holder
    /// that a reload does not stop has to hold its level again in the new ones.
    #[must_use]
    pub fn in_use(self: &Arc<Self>) -> Arc<Self> {
        self.successor().unwrap_or_else(|| Arc::clone(self))
    }

    /// Holds a part of the level of `metric` in all targets with metrics.
    ///
    /// A level is a fact about the server, so it has no promoted baggage of a
    /// request.
    pub fn hold_level(
        &self,
        metric: &'static LevelMetric,
        attributes: Vec<(&'static str, MetricAttributeValue)>,
        amount: u64,
        end: LevelEnd,
    ) -> LevelGuard {
        let successor = self.successor();
        let sinks = successor.as_ref().map_or(&self.sinks, |sink| &sink.sinks);
        let stores = sinks.iter().filter_map(|sink| sink.levels());
        LevelGuard::new(stores, metric, attributes, amount, end)
    }

    #[inline]
    #[must_use]
    pub fn new(sinks: Vec<Arc<dyn EventSink>>) -> Self {
        let has_trace_sinks = sinks.iter().any(|s| s.processes_traces());
        let has_access_sinks = sinks.iter().any(|s| s.processes_access());
        Self {
            sinks,
            has_trace_sinks,
            has_access_sinks,
            trace_sampler: None,
            configuration_token: None,
        }
    }

    /// Create a new composite sink with an optional trace sampler.
    ///
    /// When a sampler is provided, `Event::Trace` events are evaluated against
    /// it before being dispatched to individual sinks. Events that are not
    /// sampled are silently dropped.
    #[inline]
    #[must_use]
    pub fn with_sampler(sinks: Vec<Arc<dyn EventSink>>, sampler: Option<TraceSampler>) -> Self {
        let has_trace_sinks = sinks.iter().any(|s| s.processes_traces());
        let has_access_sinks = sinks.iter().any(|s| s.processes_access());
        Self {
            sinks,
            has_trace_sinks,
            has_access_sinks,
            trace_sampler: sampler,
            configuration_token: None,
        }
    }

    #[inline]
    pub fn add_sink(&mut self, sink: Arc<dyn EventSink>) {
        if sink.processes_traces() {
            self.has_trace_sinks = true;
        }
        if sink.processes_access() {
            self.has_access_sinks = true;
        }
        self.sinks.push(sink);
    }

    /// Return a copy of this sink that uses `sampler` for trace sampling.
    ///
    /// Lets callers reuse an already-resolved sink while swapping in
    /// host-specific sampling. Passing `None` disables sampling.
    #[inline]
    #[must_use]
    pub fn with_trace_sampler(&self, sampler: Option<TraceSampler>) -> Self {
        Self {
            sinks: self.sinks.clone(),
            has_trace_sinks: self.has_trace_sinks,
            has_access_sinks: self.has_access_sinks,
            trace_sampler: sampler,
            configuration_token: self.configuration_token.clone(),
        }
    }

    /// Returns `true` if at least one sink processes trace events.
    /// When `false`, callers can skip expensive trace event construction.
    #[inline]
    #[must_use]
    pub fn has_trace_sinks(&self) -> bool {
        self.successor()
            .map_or(self.has_trace_sinks, |sink| sink.has_trace_sinks)
    }

    /// Returns `true` if at least one sink processes access log events.
    /// When `false`, callers can skip expensive header collection for access logging.
    #[inline]
    #[must_use]
    pub fn has_access_sinks(&self) -> bool {
        self.successor()
            .map_or(self.has_access_sinks, |sink| sink.has_access_sinks)
    }

    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.successor()
            .map_or_else(|| self.sinks.is_empty(), |sink| sink.sinks.is_empty())
    }

    /// The sampler of this sink, which [`emit`](Self::emit) uses also after a
    /// reload.
    #[inline]
    #[must_use]
    pub const fn trace_sampler(&self) -> Option<&TraceSampler> {
        self.trace_sampler.as_ref()
    }

    /// Returns `false` if the trace sampler dropped the event, and `true`
    /// otherwise, even without a sink.
    #[inline]
    #[expect(
        clippy::must_use_candidate,
        reason = "emitting is a side effect; most callers ignore the sampling outcome"
    )]
    pub fn emit(&self, event: Event) -> bool {
        if let Event::Trace(ref trace_event) = event
            && let Some(sampler) = &self.trace_sampler
        {
            let should_sample = match trace_event {
                TraceEvent::StartSpan {
                    trace_context,
                    parent,
                    builder_attributes,
                    ..
                } => {
                    let trace_id = trace_context.as_ref().map(|tc| &tc.trace_id);
                    let parent_ref = parent.as_ref();
                    let attrs: Vec<(&str, &crate::TraceAttributeValue)> = builder_attributes
                        .iter()
                        .map(|(k, v)| (k.as_ref(), v))
                        .collect();
                    sampler.should_sample(parent_ref, trace_id, &attrs)
                }
                TraceEvent::EndSpan { .. } => true, // Observability backends would discard it if StartSpan isn't sent...
            };
            if !should_sample {
                return false;
            }
        }

        let successor = self.successor();
        let sinks = successor.as_ref().map_or(&self.sinks, |sink| &sink.sinks);
        match sinks.as_slice() {
            [] => {}
            [sink] => {
                sink.emit(event);
            }
            _ => {
                // For multiple sinks, wrap in Arc so each sink can choose to clone or consume
                let event = Arc::new(event);
                for sink in sinks {
                    sink.emit_arc(Arc::clone(&event));
                }
            }
        }
        true
    }
}

impl Default for CompositeEventSink {
    #[inline]
    fn default() -> Self {
        Self::new(vec![])
    }
}
