//! Reports backends whose circuits open and close all the time.
//!
//! One log entry says that a backend started to flap and one that it stopped.
//! The single transitions after the first entry are not logged.

use std::sync::Arc;
use std::time::Instant;

use ferric_observability::{
    CompositeEventSink, Event, EventTraceContext, LogAttributeValue, LogEvent, LogLevel,
};

use crate::config::CircuitBreakerConfig;
use crate::types::circuit::{CircuitStatus, CircuitTransition};
use crate::types::flapping::{FlappingStateMap, Stability};
use crate::types::upstream::ResolvedUpstream;

/// Whether a transition is the start or the end of an outage. The failed trials during an
/// outage don't count, so that a long outage does not look like many short ones.
const fn is_start_or_end_of_outage(transition: &CircuitTransition) -> bool {
    match transition {
        CircuitTransition::Opened | CircuitTransition::Closed => true,
        CircuitTransition::HalfOpened { .. } | CircuitTransition::Reopened => false,
    }
}

/// Records a transition of the circuit of `upstream`.
///
/// Returns whether the backend was flapping before, so that the caller does not
/// log the transition. The one that starts it can be the end of an outage, which
/// has to be in the log.
#[must_use]
pub(super) fn record_circuit_transition(
    flapping: Option<&FlappingStateMap>,
    circuit_breaker: &CircuitBreakerConfig,
    upstream: &Arc<ResolvedUpstream>,
    transition: &CircuitTransition,
    now: Instant,
    event_sink: &CompositeEventSink,
    trace_context: Option<EventTraceContext>,
) -> bool {
    let threshold = usize::try_from(circuit_breaker.flapping_transitions).unwrap_or(usize::MAX);
    let Some(flapping) = flapping.filter(|_| threshold > 0) else {
        return false;
    };
    if !is_start_or_end_of_outage(transition) {
        return flapping
            .get(upstream)
            .is_some_and(|state| state.is_flapping(now));
    }
    let window = circuit_breaker.flapping_window;
    let stability = flapping
        .entry(Arc::clone(upstream))
        .or_default()
        .record_transition(threshold, window, now);
    match stability {
        Stability::Stable => false,
        Stability::Flapping => true,
        Stability::StartsToFlap => {
            let (attributes, upstream_id) = crate::upstream::health_upstream_attrs(upstream);
            event_sink.emit(Event::Log(LogEvent {
                level: LogLevel::Warn,
                message: format!(
                    "Upstream {upstream_id} is flapping ({threshold}+ transitions within {window:?})"
                ),
                summary: "Upstream is flapping".into(),
                target: crate::LOG_TARGET,
                attributes,
                trace_context,
            }));
            false
        }
    }
}

/// Logs that `upstream` no longer flaps, once. Every request to it calls this, as
/// the end of the flapping is no transition.
///
/// Returns whether it stopped since the last call.
pub(super) fn report_recovery(
    flapping: Option<&FlappingStateMap>,
    upstream: &Arc<ResolvedUpstream>,
    status: CircuitStatus,
    event_sink: &CompositeEventSink,
    trace_context: Option<&EventTraceContext>,
) -> bool {
    let has_recovered = flapping
        .and_then(|flapping| flapping.get(upstream))
        .is_some_and(|state| state.take_recovery(Instant::now()));
    if has_recovered {
        let (mut attributes, upstream_id) = crate::upstream::health_upstream_attrs(upstream);
        let status = status.label();
        attributes.push((
            "ferric.proxy.upstream.circuit_state",
            LogAttributeValue::StaticStr(status),
        ));
        event_sink.emit(Event::Log(LogEvent {
            level: LogLevel::Info,
            // The transitions that led to this state were not logged.
            message: format!("Upstream {upstream_id} no longer flaps, its circuit is {status}"),
            summary: "Upstream flapping resolved".into(),
            target: crate::LOG_TARGET,
            attributes,
            trace_context: trace_context.cloned(),
        }));
    }
    has_recovered
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn emit_flapping_metric(
    event_sink: &CompositeEventSink,
    upstream: &Arc<ResolvedUpstream>,
    value: u64,
    trace_context: Option<EventTraceContext>,
    metrics_resolved_ip: bool,
) {
    use ferric_observability::{Measurement, MetricEvent, MetricValue};

    let attributes = crate::metrics::backend_metric_attributes(upstream, metrics_resolved_ip);
    event_sink.emit(Event::Metric(MetricEvent {
        name: "ferric.proxy.circuit.flapping",
        attributes,
        measurement: Measurement::Gauge(MetricValue::U64(value)),
        unit: Some("{circuit}"),
        description: Some("Whether an upstream backend is flapping (1 = flapping, 0 = stable)."),
        trace_context,
    }));
}
