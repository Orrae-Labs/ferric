//! Circuit breaker implementation for protecting upstream backends.

mod tests;

use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::config::CircuitBreakerConfig;
use crate::types::circuit::{
    Admission, CircuitBreakerState, CircuitBreakerStateMap, CircuitReading, CircuitStatus,
    CircuitTransition, CountedIn, Refusal,
};
use crate::types::flapping::FlappingStateMap;
use crate::types::upstream::ResolvedUpstream;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Acquisition {
    pub result: Result<Admission, Refusal>,
    pub state_changed: bool,
}

/// A view over the circuit-breaker state and configuration for one request.
///
/// `try_acquire` and the `record_*` methods can move the circuit, and emit
/// events when they do. The other public methods only read.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct CircuitBreaker<'a> {
    state: Option<&'a CircuitBreakerStateMap>,
    flapping_state: Option<&'a FlappingStateMap>,
    /// `None` if the circuit breaker is disabled.
    config: Option<&'a CircuitBreakerConfig>,
    event_sink: &'a ferron_observability::CompositeEventSink,
    event_trace_context: Option<ferron_observability::EventTraceContext>,
    metrics_resolved_ip: bool,
}

impl<'a> CircuitBreaker<'a> {
    #[inline]
    #[must_use]
    pub(crate) const fn new(
        state: Option<&'a CircuitBreakerStateMap>,
        flapping_state: Option<&'a FlappingStateMap>,
        config: Option<&'a CircuitBreakerConfig>,
        event_sink: &'a ferron_observability::CompositeEventSink,
        event_trace_context: Option<ferron_observability::EventTraceContext>,
        metrics_resolved_ip: bool,
    ) -> Self {
        Self {
            state,
            flapping_state,
            config,
            event_sink,
            event_trace_context,
            metrics_resolved_ip,
        }
    }

    #[inline]
    #[must_use]
    pub(super) const fn state(&self) -> Option<&'a CircuitBreakerStateMap> {
        self.state
    }

    #[inline]
    #[must_use]
    pub(super) fn slow_start_duration(&self) -> Duration {
        self.config
            .map_or(Duration::ZERO, |config| config.slow_start_duration)
    }

    #[inline]
    #[must_use]
    pub(super) fn is_available(&self, upstream: &Arc<ResolvedUpstream>) -> bool {
        self.refusal(upstream).is_none()
    }

    fn refusal(&self, upstream: &Arc<ResolvedUpstream>) -> Option<Refusal> {
        let config = self.config?;
        self.state?.get(upstream)?.refusal(config.open_duration)
    }

    /// `None` if the circuit breaker is disabled or has no entry for the
    /// upstream.
    #[inline]
    #[must_use]
    pub(super) fn upstream_state(
        &self,
        upstream: &Arc<ResolvedUpstream>,
    ) -> Option<CircuitReading> {
        let config = self.config?;
        let status = self.state?.get(upstream)?.status();
        Some(CircuitReading {
            status,
            is_flapping: (config.flapping_transitions > 0)
                .then_some(self.flapping_state)
                .flatten()
                .and_then(|s| s.get(upstream))
                .map(|s| s.is_flapping()),
        })
    }

    #[inline]
    #[must_use]
    pub(super) fn try_acquire(&self, upstream: &Arc<ResolvedUpstream>) -> Acquisition {
        let (Some(config), Some(circuits)) = (self.config, self.state) else {
            return Acquisition {
                result: Ok(Admission::Unchecked),
                state_changed: false,
            };
        };

        let mut is_new = false;
        // The events are emitted after the entry is unlocked.
        let admitted = circuits
            .get(upstream)
            .unwrap_or_else(|| {
                circuits
                    .entry(Arc::clone(upstream))
                    .or_insert_with(|| {
                        is_new = true;
                        CircuitBreakerState::default()
                    })
                    .downgrade()
            })
            .admit(config);

        if is_new {
            // The circuit counts as closed until the first transition.
            self.emit_status_change(upstream, None, CircuitStatus::Closed);
        }
        let mut state_changed = is_new;
        let result = admitted.map(|admitted| {
            if admitted.replaced_trial {
                report_trial_timeout(
                    self.event_sink,
                    upstream,
                    self.event_trace_context.as_ref(),
                    self.metrics_resolved_ip,
                );
            }
            if let Some(transition) = admitted.transition {
                state_changed = true;
                self.report(config, upstream, transition);
            }
            admitted.admission
        });
        Acquisition {
            result,
            state_changed,
        }
    }

    /// Emits the events for a transition of the circuit.
    fn report(
        &self,
        config: &CircuitBreakerConfig,
        upstream: &Arc<ResolvedUpstream>,
        transition: CircuitTransition,
    ) {
        use ferron_observability::{LogAttributeValue, LogEvent, LogLevel};

        crate::upstream::flapping::record_circuit_transition(
            self.flapping_state,
            config,
            upstream,
            Instant::now(),
            self.event_sink,
            self.event_trace_context.clone(),
        );

        let (mut attributes, upstream_id) = crate::upstream::health_upstream_attrs(upstream);
        let (old, new, level, message, summary) = match transition {
            CircuitTransition::Opened => (
                CircuitStatus::Closed,
                CircuitStatus::Open,
                LogLevel::Warn,
                format!(
                    "Upstream {upstream_id} circuit opened after {} failures within {:?}",
                    config.max_fails, config.window
                ),
                "Upstream circuit opened",
            ),
            CircuitTransition::HalfOpened { open_for } => {
                attributes.push((
                    "ferron.proxy.circuit.open_duration_ms",
                    LogAttributeValue::I64(i64::try_from(open_for.as_millis()).unwrap_or(i64::MAX)),
                ));
                (
                    CircuitStatus::Open,
                    CircuitStatus::HalfOpen,
                    LogLevel::Info,
                    format!(
                        "Upstream {upstream_id} circuit transitioned to half-open after {open_for:?}"
                    ),
                    "Upstream circuit transitioned to half-open",
                )
            }
            CircuitTransition::Reopened => (
                CircuitStatus::HalfOpen,
                CircuitStatus::Open,
                LogLevel::Warn,
                format!("Upstream {upstream_id} circuit reopened after a half-open trial failure"),
                "Upstream circuit reopened after half-open trial failure",
            ),
            CircuitTransition::Closed => (
                CircuitStatus::HalfOpen,
                CircuitStatus::Closed,
                LogLevel::Info,
                format!(
                    "Upstream {upstream_id} circuit closed after {} successful half-open request(s)",
                    config.consecutive_passes
                ),
                "Upstream circuit closed",
            ),
        };
        self.event_sink
            .emit(ferron_observability::Event::Log(LogEvent {
                level,
                message,
                summary: summary.into(),
                target: crate::LOG_TARGET,
                attributes,
                trace_context: self.event_trace_context.clone(),
            }));
        self.emit_status_change(upstream, Some(old), new);
    }

    /// Emits the metrics that count circuits by status. `old` is `None` for a
    /// new circuit.
    fn emit_status_change(
        &self,
        upstream: &Arc<ResolvedUpstream>,
        old: Option<CircuitStatus>,
        new: CircuitStatus,
    ) {
        if let Some(circuit) = self.state.and_then(|circuits| circuits.get(upstream)) {
            circuit.set_counted_in(CountedIn {
                event_sink: self.event_sink.downgrade(),
                metrics_resolved_ip: self.metrics_resolved_ip,
            });
        }
        emit_circuit_transition_metric(
            self.event_sink,
            upstream,
            old,
            new,
            self.event_trace_context.clone(),
            self.metrics_resolved_ip,
        );
        let change = match (old, new) {
            (Some(CircuitStatus::Open), CircuitStatus::Closed | CircuitStatus::HalfOpen) => -1,
            (None | Some(CircuitStatus::Closed | CircuitStatus::HalfOpen), CircuitStatus::Open) => {
                1
            }
            (Some(CircuitStatus::Open), CircuitStatus::Open)
            | (
                None | Some(CircuitStatus::Closed | CircuitStatus::HalfOpen),
                CircuitStatus::Closed | CircuitStatus::HalfOpen,
            ) => return,
        };
        emit_circuit_metric(
            self.event_sink,
            upstream,
            "ferron.proxy.circuit.open_total",
            ferron_observability::Measurement::UpDownCounter(
                ferron_observability::SignedOrFloat::I64(change),
            ),
            self.event_trace_context.clone(),
            self.metrics_resolved_ip,
        );
    }

    /// Returns whether the circuit changed, like [`Self::record_failure`].
    pub(crate) fn record_response(
        &self,
        upstream: &Arc<ResolvedUpstream>,
        admission: Admission,
        status: u16,
        upstream_time_secs: Option<f64>,
    ) -> bool {
        let Some(config) = self.config else {
            return false;
        };
        let is_5xx_failure = config.record_5xx && (500..600).contains(&status);
        let is_latency_failure = config.latency_threshold.is_some_and(|threshold| {
            upstream_time_secs.is_some_and(|t| Duration::from_secs_f64(t) > threshold)
        });

        if is_5xx_failure || is_latency_failure {
            self.record_failure(upstream, admission)
        } else {
            self.record_success(upstream, admission)
        }
    }

    /// Records a failed request, admitted by [`Self::try_acquire`].
    ///
    /// Returns whether the circuit changed.
    pub(crate) fn record_failure(
        &self,
        upstream: &Arc<ResolvedUpstream>,
        admission: Admission,
    ) -> bool {
        self.record(upstream, |config, circuit| {
            circuit.record_failure(admission, config)
        })
    }

    /// Returns whether this success closed the circuit.
    fn record_success(&self, upstream: &Arc<ResolvedUpstream>, admission: Admission) -> bool {
        self.record(upstream, |config, circuit| {
            circuit.record_success(admission, config)
        })
    }

    fn record(
        &self,
        upstream: &Arc<ResolvedUpstream>,
        step: impl FnOnce(&CircuitBreakerConfig, &CircuitBreakerState) -> Option<CircuitTransition>,
    ) -> bool {
        let (Some(config), Some(circuits)) = (self.config, self.state) else {
            return false;
        };
        // The events are emitted after the entry is unlocked.
        let transition = circuits
            .get(upstream)
            .and_then(|circuit| step(config, &circuit));
        if let Some(transition) = transition {
            self.report(config, upstream, transition);
        }
        transition.is_some()
    }
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn emit_circuit_metric(
    event_sink: &ferron_observability::CompositeEventSink,
    upstream: &Arc<ResolvedUpstream>,
    name: &'static str,
    measurement: ferron_observability::Measurement,
    trace_context: Option<ferron_observability::EventTraceContext>,
    metrics_resolved_ip: bool,
) {
    use ferron_observability::{Event, MetricEvent};

    let attributes = crate::metrics::backend_metric_attributes(upstream, metrics_resolved_ip);
    event_sink.emit(Event::Metric(MetricEvent {
        name,
        attributes,
        measurement,
        unit: Some("{circuit}"),
        description: Some("Circuit breaker state and transitions for upstream backends."),
        trace_context,
    }));
}

fn emit_circuit_transition_metric(
    event_sink: &ferron_observability::CompositeEventSink,
    upstream: &Arc<ResolvedUpstream>,
    old_state: Option<CircuitStatus>,
    new_state: CircuitStatus,
    trace_context: Option<ferron_observability::EventTraceContext>,
    metrics_resolved_ip: bool,
) {
    let emit = |state, change, trace_context| {
        emit_partial_state(
            event_sink,
            upstream,
            state,
            change,
            trace_context,
            metrics_resolved_ip,
        );
    };
    if let Some(old_state) = old_state {
        emit(old_state, -1, trace_context.clone());
    }
    emit(new_state, 1, trace_context);
}

fn emit_partial_state(
    event_sink: &ferron_observability::CompositeEventSink,
    upstream: &Arc<ResolvedUpstream>,
    state: CircuitStatus,
    change: i64,
    trace_context: Option<ferron_observability::EventTraceContext>,
    metrics_resolved_ip: bool,
) {
    use ferron_observability::{Event, MetricAttributeValue, MetricEvent};

    let mut attributes = crate::metrics::backend_metric_attributes(upstream, metrics_resolved_ip);
    attributes.push((
        "ferron.proxy.upstream.circuit_state",
        MetricAttributeValue::StaticStr(state.label()),
    ));
    event_sink.emit(Event::Metric(MetricEvent {
        name: "ferron.proxy.circuit.partial_state",
        attributes,
        measurement: ferron_observability::Measurement::UpDownCounter(
            ferron_observability::SignedOrFloat::I64(change),
        ),
        unit: Some("{circuit}"),
        description: Some("Number of circuit breakers in each state for each backend."),
        trace_context,
    }));
}

/// Takes a circuit that no longer exists out of the metrics, in the sink that
/// got its last change. After a reload, that sink can be gone, and `event_sink`
/// gets the event.
pub(super) fn report_forgotten_circuit(
    event_sink: &ferron_observability::CompositeEventSink,
    upstream: &Arc<ResolvedUpstream>,
    circuit: &CircuitBreakerState,
    metrics_resolved_ip: bool,
) {
    let counted_in = circuit.counted_in();
    let metrics_resolved_ip = counted_in
        .as_ref()
        .map_or(metrics_resolved_ip, |counted_in| {
            counted_in.metrics_resolved_ip
        });
    let own_sink = counted_in.and_then(|counted_in| counted_in.event_sink.upgrade());
    let event_sink = own_sink.as_ref().unwrap_or(event_sink);

    let status = circuit.status();
    emit_partial_state(event_sink, upstream, status, -1, None, metrics_resolved_ip);
    match status {
        CircuitStatus::Open => emit_circuit_metric(
            event_sink,
            upstream,
            "ferron.proxy.circuit.open_total",
            ferron_observability::Measurement::UpDownCounter(
                ferron_observability::SignedOrFloat::I64(-1),
            ),
            None,
            metrics_resolved_ip,
        ),
        CircuitStatus::Closed | CircuitStatus::HalfOpen => {}
    }
}

/// Reports a half-open trial that ended without a result, because it was
/// cancelled or took too long.
fn report_trial_timeout(
    event_sink: &ferron_observability::CompositeEventSink,
    upstream: &Arc<ResolvedUpstream>,
    trace_context: Option<&ferron_observability::EventTraceContext>,
    metrics_resolved_ip: bool,
) {
    let (log_attributes, upstream_id) = crate::upstream::health_upstream_attrs(upstream);
    event_sink.emit(ferron_observability::Event::Log(
        ferron_observability::LogEvent {
            level: ferron_observability::LogLevel::Warn,
            message: format!("Upstream {upstream_id} half-open trial timed out, releasing slot"),
            summary: "Upstream half-open trial timed out".into(),
            target: crate::LOG_TARGET,
            attributes: log_attributes,
            trace_context: trace_context.cloned(),
        },
    ));
    emit_circuit_metric(
        event_sink,
        upstream,
        "ferron.proxy.circuit.half_open_timeouts",
        ferron_observability::Measurement::Counter(ferron_observability::UnsignedOrFloat::U64(1)),
        trace_context.cloned(),
        metrics_resolved_ip,
    );
}

/// Frees the trial slot that a request holds when the request ends without a
/// result for the circuit, also when it is cancelled.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct TrialGuard<'a> {
    circuits: &'a CircuitBreakerStateMap,
    upstream: &'a Arc<ResolvedUpstream>,
    admission: Admission,
    is_request_over: bool,
    event_sink: ferron_observability::CompositeEventSink,
    event_trace_context: Option<ferron_observability::EventTraceContext>,
    metrics_resolved_ip: bool,
}

impl<'a> TrialGuard<'a> {
    #[inline]
    #[must_use]
    pub(crate) const fn new(
        circuits: &'a CircuitBreakerStateMap,
        upstream: &'a Arc<ResolvedUpstream>,
        admission: Admission,
        event_sink: ferron_observability::CompositeEventSink,
        event_trace_context: Option<ferron_observability::EventTraceContext>,
        metrics_resolved_ip: bool,
    ) -> Self {
        Self {
            circuits,
            upstream,
            admission,
            is_request_over: false,
            event_sink,
            event_trace_context,
            metrics_resolved_ip,
        }
    }

    /// Ends the guard of a request that was not cancelled. A trial without a
    /// result, for example because no connection was free, is freed without
    /// a report.
    #[inline]
    pub(crate) fn finish(mut self) {
        self.is_request_over = true;
    }
}

impl Drop for TrialGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        match self.admission {
            Admission::Trial(_) => {}
            Admission::Unchecked | Admission::Closed(_) => return,
        }
        let was_held = self
            .circuits
            .get(self.upstream)
            .is_some_and(|circuit| circuit.release_trial(self.admission));
        if was_held && !self.is_request_over {
            report_trial_timeout(
                &self.event_sink,
                self.upstream,
                self.event_trace_context.as_ref(),
                self.metrics_resolved_ip,
            );
        }
    }
}
