//! Circuit breaker implementation for protecting upstream backends.

mod tests;

use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio_util::sync::CancellationToken;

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
/// events when they do. The other public methods only read, but the first one
/// that finds a circuit after a reload adds it to the metrics.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct CircuitBreaker<'a> {
    state: Option<&'a CircuitBreakerStateMap>,
    flapping_state: Option<&'a FlappingStateMap>,
    /// `None` if the circuit breaker is disabled.
    config: Option<&'a CircuitBreakerConfig>,
    event_sink: &'a ferric_observability::CompositeEventSink,
    event_trace_context: Option<ferric_observability::EventTraceContext>,
    metrics_resolved_ip: bool,
    /// The token of the configuration that `event_sink` belongs to.
    configuration: &'a Arc<CancellationToken>,
}

impl<'a> CircuitBreaker<'a> {
    #[inline]
    #[must_use]
    pub(crate) const fn new(
        state: Option<&'a CircuitBreakerStateMap>,
        flapping_state: Option<&'a FlappingStateMap>,
        config: Option<&'a CircuitBreakerConfig>,
        event_sink: &'a ferric_observability::CompositeEventSink,
        event_trace_context: Option<ferric_observability::EventTraceContext>,
        metrics_resolved_ip: bool,
        configuration: &'a Arc<CancellationToken>,
    ) -> Self {
        Self {
            state,
            flapping_state,
            config,
            event_sink,
            event_trace_context,
            metrics_resolved_ip,
            configuration,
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
        let circuit = self.state?.get(upstream)?;
        let refusal = circuit.refusal(config.open_duration)?;
        let is_counted = circuit.is_counted();
        drop(circuit);
        if !is_counted {
            // No request is admitted that would count it after a reload.
            self.count(upstream);
        }
        Some(refusal)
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
                .map(|s| s.is_flapping(Instant::now())),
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
        let circuit = circuits.get(upstream).unwrap_or_else(|| {
            circuits
                .entry(Arc::clone(upstream))
                .or_insert_with(|| {
                    is_new = true;
                    CircuitBreakerState::default()
                })
                .downgrade()
        });
        let admitted = circuit.admit(config);
        let is_counted = circuit.is_counted();
        let status = circuit.status();
        // The events are emitted after the entry is unlocked.
        drop(circuit);

        // It is new, or its last configuration was replaced.
        if !is_counted {
            self.count(upstream);
        }
        let has_recovered = crate::upstream::flapping::report_recovery(
            self.flapping_state,
            upstream,
            status,
            self.event_sink,
            self.event_trace_context.as_ref(),
        );
        // The end of the flapping belongs in the metrics too.
        let mut state_changed = is_new || has_recovered;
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
        let was_flapping = crate::upstream::flapping::record_circuit_transition(
            self.flapping_state,
            config,
            upstream,
            Instant::now(),
            self.event_sink,
            self.event_trace_context.clone(),
        );
        if !was_flapping {
            self.log_transition(config, upstream, transition);
        }
        self.count(upstream);
    }

    fn log_transition(
        &self,
        config: &CircuitBreakerConfig,
        upstream: &Arc<ResolvedUpstream>,
        transition: CircuitTransition,
    ) {
        use ferric_observability::{LogAttributeValue, LogEvent, LogLevel};

        let (mut attributes, upstream_id) = crate::upstream::health_upstream_attrs(upstream);
        let (level, message, summary) = match transition {
            CircuitTransition::Opened => (
                LogLevel::Warn,
                format!(
                    "Upstream {upstream_id} circuit opened after {} failures within {:?}",
                    config.max_fails, config.window
                ),
                "Upstream circuit opened",
            ),
            CircuitTransition::HalfOpened { open_for } => {
                attributes.push((
                    "ferric.proxy.circuit.open_duration_ms",
                    LogAttributeValue::I64(i64::try_from(open_for.as_millis()).unwrap_or(i64::MAX)),
                ));
                (
                    LogLevel::Info,
                    format!(
                        "Upstream {upstream_id} circuit transitioned to half-open after {open_for:?}"
                    ),
                    "Upstream circuit transitioned to half-open",
                )
            }
            CircuitTransition::Reopened => (
                LogLevel::Warn,
                format!("Upstream {upstream_id} circuit reopened after a half-open trial failure"),
                "Upstream circuit reopened after half-open trial failure",
            ),
            CircuitTransition::Closed => (
                LogLevel::Info,
                format!(
                    "Upstream {upstream_id} circuit closed after {} successful half-open request(s)",
                    config.consecutive_passes
                ),
                "Upstream circuit closed",
            ),
        };
        self.event_sink
            .emit(ferric_observability::Event::Log(LogEvent {
                level,
                message,
                summary: summary.into(),
                target: crate::LOG_TARGET,
                attributes,
                trace_context: self.event_trace_context.clone(),
            }));
    }

    /// Moves the circuit to its present state in the metrics that count
    /// circuits by state. Another host or an earlier configuration can have
    /// counted it before.
    fn count(&self, upstream: &Arc<ResolvedUpstream>) {
        let counts = self
            .state
            .and_then(|circuits| circuits.get(upstream))
            .map(|circuit| {
                circuit.count_in(CountedIn {
                    status: circuit.status(),
                    event_sink: self.event_sink.clone(),
                    metrics_resolved_ip: self.metrics_resolved_ip,
                    configuration: Arc::clone(self.configuration),
                })
            });
        let Some((count, previous)) = counts else {
            return;
        };
        let trace_context = self.event_trace_context.as_ref();
        if let Some(previous) = previous {
            emit_count(upstream, &previous, -1, trace_context);
        }
        if let Some(count) = count {
            emit_count(upstream, &count, 1, trace_context);
        }
    }

    /// `upstream_time_secs` is `None` if the time of the backend is unknown. With
    /// a latency threshold, the response then says nothing about the backend,
    /// unless it is a failure by its status.
    ///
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
        // `None` if the latency should decide but is unknown.
        let is_in_time = config.latency_threshold.map_or(Some(true), |threshold| {
            upstream_time_secs.map(|time| Duration::from_secs_f64(time) <= threshold)
        });

        match (is_5xx_failure, is_in_time) {
            (true, _) | (false, Some(false)) => self.record_failure(upstream, admission),
            (false, Some(true)) => self.record_success(upstream, admission),
            // The end of the request frees the slot of a trial.
            (false, None) => false,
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
    event_sink: &ferric_observability::CompositeEventSink,
    upstream: &Arc<ResolvedUpstream>,
    name: &'static str,
    measurement: ferric_observability::Measurement,
    trace_context: Option<ferric_observability::EventTraceContext>,
    metrics_resolved_ip: bool,
) {
    use ferric_observability::{Event, MetricEvent};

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

fn emit_partial_state(
    event_sink: &ferric_observability::CompositeEventSink,
    upstream: &Arc<ResolvedUpstream>,
    state: CircuitStatus,
    change: i64,
    trace_context: Option<ferric_observability::EventTraceContext>,
    metrics_resolved_ip: bool,
) {
    use ferric_observability::{Event, MetricAttributeValue, MetricEvent};

    let mut attributes = crate::metrics::backend_metric_attributes(upstream, metrics_resolved_ip);
    attributes.push((
        "ferric.proxy.upstream.circuit_state",
        MetricAttributeValue::StaticStr(state.label()),
    ));
    event_sink.emit(Event::Metric(MetricEvent {
        name: "ferric.proxy.circuit.partial_state",
        attributes,
        measurement: ferric_observability::Measurement::UpDownCounter(
            ferric_observability::SignedOrFloat::I64(change),
        ),
        unit: Some("{circuit}"),
        description: Some("Number of circuit breakers in each state for each backend."),
        trace_context,
    }));
}

/// Adds the circuit to the metrics as `count` says, or takes it out. The
/// metrics of a configuration that is no longer in use stay as they are.
fn emit_count(
    upstream: &Arc<ResolvedUpstream>,
    count: &CountedIn,
    change: i64,
    trace_context: Option<&ferric_observability::EventTraceContext>,
) {
    let CountedIn {
        status,
        event_sink,
        metrics_resolved_ip,
        configuration,
    } = count;
    if configuration.is_cancelled() {
        return;
    }
    emit_partial_state(
        event_sink,
        upstream,
        *status,
        change,
        trace_context.cloned(),
        *metrics_resolved_ip,
    );
    match status {
        CircuitStatus::Open => emit_circuit_metric(
            event_sink,
            upstream,
            "ferric.proxy.circuit.open_total",
            ferric_observability::Measurement::UpDownCounter(
                ferric_observability::SignedOrFloat::I64(change),
            ),
            trace_context.cloned(),
            *metrics_resolved_ip,
        ),
        CircuitStatus::Closed | CircuitStatus::HalfOpen => {}
    }
}

/// Takes a circuit that no longer exists out of the metrics.
pub(super) fn report_forgotten_circuit(
    upstream: &Arc<ResolvedUpstream>,
    circuit: CircuitBreakerState,
) {
    if let Some(count) = circuit.into_count() {
        emit_count(upstream, &count, -1, None);
    }
}

/// Reports a half-open trial that ended without a result, because it was
/// cancelled or took too long.
fn report_trial_timeout(
    event_sink: &ferric_observability::CompositeEventSink,
    upstream: &Arc<ResolvedUpstream>,
    trace_context: Option<&ferric_observability::EventTraceContext>,
    metrics_resolved_ip: bool,
) {
    let (log_attributes, upstream_id) = crate::upstream::health_upstream_attrs(upstream);
    event_sink.emit(ferric_observability::Event::Log(
        ferric_observability::LogEvent {
            level: ferric_observability::LogLevel::Warn,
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
        "ferric.proxy.circuit.half_open_timeouts",
        ferric_observability::Measurement::Counter(ferric_observability::UnsignedOrFloat::U64(1)),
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
    event_sink: ferric_observability::CompositeEventSink,
    event_trace_context: Option<ferric_observability::EventTraceContext>,
    metrics_resolved_ip: bool,
}

impl<'a> TrialGuard<'a> {
    #[inline]
    #[must_use]
    pub(crate) const fn new(
        circuits: &'a CircuitBreakerStateMap,
        upstream: &'a Arc<ResolvedUpstream>,
        admission: Admission,
        event_sink: ferric_observability::CompositeEventSink,
        event_trace_context: Option<ferric_observability::EventTraceContext>,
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
