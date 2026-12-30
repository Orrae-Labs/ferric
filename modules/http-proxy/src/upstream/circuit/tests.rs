#![cfg(test)]

use std::sync::{Arc, Barrier};
use std::time::Duration;

use ferric_observability::{
    CompositeEventSink, Event, EventSink, LevelStore, MetricAttributeValue,
};

use crate::config::CircuitBreakerConfig;
use crate::types::upstream::ResolvedUpstream;
use crate::upstream::AffinityMap;
use crate::upstream::BackendSet;
use crate::upstream::lb::{LoadBalancerAlgorithmInner, WeightedRoundRobinState};

use super::*;

const LONG: Duration = Duration::from_hours(1);

fn make_upstream(url: &str) -> Arc<ResolvedUpstream> {
    Arc::new(ResolvedUpstream {
        proxy_to: url.to_string(),
        connect_to: None,
        proxy_unix: None,
        inner: crate::types::upstream::UpstreamInner {
            weight: 1,
            mtls: None,
            priority: 0,
            connection_timeout: None,
            idle_timeout: Duration::from_mins(1),
            limit: None,
            settings: Arc::default(),
        },
        dns_status: crate::types::upstream::DnsResolutionStatus::default(),
    })
}

/// A circuit that one failure opens, for `open_duration`.
fn config(open_duration: Duration) -> CircuitBreakerConfig {
    CircuitBreakerConfig {
        max_fails: 1,
        window: LONG,
        open_duration,
        ..CircuitBreakerConfig::default()
    }
}

#[derive(Default)]
struct Recorder(parking_lot::Mutex<Vec<Event>>, Arc<LevelStore>);

impl EventSink for Recorder {
    fn emit(&self, event: Event) {
        self.0.lock().push(event);
    }

    fn levels(&self) -> Option<&Arc<LevelStore>> {
        Some(&self.1)
    }
}

/// One backend with its circuit.
struct Fixture {
    circuits: CircuitBreakerStateMap,
    flapping: FlappingStateMap,
    upstream: Arc<ResolvedUpstream>,
    recorder: Arc<Recorder>,
    sink: CompositeEventSink,
    configuration: Arc<CancellationToken>,
}

impl Fixture {
    fn new() -> Self {
        let recorder = Arc::new(Recorder::default());
        let sink: Arc<dyn EventSink> = recorder.clone();
        Self {
            circuits: Arc::default(),
            flapping: Arc::default(),
            upstream: make_upstream("http://backend"),
            recorder,
            sink: CompositeEventSink::new(vec![sink]),
            configuration: Arc::default(),
        }
    }

    const fn breaker<'a>(&'a self, config: &'a CircuitBreakerConfig) -> CircuitBreaker<'a> {
        CircuitBreaker::new(
            Some(&self.circuits),
            Some(&self.flapping),
            Some(config),
            &self.sink,
            None,
            false,
            &self.configuration,
        )
    }

    fn guard(&self, admission: Admission) -> TrialGuard<'_> {
        TrialGuard::new(
            &self.circuits,
            &self.upstream,
            admission,
            self.sink.clone(),
            None,
            false,
        )
    }

    fn admit(&self, config: &CircuitBreakerConfig) -> Admission {
        self.breaker(config)
            .try_acquire(&self.upstream)
            .result
            .expect("admitted")
    }

    fn refusal(&self, config: &CircuitBreakerConfig) -> Refusal {
        self.breaker(config)
            .try_acquire(&self.upstream)
            .result
            .expect_err("refused")
    }

    fn fail(&self, config: &CircuitBreakerConfig, admission: Admission) -> bool {
        self.breaker(config)
            .record_failure(&self.upstream, admission)
    }

    fn pass(&self, config: &CircuitBreakerConfig, admission: Admission) -> bool {
        self.breaker(config)
            .record_response(&self.upstream, admission, 200, None)
    }

    fn status(&self) -> CircuitStatus {
        self.circuits.get(&self.upstream).expect("circuit").status()
    }

    /// The value of a level, with the given circuit state if it has that
    /// attribute.
    fn level(&self, name: &str, state: Option<&str>) -> u64 {
        let in_state = |value: &MetricAttributeValue| matches!(value, MetricAttributeValue::StaticStr(value) if Some(*value) == state);
        self.recorder
            .1
            .readings()
            .iter()
            .filter(|level| level.metric.name == name)
            .filter(|level| {
                state.is_none() || level.attributes.iter().any(|(_, value)| in_state(value))
            })
            .map(|level| level.amount)
            .sum()
    }

    fn logs(&self, summary: &str) -> usize {
        self.recorder
            .0
            .lock()
            .iter()
            .filter(|event| matches!(event, Event::Log(log) if log.summary == summary))
            .count()
    }
}

#[test]
fn the_circuit_opens_after_max_fails_within_the_window() {
    let fixture = Fixture::new();
    let config = CircuitBreakerConfig {
        max_fails: 2,
        ..config(LONG)
    };
    let admission = fixture.admit(&config);
    assert!(!fixture.fail(&config, admission));
    assert!(fixture.breaker(&config).is_available(&fixture.upstream));
    assert!(fixture.fail(&config, admission));
    assert!(!fixture.breaker(&config).is_available(&fixture.upstream));
    assert_eq!(fixture.refusal(&config), Refusal::CircuitOpen);

    let fixture = Fixture::new();
    let config = CircuitBreakerConfig {
        window: Duration::ZERO,
        ..config
    };
    let admission = fixture.admit(&config);
    for _ in 0..3 {
        assert!(!fixture.fail(&config, admission), "outside of the window");
    }
}

#[test]
fn an_open_circuit_is_skipped_during_selection() {
    let upstreams = [make_upstream("http://backend1"), make_upstream("http://b2")];
    let fixture = Fixture {
        upstream: Arc::clone(&upstreams[0]),
        ..Fixture::new()
    };
    let config = config(LONG);
    let admission = fixture.admit(&config);
    fixture.fail(&config, admission);

    let affinity_map = AffinityMap::new(false);
    let algorithm = LoadBalancerAlgorithmInner::RoundRobin(WeightedRoundRobinState::new());
    let mut backend_set = BackendSet::new(
        &upstreams,
        &algorithm,
        None,
        None,
        None,
        fixture.breaker(&config),
        None,
        None,
        &affinity_map,
        false,
    );
    let selected = backend_set.next_backend().unwrap();
    assert_eq!(selected.upstream, upstreams[1]);
}

#[test]
fn a_trial_closes_or_reopens_the_circuit() {
    let fixture = Fixture::new();
    let config = config(Duration::ZERO);
    let admission = fixture.admit(&config);
    fixture.fail(&config, admission);

    let trial = fixture.breaker(&config).try_acquire(&fixture.upstream);
    assert!(trial.state_changed);
    assert_eq!(fixture.status(), CircuitStatus::HalfOpen);
    assert!(!fixture.breaker(&config).is_available(&fixture.upstream));
    assert_eq!(fixture.refusal(&config), Refusal::TrialSlotBusy);

    assert!(fixture.fail(&config, trial.result.unwrap()));
    assert_eq!(fixture.status(), CircuitStatus::Open);

    let trial = fixture.admit(&config);
    assert!(fixture.pass(&config, trial));
    assert_eq!(fixture.status(), CircuitStatus::Closed);
}

#[test]
fn the_circuit_closes_after_the_configured_number_of_trials() {
    let fixture = Fixture::new();
    let config = CircuitBreakerConfig {
        consecutive_passes: 2,
        ..config(Duration::ZERO)
    };
    let admission = fixture.admit(&config);
    fixture.fail(&config, admission);
    let first = fixture.admit(&config);
    assert!(!fixture.pass(&config, first));
    assert!(!fixture.pass(&config, first), "one trial passes once");
    let second = fixture.admit(&config);
    assert!(fixture.pass(&config, second));
}

// Requirement: a half-open circuit has one trial at a time, whoever asks at the
// same moment, and reports each transition once.
#[test]
fn only_one_of_many_concurrent_requests_gets_the_trial() {
    let config = config(Duration::ZERO);
    for _ in 0..1000 {
        let fixture = Fixture::new();
        let admission = fixture.admit(&config);
        fixture.fail(&config, admission);

        let start = Barrier::new(4);
        let admitted: usize = std::thread::scope(|scope| {
            let requests = [(); 4].map(|()| {
                scope.spawn(|| {
                    start.wait();
                    fixture
                        .breaker(&config)
                        .try_acquire(&fixture.upstream)
                        .result
                        .is_ok()
                })
            });
            requests
                .map(|request| usize::from(request.join().unwrap()))
                .iter()
                .sum()
        });
        assert_eq!(admitted, 1);
        assert_eq!(
            fixture.logs("Upstream circuit transitioned to half-open"),
            1
        );
        assert_eq!(fixture.level("ferric.proxy.circuit.open_total", None), 0);
    }
}

// Requirement: no order of concurrent admissions, results and cancellations
// leaves a circuit that refuses its backend for good, or gauges that are off.
#[test]
fn a_circuit_recovers_from_any_interleaving() {
    let config = CircuitBreakerConfig {
        max_fails: 2,
        ..config(Duration::ZERO)
    };
    let fixture = Fixture::new();
    let trials = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for seed in 0..4_usize {
            let (fixture, config, trials) = (&fixture, &config, &trials);
            scope.spawn(move || {
                for step in 0..5000 {
                    let Ok(admission) = fixture
                        .breaker(config)
                        .try_acquire(&fixture.upstream)
                        .result
                    else {
                        continue;
                    };
                    let is_trial = matches!(admission, Admission::Trial(_));
                    if is_trial {
                        let others = trials.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        assert_eq!(others, 0, "two trials at once");
                        // Before the result, which lets the next trial in.
                        trials.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                    }
                    let guard = fixture.guard(admission);
                    match (seed + step) % 3 {
                        0 => {
                            fixture.fail(config, admission);
                            guard.finish();
                        }
                        1 => {
                            fixture.pass(config, admission);
                            guard.finish();
                        }
                        _ => drop(guard),
                    }
                }
            });
        }
    });

    assert!(fixture.breaker(&config).is_available(&fixture.upstream));
    let status = fixture.status();
    assert_eq!(
        fixture.level("ferric.proxy.circuit.open_total", None),
        u64::from(status == CircuitStatus::Open)
    );
    for state in [
        CircuitStatus::Closed,
        CircuitStatus::Open,
        CircuitStatus::HalfOpen,
    ] {
        assert_eq!(
            fixture.level("ferric.proxy.circuit.partial_state", Some(state.label())),
            u64::from(status == state),
            "{state:?}"
        );
    }
}

// Requirement: only the request that makes the trial decides about it.
#[test]
fn a_request_from_before_the_circuit_opened_does_not_touch_the_trial() {
    let fixture = Fixture::new();
    let config = config(Duration::ZERO);
    let early = fixture.admit(&config);
    fixture.fail(&config, early);
    let trial = fixture.admit(&config);

    assert!(!fixture.pass(&config, early));
    assert!(!fixture.fail(&config, early));
    drop(fixture.guard(early));
    assert_eq!(fixture.status(), CircuitStatus::HalfOpen);
    assert_eq!(fixture.refusal(&config), Refusal::TrialSlotBusy);
    assert_eq!(fixture.logs("Upstream half-open trial timed out"), 0);

    assert!(fixture.pass(&config, trial));
    assert!(!fixture.fail(&config, early), "from an earlier period");
    assert_eq!(fixture.status(), CircuitStatus::Closed);
}

// Requirement: a trial without a result frees its slot, and counts as a timeout
// only if the request was cancelled.
#[test]
fn a_trial_without_a_result_makes_room_for_the_next_one() {
    let fixture = Fixture::new();
    let config = config(Duration::ZERO);
    let admission = fixture.admit(&config);
    fixture.fail(&config, admission);

    fixture.guard(fixture.admit(&config)).finish();
    assert_eq!(fixture.logs("Upstream half-open trial timed out"), 0);

    let cancelled = fixture.admit(&config);
    drop(fixture.guard(cancelled));
    assert_eq!(fixture.logs("Upstream half-open trial timed out"), 1);

    let trial = fixture.admit(&config);
    drop(fixture.guard(cancelled));
    assert_eq!(fixture.refusal(&config), Refusal::TrialSlotBusy);
    assert!(fixture.pass(&config, trial));
}

// Requirement: a trial that does not end cannot keep the backend away from
// everyone, and cannot open the circuit once another request has its slot.
#[test]
fn a_trial_that_takes_too_long_is_replaced() {
    let fixture = Fixture::new();
    let config = config(Duration::ZERO);
    let admission = fixture.admit(&config);
    fixture.fail(&config, admission);

    let slow = fixture.admit(&config);
    assert_eq!(fixture.refusal(&config), Refusal::TrialSlotBusy);
    assert!(!fixture.breaker(&config).is_available(&fixture.upstream));
    std::thread::sleep(Duration::from_millis(1100));

    assert!(fixture.breaker(&config).is_available(&fixture.upstream));
    let next = fixture.admit(&config);
    assert_eq!(fixture.logs("Upstream half-open trial timed out"), 1);
    assert_eq!(fixture.refusal(&config), Refusal::TrialSlotBusy);

    assert!(!fixture.fail(&config, slow));
    drop(fixture.guard(slow));
    assert_eq!(fixture.logs("Upstream half-open trial timed out"), 1);
    assert_eq!(fixture.refusal(&config), Refusal::TrialSlotBusy);
    assert!(fixture.pass(&config, next));
    assert_eq!(fixture.status(), CircuitStatus::Closed);
}

// Requirement: a backend that answers more slowly than the trials are replaced
// can still close its circuit, but only with results of this recovery.
#[test]
fn a_replaced_trial_counts_if_it_succeeds() {
    let fixture = Fixture::new();
    let config = CircuitBreakerConfig {
        consecutive_passes: 2,
        ..config(Duration::ZERO)
    };
    let replace = || {
        std::thread::sleep(Duration::from_millis(1100));
        fixture.admit(&config)
    };
    let closed = fixture.admit(&config);
    fixture.fail(&config, closed);
    let earlier = fixture.admit(&config);
    let failing = replace();
    fixture.fail(&config, failing);
    assert_eq!(fixture.status(), CircuitStatus::Open);

    let first = fixture.admit(&config);
    let second = replace();
    let third = replace();
    for admission in [closed, earlier, earlier, Admission::Unchecked] {
        assert!(!fixture.pass(&config, admission));
    }
    assert!(!fixture.pass(&config, first));
    assert!(!fixture.pass(&config, first), "one trial passes once");
    assert_eq!(fixture.status(), CircuitStatus::HalfOpen);
    assert_eq!(fixture.refusal(&config), Refusal::TrialSlotBusy);
    assert!(fixture.pass(&config, second));
    assert_eq!(fixture.status(), CircuitStatus::Closed);
    assert!(!fixture.fail(&config, third), "from the half-open period");
}

// Requirement: only passes without a failure in between close the circuit.
#[test]
fn a_late_failure_of_a_replaced_trial_starts_the_passes_again() {
    let fixture = Fixture::new();
    let config = CircuitBreakerConfig {
        consecutive_passes: 2,
        ..config(Duration::ZERO)
    };
    let admission = fixture.admit(&config);
    fixture.fail(&config, admission);
    let slow = fixture.admit(&config);
    std::thread::sleep(Duration::from_millis(1100));

    let first = fixture.admit(&config);
    assert!(!fixture.pass(&config, first));
    assert!(!fixture.fail(&config, slow));
    assert_eq!(fixture.status(), CircuitStatus::HalfOpen);
    let second = fixture.admit(&config);
    assert!(!fixture.pass(&config, second), "one pass after the failure");
    let third = fixture.admit(&config);
    assert!(fixture.pass(&config, third));
    assert_eq!(fixture.status(), CircuitStatus::Closed);
}

// Requirement: `open_total` is 1 while the circuit is open and 0 otherwise, and
// `partial_state` counts each circuit in its present state.
#[test]
fn the_gauges_follow_the_circuit() {
    let fixture = Fixture::new();
    let config = config(Duration::ZERO);
    let gauges = || {
        [
            ("ferric.proxy.circuit.open_total", None),
            ("ferric.proxy.circuit.partial_state", Some("closed")),
            ("ferric.proxy.circuit.partial_state", Some("open")),
            ("ferric.proxy.circuit.partial_state", Some("half_open")),
        ]
        .map(|(name, state)| fixture.level(name, state))
    };
    for _ in 0..2 {
        let admission = fixture.admit(&config);
        assert_eq!(gauges(), [0, 1, 0, 0]);
        fixture.fail(&config, admission);
        assert_eq!(gauges(), [1, 0, 1, 0]);
        let trial = fixture.admit(&config);
        assert_eq!(gauges(), [0, 0, 0, 1]);
        fixture.fail(&config, trial);
        assert_eq!(gauges(), [1, 0, 1, 0]);
        let trial = fixture.admit(&config);
        fixture.pass(&config, trial);
        assert_eq!(gauges(), [0, 1, 0, 0]);
    }
}

// Requirement: the metrics of a host never have a circuit twice or less than
// not at all, also if another host moves it, or if it is forgotten.
#[test]
fn a_circuit_leaves_the_gauges_that_have_it() {
    let host = Fixture::new();
    let other_host = Fixture {
        circuits: Arc::clone(&host.circuits),
        ..Fixture::new()
    };
    let config = config(Duration::ZERO);
    let gauges = |fixture: &Fixture| {
        [
            ("ferric.proxy.circuit.open_total", None),
            ("ferric.proxy.circuit.partial_state", Some("open")),
            ("ferric.proxy.circuit.partial_state", Some("half_open")),
        ]
        .map(|(name, state)| fixture.level(name, state))
    };
    let admission = host.admit(&config);
    host.fail(&config, admission);
    assert_eq!(gauges(&host), [1, 1, 0]);
    let trial = other_host.admit(&config);
    assert_eq!([&host, &other_host].map(gauges), [[0; 3], [0, 0, 1]]);
    host.fail(&config, trial);
    assert_eq!([&host, &other_host].map(gauges), [[1, 1, 0], [0; 3]]);

    let (_, circuit) = host.circuits.remove(&host.upstream).expect("circuit");
    drop(circuit);
    assert_eq!([&host, &other_host].map(gauges), [[0; 3]; 2]);
}

// Requirement: the metrics of a new configuration have a circuit from before
// the reload as soon as a request looks at it, whatever its state. Until then,
// the ones that had it still do, so that a target of both has it exactly once.
// A request that outlives its configuration changes it where it is.
#[test]
fn a_reload_does_not_take_circuits_out_of_the_gauges() {
    let gauges = |fixture: &Fixture| {
        [
            ("ferric.proxy.circuit.open_total", None),
            ("ferric.proxy.circuit.partial_state", Some("closed")),
            ("ferric.proxy.circuit.partial_state", Some("open")),
        ]
        .map(|(name, state)| fixture.level(name, state))
    };
    let config = config(LONG);
    let old = Fixture::new();
    let new = Fixture {
        circuits: Arc::clone(&old.circuits),
        ..Fixture::new()
    };
    let unfinished = old.admit(&config);
    old.configuration.cancel();

    // Before and after a request of the new configuration.
    old.admit(&config);
    assert_eq!([&old, &new].map(gauges), [[0, 1, 0], [0; 3]]);
    for _ in 0..2 {
        new.admit(&config);
        assert_eq!([&old, &new].map(gauges), [[0; 3], [0, 1, 0]]);
        old.admit(&config);
    }
    old.fail(&config, unfinished);
    assert_eq!([&old, &new].map(gauges), [[0; 3], [1, 0, 1]]);

    // The circuit stays open during another reload, so nobody is admitted.
    new.configuration.cancel();
    let newest = Fixture {
        circuits: Arc::clone(&old.circuits),
        ..Fixture::new()
    };
    for _ in 0..2 {
        assert!(!newest.breaker(&config).is_available(&newest.upstream));
        assert_eq!([&new, &newest].map(gauges), [[0; 3], [1, 0, 1]]);
    }
}

// Requirement: a circuit that no request needs after a reload leaves the metrics
// a while later, also if nothing is forgotten, and comes back with a request.
#[tokio::test(start_paused = true)]
async fn an_unused_circuit_leaves_the_gauges_after_a_reload() {
    let config = config(LONG);
    let [removed, used] = [Fixture::new(), Fixture::new()];
    for fixture in [&removed, &used] {
        let admission = fixture.admit(&config);
        fixture.fail(&config, admission);
    }
    let open = |fixture: &Fixture| fixture.level("ferric.proxy.circuit.open_total", None);
    removed.configuration.cancel();
    assert_eq!([&removed, &used].map(open), [1, 1]);
    drop_ended_counts(Arc::clone(&removed.circuits)).await;
    drop_ended_counts(Arc::clone(&used.circuits)).await;
    assert_eq!([&removed, &used].map(open), [0, 1]);
    assert_eq!(removed.recorder.1.readings(), []);

    let next = Fixture {
        circuits: Arc::clone(&removed.circuits),
        ..Fixture::new()
    };
    assert!(!next.breaker(&config).is_available(&next.upstream));
    assert_eq!(open(&next), 1);
}

#[test]
fn a_response_counts_as_a_failure_only_as_configured() {
    let threshold = Some(Duration::from_millis(100));
    for (record_5xx, latency_threshold, status, seconds, opens) in [
        (false, None, 500, None, false),
        (true, None, 500, None, true),
        (false, threshold, 200, Some(0.2), true),
        (false, None, 200, Some(5.0), false),
        (false, threshold, 200, Some(0.05), false),
    ] {
        let fixture = Fixture::new();
        let config = CircuitBreakerConfig {
            record_5xx,
            latency_threshold,
            ..config(LONG)
        };
        let admission = fixture.admit(&config);
        let breaker = fixture.breaker(&config);
        breaker.record_response(&fixture.upstream, admission, status, seconds);
        assert_eq!(!breaker.is_available(&fixture.upstream), opens);
    }
}

// Requirement: a trial whose latency is unknown, because of a slow client, does
// not close the circuit of a slow backend. The next request makes the trial.
#[test]
fn a_trial_without_a_known_latency_has_no_result() {
    let fixture = Fixture::new();
    let config = CircuitBreakerConfig {
        latency_threshold: Some(Duration::from_millis(100)),
        record_5xx: true,
        ..config(Duration::ZERO)
    };
    let respond = |admission, status, seconds| {
        fixture
            .breaker(&config)
            .record_response(&fixture.upstream, admission, status, seconds)
    };
    let admission = fixture.admit(&config);
    fixture.fail(&config, admission);

    let trial = fixture.admit(&config);
    assert!(!respond(trial, 200, None));
    assert_eq!(fixture.status(), CircuitStatus::HalfOpen);
    fixture.guard(trial).finish();
    let trial = fixture.admit(&config);
    assert!(respond(trial, 500, None), "the status is known");
    assert_eq!(fixture.status(), CircuitStatus::Open);
    let trial = fixture.admit(&config);
    assert!(respond(trial, 200, Some(0.05)));
    assert_eq!(fixture.status(), CircuitStatus::Closed);
}

#[test]
fn a_disabled_circuit_breaker_ignores_an_open_circuit_and_records_nothing() {
    let fixture = Fixture::new();
    let config = config(LONG);
    let admission = fixture.admit(&config);
    fixture.fail(&config, admission);

    let open = &fixture.upstream;
    let unknown = make_upstream("http://unknown");
    let disabled = CircuitBreaker::new(
        Some(&fixture.circuits),
        None,
        None,
        &fixture.sink,
        None,
        false,
        &fixture.configuration,
    );
    assert!(disabled.is_available(open));
    assert!(disabled.upstream_state(open).is_none());
    assert_eq!(
        disabled.try_acquire(&unknown),
        Acquisition {
            result: Ok(Admission::Unchecked),
            state_changed: false,
        }
    );
    assert!(!disabled.record_failure(&unknown, Admission::Unchecked));
    assert!(!disabled.record_response(&unknown, Admission::Unchecked, 500, None));
    assert_eq!(fixture.circuits.len(), 1);
}

// Requirement (reverse-proxy.md): with the defaults, one outage and the recovery after it are no
// flapping, however many trials fail in between. Three outages within a minute are.
#[test]
fn one_outage_is_no_flapping() {
    let fixture = Fixture::new();
    let config = config(Duration::ZERO);
    let outage = |failed_trials| {
        for _ in 0..=failed_trials {
            let admission = fixture.admit(&config);
            fixture.fail(&config, admission);
        }
        let trial = fixture.admit(&config);
        let breaker = fixture.breaker(&config);
        assert!(breaker.record_response(&fixture.upstream, trial, 200, None));
        assert_eq!(fixture.status(), CircuitStatus::Closed);
    };
    outage(20);
    outage(0);
    assert_eq!(fixture.logs("Upstream is flapping"), 0);
    outage(0);
    assert_eq!(fixture.logs("Upstream is flapping"), 1);
}

// Requirement: once a backend flaps, one warning replaces the logs of its further
// transitions. The end is logged and in the metrics with the next request,
// without a further transition.
#[test]
fn a_flapping_backend_is_logged_once_and_recovers_by_itself() {
    let fixture = Fixture::new();
    let config = CircuitBreakerConfig {
        flapping_transitions: 3,
        flapping_window: Duration::from_millis(500),
        ..config(Duration::ZERO)
    };
    let is_flapping = || {
        let reading = fixture.breaker(&config).upstream_state(&fixture.upstream);
        reading.expect("circuit").is_flapping
    };
    let transitions = || {
        ["Upstream circuit opened", "Upstream circuit closed"].map(|summary| fixture.logs(summary))
    };
    for _ in 0..5 {
        let admission = fixture.admit(&config);
        fixture.fail(&config, admission);
        let trial = fixture.admit(&config);
        let breaker = fixture.breaker(&config);
        assert!(breaker.record_response(&fixture.upstream, trial, 200, None));
    }
    assert_eq!(fixture.logs("Upstream is flapping"), 1);
    assert_eq!(
        fixture.logs("Upstream circuit transitioned to half-open"),
        1
    );
    assert_eq!(transitions(), [2, 1]);
    assert_eq!(is_flapping(), Some(true));
    assert_eq!(fixture.logs("Upstream flapping resolved"), 0);

    std::thread::sleep(config.flapping_window + Duration::from_millis(10));
    assert_eq!(is_flapping(), Some(false));
    let acquisition = fixture.breaker(&config).try_acquire(&fixture.upstream);
    assert!(acquisition.state_changed);
    assert_eq!(fixture.logs("Upstream flapping resolved"), 1);
}
