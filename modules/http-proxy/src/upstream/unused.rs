//! Forgets backends that are no longer used.
//!
//! The URL of a backend can depend on the request, and then clients decide how
//! many backends there are.

use std::sync::Arc;
use std::time::{Duration, Instant};

use ferron_observability::CompositeEventSink;
use parking_lot::Mutex;

use super::circuit::report_forgotten_circuit;
use super::lb::EwmaStateMap;
use crate::types::ConnectionsTrackState;
use crate::types::circuit::CircuitBreakerStateMap;
use crate::types::flapping::FlappingStateMap;
use crate::types::upstream::ResolvedUpstream;

/// How long an unused backend is remembered at least.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) const KEEP_UNUSED: Duration = Duration::from_mins(1);

/// A map with at most as many backends stays as it is. The backends that a
/// configuration names are almost always fewer.
const MAX_BACKENDS_KEPT: usize = 1024;

const SWEEP_INTERVAL: Duration = Duration::from_mins(1);

/// What the proxy remembers about each backend.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
#[derive(Clone, Copy)]
pub(crate) struct BackendMemory<'a> {
    pub circuits: &'a CircuitBreakerStateMap,
    pub flapping: &'a FlappingStateMap,
    pub connections: &'a ConnectionsTrackState,
    pub ewma: &'a EwmaStateMap,
}

impl BackendMemory<'_> {
    /// Removes what is not needed from `now` on. Circuits with a trial and
    /// backends with connections always stay.
    fn forget_unused(self, now: Instant, event_sink: &CompositeEventSink, resolved_ip: bool) {
        if self.circuits.len() > MAX_BACKENDS_KEPT {
            let unused: Vec<Arc<ResolvedUpstream>> = self
                .circuits
                .iter()
                .filter(|circuit| circuit.can_be_forgotten(now))
                .map(|circuit| Arc::clone(circuit.key()))
                .collect();
            for upstream in unused {
                let is_connected = self
                    .connections
                    .get(&upstream)
                    .is_some_and(|tracker| Arc::strong_count(&*tracker) > 1);
                // A request that ends late can still count as a failure.
                if is_connected {
                    continue;
                }
                let Some((_, circuit)) = self
                    .circuits
                    .remove_if(&upstream, |_, circuit| circuit.can_be_forgotten(now))
                else {
                    continue;
                };
                self.flapping.remove(&upstream);
                report_forgotten_circuit(event_sink, &upstream, &circuit, resolved_ip);
            }
        }
        if self.connections.len() > MAX_BACKENDS_KEPT {
            self.connections
                .retain(|_, tracker| Arc::strong_count(tracker) > 1);
        }
        if self.ewma.len() > MAX_BACKENDS_KEPT {
            self.ewma
                .retain(|_, data| now.saturating_duration_since(data.last_update) < KEEP_UNUSED);
        }
    }
}

/// Runs [`BackendMemory::forget_unused`] now and then.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct Sweeper {
    last_sweep: Mutex<Instant>,
}

impl Sweeper {
    pub(crate) fn new() -> Self {
        Self {
            last_sweep: Mutex::new(Instant::now()),
        }
    }

    /// Requests call this, because the circuits count in the metrics of the
    /// hosts whose requests made them.
    pub(crate) fn sweep_if_due(
        &self,
        memory: BackendMemory<'_>,
        event_sink: &CompositeEventSink,
        resolved_ip: bool,
    ) {
        let now = Instant::now();
        {
            // Another request is at it if the lock is taken.
            let Some(mut last_sweep) = self.last_sweep.try_lock() else {
                return;
            };
            if now.duration_since(*last_sweep) < SWEEP_INTERVAL {
                return;
            }
            *last_sweep = now;
        }
        memory.forget_unused(now, event_sink, resolved_ip);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{CircuitBreakerConfig, P2cEwmaParams};
    use crate::types::circuit::{Admission, CircuitBreakerState, CircuitStatus};
    use crate::types::flapping::FlappingState;
    use crate::upstream::lb::p2c_ewma::update_ewma;
    use crate::upstream::lb::selector::get_tracker;

    const MANY: usize = MAX_BACKENDS_KEPT + 100;

    #[derive(Default)]
    struct Maps {
        circuits: CircuitBreakerStateMap,
        flapping: FlappingStateMap,
        connections: ConnectionsTrackState,
        ewma: EwmaStateMap,
    }

    impl Maps {
        const fn memory(&self) -> BackendMemory<'_> {
            BackendMemory {
                circuits: &self.circuits,
                flapping: &self.flapping,
                connections: &self.connections,
                ewma: &self.ewma,
            }
        }

        /// Handles a request to `upstream`. Returns its admission and the
        /// tracker of its connection.
        fn request(&self, upstream: &Arc<ResolvedUpstream>) -> (Admission, Arc<()>) {
            let circuit = self.circuits.entry(Arc::clone(upstream)).or_default();
            let admission = circuit.admit(&at_once()).unwrap().admission;
            drop(circuit);
            self.flapping
                .insert(Arc::clone(upstream), FlappingState::with_threshold(3));
            update_ewma(&self.ewma, upstream, 0.1, &P2cEwmaParams::default());
            (
                admission,
                get_tracker(Some(&self.connections), upstream).unwrap(),
            )
        }

        fn circuit<T>(
            &self,
            upstream: &Arc<ResolvedUpstream>,
            step: impl FnOnce(&CircuitBreakerState) -> T,
        ) -> T {
            step(&self.circuits.get(upstream).unwrap())
        }

        fn lens(&self) -> [usize; 4] {
            [
                self.circuits.len(),
                self.flapping.len(),
                self.connections.len(),
                self.ewma.len(),
            ]
        }
    }

    fn upstream(name: &str) -> Arc<ResolvedUpstream> {
        Arc::new(ResolvedUpstream {
            proxy_to: format!("http://{name}"),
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

    /// The next request after a failure makes the trial.
    fn at_once() -> CircuitBreakerConfig {
        CircuitBreakerConfig {
            max_fails: 1,
            open_duration: Duration::ZERO,
            ..CircuitBreakerConfig::default()
        }
    }

    fn sink() -> CompositeEventSink {
        CompositeEventSink::new(Vec::new())
    }

    // Requirement: clients cannot fill the memory with backends, and cannot
    // make the proxy forget what it needs to know about one.
    #[test]
    fn only_unused_backends_are_forgotten() {
        let maps = Maps::default();
        for index in 0..MANY {
            maps.request(&upstream(&index.to_string()));
        }
        let config = at_once();
        let [open, trial, connected, failing, recovering] =
            ["open", "trial", "connected", "failing", "recovering"].map(upstream);

        let (admission, _) = maps.request(&open);
        maps.circuit(&open, |circuit| circuit.record_failure(admission, &config));
        let (admission, _) = maps.request(&trial);
        maps.circuit(&trial, |circuit| circuit.record_failure(admission, &config));
        maps.request(&trial);
        let (_, connection) = maps.request(&connected);
        let two_fails = CircuitBreakerConfig {
            max_fails: 2,
            window: Duration::from_hours(1),
            ..CircuitBreakerConfig::default()
        };
        let (admission, _) = maps.request(&failing);
        maps.circuit(&failing, |circuit| {
            circuit.record_failure(admission, &two_fails)
        });
        let slow_start = CircuitBreakerConfig {
            slow_start_duration: Duration::MAX,
            ..CircuitBreakerConfig::default()
        };
        let (admission, _) = maps.request(&recovering);
        maps.circuit(&recovering, |circuit| {
            circuit.record_failure(admission, &config)
        });
        let (admission, _) = maps.request(&recovering);
        maps.circuit(&recovering, |circuit| {
            circuit.record_success(admission, &slow_start)
        });

        let all = maps.lens();
        maps.memory().forget_unused(Instant::now(), &sink(), false);
        let [circuits, flapping, _, ewma] = maps.lens();
        assert_eq!([circuits, flapping, ewma], [all[0], all[1], all[3]]);

        let later = Instant::now() + KEEP_UNUSED;
        maps.memory().forget_unused(later, &sink(), false);
        assert_eq!(maps.lens(), [5, 5, 1, 0]);
        assert_eq!(
            maps.circuit(&open, CircuitBreakerState::status),
            CircuitStatus::Open
        );
        assert_eq!(
            maps.circuit(&trial, CircuitBreakerState::status),
            CircuitStatus::HalfOpen
        );
        assert!(maps.circuits.contains_key(&failing));
        assert!(
            maps.circuit(&recovering, CircuitBreakerState::recovered_at)
                .is_some()
        );
        assert_eq!(
            Arc::strong_count(&*maps.connections.get(&connected).unwrap()),
            2
        );
        drop(connection);
    }

    // Requirement: backends that never work do not pile up either, but an open
    // circuit stays for as long as it refuses requests, and well beyond that.
    #[test]
    fn a_circuit_that_is_open_for_long_is_forgotten() {
        let maps = Maps::default();
        let config = CircuitBreakerConfig {
            open_duration: Duration::from_hours(1),
            ..at_once()
        };
        for index in 0..MANY {
            let upstream = upstream(&index.to_string());
            let (admission, _) = maps.request(&upstream);
            maps.circuit(&upstream, |circuit| {
                circuit.record_failure(admission, &config)
            });
        }
        // A trial that was cancelled leaves the circuit half-open.
        let half_open = upstream("half-open");
        let (admission, _) = maps.request(&half_open);
        maps.circuit(&half_open, |circuit| {
            circuit.record_failure(admission, &at_once())
        });
        let (trial, _) = maps.request(&half_open);
        maps.circuit(&half_open, |circuit| circuit.release_trial(trial));
        // A client can take any time for its upload.
        let in_trial = upstream("trial");
        let (admission, _) = maps.request(&in_trial);
        maps.circuit(&in_trial, |circuit| {
            circuit.record_failure(admission, &at_once())
        });
        maps.request(&in_trial);

        let in_minutes = |minutes| Instant::now() + Duration::from_mins(minutes);
        maps.memory().forget_unused(in_minutes(9), &sink(), false);
        assert_eq!(maps.circuits.len(), MANY + 2);
        maps.memory().forget_unused(in_minutes(69), &sink(), false);
        assert_eq!(maps.circuits.len(), MANY + 1);
        assert!(!maps.circuits.contains_key(&half_open));
        maps.memory().forget_unused(in_minutes(71), &sink(), false);
        assert_eq!(maps.circuits.len(), 1);
        assert!(maps.circuits.contains_key(&in_trial));
    }

    // Requirement: a configuration with a usual number of backends keeps what
    // it knows about them, however long they are idle.
    #[test]
    fn a_few_backends_are_never_forgotten() {
        let maps = Maps::default();
        for index in 0..10 {
            maps.request(&upstream(&index.to_string()));
        }
        let later = Instant::now() + Duration::from_hours(1);
        maps.memory().forget_unused(later, &sink(), false);
        assert_eq!(maps.lens(), [10; 4]);
    }

    // Requirement: a late result of a request from before its circuit was
    // forgotten does not count in the new circuit of the backend.
    #[test]
    fn a_new_circuit_does_not_know_old_requests() {
        let config = at_once();
        let old = CircuitBreakerState::default();
        let admission = old.admit(&config).unwrap().admission;
        let new = CircuitBreakerState::default();
        assert_eq!(new.record_failure(admission, &config), None);
        assert_eq!(new.status(), CircuitStatus::Closed);
    }
}
