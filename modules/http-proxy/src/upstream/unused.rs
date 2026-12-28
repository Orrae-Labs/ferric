//! Forgets backends that are no longer used.
//!
//! The URL of a backend can depend on the request, and then clients decide how
//! many backends there are.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

use dashmap::{DashMap, Entry};
use parking_lot::Mutex;
use rustc_hash::FxBuildHasher;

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

/// How many backends one request looks at. The next requests go on.
const MAX_LOOKED_AT: usize = 10_000;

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
    /// Whether something about the backend still matters from `now` on.
    fn is_needed(self, upstream: &Arc<ResolvedUpstream>, now: Instant) -> bool {
        let has_circuit = self
            .circuits
            .get(upstream)
            .is_some_and(|circuit| !circuit.can_be_forgotten(now));
        // A request that ends late can still count as a failure.
        let is_connected = self
            .connections
            .get(upstream)
            .is_some_and(|tracker| Arc::strong_count(&*tracker) > 1);
        has_circuit
            || is_connected
            || self
                .ewma
                .get(upstream)
                .is_some_and(|data| is_recent(data.last_update, now))
    }

    /// Forgets the backend, except for what a new request has needed since
    /// [`Self::is_needed`].
    fn forget(self, upstream: &Arc<ResolvedUpstream>, now: Instant) {
        if let Some((_, circuit)) = self
            .circuits
            .remove_if(upstream, |_, circuit| circuit.can_be_forgotten(now))
        {
            self.flapping.remove(upstream);
            report_forgotten_circuit(upstream, circuit);
        }
        self.connections
            .remove_if(upstream, |_, tracker| Arc::strong_count(tracker) == 1);
        self.ewma
            .remove_if(upstream, |_, data| !is_recent(data.last_update, now));
    }
}

fn is_recent(last_update: Instant, now: Instant) -> bool {
    now.saturating_duration_since(last_update) < KEEP_UNUSED
}

struct Sweep {
    started_at: Instant,
    /// How many backends it has yet to look at.
    left: usize,
}

/// Knows every backend that [`BackendMemory`] can have, and removes the unused
/// ones now and then.
///
/// The maps cannot be read in parts, so a queue has the backends as well.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct Sweeper {
    /// The backends in `queue`. A clone of the value keeps the backend there.
    known: DashMap<Arc<ResolvedUpstream>, Arc<()>, FxBuildHasher>,
    /// The next backend to look at comes first.
    queue: Mutex<VecDeque<Arc<ResolvedUpstream>>>,
    sweep: Mutex<Sweep>,
}

impl Sweeper {
    pub(crate) fn new() -> Self {
        Self {
            known: DashMap::with_hasher(FxBuildHasher),
            queue: Mutex::default(),
            sweep: Mutex::new(Sweep {
                started_at: Instant::now(),
                left: 0,
            }),
        }
    }

    /// Makes the backends of a request known, and keeps them so until the
    /// result is dropped. A request does this before it changes the memory.
    #[must_use]
    pub(crate) fn hold(&self, upstreams: &[Arc<ResolvedUpstream>]) -> Vec<Arc<()>> {
        upstreams
            .iter()
            .map(|upstream| {
                let known = self.known.get(upstream).as_deref().map(Arc::clone);
                known.unwrap_or_else(|| match self.known.entry(Arc::clone(upstream)) {
                    Entry::Occupied(entry) => Arc::clone(entry.get()),
                    Entry::Vacant(entry) => {
                        let holder = Arc::clone(&*entry.insert(Arc::default()));
                        self.queue.lock().push_back(Arc::clone(upstream));
                        holder
                    }
                })
            })
            .collect()
    }

    /// Every proxied request calls this.
    pub(crate) fn sweep_if_due(&self, memory: BackendMemory<'_>) {
        // Another request is at it if the lock is taken.
        let Some(mut sweep) = self.sweep.try_lock() else {
            return;
        };
        let now = Instant::now();
        if sweep.left == 0 {
            if now.duration_since(sweep.started_at) < SWEEP_INTERVAL {
                return;
            }
            *sweep = Sweep {
                started_at: now,
                left: self.queue.lock().len(),
            };
        }
        let count = sweep.left.min(MAX_LOOKED_AT);
        sweep.left -= count;
        self.look_at(count, memory, now);
        drop(sweep);
    }

    /// Looks at the next `count` backends. Those that are still needed go to
    /// the end of the queue.
    fn look_at(&self, count: usize, memory: BackendMemory<'_>, now: Instant) {
        let (mut backends, can_forget) = {
            let mut queue = self.queue.lock();
            let can_forget = queue.len() > MAX_BACKENDS_KEPT;
            let count = count.min(queue.len());
            let backends: Vec<_> = queue.drain(..count).collect();
            drop(queue);
            (backends, can_forget)
        };
        backends.retain(|upstream| {
            if let Some(circuit) = memory.circuits.get(upstream) {
                circuit.drop_ended_count();
            }
            let is_forgotten = can_forget
                && !memory.is_needed(upstream, now)
                && self
                    .known
                    .remove_if(upstream, |_, holder| Arc::strong_count(holder) == 1)
                    .is_some();
            if is_forgotten {
                memory.forget(upstream, now);
            }
            !is_forgotten
        });
        self.queue.lock().extend(backends);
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
        sweeper: Sweeper,
    }

    impl Default for Sweeper {
        fn default() -> Self {
            Self::new()
        }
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

        /// Sweeps all backends once, and returns in how many steps.
        fn forget_unused(&self, now: Instant) -> usize {
            let count = self.sweeper.queue.lock().len();
            for _ in 0..count.div_ceil(MAX_LOOKED_AT) {
                self.sweeper.look_at(MAX_LOOKED_AT, self.memory(), now);
            }
            count.div_ceil(MAX_LOOKED_AT)
        }

        /// Handles a request to `upstream`. Returns its admission and the
        /// tracker of its connection.
        fn request(&self, upstream: &Arc<ResolvedUpstream>) -> (Admission, Arc<()>) {
            let _held = self.sweeper.hold(std::slice::from_ref(upstream));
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
        maps.forget_unused(Instant::now());
        assert_eq!(maps.lens(), all);

        let later = Instant::now() + KEEP_UNUSED;
        maps.forget_unused(later);
        assert_eq!(maps.lens(), [5; 4]);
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
        maps.forget_unused(in_minutes(9));
        assert_eq!(maps.circuits.len(), MANY + 2);
        maps.forget_unused(in_minutes(69));
        assert_eq!(maps.circuits.len(), MANY + 1);
        assert!(!maps.circuits.contains_key(&half_open));
        maps.forget_unused(in_minutes(71));
        assert_eq!(maps.circuits.len(), 1);
        assert!(maps.circuits.contains_key(&in_trial));
    }

    // Requirement: one request does only a part of the work, and a backend that a
    // request uses at that moment stays known.
    #[test]
    fn a_sweep_of_many_backends_takes_several_requests() {
        let maps = Maps::default();
        for index in 0..MAX_LOOKED_AT * 2 + MANY {
            maps.request(&upstream(&index.to_string()));
        }
        let used = upstream("0");
        let held = maps.sweeper.hold(&[Arc::clone(&used)]);
        let later = Instant::now() + KEEP_UNUSED;
        maps.sweeper.look_at(MAX_LOOKED_AT, maps.memory(), later);
        assert_eq!(maps.lens(), [MAX_LOOKED_AT + MANY + 1; 4]);
        assert_eq!(maps.forget_unused(later), 2);
        assert_eq!(maps.lens(), [1; 4], "the one in use");

        // The request goes on, and its backend is swept after it.
        maps.request(&used);
        drop(held);
        for index in 0..MANY {
            maps.request(&upstream(&index.to_string()));
        }
        assert_eq!(maps.sweeper.queue.lock().len(), MANY);
        maps.forget_unused(Instant::now() + KEEP_UNUSED);
        assert_eq!(maps.lens(), [0; 4]);
        assert!(maps.sweeper.known.is_empty());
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
        maps.forget_unused(later);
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
