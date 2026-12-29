use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use tokio_util::sync::CancellationToken;

use crate::config::CircuitBreakerConfig;
use crate::upstream::unused::KEEP_UNUSED;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CircuitStatus {
    Closed,
    Open,
    HalfOpen,
}

impl CircuitStatus {
    /// The value of the `ferric.proxy.circuit.state` gauge.
    #[inline]
    #[must_use]
    pub(crate) const fn code(self) -> u8 {
        match self {
            Self::Closed => 0,
            Self::Open => 1,
            Self::HalfOpen => 2,
        }
    }

    #[inline]
    #[must_use]
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Closed => "closed",
            Self::Open => "open",
            Self::HalfOpen => "half_open",
        }
    }
}

/// What the circuit breaker knew about one backend at one moment.
#[derive(Clone, Copy, Debug)]
pub struct CircuitReading {
    pub status: CircuitStatus,
    /// `None` when flapping detection is off or has no entry for the backend.
    pub is_flapping: Option<bool>,
}

/// Why the circuit breaker keeps a request away from a backend.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum Refusal {
    CircuitOpen,
    /// The circuit is half-open and another request holds its trial slot.
    TrialSlotBusy,
}

/// Names one closed period or one half-open trial of one circuit. No other
/// circuit has the same one, also not a later circuit of the same backend.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct Ticket(u64);

impl Ticket {
    fn next() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        Self(NEXT.fetch_add(1, Ordering::Relaxed))
    }
}

/// How the circuit breaker let a request through.
///
/// The result of the request counts only while the closed or half-open period
/// that it was admitted in lasts, and a failure of a trial only while the trial
/// has its slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum Admission {
    /// The circuit breaker is disabled.
    Unchecked,
    Closed(Ticket),
    /// The request holds the trial slot of the half-open circuit.
    Trial(Ticket),
}

/// The least time that a trial gets before another request may take its place,
/// also if `open_duration` is shorter.
const MIN_TRIAL_TIME: Duration = Duration::from_secs(1);

/// A request that the circuit breaker let through.
#[derive(Clone, Copy, Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct Admitted {
    pub admission: Admission,
    pub transition: Option<CircuitTransition>,
    /// Whether the request took the trial slot of one that took too long.
    pub replaced_trial: bool,
}

/// A change of the status of a circuit, for the events that report it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum CircuitTransition {
    /// Failures opened a closed circuit.
    Opened,
    HalfOpened {
        /// How long the circuit was open.
        open_for: Duration,
    },
    /// The half-open trial failed.
    Reopened,
    /// Enough half-open trials passed.
    Closed,
}

/// The latest failures of a closed circuit, oldest first.
///
/// Hosts that share the backend can have different limits. The history is long
/// enough for all of them.
#[derive(Debug, Default)]
struct RecentFailures {
    times: VecDeque<Instant>,
    /// The highest `max_fails` so far.
    max_fails: usize,
    /// The longest `window` so far.
    window: Duration,
}

impl RecentFailures {
    /// Adds a failure at `now`. Returns whether it is one too many for `config`.
    fn add(&mut self, now: Instant, config: &CircuitBreakerConfig) -> bool {
        let max_fails = usize::try_from(config.max_fails)
            .unwrap_or(usize::MAX)
            .max(1);
        self.max_fails = self.max_fails.max(max_fails);
        self.window = self.window.max(config.window);
        self.times.push_back(now);
        while self.times.len() > self.max_fails
            || self
                .times
                .front()
                .is_some_and(|oldest| now.duration_since(*oldest) > self.window)
        {
            self.times.pop_front();
        }
        max_fails == 1
            || self
                .times
                .iter()
                .rev()
                .nth(max_fails - 1)
                .is_some_and(|first| now.duration_since(*first) < config.window)
    }
}

#[derive(Debug)]
enum Phase {
    Closed {
        period: Ticket,
        recent_failures: RecentFailures,
        /// When the circuit closed again. The slow start lasts for the
        /// configured time from then on.
        recovered_at: Option<Instant>,
    },
    Open {
        opened_at: Instant,
    },
    HalfOpen {
        passes: u64,
        /// The trial in progress.
        trial: Option<Trial>,
        /// Trials that lost their slot, and whose requests still run.
        replaced: Vec<Ticket>,
    },
}

impl Phase {
    const fn status(&self) -> CircuitStatus {
        match self {
            Self::Closed { .. } => CircuitStatus::Closed,
            Self::Open { .. } => CircuitStatus::Open,
            Self::HalfOpen { .. } => CircuitStatus::HalfOpen,
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct Trial {
    ticket: Ticket,
    started_at: Instant,
}

impl Trial {
    /// Whether the trial still keeps other requests away. A request without
    /// an end, such as a slow upload, must not do so forever.
    fn is_in_time(self, open_duration: Duration) -> bool {
        self.started_at.elapsed() < open_duration.max(MIN_TRIAL_TIME)
    }
}

/// How long an open circuit stays after the time when a request may try the
/// backend again.
const KEEP_OPEN: Duration = Duration::from_mins(10);

/// Where and how the metrics count a circuit. They have it in one state, in one
/// sink, until another count replaces this one.
#[derive(Clone)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct CountedIn {
    pub status: CircuitStatus,
    pub event_sink: ferric_observability::CompositeEventSink,
    pub metrics_resolved_ip: bool,
    /// The token of the configuration that `event_sink` belongs to. The metrics
    /// start anew with the next one, and do not have the circuit then.
    pub configuration: Arc<CancellationToken>,
}

struct Circuit {
    phase: Phase,
    /// Until when the circuit must stay, also if no request comes.
    needed_until: Instant,
    /// Where the metrics count the circuit.
    counted_in: Option<CountedIn>,
}

impl Circuit {
    fn keep_for(&mut self, time: Duration) {
        // The sum overflows for the longest times that a directive can set.
        let time = time.min(Duration::from_hours(24 * 365));
        self.needed_until = self.needed_until.max(Instant::now() + time);
    }

    /// Keeps a circuit that is not closed until long after the next trial is
    /// due.
    fn keep_until_retried(&mut self, config: &CircuitBreakerConfig) {
        self.keep_for(
            config
                .open_duration
                .saturating_add(KEEP_OPEN)
                .max(config.flapping_window),
        );
    }

    /// Whether `admission` is for the trial in progress.
    fn holds_trial(&self, admission: Admission) -> bool {
        match (&self.phase, admission) {
            (Phase::HalfOpen { trial, .. }, Admission::Trial(ticket)) => {
                trial.is_some_and(|trial| trial.ticket == ticket)
            }
            (Phase::HalfOpen { .. }, Admission::Unchecked | Admission::Closed(_))
            | (Phase::Closed { .. } | Phase::Open { .. }, _) => false,
        }
    }

    /// Takes the trial of `admission` out of those that lost their slot.
    /// Returns whether it was one of them.
    fn take_replaced(&mut self, admission: Admission) -> bool {
        let (Phase::HalfOpen { replaced, .. }, Admission::Trial(ticket)) =
            (&mut self.phase, admission)
        else {
            return false;
        };
        let index = replaced.iter().position(|other| *other == ticket);
        index.map(|index| replaced.swap_remove(index)).is_some()
    }
}

/// The circuit of one backend.
///
/// Every step takes the lock once, so that requests that arrive together see
/// one order of the steps. The lock never leaves these methods.
#[cfg_attr(
    not(feature = "fuzz"),
    expect(
        unreachable_pub,
        reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
    )
)]
pub struct CircuitBreakerState(parking_lot::Mutex<Circuit>);

impl Default for CircuitBreakerState {
    #[inline]
    fn default() -> Self {
        Self(parking_lot::Mutex::new(Circuit {
            phase: Phase::Closed {
                period: Ticket::next(),
                recent_failures: RecentFailures::default(),
                recovered_at: None,
            },
            needed_until: Instant::now() + KEEP_UNUSED,
            counted_in: None,
        }))
    }
}

impl CircuitBreakerState {
    #[inline]
    #[must_use]
    pub(crate) fn status(&self) -> CircuitStatus {
        self.0.lock().phase.status()
    }

    /// When the circuit closed again after it was open. `None` unless it is
    /// closed now.
    #[inline]
    #[must_use]
    pub(crate) fn recovered_at(&self) -> Option<Instant> {
        match self.0.lock().phase {
            Phase::Closed { recovered_at, .. } => recovered_at,
            Phase::Open { .. } | Phase::HalfOpen { .. } => None,
        }
    }

    /// Why [`Self::admit`] would refuse a request now.
    #[must_use]
    pub(crate) fn refusal(&self, open_duration: Duration) -> Option<Refusal> {
        match self.0.lock().phase {
            Phase::Closed { .. } => None,
            Phase::Open { opened_at } => {
                (opened_at.elapsed() < open_duration).then_some(Refusal::CircuitOpen)
            }
            Phase::HalfOpen { trial, .. } => trial
                .is_some_and(|trial| trial.is_in_time(open_duration))
                .then_some(Refusal::TrialSlotBusy),
        }
    }

    /// Admits a request, or says why not. An open circuit becomes half-open
    /// once `open_duration` has passed. A trial that takes as long as that loses
    /// its slot to the request, and only counts if it succeeds after all.
    pub(crate) fn admit(&self, config: &CircuitBreakerConfig) -> Result<Admitted, Refusal> {
        let open_duration = config.open_duration;
        let mut circuit = self.0.lock();
        let mut replaced_trial = false;
        let transition = match circuit.phase {
            Phase::Closed { period, .. } => {
                circuit.keep_for(KEEP_UNUSED);
                return Ok(Admitted {
                    admission: Admission::Closed(period),
                    transition: None,
                    replaced_trial,
                });
            }
            Phase::HalfOpen { trial, .. } => {
                if trial.is_some_and(|trial| trial.is_in_time(open_duration)) {
                    return Err(Refusal::TrialSlotBusy);
                }
                replaced_trial = trial.is_some();
                None
            }
            Phase::Open { opened_at } => {
                let open_for = opened_at.elapsed();
                if open_for < open_duration {
                    return Err(Refusal::CircuitOpen);
                }
                Some(CircuitTransition::HalfOpened { open_for })
            }
        };
        let (passes, replaced) = match &mut circuit.phase {
            Phase::HalfOpen {
                passes,
                trial,
                replaced,
            } => {
                let mut replaced = std::mem::take(replaced);
                replaced.extend(trial.map(|trial| trial.ticket));
                (*passes, replaced)
            }
            Phase::Closed { .. } | Phase::Open { .. } => (0, Vec::new()),
        };
        let ticket = Ticket::next();
        circuit.phase = Phase::HalfOpen {
            passes,
            replaced,
            trial: Some(Trial {
                ticket,
                started_at: Instant::now(),
            }),
        };
        circuit.keep_until_retried(config);
        drop(circuit);
        Ok(Admitted {
            admission: Admission::Trial(ticket),
            transition,
            replaced_trial,
        })
    }

    /// Records that the backend failed a request with the given admission.
    ///
    /// A trial that lost its slot does not open the circuit again, but the
    /// passes before it no longer count, as they were not consecutive.
    pub(crate) fn record_failure(
        &self,
        admission: Admission,
        config: &CircuitBreakerConfig,
    ) -> Option<CircuitTransition> {
        let mut circuit = self.0.lock();
        if circuit.take_replaced(admission) {
            if let Phase::HalfOpen { passes, .. } = &mut circuit.phase {
                *passes = 0;
            }
            return None;
        }
        let now = Instant::now();
        let transition = if circuit.holds_trial(admission) {
            CircuitTransition::Reopened
        } else if let Phase::Closed {
            period,
            recent_failures,
            ..
        } = &mut circuit.phase
            && admission == Admission::Closed(*period)
        {
            if !recent_failures.add(now, config) {
                circuit.keep_for(config.window);
                return None;
            }
            CircuitTransition::Opened
        } else {
            return None;
        };
        circuit.phase = Phase::Open { opened_at: now };
        circuit.keep_until_retried(config);
        drop(circuit);
        Some(transition)
    }

    /// Records that the backend answered a request with the given admission.
    ///
    /// This counts also for a trial that lost its slot. A backend that always
    /// takes longer than `open_duration` could not recover otherwise.
    pub(crate) fn record_success(
        &self,
        admission: Admission,
        config: &CircuitBreakerConfig,
    ) -> Option<CircuitTransition> {
        let mut circuit = self.0.lock();
        let holds_trial = circuit.holds_trial(admission);
        if !holds_trial && !circuit.take_replaced(admission) {
            return None;
        }
        let Phase::HalfOpen { passes, trial, .. } = &mut circuit.phase else {
            return None;
        };
        if holds_trial {
            *trial = None;
        }
        *passes = passes.saturating_add(1);
        if *passes < config.consecutive_passes {
            return None;
        }
        circuit.phase = Phase::Closed {
            period: Ticket::next(),
            recent_failures: RecentFailures::default(),
            recovered_at: Some(Instant::now()),
        };
        circuit.keep_for(config.slow_start_duration.max(config.flapping_window));
        drop(circuit);
        Some(CircuitTransition::Closed)
    }

    /// Whether nothing is lost without the circuit from `now` on. A closed one
    /// then does the same as a new one. An open one could have been tried again
    /// long ago, but no request came. One with a trial always stays.
    pub(crate) fn can_be_forgotten(&self, now: Instant) -> bool {
        let circuit = self.0.lock();
        let has_trial = match circuit.phase {
            Phase::HalfOpen { trial, .. } => trial.is_some(),
            Phase::Closed { .. } | Phase::Open { .. } => false,
        };
        !has_trial && circuit.needed_until <= now
    }

    /// Whether the metrics of a configuration in use have the circuit.
    pub(crate) fn is_counted(&self) -> bool {
        self.0
            .lock()
            .counted_in
            .as_ref()
            .is_some_and(|count| !count.configuration.is_cancelled())
    }

    /// Counts the circuit in its present state from now on, where `count` says,
    /// whatever `count.status` is. Returns the new count and the one that it
    /// replaces.
    ///
    /// A request that outlives its configuration has a sink that nobody reads
    /// any more. The circuit then stays with the host that has it, if any.
    pub(crate) fn count_in(&self, count: CountedIn) -> (Option<CountedIn>, Option<CountedIn>) {
        let mut circuit = self.0.lock();
        let previous = circuit.counted_in.take();
        let place = if count.configuration.is_cancelled() {
            previous
                .clone()
                .filter(|previous| !previous.configuration.is_cancelled())
        } else {
            Some(count)
        };
        let count = place.map(|place| CountedIn {
            status: circuit.phase.status(),
            ..place
        });
        circuit.counted_in.clone_from(&count);
        drop(circuit);
        (count, previous)
    }

    /// The count of a circuit that no longer exists.
    pub(crate) fn into_count(self) -> Option<CountedIn> {
        self.0.into_inner().counted_in
    }

    /// Lets go of the sink of a configuration that is no longer in use.
    pub(crate) fn drop_ended_count(&self) {
        self.0
            .lock()
            .counted_in
            .take_if(|count| count.configuration.is_cancelled());
    }

    /// Frees the trial slot if the request with the given admission still
    /// holds it, so that another request can make the trial. Returns whether
    /// it did.
    pub(crate) fn release_trial(&self, admission: Admission) -> bool {
        let mut circuit = self.0.lock();
        let was_held = circuit.holds_trial(admission);
        if was_held && let Phase::HalfOpen { trial, .. } = &mut circuit.phase {
            *trial = None;
        }
        circuit.take_replaced(admission);
        drop(circuit);
        was_held
    }
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) type CircuitBreakerStateMap = Arc<
    dashmap::DashMap<
        Arc<super::upstream::ResolvedUpstream>,
        CircuitBreakerState,
        rustc_hash::FxBuildHasher,
    >,
>;

#[cfg(test)]
mod tests {
    use super::*;

    // Requirement: hosts that share a backend each apply their own `max_fails`
    // and `window` to all of its failures.
    #[test]
    fn a_low_limit_does_not_cut_the_history_of_a_high_one() {
        let config = |max_fails, secs| CircuitBreakerConfig {
            max_fails,
            window: Duration::from_secs(secs),
            ..CircuitBreakerConfig::default()
        };
        let start = Instant::now();
        let at = |secs| start + Duration::from_secs(secs);
        let mut failures = RecentFailures::default();
        assert!(!failures.add(at(0), &config(4, 60)));
        assert!(!failures.add(at(10), &config(2, 5)));
        assert!(!failures.add(at(20), &config(2, 5)));
        assert!(failures.add(at(30), &config(4, 60)));
        assert!(!failures.add(at(200), &config(4, 60)));
        assert_eq!(failures.times.len(), 1, "old failures are dropped");
        assert!(failures.add(at(300), &config(1, 60)));
    }

    #[test]
    fn the_state_gauge_keeps_its_documented_values() {
        assert_eq!(CircuitStatus::Closed.code(), 0);
        assert_eq!(CircuitStatus::Open.code(), 1);
        assert_eq!(CircuitStatus::HalfOpen.code(), 2);
    }
}
