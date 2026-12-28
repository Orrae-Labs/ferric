use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::config::CircuitBreakerConfig;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CircuitStatus {
    Closed,
    Open,
    HalfOpen,
}

impl CircuitStatus {
    /// The value of the `ferron.proxy.circuit.state` gauge.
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

/// Names one closed period or one half-open trial of one circuit. Never reused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct Ticket(u64);

/// How the circuit breaker let a request through.
///
/// The result of the request counts only while the closed period or the trial
/// that it was admitted for lasts.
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

#[derive(Debug)]
enum Phase {
    Closed {
        period: Ticket,
        /// The latest failures, oldest first, at most `max_fails`.
        recent_failures: VecDeque<Instant>,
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
    },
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

#[derive(Debug)]
struct Circuit {
    phase: Phase,
    last_ticket: Ticket,
}

impl Circuit {
    const fn next_ticket(&mut self) -> Ticket {
        self.last_ticket = Ticket(self.last_ticket.0.wrapping_add(1));
        self.last_ticket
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
}

/// The circuit of one backend.
///
/// Every step takes the lock once, so that requests that arrive together see
/// one order of the steps. The lock never leaves these methods.
#[derive(Debug)]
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
        let first = Ticket(0);
        Self(parking_lot::Mutex::new(Circuit {
            phase: Phase::Closed {
                period: first,
                recent_failures: VecDeque::new(),
                recovered_at: None,
            },
            last_ticket: first,
        }))
    }
}

impl CircuitBreakerState {
    #[inline]
    #[must_use]
    pub(crate) fn status(&self) -> CircuitStatus {
        match self.0.lock().phase {
            Phase::Closed { .. } => CircuitStatus::Closed,
            Phase::Open { .. } => CircuitStatus::Open,
            Phase::HalfOpen { .. } => CircuitStatus::HalfOpen,
        }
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
    /// its slot to the request, and its result no longer counts.
    pub(crate) fn admit(&self, open_duration: Duration) -> Result<Admitted, Refusal> {
        let mut circuit = self.0.lock();
        let mut replaced_trial = false;
        let transition = match circuit.phase {
            Phase::Closed { period, .. } => {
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
        let passes = match circuit.phase {
            Phase::HalfOpen { passes, .. } => passes,
            Phase::Closed { .. } | Phase::Open { .. } => 0,
        };
        let ticket = circuit.next_ticket();
        circuit.phase = Phase::HalfOpen {
            passes,
            trial: Some(Trial {
                ticket,
                started_at: Instant::now(),
            }),
        };
        drop(circuit);
        Ok(Admitted {
            admission: Admission::Trial(ticket),
            transition,
            replaced_trial,
        })
    }

    /// Records that the backend failed a request with the given admission.
    pub(crate) fn record_failure(
        &self,
        admission: Admission,
        config: &CircuitBreakerConfig,
    ) -> Option<CircuitTransition> {
        let mut circuit = self.0.lock();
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
            let max_fails = usize::try_from(config.max_fails)
                .unwrap_or(usize::MAX)
                .max(1);
            recent_failures.push_back(now);
            // Hosts that share the backend can have different limits.
            while recent_failures.len() > max_fails {
                recent_failures.pop_front();
            }
            let has_enough = recent_failures.len() == max_fails;
            let is_within_window = max_fails == 1
                || recent_failures
                    .front()
                    .is_some_and(|oldest| now.duration_since(*oldest) < config.window);
            if !has_enough || !is_within_window {
                return None;
            }
            CircuitTransition::Opened
        } else {
            return None;
        };
        circuit.phase = Phase::Open { opened_at: now };
        drop(circuit);
        Some(transition)
    }

    /// Records that the backend answered a request with the given admission.
    pub(crate) fn record_success(
        &self,
        admission: Admission,
        consecutive_passes: u64,
    ) -> Option<CircuitTransition> {
        let mut circuit = self.0.lock();
        if !circuit.holds_trial(admission) {
            return None;
        }
        let Phase::HalfOpen { passes, trial } = &mut circuit.phase else {
            return None;
        };
        *trial = None;
        *passes = passes.saturating_add(1);
        if *passes < consecutive_passes {
            return None;
        }
        let period = circuit.next_ticket();
        circuit.phase = Phase::Closed {
            period,
            recent_failures: VecDeque::new(),
            recovered_at: Some(Instant::now()),
        };
        drop(circuit);
        Some(CircuitTransition::Closed)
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

    #[test]
    fn the_state_gauge_keeps_its_documented_values() {
        assert_eq!(CircuitStatus::Closed.code(), 0);
        assert_eq!(CircuitStatus::Open.code(), 1);
        assert_eq!(CircuitStatus::HalfOpen.code(), 2);
    }
}
