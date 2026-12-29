//! Which backends have circuits that open and close all the time.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;

/// The highest `flapping_transitions`. Each backend keeps a history of up to that
/// length.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) const MAX_FLAPPING_TRANSITIONS: usize = 1000;

/// The sum with an [`Instant`] overflows for the longest times that a directive
/// can set.
const MAX_WINDOW: Duration = Duration::from_hours(24 * 365);

#[derive(Debug, Default)]
struct History {
    /// The latest transitions, oldest first.
    transitions: VecDeque<Instant>,
    /// The highest threshold so far. Hosts that share the backend can have
    /// different ones.
    kept: usize,
    /// The end of the window of the transitions that reached a threshold.
    flapping_until: Option<Instant>,
}

impl History {
    fn is_flapping(&self, now: Instant) -> bool {
        self.flapping_until.is_some_and(|until| now <= until)
    }
}

/// The recent transitions of the circuit of one backend.
#[derive(Debug, Default)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct FlappingState(Mutex<History>);

/// What a transition says about its backend.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum Stability {
    Stable,
    /// This transition reached the threshold.
    StartsToFlap,
    Flapping,
}

impl FlappingState {
    /// Whether enough transitions were within the window that ends `now`. That
    /// needs no further transition to become false.
    #[inline]
    #[must_use]
    pub(crate) fn is_flapping(&self, now: Instant) -> bool {
        self.0.lock().is_flapping(now)
    }

    /// Whether the backend has stopped flapping by `now`. Only the first call
    /// says so.
    #[inline]
    #[must_use]
    pub(crate) fn take_recovery(&self, now: Instant) -> bool {
        self.0
            .lock()
            .flapping_until
            .take_if(|until| *until < now)
            .is_some()
    }

    /// Records a transition at `now`. The backend flaps if the last `threshold`
    /// transitions, this one included, are within `window`.
    #[must_use]
    pub(crate) fn record_transition(
        &self,
        threshold: usize,
        window: Duration,
        now: Instant,
    ) -> Stability {
        let threshold = threshold.clamp(1, MAX_FLAPPING_TRANSITIONS);
        let mut history = self.0.lock();
        let was_flapping = history.is_flapping(now);
        history.kept = history.kept.max(threshold);
        if history.transitions.len() == history.kept {
            history.transitions.pop_front();
        }
        history.transitions.push_back(now);
        let window_end = history
            .transitions
            .iter()
            .rev()
            .nth(threshold - 1)
            .map(|first| *first + window.min(MAX_WINDOW))
            .filter(|end| now <= *end);
        history.flapping_until = history.flapping_until.max(window_end);
        let is_flapping = history.is_flapping(now);
        drop(history);
        match (was_flapping, is_flapping) {
            (_, false) => Stability::Stable,
            (false, true) => Stability::StartsToFlap,
            (true, true) => Stability::Flapping,
        }
    }
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) type FlappingStateMap = Arc<
    dashmap::DashMap<
        Arc<super::upstream::ResolvedUpstream>,
        FlappingState,
        rustc_hash::FxBuildHasher,
    >,
>;

#[cfg(test)]
mod tests {
    use super::*;

    const WINDOW: Duration = Duration::from_secs(60);

    // Requirement: a backend flaps from the transition that reaches the
    // threshold until the window has passed, without a further transition.
    #[test]
    fn a_backend_flaps_for_as_long_as_the_window_has_enough_transitions() {
        let start = Instant::now();
        let at = |secs| start + Duration::from_secs(secs);
        for (threshold, times, end) in [(1, &[0][..], 60), (3, &[0, 10, 20], 60)] {
            let state = FlappingState::default();
            for (index, time) in times.iter().enumerate() {
                let stability = state.record_transition(threshold, WINDOW, at(*time));
                let expected = if index + 1 == threshold {
                    Stability::StartsToFlap
                } else {
                    Stability::Stable
                };
                assert_eq!(stability, expected);
            }
            assert!(state.is_flapping(at(end)));
            assert!(!state.take_recovery(at(end)));
            assert!(!state.is_flapping(at(end + 1)));
            assert!(state.take_recovery(at(end + 1)));
            assert!(!state.take_recovery(at(end + 1)), "reported twice");
        }
    }

    #[test]
    fn slow_transitions_are_no_flapping() {
        let state = FlappingState::default();
        let start = Instant::now();
        for minute in 0..10 {
            let now = start + Duration::from_mins(minute);
            assert_eq!(state.record_transition(3, WINDOW, now), Stability::Stable);
        }
    }

    // Requirement: hosts that share a backend each apply their own threshold.
    #[test]
    fn a_low_threshold_does_not_cut_the_history_of_a_high_one() {
        let state = FlappingState::default();
        let start = Instant::now();
        let at = |secs| start + Duration::from_secs(secs);
        assert_eq!(state.record_transition(3, WINDOW, at(0)), Stability::Stable);
        let short = Duration::from_secs(1);
        assert_eq!(state.record_transition(2, short, at(10)), Stability::Stable);
        assert_eq!(
            state.record_transition(3, WINDOW, at(20)),
            Stability::StartsToFlap
        );
        assert_eq!(
            state.record_transition(1, Duration::MAX, at(30)),
            Stability::Flapping
        );
    }
}
