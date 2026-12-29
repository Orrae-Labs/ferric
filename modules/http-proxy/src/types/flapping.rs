//! Flapping detection types for circuit breaker and health check state transitions.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use crossbeam_queue::ArrayQueue;
use ferric_core::cast::usize_to_u64;

/// The highest `flapping_transitions`. Each backend keeps a history of that length.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) const MAX_FLAPPING_TRANSITIONS: usize = 1000;

#[derive(Clone, Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct FlappingState {
    /// The transitions before the next one that count towards the threshold.
    /// `None` for a threshold of 0 or 1, which needs no history.
    pub transitions: Option<Arc<ArrayQueue<Instant>>>,
    pub is_flapping: Arc<AtomicBool>,
}

/// Number of past transitions to keep for a threshold (`threshold - 1`),
/// saturating where `threshold` does not fit in `usize`.
fn history_len(threshold: u64) -> usize {
    usize::try_from(threshold)
        .unwrap_or(usize::MAX)
        .saturating_sub(1)
}

impl FlappingState {
    #[inline]
    #[must_use]
    pub(crate) fn with_threshold(threshold: u64) -> Self {
        Self {
            transitions: (threshold > 1).then(|| Arc::new(ArrayQueue::new(history_len(threshold)))),
            is_flapping: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Also forgets the recorded transitions.
    #[inline]
    pub(crate) fn set_threshold(&mut self, threshold: u64) {
        self.transitions =
            (threshold > 1).then(|| Arc::new(ArrayQueue::new(history_len(threshold))));
        self.is_flapping = Arc::new(AtomicBool::new(false));
    }

    /// `None` for a threshold of 0 or 1.
    #[inline]
    #[must_use]
    pub(crate) fn threshold(&self) -> Option<u64> {
        self.transitions
            .as_ref()
            .map(|t| usize_to_u64(t.capacity()) + 1)
    }

    #[inline]
    #[must_use]
    pub(crate) fn is_flapping(&self) -> bool {
        self.is_flapping.load(Ordering::Relaxed)
    }

    #[inline]
    fn set_flapping(&self, flapping: bool) {
        self.is_flapping.store(flapping, Ordering::Relaxed);
    }

    /// Records a transition at `now`. The upstream is flapping if the last
    /// `threshold` transitions, this one included, are within `window`.
    #[inline]
    #[must_use]
    pub(crate) fn record_transition(&self, window: std::time::Duration, now: Instant) -> bool {
        let flapping = self.transitions.as_ref().is_none_or(|transitions| {
            let evicted = transitions.force_push(now);
            evicted.is_some_and(|t| now.duration_since(t) <= window)
        });

        self.set_flapping(flapping);
        flapping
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
