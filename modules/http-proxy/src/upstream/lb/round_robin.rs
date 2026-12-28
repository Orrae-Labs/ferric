//! Weighted round-robin load balancing algorithm.
//!
//! Implements Nginx's smooth weighted round-robin algorithm for proportional
//! distribution across backends with different weights.

use std::sync::Arc;

use parking_lot::Mutex;

/// State for smooth weighted round-robin load balancing.
///
/// Uses Nginx's smooth weighted round-robin algorithm:
/// 1. Add each backend's weight to its current effective weight
/// 2. Select the backend with the highest effective weight
/// 3. Subtract total weight from the selected backend's effective weight
///
/// This ensures proportional distribution over time while avoiding bursts.
#[derive(Clone, Debug)]
#[cfg_attr(
    not(feature = "fuzz"),
    expect(
        unreachable_pub,
        reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
    )
)]
pub struct WeightedRoundRobinState {
    /// Current effective weights for each backend position.
    /// Resized dynamically to match the active backend count.
    current_weights: Arc<Mutex<Vec<i64>>>,
}

impl Default for WeightedRoundRobinState {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl WeightedRoundRobinState {
    /// A higher configured weight counts as this one.
    const MAX_EFFECTIVE_WEIGHT: u32 = 100;

    /// Create a new empty state.
    #[inline]
    #[must_use]
    #[cfg_attr(
        not(feature = "fuzz"),
        expect(
            unreachable_pub,
            reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
        )
    )]
    pub fn new() -> Self {
        Self {
            current_weights: Arc::default(),
        }
    }

    /// Select the next backend index using smooth weighted round-robin.
    ///
    /// The `weights` slice provides the configured weight for each backend
    /// at the corresponding index. The internal `current_weights` vector
    /// is resized automatically if the backend count changes.
    ///
    /// Returns the index of the selected backend.
    #[must_use]
    #[cfg_attr(
        not(feature = "fuzz"),
        expect(
            unreachable_pub,
            reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
        )
    )]
    pub fn next(&self, weights: &[u32]) -> usize {
        let n = weights.len();
        if n == 0 {
            return 0;
        }

        let mut current_weights = self.current_weights.lock();
        current_weights.resize(n, 0);

        let mut total_weight = 0;
        let mut best_index = 0;
        let mut best_weight = i64::MIN;
        for (i, (weight, slot)) in weights.iter().zip(current_weights.iter_mut()).enumerate() {
            let effective_weight = i64::from(*weight.min(&Self::MAX_EFFECTIVE_WEIGHT));
            total_weight += effective_weight;
            *slot += effective_weight;
            if *slot > best_weight {
                best_weight = *slot;
                best_index = i;
            }
        }

        if let Some(best_slot) = current_weights.get_mut(best_index) {
            *best_slot -= total_weight;
        }
        drop(current_weights);

        best_index
    }
}
