//! Circuit breaker types.

use std::sync::Arc;
#[cfg(not(target_has_atomic = "64"))]
use std::sync::atomic::AtomicU32;
#[cfg(target_has_atomic = "64")]
use std::sync::atomic::AtomicU64;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

/// Declares the enum and its `ALL` array from one list, so that
/// [`AtomicCircuitStatus::load`] can find every status.
macro_rules! circuit_status {
    ($($status:ident),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum CircuitStatus {
            $($status,)+
        }

        impl CircuitStatus {
            const ALL: [Self; [$(Self::$status),+].len()] = [$(Self::$status),+];
        }
    };
}

circuit_status! { Closed, Open, HalfOpen }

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

/// A [`CircuitStatus`] that threads share. It orders no other memory.
#[derive(Debug)]
#[cfg_attr(
    not(feature = "fuzz"),
    expect(
        unreachable_pub,
        reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
    )
)]
pub struct AtomicCircuitStatus(AtomicU8);

impl AtomicCircuitStatus {
    #[inline]
    #[must_use]
    pub(crate) const fn new(status: CircuitStatus) -> Self {
        Self(AtomicU8::new(status.code()))
    }

    #[inline]
    #[must_use]
    pub(crate) fn load(&self) -> CircuitStatus {
        let code = self.0.load(Ordering::Relaxed);
        // Only codes of a status are stored and `ALL` has every status, so the
        // search always succeeds. An unknown code would block the backend, like
        // an open circuit does.
        CircuitStatus::ALL
            .into_iter()
            .find(|status| status.code() == code)
            .unwrap_or(CircuitStatus::Open)
    }

    #[inline]
    pub(crate) fn store(&self, status: CircuitStatus) {
        self.0.store(status.code(), Ordering::Relaxed);
    }
}

/// What the circuit breaker knew about one backend at one moment.
#[derive(Clone, Copy, Debug)]
pub struct CircuitReading {
    pub status: CircuitStatus,
    /// `None` when flapping detection is off or has no entry for the backend.
    pub is_flapping: Option<bool>,
}

/// Circuit breaker state for tracking failures per upstream.
///
/// This state is stored in a `DashMap` keyed by `ResolvedUpstream`.
#[derive(Clone, Debug)]
#[cfg_attr(
    not(feature = "fuzz"),
    expect(
        unreachable_pub,
        reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
    )
)]
pub struct CircuitBreakerState {
    /// Queue of failure timestamps within the configured window.
    pub recent_failures: Option<Arc<crossbeam_queue::ArrayQueue<std::time::Instant>>>,
    pub status: Arc<AtomicCircuitStatus>,
    /// When the circuit opened.
    pub opened_at: Arc<parking_lot::RwLock<Option<std::time::Instant>>>,
    /// Whether a request is currently in-flight in the half-open state.
    pub half_open_in_flight: Arc<AtomicBool>,
    /// Number of successful requests in half-open state.
    #[cfg(target_has_atomic = "64")]
    pub half_open_pass_count: Arc<AtomicU64>,
    /// Number of successful requests in half-open state.
    #[cfg(not(target_has_atomic = "64"))]
    pub half_open_pass_count: Arc<AtomicU32>,
    /// When the circuit breaker transitioned from HALFOPEN to CLOSED (slow-start recovery timestamp).
    /// `Some` means the upstream is in slow-start; the LB applies a decaying virtual connection penalty.
    /// Cleared on OPEN -> HALFOPEN transition.
    pub slow_start_recovery_at: Option<Arc<parking_lot::RwLock<Option<std::time::Instant>>>>,
}

impl Default for CircuitBreakerState {
    #[inline]
    fn default() -> Self {
        Self {
            recent_failures: None,
            status: Arc::new(AtomicCircuitStatus::new(CircuitStatus::Closed)),
            opened_at: Arc::new(parking_lot::RwLock::new(None)),
            half_open_in_flight: Arc::new(AtomicBool::new(false)),
            #[cfg(target_has_atomic = "64")]
            half_open_pass_count: Arc::new(AtomicU64::new(0)),
            #[cfg(not(target_has_atomic = "64"))]
            half_open_pass_count: Arc::new(AtomicU32::new(0)),
            slow_start_recovery_at: None,
        }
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
    fn a_stored_status_is_loaded_unchanged() {
        let shared = AtomicCircuitStatus::new(CircuitStatus::Closed);
        assert_eq!(shared.load(), CircuitStatus::Closed);
        for status in CircuitStatus::ALL {
            shared.store(status);
            assert_eq!(shared.load(), status);
        }
    }

    #[test]
    fn the_state_gauge_keeps_its_documented_values() {
        assert_eq!(CircuitStatus::Closed.code(), 0);
        assert_eq!(CircuitStatus::Open.code(), 1);
        assert_eq!(CircuitStatus::HalfOpen.code(), 2);
    }
}
