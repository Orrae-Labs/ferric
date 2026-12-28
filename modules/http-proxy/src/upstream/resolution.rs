//! Upstream resolution and backend selection logic.

use std::collections::BTreeMap;
use std::sync::Arc;

use rustc_hash::FxHashSet;

use crate::config::AffinityType;
use crate::types::ConnectionsTrackState;
use crate::types::health::HealthCheckStateMap;
use crate::types::upstream::{ResolvedUpstream, Upstream};
use crate::upstream::affinity::AffinityMap;
use crate::upstream::circuit::{CircuitBreaker, Refusal};
use crate::upstream::lb::{EwmaStateMap, LoadBalancerAlgorithmInner};

/// Resolve all upstreams to a flat list of `Arc<ResolvedUpstream>` entries.
///
/// For SRV upstreams, this performs DNS resolution. For static upstreams,
/// it returns them as-is.
#[inline]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) async fn resolve_upstreams(upstreams: Vec<Upstream>) -> Vec<Arc<ResolvedUpstream>> {
    // Capacity of at least the number of upstreams to avoid reallocations in many cases.
    let mut resolved = Vec::with_capacity(upstreams.len());
    for upstream in upstreams {
        resolved.extend(upstream.resolve().await);
    }
    resolved
}

/// Backends skipped during a selection round and the reason each was skipped.
#[derive(Default)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct SelectionExclusions {
    /// Backends already tried by this request's retry loop.
    pub already_tried: Vec<Arc<ResolvedUpstream>>,
    /// Backends skipped because their circuit breaker is open.
    pub circuit_open: Vec<Arc<ResolvedUpstream>>,
    /// Backends skipped because they are overloaded (half-open slot busy).
    pub overloaded: Vec<Arc<ResolvedUpstream>>,
}

/// The result of one backend selection round: the selected backend, its
/// connection tracker (if any), its score from the load-balancer
/// algorithm, and the backends skipped along the way.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct SelectionOutcome {
    /// The selected upstream.
    pub upstream: Arc<ResolvedUpstream>,
    /// Connection tracker for LeastConnections/TwoRandomChoices.
    /// `None` for Random/RoundRobin algorithms.
    pub tracker: Option<Arc<()>>,
    /// `None` unless the algorithm compared the scores of two candidates.
    pub selected_score: Option<f64>,
    /// Backends skipped during this selection round.
    pub exclusions: SelectionExclusions,
}

/// A borrow-aggregator over the backend selection state for one request.
///
/// Holds every input the selection needs (upstreams, load-balancer state,
/// health/circuit state, affinity) plus the set of backends already tried
/// by this request's retry loop. Backends are grouped by priority (lower
/// value = higher priority); the highest-priority tier is tried first and
/// the next tier is used as a fallback once a tier is exhausted.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct BackendSet<'a> {
    upstreams: &'a [Arc<ResolvedUpstream>],
    algorithm: &'a LoadBalancerAlgorithmInner,
    conn_state: Option<&'a ConnectionsTrackState>,
    ewma_state: Option<&'a EwmaStateMap>,
    health_check_state: Option<&'a HealthCheckStateMap>,
    circuit_breaker: CircuitBreaker<'a>,
    affinity_type: Option<&'a AffinityType>,
    affinity_key: Option<&'a [u8]>,
    affinity_map: &'a AffinityMap,
    tried: FxHashSet<Arc<ResolvedUpstream>>,
    exclusions: SelectionExclusions,
    changed_circuits: ChangedCircuits,
}

/// The backends whose circuit changed, told apart the way the metrics are.
enum ChangedCircuits {
    /// The metrics carry the resolved address.
    ByAddress(FxHashSet<Arc<ResolvedUpstream>>),
    /// The metrics carry only the URL and the Unix socket path.
    ByUrl(FxHashSet<(String, Option<String>)>),
}

impl ChangedCircuits {
    fn new(metrics_resolved_ip: bool) -> Self {
        if metrics_resolved_ip {
            Self::ByAddress(FxHashSet::default())
        } else {
            Self::ByUrl(FxHashSet::default())
        }
    }

    fn is_empty(&self) -> bool {
        match self {
            Self::ByAddress(backends) => backends.is_empty(),
            Self::ByUrl(urls) => urls.is_empty(),
        }
    }

    fn insert(&mut self, upstream: Arc<ResolvedUpstream>) {
        match self {
            Self::ByAddress(backends) => {
                backends.insert(upstream);
            }
            Self::ByUrl(urls) => {
                urls.insert((upstream.proxy_to.clone(), upstream.proxy_unix.clone()));
            }
        }
    }

    fn contains(&self, upstream: &Arc<ResolvedUpstream>) -> bool {
        match self {
            Self::ByAddress(backends) => backends.contains(upstream),
            Self::ByUrl(urls) => {
                urls.contains(&(upstream.proxy_to.clone(), upstream.proxy_unix.clone()))
            }
        }
    }
}

impl<'a> BackendSet<'a> {
    /// Create a backend set over the given selection state.
    #[expect(
        clippy::too_many_arguments,
        reason = "each argument is one independent borrowed piece of selection state; a parameter struct would repeat the fields of `BackendSet`"
    )]
    #[inline]
    pub(crate) fn new(
        upstreams: &'a [Arc<ResolvedUpstream>],
        algorithm: &'a LoadBalancerAlgorithmInner,
        conn_state: Option<&'a ConnectionsTrackState>,
        ewma_state: Option<&'a EwmaStateMap>,
        health_check_state: Option<&'a HealthCheckStateMap>,
        circuit_breaker: CircuitBreaker<'a>,
        affinity_type: Option<&'a AffinityType>,
        affinity_key: Option<&'a [u8]>,
        affinity_map: &'a AffinityMap,
        metrics_resolved_ip: bool,
    ) -> Self {
        Self {
            upstreams,
            algorithm,
            conn_state,
            ewma_state,
            health_check_state,
            circuit_breaker,
            affinity_type,
            affinity_key,
            affinity_map,
            tried: FxHashSet::default(),
            exclusions: SelectionExclusions::default(),
            changed_circuits: ChangedCircuits::new(metrics_resolved_ip),
        }
    }

    /// Count how many backends are currently available for selection.
    #[inline]
    #[must_use]
    pub(crate) fn available_count(&self) -> usize {
        self.upstreams
            .iter()
            .filter(|u| {
                let active_healthy = self
                    .health_check_state
                    .is_none_or(|state_map| crate::health_check::is_upstream_healthy(state_map, u));
                let circuit_healthy = self.circuit_breaker.is_available(u);
                let not_selected = !self.tried.contains(*u);

                active_healthy && circuit_healthy && not_selected
            })
            .count()
    }

    /// Select the next backend for the request.
    ///
    /// Backends that are unhealthy, circuit-open, overloaded, or already
    /// tried by this request are skipped and reported in the returned
    /// exclusions. When no backend remains, `None` is returned and any
    /// exclusions recorded by the final round stay pending for
    /// [`Self::take_exclusions`].
    pub(crate) fn next_backend(&mut self) -> Option<SelectionOutcome> {
        if self.upstreams.is_empty() {
            return None;
        }

        let mut ineligible: FxHashSet<usize> = FxHashSet::default();
        for (i, u) in self.upstreams.iter().enumerate() {
            if let Some(state_map) = self.health_check_state
                && !crate::health_check::is_upstream_healthy(state_map, u)
            {
                ineligible.insert(i);
            }
            if !ineligible.contains(&i) && self.tried.contains(u) {
                ineligible.insert(i);
                self.exclusions.already_tried.push(Arc::clone(u));
            }
        }

        // Fast path: single-priority short-circuit.
        // Most configs have a single priority value. Detect this without allocating
        // the BTreeMap by scanning eligible indices and checking if they share the
        // same priority.
        let first_eligible_priority = self
            .upstreams
            .iter()
            .enumerate()
            .find(|(i, _)| !ineligible.contains(i))
            .map(|(_, u)| u.priority);

        let all_same_priority = first_eligible_priority.is_some_and(|p| {
            self.upstreams
                .iter()
                .enumerate()
                .filter(|(i, _)| !ineligible.contains(i))
                .all(|(_, u)| u.priority == p)
        });

        if all_same_priority {
            // Single priority group: build the group inline without BTreeMap
            let mut group: Vec<usize> = self
                .upstreams
                .iter()
                .enumerate()
                .filter(|(i, _)| !ineligible.contains(i))
                .map(|(i, _)| i)
                .collect();

            return self.try_select_from_group(&mut group, &mut ineligible);
        }

        // Multi-priority: Group eligible indices by priority (BTreeMap = sorted by key, lowest first)
        let mut priority_groups: BTreeMap<u16, Vec<usize>> = BTreeMap::new();
        for (i, u) in self.upstreams.iter().enumerate() {
            if !ineligible.contains(&i) {
                priority_groups.entry(u.priority).or_default().push(i);
            }
        }

        // Try each priority group in order (lowest priority value = highest priority)
        for (priority, mut group) in priority_groups {
            // The affinity key has to choose among the backends of this tier.
            let mut excluded = ineligible.clone();
            let other_tiers = self.upstreams.iter().enumerate();
            excluded.extend(
                other_tiers
                    .filter(|(_, u)| u.priority != priority)
                    .map(|(i, _)| i),
            );
            if let Some(result) = self.try_select_from_group(&mut group, &mut excluded) {
                return Some(result);
            }
        }

        None
    }

    /// Take the exclusions recorded by the most recent selection round.
    ///
    /// After `next_backend` returns `None`, this exposes why the last round
    /// failed so the caller can still report the excluded backends.
    #[inline]
    pub(crate) fn take_exclusions(&mut self) -> SelectionExclusions {
        std::mem::take(&mut self.exclusions)
    }

    #[inline]
    fn resolve_affinity(&self, excluded: &FxHashSet<usize>) -> Option<usize> {
        if let (Some(affinity_type), Some(key)) = (self.affinity_type, self.affinity_key) {
            return super::affinity::resolve_affinity_index(
                affinity_type,
                key,
                self.upstreams,
                excluded,
                self.affinity_map,
            );
        }
        None
    }

    /// Try to select a backend from a single priority group.
    ///
    /// Returns `Some(SelectionOutcome)` if a backend was selected, or `None`
    /// if the group is exhausted (all circuit-open or overloaded). On each
    /// call, the group shrinks as backends are tried.
    ///
    /// `excluded` has the index of each backend that is not in `group`.
    fn try_select_from_group(
        &mut self,
        group: &mut Vec<usize>,
        excluded: &mut FxHashSet<usize>,
    ) -> Option<SelectionOutcome> {
        loop {
            if group.is_empty() {
                break;
            }

            // Resolve affinity: find position in group whose original index
            // matches the affinity index
            let start_pos = self.resolve_affinity(excluded).and_then(|aff_idx| {
                if group.get(aff_idx) == Some(&aff_idx) {
                    return Some(aff_idx);
                }
                group.iter().position(|orig_idx| *orig_idx == aff_idx)
            });

            let (index, selected_score) = if let Some(pos) = start_pos {
                (pos, None)
            } else if group.len() == 1 {
                (0, None)
            } else {
                let result = super::lb::selector::select_backend_index(
                    self.algorithm,
                    group,
                    self.upstreams,
                    self.conn_state,
                    self.ewma_state,
                    self.circuit_breaker.state(),
                    self.circuit_breaker.slow_start_duration(),
                );
                (result.index, result.selected_score)
            };
            let upstream_idx = group.swap_remove(index);
            excluded.insert(upstream_idx);
            // `group` holds indices into `upstreams`; an out-of-range index is skipped.
            let Some(upstream) = self.upstreams.get(upstream_idx).map(Arc::clone) else {
                continue;
            };

            let acquisition = self.circuit_breaker.try_acquire(&upstream);
            if acquisition.state_changed {
                self.mark_circuit_state_changed(Arc::clone(&upstream));
            }
            match acquisition.result {
                Ok(()) => {}
                Err(Refusal::CircuitOpen) => {
                    self.exclusions.circuit_open.push(upstream);
                    continue;
                }
                Err(Refusal::TrialSlotBusy) => {
                    self.exclusions.overloaded.push(upstream);
                    continue;
                }
            }

            // Only successfully acquired backends count as tried; backends
            // refused by the circuit breaker may recover (cooldown expiry,
            // half-open slot freed) and are re-offered on later retry rounds.
            self.tried.insert(Arc::clone(&upstream));

            // Get the tracker (already initialized by select_backend_index)
            super::lb::selector::initialize_tracker(self.conn_state, &upstream);
            let tracker = super::lb::selector::get_tracker(self.conn_state, &upstream);
            return Some(SelectionOutcome {
                upstream,
                tracker,
                selected_score,
                exclusions: std::mem::take(&mut self.exclusions),
            });
        }

        None
    }

    /// Mark that the circuit breaker state of a backend has changed, so metrics can be updated.
    #[inline]
    pub(crate) fn mark_circuit_state_changed(&mut self, upstream: Arc<ResolvedUpstream>) {
        self.changed_circuits.insert(upstream);
    }

    /// Obtain circuit breaker metrics for backends whose circuit breaker state has been changed
    #[inline]
    #[must_use]
    pub(crate) fn get_circuit_metrics(&self) -> crate::metrics::CircuitBreakerMetrics {
        if self.changed_circuits.is_empty() {
            // Nothing changed, so nothing to return (as fast path)...
            return vec![];
        }

        self.upstreams
            .iter()
            .filter(|u| self.changed_circuits.contains(u))
            .map(|u| (u.clone(), self.circuit_breaker.upstream_state(u)))
            .collect()
    }
}
