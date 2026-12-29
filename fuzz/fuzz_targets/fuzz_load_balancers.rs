#![no_main]

use std::sync::Arc;

use dashmap::DashMap;
use ferric_core::cast::f64_to_usize_saturating;
use ferric_http_proxy::fuzz::{
    ConnectionsTrackState, ConsistentHashRing, EwmaStateMap, LoadBalancerAlgorithmInner,
    P2cEwmaParams, ResolvedUpstream, WeightedRoundRobinState, compute_score, get_decayed_ewma,
    is_warming_up, select_backend_index, update_ewma,
};
use libfuzzer_sys::fuzz_target;
use rustc_hash::{FxBuildHasher, FxHashSet};

#[derive(Clone, Copy)]
enum Target {
    ConsistentHash,
    WeightedRoundRobin,
    P2cEwma,
    Selector,
}

impl Target {
    const fn from_byte(selector: u8) -> Self {
        match selector % 4 {
            0 => Self::ConsistentHash,
            1 => Self::WeightedRoundRobin,
            2 => Self::P2cEwma,
            _ => Self::Selector,
        }
    }
}

struct ParsedInput<'a> {
    target: Target,
    backends: Vec<Arc<ResolvedUpstream>>,
    extra: &'a [u8],
}

/// Parse backends and keys from raw bytes.
///
/// Format:
/// ```text
/// [selector: u8] (see `Target::from_byte`)
/// [backend_count: u8]
///   for each backend:
///     [weight: u32 LE]
///     [name_len: u8]
///     [name: name_len bytes (UTF-8)]
/// [extra: remaining bytes for target-specific input]
/// ```
fn parse_input(input: &[u8]) -> Option<ParsedInput<'_>> {
    let (&selector, rest) = input.split_first()?;
    let (&backend_count, mut rest) = rest.split_first()?;
    let backend_count = usize::from(backend_count);
    if !(1..=30).contains(&backend_count) {
        return None;
    }

    let mut backends = Vec::with_capacity(backend_count);
    for _ in 0..backend_count {
        let (weight, after_weight) = rest.split_first_chunk::<4>()?;
        let weight = u32::from_le_bytes(*weight);

        let (&name_len, after_name_len) = after_weight.split_first()?;
        let name_len = usize::from(name_len);
        if name_len > 128 {
            return None;
        }
        let (name_bytes, after_name) = after_name_len.split_at_checked(name_len)?;
        rest = after_name;

        let proxy_to = String::from_utf8(name_bytes.to_vec()).ok()?;
        backends.push(Arc::new(ResolvedUpstream {
            proxy_to,
            proxy_unix: None,
            inner: ferric_http_proxy::fuzz::UpstreamInner {
                weight,
                mtls: None,
                priority: 0,
                connection_timeout: None,
                idle_timeout: std::time::Duration::from_secs(60),
                limit: None,
                settings: Arc::default(),
            },
            connect_to: None,
            dns_status: ferric_http_proxy::fuzz::DnsResolutionStatus::NotApplicable,
        }));
    }

    Some(ParsedInput {
        target: Target::from_byte(selector),
        backends,
        extra: rest,
    })
}

fuzz_target!(|input: &[u8]| {
    let Some(ParsedInput {
        target,
        backends,
        extra,
    }) = parse_input(input)
    else {
        return;
    };

    match target {
        Target::ConsistentHash => check_consistent_hash(&backends, extra),
        Target::WeightedRoundRobin => check_weighted_round_robin(&backends),
        Target::P2cEwma => check_p2c_ewma(&backends, extra),
        Target::Selector => check_selector(&backends, extra),
    }
});

fn check_consistent_hash(backends: &[Arc<ResolvedUpstream>], extra: &[u8]) {
    let ring = ConsistentHashRing::new(backends);
    let none_excluded = FxHashSet::default();

    for key in extra.chunks(32) {
        if let Some(idx) = ring.get(key, &none_excluded) {
            assert!(
                idx < backends.len(),
                "ring.get() returned index {idx} >= {} backends",
                backends.len()
            );
        }
    }

    for key in extra.chunks(32) {
        assert_eq!(
            ring.get(key, &none_excluded),
            ring.get(key, &none_excluded),
            "ring.get() must be deterministic for the same key"
        );
    }

    assert!(
        !ring.needs_rebuild(backends),
        "needs_rebuild must be false for same backends"
    );

    let mut cloned_ring = ring.clone();
    cloned_ring.rebuild(backends);
    for key in extra.chunks(32) {
        assert_eq!(
            ring.get(key, &none_excluded),
            cloned_ring.get(key, &none_excluded),
            "rebuild with same backends must not change get() results"
        );
    }
}

fn check_weighted_round_robin(backends: &[Arc<ResolvedUpstream>]) {
    let state = WeightedRoundRobinState::new();
    let weights: Vec<u32> = backends.iter().map(|b| b.inner.weight.max(1)).collect();

    for _ in 0..20.min(weights.len().saturating_mul(3)) {
        let idx = state.next(&weights);
        assert!(
            idx < weights.len(),
            "next() returned index {idx} >= {}",
            weights.len()
        );
    }
}

fn check_p2c_ewma(backends: &[Arc<ResolvedUpstream>], extra: &[u8]) {
    let ewma_state: EwmaStateMap = Arc::new(DashMap::with_hasher(FxBuildHasher));
    let params = P2cEwmaParams::default();

    let (chunks, _incomplete) = extra.as_chunks::<12>();
    for &[op, backend, value @ .., _, _] in chunks {
        let Some(upstream) = backends.get(usize::from(backend) % backends.len().max(1)) else {
            continue;
        };
        let value = f64::from_le_bytes(value);

        match op % 3 {
            0 => {
                update_ewma(&ewma_state, upstream, value, &params);
                if let Some(state) = ewma_state.get(upstream) {
                    assert!(
                        state.ewma.is_finite(),
                        "EWMA must be finite after update, got: {}",
                        state.ewma
                    );
                }
            }
            1 => {
                let ewma = get_decayed_ewma(&ewma_state, upstream, &params);
                assert!(
                    ewma.is_finite(),
                    "get_decayed_ewma must return finite value, got: {ewma}"
                );
                assert!(
                    ewma >= 0.0,
                    "get_decayed_ewma must return non-negative value, got: {ewma}"
                );
            }
            _ => {
                let active_conns = f64_to_usize_saturating(value);
                let ewma = get_decayed_ewma(&ewma_state, upstream, &params);
                let score = compute_score(ewma, active_conns, &params);
                assert!(
                    score.is_finite(),
                    "compute_score must return finite value, got: {score}"
                );
                assert!(
                    score >= 0.0,
                    "compute_score must return non-negative value, got: {score}"
                );
            }
        }
    }

    for backend in backends {
        // Only a panic counts here.
        let _is_warming_up = is_warming_up(&ewma_state, backend);
    }
}

fn check_selector(backends: &[Arc<ResolvedUpstream>], extra: &[u8]) {
    let algorithm_tag = extra.first().copied().unwrap_or(0);
    let algorithm = match algorithm_tag % 5 {
        0 => LoadBalancerAlgorithmInner::Random,
        1 => LoadBalancerAlgorithmInner::RoundRobin(WeightedRoundRobinState::new()),
        2 => LoadBalancerAlgorithmInner::LeastConnections,
        3 => LoadBalancerAlgorithmInner::TwoRandomChoices,
        _ => LoadBalancerAlgorithmInner::P2cEwma(P2cEwmaParams::default()),
    };

    let conn_state: ConnectionsTrackState = Arc::new(DashMap::with_hasher(FxBuildHasher));
    let ewma_state: EwmaStateMap = Arc::new(DashMap::with_hasher(FxBuildHasher));
    let healthy: Vec<usize> = (0..backends.len()).collect();

    for (conn_state, ewma_state) in [(Some(&conn_state), Some(&ewma_state)), (None, None)] {
        let idx = select_backend_index(
            &algorithm,
            &healthy,
            backends,
            conn_state,
            ewma_state,
            None,
            std::time::Duration::ZERO,
        )
        .index;
        assert!(
            idx < backends.len(),
            "select_backend_index returned index {idx} >= {}",
            backends.len()
        );
    }
}
