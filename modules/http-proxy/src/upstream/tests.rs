use dashmap::DashMap;
use rustc_hash::{FxBuildHasher, FxHashSet};
use std::sync::Arc;

use crate::types::ConnectionsTrackState;
use crate::types::affinity::AffinityType;
use crate::types::health::{HealthCheckState, HealthCheckStateMap, HealthPhase};
use crate::types::upstream::ResolvedUpstream;
use crate::upstream::affinity::{AffinityMap, resolve_affinity_index};
use crate::upstream::lb::p2c_ewma::P2cEwmaParams;
use crate::upstream::lb::selector::select_backend_index;
use crate::upstream::lb::{
    ConsistentHashRing, EwmaStateMap, LoadBalancerAlgorithmInner, WeightedRoundRobinState,
};

use super::*;

fn make_upstream(url: &str) -> Arc<ResolvedUpstream> {
    Arc::new(ResolvedUpstream {
        proxy_to: url.to_string(),
        connect_to: None,
        proxy_unix: None,
        inner: crate::types::upstream::UpstreamInner {
            weight: 1,
            mtls: None,
            priority: 0,
            connection_timeout: None,
            idle_timeout: std::time::Duration::from_secs(60),
            limit: None,
            settings: Arc::default(),
        },
        dns_status: crate::types::upstream::DnsResolutionStatus::default(),
    })
}

fn make_upstream_with_weight(url: &str, weight: u32) -> Arc<ResolvedUpstream> {
    Arc::new(ResolvedUpstream {
        proxy_to: url.to_string(),
        connect_to: None,
        proxy_unix: None,
        inner: crate::types::upstream::UpstreamInner {
            weight,
            mtls: None,
            priority: 0,
            connection_timeout: None,
            idle_timeout: std::time::Duration::from_secs(60),
            limit: None,
            settings: Arc::default(),
        },
        dns_status: crate::types::upstream::DnsResolutionStatus::default(),
    })
}

fn cb_view<'a>(
    config: &'a crate::config::CircuitBreakerConfig,
    sink: &'a ferron_observability::CompositeEventSink,
) -> crate::upstream::circuit::CircuitBreaker<'a> {
    crate::upstream::circuit::CircuitBreaker::new(None, None, config, sink, None, false)
}

/// Compatibility wrapper: accepts the old `&[(usize, Arc<ResolvedUpstream>)]`
/// format and converts to the new indices + upstreams signature.
fn old_select_backend_index(
    algorithm: &LoadBalancerAlgorithmInner,
    backends: &[(usize, Arc<ResolvedUpstream>)],
    conn_state: Option<&ConnectionsTrackState>,
    ewma_state: Option<&EwmaStateMap>,
) -> usize {
    let healthy: Vec<usize> = backends.iter().map(|(i, _)| *i).collect();
    let upstreams: Vec<Arc<ResolvedUpstream>> =
        backends.iter().map(|(_, u)| Arc::clone(u)).collect();
    select_backend_index(
        algorithm,
        &healthy,
        &upstreams,
        conn_state,
        ewma_state,
        None,
        std::time::Duration::ZERO,
    )
    .index
}

#[test]
fn test_select_backend_index_random() {
    let backends = vec![
        (0, make_upstream("http://backend1")),
        (1, make_upstream("http://backend2")),
        (2, make_upstream("http://backend3")),
    ];
    let algorithm = LoadBalancerAlgorithmInner::Random;

    for _ in 0..100 {
        let idx = old_select_backend_index(&algorithm, &backends, None, None);
        assert!(idx < backends.len());
    }
}

#[test]
fn test_select_backend_index_round_robin() {
    let backends = vec![
        (0, make_upstream("http://backend1")),
        (1, make_upstream("http://backend2")),
        (2, make_upstream("http://backend3")),
    ];
    let state = WeightedRoundRobinState::new();
    let algorithm = LoadBalancerAlgorithmInner::RoundRobin(state);

    assert_eq!(
        old_select_backend_index(&algorithm, &backends, None, None),
        0
    );
    assert_eq!(
        old_select_backend_index(&algorithm, &backends, None, None),
        1
    );
    assert_eq!(
        old_select_backend_index(&algorithm, &backends, None, None),
        2
    );
    assert_eq!(
        old_select_backend_index(&algorithm, &backends, None, None),
        0
    );
}

#[test]
fn test_select_backend_index_least_connections() {
    let backends = vec![
        (0, make_upstream("http://backend1")),
        (1, make_upstream("http://backend2")),
    ];
    let conn_state: ConnectionsTrackState = Arc::new(DashMap::with_hasher(FxBuildHasher));
    let algorithm = LoadBalancerAlgorithmInner::LeastConnections;

    let idx = old_select_backend_index(&algorithm, &backends, Some(&conn_state), None);
    assert!(idx < backends.len());

    let tracker1 = Arc::new(());
    conn_state.insert(backends[0].1.clone(), tracker1.clone());
    // Two extra strong references make backend1 look busy.
    let held_refs = [tracker1.clone(), tracker1];

    let idx = old_select_backend_index(&algorithm, &backends, Some(&conn_state), None);
    assert_eq!(idx, 1);
    assert_eq!(held_refs.len(), 2);
}

#[test]
fn test_select_backend_index_two_random_choices() {
    let backends = vec![
        (0, make_upstream("http://backend1")),
        (1, make_upstream("http://backend2")),
        (2, make_upstream("http://backend3")),
    ];
    let conn_state: ConnectionsTrackState = Arc::new(DashMap::with_hasher(FxBuildHasher));
    let algorithm = LoadBalancerAlgorithmInner::TwoRandomChoices;

    for _ in 0..100 {
        let idx = old_select_backend_index(&algorithm, &backends, Some(&conn_state), None);
        assert!(idx < backends.len());
    }
}

#[test]
fn test_select_backend_single_backend() {
    let backends = vec![(0, make_upstream("http://backend1"))];
    let conn_state: ConnectionsTrackState = Arc::new(DashMap::with_hasher(FxBuildHasher));
    let algorithm = LoadBalancerAlgorithmInner::TwoRandomChoices;

    let idx = old_select_backend_index(&algorithm, &backends, Some(&conn_state), None);
    assert_eq!(idx, 0);
}

#[test]
fn test_backend_set_no_upstreams() {
    let algorithm = LoadBalancerAlgorithmInner::Random;

    let affinity_map = AffinityMap::new(false);
    let config = crate::config::CircuitBreakerConfig::default();
    let sink = ferron_observability::CompositeEventSink::new(vec![]);
    let cb = cb_view(&config, &sink);
    let mut backend_set = BackendSet::new(
        &[],
        &algorithm,
        None,
        None,
        None,
        cb,
        None,
        None,
        &affinity_map,
        false,
    );
    assert!(backend_set.next_backend().is_none());
}

#[test]
fn test_backend_set_single_backend() {
    let upstreams = vec![make_upstream("http://backend1")];
    let algorithm = LoadBalancerAlgorithmInner::Random;
    let conn_state: ConnectionsTrackState = Arc::new(DashMap::with_hasher(FxBuildHasher));

    let affinity_map = AffinityMap::new(false);
    let config = crate::config::CircuitBreakerConfig::default();
    let sink = ferron_observability::CompositeEventSink::new(vec![]);
    let cb = cb_view(&config, &sink);
    let mut backend_set = BackendSet::new(
        &upstreams,
        &algorithm,
        Some(&conn_state),
        None,
        None,
        cb,
        None,
        None,
        &affinity_map,
        false,
    );
    let selected = backend_set.next_backend().unwrap();
    assert_eq!(selected.upstream.proxy_to, "http://backend1");
}

#[test]
fn test_backend_set_filters_unhealthy() {
    let upstreams = vec![
        make_upstream("http://backend1"),
        make_upstream("http://backend2"),
    ];

    let health_check_state: HealthCheckStateMap = Arc::new(DashMap::with_hasher(FxBuildHasher));
    health_check_state.insert(
        make_upstream("http://backend1"),
        HealthCheckState {
            phase: HealthPhase::Unhealthy {
                fails: 2,
                consecutive_passes: 0,
            },
            ..Default::default()
        },
    );

    let algorithm = LoadBalancerAlgorithmInner::Random;

    let affinity_map = AffinityMap::new(false);
    let config = crate::config::CircuitBreakerConfig::default();
    let sink = ferron_observability::CompositeEventSink::new(vec![]);
    let cb = cb_view(&config, &sink);
    let mut backend_set = BackendSet::new(
        &upstreams,
        &algorithm,
        None,
        None,
        Some(&health_check_state),
        cb,
        None,
        None,
        &affinity_map,
        false,
    );
    let selected = backend_set.next_backend().unwrap();
    assert_eq!(selected.upstream.proxy_to, "http://backend2");
}

#[test]
fn test_backend_set_all_healthy() {
    let upstreams = vec![
        make_upstream("http://backend1"),
        make_upstream("http://backend2"),
    ];

    let health_check_state: HealthCheckStateMap = Arc::new(DashMap::with_hasher(FxBuildHasher));
    let algorithm = LoadBalancerAlgorithmInner::Random;

    let affinity_map = AffinityMap::new(false);
    let config = crate::config::CircuitBreakerConfig::default();
    let sink = ferron_observability::CompositeEventSink::new(vec![]);
    let cb = cb_view(&config, &sink);
    let mut backend_set = BackendSet::new(
        &upstreams,
        &algorithm,
        None,
        None,
        Some(&health_check_state),
        cb,
        None,
        None,
        &affinity_map,
        false,
    );
    let selected = backend_set.next_backend().unwrap();
    assert!(
        selected.upstream.proxy_to == "http://backend1"
            || selected.upstream.proxy_to == "http://backend2"
    );
}

#[test]
fn test_backend_set_tracks_tried_backends_and_reports_exclusions() {
    let upstreams = vec![
        make_upstream("http://backend1"),
        make_upstream("http://backend2"),
    ];
    let affinity_map = AffinityMap::new(false);
    let config = crate::config::CircuitBreakerConfig::default();
    let sink = ferron_observability::CompositeEventSink::new(vec![]);
    let cb = cb_view(&config, &sink);
    let algorithm = LoadBalancerAlgorithmInner::RoundRobin(WeightedRoundRobinState::new());
    let mut backend_set = BackendSet::new(
        &upstreams,
        &algorithm,
        None,
        None,
        None,
        cb,
        None,
        None,
        &affinity_map,
        false,
    );

    assert_eq!(backend_set.available_count(), 2);
    let first = backend_set.next_backend().unwrap();
    assert_eq!(first.upstream.proxy_to, "http://backend1");
    assert_eq!(
        first.exclusions.already_tried,
        [] as [Arc<ResolvedUpstream>; 0]
    );
    assert_eq!(backend_set.available_count(), 1);

    let second = backend_set.next_backend().unwrap();
    assert_eq!(second.upstream.proxy_to, "http://backend2");
    assert_eq!(second.exclusions.already_tried.len(), 1);
    assert_eq!(
        second.exclusions.already_tried[0].proxy_to,
        "http://backend1"
    );

    assert_eq!(backend_set.available_count(), 0);
    assert!(backend_set.next_backend().is_none());
}

#[test]
fn test_backend_set_reports_overloaded_exclusions() {
    let upstreams = vec![
        make_upstream("http://backend1"),
        make_upstream("http://backend2"),
    ];
    let circuit_breaker_state: crate::types::circuit::CircuitBreakerStateMap =
        Arc::new(DashMap::with_hasher(FxBuildHasher));
    circuit_breaker_state.insert(
        upstreams[0].clone(),
        crate::types::circuit::CircuitBreakerState {
            status: Arc::new(crate::types::circuit::AtomicCircuitStatus::new(
                crate::types::circuit::CircuitStatus::HalfOpen,
            )),
            half_open_in_flight: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            ..Default::default()
        },
    );
    let circuit_breaker = crate::config::CircuitBreakerConfig {
        enabled: true,
        ..Default::default()
    };
    let sink = ferron_observability::CompositeEventSink::new(vec![]);
    let cb = crate::upstream::circuit::CircuitBreaker::new(
        Some(&circuit_breaker_state),
        None,
        &circuit_breaker,
        &sink,
        None,
        false,
    );
    let affinity_map = AffinityMap::new(false);
    let algorithm = LoadBalancerAlgorithmInner::RoundRobin(WeightedRoundRobinState::new());
    let mut backend_set = BackendSet::new(
        &upstreams,
        &algorithm,
        None,
        None,
        None,
        cb,
        None,
        None,
        &affinity_map,
        false,
    );

    let selected = backend_set.next_backend().unwrap();
    assert_eq!(selected.upstream.proxy_to, "http://backend2");
    assert_eq!(selected.exclusions.overloaded.len(), 1);
    assert_eq!(
        selected.exclusions.overloaded[0].proxy_to,
        "http://backend1"
    );
    assert_eq!(
        selected.exclusions.circuit_open,
        [] as [Arc<ResolvedUpstream>; 0]
    );
}

#[test]
fn test_backend_set_reoffers_circuit_refused_backend_on_next_round() {
    let upstreams = vec![
        make_upstream("http://backend1"),
        make_upstream("http://backend2"),
    ];
    let circuit_breaker_state: crate::types::circuit::CircuitBreakerStateMap =
        Arc::new(DashMap::with_hasher(FxBuildHasher));
    let in_flight = Arc::new(std::sync::atomic::AtomicBool::new(true));
    circuit_breaker_state.insert(
        upstreams[0].clone(),
        crate::types::circuit::CircuitBreakerState {
            status: Arc::new(crate::types::circuit::AtomicCircuitStatus::new(
                crate::types::circuit::CircuitStatus::HalfOpen,
            )),
            half_open_in_flight: Arc::clone(&in_flight),
            ..Default::default()
        },
    );
    let circuit_breaker = crate::config::CircuitBreakerConfig {
        enabled: true,
        ..Default::default()
    };
    let sink = ferron_observability::CompositeEventSink::new(vec![]);
    let cb = crate::upstream::circuit::CircuitBreaker::new(
        Some(&circuit_breaker_state),
        None,
        &circuit_breaker,
        &sink,
        None,
        false,
    );
    let affinity_map = AffinityMap::new(false);
    let algorithm = LoadBalancerAlgorithmInner::RoundRobin(WeightedRoundRobinState::new());
    let mut backend_set = BackendSet::new(
        &upstreams,
        &algorithm,
        None,
        None,
        None,
        cb,
        None,
        None,
        &affinity_map,
        false,
    );

    // Round 1: backend1 is half-open with a busy probe slot, so backend2 wins.
    let first = backend_set.next_backend().unwrap();
    assert_eq!(first.upstream.proxy_to, "http://backend2");
    assert_eq!(first.exclusions.overloaded.len(), 1);
    assert_eq!(first.exclusions.overloaded[0].proxy_to, "http://backend1");

    // The probe slot frees up before the next round.
    in_flight.store(false, std::sync::atomic::Ordering::Relaxed);

    // Round 2: backend1 must be re-offered instead of being permanently
    // excluded as "already tried" by the failed acquisition.
    let second = backend_set.next_backend().unwrap();
    assert_eq!(second.upstream.proxy_to, "http://backend1");
    assert_eq!(second.exclusions.already_tried.len(), 1);
    assert_eq!(
        second.exclusions.already_tried[0].proxy_to,
        "http://backend2"
    );
    assert_eq!(
        second.exclusions.overloaded,
        [] as [Arc<ResolvedUpstream>; 0]
    );
}

#[test]
fn test_select_backend_index_weighted_round_robin_unequal_weights() {
    let backends = vec![
        (0, make_upstream_with_weight("http://backend1", 5)),
        (1, make_upstream_with_weight("http://backend2", 1)),
        (2, make_upstream_with_weight("http://backend3", 1)),
    ];
    let state = WeightedRoundRobinState::new();
    let algorithm = LoadBalancerAlgorithmInner::RoundRobin(state);

    // Over 7 selections (total weight), backend1 should be selected 5 times,
    // backend2 and backend3 once each
    let mut counts = [0usize; 3];
    for _ in 0..7 {
        let idx = old_select_backend_index(&algorithm, &backends, None, None);
        counts[idx] += 1;
    }
    assert_eq!(counts[0], 5);
    assert_eq!(counts[1], 1);
    assert_eq!(counts[2], 1);
}

#[test]
fn test_select_backend_index_weighted_round_robin_smooth_distribution() {
    let backends = vec![
        (0, make_upstream_with_weight("http://backend1", 5)),
        (1, make_upstream_with_weight("http://backend2", 1)),
    ];
    let state = WeightedRoundRobinState::new();
    let algorithm = LoadBalancerAlgorithmInner::RoundRobin(state);

    // With weights 5:1, smooth WRR should distribute as:
    // A, A, B, A, A, A (not AAAAAA B)
    let selections: Vec<usize> = (0..6)
        .map(|_| old_select_backend_index(&algorithm, &backends, None, None))
        .collect();

    // Backend1 (weight 5) should be selected 5 times
    let b1_count = selections.iter().filter(|&&x| x == 0).count();
    let b2_count = selections.iter().filter(|&&x| x == 1).count();
    assert_eq!(b1_count, 5);
    assert_eq!(b2_count, 1);

    // Verify smooth distribution: backend2 should not be at the very end
    // In smooth WRR with 5:1, the pattern is typically: 0, 0, 1, 0, 0, 0
    assert!(selections.iter().position(|&x| x == 1).unwrap() < 5);
}

#[test]
fn concurrent_round_robin_selections_keep_the_exact_proportions() {
    let state = WeightedRoundRobinState::new();
    let counts = [const { std::sync::atomic::AtomicUsize::new(0) }; 3];

    // 4 threads with 700 selections each are 400 full rounds of 7.
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                for _ in 0..700 {
                    counts[state.next(&[5, 1, 1])]
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
            });
        }
    });

    assert_eq!(
        counts.map(std::sync::atomic::AtomicUsize::into_inner),
        [2000, 400, 400]
    );
}

#[test]
fn test_weighted_round_robin_state_resize() {
    let state = WeightedRoundRobinState::new();

    let weights1 = [3u32, 1];
    let idx1 = state.next(&weights1);
    assert!(idx1 < 2);

    // Resize to 3 backends
    let weights2 = [3u32, 1, 2];
    let idx2 = state.next(&weights2);
    assert!(idx2 < 3);

    // Resize back to 2 backends
    let idx3 = state.next(&weights1);
    assert!(idx3 < 2);
}

#[test]
fn test_resolve_affinity_index_ip_affinity() {
    let backends = vec![
        make_upstream("http://backend1"),
        make_upstream("http://backend2"),
        make_upstream("http://backend3"),
    ];
    let affinity_type = AffinityType::Ip;

    // IP affinity uses consistent hash ring or modulus
    let key = b"192.168.1.1";
    let idx = resolve_affinity_index(
        &affinity_type,
        key,
        &backends,
        &FxHashSet::default(),
        &AffinityMap::new(false),
    );
    assert!(idx.is_some());
    assert!(idx.unwrap() < backends.len());

    // Same IP should always map to the same backend
    let idx2 = resolve_affinity_index(
        &affinity_type,
        key,
        &backends,
        &FxHashSet::default(),
        &AffinityMap::new(false),
    );
    assert_eq!(idx, idx2);
}

/// One map with rings, and one for backends that depend on the request.
fn affinity_maps() -> [AffinityMap; 2] {
    [false, true].map(AffinityMap::new)
}

/// The backend that affinity picks for each of 1000 clients.
fn affinity_backends(
    map: &AffinityMap,
    backends: &[Arc<ResolvedUpstream>],
) -> Vec<Arc<ResolvedUpstream>> {
    (0..1000)
        .map(|client| {
            let key = format!("client-{client}");
            let excluded = FxHashSet::default();
            let index =
                resolve_affinity_index(&AffinityType::Ip, key.as_bytes(), backends, &excluded, map);
            Arc::clone(&backends[index.unwrap()])
        })
        .collect()
}

#[test]
fn affinity_does_not_depend_on_the_order_of_the_backends() {
    let mut backends = ["http://a", "http://b", "http://c"].map(make_upstream);
    for map in affinity_maps() {
        let before = affinity_backends(&map, &backends);
        for _ in 0..backends.len() {
            backends.rotate_left(1);
            assert_eq!(affinity_backends(&map, &backends), before);
        }
    }
}

/// Backends with one URL, at the addresses 192.0.2.1 to 192.0.2.`count`.
fn addresses_of_one_name(count: u8) -> Vec<Arc<ResolvedUpstream>> {
    (1..=count)
        .map(|host| {
            let mut upstream = Arc::unwrap_or_clone(make_upstream("http://backend:80"));
            upstream.connect_to = Some(([192, 0, 2, host], 80).into());
            Arc::new(upstream)
        })
        .collect()
}

#[test]
fn affinity_uses_every_backend_behind_one_url() {
    let sockets = ["/run/a.sock", "/run/b.sock", "/run/c.sock"].map(|path| {
        let mut upstream = Arc::unwrap_or_clone(make_upstream("http://localhost"));
        upstream.proxy_unix = Some(path.to_owned());
        Arc::new(upstream)
    });
    for backends in [addresses_of_one_name(3), sockets.to_vec()] {
        for map in affinity_maps() {
            let used = affinity_backends(&map, &backends);
            for backend in &backends {
                let clients = used.iter().filter(|used| *used == backend).count();
                assert!((200..=500).contains(&clients), "{clients} for {backend:?}");
            }
        }
    }
}

#[test]
fn a_new_address_moves_clients_only_to_itself() {
    for map in affinity_maps() {
        let before = affinity_backends(&map, &addresses_of_one_name(3));
        let backends = addresses_of_one_name(4);
        let after = affinity_backends(&map, &backends);
        let moved: Vec<_> = before.iter().zip(&after).filter(|(a, b)| a != b).collect();
        assert!((100..=400).contains(&moved.len()), "{}", moved.len());
        assert!(moved.iter().all(|(_, new)| **new == backends[3]));
    }
}

#[test]
fn a_replaced_backend_moves_only_its_own_clients() {
    let [a, b, c, d] = ["http://a", "http://b", "http://c", "http://d"].map(make_upstream);
    let old_backends = [a.clone(), b.clone(), c.clone()];
    let backends = [a, c, d.clone()];
    for (map, unused_map) in affinity_maps().into_iter().zip(affinity_maps()) {
        let before = affinity_backends(&map, &old_backends);
        let after = affinity_backends(&map, &backends);
        assert_eq!(after, affinity_backends(&unused_map, &backends));
        for (old, new) in before.iter().zip(&after) {
            assert!(new == old || *old == b || *new == d, "{old:?} -> {new:?}");
        }
    }
}

#[test]
fn affinity_respects_weights_and_exclusions() {
    let backends = [("http://heavy", 3), ("http://light", 1), ("http://off", 0)]
        .map(|(url, weight)| make_upstream_with_weight(url, weight));
    for map in affinity_maps() {
        let used = affinity_backends(&map, &backends);
        let heavy = used.iter().filter(|used| **used == backends[0]).count();
        assert!((650..=850).contains(&heavy), "{heavy}");
        assert!(!used.contains(&backends[2]));

        let index = |excluded: &[usize]| {
            let excluded = excluded.iter().copied().collect();
            resolve_affinity_index(&AffinityType::Ip, b"client", &backends, &excluded, &map)
        };
        assert_eq!(index(&[0]), Some(1));
        assert_eq!(index(&[0, 1]), None);
    }
}

/// The backends of `tiers`, with the index of the tier as `priority`.
fn tiered(tiers: &[&[&str]]) -> Vec<Arc<ResolvedUpstream>> {
    let in_tier = |(priority, urls): (u16, &&[&str])| {
        let with_priority = |url: &&str| {
            let mut upstream = Arc::unwrap_or_clone(make_upstream(url));
            upstream.inner.priority = priority;
            Arc::new(upstream)
        };
        urls.iter().map(with_priority).collect::<Vec<_>>()
    };
    (0..).zip(tiers).flat_map(in_tier).collect()
}

/// The URLs of the backends that one request of `client` tries, in order.
fn attempts(
    map: &AffinityMap,
    backends: &[Arc<ResolvedUpstream>],
    unhealthy: &[&str],
    client: &str,
) -> Vec<String> {
    let health: HealthCheckStateMap = Arc::new(DashMap::with_hasher(FxBuildHasher));
    for backend in backends {
        let phase = if unhealthy.contains(&backend.proxy_to.as_str()) {
            HealthPhase::Unhealthy {
                fails: 2,
                consecutive_passes: 0,
            }
        } else {
            HealthPhase::default()
        };
        let state = HealthCheckState {
            phase,
            ..HealthCheckState::default()
        };
        health.insert(Arc::clone(backend), state);
    }
    let config = crate::config::CircuitBreakerConfig::default();
    let sink = ferron_observability::CompositeEventSink::new(vec![]);
    let mut backend_set = BackendSet::new(
        backends,
        &LoadBalancerAlgorithmInner::Random,
        None,
        None,
        Some(&health),
        cb_view(&config, &sink),
        Some(&AffinityType::Ip),
        Some(client.as_bytes()),
        map,
        false,
    );
    std::iter::from_fn(|| backend_set.next_backend())
        .map(|selected| selected.upstream.proxy_to.clone())
        .collect()
}

/// The first backend of each of 1000 clients.
fn first_attempts(
    map: &AffinityMap,
    backends: &[Arc<ResolvedUpstream>],
    unhealthy: &[&str],
) -> Vec<String> {
    (0..1000)
        .map(|client| {
            attempts(map, backends, unhealthy, &format!("client-{client}")).swap_remove(0)
        })
        .collect()
}

// Requirement: a client keeps its backend within the tier in use. When the tier
// fails, clients stick within the next one, and return afterwards.
#[test]
fn affinity_chooses_within_the_tier_in_use() {
    let first: &[&str] = &["http://a", "http://b", "http://c"];
    let second: &[&str] = &["http://d", "http://e", "http://f"];
    let backends = tiered(&[first, second]);
    for map in affinity_maps() {
        // The first tier is healthy, fails and comes back.
        for (unhealthy, tier) in [(&[][..], first), (first, second), (&[][..], first)] {
            let used = first_attempts(&map, &backends, unhealthy);
            assert_eq!(used, first_attempts(&map, &backends, unhealthy));
            // Backends of other tiers make no difference.
            assert_eq!(used, first_attempts(&map, &tiered(&[tier]), &[]));
            for backend in tier {
                let clients = used.iter().filter(|used| used == backend).count();
                assert!((200..=500).contains(&clients), "{clients} for {backend}");
            }
        }
    }
}

#[test]
fn an_unhealthy_backend_moves_only_its_own_clients_within_the_tier() {
    let backends = tiered(&[
        &["http://a", "http://b", "http://c"],
        &["http://d", "http://e"],
    ]);
    for map in affinity_maps() {
        let before = first_attempts(&map, &backends, &[]);
        let after = first_attempts(&map, &backends, &["http://b"]);
        for (old, new) in before.iter().zip(&after) {
            assert_eq!(old == "http://b", old != new, "{old} -> {new}");
            assert!(["http://a", "http://c"].contains(&new.as_str()), "{new}");
        }
    }
}

// Requirement: the retries of a request go through the tiers in the same order
// each time, so a client also sticks while no check has marked a backend.
#[test]
fn retries_with_affinity_have_a_fixed_order() {
    let backends = tiered(&[
        &["http://a", "http://b", "http://c"],
        &["http://d", "http://e"],
    ]);
    for map in affinity_maps() {
        for client in 0..100 {
            let client = format!("client-{client}");
            let tried = attempts(&map, &backends, &[], &client);
            assert_eq!(tried.len(), backends.len());
            assert_eq!(tried, attempts(&map, &backends, &[], &client));
            assert!(
                tried
                    .iter()
                    .skip(3)
                    .all(|url| ["http://d", "http://e"].contains(&url.as_str()))
            );
            // The next attempt gets the backend that the client has if the
            // first one is down.
            let first = tried.first().unwrap();
            let without_first = attempts(&map, &backends, &[first.as_str()], &client);
            assert_eq!(tried.get(1), without_first.first());
        }
    }
}

// Requirement: with one tier, the ring alone decides, as in all releases that
// have it. Anything else would move sessions with an upgrade.
#[test]
fn one_tier_uses_the_whole_ring() {
    let backends = [("http://a", 1), ("http://b", 3), ("http://c", 2)]
        .map(|(url, weight)| make_upstream_with_weight(url, weight));
    let ring = ConsistentHashRing::new(&backends);
    let used = first_attempts(&AffinityMap::new(false), &backends, &[]);
    for (client, used) in used.iter().enumerate() {
        let index = ring.get(format!("client-{client}").as_bytes(), &FxHashSet::default());
        assert_eq!(*used, backends[index.unwrap()].proxy_to);
    }
}

#[test]
fn alternating_backends_do_not_rebuild_the_rings() {
    let map = AffinityMap::new(false);
    let rings = || match &map {
        AffinityMap::Rings(rings) => rings.read().clone(),
        AffinityMap::Rendezvous => panic!("the backends do not depend on the request"),
    };
    let lists: Vec<_> = (1..=4).map(addresses_of_one_name).collect();
    let select = |backends: &[Arc<ResolvedUpstream>]| {
        let excluded = FxHashSet::default();
        resolve_affinity_index(&AffinityType::Ip, b"client", backends, &excluded, &map).unwrap()
    };
    let first: Vec<_> = lists.iter().map(|list| select(list)).collect();
    let built = rings();
    for _ in 0..3 {
        let again: Vec<_> = lists.iter().map(|list| select(list)).collect();
        assert_eq!(again, first);
    }
    let same_rings = |rings: &[Arc<ConsistentHashRing>]| {
        built.len() == rings.len() && built.iter().zip(rings).all(|(a, b)| Arc::ptr_eq(a, b))
    };
    assert!(same_rings(&rings()));

    // Neither do settings that do not matter for the ring.
    let mut backends = lists[3].clone();
    let mut backend = Arc::unwrap_or_clone(Arc::clone(&backends[0]));
    backend.inner.limit = Some(1);
    backends[0] = Arc::new(backend);
    assert_eq!(select(&backends), first[3]);
    assert!(same_rings(&rings()));

    // The number of rings stays bounded, and the newest ones stay.
    for count in 5..=20 {
        select(&addresses_of_one_name(count));
    }
    assert_eq!(rings().len(), built.len());
    assert!(!rings()[0].needs_rebuild(&addresses_of_one_name(20)));
}

#[test]
fn test_select_backend_index_least_connections_fewer_connections() {
    let backends = vec![
        (0, make_upstream("http://backend1")),
        (1, make_upstream("http://backend2")),
    ];
    let conn_state: ConnectionsTrackState = Arc::new(DashMap::with_hasher(FxBuildHasher));
    let algorithm = LoadBalancerAlgorithmInner::LeastConnections;

    // Simulate 3 connections on backend1, 0 on backend2
    let tracker1 = Arc::new(());
    let _conn2 = tracker1.clone();
    let _conn3 = tracker1.clone();
    let tracker2 = Arc::new(());
    conn_state.insert(backends[0].1.clone(), tracker1);
    conn_state.insert(backends[1].1.clone(), tracker2);

    // Should pick backend2 (fewer connections)
    let idx = old_select_backend_index(&algorithm, &backends, Some(&conn_state), None);
    assert_eq!(idx, 1);
}

#[test]
fn test_select_backend_index_least_connections_weighted_higher_weight_favored() {
    let backends = vec![
        (0, make_upstream_with_weight("http://backend1", 1)),
        (1, make_upstream_with_weight("http://backend2", 3)),
    ];
    let conn_state: ConnectionsTrackState = Arc::new(DashMap::with_hasher(FxBuildHasher));
    let algorithm = LoadBalancerAlgorithmInner::LeastConnections;

    // Simulate 3 connections on backend1 (weight 1) and 6 connections on backend2 (weight 3)
    // Score for backend1: 3 * 3 = 9 (using backend2's weight)
    // Score for backend2: 6 * 1 = 6 (using backend1's weight)
    // Backend2 has lower score, so it should be selected
    let mut held_refs = vec![];
    let tracker1 = Arc::new(());
    let tracker2 = Arc::new(());
    for _ in 1..3 {
        held_refs.push(tracker1.clone());
    }
    for _ in 1..6 {
        held_refs.push(tracker2.clone());
    }
    conn_state.insert(backends[0].1.clone(), tracker1);
    conn_state.insert(backends[1].1.clone(), tracker2);

    // Should pick backend2 (higher weight compensates for more connections)
    let idx = old_select_backend_index(&algorithm, &backends, Some(&conn_state), None);
    assert_eq!(idx, 1);
    assert_eq!(held_refs.len(), 7);
}

#[test]
fn test_select_backend_index_least_connections_all_zero_weight() {
    let backends = vec![
        (0, make_upstream_with_weight("http://backend1", 0)),
        (1, make_upstream_with_weight("http://backend2", 0)),
    ];
    let conn_state: ConnectionsTrackState = Arc::new(DashMap::with_hasher(FxBuildHasher));
    let algorithm = LoadBalancerAlgorithmInner::LeastConnections;

    // All backends have weight 0, should fall back to index 0
    let idx = old_select_backend_index(&algorithm, &backends, Some(&conn_state), None);
    assert_eq!(idx, 0);
}

#[test]
fn test_select_backend_index_least_connections_weighted_uneven_distribution() {
    let backends = vec![
        (0, make_upstream_with_weight("http://backend1", 1)),
        (1, make_upstream_with_weight("http://backend2", 2)),
        (2, make_upstream_with_weight("http://backend3", 3)),
    ];
    let conn_state: ConnectionsTrackState = Arc::new(DashMap::with_hasher(FxBuildHasher));
    let algorithm = LoadBalancerAlgorithmInner::LeastConnections;

    let mut held_refs = vec![];
    let tracker1 = Arc::new(());
    let tracker2 = Arc::new(());
    let tracker3 = Arc::new(());

    // Simulate a heavy load on backend1
    for _ in 1..100 {
        held_refs.push(tracker1.clone());
    }
    // Moderate load on backend2
    for _ in 1..20 {
        held_refs.push(tracker2.clone());
    }
    // Light load on backend3
    for _ in 1..5 {
        held_refs.push(tracker3.clone());
    }

    conn_state.insert(backends[0].1.clone(), tracker1);
    conn_state.insert(backends[1].1.clone(), tracker2);
    conn_state.insert(backends[2].1.clone(), tracker3);

    // Backend3 should be selected (fewest connections and highest weight)
    let idx = old_select_backend_index(&algorithm, &backends, Some(&conn_state), None);
    assert_eq!(idx, 2);
    assert_eq!(held_refs.len(), 122);
}

#[test]
fn test_select_backend_index_p2c_ewma_basic() {
    let backends = vec![
        (0, make_upstream("http://backend1")),
        (1, make_upstream("http://backend2")),
        (2, make_upstream("http://backend3")),
    ];
    let conn_state: ConnectionsTrackState = Arc::new(DashMap::with_hasher(FxBuildHasher));
    let ewma_state: EwmaStateMap = Arc::new(DashMap::with_hasher(FxBuildHasher));
    let algorithm = LoadBalancerAlgorithmInner::P2cEwma(P2cEwmaParams::default());

    for _ in 0..100 {
        let idx =
            old_select_backend_index(&algorithm, &backends, Some(&conn_state), Some(&ewma_state));
        assert!(idx < backends.len());
    }
}

#[test]
fn test_select_backend_index_p2c_ewma_prefers_lower_latency() {
    let backends = vec![
        (0, make_upstream("http://backend1")),
        (1, make_upstream("http://backend2")),
    ];
    let conn_state: ConnectionsTrackState = Arc::new(DashMap::with_hasher(FxBuildHasher));
    let ewma_state: EwmaStateMap = Arc::new(DashMap::with_hasher(FxBuildHasher));
    let algorithm = LoadBalancerAlgorithmInner::P2cEwma(P2cEwmaParams::default());

    // Initialise trackers so both backends have 0 active connections
    conn_state
        .entry(backends[0].1.clone())
        .or_insert(Arc::new(()));
    conn_state
        .entry(backends[1].1.clone())
        .or_insert(Arc::new(()));

    // Backend1 starts with a low latency record, Backend2 with a high one
    let params = super::lb::p2c_ewma::P2cEwmaParams::default();
    crate::upstream::lb::p2c_ewma::update_ewma(&ewma_state, &backends[0].1, 0.01, &params);
    crate::upstream::lb::p2c_ewma::update_ewma(&ewma_state, &backends[1].1, 2.0, &params);

    // With equal connection counts, the lower-latency backend should win
    let mut backend1_wins = 0;
    let mut backend2_wins = 0;
    for _ in 0..200 {
        let idx =
            old_select_backend_index(&algorithm, &backends, Some(&conn_state), Some(&ewma_state));
        if idx == 0 {
            backend1_wins += 1;
        } else {
            backend2_wins += 1;
        }
    }
    // Backend1 (lower latency) should win significantly more often
    assert!(
        backend1_wins > backend2_wins,
        "expected backend1 (low latency) to be preferred, got {backend1_wins} vs {backend2_wins}"
    );
}

#[test]
fn test_select_backend_index_p2c_ewma_prefers_fewer_connections() {
    let backends = vec![
        (0, make_upstream("http://backend1")),
        (1, make_upstream("http://backend2")),
    ];
    let conn_state: ConnectionsTrackState = Arc::new(DashMap::with_hasher(FxBuildHasher));
    let ewma_state: EwmaStateMap = Arc::new(DashMap::with_hasher(FxBuildHasher));
    let algorithm = LoadBalancerAlgorithmInner::P2cEwma(P2cEwmaParams::default());

    // Equal EWMA latencies
    let params = super::lb::p2c_ewma::P2cEwmaParams::default();
    crate::upstream::lb::p2c_ewma::update_ewma(&ewma_state, &backends[0].1, 0.1, &params);
    crate::upstream::lb::p2c_ewma::update_ewma(&ewma_state, &backends[1].1, 0.1, &params);

    // Backend1 has many active connections
    let tracker1 = Arc::new(());
    conn_state.insert(backends[0].1.clone(), tracker1.clone());
    // Simulate 10 active connections via strong_count
    let mut held_refs = Vec::new();
    for _ in 0..10 {
        held_refs.push(tracker1.clone());
    }

    // Backend2 has few active connections (just the entry tracker)
    let tracker2 = Arc::new(());
    conn_state.insert(backends[1].1.clone(), tracker2);

    let mut backend1_wins = 0;
    let mut backend2_wins = 0;
    for _ in 0..200 {
        let idx =
            old_select_backend_index(&algorithm, &backends, Some(&conn_state), Some(&ewma_state));
        if idx == 0 {
            backend1_wins += 1;
        } else {
            backend2_wins += 1;
        }
    }
    // Backend2 (fewer connections) should win significantly more often
    assert!(
        backend2_wins > backend1_wins,
        "expected backend2 (fewer active connections) to be preferred, got {backend2_wins} vs {backend1_wins}"
    );
    assert_eq!(held_refs.len(), 10);
}

#[test]
fn only_a_comparison_of_two_candidates_gives_a_score() {
    let busy = make_upstream("http://busy");
    let idle = make_upstream("http://idle");
    let conn_state: ConnectionsTrackState = Arc::new(DashMap::with_hasher(FxBuildHasher));
    let busy_tracker = Arc::new(());
    let held_refs = vec![Arc::clone(&busy_tracker); 3];
    conn_state.insert(Arc::clone(&busy), busy_tracker);
    let select = |algorithm: &LoadBalancerAlgorithmInner| {
        let selected = select_backend_index(
            algorithm,
            &[0, 1],
            &[Arc::clone(&busy), Arc::clone(&idle)],
            Some(&conn_state),
            None,
            None,
            std::time::Duration::ZERO,
        );
        (selected.index, selected.selected_score)
    };

    // The score is that of the selected backend, which has no connections.
    assert_eq!(
        select(&LoadBalancerAlgorithmInner::TwoRandomChoices),
        (1, Some(0.0))
    );
    assert_eq!(
        select(&LoadBalancerAlgorithmInner::LeastConnections),
        (1, None)
    );
    assert_eq!(held_refs.len(), 3);
}

#[test]
fn test_p2c_ewma_update() {
    let ewma_state: EwmaStateMap = Arc::new(DashMap::with_hasher(FxBuildHasher));
    let upstream = make_upstream("http://backend1");
    let params = super::lb::p2c_ewma::P2cEwmaParams::default();

    crate::upstream::lb::p2c_ewma::update_ewma(&ewma_state, &upstream, 0.5, &params);
    let data = ewma_state.get(&upstream).unwrap();
    assert!((data.ewma - 0.5).abs() < 1e-9);
    assert_eq!(data.sample_count, 1);
    drop(data);

    crate::upstream::lb::p2c_ewma::update_ewma(&ewma_state, &upstream, 0.3, &params);
    let data = ewma_state.get(&upstream).unwrap();
    assert!((data.ewma - 0.4).abs() < 1e-9);
    assert_eq!(data.sample_count, 2);
    drop(data);
}

#[test]
fn test_p2c_ewma_warmup_transitions_to_ewma() {
    let ewma_state: EwmaStateMap = Arc::new(DashMap::with_hasher(FxBuildHasher));
    let upstream = make_upstream("http://backend1");
    let params = super::lb::p2c_ewma::P2cEwmaParams::default();

    for _ in 0..10 {
        crate::upstream::lb::p2c_ewma::update_ewma(&ewma_state, &upstream, 0.1, &params);
    }
    let (sample_count, ewma) = ewma_state
        .get(&upstream)
        .map(|data| (data.sample_count, data.ewma))
        .unwrap();
    assert_eq!(sample_count, 10);
    assert!((ewma - 0.1).abs() < 1e-9);

    crate::upstream::lb::p2c_ewma::update_ewma(&ewma_state, &upstream, 1.0, &params);
    let (sample_count, ewma) = ewma_state
        .get(&upstream)
        .map(|data| (data.sample_count, data.ewma))
        .unwrap();
    assert_eq!(sample_count, 11);
    let expected = params.alpha.mul_add(1.0, (1.0 - params.alpha) * 0.1);
    assert!((ewma - expected).abs() < 1e-9);
}

#[test]
fn test_p2c_ewma_default_ewma_for_unknown_backend() {
    let ewma_state: EwmaStateMap = Arc::new(DashMap::with_hasher(FxBuildHasher));
    let upstream = make_upstream("http://unknown");
    let params = super::lb::p2c_ewma::P2cEwmaParams::default();

    let ewma = crate::upstream::lb::p2c_ewma::get_decayed_ewma(&ewma_state, &upstream, &params);
    assert!((ewma - params.default_ewma).abs() < 1e-9);
}

#[test]
fn test_p2c_ewma_compute_score() {
    let params = super::lb::p2c_ewma::P2cEwmaParams::default();
    let score = crate::upstream::lb::p2c_ewma::compute_score(0.5, 4, &params);
    // Expected: 0.5 + 4 * 0.5 = 0.5 + 2.0 = 2.5
    let expected = 4.0_f64.mul_add(params.connection_penalty, 0.5);
    assert!((score - expected).abs() < 1e-9);
}
