use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};
use std::thread::ThreadId;

use dashmap::DashMap;
use rustc_hash::FxBuildHasher;

use crate::types::upstream::ResolvedUpstream;

/// Global pool depth stats collector.
///
/// Tracks idle and outstanding connection counts per (worker thread, upstream) pair.
/// Updated at pull/return boundaries and consumed by a background gauge emission task.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) static POOL_STATS: LazyLock<PoolStatsCollector> = LazyLock::new(PoolStatsCollector::new);

/// Key of the per-thread pool stats: (worker thread, upstream).
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) type StatsKey = (ThreadId, Arc<ResolvedUpstream>);

#[derive(Default)]
struct Counters {
    idle: AtomicUsize,
    outstanding: AtomicUsize,
}

impl Counters {
    fn depth(&self) -> PoolDepth {
        PoolDepth {
            idle: self.idle.load(Ordering::Relaxed),
            outstanding: self.outstanding.load(Ordering::Relaxed),
        }
    }
}

/// The connections of one thread to one upstream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct PoolDepth {
    pub idle: usize,
    pub outstanding: usize,
}

impl PoolDepth {
    const fn is_zero(self) -> bool {
        self.idle == 0 && self.outstanding == 0
    }
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct PoolStatsCollector {
    counters: DashMap<StatsKey, Counters, FxBuildHasher>,
}

impl PoolStatsCollector {
    #[inline]
    fn new() -> Self {
        Self {
            counters: DashMap::with_hasher(FxBuildHasher),
        }
    }

    #[inline]
    pub(super) fn record_idle_eviction(
        &self,
        thread_id: ThreadId,
        upstream: &Arc<ResolvedUpstream>,
        evicted: usize,
    ) {
        if evicted == 0 {
            return;
        }
        let entry = self.counters(thread_id, upstream);
        entry.value().idle.fetch_sub(evicted, Ordering::Relaxed);
    }

    #[inline]
    pub(super) fn record_pull(
        &self,
        thread_id: ThreadId,
        upstream: &Arc<ResolvedUpstream>,
        had_idle: bool,
    ) {
        let entry = self.counters(thread_id, upstream);
        entry.value().outstanding.fetch_add(1, Ordering::Relaxed);
        if had_idle {
            entry.value().idle.fetch_sub(1, Ordering::Relaxed);
        }
    }

    #[inline]
    pub(super) fn record_return(
        &self,
        thread_id: ThreadId,
        upstream: &Arc<ResolvedUpstream>,
        stored: bool,
    ) {
        let entry = self.counters(thread_id, upstream);
        entry.value().outstanding.fetch_sub(1, Ordering::Relaxed);
        if stored {
            entry.value().idle.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Records a connection that others can use while its slot stays in use.
    #[inline]
    pub(super) fn record_share(&self, thread_id: ThreadId, upstream: &Arc<ResolvedUpstream>) {
        let entry = self.counters(thread_id, upstream);
        entry.value().idle.fetch_add(1, Ordering::Relaxed);
    }

    /// The counters of one thread and upstream, created at zero on first use.
    fn counters(
        &self,
        thread_id: ThreadId,
        upstream: &Arc<ResolvedUpstream>,
    ) -> dashmap::mapref::one::Ref<'_, StatsKey, Counters> {
        let key = (thread_id, upstream.clone());
        self.counters
            .get(&key)
            .unwrap_or_else(|| self.counters.entry(key).or_default().downgrade())
    }

    /// The current counts, for a periodic report.
    ///
    /// Forgets the counters that are reported as zero, since the URL of an
    /// upstream can depend on the request. The next connection creates new ones.
    #[must_use]
    pub(crate) fn report(&self) -> Vec<(StatsKey, PoolDepth)> {
        let depths = self.snapshot();
        for (key, depth) in &depths {
            if depth.is_zero() {
                // Updates hold the lock of the entry, so this loses none.
                self.counters
                    .remove_if(key, |_, counters| counters.depth().is_zero());
            }
        }
        depths
    }

    /// The connections of all threads to `upstream`.
    #[cfg(test)]
    pub(crate) fn depth_of(&self, upstream: &Arc<ResolvedUpstream>) -> PoolDepth {
        self.snapshot()
            .into_iter()
            .filter(|((_, other), _)| other == upstream)
            .fold(
                PoolDepth {
                    idle: 0,
                    outstanding: 0,
                },
                |sum, (_, depth)| PoolDepth {
                    idle: sum.idle + depth.idle,
                    outstanding: sum.outstanding + depth.outstanding,
                },
            )
    }

    pub(super) fn snapshot(&self) -> Vec<(StatsKey, PoolDepth)> {
        self.counters
            .iter()
            .map(|entry| (entry.key().clone(), entry.value().depth()))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn upstream() -> Arc<ResolvedUpstream> {
        Arc::new(ResolvedUpstream {
            proxy_to: "http://backend".to_string(),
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

    // Requirement: an upstream without connections takes no memory once its
    // counts are reported, and one with connections keeps its counts.
    #[test]
    fn a_report_forgets_only_upstreams_without_connections() {
        let collector = PoolStatsCollector::new();
        let upstream = upstream();
        let thread_id = std::thread::current().id();
        let report = || -> Vec<(usize, usize)> {
            collector
                .report()
                .into_iter()
                .map(|(_, depth)| (depth.idle, depth.outstanding))
                .collect()
        };

        collector.record_pull(thread_id, &upstream, false);
        assert_eq!(report(), [(0, 1)]);
        collector.record_return(thread_id, &upstream, true);
        assert_eq!(report(), [(1, 0)]);
        assert_eq!(report(), [(1, 0)]);
        collector.record_idle_eviction(thread_id, &upstream, 1);
        // The gauges get their last value once.
        assert_eq!(report(), [(0, 0)]);
        assert_eq!(report(), Vec::<(usize, usize)>::new());
        assert!(collector.counters.is_empty());

        collector.record_pull(thread_id, &upstream, false);
        assert_eq!(report(), [(0, 1)]);
    }

    #[test]
    fn test_pool_stats_collector() {
        let collector = PoolStatsCollector::new();
        let upstream = upstream();

        // Record some pulls and returns
        // - record_pull with had_idle = true: +1 outstanding, -1 idle
        // - record_pull with had_idle = false: +1 outstanding, 0 idle
        // - record_return with stored = true: -1 outstanding, +1 idle
        // - record_return with stored = false: -1 outstanding, 0 idle
        let thread_id = std::thread::current().id();
        collector.record_pull(thread_id, &upstream, false); // +1 outstanding, 0 idle
        collector.record_return(thread_id, &upstream, true); // -1 outstanding, +1 idle
        collector.record_pull(thread_id, &upstream, true); // +1 outstanding, -1 idle
        collector.record_pull(thread_id, &upstream, false); // +1 outstanding, 0 idle
        collector.record_return(thread_id, &upstream, false); // -1 outstanding, 0 idle

        let snapshot = collector.snapshot();
        assert_eq!(snapshot.len(), 1);
        let ((_thread_id, recorded_upstream), depth) = &snapshot[0];
        assert_eq!(recorded_upstream.proxy_to, "http://backend");
        assert_eq!(
            *depth,
            PoolDepth {
                idle: 0,
                outstanding: 1
            }
        );
    }
}
