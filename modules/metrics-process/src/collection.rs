use std::num::NonZero;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ferric_core::cast::usize_to_f64;
use ferric_observability::{
    CompositeEventSink, Event, LevelEnd, LevelGuard, LevelMetric, Measurement,
    MetricAttributeValue, MetricEvent, MetricValue, UnsignedOrFloat,
};

cfg_select! {
    target_os = "linux" => {
        mod linux;
        use self::linux::read_process_state;
    }
    windows => {
        mod windows;
        use self::windows::read_process_state;
    }
}

const COLLECTION_INTERVAL: Duration = Duration::from_secs(1);

struct ProcessStateSnapshot {
    cpu_user_time: f64,
    cpu_system_time: f64,
    rss: u64,
    vms: u64,
    /// `None` if the count cannot be read, and on platforms without Unix file descriptors.
    fds_open: Option<usize>,
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(super)` is the narrowest scope that reaches the caller in the crate root; `pub` would trip `unreachable_pub`"
)]
pub(super) async fn collect_process_metrics(
    event_sink: Arc<CompositeEventSink>,
    cancel_token: tokio_util::sync::CancellationToken,
) {
    let parallelism = std::thread::available_parallelism()
        .inspect_err(|e| ferric_core::log_debug!("Failed to count the available CPUs: {}", e))
        .ok();

    let mut previous = None;
    let mut levels = Levels::default();

    loop {
        tokio::select! {
            () = cancel_token.cancelled() => break,
            () = tokio::time::sleep(COLLECTION_INTERVAL) => {}
        }

        let Some(snapshot) = read_process_state() else {
            continue;
        };
        let current = Reading {
            instant: Instant::now(),
            snapshot,
        };
        levels.set(&event_sink, &current.snapshot);
        emit_metrics(
            &event_sink,
            &CpuDeltas::between(previous.as_ref(), &current, parallelism),
        );
        previous = Some(current);
    }
}

static MEMORY_USAGE: LevelMetric = LevelMetric {
    name: "process.memory.usage",
    unit: "By",
    description: "The amount of physical memory in use.",
};

static MEMORY_VIRTUAL: LevelMetric = LevelMetric {
    name: "process.memory.virtual",
    unit: "By",
    description: "The amount of committed virtual memory.",
};

static FILE_DESCRIPTORS: LevelMetric = LevelMetric {
    name: "process.unix.file_descriptor.count",
    unit: "{file_descriptor}",
    description: "Number of unix file descriptors in use by the process.",
};

/// The levels of the process in the targets of the configuration in use.
#[derive(Default)]
struct Levels {
    sink: Option<Arc<CompositeEventSink>>,
    memory_usage: Option<LevelGuard>,
    memory_virtual: Option<LevelGuard>,
    file_descriptors: Option<LevelGuard>,
}

impl Levels {
    /// An unknown count of file descriptors keeps the last one.
    fn set(&mut self, event_sink: &Arc<CompositeEventSink>, now: &ProcessStateSnapshot) {
        let in_use = event_sink.in_use();
        if !self
            .sink
            .as_ref()
            .is_some_and(|sink| Arc::ptr_eq(sink, &in_use))
        {
            // The parts in the targets before the reload go first.
            *self = Self::default();
        }
        let sink = &**self.sink.insert(in_use);
        let fds_open = now.fds_open.and_then(|count| u64::try_from(count).ok());
        for (level, metric, amount) in [
            (&mut self.memory_usage, &MEMORY_USAGE, Some(now.rss)),
            (&mut self.memory_virtual, &MEMORY_VIRTUAL, Some(now.vms)),
            (&mut self.file_descriptors, &FILE_DESCRIPTORS, fds_open),
        ] {
            let Some(amount) = amount else {
                continue;
            };
            level
                .get_or_insert_with(|| sink.hold_level(metric, Vec::new(), amount, LevelEnd::Gone))
                .set(amount);
        }
    }
}

struct Reading {
    instant: Instant,
    snapshot: ProcessStateSnapshot,
}

/// The use of the CPU in one collection interval.
struct CpuDeltas {
    user_time_increase: f64,
    system_time_increase: f64,
    /// `None` for the first reading, which has no interval, and if the number of CPUs is
    /// unknown.
    utilization: Option<CpuUtilization>,
}

#[derive(Debug, PartialEq)]
struct CpuUtilization {
    user: f64,
    system: f64,
}

impl CpuDeltas {
    /// The counters start at 0, so the first reading counts in full for them.
    fn between(
        previous: Option<&Reading>,
        current: &Reading,
        parallelism: Option<NonZero<usize>>,
    ) -> Self {
        let before = previous.map(|previous| &previous.snapshot);
        let now = &current.snapshot;
        let user_time_increase =
            now.cpu_user_time - before.map_or(0.0, |before| before.cpu_user_time);
        let system_time_increase =
            now.cpu_system_time - before.map_or(0.0, |before| before.cpu_system_time);
        let utilization = previous
            .map(|previous| current.instant.duration_since(previous.instant))
            .filter(|elapsed| !elapsed.is_zero())
            .zip(parallelism)
            .map(|(elapsed, parallelism)| {
                let available_time = elapsed.as_secs_f64() * usize_to_f64(parallelism.get());
                CpuUtilization {
                    user: user_time_increase / available_time,
                    system: system_time_increase / available_time,
                }
            });
        Self {
            user_time_increase,
            system_time_increase,
            utilization,
        }
    }
}

fn emit_metrics(event_sink: &CompositeEventSink, deltas: &CpuDeltas) {
    let &CpuDeltas {
        user_time_increase,
        system_time_increase,
        ref utilization,
    } = deltas;
    event_sink.emit(Event::Metric(MetricEvent {
        name: "process.cpu.time",
        attributes: vec![("cpu.mode", MetricAttributeValue::String("user".to_string()))],
        measurement: Measurement::Counter(UnsignedOrFloat::F64(user_time_increase)),
        unit: Some("s"),
        description: Some("Total CPU seconds broken down by different states."),
        trace_context: None,
    }));

    event_sink.emit(Event::Metric(MetricEvent {
        name: "process.cpu.time",
        attributes: vec![(
            "cpu.mode",
            MetricAttributeValue::String("system".to_string()),
        )],
        measurement: Measurement::Counter(UnsignedOrFloat::F64(system_time_increase)),
        unit: Some("s"),
        description: Some("Total CPU seconds broken down by different states."),
        trace_context: None,
    }));

    if let Some(CpuUtilization { user, system }) = utilization {
        for (mode, utilization) in [("user", *user), ("system", *system)] {
            event_sink.emit(Event::Metric(MetricEvent {
                name: "process.cpu.utilization",
                attributes: vec![("cpu.mode", MetricAttributeValue::String(mode.to_string()))],
                measurement: Measurement::Gauge(MetricValue::F64(utilization)),
                unit: Some("1"),
                description: Some(
                    "Difference in process.cpu.time since the last measurement, \
                     divided by the elapsed time and number of CPUs available to the process.",
                ),
                trace_context: None,
            }));
        }
    }
}

#[cfg(test)]
mod tests {
    use ferric_observability::{EventSink, LevelStore};

    use super::*;

    const fn reading(
        instant: Instant,
        cpu_user_time: f64,
        cpu_system_time: f64,
        fds_open: Option<usize>,
    ) -> Reading {
        Reading {
            instant,
            snapshot: ProcessStateSnapshot {
                cpu_user_time,
                cpu_system_time,
                rss: 100,
                vms: 200,
                fds_open,
            },
        }
    }

    // Requirement: `process.cpu.utilization` is the difference in `process.cpu.time` since the
    // last measurement, divided by the elapsed time and the number of CPUs (OpenTelemetry
    // semantic conventions, process metrics). The first reading has no last measurement.
    #[test]
    fn utilization_starts_with_the_second_reading() {
        let start = Instant::now();
        let cpus = NonZero::new(4);
        let first = reading(start, 40.0, 20.0, None);
        let deltas = CpuDeltas::between(None, &first, cpus);
        assert_eq!(deltas.utilization, None);
        assert!((deltas.user_time_increase - 40.0).abs() < f64::EPSILON);
        assert!((deltas.system_time_increase - 20.0).abs() < f64::EPSILON);

        let second = reading(start + Duration::from_secs(2), 44.0, 21.0, None);
        let deltas = CpuDeltas::between(Some(&first), &second, cpus);
        let expected = CpuUtilization {
            user: 0.5,
            system: 0.125,
        };
        assert_eq!(deltas.utilization, Some(expected));
        assert!((deltas.user_time_increase - 4.0).abs() < f64::EPSILON);

        let deltas = CpuDeltas::between(Some(&first), &second, None);
        assert_eq!(deltas.utilization, None);
    }

    struct Target(Arc<LevelStore>);

    impl EventSink for Target {
        fn emit(&self, _event: Event) {}

        fn levels(&self) -> Option<&Arc<LevelStore>> {
            Some(&self.0)
        }
    }

    // Requirement: the levels are the last known readings of the process, and stay at an unknown
    // count of file descriptors.
    #[test]
    fn the_levels_are_the_last_known_readings() {
        let store = Arc::new(LevelStore::default());
        let target: Arc<dyn EventSink> = Arc::new(Target(Arc::clone(&store)));
        let sink = Arc::new(CompositeEventSink::new(vec![target]));
        let mut levels = Levels::default();
        for (fds_open, expected) in [
            (None, vec![100, 200]),
            (Some(10), vec![10, 100, 200]),
            (None, vec![10, 100, 200]),
            (Some(8), vec![8, 100, 200]),
        ] {
            let snapshot = reading(Instant::now(), 0.0, 0.0, fds_open).snapshot;
            levels.set(&sink, &snapshot);
            let mut amounts: Vec<_> = store.readings().iter().map(|level| level.amount).collect();
            amounts.sort_unstable();
            assert_eq!(amounts, expected);
        }
        drop(levels);
        assert_eq!(store.readings(), []);
    }
}
