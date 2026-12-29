use std::num::NonZero;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ferric_core::cast::usize_to_f64;
use ferric_observability::{
    CompositeEventSink, Event, Measurement, MetricAttributeValue, MetricEvent, MetricValue,
    SignedOrFloat, UnsignedOrFloat,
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

/// Signed difference `current - previous` of two gauge readings, saturating at
/// the `i64` bounds instead of wrapping.
fn signed_delta(current: u64, previous: u64) -> i64 {
    if current >= previous {
        i64::try_from(current - previous).unwrap_or(i64::MAX)
    } else {
        i64::try_from(previous - current).map_or(i64::MIN, |decrease| -decrease)
    }
}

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
        emit_metrics(
            &event_sink,
            &MetricDeltas::between(previous.as_ref(), &current, parallelism),
        );
        previous = Some(current.or_known_from(previous));
    }
}

struct Reading {
    instant: Instant,
    snapshot: ProcessStateSnapshot,
}

impl Reading {
    /// Keeps the last known count of file descriptors, which the counter still has.
    fn or_known_from(mut self, previous: Option<Self>) -> Self {
        let known = previous.and_then(|previous| previous.snapshot.fds_open);
        self.snapshot.fds_open = self.snapshot.fds_open.or(known);
        self
    }
}

/// Values computed for one collection interval.
struct MetricDeltas {
    cpu_user_time_increase: f64,
    cpu_system_time_increase: f64,
    /// `None` for the first reading, which has no interval, and if the number of CPUs is
    /// unknown.
    cpu_utilization: Option<CpuUtilization>,
    rss_diff: i64,
    vms_diff: i64,
    fd_increase: Option<i64>,
}

#[derive(Debug, PartialEq)]
struct CpuUtilization {
    user: f64,
    system: f64,
}

impl MetricDeltas {
    /// The counters start at 0, so the first reading counts in full for them.
    fn between(
        previous: Option<&Reading>,
        current: &Reading,
        parallelism: Option<NonZero<usize>>,
    ) -> Self {
        let before = previous.map(|previous| &previous.snapshot);
        let now = &current.snapshot;
        let cpu_user_time_increase =
            now.cpu_user_time - before.map_or(0.0, |before| before.cpu_user_time);
        let cpu_system_time_increase =
            now.cpu_system_time - before.map_or(0.0, |before| before.cpu_system_time);
        let cpu_utilization = previous
            .map(|previous| current.instant.duration_since(previous.instant))
            .filter(|elapsed| !elapsed.is_zero())
            .zip(parallelism)
            .map(|(elapsed, parallelism)| {
                let available_time = elapsed.as_secs_f64() * usize_to_f64(parallelism.get());
                CpuUtilization {
                    user: cpu_user_time_increase / available_time,
                    system: cpu_system_time_increase / available_time,
                }
            });
        let fds_before = before.and_then(|before| before.fds_open).unwrap_or(0);
        Self {
            cpu_user_time_increase,
            cpu_system_time_increase,
            cpu_utilization,
            rss_diff: signed_delta(now.rss, before.map_or(0, |before| before.rss)),
            vms_diff: signed_delta(now.vms, before.map_or(0, |before| before.vms)),
            fd_increase: now.fds_open.map(|fds_open| {
                signed_delta(
                    u64::try_from(fds_open).unwrap_or(u64::MAX),
                    u64::try_from(fds_before).unwrap_or(u64::MAX),
                )
            }),
        }
    }
}

fn emit_metrics(event_sink: &CompositeEventSink, deltas: &MetricDeltas) {
    let &MetricDeltas {
        cpu_user_time_increase,
        cpu_system_time_increase,
        ref cpu_utilization,
        rss_diff,
        vms_diff,
        fd_increase,
    } = deltas;
    event_sink.emit(Event::Metric(MetricEvent {
        name: "process.cpu.time",
        attributes: vec![("cpu.mode", MetricAttributeValue::String("user".to_string()))],
        measurement: Measurement::Counter(UnsignedOrFloat::F64(cpu_user_time_increase)),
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
        measurement: Measurement::Counter(UnsignedOrFloat::F64(cpu_system_time_increase)),
        unit: Some("s"),
        description: Some("Total CPU seconds broken down by different states."),
        trace_context: None,
    }));

    if let Some(CpuUtilization { user, system }) = cpu_utilization {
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

    event_sink.emit(Event::Metric(MetricEvent {
        name: "process.memory.usage",
        attributes: vec![],
        measurement: Measurement::UpDownCounter(SignedOrFloat::I64(rss_diff)),
        unit: Some("By"),
        description: Some("The amount of physical memory in use."),
        trace_context: None,
    }));

    event_sink.emit(Event::Metric(MetricEvent {
        name: "process.memory.virtual",
        attributes: vec![],
        measurement: Measurement::UpDownCounter(SignedOrFloat::I64(vms_diff)),
        unit: Some("By"),
        description: Some("The amount of committed virtual memory."),
        trace_context: None,
    }));

    if let Some(fd_increase) = fd_increase {
        event_sink.emit(Event::Metric(MetricEvent {
            name: "process.unix.file_descriptor.count",
            attributes: vec![],
            measurement: Measurement::UpDownCounter(SignedOrFloat::I64(fd_increase)),
            unit: Some("{file_descriptor}"),
            description: Some("Number of unix file descriptors in use by the process."),
            trace_context: None,
        }));
    }
}

#[cfg(test)]
mod tests {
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
        let deltas = MetricDeltas::between(None, &first, cpus);
        assert_eq!(deltas.cpu_utilization, None);
        assert!((deltas.cpu_user_time_increase - 40.0).abs() < f64::EPSILON);
        assert!((deltas.cpu_system_time_increase - 20.0).abs() < f64::EPSILON);
        assert_eq!((deltas.rss_diff, deltas.vms_diff), (100, 200));

        let second = reading(start + Duration::from_secs(2), 44.0, 21.0, None);
        let deltas = MetricDeltas::between(Some(&first), &second, cpus);
        let expected = CpuUtilization {
            user: 0.5,
            system: 0.125,
        };
        assert_eq!(deltas.cpu_utilization, Some(expected));
        assert!((deltas.cpu_user_time_increase - 4.0).abs() < f64::EPSILON);
        assert_eq!((deltas.rss_diff, deltas.vms_diff), (0, 0));

        let deltas = MetricDeltas::between(Some(&first), &second, None);
        assert_eq!(deltas.cpu_utilization, None);
    }

    // Requirement: the counter of file descriptors is right again after an unknown count.
    #[test]
    fn an_unknown_descriptor_count_is_skipped() {
        let now = Instant::now();
        let mut previous = None;
        let mut increases = Vec::new();
        for fds_open in [Some(10), None, Some(12)] {
            let current = reading(now, 0.0, 0.0, fds_open);
            increases.push(MetricDeltas::between(previous.as_ref(), &current, None).fd_increase);
            previous = Some(current.or_known_from(previous));
        }
        assert_eq!(increases, [Some(10), None, Some(2)]);
    }

    #[test]
    fn signed_delta_is_the_difference_inside_i64() {
        assert_eq!(signed_delta(10, 3), 7);
        assert_eq!(signed_delta(3, 10), -7);
        assert_eq!(signed_delta(5, 5), 0);
    }

    #[test]
    fn signed_delta_saturates_instead_of_wrapping() {
        assert_eq!(signed_delta(u64::MAX, 0), i64::MAX);
        assert_eq!(signed_delta(0, u64::MAX), i64::MIN);
    }
}
