use std::sync::Arc;
use std::time::Duration;

use ferric_core::admin::{ADMIN_METRICS, AdminMetrics};
use ferric_observability::{
    CompositeEventSink, Event, LogEvent, LogLevel, Measurement, MetricEvent, MetricValue,
};

/// Runs the background admin API metrics collection loop.
///
/// Collects metrics every 1 second and emits them through the composite event sink.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) async fn collect_admin_metrics(
    event_sink: Arc<CompositeEventSink>,
    cancel_token: tokio_util::sync::CancellationToken,
) {
    let mut drift_log = DriftLog::default();
    loop {
        tokio::select! {
            () = cancel_token.cancelled() => break,
            () = tokio::time::sleep(Duration::from_secs(1)) => {}
        }

        emit_metrics(&event_sink, &ADMIN_METRICS);
        drift_log.update(&event_sink, &ADMIN_METRICS);
    }
}

fn emit_metrics(event_sink: &CompositeEventSink, metrics: &AdminMetrics) {
    emit_core_metrics(event_sink, metrics);
    emit_reload_metrics(event_sink, metrics);
    emit_runtime_metrics(event_sink, metrics);
    emit_config_metrics(event_sink, metrics);
}

fn emit_core_metrics(event_sink: &CompositeEventSink, metrics: &AdminMetrics) {
    event_sink.emit(Event::Metric(MetricEvent {
        name: "ferric.admin.uptime",
        attributes: vec![],
        measurement: Measurement::Gauge(MetricValue::F64(
            metrics.start_time.elapsed().as_secs_f64(),
        )),
        unit: Some("s"),
        description: Some("Time since the server started."),
        trace_context: None,
    }));

    event_sink.emit(Event::Metric(MetricEvent {
        name: "ferric.admin.connections_active",
        attributes: vec![],
        measurement: Measurement::Gauge(MetricValue::U64(
            metrics
                .connections_active
                .load(std::sync::atomic::Ordering::Relaxed),
        )),
        unit: Some("{connection}"),
        description: Some("Currently open TCP connections across all HTTP listeners."),
        trace_context: None,
    }));

    event_sink.emit(Event::Metric(MetricEvent {
        name: "ferric.admin.requests_total",
        attributes: vec![],
        measurement: Measurement::Gauge(MetricValue::U64(
            metrics
                .requests_total
                .load(std::sync::atomic::Ordering::Relaxed),
        )),
        unit: Some("{request}"),
        description: Some("Total HTTP requests served across all listeners."),
        trace_context: None,
    }));
}

fn emit_reload_metrics(event_sink: &CompositeEventSink, metrics: &AdminMetrics) {
    event_sink.emit(Event::Metric(MetricEvent {
        name: "ferric.admin.reloads",
        attributes: vec![],
        measurement: Measurement::Gauge(MetricValue::U64(
            metrics.reloads.load(std::sync::atomic::Ordering::Relaxed),
        )),
        unit: Some("{reload}"),
        description: Some("Number of configuration reloads performed."),
        trace_context: None,
    }));

    event_sink.emit(Event::Metric(MetricEvent {
        name: "ferric.admin.observability_events_dropped",
        attributes: vec![],
        measurement: Measurement::Gauge(MetricValue::U64(
            metrics
                .observability_events_dropped
                .load(std::sync::atomic::Ordering::Relaxed),
        )),
        unit: Some("{event}"),
        description: Some("Total number of observability events dropped due to backpressure."),
        trace_context: None,
    }));

    event_sink.emit(Event::Metric(MetricEvent {
        name: "ferric.admin.observability_event_queue_len",
        attributes: vec![],
        measurement: Measurement::Gauge(MetricValue::U64(
            metrics
                .observability_event_queue_len
                .load(std::sync::atomic::Ordering::Relaxed),
        )),
        unit: Some("{event}"),
        description: Some("Approximate current length of the observability event queue."),
        trace_context: None,
    }));

    {
        let reload_metrics = metrics.reload_metrics.read();

        event_sink.emit(Event::Metric(MetricEvent {
            name: "ferric.admin.reload.successful",
            attributes: vec![],
            measurement: Measurement::Gauge(MetricValue::U64(u64::from(
                reload_metrics.last_reload_error.is_none(),
            ))),
            unit: Some("{enabled}"),
            description: Some("Whether the last configuration reload was successful."),
            trace_context: None,
        }));

        event_sink.emit(Event::Metric(MetricEvent {
            name: "ferric.admin.reload.active_generation",
            attributes: vec![],
            measurement: Measurement::Gauge(MetricValue::U64(reload_metrics.active_generation)),
            unit: Some("{generation}"),
            description: Some("Active generation of the configuration being reloaded."),
            trace_context: None,
        }));
    }
}

fn emit_runtime_metrics(event_sink: &CompositeEventSink, metrics: &AdminMetrics) {
    let runtime_metrics = metrics.runtime_metrics.read();

    event_sink.emit(Event::Metric(MetricEvent {
        name: "ferric.admin.runtime.primary_threads",
        attributes: vec![],
        measurement: Measurement::Gauge(MetricValue::U64(
            u64::try_from(runtime_metrics.primary_threads).unwrap_or(u64::MAX),
        )),
        unit: Some("{thread}"),
        description: Some("Number of primary threads."),
        trace_context: None,
    }));

    event_sink.emit(Event::Metric(MetricEvent {
        name: "ferric.admin.runtime.io_uring_supported",
        attributes: vec![],
        measurement: Measurement::Gauge(MetricValue::U64(u64::from(
            runtime_metrics.io_uring_supported,
        ))),
        unit: Some("{enabled}"),
        description: Some("Whether io_uring is supported."),
        trace_context: None,
    }));

    event_sink.emit(Event::Metric(MetricEvent {
        name: "ferric.admin.runtime.io_uring_runtime_enabled",
        attributes: vec![],
        measurement: Measurement::Gauge(MetricValue::U64(u64::from(
            runtime_metrics.io_uring_enabled,
        ))),
        unit: Some("{enabled}"),
        description: Some("Whether io_uring is enabled at runtime."),
        trace_context: None,
    }));
}

fn emit_config_metrics(event_sink: &CompositeEventSink, metrics: &AdminMetrics) {
    let modified = metrics
        .loaded_configuration()
        .and_then(|loaded| loaded.metadata.modified())
        .and_then(|modified| modified.duration_since(std::time::UNIX_EPOCH).ok());
    if let Some(modified) = modified {
        event_sink.emit(Event::Metric(MetricEvent {
            name: "ferric.admin.config_mtime",
            attributes: vec![],
            measurement: Measurement::Gauge(MetricValue::F64(modified.as_secs_f64())),
            unit: Some("s"),
            description: Some(
                "Last modification time of the configuration source (epoch seconds).",
            ),
            trace_context: None,
        }));
    }

    event_sink.emit(Event::Metric(MetricEvent {
        name: "ferric.admin.config_drift",
        attributes: vec![],
        measurement: Measurement::Gauge(MetricValue::U64(u64::from(metrics.has_config_drift()))),
        unit: Some("{drift}"),
        description: Some("Whether configuration drift is detected (1 = drift, 0 = no drift)."),
        trace_context: None,
    }));
}

/// Which state of the configuration drift the log has last told.
#[derive(Default)]
struct DriftLog {
    is_drift: bool,
}

impl DriftLog {
    /// Checks for configuration drift, and logs when that has changed since the last call.
    fn update(&mut self, event_sink: &CompositeEventSink, metrics: &AdminMetrics) {
        if !metrics
            .config_drift_hints_enabled
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            return;
        }

        let Some(loaded_configuration) = metrics.loaded_configuration() else {
            return;
        };
        let was_drift = std::mem::replace(&mut self.is_drift, loaded_configuration.check_drift());
        let (level, message, summary) = match (was_drift, self.is_drift) {
            (false, true) => (
                LogLevel::Warn,
                "Configuration drift detected: configuration source has changed but has not been reloaded",
                "Configuration drift detected",
            ),
            (true, false) => (
                LogLevel::Info,
                "Configuration drift resolved: the configuration in use matches its source",
                "Configuration drift resolved",
            ),
            (true, true) | (false, false) => return,
        };
        event_sink.emit(Event::Log(LogEvent {
            level,
            message: message.to_string(),
            summary: summary.into(),
            target: "ferric-metrics-admin",
            attributes: vec![],
            trace_context: None,
        }));
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;
    use std::sync::mpsc::{Sender, channel};
    use std::time::SystemTime;

    use ferric_core::config::adapter::ConfigurationMetadata;
    use ferric_core::config::file_source::ConfigurationFile;
    use ferric_observability::EventSink;

    use super::*;

    struct SendsSummaries(Sender<String>);

    impl EventSink for SendsSummaries {
        fn emit(&self, event: Event) {
            if let Event::Log(log) = event {
                self.0.send(log.summary.to_string()).unwrap();
            }
        }
    }

    // Requirement: docs/configuration/fundamentals/syntax.md, "Configuration drift hints": a
    // changed file is a warning, and the reload that resolves it is logged as well.
    #[test]
    fn drift_is_logged_until_the_reload_that_resolves_it() {
        let file = std::env::temp_dir().join(format!("ferric-drift-{}", std::process::id()));
        std::fs::write(&file, "a").unwrap();
        let load = || ConfigurationMetadata {
            config_hash: String::new(),
            config_files: vec![ConfigurationFile::read(file.clone()).unwrap().0],
        };
        let metrics = AdminMetrics::new();
        metrics
            .config_drift_hints_enabled
            .store(true, Ordering::Relaxed);
        let (sender, summaries) = channel();
        let sink = CompositeEventSink::new(vec![Arc::new(SendsSummaries(sender))]);
        let mut drift_log = DriftLog::default();
        let mut step = || {
            drift_log.update(&sink, &metrics);
            drift_log.update(&sink, &metrics);
            summaries.try_iter().collect::<Vec<_>>()
        };

        metrics.set_loaded_configuration(load());
        assert_eq!(step(), [""; 0]);

        std::fs::File::options()
            .append(true)
            .open(&file)
            .unwrap()
            .set_modified(SystemTime::UNIX_EPOCH)
            .unwrap();
        let before_reload = metrics.loaded_configuration().unwrap();
        assert_eq!(step(), ["Configuration drift detected"]);
        assert!(metrics.has_config_drift());

        metrics.set_loaded_configuration(load());
        assert!(!metrics.has_config_drift());
        // A check of the old configuration that ends after the reload.
        assert!(before_reload.check_drift());
        assert!(!metrics.has_config_drift());
        assert_eq!(step(), ["Configuration drift resolved"]);

        std::fs::remove_file(&file).unwrap();
    }
}
