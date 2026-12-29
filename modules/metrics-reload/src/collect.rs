use std::sync::Arc;
use std::time::Duration;

use ferric_core::shutdown::RELOAD_STATE;
use ferric_observability::{
    CompositeEventSink, Event, LogAttributeValue, LogEvent, Measurement, MetricAttributeValue,
    MetricEvent, UnsignedOrFloat,
};

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) async fn collect_reload_metrics(
    event_sink: Arc<CompositeEventSink>,
    cancel_token: tokio_util::sync::CancellationToken,
) {
    tokio::time::sleep(Duration::from_millis(100)).await;

    let mut reload_state = RELOAD_STATE.load_full();

    loop {
        tokio::select! {
            () = cancel_token.cancelled() => break,
            () = reload_state.0.cancelled() => {}
        }

        if event_sink.is_empty() {
            ferric_core::log_info!("Reloading configuration...");
        } else {
            event_sink.emit(Event::Log(LogEvent {
                level: ferric_observability::LogLevel::Info,
                message: "Reloading configuration...".to_string(),
                summary: "Configuration reload".into(),
                target: "ferric-metrics-reload",
                attributes: vec![],
                trace_context: None,
            }));
        }

        reload_state = RELOAD_STATE.load_full();
        let error = reload_state.1.get_state().await;

        if let Some(error) = &error {
            // The reload was refused, or a part of the new configuration could
            // not start. The main log tells which one.
            let message = format!("The reload reported an error: {error}");
            if event_sink.is_empty() {
                ferric_core::log_warn!("{message}");
            } else {
                event_sink.emit(Event::Log(LogEvent {
                    level: ferric_observability::LogLevel::Warn,
                    message,
                    summary: "Configuration reload error".into(),
                    target: "ferric-metrics-reload",
                    attributes: vec![("error.message", LogAttributeValue::String(error.clone()))],
                    trace_context: None,
                }));
            }
        }

        let mut attributes = vec![(
            "ferric.reload.successful",
            MetricAttributeValue::Bool(error.is_none()),
        )];
        if let Some(error) = error {
            attributes.push(("error.message", MetricAttributeValue::String(error)));
        }
        event_sink.emit(Event::Metric(MetricEvent {
            name: "ferric.reloads",
            attributes,
            measurement: Measurement::Counter(UnsignedOrFloat::U64(1)),
            unit: Some("{reload}"),
            description: Some("Number of configuration reloads performed."),
            trace_context: None,
        }));
    }
}
