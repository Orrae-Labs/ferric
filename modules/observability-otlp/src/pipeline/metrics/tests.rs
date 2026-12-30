#![cfg(test)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use ferric_observability::{LevelMetric, MetricAttributeValue, MetricEvent};
use tokio::sync::Mutex;

use super::histogram::EXPO_MAX_SCALE;
use super::*;
use crate::transport::client::{ExportFailure, FailureReason, TransportFailure};

fn event(name: &'static str, measurement: Measurement) -> MetricEvent {
    MetricEvent {
        name,
        attributes: Vec::new(),
        measurement,
        unit: None,
        description: None,
        trace_context: None,
    }
}

fn mock_exporter() -> Arc<MockExporter> {
    Arc::new(MockExporter::default())
}

/// Mock exporter: records requests, optionally fails them.
#[derive(Default)]
struct MockExporter {
    requests: Mutex<Vec<ExportMetricsServiceRequest>>,
    fail: AtomicBool,
}

impl MockExporter {
    async fn request_count(&self) -> usize {
        self.requests.lock().await.len()
    }
}

impl MetricExporter for MockExporter {
    fn export_metrics<'a>(
        &'a self,
        request: &'a ExportMetricsServiceRequest,
    ) -> ExportMetricsFuture<'a> {
        Box::pin(async move {
            self.requests.lock().await.push(request.clone());
            if self.fail.load(Ordering::Relaxed) {
                ExportResult::Failure(ExportFailure::Retryable {
                    retry_after: None,
                    reason: FailureReason::Transport(TransportFailure::Timeout),
                })
            } else {
                ExportResult::Success
            }
        })
    }
}

async fn wait_until<F, Fut>(mut condition: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    tokio::time::timeout(Duration::from_secs(5), async {
        while !condition().await {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("condition not met within 5 s");
}

fn spawn_pipeline(
    exporter: Arc<MockExporter>,
    interval: Duration,
) -> (MetricPipeline, tokio_util::sync::CancellationToken) {
    spawn_pipeline_with(
        exporter,
        interval,
        ExemplarCapture::Enabled,
        HistogramLayout::Exponential,
    )
}

fn spawn_pipeline_with(
    exporter: Arc<MockExporter>,
    interval: Duration,
    exemplar_capture: ExemplarCapture,
    histogram_layout: HistogramLayout,
) -> (MetricPipeline, tokio_util::sync::CancellationToken) {
    let cancel = tokio_util::sync::CancellationToken::new();
    let pipeline = MetricPipeline::spawn_with_config(
        exporter,
        "test-service".into(),
        cancel.clone(),
        interval,
        Duration::from_secs(5),
        MetricStore::new(exemplar_capture, histogram_layout, Box::new(Vec::new)),
    );
    (pipeline, cancel)
}

#[tokio::test]
async fn sums_and_gauges_export_cumulative_points() {
    let mock = mock_exporter();
    let (pipeline, cancel) = spawn_pipeline(mock.clone(), Duration::from_secs(3600));

    pipeline.store.record(
        &event("req.count", Measurement::Counter(UnsignedOrFloat::U64(10))),
        &[],
        &mut DistinctValueTracker::new(),
    );
    pipeline.store.record(
        &event("req.count", Measurement::Counter(UnsignedOrFloat::U64(5))),
        &[],
        &mut DistinctValueTracker::new(),
    );
    pipeline.store.record(
        &event("mem.bytes", Measurement::Gauge(MetricValue::I64(7))),
        &[],
        &mut DistinctValueTracker::new(),
    );

    cancel.cancel();
    pipeline.wait_done().await;

    let requests = mock.requests.lock().await.clone();
    let metrics = &requests[0].resource_metrics[0].scope_metrics[0].metrics;
    let count = metrics
        .iter()
        .find(|metric| metric.name == "req.count")
        .unwrap();
    let crate::proto::opentelemetry::proto::metrics::v1::metric::Data::Sum(sum) =
        count.data.as_ref().unwrap()
    else {
        panic!("req.count is not a sum");
    };
    assert!(sum.is_monotonic);
    assert_eq!(
        sum.aggregation_temporality,
        i32::from(AggregationTemporality::Cumulative)
    );
    assert_eq!(
        sum.data_points[0].value,
        Some(number_data_point::Value::AsInt(15))
    );

    let gauge = metrics
        .iter()
        .find(|metric| metric.name == "mem.bytes")
        .unwrap();
    let crate::proto::opentelemetry::proto::metrics::v1::metric::Data::Gauge(gauge_data) =
        gauge.data.as_ref().unwrap()
    else {
        panic!("mem.bytes is not a gauge");
    };
    assert_eq!(
        gauge_data.data_points[0].value,
        Some(number_data_point::Value::AsInt(7))
    );
}

#[tokio::test]
async fn monotonic_counter_drops_negative_deltas() {
    let mock = mock_exporter();
    let (pipeline, cancel) = spawn_pipeline(mock.clone(), Duration::from_secs(3600));

    pipeline.store.record(
        &event("calls", Measurement::Counter(UnsignedOrFloat::F64(3.0))),
        &[],
        &mut DistinctValueTracker::new(),
    );
    pipeline.store.record(
        &event("calls", Measurement::Counter(UnsignedOrFloat::F64(-2.0))),
        &[],
        &mut DistinctValueTracker::new(),
    );
    pipeline.store.record(
        &event("calls", Measurement::Counter(UnsignedOrFloat::F64(1.5))),
        &[],
        &mut DistinctValueTracker::new(),
    );

    cancel.cancel();
    pipeline.wait_done().await;

    let requests = mock.requests.lock().await.clone();
    let metrics = &requests[0].resource_metrics[0].scope_metrics[0].metrics;
    let crate::proto::opentelemetry::proto::metrics::v1::metric::Data::Sum(sum) =
        metrics[0].data.as_ref().unwrap()
    else {
        panic!("calls is not a sum");
    };
    assert_eq!(
        sum.data_points[0].value,
        Some(number_data_point::Value::AsDouble(4.5))
    );
}

fn sum_value(aggregate: &Aggregate) -> Option<Scalar> {
    match aggregate {
        Aggregate::Counter { value } => Some(*value),
        Aggregate::Gauge { .. } | Aggregate::Histogram(_) => None,
    }
}

#[test]
fn sums_refuse_other_instruments_and_value_kinds() {
    // Requirement: a sum changes only for its own instrument type and the
    // value kind it was created with; an integer sum refuses an overflowing
    // delta.
    let mut counter = Aggregate::Counter {
        value: Scalar::Double(1.0),
    };
    assert!(!apply(
        &mut counter,
        &Measurement::Counter(UnsignedOrFloat::U64(2))
    ));
    assert!(!apply(
        &mut counter,
        &Measurement::Gauge(MetricValue::F64(2.0))
    ));
    assert!(!apply(
        &mut counter,
        &Measurement::Histogram {
            buckets: None,
            sample: UnsignedOrFloat::F64(2.0)
        }
    ));
    // OTLP `Sum.is_monotonic`: a monotonic sum never decreases.
    assert!(!apply(
        &mut counter,
        &Measurement::Counter(UnsignedOrFloat::F64(-0.5))
    ));
    assert_eq!(sum_value(&counter), Some(Scalar::Double(1.0)));
    assert!(apply(
        &mut counter,
        &Measurement::Counter(UnsignedOrFloat::F64(2.0))
    ));
    assert_eq!(sum_value(&counter), Some(Scalar::Double(3.0)));

    let mut uint_counter = Aggregate::Counter {
        value: Scalar::Uint(u64::MAX),
    };
    assert!(!apply(
        &mut uint_counter,
        &Measurement::Counter(UnsignedOrFloat::U64(1))
    ));
    assert!(!apply(
        &mut uint_counter,
        &Measurement::Counter(UnsignedOrFloat::F64(1.0))
    ));
    assert_eq!(sum_value(&uint_counter), Some(Scalar::Uint(u64::MAX)));
}

#[test]
fn gauges_and_histograms_refuse_other_instruments() {
    // Requirement: a gauge takes any value kind from a gauge event and
    // nothing else; a histogram takes values from a histogram event only.
    let mut gauge = Aggregate::Gauge {
        value: Scalar::Double(1.0),
    };
    assert!(!apply(
        &mut gauge,
        &Measurement::Counter(UnsignedOrFloat::U64(1))
    ));
    assert!(apply(&mut gauge, &Measurement::Gauge(MetricValue::I64(-4))));
    std::assert_matches!(
        gauge,
        Aggregate::Gauge {
            value: Scalar::Int(-4)
        }
    );

    let mut histogram = Aggregate::Histogram(HistogramAgg::Explicit(ExplicitHistogram::new()));
    assert!(!apply(
        &mut histogram,
        &Measurement::Gauge(MetricValue::F64(1.0))
    ));
    assert!(apply(
        &mut histogram,
        &Measurement::Histogram {
            buckets: None,
            sample: UnsignedOrFloat::U64(1)
        }
    ));
    let Aggregate::Histogram(HistogramAgg::Explicit(histogram)) = histogram else {
        panic!("the aggregate stays an explicit histogram");
    };
    assert_eq!(histogram.to_proto(Vec::new(), 0, 0, Vec::new()).count, 1);
}

#[tokio::test]
async fn rejected_first_sample_does_not_create_phantom_series() {
    let mock = mock_exporter();
    let (pipeline, cancel) = spawn_pipeline(mock.clone(), Duration::from_secs(3600));

    let mut tracker = DistinctValueTracker::new();
    // Every sample is rejected: negative deltas on a monotonic counter, and
    // histogram samples that are no finite numbers. A
    // rejected first observation must not create the series, or a zero-valued
    // point with no start time would be exported on every interval forever.
    for delta in [-1.0, -2.0, -3.0] {
        pipeline.store.record(
            &event("calls", Measurement::Counter(UnsignedOrFloat::F64(delta))),
            &[],
            &mut tracker,
        );
    }
    let sample = UnsignedOrFloat::F64(f64::NAN);
    for buckets in [None, Some(std::borrow::Cow::Borrowed(&[1.0][..]))] {
        let measurement = Measurement::Histogram { buckets, sample };
        let event = event("duration", measurement);
        pipeline.store.record(&event, &[], &mut tracker);
    }

    cancel.cancel();
    pipeline.wait_done().await;

    let requests = mock.requests.lock().await.clone();
    assert!(
        requests.is_empty(),
        "a series whose samples were all rejected must not be exported"
    );
}

#[tokio::test]
async fn start_time_is_first_observation_and_stamps_advance() {
    let mock = mock_exporter();
    let (pipeline, cancel) = spawn_pipeline(mock.clone(), Duration::from_secs(3600));

    pipeline.store.record(
        &event("t", Measurement::Counter(UnsignedOrFloat::U64(1))),
        &[],
        &mut DistinctValueTracker::new(),
    );
    let metrics = pipeline.store.collect().unwrap();
    let metrics2 = pipeline.store.collect().unwrap();

    let point = first_sum_point(&metrics, "t");
    let point2 = first_sum_point(&metrics2, "t");
    assert!(point.start_time_unix_nano > 0);
    // Cumulative: the start time is fixed from the first export.
    assert_eq!(point.start_time_unix_nano, point2.start_time_unix_nano);
    // The measurement timestamp is at or after the start, and does not go
    // backwards across exports.
    assert!(point2.time_unix_nano >= point.time_unix_nano);
    assert!(point.time_unix_nano >= point.start_time_unix_nano);

    cancel.cancel();
    pipeline.wait_done().await;
}

#[tokio::test]
async fn exponential_histogram_accumulates_magnitude_statistics() {
    let mock = mock_exporter();
    let (pipeline, cancel) = spawn_pipeline(mock.clone(), Duration::from_secs(3600));

    let values = [20u64, 200, 10, 1_000_000_000, 2, 5, 0, 0];
    let mut tracker = DistinctValueTracker::new();
    for value in values {
        pipeline.store.record(
            &event(
                "latency",
                Measurement::Histogram {
                    buckets: None,
                    sample: UnsignedOrFloat::U64(value),
                },
            ),
            &[],
            &mut tracker,
        );
    }

    cancel.cancel();
    pipeline.wait_done().await;

    let requests = mock.requests.lock().await.clone();
    let metrics = &requests[0].resource_metrics[0].scope_metrics[0].metrics;
    let histogram = metrics
        .iter()
        .find(|metric| metric.name == "latency")
        .unwrap();
    let crate::proto::opentelemetry::proto::metrics::v1::metric::Data::ExponentialHistogram(data) =
        histogram.data.as_ref().unwrap()
    else {
        panic!("latency is not an exponential histogram");
    };
    assert_eq!(
        data.aggregation_temporality,
        i32::from(AggregationTemporality::Cumulative)
    );
    let point = &data.data_points[0];
    assert_eq!(point.count, 8);
    assert_eq!(point.zero_count, 2);
    assert_eq!(point.sum, Some(1_000_000_237.0));
    // min/max include the zero-valued samples (the SDK records them too).
    assert_eq!(point.min, Some(0.0));
    assert_eq!(point.max, Some(1_000_000_000.0));
    assert!(point.scale > 0 && point.scale <= i32::from(EXPO_MAX_SCALE));
    // count must equal the zero-count plus the union of the two bucket sets.
    let bucket_total = point
        .positive
        .as_ref()
        .unwrap()
        .bucket_counts
        .iter()
        .sum::<u64>()
        + point
            .negative
            .as_ref()
            .unwrap()
            .bucket_counts
            .iter()
            .sum::<u64>();
    assert_eq!(point.count, point.zero_count + bucket_total);
    // All values are positive here, so the negative side has no counts.
    assert_eq!(
        point
            .negative
            .as_ref()
            .unwrap()
            .bucket_counts
            .iter()
            .sum::<u64>(),
        0
    );
}

#[tokio::test]
async fn explicit_histogram_exports_fixed_buckets() {
    let mock = mock_exporter();
    let (pipeline, cancel) = spawn_pipeline_with(
        mock.clone(),
        Duration::from_secs(3600),
        ExemplarCapture::Enabled,
        HistogramLayout::Explicit,
    );

    let values = [1u64, 60, 0, 5000, 20_000];
    let mut tracker = DistinctValueTracker::new();
    for value in values {
        pipeline.store.record(
            &event(
                "latency",
                Measurement::Histogram {
                    buckets: None,
                    sample: UnsignedOrFloat::U64(value),
                },
            ),
            &[],
            &mut tracker,
        );
    }

    cancel.cancel();
    pipeline.wait_done().await;

    let requests = mock.requests.lock().await.clone();
    let metrics = &requests[0].resource_metrics[0].scope_metrics[0].metrics;
    let histogram = metrics
        .iter()
        .find(|metric| metric.name == "latency")
        .unwrap();
    let crate::proto::opentelemetry::proto::metrics::v1::metric::Data::Histogram(data) =
        histogram.data.as_ref().unwrap()
    else {
        panic!("latency is not an explicit histogram");
    };
    assert_eq!(
        data.aggregation_temporality,
        i32::from(AggregationTemporality::Cumulative)
    );
    let point = &data.data_points[0];
    assert_eq!(point.count, 5);
    assert_eq!(point.sum, Some(25_061.0));
    assert_eq!(point.min, Some(0.0));
    assert_eq!(point.max, Some(20_000.0));
    // One bucket count per bound, plus the implicit +Inf bucket.
    assert_eq!(point.explicit_bounds.len() + 1, point.bucket_counts.len());
    assert_eq!(point.bucket_counts.iter().sum::<u64>(), 5);
    // 1 falls in the 0-5 bucket, 60 in the 50-75 bucket, 5000 in the
    // 2500-5000 bucket, and 20000 beyond the last bound.
    assert_eq!(point.bucket_counts[0], 1);
    assert_eq!(point.bucket_counts[1], 1);
    assert_eq!(point.bucket_counts[5], 1);
    assert_eq!(point.bucket_counts[12], 1);
    assert_eq!(point.bucket_counts[15], 1);
}

#[tokio::test]
async fn negative_and_positive_buckets_are_kept_separate() {
    let mock = mock_exporter();
    let (pipeline, cancel) = spawn_pipeline(mock.clone(), Duration::from_secs(3600));

    let values = [-100, -1, 1, 50];
    let mut tracker = DistinctValueTracker::new();
    for value in values {
        pipeline.store.record(
            &event(
                "signed",
                Measurement::Histogram {
                    buckets: None,
                    sample: UnsignedOrFloat::F64(f64::from(value)),
                },
            ),
            &[],
            &mut tracker,
        );
    }
    cancel.cancel();
    pipeline.wait_done().await;

    let requests = mock.requests.lock().await.clone();
    let metrics = &requests[0].resource_metrics[0].scope_metrics[0].metrics;
    let crate::proto::opentelemetry::proto::metrics::v1::metric::Data::ExponentialHistogram(data) =
        metrics[0].data.as_ref().unwrap()
    else {
        panic!("signed is not an exponential histogram");
    };
    let point = &data.data_points[0];
    let positive = point
        .positive
        .as_ref()
        .unwrap()
        .bucket_counts
        .iter()
        .sum::<u64>();
    let negative = point
        .negative
        .as_ref()
        .unwrap()
        .bucket_counts
        .iter()
        .sum::<u64>();
    assert_eq!(positive, 2);
    assert_eq!(negative, 2);
    assert_eq!(point.count, 4);
    assert_eq!(point.sum, Some(-50.0));
}

#[tokio::test]
async fn exemplar_ring_overwrites_and_attaches_last_sample() {
    let mock = mock_exporter();
    let (pipeline, cancel) = spawn_pipeline(mock.clone(), Duration::from_secs(3600));

    let ctx = |trace: &str, span: &str| ::ferric_observability::EventTraceContext {
        trace_id: trace.parse().unwrap(),
        span_id: span.parse().unwrap(),
        baggage: None,
        tracestate: None,
        sampled: None,
    };
    let mut tracker = DistinctValueTracker::new();
    let mut first = event("hits", Measurement::Counter(UnsignedOrFloat::U64(2)));
    first.trace_context = Some(ctx("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbb"));
    pipeline.store.record(&first, &[], &mut tracker);
    // Second sample overwrites the ring.
    let mut second = event("hits", Measurement::Counter(UnsignedOrFloat::U64(3)));
    second.trace_context = Some(ctx("cccccccccccccccccccccccccccccccc", "dddddddddddddddd"));
    pipeline.store.record(&second, &[], &mut tracker);
    let mut gauge = event("level", Measurement::Gauge(MetricValue::I64(7)));
    gauge.trace_context = second.trace_context;
    pipeline.store.record(&gauge, &[], &mut tracker);

    cancel.cancel();
    pipeline.wait_done().await;

    let requests = mock.requests.lock().await.clone();
    let metrics = &requests[0].resource_metrics[0].scope_metrics[0].metrics;
    let sum_point = first_sum_point(metrics, "hits");
    assert_eq!(sum_point.exemplars.len(), 1);
    let exemplar = &sum_point.exemplars[0];
    assert_eq!(
        hex::encode(&exemplar.trace_id),
        "cccccccccccccccccccccccccccccccc"
    );
    assert_eq!(hex::encode(&exemplar.span_id), "dddddddddddddddd");
    assert_eq!(exemplar.value, Some(exemplar::Value::AsInt(3)));

    let gauge = metrics.iter().find(|metric| metric.name == "level");
    let Some(metric::Data::Gauge(gauge)) = gauge.and_then(|metric| metric.data.as_ref()) else {
        panic!("the gauge is exported");
    };
    let values: Vec<_> = gauge.data_points[0]
        .exemplars
        .iter()
        .map(|exemplar| exemplar.value)
        .collect();
    assert_eq!(values, [Some(exemplar::Value::AsInt(7))]);
}

#[tokio::test]
async fn exemplars_disabled_do_not_attach_samples() {
    let mock = mock_exporter();
    let (pipeline, cancel) = spawn_pipeline_with(
        mock.clone(),
        Duration::from_secs(3600),
        ExemplarCapture::Disabled,
        HistogramLayout::Exponential,
    );

    let mut event = event("hits", Measurement::Counter(UnsignedOrFloat::U64(2)));
    event.trace_context = Some(::ferric_observability::EventTraceContext {
        trace_id: "a".repeat(32).parse().unwrap(),
        span_id: "b".repeat(16).parse().unwrap(),
        baggage: None,
        tracestate: None,
        sampled: None,
    });
    let mut tracker = DistinctValueTracker::new();
    pipeline.store.record(&event, &[], &mut tracker);

    cancel.cancel();
    pipeline.wait_done().await;

    let requests = mock.requests.lock().await.clone();
    let metrics = &requests[0].resource_metrics[0].scope_metrics[0].metrics;
    let sum_point = first_sum_point(metrics, "hits");
    assert_eq!(sum_point.exemplars, []);
}

#[tokio::test]
async fn zero_trace_ids_do_not_produce_exemplars() {
    let mock = mock_exporter();
    let (pipeline, cancel) = spawn_pipeline(mock.clone(), Duration::from_secs(3600));

    let mut e = event("hits", Measurement::Counter(UnsignedOrFloat::U64(2)));
    e.trace_context = Some(ferric_observability::EventTraceContext {
        trace_id: "0".repeat(32).parse().unwrap(),
        span_id: "0".repeat(16).parse().unwrap(),
        baggage: None,
        tracestate: None,
        sampled: None,
    });
    pipeline
        .store
        .record(&e, &[], &mut DistinctValueTracker::new());

    cancel.cancel();
    pipeline.wait_done().await;

    let requests = mock.requests.lock().await.clone();
    let metrics = &requests[0].resource_metrics[0].scope_metrics[0].metrics;
    let point = first_sum_point(metrics, "hits");
    assert_eq!(point.exemplars, []);
}

// Requirement: OTLP `NumberDataPoint.attributes`, keys are unique, and a client cannot replace the
// attributes that Ferric sets.
#[test]
fn promoted_baggage_does_not_repeat_a_label() {
    let promotion = |key: &str, attribute: &str| BaggageKeyPromotion {
        baggage_key: key.to_string(),
        attribute_name: Some(attribute.to_string()),
        signals: SignalSet::ALL,
        max_distinct: None,
    };
    let mut event = event("requests", Measurement::Counter(UnsignedOrFloat::U64(1)));
    event.attributes = vec![(
        "http.route",
        ferric_observability::MetricAttributeValue::StaticStr("/api"),
    )];
    event.trace_context = Some(ferric_observability::EventTraceContext {
        trace_id: "c".repeat(32).parse().unwrap(),
        span_id: "d".repeat(16).parse().unwrap(),
        baggage: Some("route=/x,tenant=acme,org=other".to_string()),
        sampled: Some(true),
        tracestate: None,
    });
    let promotions = [
        promotion("route", "http.route"),
        promotion("tenant", "tenant.id"),
        promotion("org", "tenant.id"),
    ];
    let attributes = attributes_for(&event, &promotions, &mut DistinctValueTracker::new());
    let expected = [
        kv("http.route", any_string("/api")),
        kv("tenant.id", any_string("acme")),
    ];
    assert_eq!(attributes, expected);
}

#[tokio::test]
async fn no_request_when_no_series_and_no_empty_flush() {
    let mock = mock_exporter();
    let (pipeline, cancel) = spawn_pipeline(mock.clone(), Duration::from_millis(20));

    // Wait well past the interval: nothing recorded, nothing exported.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(mock.request_count().await, 0);

    cancel.cancel();
    pipeline.wait_done().await;
    assert_eq!(mock.request_count().await, 0);
}

#[tokio::test]
async fn reader_flushes_on_interval_and_drains_on_shutdown() {
    let mock = mock_exporter();
    let (pipeline, cancel) = spawn_pipeline(mock.clone(), Duration::from_millis(50));

    pipeline.store.record(
        &event("a", Measurement::Counter(UnsignedOrFloat::U64(1))),
        &[],
        &mut DistinctValueTracker::new(),
    );
    wait_until(|| async { mock.request_count().await == 1 }).await;

    pipeline.store.record(
        &event("b", Measurement::Gauge(MetricValue::F64(2.0))),
        &[],
        &mut DistinctValueTracker::new(),
    );
    cancel.cancel();
    pipeline.wait_done().await;

    // One for the interval flush, one for the shutdown flush.
    assert_eq!(mock.request_count().await, 2);
}

#[tokio::test]
async fn failed_export_retains_points_and_reexports_them() {
    let mock = mock_exporter();
    mock.fail.store(true, Ordering::Relaxed);
    let (pipeline, cancel) = spawn_pipeline(mock.clone(), Duration::from_millis(20));

    pipeline.store.record(
        &event("a", Measurement::Counter(UnsignedOrFloat::U64(1))),
        &[],
        &mut DistinctValueTracker::new(),
    );
    pipeline.store.record(
        &event("b", Measurement::Gauge(MetricValue::F64(2.0))),
        &[],
        &mut DistinctValueTracker::new(),
    );

    // Wait for the first (failed) flush: the mock records every request, even
    // the failed ones.
    wait_until(|| async { mock.request_count().await == 1 }).await;

    // The store is cumulative, so a failed export drops nothing: the next
    // successful flush re-exports the same series with their full values.
    mock.fail.store(false, Ordering::Relaxed);
    wait_until(|| async { mock.request_count().await == 2 }).await;

    cancel.cancel();
    pipeline.wait_done().await;

    let requests = mock.requests.lock().await.clone();
    let metrics = &requests[1].resource_metrics[0].scope_metrics[0].metrics;
    assert_eq!(metrics.len(), 2);
    let count = metrics.iter().find(|metric| metric.name == "a").unwrap();
    let crate::proto::opentelemetry::proto::metrics::v1::metric::Data::Sum(sum) =
        count.data.as_ref().unwrap()
    else {
        panic!("a is not a sum");
    };
    assert_eq!(
        sum.data_points[0].value,
        Some(number_data_point::Value::AsInt(1))
    );
}

/// Extract the (only) data point of a sum metric.
fn first_sum_point(metrics: &[Metric], name: &str) -> NumberDataPoint {
    let metric = metrics.iter().find(|metric| metric.name == name).unwrap();
    let crate::proto::opentelemetry::proto::metrics::v1::metric::Data::Sum(sum) =
        metric.data.as_ref().unwrap()
    else {
        panic!("{name} is not a sum");
    };
    sum.data_points[0].clone()
}

// Requirement: a level is a cumulative sum that is not monotonic (OTLP `Sum`), with the present
// value of its holders, and its start time stays the same. Blocks with one pipeline and the same
// attributes share a time series. An observable instrument reports only what is observed.
#[test]
fn levels_are_read_at_each_collection() {
    static ACTIVE: LevelMetric = LevelMetric {
        name: "active",
        unit: "{request}",
        description: "In progress.",
    };
    let reading = |method, amount| LevelReading {
        metric: &ACTIVE,
        attributes: vec![("method", MetricAttributeValue::StaticStr(method))],
        amount,
    };
    let levels = Arc::new(parking_lot::Mutex::new(vec![
        reading("GET", 2),
        reading("PUT", 0),
        reading("GET", 3),
    ]));
    let source = Arc::clone(&levels);
    let store = MetricStore::new(
        ExemplarCapture::Enabled,
        HistogramLayout::Explicit,
        Box::new(move || source.lock().clone()),
    );
    let points = || {
        let metrics = store.collect()?;
        assert_eq!(metrics.len(), 1);
        assert_eq!(
            (&*metrics[0].name, &*metrics[0].unit),
            ("active", "{request}")
        );
        let Some(metric::Data::Sum(sum)) = &metrics[0].data else {
            panic!("not a sum");
        };
        assert!(!sum.is_monotonic);
        let cumulative = i32::from(AggregationTemporality::Cumulative);
        assert_eq!(sum.aggregation_temporality, cumulative);
        Some(sum.data_points.clone())
    };
    let first = points().unwrap();
    let values: Vec<_> = first.iter().map(|point| point.value.unwrap()).collect();
    assert_eq!(values, [5, 0].map(number_data_point::Value::AsInt));

    *levels.lock() = vec![reading("GET", 1)];
    let second = points().unwrap();
    assert_eq!(second.len(), 1);
    assert_eq!(second[0].value, Some(number_data_point::Value::AsInt(1)));
    assert_eq!(
        second[0].start_time_unix_nano,
        first[0].start_time_unix_nano
    );

    levels.lock().clear();
    assert_eq!(points(), None);
}

#[test]
fn groups_points_by_name_and_kind_in_first_seen_order() {
    // Requirement: one `Metric` per metric name and aggregation kind,
    // holding every point of that pair, in the order each pair was first
    // collected.
    let point = |value| NumberDataPoint {
        value: Some(number_data_point::Value::AsInt(value)),
        ..Default::default()
    };
    let mut groups = MetricGroups::default();
    groups.push("a", "", "", SeriesPoint::Gauge(point(1)));
    groups.push("b", "", "", SeriesPoint::Counter(point(2)));
    groups.push("a", "", "", SeriesPoint::Gauge(point(3)));
    groups.push("a", "", "", SeriesPoint::Level(point(4)));

    let metrics = groups.finish().unwrap();
    let summary: Vec<(&str, &str, usize)> = metrics
        .iter()
        .map(|metric| match metric.data.as_ref().unwrap() {
            metric::Data::Gauge(gauge) => (metric.name.as_str(), "gauge", gauge.data_points.len()),
            metric::Data::Sum(sum) if sum.is_monotonic => {
                (metric.name.as_str(), "monotonic sum", sum.data_points.len())
            }
            metric::Data::Sum(sum) => (metric.name.as_str(), "up-down sum", sum.data_points.len()),
            other @ (metric::Data::Histogram(_)
            | metric::Data::ExponentialHistogram(_)
            | metric::Data::Summary(_)) => panic!("unexpected metric data {other:?}"),
        })
        .collect();
    assert_eq!(
        summary,
        [
            ("a", "gauge", 2),
            ("b", "monotonic sum", 1),
            ("a", "up-down sum", 1)
        ]
    );
    assert!(MetricGroups::default().finish().is_none());
}
