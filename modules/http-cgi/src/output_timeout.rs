//! Time limit for CGI programs that neither send output nor receive data.

use std::cell::Cell;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use ferron_observability::{
    CompositeEventSink, Event, EventTraceContext, LogEvent, LogLevel, MetricAttributeValue,
    MetricEvent, MetricType, MetricValue,
};

/// As long as the default `timeout` of a request, which already limits the time until a
/// program sends its headers.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) const DEFAULT_OUTPUT_TIMEOUT: Duration = Duration::from_mins(5);

/// When a program was last active. Clones share the time.
#[derive(Clone)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct Activity {
    last: Rc<Cell<Instant>>,
    timeout: Option<Duration>,
}

impl Activity {
    /// `None` means no limit.
    pub(crate) fn new(timeout: Option<Duration>) -> Self {
        Self {
            last: Rc::new(Cell::new(Instant::now())),
            timeout,
        }
    }

    pub(crate) fn record(&self) {
        self.last.set(Instant::now());
    }

    pub(crate) fn has_timed_out(&self) -> bool {
        self.timeout
            .is_some_and(|timeout| self.last.get().elapsed() >= timeout)
    }
}

pin_project_lite::pin_project! {
    /// A request body whose data counts as activity, because a program often reads all of a
    /// slow upload before it answers.
    pub(crate) struct ActiveBody<B> {
        #[pin]
        inner: B,
        activity: Activity,
    }
}

impl<B> ActiveBody<B> {
    pub(crate) const fn new(inner: B, activity: Activity) -> Self {
        Self { inner, activity }
    }
}

impl<B: http_body::Body> http_body::Body for ActiveBody<B> {
    type Data = B::Data;
    type Error = B::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        let this = self.project();
        let polled = this.inner.poll_frame(cx);
        if polled.is_ready() {
            this.activity.record();
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

/// Logs and counts a program that is stopped because of the limit.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn emit_timeout(events: &CompositeEventSink, trace_context: Option<EventTraceContext>) {
    events.emit(Event::Log(LogEvent {
        level: LogLevel::Warn,
        message: "Stopping a CGI program that sent no output within `output_timeout`".to_string(),
        summary: "CGI program timed out".into(),
        target: "ferron-http-cgi",
        attributes: Vec::new(),
        trace_context: trace_context.clone(),
    }));
    events.emit(Event::Metric(MetricEvent {
        name: "ferron.cgi.failures",
        attributes: vec![("error.type", MetricAttributeValue::StaticStr("timeout"))],
        ty: MetricType::Counter,
        value: MetricValue::U64(1),
        unit: Some("{request}"),
        description: Some("Number of CGI requests that failed."),
        trace_context,
    }));
}
