use std::sync::LazyLock;

use chrono::{DateTime, SecondsFormat, TimeDelta, Utc};
use ferric_core::admin::ADMIN_METRICS;

use crate::proto::opentelemetry::proto::common::v1::InstrumentationScope;
use crate::proto::opentelemetry::proto::resource::v1::Resource;

use super::{any_int, any_string, kv};

/// The start of this process. It is read once, so that the resources of all
/// signals and endpoints are the same.
static PROCESS_START: LazyLock<DateTime<Utc>> = LazyLock::new(|| {
    let now = Utc::now();
    TimeDelta::from_std(ADMIN_METRICS.start_time.elapsed())
        .ok()
        .and_then(|uptime| now.checked_sub_signed(uptime))
        .unwrap_or(now)
});

/// Build the OTLP resource from the service name, including process identity
/// attributes to distinguish between concurrent and sequential process
/// lifetimes.
#[inline]
#[must_use]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn build_resource(service_name: String) -> Resource {
    let pid = std::process::id();
    let creation_time = PROCESS_START.to_rfc3339_opts(SecondsFormat::Millis, true);

    Resource {
        attributes: vec![
            kv("service.name", any_string(service_name)),
            kv("process.pid", any_int(i64::from(pid))),
            kv("process.creation.time", any_string(creation_time)),
        ],
        dropped_attributes_count: 0,
        entity_refs: Vec::new(),
    }
}

/// Build the instrumentation scope for a signal (matches the SDK's `"ferric"`
/// and `"ferric.access"` logger and tracer names).
#[inline]
#[must_use]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn build_scope(name: &str) -> InstrumentationScope {
    InstrumentationScope {
        name: name.to_string(),
        version: String::new(),
        attributes: Vec::new(),
        dropped_attributes_count: 0,
    }
}
