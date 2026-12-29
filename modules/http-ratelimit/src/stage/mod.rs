//! Rate limiting pipeline stage.
//!
//! Evaluates `rate_limit` configuration rules against each request.
//! If any rule's bucket is exhausted, the request is rejected with a 429
//! (or configured) status code and a `Retry-After` header.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ferric_core::cast::{f64_to_i64_saturating, f64_to_u64_saturating, u64_to_f64};
use ferric_core::pipeline::{PipelineError, Stage, StageOutcome};
use ferric_core::registry::StageConstraint;
use ferric_http::abuse::{AbuseEvent, AbuseEventType, get_global_abuse_recorder};
use ferric_http::access_log::{CustomAccessLogField, custom_access_log_fields};
use ferric_http::span::HttpContextSpanExt;
use ferric_http::trace_context::current_event_trace_context;
use ferric_http::{HttpContext, HttpResponse};
use ferric_observability::{
    Event, LogAttributeValue, LogEvent, LogLevel, Measurement, MetricAttributeValue, MetricEvent,
    TraceAttributeValue, UnsignedOrFloat,
};
use http::{HeaderMap, HeaderValue};
use parking_lot::Mutex;
use typemap_rev::TypeMapKey;

use crate::backends::runtime::sleep_for_throttle;
use crate::backends::{MemoryBackend, RateLimitDecision, RedisBackend, RedisBackendError};
use crate::config::{
    BackendConfig, RateLimitConfig, RateLimitZoneId, RedisConfig, parse_backend_config,
    parse_rate_limit_config, resolve_zone_id,
};
use crate::key_extractor::KeyExtractor;
use dashmap::DashMap;
use rustc_hash::FxBuildHasher;

/// Suppression window for rejection transition logs: after logging a
/// rejection for a key, further rejections for the same key stay silent
/// until this window elapses. Bounds log volume under rejection storms.
const REJECTION_LOG_SUPPRESSION_SECS: u64 = 60;
/// Cap on keys tracked for rejection-log suppression. While that many keys
/// were logged within the suppression window, rejections of further keys are
/// not logged.
const MAX_REJECTION_LOG_KEYS: usize = 10_000;

/// Shared rate limit engine that manages backends per scope.
///
/// The engine is created once during module loading and shared across all
/// stage invocations. It maintains one in-memory backend per unique
/// (zone, rule fingerprint) pair so that hosts in different zones get isolated
/// state, and one Redis backend per configured server. In Redis, the keys keep
/// zones and rules apart.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct RateLimitEngine {
    /// In-memory backends by zone and rule fingerprint.
    memory_backends: Mutex<RuleBackends<MemoryBackend>>,
    /// Redis backends by backend fingerprint.
    redis_backends: Mutex<HashMap<String, Arc<RedisBackend>>>,
    /// Last rejection-log time per zone, rule fingerprint and lookup key.
    /// Bounds transition-log volume: a key logs at most once per
    /// suppression window while it stays over limit.
    rejection_logs: DashMap<(RateLimitZoneId, String, String), Instant, FxBuildHasher>,
    /// When `rejection_logs` was last cleared of old entries.
    last_rejection_log_sweep: Mutex<Option<Instant>>,
}

/// Least time between two sweeps of the rejection-log keys, since each sweep
/// visits every key.
const REJECTION_LOG_SWEEP_INTERVAL: Duration = Duration::from_secs(1);

impl RateLimitEngine {
    #[must_use]
    pub(crate) fn new() -> Self {
        Self {
            memory_backends: Mutex::new(HashMap::new()),
            redis_backends: Mutex::new(HashMap::new()),
            rejection_logs: DashMap::with_hasher(FxBuildHasher),
            last_rejection_log_sweep: Mutex::new(None),
        }
    }

    /// Fingerprint identifying a rule's bucket parameters.
    fn rule_fingerprint(config: &RateLimitConfig) -> String {
        let header = match &config.key {
            KeyExtractor::RemoteAddress | KeyExtractor::Uri => "",
            KeyExtractor::Header(name) => name.as_str(),
        };
        format!(
            "cap:{}|rate:{}|ttl:{}|max:{}|key:{}|{header}",
            config.rate.get() + config.burst,
            config.rate,
            config.bucket_ttl_secs,
            config.max_buckets,
            key_type_label(&config.key),
        )
    }

    /// Namespaced key for distributed backends.
    ///
    /// Memory backends are already sharded per rule, so they use the raw
    /// user key. Redis keys embed zone + fingerprint to isolate rules sharing
    /// one server. The braces keep all keys of a rule in one hash slot of a
    /// cluster, because one script call uses several of them.
    fn namespaced_key(zone_id: &RateLimitZoneId, fingerprint: &str, user_key: &str) -> String {
        format!("{{{zone_id}:{fingerprint}}}:{user_key}")
    }

    fn memory_backend(
        &self,
        config: &RateLimitConfig,
        zone_id: &RateLimitZoneId,
        fingerprint: &str,
    ) -> MemoryBackend {
        let mut backends = self.memory_backends.lock();
        if let Some(existing) = find_rule_backend(&backends, zone_id, fingerprint) {
            return existing.clone();
        }
        let backend = MemoryBackend::new(
            config.rate.get() + config.burst,
            u64_to_f64(config.rate.get()),
            config.bucket_ttl_secs,
            config.max_buckets,
        );
        backends
            .entry(zone_id.clone())
            .or_default()
            .insert(fingerprint.to_owned(), backend.clone());
        backend
    }

    /// The backend for a Redis server. All rules share it and its connection, so that
    /// a new connection works for all of them at once.
    fn redis_backend(
        &self,
        redis_config: &RedisConfig,
    ) -> Result<Arc<RedisBackend>, RedisBackendError> {
        let backend_fingerprint = redis_config.fingerprint();

        if let Some(existing) = self.redis_backends.lock().get(&backend_fingerprint) {
            return Ok(existing.clone());
        }

        if redis_config.url.is_empty() {
            return Err(RedisBackendError::MissingUrl);
        }
        let backend = RedisBackend::new(
            &redis_config.url,
            redis_config.key_prefix.clone(),
            redis_config.timeout,
        )?;

        // Another task may have inserted while we built the client.
        Ok(self
            .redis_backends
            .lock()
            .entry(backend_fingerprint)
            .or_insert_with(|| Arc::new(backend))
            .clone())
    }

    /// Decide whether a rejection for this key may be logged.
    ///
    /// Returns true for the first observed rejection and at most once per
    /// suppression window afterwards, so a key stuck over limit cannot spam
    /// the observability pipeline. Callers that opt into `log_rejections`
    /// bypass this and log every rejection.
    fn should_log_rejection(
        &self,
        zone_id: &RateLimitZoneId,
        fingerprint: &str,
        lookup_key: &str,
    ) -> bool {
        use dashmap::mapref::entry::Entry;
        // Both calls must happen before taking the entry below: `len` and
        // `retain` lock every shard and would deadlock against its guard.
        if self.rejection_logs.len() >= MAX_REJECTION_LOG_KEYS {
            self.sweep_rejection_logs();
        }
        let is_full = self.rejection_logs.len() >= MAX_REJECTION_LOG_KEYS;
        let key = (
            zone_id.clone(),
            fingerprint.to_string(),
            lookup_key.to_string(),
        );
        let now = Instant::now();

        if let Some(logged_at) = self.rejection_logs.get(&key)
            && now.duration_since(*logged_at.value()).as_secs() < REJECTION_LOG_SUPPRESSION_SECS
        {
            return false;
        }

        match self.rejection_logs.entry(key) {
            Entry::Occupied(mut slot) => {
                if now.duration_since(*slot.get()).as_secs() >= REJECTION_LOG_SUPPRESSION_SECS {
                    slot.insert(now);
                    true
                } else {
                    false
                }
            }
            Entry::Vacant(_) if is_full => false,
            Entry::Vacant(slot) => {
                slot.insert(now);
                true
            }
        }
    }

    fn sweep_rejection_logs(&self) {
        let now = Instant::now();
        {
            let mut last_sweep = self.last_rejection_log_sweep.lock();
            if last_sweep
                .is_some_and(|last| now.duration_since(last) < REJECTION_LOG_SWEEP_INTERVAL)
            {
                return;
            }
            *last_sweep = Some(now);
        }
        let window = Duration::from_secs(REJECTION_LOG_SUPPRESSION_SECS);
        self.rejection_logs
            .retain(|_, logged_at| now.saturating_duration_since(*logged_at) < window);
    }

    /// Check all rate limit rules against the current request.
    ///
    /// Returns `Some(response)` if any rule is exhausted, or `None` if all rules pass.
    #[expect(
        clippy::future_not_send,
        reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime and never move between threads"
    )]
    async fn check_rate_limits(&self, ctx: &mut HttpContext) -> Option<HttpResponse> {
        let rules = parse_rate_limit_config(&ctx.configuration);
        if rules.is_empty() {
            return None;
        }

        // Resolve zone and backend once per request. `rate_limit_backend` blocks are
        // inherited like other directives: host/location without its own
        // block inherits the global one; absent means in-memory.
        let zone_id = resolve_zone_id(&ctx.configuration, ctx.matched_host.as_deref());
        let backend_config = parse_backend_config(&ctx.configuration);
        let backend_label = backend_config.label();

        let earlier = ctx.remove::<CheckedRules>();
        let mut progress = Progress {
            has_redis_timed_out: false,
            earlier: earlier
                .filter(|earlier| earlier.zone_id == zone_id && earlier.backend == backend_config)
                .map_or_else(Vec::new, |earlier| earlier.rules),
            checked: Vec::new(),
        };
        let mut response = None;
        for config in &rules {
            let scope = RuleScope {
                zone_id: &zone_id,
                config,
                backend_label,
            };
            response = self
                .check_rule(ctx, &scope, &backend_config, &mut progress)
                .await;
            if response.is_some() {
                break;
            }
        }
        ctx.insert::<CheckedRules>(CheckedRules {
            zone_id,
            backend: backend_config,
            rules: progress.checked,
        });
        response
    }

    /// Checks one rule: consumes a token of each key (throttling if configured) and records
    /// the result. Returns the response if the rule denies the request.
    #[expect(
        clippy::future_not_send,
        reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime and never move between threads"
    )]
    async fn check_rule(
        &self,
        ctx: &mut HttpContext,
        scope: &RuleScope<'_>,
        backend_config: &BackendConfig,
        progress: &mut Progress,
    ) -> Option<HttpResponse> {
        let keys = scope.config.key.extract(ctx);
        if keys.is_empty() {
            return None;
        }
        let fingerprint = Self::rule_fingerprint(scope.config);
        let deny_status = scope.config.deny_status;
        let is_same = |rule: &&CheckedRule| rule.fingerprint == fingerprint && rule.keys == keys;
        if let Some(earlier) = progress.earlier.iter().find(is_same) {
            return match earlier.outcome {
                RuleOutcome::Passed { .. } => None,
                RuleOutcome::Denied { retry_after_secs } => {
                    // Only the block of the second run may have the threshold.
                    Self::report_abuse(ctx, scope.config);
                    Some(Self::make_response(deny_status, retry_after_secs))
                }
            };
        }
        let outcome = match backend_config {
            BackendConfig::Memory => {
                self.check_memory_rule(ctx, scope, &fingerprint, &keys)
                    .await
            }
            BackendConfig::Redis(redis_config) => {
                self.check_redis_rule(
                    ctx,
                    scope,
                    redis_config,
                    &fingerprint,
                    &keys,
                    &mut progress.has_redis_timed_out,
                )
                .await
            }
        };
        progress.checked.push(CheckedRule {
            fingerprint,
            keys,
            outcome,
        });
        match outcome {
            RuleOutcome::Passed { throttled } => {
                Self::emit_passed(ctx, scope, throttled);
                None
            }
            RuleOutcome::Denied { retry_after_secs } => {
                Some(Self::make_response(deny_status, retry_after_secs))
            }
        }
    }

    /// A throttled rule waits in the bucket's blocking consume until a token is available.
    #[expect(
        clippy::future_not_send,
        reason = "the throttle sleep may use zincio timers, which belong to one thread-per-core runtime and never move between threads"
    )]
    async fn check_memory_rule(
        &self,
        ctx: &mut HttpContext,
        scope: &RuleScope<'_>,
        fingerprint: &str,
        keys: &[String],
    ) -> RuleOutcome {
        let config = scope.config;
        let backend = self.memory_backend(config, scope.zone_id, fingerprint);

        let Ok(decision) = backend.try_consume(keys) else {
            Self::emit_at_capacity(ctx, scope);
            return RuleOutcome::Denied {
                retry_after_secs: 1.0,
            };
        };
        let outcome = match decision {
            RateLimitDecision::Allowed => TokenOutcome::Taken { throttled: false },
            RateLimitDecision::Denied { .. } if config.throttle => {
                let Ok(throttled) = backend.consume_throttled(keys).await else {
                    return RuleOutcome::Denied {
                        retry_after_secs: 1.0,
                    };
                };
                TokenOutcome::Taken { throttled }
            }
            RateLimitDecision::Denied {
                retry_after_secs,
                key_index,
            } => TokenOutcome::Refused {
                retry_after_secs,
                key_index,
            },
        };
        self.record_outcome(ctx, scope, fingerprint, keys, keys, outcome)
    }

    /// A throttled rule sleeps once for the reported retry time and retries once;
    /// it never busy-loops.
    #[expect(
        clippy::future_not_send,
        reason = "the throttle sleep may use zincio timers, which belong to one thread-per-core runtime and never move between threads"
    )]
    async fn check_redis_rule(
        &self,
        ctx: &mut HttpContext,
        scope: &RuleScope<'_>,
        redis_config: &RedisConfig,
        fingerprint: &str,
        keys: &[String],
        has_redis_timed_out: &mut bool,
    ) -> RuleOutcome {
        let config = scope.config;
        let fail_open = redis_config.fail_open;
        if *has_redis_timed_out {
            let error = RedisBackendError::Timeout;
            return Self::backend_failure(ctx, scope, fail_open, &error, false);
        }
        let backend = match self.redis_backend(redis_config) {
            Ok(b) => b,
            Err(e) => {
                // Invalid backend config (e.g. redis without URL).
                return Self::backend_failure(ctx, scope, fail_open, &e, false);
            }
        };

        let lookup_keys: Vec<_> = keys
            .iter()
            .map(|key| Self::namespaced_key(scope.zone_id, fingerprint, key))
            .collect();
        let request = TokenRequest {
            lookup_keys: &lookup_keys,
            capacity: config.rate.get() + config.burst,
            refill_rate: u64_to_f64(config.rate.get()),
            ttl_secs: config.bucket_ttl_secs,
        };

        let decision = match request.send(&backend).await {
            Ok(decision) => decision,
            Err(error) => {
                *has_redis_timed_out = error.is_timeout();
                Self::emit_backend_error(ctx, scope, &error.to_string());
                if fail_open {
                    return RuleOutcome::Passed { throttled: false };
                }
                // Fail-closed: deny. Documented for high-security endpoints.
                Self::emit_rejected_for_backend_error(ctx, scope);
                return RuleOutcome::Denied {
                    retry_after_secs: 1.0,
                };
            }
        };
        let outcome = match decision {
            RateLimitDecision::Allowed => TokenOutcome::Taken { throttled: false },
            RateLimitDecision::Denied {
                retry_after_secs, ..
            } if config.throttle => {
                let wait = retry_after_secs.clamp(0.0, 30.0);
                if wait > 0.0 {
                    sleep_for_throttle(std::time::Duration::from_secs_f64(wait)).await;
                }
                match request.send(&backend).await {
                    Ok(RateLimitDecision::Allowed) => TokenOutcome::Taken { throttled: true },
                    Ok(RateLimitDecision::Denied {
                        retry_after_secs,
                        key_index,
                    }) => TokenOutcome::Refused {
                        retry_after_secs,
                        key_index,
                    },
                    Err(e) => {
                        *has_redis_timed_out = e.is_timeout();
                        return Self::backend_failure(ctx, scope, fail_open, &e, true);
                    }
                }
            }
            RateLimitDecision::Denied {
                retry_after_secs,
                key_index,
            } => TokenOutcome::Refused {
                retry_after_secs,
                key_index,
            },
        };
        self.record_outcome(ctx, scope, fingerprint, keys, &lookup_keys, outcome)
    }

    /// Turns a refusal into the deny response, and records it.
    fn record_outcome(
        &self,
        ctx: &mut HttpContext,
        scope: &RuleScope<'_>,
        fingerprint: &str,
        keys: &[String],
        lookup_keys: &[String],
        outcome: TokenOutcome,
    ) -> RuleOutcome {
        match outcome {
            TokenOutcome::Taken { throttled } => RuleOutcome::Passed { throttled },
            TokenOutcome::Refused {
                retry_after_secs,
                key_index,
            } => {
                let key = keys.get(key_index).map_or("", String::as_str);
                let lookup_key = lookup_keys.get(key_index).map_or("", String::as_str);
                self.emit_rejection(ctx, scope, key, fingerprint, lookup_key, retry_after_secs);
                RuleOutcome::Denied { retry_after_secs }
            }
        }
    }

    /// Records a backend failure, then allows the request (fail-open) or denies it.
    fn backend_failure(
        ctx: &mut HttpContext,
        scope: &RuleScope<'_>,
        fail_open: bool,
        error: &RedisBackendError,
        throttled: bool,
    ) -> RuleOutcome {
        Self::emit_backend_error(ctx, scope, &error.to_string());
        if fail_open {
            return RuleOutcome::Passed { throttled };
        }
        RuleOutcome::Denied {
            retry_after_secs: 1.0,
        }
    }

    /// Records a rejection because the bucket registry is at capacity.
    fn emit_at_capacity(ctx: &mut HttpContext, scope: &RuleScope<'_>) {
        ctx.events.emit(Event::Log(LogEvent {
            level: LogLevel::Warn,
            target: "ferric-http-ratelimit",
            message: "Rate limit registry at capacity — applying backpressure".into(),
            summary: "Rate limit registry at capacity".into(),
            attributes: vec![],
            trace_context: ferric_http::trace_context::current_event_trace_context(ctx),
        }));
        ctx.events.emit(Event::Metric(MetricEvent {
            name: "ferric.ratelimit.rejected",
            attributes: scope.metric_attributes(),
            measurement: Measurement::Counter(UnsignedOrFloat::U64(1)),
            unit: Some("{request}"),
            description: Some("Requests rejected due to rate limit registry at capacity."),
            trace_context: current_event_trace_context(ctx),
        }));
        scope.insert_span_attributes(ctx, "rejected");
        let log_fields = custom_access_log_fields(ctx);
        log_fields.insert(
            "ferric.ratelimit.result".into(),
            CustomAccessLogField::String("rejected".into()),
        );
        log_fields.insert(
            "ferric.ratelimit.zone".into(),
            CustomAccessLogField::String(scope.zone_id.label().to_string()),
        );
    }

    /// Records a rejection because the bucket is exhausted, and reports it to abuse protection.
    fn emit_rejection(
        &self,
        ctx: &mut HttpContext,
        scope: &RuleScope<'_>,
        key: &str,
        fingerprint: &str,
        lookup_key: &str,
        retry_after: f64,
    ) {
        let config = scope.config;
        let zone_id = scope.zone_id;
        // Per-request rejection logs would spam the observability
        // pipeline under rejection storms. Log the first rejection
        // per key per suppression window instead; full per-request
        // logs remain available via `log_rejections`. The raw key is
        // only included in the opt-in log since it can identify a
        // client (IP or user identifier).
        if config.log_rejections {
            ctx.events.emit(Event::Log(LogEvent {
                level: LogLevel::Debug,
                message: format!(
                    "Rate limit bucket exhausted for key \"{}\" (type: {})",
                    key,
                    key_type_label(&config.key)
                ),
                summary: "Rate limit bucket exhausted".into(),
                target: "ferric-ratelimit",
                attributes: vec![
                    (
                        "ferric.ratelimit.zone",
                        LogAttributeValue::String(zone_id.label().to_string()),
                    ),
                    (
                        "ferric.ratelimit.key",
                        LogAttributeValue::String(key.to_owned()),
                    ),
                    (
                        "ferric.ratelimit.key_type",
                        LogAttributeValue::String(key_type_label(&config.key).to_string()),
                    ),
                ],
                trace_context: ferric_http::trace_context::current_event_trace_context(ctx),
            }));
        } else if self.should_log_rejection(zone_id, fingerprint, lookup_key) {
            ctx.events.emit(Event::Log(LogEvent {
                level: LogLevel::Info,
                message: format!(
                    "Rate limit rejecting requests in zone \"{}\" ({} req/s exceeded; further rejections for this key suppressed for {REJECTION_LOG_SUPPRESSION_SECS}s)",
                    zone_id.label(),
                    config.rate,
                ),
                summary: "Rate limit rejecting key".into(),
                target: "ferric-ratelimit",
                attributes: vec![
                    (
                        "ferric.ratelimit.zone",
                        LogAttributeValue::String(zone_id.label().to_string()),
                    ),
                    (
                        "ferric.ratelimit.key_type",
                        LogAttributeValue::String(key_type_label(&config.key).to_string()),
                    ),
                    (
                        "ferric.ratelimit.backend",
                        LogAttributeValue::String(scope.backend_label.to_string()),
                    ),
                    (
                        "ferric.ratelimit.limit",
                        LogAttributeValue::I64(rate_as_i64(config.rate.get())),
                    ),
                ],
                trace_context: ferric_http::trace_context::current_event_trace_context(ctx),
            }));
        }
        ctx.events.emit(Event::Metric(MetricEvent {
            name: "ferric.ratelimit.rejected",
            attributes: scope.metric_attributes(),
            measurement: Measurement::Counter(UnsignedOrFloat::U64(1)),
            unit: Some("{request}"),
            description: Some("Requests rejected due to exhausted rate limit buckets."),
            trace_context: current_event_trace_context(ctx),
        }));

        Self::report_abuse(ctx, config);

        scope.insert_span_attributes(ctx, "rejected");
        ctx.get_span_attributes().insert(
            "ferric.ratelimit.retry_after_secs",
            TraceAttributeValue::I64(f64_to_i64_saturating(retry_after.ceil())),
        );
        let log_fields = custom_access_log_fields(ctx);
        log_fields.insert(
            "ferric.ratelimit.result".into(),
            CustomAccessLogField::String("rejected".into()),
        );
        log_fields.insert(
            "ferric.ratelimit.zone".into(),
            CustomAccessLogField::String(zone_id.label().to_string()),
        );
        log_fields.insert(
            "ferric.ratelimit.retry_after_secs".into(),
            CustomAccessLogField::U64(f64_to_u64_saturating(retry_after.ceil())),
        );
    }

    /// Emits an abuse event so that the abuse protection module can track repeated rate limit
    /// violations and potentially ban the IP. It counts one for each request.
    fn report_abuse(ctx: &HttpContext, config: &RateLimitConfig) {
        if let (Some(recorder), Some(ip)) = (
            get_global_abuse_recorder(),
            ctx.remote_address.map(|a| a.ip()),
        ) {
            let abuse_event = AbuseEvent::new(
                AbuseEventType::RateLimitExceeded,
                ip,
                format!("Rate limit {} req/s exceeded", config.rate),
                50,
            );
            recorder.record_event(&abuse_event, ctx);
        }
    }

    /// Records a request that got a token (possibly after throttling).
    fn emit_passed(ctx: &mut HttpContext, scope: &RuleScope<'_>, throttled: bool) {
        ctx.events.emit(Event::Metric(MetricEvent {
            name: "ferric.ratelimit.allowed",
            attributes: scope.metric_attributes(),
            measurement: Measurement::Counter(UnsignedOrFloat::U64(1)),
            unit: Some("{request}"),
            description: Some("Requests that passed rate limiting."),
            trace_context: current_event_trace_context(ctx),
        }));
        if throttled {
            ctx.events.emit(Event::Metric(MetricEvent {
                name: "ferric.ratelimit.throttled",
                attributes: scope.metric_attributes(),
                measurement: Measurement::Counter(UnsignedOrFloat::U64(1)),
                unit: Some("{request}"),
                description: Some("Requests that were throttled by rate limiting."),
                trace_context: current_event_trace_context(ctx),
            }));
        }
        scope.insert_span_attributes(ctx, if throttled { "throttled" } else { "allowed" });
        let log_fields = custom_access_log_fields(ctx);
        log_fields.insert(
            "ferric.ratelimit.result".into(),
            CustomAccessLogField::String("allowed".into()),
        );
        log_fields.insert(
            "ferric.ratelimit.zone".into(),
            CustomAccessLogField::String(scope.zone_id.label().to_string()),
        );
    }

    /// Emit `ferric.ratelimit.backend_errors` and a WARN log for Redis failures.
    fn emit_backend_error(ctx: &mut HttpContext, scope: &RuleScope<'_>, error: &str) {
        let zone_id = scope.zone_id;
        let backend_label = scope.backend_label;
        ctx.events.emit(Event::Log(LogEvent {
            level: LogLevel::Warn,
            target: "ferric-http-ratelimit",
            message: format!("Rate limit backend error: {error}"),
            summary: "Rate limit backend error".into(),
            attributes: vec![
                (
                    "ferric.ratelimit.zone",
                    LogAttributeValue::String(zone_id.label().to_string()),
                ),
                (
                    "ferric.ratelimit.backend",
                    LogAttributeValue::String(backend_label.to_string()),
                ),
                (
                    "error.message",
                    LogAttributeValue::String(error.to_string()),
                ),
            ],
            trace_context: current_event_trace_context(ctx),
        }));
        ctx.events.emit(Event::Metric(MetricEvent {
            name: "ferric.ratelimit.backend_errors",
            attributes: scope.metric_attributes(),
            measurement: Measurement::Counter(UnsignedOrFloat::U64(1)),
            unit: Some(ERROR_UNIT),
            description: Some("Rate limit backend errors (e.g. Redis unavailable)."),
            trace_context: current_event_trace_context(ctx),
        }));
        let sa = ctx.get_span_attributes();
        sa.insert(
            "ferric.ratelimit.backend",
            TraceAttributeValue::String(backend_label.to_string()),
        );
        sa.insert(
            "ferric.ratelimit.backend_error",
            TraceAttributeValue::String(error.to_string()),
        );
    }

    /// Emit a `rejected` span/metrics for fail-closed backend errors.
    fn emit_rejected_for_backend_error(ctx: &mut HttpContext, scope: &RuleScope<'_>) {
        let zone_id = scope.zone_id;
        let backend_label = scope.backend_label;
        ctx.events.emit(Event::Metric(MetricEvent {
            name: "ferric.ratelimit.rejected",
            attributes: scope.metric_attributes(),
            measurement: Measurement::Counter(UnsignedOrFloat::U64(1)),
            unit: Some("{request}"),
            description: Some("Requests rejected due to rate limit backend errors."),
            trace_context: current_event_trace_context(ctx),
        }));
        let sa = ctx.get_span_attributes();
        sa.insert(
            "ferric.ratelimit.result",
            TraceAttributeValue::String("rejected".to_string()),
        );
        sa.insert(
            "ferric.ratelimit.zone",
            TraceAttributeValue::String(zone_id.label().to_string()),
        );
        sa.insert(
            "ferric.ratelimit.backend",
            TraceAttributeValue::String(backend_label.to_string()),
        );
    }

    fn make_response(status: u16, retry_after_secs: f64) -> HttpResponse {
        let retry_after_value = f64_to_u64_saturating(retry_after_secs.ceil().max(1.0));

        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::RETRY_AFTER,
            HeaderValue::from(retry_after_value),
        );
        HttpResponse::BuiltinError(status, Some(headers))
    }
}

/// Backends by zone, then by rule fingerprint, so a lookup borrows both keys.
type RuleBackends<V> = HashMap<RateLimitZoneId, HashMap<String, V>>;

fn find_rule_backend<'a, V>(
    backends: &'a RuleBackends<V>,
    zone_id: &RateLimitZoneId,
    fingerprint: &str,
) -> Option<&'a V> {
    backends.get(zone_id)?.get(fingerprint)
}

/// Unit of the backend error counter, kept out of `emit_backend_error` because a literal
/// `{error}` next to an `error` binding looks like a missed format argument.
const ERROR_UNIT: &str = "{error}";

/// What a check of the rules of a request goes through.
struct Progress {
    /// After a timeout, the other rules don't wait for Redis as well.
    has_redis_timed_out: bool,
    /// The rules that the first run checked, if this is the second one.
    earlier: Vec<CheckedRule>,
    checked: Vec<CheckedRule>,
}

/// The rules that a request was checked with. The pipeline runs again for `handle_error`, and a
/// request takes one token of a bucket.
struct CheckedRules {
    zone_id: RateLimitZoneId,
    backend: BackendConfig,
    rules: Vec<CheckedRule>,
}

impl TypeMapKey for CheckedRules {
    type Value = Self;
}

struct CheckedRule {
    fingerprint: String,
    keys: Vec<String>,
    outcome: RuleOutcome,
}

/// Result of checking one rule.
#[derive(Clone, Copy)]
enum RuleOutcome {
    /// The keys have a token (or the backend failed open), after a throttle wait when `throttled`.
    Passed { throttled: bool },
    /// The rule denied the request. The client can try again after this time.
    Denied { retry_after_secs: f64 },
}

/// Whether a rule took a token for each key of the request.
#[derive(Clone, Copy)]
enum TokenOutcome {
    /// The tokens were taken, after a throttle wait when `throttled`.
    Taken { throttled: bool },
    /// A key had no token.
    Refused {
        retry_after_secs: f64,
        key_index: usize,
    },
}

/// The rule being checked, with the per-request zone and backend it applies to.
struct RuleScope<'a> {
    zone_id: &'a RateLimitZoneId,
    config: &'a RateLimitConfig,
    backend_label: &'static str,
}

impl RuleScope<'_> {
    /// Zone, key type and backend attributes shared by the rate limit counters.
    fn metric_attributes(&self) -> Vec<(&'static str, MetricAttributeValue)> {
        vec![
            (
                "ferric.ratelimit.zone",
                MetricAttributeValue::String(self.zone_id.label().to_string()),
            ),
            (
                "ferric.ratelimit.key_type",
                MetricAttributeValue::String(key_type_label(&self.config.key).to_string()),
            ),
            (
                "ferric.ratelimit.backend",
                MetricAttributeValue::String(self.backend_label.to_string()),
            ),
        ]
    }

    /// Records the result, zone, key type, backend and limit on the span.
    fn insert_span_attributes(&self, ctx: &mut HttpContext, result: &str) {
        let sa = ctx.get_span_attributes();
        sa.insert(
            "ferric.ratelimit.result",
            TraceAttributeValue::String(result.to_string()),
        );
        sa.insert(
            "ferric.ratelimit.zone",
            TraceAttributeValue::String(self.zone_id.label().to_string()),
        );
        sa.insert(
            "ferric.ratelimit.key_type",
            TraceAttributeValue::String(key_type_label(&self.config.key).to_string()),
        );
        sa.insert(
            "ferric.ratelimit.backend",
            TraceAttributeValue::String(self.backend_label.to_string()),
        );
        sa.insert(
            "ferric.ratelimit.limit",
            TraceAttributeValue::I64(rate_as_i64(self.config.rate.get())),
        );
    }
}

/// One request for a token from each of some Redis buckets.
struct TokenRequest<'a> {
    lookup_keys: &'a [String],
    capacity: u64,
    refill_rate: f64,
    ttl_secs: u64,
}

impl TokenRequest<'_> {
    async fn send(&self, backend: &RedisBackend) -> Result<RateLimitDecision, RedisBackendError> {
        backend
            .try_consume(
                self.lookup_keys.to_vec(),
                self.capacity,
                self.refill_rate,
                self.ttl_secs,
            )
            .await
    }
}

/// The rate as a log/trace attribute; rates above `i64::MAX` saturate.
fn rate_as_i64(rate: u64) -> i64 {
    i64::try_from(rate).unwrap_or(i64::MAX)
}

/// Returns a human-readable label for the key extractor type.
const fn key_type_label(key: &KeyExtractor) -> &'static str {
    match key {
        KeyExtractor::RemoteAddress => "ip",
        KeyExtractor::Uri => "uri",
        KeyExtractor::Header(_) => "header",
    }
}

impl Default for RateLimitEngine {
    fn default() -> Self {
        Self::new()
    }
}

/// Pipeline stage that enforces rate limit rules from configuration.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct RateLimitStage {
    engine: Arc<RateLimitEngine>,
}

impl RateLimitStage {
    pub(crate) const fn new(engine: Arc<RateLimitEngine>) -> Self {
        Self { engine }
    }
}

#[async_trait::async_trait(?Send)]
impl Stage<HttpContext> for RateLimitStage {
    fn name(&self) -> &'static str {
        "rate_limit"
    }

    fn constraints(&self) -> Vec<StageConstraint> {
        // Run after client_ip is resolved (so remote_address is accurate),
        // and before the main request handler.
        vec![
            StageConstraint::After("client_ip_from_header".to_string()),
            StageConstraint::Before("cache".to_string()),
            StageConstraint::Before("reverse_proxy".to_string()),
        ]
    }

    fn is_applicable(
        &self,
        config: Option<&ferric_core::config::ServerConfigurationBlock>,
    ) -> bool {
        config.is_some_and(|c| c.has_directive("rate_limit"))
    }

    #[inline]
    async fn run(&self, ctx: &mut HttpContext) -> Result<StageOutcome, PipelineError> {
        if let Some(response) = self.engine.check_rate_limits(ctx).await {
            ctx.res = Some(response);
            return Ok(StageOutcome::Stop);
        }

        Ok(StageOutcome::Continue)
    }
}

#[cfg(test)]
mod tests;
