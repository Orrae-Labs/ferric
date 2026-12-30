//! HTTP URL rewrite module for Ferric.
//!
//! Provides the `rewrite` and `rewrite_log` directives for URL rewriting
//! based on regular expression patterns.

#![forbid(unsafe_code)]

mod config;
mod validator;

use std::collections::HashMap;
use std::sync::Arc;

use dashmap::DashMap;
use ferric_core::loader::ModuleLoader;
use ferric_core::pipeline::{PipelineError, Stage, StageOutcome};
use ferric_core::registry::RegistryBuilder;
use ferric_core::registry::StageConstraint;
use ferric_http::HttpContext;
use ferric_http::access_log::{CustomAccessLogField, custom_access_log_fields};
use ferric_http::span::HttpContextSpanExt;
use ferric_http::trace_context::current_event_trace_context;
use ferric_observability::{
    Event, LogAttributeValue, Measurement, MetricAttributeValue, MetricEvent, TraceAttributeValue,
    UnsignedOrFloat,
};
use rustc_hash::FxBuildHasher;

use crate::config::{
    RewriteResult, RewriteRule, RewriteStep, apply_rewrite_rules, is_rewrite_log_enabled,
    parse_rewrite_config,
};
use crate::validator::RewriteValidator;

struct RewriteEngine {
    compiled_regexes: DashMap<String, Arc<regex::Regex>, FxBuildHasher>,
}

impl RewriteEngine {
    #[must_use]
    fn new() -> Self {
        Self {
            compiled_regexes: DashMap::with_hasher(FxBuildHasher),
        }
    }
}

impl Default for RewriteEngine {
    fn default() -> Self {
        Self::new()
    }
}

/// Module loader for the HTTP rewrite module.
#[derive(Default)]
pub struct HttpRewriteModuleLoader;

impl ModuleLoader for HttpRewriteModuleLoader {
    fn register_directives(&mut self, registry: &mut ferric_core::directives::DirectiveRegistry) {
        use ferric_core::directives::{Directive, DirectiveSubblock};
        registry
            .register(
                Directive {
                    name: "rewrite",
                    usage: "rewrite <regex> <replacement> { ... }",
                    description: "This directive rewrites request URIs using a regex pattern with optional last, directory, file, allow_double_slashes, and name options.",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: Some(DirectiveSubblock::custom("http_rewrite")),
                },
                DirectiveSubblock::default(),
            )
            .register(
                Directive {
                    name: "rewrite_log",
                    usage: "rewrite_log [bool]",
                    description: "This directive enables logging of rewrite rule evaluations.",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::default(),
            )
            .register(
                Directive {
                    name: "last",
                    usage: "last [bool]",
                    description: "This directive stops processing further rewrite rules on match.",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("http_rewrite"),
            )
            .register(
                Directive {
                    name: "directory",
                    usage: "directory [bool]",
                    description: "This directive skips the rewrite rule for paths of directories if it is false.",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("http_rewrite"),
            )
            .register(
                Directive {
                    name: "file",
                    usage: "file [bool]",
                    description: "This directive skips the rewrite rule for paths of files if it is false.",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("http_rewrite"),
            )
            .register(
                Directive {
                    name: "allow_double_slashes",
                    usage: "allow_double_slashes [bool]",
                    description: "This directive preserves double slashes in the rewritten URL.",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("http_rewrite"),
            )
            .register(
                Directive {
                    name: "name",
                    usage: "name <label>",
                    description: "This directive sets an operator-chosen identifier for a rewrite rule, surfaced in rewrite observability output. Must be a plain string.",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("http_rewrite"),
            );
    }

    fn register_global_configuration_validators(
        &mut self,
        registry: &mut Vec<Box<dyn ferric_core::config::validator::ConfigurationValidator>>,
    ) {
        registry.push(Box::new(RewriteValidator));
    }

    fn register_per_protocol_configuration_validators(
        &mut self,
        registry: &mut HashMap<
            &'static str,
            Vec<Box<dyn ferric_core::config::validator::ConfigurationValidator>>,
        >,
    ) {
        registry
            .entry("http")
            .or_default()
            .push(Box::new(RewriteValidator));
    }

    fn register_stages(&mut self, registry: RegistryBuilder) -> RegistryBuilder {
        registry.with_stage::<HttpContext, _>(|| {
            Arc::new(RewriteStage::new(Arc::new(RewriteEngine::new())))
        })
    }
}

/// Pipeline stage that applies URL rewrite rules from configuration.
struct RewriteStage {
    engine: Arc<RewriteEngine>,
}

impl RewriteStage {
    const fn new(engine: Arc<RewriteEngine>) -> Self {
        Self { engine }
    }
}

#[async_trait::async_trait(?Send)]
impl Stage<HttpContext> for RewriteStage {
    fn name(&self) -> &'static str {
        "rewrite"
    }

    fn constraints(&self) -> Vec<StageConstraint> {
        vec![
            StageConstraint::After("client_ip_from_header".to_string()),
            StageConstraint::After("https_redirect".to_string()),
            StageConstraint::Before("reverse_proxy".to_string()),
        ]
    }

    fn is_applicable(
        &self,
        config: Option<&ferric_core::config::ServerConfigurationBlock>,
    ) -> bool {
        config.is_some_and(|c| c.has_directive("rewrite"))
    }

    async fn run(&self, ctx: &mut HttpContext) -> Result<StageOutcome, PipelineError> {
        let rules = parse_rewrite_config(&ctx.configuration, &self.engine, ctx);
        if rules.is_empty() {
            ctx.get_span_attributes()
                .insert("ferric.rewrite.applied", TraceAttributeValue::Bool(false));
            ctx.get_span_attributes()
                .insert("ferric.rewrite.pattern_count", TraceAttributeValue::I64(0));
            custom_access_log_fields(ctx).insert(
                "ferric.rewrite.applied".into(),
                CustomAccessLogField::Bool(false),
            );
            return Ok(StageOutcome::Continue);
        }

        let root = ctx
            .configuration
            .get_value("root", false)
            .and_then(|v| v.as_string_with_interpolations(ctx));

        let Some(req) = ctx.req.as_mut() else {
            return Ok(StageOutcome::Continue);
        };

        let original_url = format!(
            "{}{}",
            req.uri().path(),
            req.uri().query().map_or(String::new(), |q| format!("?{q}"))
        );

        let result = apply_rewrite_rules(&original_url, &rules, root.as_deref()).await;
        let (target, steps) = match result {
            RewriteResult::NoMatch => {
                ctx.get_span_attributes()
                    .insert("ferric.rewrite.applied", TraceAttributeValue::Bool(false));
                ctx.get_span_attributes().insert(
                    "ferric.rewrite.pattern_count",
                    TraceAttributeValue::I64(count_to_i64(rules.len())),
                );
                custom_access_log_fields(ctx).insert(
                    "ferric.rewrite.applied".into(),
                    CustomAccessLogField::Bool(false),
                );
                return Ok(StageOutcome::Continue);
            }
            RewriteResult::InvalidRewrite { rule_index, url } => {
                ctx.res = Some(ferric_http::HttpResponse::BuiltinError(400, None));
                if is_rewrite_log_enabled(&ctx.configuration) {
                    log_invalid_rewrite(ctx, &rules, rule_index, url);
                }
                record_invalid_rewrite(ctx, &rules, rule_index);
                return Ok(StageOutcome::Stop);
            }
            RewriteResult::Rewritten { target, steps } => (target, steps),
        };

        let should_log = is_rewrite_log_enabled(&ctx.configuration);

        let mut uri_parts = req.uri().clone().into_parts();
        uri_parts.path_and_query = Some(target);
        let new_uri = http::Uri::from_parts(uri_parts)
            .map_err(|error| PipelineError::custom(error.to_string()))?;
        let previous_uri = std::mem::replace(req.uri_mut(), new_uri);
        ctx.original_uri.get_or_insert(previous_uri);

        if should_log {
            log_rewrite_steps(ctx, &rules, &steps);
        }
        emit_rewrite_metrics(ctx, &rules, &steps);
        record_rewrite_applied(ctx, &rules, &steps);

        Ok(StageOutcome::Continue)
    }
}

/// Converts a count to a trace or metric attribute value, capping at `i64::MAX`.
fn count_to_i64(count: usize) -> i64 {
    i64::try_from(count).unwrap_or(i64::MAX)
}

/// Converts a count to an access log value, capping at `u64::MAX`.
fn count_to_u64(count: usize) -> u64 {
    u64::try_from(count).unwrap_or(u64::MAX)
}

/// Converts a 0-based rule position to the 1-based rule number shown in observability output.
const fn rule_number(rule_index: usize) -> usize {
    rule_index.saturating_add(1)
}

fn rule_name(rules: &[RewriteRule], rule_index: usize) -> Option<&str> {
    rules.get(rule_index).and_then(|rule| rule.name.as_deref())
}

/// Records the metric and span attributes for a rule that produced an invalid URL.
fn record_invalid_rewrite(ctx: &mut HttpContext, rules: &[RewriteRule], rule_index: usize) {
    let mut invalid_attrs = vec![(
        "ferric.rewrite.rule_index",
        MetricAttributeValue::I64(count_to_i64(rule_number(rule_index))),
    )];
    if let Some(name) = rule_name(rules, rule_index) {
        invalid_attrs.push((
            "ferric.rewrite.rule_name",
            MetricAttributeValue::String(name.to_string()),
        ));
    }
    ctx.events.emit(Event::Metric(MetricEvent {
        name: "ferric.rewrite.invalid",
        attributes: invalid_attrs,
        measurement: Measurement::Counter(UnsignedOrFloat::U64(1)),
        unit: Some("{request}"),
        description: Some("Rewrite rules that produced an invalid path (400 response)."),
        trace_context: current_event_trace_context(ctx),
    }));
    let sa = ctx.get_span_attributes();
    sa.insert("ferric.rewrite.applied", TraceAttributeValue::Bool(false));
    sa.insert(
        "ferric.rewrite.pattern_count",
        TraceAttributeValue::I64(count_to_i64(rules.len())),
    );
    sa.insert(
        "ferric.rewrite.rule_index",
        TraceAttributeValue::I64(count_to_i64(rule_number(rule_index))),
    );
    if let Some(name) = rule_name(rules, rule_index) {
        sa.insert(
            "ferric.rewrite.rule_name",
            TraceAttributeValue::String(name.to_string()),
        );
    }
    custom_access_log_fields(ctx).insert(
        "ferric.rewrite.applied".into(),
        CustomAccessLogField::Bool(false),
    );
}

/// Emits a debug log line with the URL that is not valid.
fn log_invalid_rewrite(ctx: &HttpContext, rules: &[RewriteRule], rule_index: usize, url: String) {
    let mut attributes = rule_log_attributes(rules, rule_index);
    let message = format!("URL rewritten to {url:?}, which is not a valid path");
    attributes.push(("ferric.rewrite.to", LogAttributeValue::String(url)));
    ctx.events.emit(Event::Log(ferric_observability::LogEvent {
        target: "ferric-rewrite",
        level: ferric_observability::LogLevel::Debug,
        message,
        summary: "URL rewrite is invalid".into(),
        attributes,
        trace_context: current_event_trace_context(ctx),
    }));
}

/// The log attributes that identify a rule.
fn rule_log_attributes(
    rules: &[RewriteRule],
    rule_index: usize,
) -> Vec<(&'static str, LogAttributeValue)> {
    let mut attributes = vec![(
        "ferric.rewrite.rule_index",
        LogAttributeValue::I64(count_to_i64(rule_number(rule_index))),
    )];
    if let Some(name) = rule_name(rules, rule_index) {
        attributes.push((
            "ferric.rewrite.rule_name",
            LogAttributeValue::String(name.to_string()),
        ));
    }
    attributes
}

/// Emits one debug log line per fired rule so chained rewrites stay debuggable. Chains are
/// short (bounded by the configured rule count).
fn log_rewrite_steps(ctx: &HttpContext, rules: &[RewriteRule], steps: &[RewriteStep]) {
    for step in steps {
        let mut attributes = vec![
            (
                "ferric.rewrite.from",
                LogAttributeValue::String(step.from.clone()),
            ),
            (
                "ferric.rewrite.to",
                LogAttributeValue::String(step.to.clone()),
            ),
        ];
        attributes.extend(rule_log_attributes(rules, step.rule_index));
        ctx.events.emit(ferric_observability::Event::Log(
            ferric_observability::LogEvent {
                target: "ferric-rewrite",
                level: ferric_observability::LogLevel::Debug,
                message: format!("URL rewritten from \"{}\" to \"{}\"", step.from, step.to),
                summary: "URL rewritten".into(),
                attributes,
                trace_context: ferric_http::trace_context::current_event_trace_context(ctx),
            },
        ));
    }
}

/// Emits one counter increment per fired rule so dashboards can break down rewrites by rule.
fn emit_rewrite_metrics(ctx: &HttpContext, rules: &[RewriteRule], steps: &[RewriteStep]) {
    for step in steps {
        let mut metric_attrs = vec![(
            "ferric.rewrite.rule_index",
            MetricAttributeValue::I64(count_to_i64(rule_number(step.rule_index))),
        )];
        if let Some(name) = rule_name(rules, step.rule_index) {
            metric_attrs.push((
                "ferric.rewrite.rule_name",
                MetricAttributeValue::String(name.to_string()),
            ));
        }
        ctx.events.emit(Event::Metric(MetricEvent {
            name: "ferric.rewrite.rewrites_applied",
            attributes: metric_attrs,
            measurement: Measurement::Counter(UnsignedOrFloat::U64(1)),
            unit: Some("{request}"),
            description: Some("Rewrite rule firings (one per matched rule)."),
            trace_context: current_event_trace_context(ctx),
        }));
    }
}

/// Records the span attributes and access log fields for a successful rewrite. The rule index
/// and name come from the first fired rule.
fn record_rewrite_applied(ctx: &mut HttpContext, rules: &[RewriteRule], steps: &[RewriteStep]) {
    let first_step = steps.first();
    let first_rule_name = first_step.and_then(|step| rule_name(rules, step.rule_index));
    let sa = ctx.get_span_attributes();
    sa.insert("ferric.rewrite.applied", TraceAttributeValue::Bool(true));
    sa.insert(
        "ferric.rewrite.pattern_count",
        TraceAttributeValue::I64(count_to_i64(rules.len())),
    );
    sa.insert(
        "ferric.rewrite.matched_rule_count",
        TraceAttributeValue::I64(count_to_i64(steps.len())),
    );
    if let Some(step) = first_step {
        sa.insert(
            "ferric.rewrite.rule_index",
            TraceAttributeValue::I64(count_to_i64(rule_number(step.rule_index))),
        );
    }
    if let Some(name) = first_rule_name {
        sa.insert(
            "ferric.rewrite.rule_name",
            TraceAttributeValue::String(name.to_string()),
        );
    }
    let log_fields = custom_access_log_fields(ctx);
    log_fields.insert(
        "ferric.rewrite.applied".into(),
        CustomAccessLogField::Bool(true),
    );
    log_fields.insert(
        "ferric.rewrite.matched_rules".into(),
        CustomAccessLogField::U64(count_to_u64(steps.len())),
    );
    if let Some(step) = first_step {
        log_fields.insert(
            "ferric.rewrite.rule_index".into(),
            CustomAccessLogField::U64(count_to_u64(rule_number(step.rule_index))),
        );
    }
    if let Some(name) = first_rule_name {
        log_fields.insert(
            "ferric.rewrite.rule_name".into(),
            CustomAccessLogField::String(name.to_string()),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use ferric_core::config::layer::LayeredConfiguration;
    use ferric_core::config::{
        ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationValue,
    };
    use ferric_http::HttpRequest;
    use ferric_observability::CompositeEventSink;
    use http::Request;
    use http_body_util::{BodyExt, Empty};
    use rustc_hash::FxHashMap as StdHashMap;

    fn make_test_context(path: &str, config: Option<LayeredConfiguration>) -> HttpContext {
        let req: HttpRequest = Request::builder()
            .uri(path)
            .body(Empty::<Bytes>::new().map_err(|e| match e {}).boxed_unsync())
            .unwrap();

        let mut ctx = HttpContext::default();
        ctx.req = Some(req);
        ctx.events = CompositeEventSink::new(Vec::new());
        ctx.configuration = config.unwrap_or_default();
        ctx.encrypted = false;
        ctx.local_address = Some("0.0.0.0:80".parse().unwrap());
        ctx.remote_address = Some("192.0.2.1:12345".parse().unwrap());
        ctx
    }

    fn make_rewrite_config(
        rules: Vec<(&str, &str, Option<ServerConfigurationBlock>)>,
    ) -> LayeredConfiguration {
        let mut directives = StdHashMap::default();
        let mut entries = Vec::new();
        for (regex, replacement, children) in rules {
            entries.push(ServerConfigurationDirectiveEntry {
                args: vec![
                    ServerConfigurationValue::String(regex.to_string(), None),
                    ServerConfigurationValue::String(replacement.to_string(), None),
                ],
                children,
                span: None,
            });
        }
        directives.insert("rewrite".to_string(), entries);

        let mut config = LayeredConfiguration::new();
        config.add_layer(Arc::new(ServerConfigurationBlock {
            directives: Arc::new(directives),
            matchers: StdHashMap::default(),
            span: None,
        }));
        config
    }

    fn with_root(mut config: LayeredConfiguration, root: &str) -> LayeredConfiguration {
        let mut directives = StdHashMap::default();
        directives.insert(
            "root".to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![ServerConfigurationValue::String(root.to_string(), None)],
                children: None,
                span: None,
            }],
        );
        config.add_layer(Arc::new(ServerConfigurationBlock {
            directives: Arc::new(directives),
            matchers: StdHashMap::default(),
            span: None,
        }));
        config
    }

    #[expect(
        clippy::future_not_send,
        reason = "pipeline stages are `?Send`: they run on one thread-per-core runtime"
    )]
    async fn rewritten_path(config: LayeredConfiguration, url: &str) -> String {
        let mut ctx = make_test_context(url, Some(config));
        let stage = RewriteStage::new(Arc::default());
        assert_eq!(stage.run(&mut ctx).await.unwrap(), StageOutcome::Continue);
        assert!(ctx.res.is_none());
        ctx.req.as_ref().unwrap().uri().path().to_string()
    }

    fn make_options_block(options: &[(&str, bool)]) -> ServerConfigurationBlock {
        let mut directives = StdHashMap::default();
        for (name, value) in options {
            directives.insert(
                name.to_string(),
                vec![ServerConfigurationDirectiveEntry {
                    args: vec![ServerConfigurationValue::Boolean(*value, None)],
                    children: None,
                    span: None,
                }],
            );
        }
        ServerConfigurationBlock {
            directives: Arc::new(directives),
            matchers: StdHashMap::default(),
            span: None,
        }
    }

    fn make_named_options_block(name: &str) -> ServerConfigurationBlock {
        let mut directives = StdHashMap::default();
        directives.insert(
            "name".to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![ServerConfigurationValue::String(name.to_string(), None)],
                children: None,
                span: None,
            }],
        );
        ServerConfigurationBlock {
            directives: Arc::new(directives),
            matchers: StdHashMap::default(),
            span: None,
        }
    }

    fn span_attr(ctx: &mut HttpContext, key: &str) -> Option<TraceAttributeValue> {
        use ferric_http::span::HttpContextSpanExt;
        ctx.get_span_attributes().get(key).cloned()
    }

    #[tokio::test]
    async fn rewrites_url_with_simple_rule() {
        let config = make_rewrite_config(vec![("^/old/(.*)", "/new/$1", None)]);
        let mut ctx = make_test_context("/old/path", Some(config));
        let stage = RewriteStage::new(Arc::default());
        let result = stage.run(&mut ctx).await.unwrap();
        assert_eq!(result, StageOutcome::Continue);
        assert!(ctx.res.is_none());
        assert_eq!(ctx.req.as_ref().unwrap().uri().path(), "/new/path");
    }

    #[tokio::test]
    async fn preserves_query_string() {
        let config = make_rewrite_config(vec![("^/api/(.*)", "/v2/$1", None)]);
        let mut ctx = make_test_context("/api/users?page=2", Some(config));
        let stage = RewriteStage::new(Arc::default());
        let result = stage.run(&mut ctx).await.unwrap();
        assert_eq!(result, StageOutcome::Continue);
        assert_eq!(
            ctx.req
                .as_ref()
                .unwrap()
                .uri()
                .path_and_query()
                .unwrap()
                .as_str(),
            "/v2/users?page=2"
        );
    }

    #[tokio::test]
    async fn last_flag_stops_chaining() {
        let config = make_rewrite_config(vec![
            (
                "^/a/(.*)",
                "/b/$1",
                Some(make_options_block(&[("last", true)])),
            ),
            ("^/b/(.*)", "/c/$1", None),
        ]);
        let mut ctx = make_test_context("/a/test", Some(config));
        let stage = RewriteStage::new(Arc::default());
        let result = stage.run(&mut ctx).await.unwrap();
        assert_eq!(result, StageOutcome::Continue);
        assert_eq!(ctx.req.as_ref().unwrap().uri().path(), "/b/test");
    }

    // Requirement: `last` stops when the rule matches, also if it changes nothing, so
    // that a `location` can keep the rules of its host away.
    #[tokio::test]
    async fn last_stops_after_a_match_without_a_change() {
        for (path, expected) in [("/a/test", "/a/test"), ("/b/test", "/index")] {
            let config = make_rewrite_config(vec![
                ("^/a/", "/a/", Some(make_options_block(&[("last", true)]))),
                ("^/.*", "/index", None),
            ]);
            let mut ctx = make_test_context(path, Some(config));
            let stage = RewriteStage::new(Arc::default());
            assert_eq!(stage.run(&mut ctx).await.unwrap(), StageOutcome::Continue);
            assert_eq!(ctx.req.as_ref().unwrap().uri().path(), expected);
        }
    }

    #[tokio::test]
    async fn sets_original_uri() {
        let config = make_rewrite_config(vec![("^/x/(.*)", "/y/$1", None)]);
        let mut ctx = make_test_context("/x/foo", Some(config));
        let stage = RewriteStage::new(Arc::default());
        assert_eq!(stage.run(&mut ctx).await.unwrap(), StageOutcome::Continue);
        assert_eq!(ctx.original_uri.as_ref().unwrap().path(), "/x/foo");
        assert_eq!(ctx.req.as_ref().unwrap().uri().path(), "/y/foo");
    }

    #[tokio::test]
    async fn chained_rewrite_reports_first_rule_and_step_count() {
        let config = make_rewrite_config(vec![
            ("^/legacy/(.*)", "/modern/$1", None),
            ("^/modern/(.*)", "/current/$1", None),
        ]);
        let mut ctx = make_test_context("/legacy/foo", Some(config));
        let stage = RewriteStage::new(Arc::default());
        assert_eq!(stage.run(&mut ctx).await.unwrap(), StageOutcome::Continue);
        assert_eq!(ctx.req.as_ref().unwrap().uri().path(), "/current/foo");
        assert_eq!(
            span_attr(&mut ctx, "ferric.rewrite.rule_index"),
            Some(TraceAttributeValue::I64(1))
        );
        assert_eq!(
            span_attr(&mut ctx, "ferric.rewrite.matched_rule_count"),
            Some(TraceAttributeValue::I64(2))
        );
        assert_eq!(
            span_attr(&mut ctx, "ferric.rewrite.rule_name"),
            None,
            "unnamed rules must not emit a rule name"
        );
    }

    #[tokio::test]
    async fn invalid_rewrite_reports_offending_rule_index() {
        let config = make_rewrite_config(vec![
            ("^/ok/(.*)", "/fine/$1", None),
            ("^/bad/(.*)", "$1", None),
        ]);
        let mut ctx = make_test_context("/bad/path", Some(config));
        let stage = RewriteStage::new(Arc::default());
        assert_eq!(stage.run(&mut ctx).await.unwrap(), StageOutcome::Stop);
        assert!(matches!(
            ctx.res,
            Some(ferric_http::HttpResponse::BuiltinError(400, None))
        ));
        assert_eq!(
            span_attr(&mut ctx, "ferric.rewrite.rule_index"),
            Some(TraceAttributeValue::I64(2))
        );
    }

    #[tokio::test]
    async fn named_rule_surfaces_name_in_span() {
        let config = make_rewrite_config(vec![(
            "^/old/(.*)",
            "/new/$1",
            Some(make_named_options_block("legacy-redirect")),
        )]);
        let mut ctx = make_test_context("/old/path", Some(config));
        let stage = RewriteStage::new(Arc::default());
        assert_eq!(stage.run(&mut ctx).await.unwrap(), StageOutcome::Continue);
        assert_eq!(
            span_attr(&mut ctx, "ferric.rewrite.rule_name"),
            Some(TraceAttributeValue::String("legacy-redirect".to_string()))
        );
        assert_eq!(
            span_attr(&mut ctx, "ferric.rewrite.rule_index"),
            Some(TraceAttributeValue::I64(1))
        );
    }

    #[test]
    fn rewrite_rule_name_is_parsed() {
        let engine = RewriteEngine::new();
        let mut directives = StdHashMap::default();
        directives.insert(
            "rewrite".to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![
                    ServerConfigurationValue::String("^/old/(.*)".to_string(), None),
                    ServerConfigurationValue::String("/new/$1".to_string(), None),
                ],
                children: Some(make_named_options_block("legacy-redirect")),
                span: None,
            }],
        );
        let mut config = LayeredConfiguration::new();
        config.add_layer(Arc::new(ServerConfigurationBlock {
            directives: Arc::new(directives),
            matchers: StdHashMap::default(),
            span: None,
        }));
        let rules = crate::config::parse_rewrite_config(&config, &engine, &HttpContext::default());
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].name.as_deref(), Some("legacy-redirect"));
    }

    // Requirement (docs/configuration/routing/rewrite.md): `file false` and
    // `directory false` skip the rule when the URL maps to a real file or
    // directory under `root`; other URLs are still rewritten.
    #[tokio::test]
    async fn file_and_directory_guards_skip_existing_paths_under_root() {
        let guarded = || {
            with_root(
                make_rewrite_config(vec![(
                    "^/(.*)",
                    "/app/$1",
                    Some(make_options_block(&[("file", false), ("directory", false)])),
                )]),
                env!("CARGO_MANIFEST_DIR"),
            )
        };
        assert_eq!(
            rewritten_path(guarded(), "/Cargo.toml").await,
            "/Cargo.toml"
        );
        assert_eq!(rewritten_path(guarded(), "/src").await, "/src");
        assert_eq!(
            rewritten_path(guarded(), "/no-such-route").await,
            "/app/no-such-route"
        );
    }

    // Requirement: `file` and `directory` default to true, so a rule that
    // sets only `file false` still rewrites a directory, and the reverse.
    #[tokio::test]
    async fn one_guard_leaves_the_other_path_kind_rewritten() {
        let only = |option| {
            with_root(
                make_rewrite_config(vec![(
                    "^/(.*)",
                    "/app/$1",
                    Some(make_options_block(&[(option, false)])),
                )]),
                env!("CARGO_MANIFEST_DIR"),
            )
        };
        assert_eq!(
            rewritten_path(only("file"), "/Cargo.toml").await,
            "/Cargo.toml"
        );
        assert_eq!(rewritten_path(only("file"), "/src").await, "/app/src");
        assert_eq!(rewritten_path(only("directory"), "/src").await, "/src");
        assert_eq!(
            rewritten_path(only("directory"), "/Cargo.toml").await,
            "/app/Cargo.toml"
        );
    }

    // Requirement: double slashes in the path are collapsed unless the rule
    // sets `allow_double_slashes`.
    #[tokio::test]
    async fn double_slashes_collapse_unless_allowed() {
        let collapsing = make_rewrite_config(vec![("^/a/(.*)", "/c/$1", None)]);
        assert_eq!(rewritten_path(collapsing, "/a//b").await, "/c/b");

        let preserving = make_rewrite_config(vec![(
            "^/a/(.*)",
            "/c/$1",
            Some(make_options_block(&[("allow_double_slashes", true)])),
        )]);
        assert_eq!(rewritten_path(preserving, "/a//b").await, "/c//b");
    }

    // Requirement: a target without a path is not rewritten (RFC 9112 section 3.2).
    #[tokio::test]
    async fn a_target_without_a_path_stays() {
        let rules = || make_rewrite_config(vec![("^", "/x", None)]);
        assert_eq!(rewritten_path(rules(), "*").await, "*");
        assert_eq!(rewritten_path(rules(), "example.com:443").await, "");
        assert_eq!(rewritten_path(rules(), "/").await, "/x/");
    }

    // Requirement: a rule that does not match leaves the slashes for the next one.
    #[tokio::test]
    async fn a_rule_without_a_match_collapses_nothing() {
        let config = make_rewrite_config(vec![
            ("^/none", "/", None),
            (
                "^/a/(.*)",
                "/c/$1",
                Some(make_options_block(&[("allow_double_slashes", true)])),
            ),
        ]);
        assert_eq!(rewritten_path(config, "/a//b").await, "/c//b");
    }

    // Requirement: `file` looks for the decoded path, which is the one that is served.
    #[tokio::test]
    async fn guards_find_files_with_an_escaped_name() {
        let config = with_root(
            make_rewrite_config(vec![(
                "^/.*",
                "/app",
                Some(make_options_block(&[("file", false)])),
            )]),
            env!("CARGO_MANIFEST_DIR"),
        );
        assert_eq!(
            rewritten_path(config, "/C%61rgo.toml").await,
            "/C%61rgo.toml"
        );
    }

    // Requirement: variables work in the replacement, and `$1` from the client is text.
    #[tokio::test]
    async fn replacements_resolve_variables() {
        use ferric_core::config::ServerConfigurationInterpolatedStringPart as Part;
        let entry = ServerConfigurationDirectiveEntry {
            args: vec![
                ServerConfigurationValue::String("^/a/(.*)".to_string(), None),
                ServerConfigurationValue::InterpolatedString(
                    vec![
                        Part::String("/$1/".to_string()),
                        Part::Variable("request.header.x-tenant".to_string()),
                    ],
                    None,
                ),
            ],
            children: None,
            span: None,
        };
        let mut config = LayeredConfiguration::new();
        config.add_layer(Arc::new(ServerConfigurationBlock {
            directives: Arc::new(std::iter::once(("rewrite".to_string(), vec![entry])).collect()),
            ..ServerConfigurationBlock::default()
        }));
        for (tenant, expected) in [
            ("blue", Some("/x/blue")),
            ("$1", Some("/x/$1")),
            ("a b", None),
        ] {
            let mut ctx = make_test_context("/a/x", Some(config.clone()));
            let headers = ctx.req.as_mut().unwrap().headers_mut();
            headers.insert("x-tenant", tenant.parse().unwrap());
            let outcome = RewriteStage::new(Arc::default())
                .run(&mut ctx)
                .await
                .unwrap();
            let path = ctx.req.as_ref().unwrap().uri().path().to_string();
            if let Some(expected) = expected {
                assert_eq!(outcome, StageOutcome::Continue);
                assert_eq!(path, expected);
            } else {
                // An invalid URL names the rule, and leaves the request as it was.
                assert_eq!(outcome, StageOutcome::Stop);
                assert_eq!(path, "/a/x");
                assert!(ctx.original_uri.is_none());
                assert_eq!(
                    span_attr(&mut ctx, "ferric.rewrite.rule_index"),
                    Some(TraceAttributeValue::I64(1))
                );
            }
        }
    }
}
