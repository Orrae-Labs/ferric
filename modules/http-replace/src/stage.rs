//! Pipeline stage for HTTP response body string replacement.
//!
//! Provides the `replace`, `replace_last_modified`, and `replace_filter_types`
//! directives for modifying response bodies on the fly.

use std::io;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::Bytes;
use ferric_core::pipeline::{PipelineError, Stage, StageOutcome};
use ferric_core::registry::StageConstraint;
use ferric_http::digest::remove_digests;
use ferric_http::entity_tag::EntityTag;
use ferric_http::span::HttpContextSpanExt;
use ferric_http::trace_context::current_event_trace_context;
use ferric_http::{HttpContext, HttpResponse};
use ferric_observability::{
    Event, LogAttributeValue, LogEvent, LogLevel, Measurement, MetricEvent, TraceAttributeValue,
    UnsignedOrFloat,
};
use http::header::{
    ACCEPT_ENCODING, ACCEPT_RANGES, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, ETAG,
    HeaderMap, HeaderName, HeaderValue, IF_RANGE, LAST_MODIFIED, RANGE,
};
use http::{Response, StatusCode};
use http_body_util::BodyExt;
use http_body_util::combinators::UnsyncBoxBody;
use parking_lot::Mutex;
use typemap_rev::TypeMapKey;

use crate::body_replacer::ReplaceBody;
use crate::config::{MimeFilter, ReplaceConfig, ReplaceRules};

/// Metric unit for counters that count responses (a UCUM annotation, not a format argument).
const RESPONSE_UNIT: &str = "{response}";

/// The request fields with which a client asks for encoded content, which
/// cannot be replaced: a content coding, a dictionary that a delta is made
/// against (RFC 9842 section 2.2), and the instance manipulations of RFC 3229.
const ENCODING_REQUEST_FIELDS: [HeaderName; 3] = [
    ACCEPT_ENCODING,
    HeaderName::from_static("available-dictionary"),
    HeaderName::from_static("a-im"),
];

/// Least time between two warnings about encoded content.
const ENCODED_WARNING_INTERVAL: Duration = Duration::from_secs(60);

/// `TypeMap` key for passing replace configuration from `run()` to `run_inverse()`.
struct ReplaceStateKey;

impl TypeMapKey for ReplaceStateKey {
    type Value = ReplaceState;
}

/// State passed between `run()` and `run_inverse()` for replacement.
struct ReplaceState {
    config: ReplaceConfig,
    /// The [`ENCODING_REQUEST_FIELDS`] that the client sent.
    client_fields: HeaderMap,
}

#[derive(Clone, Copy)]
enum ReplaceOutcome {
    Applied,
    Skipped(SkipReason),
}

/// The counter an outcome increments.
struct OutcomeMetric {
    name: &'static str,
    description: &'static str,
}

#[derive(Clone, Copy)]
enum SkipReason {
    NoCustomResponse,
    /// A 206, which no request forwarded by this stage asks for.
    PartialContent,
    Compressed,
    MimeType,
}

impl ReplaceOutcome {
    const fn is_applied(self) -> bool {
        match self {
            Self::Applied => true,
            Self::Skipped(_) => false,
        }
    }

    const fn metric(self) -> Option<OutcomeMetric> {
        match self {
            Self::Applied => Some(OutcomeMetric {
                name: "ferric.replace.replacements_applied",
                description: "Responses successfully modified.",
            }),
            Self::Skipped(SkipReason::PartialContent) => Some(OutcomeMetric {
                name: "ferric.replace.refused_partial",
                description: "Partial responses refused because no range was requested.",
            }),
            Self::Skipped(SkipReason::Compressed) => Some(OutcomeMetric {
                name: "ferric.replace.skipped_compressed",
                description: "Responses skipped due to Content-Encoding header.",
            }),
            Self::Skipped(SkipReason::MimeType) => Some(OutcomeMetric {
                name: "ferric.replace.skipped_mime",
                description: "Responses skipped due to MIME type mismatch.",
            }),
            Self::Skipped(SkipReason::NoCustomResponse) => None,
        }
    }

    const fn skip_reason(self) -> Option<&'static str> {
        match self {
            Self::Applied | Self::Skipped(SkipReason::NoCustomResponse) => None,
            Self::Skipped(SkipReason::PartialContent) => Some("partial_content"),
            Self::Skipped(SkipReason::Compressed) => Some("compressed"),
            Self::Skipped(SkipReason::MimeType) => Some("mime_type"),
        }
    }
}

#[derive(Default)]
pub struct HttpReplaceStage {
    /// When the last warning about encoded content was logged.
    encoded_warning_at: Mutex<Option<Instant>>,
}

impl HttpReplaceStage {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            encoded_warning_at: Mutex::new(None),
        }
    }

    /// Whether a warning about encoded content may be logged at `now`, which
    /// then counts as logged.
    fn may_warn_about_encoded(&self, now: Instant) -> bool {
        let mut warned_at = self.encoded_warning_at.lock();
        if warned_at.is_some_and(|last| now.duration_since(last) < ENCODED_WARNING_INTERVAL) {
            return false;
        }
        *warned_at = Some(now);
        true
    }

    /// Warns that content was sent without replacement.
    fn warn_about_encoded(&self, ctx: &HttpContext) {
        if !self.may_warn_about_encoded(Instant::now()) {
            return;
        }
        let host = ctx.hostname.clone().unwrap_or_default();
        ctx.events.emit(Event::Log(LogEvent {
            level: LogLevel::Warn,
            message: format!(
                "`replace` did not change a response of host {host:?}, because the backend or the cache sent it with a Content-Encoding that was not requested (further warnings suppressed for {}s)",
                ENCODED_WARNING_INTERVAL.as_secs()
            ),
            summary: "Encoded response not replaced".into(),
            target: "ferric-http-replace",
            attributes: vec![("server.address", LogAttributeValue::String(host))],
            trace_context: current_event_trace_context(ctx),
        }));
    }

    fn apply_replacement(
        response: Response<UnsyncBoxBody<Bytes, io::Error>>,
        rules: ReplaceRules,
    ) -> Response<UnsyncBoxBody<Bytes, io::Error>> {
        let (mut parts, body) = response.into_parts();

        // Remove Content-Length since body size will change
        parts.headers.remove(CONTENT_LENGTH);
        describe_replaced_content(&mut parts.headers);

        // The first rule is the innermost one, so each of the others sees its output.
        let wrapped_body = rules.into_iter().fold(body, |body, rule| {
            ReplaceBody::new(body, rule).boxed_unsync()
        });

        Response::from_parts(parts, wrapped_body)
    }

    fn replace_response(&self, ctx: &mut HttpContext, config: ReplaceConfig) -> ReplaceOutcome {
        let mut response = match ctx.res.take() {
            Some(HttpResponse::Custom(resp)) => resp,
            Some(other @ (HttpResponse::BuiltinError(..) | HttpResponse::Abort)) => {
                ctx.res = Some(other);
                return ReplaceOutcome::Skipped(SkipReason::NoCustomResponse);
            }
            None => return ReplaceOutcome::Skipped(SkipReason::NoCustomResponse),
        };

        // A string cut by the range would not be found, and the parts of a
        // `multipart/byteranges` body, or a 206 without `Content-Type`, would
        // not match the MIME filter.
        if response.status() == StatusCode::PARTIAL_CONTENT {
            ctx.res = Some(HttpResponse::BuiltinError(
                StatusCode::BAD_GATEWAY.as_u16(),
                None,
            ));
            return ReplaceOutcome::Skipped(SkipReason::PartialContent);
        }

        response.headers_mut().remove(ACCEPT_RANGES);

        // A 304 carries the entity tag of the 200 (RFC 9110 section 15.4.5),
        // and seldom the type that decides whether the 200 was replaced. A
        // weak tag is right for both, because a cache compares it weakly.
        if response.status() == StatusCode::NOT_MODIFIED {
            describe_replaced_content(response.headers_mut());
        }

        let content_type = response.headers().get(CONTENT_TYPE);
        let has_replaced_type = Self::matches_mime_type(content_type, &config.mime_filter);

        if response.headers().contains_key(CONTENT_ENCODING) {
            ctx.res = Some(HttpResponse::Custom(response));
            if has_replaced_type {
                self.warn_about_encoded(ctx);
            }
            return ReplaceOutcome::Skipped(SkipReason::Compressed);
        }

        if !has_replaced_type {
            ctx.res = Some(HttpResponse::Custom(response));
            return ReplaceOutcome::Skipped(SkipReason::MimeType);
        }

        let mut replaced_response = Self::apply_replacement(response, config.rules);

        if !config.preserve_last_modified {
            replaced_response.headers_mut().remove(LAST_MODIFIED);
        }

        // Clear the extensions for zerocopy to not interfere with the modified response body
        replaced_response.extensions_mut().clear();

        ctx.res = Some(HttpResponse::Custom(replaced_response));
        ReplaceOutcome::Applied
    }

    fn record_outcome(ctx: &mut HttpContext, outcome: ReplaceOutcome) {
        if let Some(OutcomeMetric { name, description }) = outcome.metric() {
            ctx.events.emit(Event::Metric(MetricEvent {
                name,
                attributes: vec![],
                measurement: Measurement::Counter(UnsignedOrFloat::U64(1)),
                unit: Some(RESPONSE_UNIT),
                description: Some(description),
                trace_context: current_event_trace_context(ctx),
            }));
        }
        ctx.get_span_attributes().insert(
            "ferric.replace.applied",
            TraceAttributeValue::Bool(outcome.is_applied()),
        );
        if let Some(reason) = outcome.skip_reason() {
            ctx.get_span_attributes().insert(
                "ferric.replace.skip_reason",
                TraceAttributeValue::StaticStr(reason),
            );
        }
    }

    fn matches_mime_type(content_type: Option<&HeaderValue>, mime_filter: &MimeFilter) -> bool {
        let Some(ct) = content_type else {
            return false;
        };

        // Parse MIME type from Content-Type header (ignore parameters like charset)
        let ct_str = String::from_utf8_lossy(ct.as_bytes());
        let mime_type = ct_str
            .split_once(';')
            .map_or(&*ct_str, |(mime_type, _)| mime_type);

        mime_filter.matches(mime_type.trim())
    }
}

/// Changes the header fields that describe the exact bytes of the original
/// content.
///
/// A strong entity tag would have to change with the `replace` rules (RFC
/// 9110 section 8.8.1), and the one of the backend does not.
fn describe_replaced_content(headers: &mut HeaderMap) {
    remove_digests(headers);
    let Some(etag) = headers.get(ETAG) else {
        return;
    };
    let weakened = EntityTag::parse(etag.as_bytes())
        .map(|tag| [b"W/\"", tag.opaque(), b"\""].concat())
        .and_then(|weak| HeaderValue::from_bytes(&weak).ok());
    match weakened {
        Some(weak) => {
            headers.insert(ETAG, weak);
        }
        None => {
            headers.remove(ETAG);
        }
    }
}

/// Asks for content without any encoding, and returns the fields that the
/// client sent instead.
///
/// `identity` is sent rather than no `Accept-Encoding`, which would allow any
/// coding (RFC 9110 section 12.5.3). It is the same for every client, so a
/// `Vary: Accept-Encoding` gives the cache one entry.
fn request_unencoded(headers: &mut HeaderMap) -> HeaderMap {
    let mut client_fields = HeaderMap::new();
    for name in ENCODING_REQUEST_FIELDS {
        for value in headers.get_all(&name) {
            client_fields.append(name.clone(), value.clone());
        }
        headers.remove(name);
    }
    headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));
    client_fields
}

/// Puts back what [`request_unencoded`] took. If this response is an error,
/// `handle_error` runs every stage again with the same request, also dynamic
/// compression.
fn restore_client_fields(headers: &mut HeaderMap, client_fields: &HeaderMap) {
    for name in ENCODING_REQUEST_FIELDS {
        headers.remove(name);
    }
    for (name, value) in client_fields {
        headers.append(name, value.clone());
    }
}

#[async_trait(?Send)]
impl Stage<HttpContext> for HttpReplaceStage {
    fn name(&self) -> &'static str {
        "replace"
    }

    fn constraints(&self) -> Vec<StageConstraint> {
        vec![
            // Compression then gets the replaced content. It also reads what the client accepts
            // before this stage hides it from the later stages.
            StageConstraint::After("dynamic_compression".to_string()),
            // Run before every stage that produces content, because each of them serves ranges and
            // codings from the request that this stage takes them out of. `scgi`, `fcgi_pass` and
            // `cgi_inject` run after `forward_proxy`.
            StageConstraint::Before("cache".to_string()),
            StageConstraint::Before("forward_proxy".to_string()),
            StageConstraint::Before("reverse_proxy".to_string()),
        ]
    }

    fn is_applicable(
        &self,
        config: Option<&ferric_core::config::ServerConfigurationBlock>,
    ) -> bool {
        let Some(c) = config else {
            return false;
        };
        c.has_directive("replace")
    }

    async fn run(&self, ctx: &mut HttpContext) -> Result<StageOutcome, PipelineError> {
        let Some(config) = ReplaceConfig::from_http_context(ctx) else {
            return Ok(StageOutcome::Continue);
        };

        // A range counts bytes of the content before replacement, and cuts
        // strings that would be replaced. The later stages (cache, static
        // files, proxy) get a request for the whole content (RFC 9110 section
        // 14.2 lets a server ignore `Range`).
        let client_fields = ctx.req.as_mut().map_or_else(HeaderMap::new, |request| {
            let headers = request.headers_mut();
            headers.remove(RANGE);
            headers.remove(IF_RANGE);
            request_unencoded(headers)
        });

        ctx.extensions.insert::<ReplaceStateKey>(ReplaceState {
            config,
            client_fields,
        });

        Ok(StageOutcome::Continue)
    }

    async fn run_inverse(&self, ctx: &mut HttpContext) -> Result<(), PipelineError> {
        let Some(state) = ctx.extensions.remove::<ReplaceStateKey>() else {
            return Ok(());
        };

        if let Some(request) = ctx.req.as_mut() {
            restore_client_fields(request.headers_mut(), &state.client_fields);
        }

        let outcome = self.replace_response(ctx, state.config);
        Self::record_outcome(ctx, outcome);

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::MimeTypes;
    use ferric_core::config::layer::LayeredConfiguration;
    use ferric_core::config::{
        ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationValue,
    };
    use ferric_http::digest::{CONTENT_DIGEST, REPR_DIGEST};
    use ferric_observability::CompositeEventSink;
    use http::Request;
    use http_body_util::{BodyExt, Full};
    use rustc_hash::FxHashMap;
    use std::sync::Arc;

    fn make_value_string(s: &str) -> ServerConfigurationValue {
        ServerConfigurationValue::String(s.to_string(), None)
    }

    fn make_value_bool(b: bool) -> ServerConfigurationValue {
        ServerConfigurationValue::Boolean(b, None)
    }

    fn make_layered_config(
        directives: FxHashMap<String, Vec<ServerConfigurationDirectiveEntry>>,
    ) -> LayeredConfiguration {
        let block = Arc::new(ServerConfigurationBlock {
            directives: Arc::new(directives),
            matchers: FxHashMap::default(),
            span: None,
        });
        let mut config = LayeredConfiguration::new();
        config.add_layer(block);
        config
    }

    fn make_context(
        res: Option<HttpResponse>,
        directives: FxHashMap<String, Vec<ServerConfigurationDirectiveEntry>>,
    ) -> HttpContext {
        let req: ferric_http::HttpRequest = Request::builder()
            .uri("/test")
            .body(
                Full::new(Bytes::from(""))
                    .map_err(|e: std::convert::Infallible| match e {})
                    .boxed_unsync(),
            )
            .unwrap();

        let mut ctx = HttpContext::default();
        ctx.req = Some(req);
        ctx.res = res;
        ctx.events = CompositeEventSink::new(Vec::new());
        ctx.configuration = make_layered_config(directives);
        ctx.encrypted = false;
        ctx.local_address = Some("127.0.0.1:80".parse().unwrap());
        ctx.remote_address = Some("127.0.0.1:12345".parse().unwrap());
        ctx
    }

    fn make_response_with_body(
        body: &str,
        content_type: Option<&str>,
        content_encoding: Option<&str>,
    ) -> Response<UnsyncBoxBody<Bytes, io::Error>> {
        let mut builder = Response::builder().status(200);
        if let Some(ct) = content_type {
            builder = builder.header(CONTENT_TYPE, ct);
        }
        if let Some(ce) = content_encoding {
            builder = builder.header(CONTENT_ENCODING, ce);
        }
        let body_bytes = Bytes::from(body.to_string());
        builder
            .body(
                Full::new(body_bytes)
                    .map_err(|e: std::convert::Infallible| match e {})
                    .boxed_unsync(),
            )
            .unwrap()
    }

    #[tokio::test]
    async fn test_simple_replacement() {
        let mut directives = FxHashMap::default();
        directives.insert(
            "replace".to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![make_value_string("old"), make_value_string("new")],
                children: None,
                span: None,
            }],
        );

        let response = make_response_with_body("hello old world", Some("text/html"), None);
        let mut ctx = make_context(Some(HttpResponse::Custom(response)), directives);

        // Simulate run() storing state
        let config = ReplaceConfig::from_http_context(&ctx).unwrap();
        ctx.extensions.insert::<ReplaceStateKey>(ReplaceState {
            config,
            client_fields: HeaderMap::new(),
        });

        let stage = HttpReplaceStage::new();
        let result = stage.run_inverse(&mut ctx).await;
        assert!(result.is_ok());

        // Collect response body
        match ctx.res.take() {
            Some(HttpResponse::Custom(response)) => {
                let body = response.into_body().collect().await.unwrap().to_bytes();
                let body_str = String::from_utf8(body.to_vec()).unwrap();
                assert_eq!(body_str, "hello new world");
            }
            _ => {
                panic!("Expected Custom response");
            }
        }
    }

    #[tokio::test]
    async fn test_skips_compressed_responses() {
        let mut directives = FxHashMap::default();
        directives.insert(
            "replace".to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![make_value_string("old"), make_value_string("new")],
                children: None,
                span: None,
            }],
        );

        let response = make_response_with_body("compressed data", Some("text/html"), Some("gzip"));
        let mut ctx = make_context(Some(HttpResponse::Custom(response)), directives);

        let config = ReplaceConfig::from_http_context(&ctx).unwrap();
        ctx.extensions.insert::<ReplaceStateKey>(ReplaceState {
            config,
            client_fields: HeaderMap::new(),
        });

        let stage = HttpReplaceStage::new();
        let result = stage.run_inverse(&mut ctx).await;
        assert!(result.is_ok());

        // Response should be unchanged
        match ctx.res.take() {
            Some(HttpResponse::Custom(response)) => {
                let body = response.into_body().collect().await.unwrap().to_bytes();
                let body_str = String::from_utf8(body.to_vec()).unwrap();
                assert_eq!(body_str, "compressed data");
            }
            _ => {
                panic!("Expected Custom response");
            }
        }
    }

    #[tokio::test]
    async fn test_skips_non_matching_mime_type() {
        let mut directives = FxHashMap::default();
        directives.insert(
            "replace".to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![make_value_string("old"), make_value_string("new")],
                children: None,
                span: None,
            }],
        );

        let response = make_response_with_body("old data", Some("application/json"), None);
        let mut ctx = make_context(Some(HttpResponse::Custom(response)), directives.clone());

        let mut config = ReplaceConfig::from_config(&make_layered_config(directives)).unwrap();
        config.mime_filter = MimeFilter::Only(MimeTypes::new("text/html".to_string(), Vec::new()));
        ctx.extensions.insert::<ReplaceStateKey>(ReplaceState {
            config,
            client_fields: HeaderMap::new(),
        });

        let stage = HttpReplaceStage::new();
        let result = stage.run_inverse(&mut ctx).await;
        assert!(result.is_ok());

        match ctx.res.take() {
            Some(HttpResponse::Custom(response)) => {
                let body = response.into_body().collect().await.unwrap().to_bytes();
                let body_str = String::from_utf8(body.to_vec()).unwrap();
                assert_eq!(body_str, "old data");
            }
            _ => {
                panic!("Expected Custom response");
            }
        }
    }

    #[tokio::test]
    async fn test_removes_last_modified_by_default() {
        let mut directives = FxHashMap::default();
        directives.insert(
            "replace".to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![make_value_string("old"), make_value_string("new")],
                children: None,
                span: None,
            }],
        );
        // No replace_last_modified directive

        let mut response = make_response_with_body("old content", Some("text/html"), None);
        response.headers_mut().insert(
            LAST_MODIFIED,
            HeaderValue::from_static("Wed, 21 Oct 2024 07:28:00 GMT"),
        );
        let mut ctx = make_context(Some(HttpResponse::Custom(response)), directives);

        let config = ReplaceConfig::from_http_context(&ctx).unwrap();
        ctx.extensions.insert::<ReplaceStateKey>(ReplaceState {
            config,
            client_fields: HeaderMap::new(),
        });

        let stage = HttpReplaceStage::new();
        let result = stage.run_inverse(&mut ctx).await;
        assert!(result.is_ok());

        match ctx.res.take() {
            Some(HttpResponse::Custom(response)) => {
                assert!(!response.headers().contains_key(LAST_MODIFIED));
            }
            _ => {
                panic!("Expected Custom response");
            }
        }
    }

    #[tokio::test]
    async fn test_preserves_last_modified_when_configured() {
        let mut directives = FxHashMap::default();
        directives.insert(
            "replace".to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![make_value_string("old"), make_value_string("new")],
                children: None,
                span: None,
            }],
        );
        directives.insert(
            "replace_last_modified".to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![make_value_bool(true)],
                children: None,
                span: None,
            }],
        );

        let mut response = make_response_with_body("old content", Some("text/html"), None);
        response.headers_mut().insert(
            LAST_MODIFIED,
            HeaderValue::from_static("Wed, 21 Oct 2024 07:28:00 GMT"),
        );
        let mut ctx = make_context(Some(HttpResponse::Custom(response)), directives);

        let config = ReplaceConfig::from_http_context(&ctx).unwrap();
        ctx.extensions.insert::<ReplaceStateKey>(ReplaceState {
            config,
            client_fields: HeaderMap::new(),
        });

        let stage = HttpReplaceStage::new();
        let result = stage.run_inverse(&mut ctx).await;
        assert!(result.is_ok());

        match ctx.res.take() {
            Some(HttpResponse::Custom(response)) => {
                assert!(response.headers().contains_key(LAST_MODIFIED));
                let body = response.into_body().collect().await.unwrap().to_bytes();
                let body_str = String::from_utf8(body.to_vec()).unwrap();
                assert_eq!(body_str, "new content");
            }
            _ => {
                panic!("Expected Custom response");
            }
        }
    }

    #[tokio::test]
    async fn test_multiple_replacements() {
        let mut directives = FxHashMap::default();
        directives.insert(
            "replace".to_string(),
            vec![
                ServerConfigurationDirectiveEntry {
                    args: vec![make_value_string("foo"), make_value_string("bar")],
                    children: None,
                    span: None,
                },
                ServerConfigurationDirectiveEntry {
                    args: vec![make_value_string("baz"), make_value_string("qux")],
                    children: None,
                    span: None,
                },
            ],
        );

        let response = make_response_with_body("foo and baz", Some("text/html"), None);
        let mut ctx = make_context(Some(HttpResponse::Custom(response)), directives);

        let config = ReplaceConfig::from_http_context(&ctx).unwrap();
        ctx.extensions.insert::<ReplaceStateKey>(ReplaceState {
            config,
            client_fields: HeaderMap::new(),
        });

        let stage = HttpReplaceStage::new();
        let result = stage.run_inverse(&mut ctx).await;
        assert!(result.is_ok());

        match ctx.res.take() {
            Some(HttpResponse::Custom(response)) => {
                let body = response.into_body().collect().await.unwrap().to_bytes();
                let body_str = String::from_utf8(body.to_vec()).unwrap();
                assert_eq!(body_str, "bar and qux");
            }
            _ => {
                panic!("Expected Custom response");
            }
        }
    }

    // Requirement (docs): each rule sees the output of the rules before it, and the rules of
    // outer blocks come first.
    #[tokio::test]
    async fn each_rule_sees_the_output_of_the_ones_before() {
        let rules = |pairs: &[(&str, &str)]| {
            let entries = pairs
                .iter()
                .map(
                    |(searched, replacement)| ServerConfigurationDirectiveEntry {
                        args: vec![make_value_string(searched), make_value_string(replacement)],
                        children: None,
                        span: None,
                    },
                )
                .collect();
            Arc::new(ServerConfigurationBlock {
                directives: Arc::new(std::iter::once(("replace".to_string(), entries)).collect()),
                ..ServerConfigurationBlock::default()
            })
        };
        for (layers, expected) in [
            (
                vec![rules(&[("foo", "bar"), ("bar", "baz")])],
                "baz and baz",
            ),
            (
                vec![rules(&[("bar", "baz"), ("foo", "bar")])],
                "bar and baz",
            ),
            (
                vec![rules(&[("foo", "bar")]), rules(&[("bar", "baz")])],
                "baz and baz",
            ),
            (
                vec![rules(&[("bar", "baz")]), rules(&[("foo", "bar")])],
                "bar and baz",
            ),
        ] {
            let mut config = ferric_core::config::layer::LayeredConfiguration::new();
            for layer in layers {
                config.add_layer(layer);
            }
            let config = ReplaceConfig::from_config(&config).unwrap();
            let body = http_body_util::Full::from("foo and bar")
                .map_err(|error| match error {})
                .boxed_unsync();
            let replaced = HttpReplaceStage::apply_replacement(Response::new(body), config.rules);
            let body = replaced.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(body, expected);
        }
    }

    // Requirement: the type and subtype are case-insensitive (RFC 9110 section 8.3.1).
    #[test]
    fn media_types_match_in_any_case() {
        let only = |mime_type: &str| {
            MimeFilter::Only(crate::config::MimeTypes::new(mime_type.to_string(), vec![]))
        };
        for (content_type, filter, is_match) in [
            ("Text/HTML", "text/html", true),
            ("text/html ; charset=UTF-8", "TEXT/html", true),
            ("text/html5", "text/html", false),
        ] {
            let content_type = HeaderValue::from_static(content_type);
            assert_eq!(
                HttpReplaceStage::matches_mime_type(Some(&content_type), &only(filter)),
                is_match
            );
        }
    }

    fn replace_directives() -> FxHashMap<String, Vec<ServerConfigurationDirectiveEntry>> {
        let mut directives = FxHashMap::default();
        directives.insert(
            "replace".to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![make_value_string("old"), make_value_string("new")],
                children: None,
                span: None,
            }],
        );
        directives
    }

    fn context_with_state(res: Option<HttpResponse>) -> HttpContext {
        let mut ctx = make_context(res, replace_directives());
        let config = ReplaceConfig::from_http_context(&ctx).unwrap();
        ctx.extensions.insert::<ReplaceStateKey>(ReplaceState {
            config,
            client_fields: HeaderMap::new(),
        });
        ctx
    }

    // Requirement: each route records `ferric.replace.applied`, and only the compressed and
    // MIME-type skips record a `ferric.replace.skip_reason`.
    #[tokio::test]
    async fn span_attributes_record_each_outcome() {
        let cases: [(Option<HttpResponse>, bool, Option<&str>); 5] = [
            (
                Some(HttpResponse::Custom(make_response_with_body(
                    "old",
                    Some("text/html"),
                    None,
                ))),
                true,
                None,
            ),
            (
                Some(HttpResponse::Custom(make_response_with_body(
                    "old",
                    Some("text/html"),
                    Some("gzip"),
                ))),
                false,
                Some("compressed"),
            ),
            (
                Some(HttpResponse::Custom(make_response_with_body(
                    "old",
                    Some("application/json"),
                    None,
                ))),
                false,
                Some("mime_type"),
            ),
            (Some(HttpResponse::BuiltinError(404, None)), false, None),
            (None, false, None),
        ];
        let mut checked = 0;
        for (res, applied, skip_reason) in cases {
            let mut ctx = context_with_state(res);
            HttpReplaceStage::new().run_inverse(&mut ctx).await.unwrap();
            let attributes = ctx.get_span_attributes();
            assert_eq!(
                attributes.get("ferric.replace.applied"),
                Some(&TraceAttributeValue::Bool(applied))
            );
            assert_eq!(
                attributes.get("ferric.replace.skip_reason"),
                skip_reason.map(TraceAttributeValue::StaticStr).as_ref()
            );
            checked += 1;
        }
        assert_eq!(checked, 5);
    }

    #[tokio::test]
    async fn builtin_error_response_is_left_in_place() {
        let mut ctx = context_with_state(Some(HttpResponse::BuiltinError(404, None)));
        HttpReplaceStage::new().run_inverse(&mut ctx).await.unwrap();
        assert!(matches!(
            ctx.res,
            Some(HttpResponse::BuiltinError(404, None))
        ));
    }

    // Requirement: text that `replace` hides cannot be read through a range. The stages that
    // produce the content run after this one, so none of them sees `Range` or `If-Range` (RFC 9110
    // section 14.2: a server may ignore `Range`).
    #[tokio::test]
    async fn the_content_stages_get_no_range() {
        let mut configured = make_context(None, replace_directives());
        // Control: without a `replace` rule the request stays as it is.
        let mut unconfigured = make_context(None, FxHashMap::default());
        for ctx in [&mut configured, &mut unconfigured] {
            let headers = ctx.req.as_mut().unwrap().headers_mut();
            headers.append(RANGE, HeaderValue::from_static("bytes=0-1"));
            headers.append(RANGE, HeaderValue::from_static("bytes=5-9"));
            headers.append(IF_RANGE, HeaderValue::from_static("\"v1\""));
            headers.append("x-other", HeaderValue::from_static("1"));
            HttpReplaceStage::new().run(ctx).await.unwrap();
        }
        let headers = configured.req.as_ref().unwrap().headers();
        assert!(!headers.contains_key(RANGE));
        assert!(!headers.contains_key(IF_RANGE));
        assert!(headers.contains_key("x-other"));
        let headers = unconfigured.req.as_ref().unwrap().headers();
        assert_eq!(headers.get_all(RANGE).iter().count(), 2);
        assert!(headers.contains_key(IF_RANGE));
    }

    // Requirement: content that a backend encodes although it was asked not to is passed on, and
    // the administrator is told, at most once a minute. Content that `replace_filter_types`
    // excludes would not be replaced anyway, so it gives no warning.
    #[tokio::test]
    async fn encoded_content_that_nobody_asked_for_is_logged() {
        let stage = HttpReplaceStage::new();
        let recorder = Arc::new(WarningRecorder::default());
        for (content_type, warnings) in [("image/svg+xml", 0), ("text/html", 1), ("text/html", 1)] {
            let response = make_response_with_body("old", Some(content_type), Some("gzip"));
            let mut ctx = context_with_state(Some(HttpResponse::Custom(response)));
            ctx.events = CompositeEventSink::new(vec![recorder.clone()]);
            stage.run_inverse(&mut ctx).await.unwrap();
            let Some(HttpResponse::Custom(response)) = ctx.res else {
                panic!("no custom response");
            };
            assert_eq!(response.headers()[CONTENT_ENCODING], "gzip");
            assert_eq!(recorder.0.lock().len(), warnings, "{content_type}");
        }

        let stage = HttpReplaceStage::new();
        let start = Instant::now();
        for (seconds, may_warn) in [(0, true), (59, false), (60, true), (61, false)] {
            assert_eq!(
                stage.may_warn_about_encoded(start + Duration::from_secs(seconds)),
                may_warn,
                "{seconds}"
            );
        }
    }

    /// The messages of the warnings that a stage logs.
    #[derive(Default)]
    struct WarningRecorder(Mutex<Vec<String>>);

    impl ferric_observability::EventSink for WarningRecorder {
        fn emit(&self, event: Event) {
            if let Event::Log(LogEvent {
                level: LogLevel::Warn,
                message,
                ..
            }) = event
            {
                self.0.lock().push(message);
            }
        }
    }

    // Requirement: a 206 that a backend sends although no range was requested is not passed on. A
    // `multipart/byteranges` body and a 206 without `Content-Type` (RFC 9110 section 15.3.7) hide
    // the type that the filter needs, so they are refused as well.
    #[tokio::test]
    async fn an_unrequested_partial_response_is_refused() {
        for content_type in [
            Some("text/html"),
            Some("multipart/byteranges; boundary=x"),
            None,
        ] {
            let mut response = make_response_with_body("ol", content_type, None);
            *response.status_mut() = StatusCode::PARTIAL_CONTENT;
            let mut ctx = context_with_state(Some(HttpResponse::Custom(response)));
            HttpReplaceStage::new().run_inverse(&mut ctx).await.unwrap();
            assert!(
                matches!(ctx.res, Some(HttpResponse::BuiltinError(502, None))),
                "{content_type:?}"
            );
            assert_eq!(
                ctx.get_span_attributes().get("ferric.replace.skip_reason"),
                Some(&TraceAttributeValue::StaticStr("partial_content"))
            );
        }
    }

    // Requirement: ranges are not served here, so no response offers them (RFC 9110 section 14.3),
    // whether its body is replaced or not.
    #[tokio::test]
    async fn no_response_offers_ranges() {
        for content_type in ["text/html", "video/mp4"] {
            let mut response = make_response_with_body("old", Some(content_type), None);
            response
                .headers_mut()
                .insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
            let mut ctx = context_with_state(Some(HttpResponse::Custom(response)));
            HttpReplaceStage::new().run_inverse(&mut ctx).await.unwrap();
            let Some(HttpResponse::Custom(response)) = ctx.res else {
                panic!("no custom response for {content_type}");
            };
            assert!(
                !response.headers().contains_key(ACCEPT_RANGES),
                "{content_type}"
            );
        }
    }

    // Requirement: the stage takes `Range` out before any stage that serves ranges.
    #[test]
    fn the_stage_runs_before_the_content_stages() {
        let constraints = HttpReplaceStage::new().constraints();
        for content_stage in ["cache", "forward_proxy", "reverse_proxy"] {
            assert!(
                constraints.iter().any(|constraint| matches!(
                    constraint,
                    StageConstraint::Before(name) if name == content_stage
                )),
                "{content_stage}"
            );
        }
    }

    // Requirement: a tag that does not change with the replaced bytes is weak (RFC 9110 section
    // 8.8.3), the 304 carries the tag of the 200 (section 15.4.5), and a value that is no entity
    // tag is dropped. A response that is not changed keeps its tag.
    #[tokio::test]
    async fn replaced_content_has_a_weak_etag() {
        for (status, content_type, etag, expected) in [
            (200, Some("text/html"), "\"v1\"", Some("W/\"v1\"")),
            (200, Some("text/html"), "W/\"v1\"", Some("W/\"v1\"")),
            (200, Some("text/html"), "v1", None),
            (304, None, "\"v1\"", Some("W/\"v1\"")),
            (200, Some("application/json"), "\"v1\"", Some("\"v1\"")),
        ] {
            let mut response = make_response_with_body("old", content_type, None);
            *response.status_mut() = StatusCode::from_u16(status).unwrap();
            response
                .headers_mut()
                .insert(ETAG, HeaderValue::from_static(etag));
            let response = replaced(response).await;
            assert_eq!(
                response
                    .headers()
                    .get(ETAG)
                    .map(|tag| tag.to_str().unwrap()),
                expected,
                "{status} {content_type:?} {etag}"
            );
        }
    }

    // Requirement: a digest is over the bytes that are sent (RFC 9530 sections 2 and 3), so those
    // of the original content go, in the header section and in the trailers. A response that is
    // not changed keeps them.
    #[tokio::test]
    async fn digests_of_the_original_content_are_removed() {
        for (content_type, kept) in [("text/html", false), ("application/json", true)] {
            let digests = || {
                let mut headers = HeaderMap::new();
                headers.append(CONTENT_DIGEST, HeaderValue::from_static("sha-256=:YQ==:"));
                headers.append(REPR_DIGEST, HeaderValue::from_static("sha-256=:YQ==:"));
                headers.append("x-check", HeaderValue::from_static("1"));
                headers
            };
            let frames = [
                Ok(http_body::Frame::data(Bytes::from_static(b"old"))),
                Ok(http_body::Frame::trailers(digests())),
            ];
            let mut response = Response::new(
                http_body_util::StreamBody::new(futures_util::stream::iter(frames)).boxed_unsync(),
            );
            response.headers_mut().extend(digests());
            response
                .headers_mut()
                .insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
            let (parts, body) = replaced(response).await.into_parts();
            let trailers = body.collect().await.unwrap().trailers().cloned().unwrap();
            for headers in [&parts.headers, &trailers] {
                assert_eq!(headers.contains_key(CONTENT_DIGEST), kept, "{content_type}");
                assert_eq!(headers.contains_key(REPR_DIGEST), kept, "{content_type}");
                assert!(headers.contains_key("x-check"), "{content_type}");
            }
        }
    }

    /// `response` after the inverse stage.
    #[expect(
        clippy::future_not_send,
        reason = "stages are `async_trait(?Send)`; the test awaits this on one thread"
    )]
    async fn replaced(
        response: Response<UnsyncBoxBody<Bytes, io::Error>>,
    ) -> Response<UnsyncBoxBody<Bytes, io::Error>> {
        let mut ctx = context_with_state(Some(HttpResponse::Custom(response)));
        HttpReplaceStage::new().run_inverse(&mut ctx).await.unwrap();
        match ctx.res {
            Some(HttpResponse::Custom(response)) => response,
            _ => panic!("no custom response"),
        }
    }
}
