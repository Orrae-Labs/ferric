//! JSON error response pipeline stage.
//!
//! Generates RFC 9457 Problem Details or simple JSON error bodies
//! for HTTP 4xx/5xx error responses.

use bytes::Bytes;
use ferric_core::pipeline::{PipelineError, Stage, StageOutcome};
use ferric_core::registry::StageConstraint;
use ferric_http::HttpErrorContext;
use ferric_http::span::HttpContextSpanExt;
use ferric_http::status::status_description;
use ferric_observability::TraceAttributeValue;
use http::{HeaderValue, Response, header};
use http_body_util::{BodyExt, Full};

use crate::config::{JsonErrorConfig, JsonErrorFormat};

/// Pipeline stage that generates JSON error responses.
pub struct JsonErrorStage;

impl Default for JsonErrorStage {
    #[inline]
    fn default() -> Self {
        Self
    }
}

#[async_trait::async_trait(?Send)]
impl Stage<HttpErrorContext> for JsonErrorStage {
    #[inline]
    fn name(&self) -> &'static str {
        "json_error"
    }

    #[inline]
    fn constraints(&self) -> Vec<StageConstraint> {
        vec![StageConstraint::Before("error_page".to_string())]
    }

    #[inline]
    fn is_applicable(
        &self,
        config: Option<&ferric_core::config::ServerConfigurationBlock>,
    ) -> bool {
        let Some(c) = config else { return false };
        c.has_directive("json_errors")
    }

    async fn run(&self, ctx: &mut HttpErrorContext) -> Result<StageOutcome, PipelineError> {
        if ctx.res.is_some() {
            return Ok(StageOutcome::Continue);
        }

        let Some(config) = JsonErrorConfig::from_config(&ctx.configuration) else {
            return Ok(StageOutcome::Continue);
        };

        let status = ctx.error_code;
        let description = status_description(status);
        let trace_id = if config.trace_id {
            ctx.trace_context.as_ref().map(|tc| tc.trace_id.to_string())
        } else {
            None
        };

        let body = match config.format {
            JsonErrorFormat::Problem => {
                build_problem_json(status, description, &config, trace_id.as_deref())
            }
            JsonErrorFormat::Simple => build_simple_json(status, description, trace_id.as_deref()),
        };

        let content_type = match config.format {
            JsonErrorFormat::Problem => "application/problem+json",
            JsonErrorFormat::Simple => "application/json",
        };

        let bytes = Bytes::from(body);
        let mut builder = Response::builder()
            .status(status)
            .header(header::CONTENT_TYPE, HeaderValue::from_static(content_type))
            .header(header::CONTENT_LENGTH, bytes.len());

        if let Some(ref headers) = ctx.headers {
            for (name, value) in headers {
                builder = builder.header(name.clone(), value.clone());
            }
        }

        let response = builder
            .body(Full::new(bytes).map_err(|e| match e {}).boxed_unsync())
            .map_err(|e| PipelineError::custom(e.to_string()))?;

        ctx.res = Some(response);
        ctx.get_span_attributes().extend([
            (
                "ferric.json_error.format",
                TraceAttributeValue::String(config.format.as_str().to_string()),
            ),
            (
                "ferric.json_error.status_code",
                TraceAttributeValue::I64(i64::from(status)),
            ),
        ]);
        Ok(StageOutcome::Stop)
    }
}

/// The canonical reason phrase for `status`, or `Unknown` when it has none.
fn status_title(status: u16) -> &'static str {
    http::StatusCode::from_u16(status)
        .ok()
        .and_then(|s| s.canonical_reason())
        .unwrap_or("Unknown")
}

#[inline]
fn build_problem_json(
    status: u16,
    description: &str,
    config: &JsonErrorConfig,
    trace_id: Option<&str>,
) -> String {
    #[expect(
        clippy::literal_string_with_formatting_args,
        reason = "`{status}` is the placeholder users write in `type_uri`, not a format argument"
    )]
    let type_uri = config.type_uri.replace("{status}", &status.to_string());

    let mut parts = serde_json::Map::default();
    parts.insert("type".into(), type_uri.into());
    parts.insert("title".into(), status_title(status).into());
    parts.insert("status".into(), status.into());
    parts.insert("detail".into(), description.into());

    if let Some(tid) = trace_id {
        parts.insert("trace_id".into(), tid.into());
    }

    serde_json::Value::Object(parts).to_string()
}

#[inline]
fn build_simple_json(status: u16, description: &str, trace_id: Option<&str>) -> String {
    let mut parts = serde_json::Map::default();
    parts.insert("error".into(), status_title(status).into());
    parts.insert("status".into(), status.into());
    parts.insert("detail".into(), description.into());

    if let Some(tid) = trace_id {
        parts.insert("trace_id".into(), tid.into());
    }

    serde_json::Value::Object(parts).to_string()
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use ferric_core::config::{
        ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationValue,
    };
    use rustc_hash::FxHashMap;

    use super::*;
    use ferric_core::config::layer::LayeredConfiguration;

    fn block(
        directives: Vec<(&str, ServerConfigurationDirectiveEntry)>,
    ) -> ServerConfigurationBlock {
        let mut map: FxHashMap<String, Vec<ServerConfigurationDirectiveEntry>> =
            FxHashMap::default();
        for (name, entry) in directives {
            map.entry(name.to_string()).or_default().push(entry);
        }
        ServerConfigurationBlock {
            directives: Arc::new(map),
            matchers: FxHashMap::default(),
            span: None,
        }
    }

    fn entry(
        args: Vec<ServerConfigurationValue>,
        children: Option<ServerConfigurationBlock>,
    ) -> ServerConfigurationDirectiveEntry {
        ServerConfigurationDirectiveEntry {
            args,
            children,
            span: None,
        }
    }

    fn string(value: &str) -> ServerConfigurationValue {
        ServerConfigurationValue::String(value.to_string(), None)
    }

    const fn boolean(value: bool) -> ServerConfigurationValue {
        ServerConfigurationValue::Boolean(value, None)
    }

    /// A configuration with one layer holding one `json_errors` entry.
    fn json_errors(
        args: Vec<ServerConfigurationValue>,
        options: Vec<(&str, ServerConfigurationValue)>,
    ) -> LayeredConfiguration {
        let children = (!options.is_empty()).then(|| {
            block(
                options
                    .into_iter()
                    .map(|(name, value)| (name, entry(vec![value], None)))
                    .collect(),
            )
        });
        let mut config = LayeredConfiguration::new();
        config.add_layer(Arc::new(block(vec![(
            "json_errors",
            entry(args, children),
        )])));
        config
    }

    #[test]
    fn absent_directive_is_disabled() {
        let mut config = LayeredConfiguration::new();
        config.add_layer(Arc::new(block(vec![])));
        assert!(JsonErrorConfig::from_config(&config).is_none());
    }

    #[test]
    fn false_flag_is_disabled() {
        let config = json_errors(vec![boolean(false)], vec![]);
        assert!(JsonErrorConfig::from_config(&config).is_none());
    }

    // Requirement: a more specific scope overrides a less specific one, and
    // options that it does not set keep their value.
    #[test]
    fn most_specific_scope_wins() {
        let layered = |scopes: Vec<LayeredConfiguration>| {
            let mut config = LayeredConfiguration::new();
            for layer in scopes.iter().flat_map(|scope| scope.layers.iter()) {
                config.add_layer(Arc::clone(layer));
            }
            JsonErrorConfig::from_config(&config)
        };
        let outer = || {
            json_errors(
                vec![],
                vec![
                    ("format", string("simple")),
                    ("type_uri", string("https://example.com/outer")),
                ],
            )
        };
        assert!(layered(vec![outer(), json_errors(vec![boolean(false)], vec![])]).is_none());
        let inner = json_errors(vec![], vec![("format", string("problem"))]);
        let config = layered(vec![outer(), inner]).unwrap();
        assert_eq!(config.format, JsonErrorFormat::Problem);
        assert_eq!(config.type_uri, "https://example.com/outer");
    }

    #[test]
    fn bare_directive_uses_documented_defaults() {
        // Requirement (json-error.md): format "problem", type_uri
        // "about:blank" and trace_id true by default.
        for args in [vec![], vec![boolean(true)]] {
            let config = JsonErrorConfig::from_config(&json_errors(args, vec![])).unwrap();
            assert_eq!(config.format, JsonErrorFormat::Problem);
            assert_eq!(config.type_uri, "about:blank");
            assert!(config.trace_id);
        }
    }

    #[test]
    fn block_options_are_read() {
        let config = JsonErrorConfig::from_config(&json_errors(
            vec![],
            vec![
                ("format", string("simple")),
                (
                    "type_uri",
                    string("https://api.example.com/errors/{status}"),
                ),
                ("trace_id", boolean(false)),
            ],
        ))
        .unwrap();
        assert_eq!(config.format, JsonErrorFormat::Simple);
        assert_eq!(config.type_uri, "https://api.example.com/errors/{status}");
        assert!(!config.trace_id);
    }

    #[test]
    fn problem_format_option_is_read() {
        let config =
            JsonErrorConfig::from_config(&json_errors(vec![], vec![("format", string("problem"))]))
                .unwrap();
        assert_eq!(config.format, JsonErrorFormat::Problem);
    }

    const TRACE_ID: &str = "4bf92f3577b34da6a3ce929d0e0e4736";

    fn error_context(status: u16, configuration: LayeredConfiguration) -> HttpErrorContext {
        let mut ctx = HttpErrorContext::default();
        ctx.error_code = status;
        ctx.configuration = configuration;
        ctx.trace_context = Some(ferric_http::trace_context::TraceContext {
            trace_id: TRACE_ID.parse().unwrap(),
            span_id: "00f067aa0ba902b7".parse().unwrap(),
            sampled: true,
            baggage: None,
            tracestate: None,
        });
        ctx
    }

    /// Runs the stage and evaluates to its result, the content type and the
    /// parsed JSON body of the response it built. A macro, because the
    /// stage future is not `Send` and an async helper would trip
    /// `clippy::future_not_send`.
    macro_rules! run_stage {
        ($ctx:expr) => {{
            let ctx: &mut HttpErrorContext = $ctx;
            let proceed = JsonErrorStage.run(ctx).await.unwrap();
            let response = ctx.res.take().unwrap();
            assert_eq!(response.status().as_u16(), ctx.error_code);
            let content_type = response.headers()[header::CONTENT_TYPE]
                .to_str()
                .unwrap()
                .to_string();
            let content_length: usize = response.headers()[header::CONTENT_LENGTH]
                .to_str()
                .unwrap()
                .parse()
                .unwrap();
            let body = response.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(content_length, body.len());
            let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
            (proceed, content_type, body)
        }};
    }

    #[tokio::test]
    async fn problem_body_matches_documented_example() {
        // Requirement (json-error.md, "Problem Details format").
        let mut ctx = error_context(
            404,
            json_errors(
                vec![],
                vec![(
                    "type_uri",
                    string("https://api.example.com/errors/{status}"),
                )],
            ),
        );
        let (proceed, content_type, body) = run_stage!(&mut ctx);
        assert_eq!(proceed, StageOutcome::Stop);
        assert_eq!(content_type, "application/problem+json");
        assert_eq!(
            body,
            serde_json::json!({
                "type": "https://api.example.com/errors/404",
                "title": "Not Found",
                "status": 404,
                "detail": "The requested resource wasn't found.",
                "trace_id": TRACE_ID,
            })
        );
    }

    #[tokio::test]
    async fn problem_body_defaults_type_to_about_blank() {
        // Requirement (json-error.md): with the default `type_uri`, the
        // `type` field is `about:blank`.
        let mut ctx = error_context(500, json_errors(vec![], vec![]));
        let (_, content_type, body) = run_stage!(&mut ctx);
        assert_eq!(content_type, "application/problem+json");
        assert_eq!(
            body,
            serde_json::json!({
                "type": "about:blank",
                "title": "Internal Server Error",
                "status": 500,
                "detail": "The server encountered an unexpected error.",
                "trace_id": TRACE_ID,
            })
        );
    }

    #[tokio::test]
    async fn simple_body_matches_documented_example() {
        // Requirement (json-error.md, "Simple format").
        let mut ctx = error_context(404, json_errors(vec![], vec![("format", string("simple"))]));
        let (proceed, content_type, body) = run_stage!(&mut ctx);
        assert_eq!(proceed, StageOutcome::Stop);
        assert_eq!(content_type, "application/json");
        assert_eq!(
            body,
            serde_json::json!({
                "error": "Not Found",
                "status": 404,
                "detail": "The requested resource wasn't found.",
                "trace_id": TRACE_ID,
            })
        );
    }

    // Requirement (json-error.md, "Trace spans").
    #[tokio::test]
    async fn the_span_has_the_format_and_the_status() {
        for format in ["problem", "simple"] {
            let mut ctx = error_context(404, json_errors(vec![], vec![("format", string(format))]));
            run_stage!(&mut ctx);
            let mut attributes = ctx.remove_span_attributes();
            attributes.sort_by_key(|(name, _)| *name);
            assert_eq!(
                attributes,
                [
                    (
                        "ferric.json_error.format",
                        TraceAttributeValue::String(format.to_string())
                    ),
                    (
                        "ferric.json_error.status_code",
                        TraceAttributeValue::I64(404)
                    ),
                ]
            );
        }
    }

    #[tokio::test]
    async fn trace_id_option_false_omits_trace_id() {
        for format in ["problem", "simple"] {
            let mut ctx = error_context(
                404,
                json_errors(
                    vec![],
                    vec![("format", string(format)), ("trace_id", boolean(false))],
                ),
            );
            let (_, _, body) = run_stage!(&mut ctx);
            assert!(body.get("trace_id").is_none(), "{format}");
        }
    }

    #[tokio::test]
    async fn missing_trace_context_omits_trace_id() {
        for format in ["problem", "simple"] {
            let mut ctx = error_context(404, json_errors(vec![], vec![("format", string(format))]));
            ctx.trace_context = None;
            let (_, _, body) = run_stage!(&mut ctx);
            assert!(body.get("trace_id").is_none(), "{format}");
        }
    }

    #[tokio::test]
    async fn disabled_directive_leaves_response_unset() {
        let mut ctx = error_context(404, json_errors(vec![boolean(false)], vec![]));
        assert_eq!(
            JsonErrorStage.run(&mut ctx).await.unwrap(),
            StageOutcome::Continue
        );
        assert!(ctx.res.is_none());
    }
}
