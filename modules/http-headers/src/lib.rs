//! HTTP headers and CORS module for Ferric.
//!
//! Provides pipeline stages for:
//! - Response header manipulation (add/replace/remove with interpolation)
//! - CORS preflight handling (OPTIONS) and response header injection

#![forbid(unsafe_code)]

mod config;
mod cors;
mod validator;

use std::sync::Arc;

use ferric_core::config::validator::ConfigurationValidator;
use ferric_core::loader::ModuleLoader;
use ferric_core::pipeline::{PipelineError, StageOutcome};
use ferric_core::registry::RegistryBuilder;
use ferric_http::span::HttpContextSpanExt;
use ferric_http::{HttpContext, HttpResponse};
use ferric_observability::{
    Event, LogAttributeValue, LogEvent, LogLevel, Measurement, MetricAttributeValue, MetricEvent,
    TraceAttributeValue, UnsignedOrFloat,
};
use http_body_util::{BodyExt, Empty};

pub use validator::HttpHeadersConfigurationValidator;

/// Stage for applying response headers and handling CORS preflight requests.
#[derive(Default)]
pub struct HeadersStage {
    _private: (),
}

impl HeadersStage {
    #[must_use]
    pub const fn new() -> Self {
        Self { _private: () }
    }
}

#[async_trait::async_trait(?Send)]
impl ferric_core::pipeline::Stage<HttpContext> for HeadersStage {
    fn name(&self) -> &'static str {
        "headers"
    }

    fn constraints(&self) -> Vec<ferric_core::registry::StageConstraint> {
        vec![ferric_core::registry::StageConstraint::Before(
            "reverse_proxy".to_string(),
        )]
    }

    fn is_applicable(
        &self,
        config: Option<&ferric_core::config::ServerConfigurationBlock>,
    ) -> bool {
        let Some(c) = config else { return false };
        c.has_directive("header") || c.has_directive("cors")
    }

    #[inline]
    async fn run(&self, ctx: &mut HttpContext) -> Result<StageOutcome, PipelineError> {
        let config = match config::parse_headers_config(ctx) {
            Ok(Some(cfg)) => cfg,
            Ok(None) => return Ok(StageOutcome::Continue),
            Err(e) => {
                ctx.events.emit(Event::Log(LogEvent {
                    level: LogLevel::Error,
                    message: format!("Failed to apply response headers: {e}"),
                    summary: "Failed to apply response headers".into(),
                    target: "ferric-http-headers",
                    attributes: vec![("error.message", LogAttributeValue::String(e.to_string()))],
                    trace_context: ferric_http::trace_context::current_event_trace_context(ctx),
                }));
                return Ok(StageOutcome::Continue);
            }
        };

        let origin = ctx
            .req
            .as_ref()
            .and_then(|request| request.headers().get(http::header::ORIGIN))
            .cloned();
        // The application can have its own answer for an origin that the policy does not allow.
        let is_preflight =
            ctx.req
                .as_ref()
                .zip(config.cors.as_ref())
                .is_some_and(|(request, cors)| {
                    cors::is_preflight(request.method(), request.headers())
                        && cors::allows(cors, origin.as_ref())
                });
        ctx.extensions
            .insert::<HeadersContext>(HeadersContext { config, origin });
        if !is_preflight {
            return Ok(StageOutcome::Continue);
        }

        // `run_inverse` adds the headers.
        let mut response =
            http::Response::new(Empty::new().map_err(|error| match error {}).boxed_unsync());
        *response.status_mut() = http::StatusCode::NO_CONTENT;
        ctx.res = Some(HttpResponse::Custom(response));
        ctx.events.emit(Event::Metric(MetricEvent {
            name: "ferric.http.server.cors_preflights",
            attributes: vec![(
                "http.response.status_code",
                MetricAttributeValue::I64(i64::from(http::StatusCode::NO_CONTENT.as_u16())),
            )],
            measurement: Measurement::Counter(UnsignedOrFloat::U64(1)),
            unit: Some("{request}"),
            description: Some(
                "Number of CORS preflight requests handled before the rest of the HTTP pipeline.",
            ),
            trace_context: ferric_http::trace_context::current_event_trace_context(ctx),
        }));
        Ok(StageOutcome::Stop)
    }

    #[inline]
    async fn run_inverse(&self, ctx: &mut HttpContext) -> Result<(), PipelineError> {
        let Some(header_ctx) = ctx.extensions.get::<HeadersContext>() else {
            return Ok(());
        };

        let headers = match ctx
            .res
            .get_or_insert_with(|| HttpResponse::BuiltinError(404, None))
        {
            HttpResponse::Custom(response) => Some(response.headers_mut()),
            HttpResponse::BuiltinError(_, headers) => {
                Some(headers.get_or_insert_with(http::HeaderMap::new))
            }
            HttpResponse::Abort => None,
        };
        if let Some(headers) = headers {
            if apply_header_actions(headers, &header_ctx.config.header_actions) {
                ctx.hide_server = true;
            }
            if let Some(cors) = header_ctx.config.cors.as_ref() {
                cors::apply_cors_headers(headers, cors, header_ctx.origin.as_ref());
            }
        }

        let set_count = header_ctx
            .config
            .header_actions
            .iter()
            .filter(|a| {
                matches!(
                    a,
                    config::HeaderAction::Append(_, _) | config::HeaderAction::Replace(_, _)
                )
            })
            .count();
        let unset_count = header_ctx
            .config
            .header_actions
            .iter()
            .filter(|a| matches!(a, config::HeaderAction::Remove(_)))
            .count();
        ctx.get_span_attributes().insert(
            "ferric.headers.set",
            TraceAttributeValue::I64(i64::try_from(set_count).unwrap_or(i64::MAX)),
        );
        ctx.get_span_attributes().insert(
            "ferric.headers.unset",
            TraceAttributeValue::I64(i64::try_from(unset_count).unwrap_or(i64::MAX)),
        );

        Ok(())
    }
}

/// Applies `actions` to `headers`. A value that is not a valid header value is skipped.
///
/// Returns `true` when an action removes the `Server` header. The HTTP server adds that header
/// itself, so the caller must set `hide_server` instead.
fn apply_header_actions(headers: &mut http::HeaderMap, actions: &[config::HeaderAction]) -> bool {
    let mut hide_server = false;
    for action in actions {
        match action {
            config::HeaderAction::Remove(name) => {
                if name == http::header::SERVER {
                    hide_server = true;
                }
                headers.remove(name);
            }
            config::HeaderAction::Replace(name, value) => {
                if let Ok(header_value) = http::HeaderValue::from_str(value) {
                    headers.insert(name.clone(), header_value);
                }
            }
            config::HeaderAction::Append(name, value) => {
                if let Ok(header_value) = http::HeaderValue::from_str(value) {
                    headers.append(name.clone(), header_value);
                }
            }
        }
    }
    hide_server
}

#[derive(Default)]
pub struct HttpHeadersModuleLoader;

impl ModuleLoader for HttpHeadersModuleLoader {
    fn register_directives(&mut self, registry: &mut ferric_core::directives::DirectiveRegistry) {
        use ferric_core::directives::{Directive, DirectiveSubblock};
        registry
            .register(
                Directive {
                    name: "header",
                    usage: "header <name> <value> | header +<name> <value> | header -<name>",
                    description: "This directive sets, appends to, or removes HTTP response headers with support for variable interpolation.",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::default(),
            )
            .register(
                Directive {
                    name: "cors",
                    usage: "cors [bool] { ... }",
                    description: "This directive configures CORS with origins, methods, headers, credentials, max_age, and expose_headers settings.",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: Some(DirectiveSubblock::custom("http_cors")),
                },
                DirectiveSubblock::default(),
            )
            .register(
                Directive {
                    name: "origins",
                    usage: "origins <origin>...",
                    description: "This directive sets allowed CORS origins.",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("http_cors"),
            )
            .register(
                Directive {
                    name: "methods",
                    usage: "methods <method>...",
                    description: "This directive sets allowed CORS HTTP methods.",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("http_cors"),
            )
            .register(
                Directive {
                    name: "headers",
                    usage: "headers <header>...",
                    description: "This directive sets allowed CORS request headers.",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("http_cors"),
            )
            .register(
                Directive {
                    name: "credentials",
                    usage: "credentials [bool]",
                    description: "This directive enables CORS credentials (Access-Control-Allow-Credentials).",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("http_cors"),
            )
            .register(
                Directive {
                    name: "max_age",
                    usage: "max_age <duration>",
                    description: "This directive sets the CORS preflight cache duration.",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("http_cors"),
            )
            .register(
                Directive {
                    name: "expose_headers",
                    usage: "expose_headers <header>...",
                    description: "This directive sets CORS exposed response headers (Access-Control-Expose-Headers).",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("http_cors"),
            );
    }

    fn register_global_configuration_validators(
        &mut self,
        registry: &mut Vec<Box<dyn ConfigurationValidator>>,
    ) {
        registry.push(Box::new(HttpHeadersConfigurationValidator));
    }

    fn register_per_protocol_configuration_validators(
        &mut self,
        registry: &mut std::collections::HashMap<
            &'static str,
            Vec<Box<dyn ferric_core::config::validator::ConfigurationValidator>>,
        >,
    ) {
        registry
            .entry("http")
            .or_default()
            .push(Box::new(HttpHeadersConfigurationValidator));
    }

    fn register_stages(&mut self, registry: RegistryBuilder) -> RegistryBuilder {
        registry.with_stage::<HttpContext, _>(|| Arc::new(HeadersStage::new()))
    }
}

struct HeadersContext {
    pub config: crate::config::HeadersConfig,
    /// The `Origin` of the request.
    pub origin: Option<http::HeaderValue>,
}

impl typemap_rev::TypeMapKey for HeadersContext {
    type Value = Self;
}

#[cfg(test)]
mod tests {
    use super::*;
    use config::HeaderAction;
    use ferric_core::config::{
        ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationValue,
    };
    use ferric_core::pipeline::Stage as _;
    use http::header::{HeaderName, SERVER};

    #[test]
    fn header_actions_replace_append_and_remove() {
        let x_test = HeaderName::from_static("x-test");
        let mut headers = http::HeaderMap::new();
        headers.insert(x_test.clone(), http::HeaderValue::from_static("old"));
        headers.insert(SERVER, http::HeaderValue::from_static("ferric"));
        let actions = [
            HeaderAction::Replace(x_test.clone(), "a".to_string()),
            HeaderAction::Append(x_test.clone(), "b".to_string()),
            HeaderAction::Remove(SERVER),
        ];

        let hide_server = apply_header_actions(&mut headers, &actions);

        assert!(hide_server);
        let values: Vec<_> = headers.get_all(&x_test).iter().collect();
        assert_eq!(values, ["a", "b"]);
        assert!(!headers.contains_key(SERVER));
    }

    fn entry(
        args: &[&str],
        children: Option<ServerConfigurationBlock>,
    ) -> ServerConfigurationDirectiveEntry {
        ServerConfigurationDirectiveEntry {
            args: args
                .iter()
                .map(|arg| ServerConfigurationValue::String((*arg).to_string(), None))
                .collect(),
            children,
            span: None,
        }
    }

    fn block(entries: Vec<(&str, ServerConfigurationDirectiveEntry)>) -> ServerConfigurationBlock {
        ServerConfigurationBlock {
            directives: Arc::new(
                entries
                    .into_iter()
                    .map(|(name, entry)| (name.to_string(), vec![entry]))
                    .collect(),
            ),
            ..ServerConfigurationBlock::default()
        }
    }

    // Requirement: `cors` answers the preflight requests of the origins that it allows, and
    // the `header` directives apply to this response as to any other. For other origins the
    // request goes on, as the application can have an answer of its own.
    #[tokio::test]
    async fn preflight_of_an_allowed_origin_is_answered() {
        for (allowed, origin, is_answered) in [
            ("https://a.example", "https://a.example", true),
            ("*", "https://b.example", true),
            ("https://a.example", "https://b.example", false),
        ] {
            let mut ctx = HttpContext::default();
            ctx.configuration.add_layer(Arc::new(block(vec![
                (
                    "header",
                    entry(&["Strict-Transport-Security", "max-age=1"], None),
                ),
                (
                    "cors",
                    entry(&[], Some(block(vec![("origins", entry(&[allowed], None))]))),
                ),
            ])));
            ctx.req = Some(
                http::Request::options("/")
                    .header("origin", origin)
                    .header("access-control-request-method", "PUT")
                    .body(Empty::new().map_err(|error| match error {}).boxed_unsync())
                    .unwrap(),
            );

            let stage = HeadersStage::new();
            let outcome = stage.run(&mut ctx).await.unwrap();
            let expected = if is_answered {
                StageOutcome::Stop
            } else {
                StageOutcome::Continue
            };
            assert_eq!(outcome, expected, "{allowed} {origin}");
            assert_eq!(ctx.res.is_some(), is_answered);
            stage.run_inverse(&mut ctx).await.unwrap();

            let (status, headers) = match ctx.res.unwrap() {
                HttpResponse::Custom(response) => {
                    (response.status().as_u16(), response.headers().clone())
                }
                HttpResponse::BuiltinError(status, headers) => (status, headers.unwrap()),
                HttpResponse::Abort => panic!("aborted"),
            };
            assert_eq!(status, if is_answered { 204 } else { 404 });
            assert_eq!(
                headers.get("strict-transport-security").unwrap(),
                "max-age=1"
            );
            assert_eq!(
                headers.contains_key("access-control-allow-origin"),
                is_answered
            );
        }
    }
}
