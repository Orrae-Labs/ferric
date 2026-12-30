use async_trait::async_trait;
use ferric_core::pipeline::{PipelineError, Stage, StageOutcome};
use ferric_core::registry::StageConstraint;
use ferric_http::span::HttpContextSpanExt;
use ferric_http::trace_context::current_event_trace_context;
use ferric_http::{HttpContext, HttpResponse};
use ferric_observability::TraceAttributeValue;
use http::{HeaderMap, HeaderValue};

use crate::config::TraceIdConfig;

/// Pipeline stage for trace ID headers.
#[derive(Default)]
pub struct HttpTraceIdStage;

impl HttpTraceIdStage {
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

#[async_trait(?Send)]
impl Stage<HttpContext> for HttpTraceIdStage {
    fn name(&self) -> &'static str {
        "trace_id"
    }

    fn constraints(&self) -> Vec<StageConstraint> {
        vec![
            StageConstraint::After("rewrite".to_string()),
            StageConstraint::Before("rate_limit".to_string()),
            StageConstraint::Before("basicauth".to_string()),
            StageConstraint::Before("cache".to_string()),
            StageConstraint::Before("reverse_proxy".to_string()),
            StageConstraint::Before("forward_proxy".to_string()),
        ]
    }

    fn is_applicable(
        &self,
        config: Option<&ferric_core::config::ServerConfigurationBlock>,
    ) -> bool {
        let Some(c) = config else { return false };
        c.has_directive("trace_id_header")
    }

    async fn run(&self, ctx: &mut HttpContext) -> Result<StageOutcome, PipelineError> {
        let Some(trace_id_config) = TraceIdConfig::from_layered_config(&ctx.configuration) else {
            return Ok(StageOutcome::Continue);
        };

        if trace_id_config.reflect_request
            && ctx.req.as_ref().is_none_or(|req| {
                req.headers()
                    .get("x-ferric-trace-reflect")
                    .and_then(|h| str::from_utf8(h.as_bytes()).ok())
                    != Some("1")
            })
        {
            return Ok(StageOutcome::Continue);
        }

        ctx.extensions.insert::<TraceIdConfig>(trace_id_config);

        Ok(StageOutcome::Continue)
    }

    async fn run_inverse(&self, ctx: &mut HttpContext) -> Result<(), PipelineError> {
        let Some(config) = ctx.extensions.remove::<TraceIdConfig>() else {
            return Ok(());
        };

        let Some(trace_id) = current_event_trace_context(ctx)
            .and_then(|tctx| HeaderValue::from_bytes(tctx.trace_id.as_bytes()).ok())
        else {
            return Ok(());
        };

        if ctx.res.is_none() {
            // In Ferric's pipeline execution, no response = 404 Not Found built-in error
            ctx.res = Some(HttpResponse::BuiltinError(404, None));
        }

        match &mut ctx.res {
            Some(HttpResponse::Custom(resp)) => {
                resp.headers_mut().insert(config.header_name, trace_id);
            }
            Some(HttpResponse::BuiltinError(_, headers)) => {
                headers
                    .get_or_insert(HeaderMap::default())
                    .insert(config.header_name, trace_id);
            }
            // Nothing is sent.
            Some(HttpResponse::Abort) | None => return Ok(()),
        }

        ctx.get_span_attributes()
            .insert("ferric.traceid.injected", TraceAttributeValue::Bool(true));

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferric_http::trace_context::{TraceContextKey, generate_traceparent};
    use ferric_observability::sampler::TraceSamplingMode;

    // Requirement (docs): the span says that the header was injected only if it was.
    #[tokio::test]
    async fn an_aborted_response_has_no_header() {
        for (response, is_injected) in [
            (HttpResponse::BuiltinError(404, None), true),
            (HttpResponse::Abort, false),
        ] {
            let mut ctx = HttpContext::default();
            let trace_context = generate_traceparent(&TraceSamplingMode::AlwaysOn);
            ctx.extensions.insert::<TraceContextKey>(trace_context);
            ctx.extensions
                .insert::<TraceIdConfig>(TraceIdConfig::default());
            ctx.res = Some(response);
            HttpTraceIdStage::new().run_inverse(&mut ctx).await.unwrap();
            let attributes = ctx.get_span_attributes();
            assert_eq!(
                attributes.contains_key("ferric.traceid.injected"),
                is_injected
            );
        }
    }
}
