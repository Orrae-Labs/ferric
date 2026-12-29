use std::borrow::Cow;
use std::sync::Arc;
use std::time::Duration;

use ferric_core::pipeline::Pipeline;
use ferric_http::span::HttpContextSpanExt;
use ferric_http::{HttpContext, HttpFileContext, HttpResponse, trace_context};
use ferric_observability::{
    CompositeEventSink, Event, LogAttributeValue, Parent, TraceAttributeValue, TraceEvent,
};

use super::observability::PerStageSpanHooks;

use super::file_pipeline::{
    FilePipelineExecutionError, ResolutionError, execute_http_file_pipeline,
    strip_matched_path_prefix,
};
use super::request_utils::emit_error_with_trace;
use super::upload::Upload;

/// One run of the main pipeline over a request context.
pub(super) struct PipelineRun<'a> {
    pub pipeline: &'a Pipeline<HttpContext>,
    pub file_pipeline: &'a Pipeline<HttpFileContext>,
    pub events: &'a CompositeEventSink,
    /// Prefix for log messages, such as `"Error "` for the error-scoped rerun.
    pub log_prefix: &'a str,
    /// The matched location path segments, stripped from the request path.
    pub path_segments: &'a [String],
    pub request_span_key: Option<&'a str>,
    pub timeout_duration: Option<Duration>,
    pub upload: Option<&'a Upload>,
    pub control_plane_metadata: Option<Arc<std::collections::BTreeMap<String, String>>>,
}

/// Removes the matched location prefix from the request path. Returns `false`
/// and sets a 400 response if the remaining path is not a valid URI.
fn strip_location_prefix(ctx: &mut HttpContext, path_segments: &[String]) -> bool {
    if path_segments.is_empty() {
        return true;
    }
    let Some(req) = ctx.req.take() else {
        return true;
    };
    let (mut parts, body) = req.into_parts();
    let mut uri_parts = parts.uri.into_parts();
    if let Some(path_and_query) = uri_parts.path_and_query {
        uri_parts.path_and_query = strip_matched_path_prefix(&path_and_query, path_segments.len());
        if uri_parts.path_and_query.is_none() {
            ctx.res = Some(HttpResponse::BuiltinError(400, None));
            return false;
        }
    }
    let Ok(new_uri) = http::Uri::from_parts(uri_parts) else {
        ctx.res = Some(HttpResponse::BuiltinError(400, None));
        return false;
    };
    parts.uri = new_uri;
    ctx.req = Some(http::Request::from_parts(parts, body));
    true
}

/// Sets the response for a failed file pipeline run, logging the errors that
/// are not the client's fault.
fn apply_file_pipeline_error(
    ctx: &mut HttpContext,
    error: FilePipelineExecutionError,
    run: &PipelineRun<'_>,
    log_trace_context: Option<ferric_observability::EventTraceContext>,
) {
    let status = match error {
        FilePipelineExecutionError::Resolution(ResolutionError::Forbidden { .. }) => 403,
        FilePipelineExecutionError::Resolution(ResolutionError::BadRequest { .. }) => 400,
        FilePipelineExecutionError::Timeout => timeout_status(ctx, run.upload),
        FilePipelineExecutionError::Resolution(ResolutionError::Io(error)) => {
            log_file_resolution_error(run, &error, log_trace_context);
            500
        }
        FilePipelineExecutionError::Config(error) => {
            log_file_resolution_error(run, &error, log_trace_context);
            500
        }
        FilePipelineExecutionError::Pipeline(error) => {
            log_pipeline_error(run, &error, log_trace_context);
            500
        }
    };
    ctx.res = Some(HttpResponse::BuiltinError(status, None));
}

fn log_file_resolution_error(
    run: &PipelineRun<'_>,
    error: &impl std::fmt::Display,
    log_trace_context: Option<ferric_observability::EventTraceContext>,
) {
    emit_error_with_trace(
        run.events,
        format!("{}HTTP file resolution error: {error}", run.log_prefix),
        log_trace_context,
        vec![
            (
                "error.type",
                LogAttributeValue::String("file_resolution_error".into()),
            ),
            (
                "error.message",
                LogAttributeValue::String(error.to_string()),
            ),
        ],
    );
}

/// Runs the main pipeline, then the file pipeline if no stage produced a
/// response, then the inverse stages. Errors and timeouts become built-in
/// error responses in `ctx.res`.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
pub(super) async fn execute_pipeline_stages(ctx: &mut HttpContext, run: PipelineRun<'_>) {
    let PipelineRun {
        pipeline,
        file_pipeline,
        events,
        log_prefix,
        path_segments,
        request_span_key,
        timeout_duration,
        upload: _,
        ref control_plane_metadata,
    } = run;
    let has_traces = events.has_trace_sinks();
    let pipeline_span_key =
        request_span_key.map(|_| super::observability::next_span_key("pipeline"));
    let log_trace_context = ctx
        .get::<trace_context::TraceContextKey>()
        .map(trace_context::to_event_trace_context);

    if !strip_location_prefix(ctx, path_segments) {
        return;
    }

    if let (true, Some(request_span_key), Some(pipeline_span_key)) =
        (has_traces, request_span_key, pipeline_span_key.as_ref())
    {
        start_pipeline_span(&run, pipeline_span_key, request_span_key);
    }

    let instant = std::time::Instant::now();

    let mut stage_hooks = PerStageSpanHooks::new(
        events,
        pipeline_span_key.as_deref().filter(|_| has_traces),
        "http",
        control_plane_metadata.clone(),
    );

    let executed_stages = match if let Some(timeout_duration) =
        timeout_duration.map(|d| d.saturating_sub(instant.elapsed()))
    {
        zincio::time::timeout(
            timeout_duration,
            pipeline.execute_without_inverse_with_hooks(ctx, &mut stage_hooks),
        )
        .await
    } else {
        Ok(pipeline
            .execute_without_inverse_with_hooks(ctx, &mut stage_hooks)
            .await)
    } {
        Ok(Ok(executed_stages)) => Some(executed_stages),
        Ok(Err(error)) => {
            log_pipeline_error(&run, &error, log_trace_context.clone());
            ctx.res = Some(HttpResponse::BuiltinError(500, None));
            None
        }
        Err(_) => {
            handle_pipeline_timeout(ctx, &run, &mut stage_hooks, log_trace_context.clone());
            None
        }
    };

    if let Some(executed_stages) = executed_stages {
        if ctx.res.is_none()
            && let Err(error) = execute_http_file_pipeline(
                ctx,
                file_pipeline,
                path_segments.len(),
                timeout_duration.map(|d| d.saturating_sub(instant.elapsed())),
                pipeline_span_key.as_deref(),
                control_plane_metadata.clone(),
            )
            .await
        {
            apply_file_pipeline_error(ctx, error, &run, log_trace_context.clone());
        }

        if let Err(error) = pipeline
            .execute_inverse_with_hooks(ctx, executed_stages, &mut stage_hooks)
            .await
        {
            emit_error_with_trace(
                events,
                format!("{log_prefix}Pipeline inverse execution error: {error}"),
                log_trace_context,
                vec![(
                    "error.type",
                    LogAttributeValue::StaticStr("pipeline_inverse_error"),
                )],
            );
            ctx.res = Some(HttpResponse::BuiltinError(500, None));
        }
    }

    // Flush any remaining stage spans before ending the pipeline execution span.
    drop(stage_hooks);

    if let Some(pipeline_span_key) = pipeline_span_key {
        end_pipeline_span(ctx, &run, pipeline_span_key);
    }
}

/// Ends the pipeline execution span, with an error when the response is a
/// built-in error status.
fn end_pipeline_span(ctx: &HttpContext, run: &PipelineRun<'_>, pipeline_span_key: String) {
    run.events.emit(Event::Trace(TraceEvent::EndSpan {
        key: Cow::Owned(pipeline_span_key),
        name: Cow::Borrowed("ferric.pipeline.execute"),
        error: ctx.res.as_ref().and_then(|r| match r {
            HttpResponse::BuiltinError(s, _) if *s >= 400 => Some(format!("builtin error {s}")),
            HttpResponse::BuiltinError(..) | HttpResponse::Custom(_) | HttpResponse::Abort => None,
        }),
        attributes: vec![],
        control_plane_metadata: run.control_plane_metadata.clone(),
    }));
}

fn log_pipeline_error(
    run: &PipelineRun<'_>,
    error: &impl std::fmt::Display,
    log_trace_context: Option<ferric_observability::EventTraceContext>,
) {
    emit_error_with_trace(
        run.events,
        format!("{}Pipeline execution error: {error}", run.log_prefix),
        log_trace_context,
        vec![
            (
                "error.type",
                LogAttributeValue::String("pipeline_error".into()),
            ),
            (
                "error.message",
                LogAttributeValue::String(error.to_string()),
            ),
        ],
    );
}

fn start_pipeline_span(run: &PipelineRun<'_>, pipeline_span_key: &str, request_span_key: &str) {
    run.events.emit(Event::Trace(TraceEvent::StartSpan {
        key: Cow::Owned(pipeline_span_key.to_string()),
        name: Cow::Borrowed("ferric.pipeline.execute"),
        parent: Some(Parent::ByKey(request_span_key.to_string())),
        trace_context: None,
        builder_attributes: vec![],
        attributes: vec![(
            "ferric.pipeline.log_prefix",
            TraceAttributeValue::String(run.log_prefix.to_string()),
        )],
        links: vec![],
        control_plane_metadata: run.control_plane_metadata.clone(),
    }));
}

/// The status that says what the pipeline waited for at the timeout: the client,
/// a backend (RFC 9110 section 15.6.5) or Ferric itself.
fn timeout_status(ctx: &mut HttpContext, upload: Option<&Upload>) -> u16 {
    let waited_for_backend = std::mem::take(&mut ctx.waits_for_backend);
    if upload.is_some_and(Upload::waits_for_client) {
        408
    } else if waited_for_backend {
        504
    } else {
        503
    }
}

/// Handles a pipeline run cut off by the timeout: records the timeout on the
/// in-flight stage span, logs it, and sets an error response.
fn handle_pipeline_timeout(
    ctx: &mut HttpContext,
    run: &PipelineRun<'_>,
    stage_hooks: &mut PerStageSpanHooks<'_>,
    log_trace_context: Option<ferric_observability::EventTraceContext>,
) {
    // The stage future was cancelled, so `after_stage` never ran and
    // the in-flight span would otherwise end with no attributes.
    // Record which timeout fired, then attach anything staged before
    // the timeout (e.g. proxy backend selection) to that span.
    if let Some(timeout) = run.timeout_duration {
        ctx.get_span_attributes().insert(
            "ferric.pipeline.timeout_secs",
            TraceAttributeValue::F64(timeout.as_secs_f64()),
        );
    }
    stage_hooks.flush_with_context(ctx);
    emit_error_with_trace(
        run.events,
        format!("{}Pipeline execution timeout", run.log_prefix),
        log_trace_context,
        vec![(
            "error.type",
            LogAttributeValue::String("pipeline_timeout".into()),
        )],
    );
    let status = timeout_status(ctx, run.upload);
    ctx.res = Some(HttpResponse::BuiltinError(status, None));
}
