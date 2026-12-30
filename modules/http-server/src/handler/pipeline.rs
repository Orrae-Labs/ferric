use std::sync::Arc;
use std::time::Duration;

use ferric_core::pipeline::Pipeline;
use ferric_http::background::BackgroundRequest;
use ferric_http::span::HttpContextSpanExt;
use ferric_http::{HttpContext, HttpFileContext, HttpResponse, trace_context};
use ferric_observability::{CompositeEventSink, LogAttributeValue, TraceAttributeValue};

use tokio::sync::Semaphore;

use super::observability::{OpenSpan, PerStageSpanHooks, next_span_key};

use super::file_pipeline::{
    FilePipelineExecutionError, ResolutionError, execute_http_file_pipeline,
    strip_matched_path_prefix,
};
use super::request_utils::emit_error_with_trace;
use super::upload::Upload;

/// The time limit of a background request without a `timeout`, since no client ends
/// it by going away.
const DEFAULT_BACKGROUND_TIME_LIMIT: Duration = Duration::from_mins(5);

/// How many background requests can run at once.
const MAX_BACKGROUND_REQUESTS: usize = 64;

/// The free places for background requests. The client that causes one doesn't wait
/// for it, so neither its connections nor its streams limit their number.
pub(super) static BACKGROUND_REQUESTS: Semaphore = Semaphore::const_new(MAX_BACKGROUND_REQUESTS);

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

/// Runs the pipelines for the request, and starts the background request that a
/// stage asked for.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
pub(super) async fn execute_pipeline_stages(ctx: &mut HttpContext, run: PipelineRun<'_>) {
    if !strip_location_prefix(ctx, run.path_segments) {
        return;
    }
    run_stages(ctx, &run).await;
    if let Some(background) = ctx.background.take() {
        spawn_background_request(*background, &run);
    }
}

/// Runs the pipeline from the stage that asked for `background`, without a client.
/// It is dropped when too many others run already.
fn spawn_background_request(background: BackgroundRequest, run: &PipelineRun<'_>) {
    let BackgroundRequest { stage, mut context } = background;
    let Some(pipeline) = run.pipeline.starting_at(stage) else {
        return;
    };
    let Ok(place) = BACKGROUND_REQUESTS.try_acquire() else {
        return;
    };
    let file_pipeline = run.file_pipeline.clone();
    let events = run.events.clone();
    let path_segments = run.path_segments.to_vec();
    let timeout_duration = run.timeout_duration;
    let control_plane_metadata = run.control_plane_metadata.clone();
    zincio::spawn_detached(async move {
        let _place = place;
        let run = PipelineRun {
            pipeline: &pipeline,
            file_pipeline: &file_pipeline,
            events: &events,
            log_prefix: "Background ",
            path_segments: &path_segments,
            // The span of the request is over by then.
            request_span_key: None,
            timeout_duration,
            upload: None,
            control_plane_metadata,
        };
        // The time limit of the stages doesn't cover the inverse ones, which can wait
        // for the body of a response.
        let time_limit = timeout_duration.unwrap_or(DEFAULT_BACKGROUND_TIME_LIMIT);
        let trace_context = context
            .get::<trace_context::TraceContextKey>()
            .map(trace_context::to_event_trace_context);
        let end = zincio::time::timeout(time_limit, run_stages(&mut context, &run)).await;
        if end.is_err() {
            emit_error_with_trace(
                &events,
                "Background request timed out".to_owned(),
                trace_context,
                vec![("error.type", LogAttributeValue::StaticStr("timeout"))],
            );
        }
    });
}

/// Runs the main pipeline, then the file pipeline if no stage produced a
/// response, then the inverse stages. Errors and timeouts become built-in
/// error responses in `ctx.res`.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn run_stages(ctx: &mut HttpContext, run: &PipelineRun<'_>) {
    let &PipelineRun {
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
    let pipeline_span_key = request_span_key.map(|_| next_span_key("pipeline"));
    let log_trace_context = ctx
        .get::<trace_context::TraceContextKey>()
        .map(trace_context::to_event_trace_context);

    let pipeline_span = pipeline_span_key
        .clone()
        .filter(|_| has_traces)
        .map(|key| start_pipeline_span(run, key, request_span_key));

    let instant = std::time::Instant::now();

    let mut stage_hooks = PerStageSpanHooks::new(
        events,
        pipeline_span_key.as_deref().filter(|_| has_traces),
        "http",
        control_plane_metadata.clone(),
    );

    let pass = if let Some(timeout_duration) =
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
    };
    let executed_stages = if let Ok(pass) = pass {
        if let Err(error) = pass.result {
            log_pipeline_error(run, &error, log_trace_context.clone());
            ctx.res = Some(HttpResponse::BuiltinError(500, None));
        }
        Some(pass.executed_stages)
    } else {
        handle_pipeline_timeout(ctx, run, &mut stage_hooks, log_trace_context.clone());
        None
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
            apply_file_pipeline_error(ctx, error, run, log_trace_context.clone());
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

    if let Some(pipeline_span) = pipeline_span {
        pipeline_span.end(built_in_error(ctx), vec![]);
    }
}

/// What the span of a pipeline says about a built-in error response.
fn built_in_error(ctx: &HttpContext) -> Option<String> {
    ctx.res.as_ref().and_then(|response| match response {
        HttpResponse::BuiltinError(status, _) if *status >= 400 => {
            Some(format!("builtin error {status}"))
        }
        HttpResponse::BuiltinError(..) | HttpResponse::Custom(_) | HttpResponse::Abort => None,
    })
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

fn start_pipeline_span<'a>(
    run: &PipelineRun<'a>,
    key: String,
    request_span_key: Option<&str>,
) -> OpenSpan<'a> {
    OpenSpan::start(
        run.events,
        "ferric.pipeline.execute",
        key,
        request_span_key,
        vec![(
            "ferric.pipeline.log_prefix",
            TraceAttributeValue::String(run.log_prefix.to_string()),
        )],
        run.control_plane_metadata.clone(),
    )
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
