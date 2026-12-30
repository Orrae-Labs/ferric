use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::time::Instant;

use cegla_cgi::client::{CgiOutput, read_error_output};
use ferric_core::pipeline::{PipelineError, Stage, StageOutcome};
use ferric_http::access_log::{CustomAccessLogField, custom_access_log_fields};
use ferric_http::span::HttpContextSpanExt;
use ferric_http::{HttpFileContext, HttpResponse};
use ferric_observability::{
    CompositeEventSink, Event, EventTraceContext, LogAttributeValue, LogEvent, Measurement,
    MetricAttributeValue, MetricEvent, TraceAttributeValue, UnsignedOrFloat,
};
use http::Response;
use http_body_util::BodyExt;
use http_body_util::combinators::UnsyncBoxBody;

use crate::config::{CgiConfiguration, InterpreterSetting};
use crate::output_timeout::{ActiveBody, Activity, emit_timeout};
use crate::process::{CgiRuntime, ResponseGuard, with_client_check};
use crate::util::{CgiBody, get_executable};

fn default_interpreter(extension: &str) -> Option<&'static [&'static str]> {
    match extension {
        ".pl" => Some(&["perl"]),
        ".py" => Some(&["python"]),
        ".sh" => Some(&["bash"]),
        ".ksh" => Some(&["ksh"]),
        ".csh" => Some(&["csh"]),
        ".rb" => Some(&["ruby"]),
        ".php" => Some(&["php-cgi"]),
        ".exe" if cfg!(windows) => Some(&[]),
        ".bat" if cfg!(windows) => Some(&["cmd", "/c"]),
        ".vbs" if cfg!(windows) => Some(&["cscript"]),
        _ => None,
    }
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct CgiStage;

#[async_trait::async_trait(?Send)]
impl Stage<HttpFileContext> for CgiStage {
    fn name(&self) -> &'static str {
        "cgi"
    }

    fn constraints(&self) -> Vec<ferric_core::registry::StageConstraint> {
        vec![ferric_core::registry::StageConstraint::Before(
            "static_file".to_string(),
        )]
    }

    fn is_applicable(
        &self,
        config: Option<&ferric_core::config::ServerConfigurationBlock>,
    ) -> bool {
        config.is_some_and(|b| b.has_directive("cgi"))
    }

    async fn run(&self, ctx: &mut HttpFileContext) -> Result<StageOutcome, PipelineError> {
        let Some(config) = CgiConfiguration::from_http_ctx(&ctx.http) else {
            return Ok(StageOutcome::Continue);
        };

        if !is_cgi_target(ctx, &config) {
            return Ok(StageOutcome::Continue);
        }

        let Some(request) = ctx.http.req.take() else {
            return Ok(StageOutcome::Continue);
        };

        let Some(mut request) =
            ferric_http::cgi::with_content_length(&mut ctx.http, request, config.request_buffer)
                .await
        else {
            return Ok(StageOutcome::Stop);
        };
        ferric_http::connection::remove_connection_headers(request.headers_mut());
        ferric_http::cgi::remove_ambiguous_headers(request.headers_mut());

        if let Some(tc) = ctx
            .http
            .get::<ferric_http::trace_context::TraceContextKey>()
        {
            ferric_http::trace_context::inject_trace_headers(request.headers_mut(), tc);
        }

        let env_builder = build_environment(ctx, &request, &config.environment).await;
        ferric_http::cgi::remove_overridden_headers(
            request.headers_mut(),
            config.environment.keys(),
        );
        ferric_http::cgi::remove_credentials(
            &ctx.http,
            request.headers_mut(),
            config.passes_authorization,
        );

        let process_start = Instant::now();
        let executable_params = resolve_executable(&ctx.file_path, &config.interpreters).await?;

        let mut execute_dir_pathbuf = ctx.file_path.clone();
        execute_dir_pathbuf.pop();

        let Some((executable_name, executable_args)) = executable_params.split_first() else {
            return Err(PipelineError::custom("Cannot determine the executable"));
        };
        let cmd = std::ffi::OsStr::new(executable_name);
        let args: Vec<_> = executable_args.iter().map(std::ffi::OsStr::new).collect();

        let is_head = request.method() == http::Method::HEAD;
        // Stops the program if the client leaves, here or while the response is sent.
        let (runtime, guard) = CgiRuntime::new();
        let activity = Activity::new(config.output_timeout);
        let request = request.map(|body| ActiveBody::new(body, activity.clone()));

        let events = ctx.http.events.clone();
        let trace_context = ferric_http::trace_context::current_event_trace_context(&ctx.http);
        let log_stderr = |stderr| {
            zincio::spawn_detached(async move {
                let stderr_string = read_error_output(stderr).await;
                emit_stderr_events(&events, &stderr_string, trace_context);
            });
        };

        // The CGI client future is large, so it lives on the heap instead of in this stage's future.
        let program = Box::pin(cegla_cgi::client::execute_cgi(
            request,
            runtime,
            cmd,
            &args,
            env_builder,
            Some(execute_dir_pathbuf),
            log_stderr,
        ));
        ctx.http.waits_for_backend = true;
        let checked = with_client_check(program, &activity).await;
        ctx.http.waits_for_backend = false;
        let Ok(result) = checked else {
            respond_with_timeout(ctx);
            return Ok(StageOutcome::Stop);
        };
        let CgiOutput {
            response,
            status: exit_code_option,
        } = result.map_err(|e| PipelineError::custom(e.to_string()))?;

        let process_duration = process_start.elapsed().as_secs_f64();

        if let Some(exit_code) = exit_code_option.filter(|code| !code.success()) {
            let exit_code_str = exit_code_label(exit_code);
            emit_failure_metric(ctx, exit_code_str.clone());
            respond_with_failed_exit(ctx, exit_code_str);
            return Ok(StageOutcome::Stop);
        }
        // Dropping the guard stops a program that still runs.
        let response = response.map_err(|e| PipelineError::custom(e.to_string()))?;
        let response = tracked_response(response, is_head, guard, activity, &ctx.http.events);

        let status_code = response.status().as_u16();
        ctx.http.res = Some(HttpResponse::Custom(response));

        record_success(ctx, status_code, process_duration, exit_code_option);

        Ok(StageOutcome::Stop)
    }
}

/// The response of a program, which is stopped if the response is dropped too early.
fn tracked_response<B>(
    response: Response<B>,
    is_head: bool,
    mut guard: ResponseGuard,
    activity: Activity,
    events: &CompositeEventSink,
) -> Response<UnsyncBoxBody<bytes::Bytes, std::io::Error>>
where
    B: http_body::Body<Data = bytes::Bytes, Error = std::io::Error> + 'static,
{
    let (parts, body) = response.into_parts();
    if is_head
        || matches!(
            parts.status,
            http::StatusCode::NO_CONTENT | http::StatusCode::NOT_MODIFIED
        )
    {
        // The server drops the body of these responses although the client is still there.
        guard.finish();
    }
    let content_length = parts
        .headers
        .get(http::header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse().ok());
    let body = CgiBody::new(body, guard, content_length, activity, events.clone());
    Response::from_parts(parts, body.boxed_unsync())
}

const REQUEST_UNIT: &str = "{request}";

/// Returns whether the file is a CGI program: a regular file inside `cgi-bin`, or one with a
/// configured additional extension.
fn is_cgi_target(ctx: &HttpFileContext, config: &CgiConfiguration) -> bool {
    let is_file = ctx
        .file
        .as_ref()
        .is_some_and(|file| file.metadata().is_ok_and(|m| m.is_file()));
    if !is_file {
        return false;
    }

    ctx.file_path.starts_with(ctx.file_root.join("cgi-bin"))
        || ctx
            .file_path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| {
                config
                    .additional_extensions
                    .contains(&format!(".{}", e.to_lowercase()))
            })
}

/// Returns `path` as is when it is absolute and has no `.` or `..` components,
/// otherwise its canonical form (or `path` itself if canonicalization fails).
#[expect(
    clippy::future_not_send,
    reason = "zincio filesystem calls run on one thread-per-core runtime and never move between threads"
)]
async fn absolute_path(path: &Path) -> PathBuf {
    if path.has_root()
        && !path.components().any(|c| {
            matches!(
                c,
                std::path::Component::CurDir | std::path::Component::ParentDir
            )
        })
    {
        path.to_path_buf()
    } else {
        zincio::fs::canonicalize(path)
            .await
            .unwrap_or_else(|_| path.to_path_buf())
    }
}

/// Builds the CGI environment (auth, server, script path and address variables, then the
/// configured extra variables).
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime and never move between threads"
)]
async fn build_environment<B>(
    ctx: &HttpFileContext,
    request: &http::Request<B>,
    environment: &BTreeMap<String, String>,
) -> cegla_cgi::client::CgiBuilder {
    let original_request_uri = ctx
        .http
        .original_uri
        .as_ref()
        .unwrap_or_else(|| request.uri());
    let mut env_builder = cegla_cgi::client::CgiBuilder::new();

    if let Some(auth_user) = ctx.http.auth_user.as_deref() {
        let authorization_type = request
            .headers()
            .get(http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|authorization_value| {
                let mut authorization_value_split = authorization_value.split_whitespace();
                authorization_value_split
                    .next()
                    .map(std::string::ToString::to_string)
            });
        env_builder = env_builder.auth(authorization_type, auth_user.to_string());
    }

    if let Some(server_administrator_email) = ctx
        .http
        .configuration
        .get_value("admin_email", true)
        .and_then(|v| v.as_string_with_interpolations(&ctx.http))
    {
        env_builder = env_builder.server_admin(server_administrator_email);
    }

    if ctx.http.encrypted {
        env_builder = env_builder.https();
    }

    let file_path = absolute_path(&ctx.file_path).await;
    let file_root = absolute_path(&ctx.file_root).await;

    // `cegla` automatically adds leading `/` to `PATH_INFO` env variable name,
    // so strip it here to avoid double slashes in the env var value.
    let path_info = ctx
        .path_info
        .as_deref()
        .and_then(|path_info| path_info.strip_prefix('/'));
    env_builder = env_builder
        .server("Ferric".to_string())
        .script_path(&file_path, &file_root, path_info)
        .request_uri(original_request_uri);

    if let Some(addr) = ctx.http.local_address {
        env_builder = env_builder.server_address(std::net::SocketAddr::new(
            addr.ip().to_canonical(),
            addr.port(),
        ));
    }
    if let Some(addr) = ctx.http.remote_address {
        env_builder = env_builder.client_address(std::net::SocketAddr::new(
            addr.ip().to_canonical(),
            addr.port(),
        ));
    }

    if let Some(name) = ferric_http::cgi::server_name(&ctx.http, request.headers()) {
        env_builder = env_builder.hostname(name);
    }

    for (env_var_key, env_var_value) in environment {
        env_builder = env_builder.var(env_var_key, env_var_value.clone());
    }

    env_builder
}

/// Returns the command line for the CGI program: the program itself if it is executable,
/// otherwise the configured or default interpreter for its extension followed by its path.
///
/// # Errors
///
/// Returns an error when the program is not executable and no interpreter is known for its
/// extension, or when the configured interpreter for the extension is disabled.
#[expect(
    clippy::future_not_send,
    reason = "zincio filesystem calls run on one thread-per-core runtime and never move between threads"
)]
async fn resolve_executable(
    file_path: &PathBuf,
    interpreters: &HashMap<String, InterpreterSetting>,
) -> Result<Vec<String>, PipelineError> {
    let err = match get_executable(file_path).await {
        Ok(params) => return Ok(params),
        Err(err) => err,
    };
    let cannot_determine =
        || PipelineError::custom(format!("Cannot determine the executable {err}"));
    let Some(contained_extension) = file_path
        .extension()
        .map(|a| format!(".{}", a.to_string_lossy()))
    else {
        return Err(cannot_determine());
    };
    // FIXME: is_cgi_target lower-cases the extension before it checks
    // `additional_extensions`, but this lookup and default_interpreter use
    // the raw extension. `index.PHP` with `extension ".php"` is treated as a
    // CGI target and then fails here with "Cannot determine the executable".
    let mut params = match interpreters.get(&contained_extension) {
        Some(InterpreterSetting::Command(command)) => command.clone(),
        Some(InterpreterSetting::Disabled) => return Err(cannot_determine()),
        None => default_interpreter(&contained_extension)
            .ok_or_else(cannot_determine)?
            .iter()
            .map(|param| (*param).to_owned())
            .collect(),
    };
    params.push(file_path.to_string_lossy().to_string());
    Ok(params)
}

/// Returns the exit code as text, or `unknown` when the process was ended by a signal.
fn exit_code_label(exit_code: std::process::ExitStatus) -> String {
    exit_code
        .code()
        .map_or_else(|| "unknown".to_string(), |c| c.to_string())
}

/// Counts a CGI request whose program exited with a non-zero code.
fn emit_failure_metric(ctx: &HttpFileContext, exit_code_str: String) {
    ctx.http.events.emit(Event::Metric(MetricEvent {
        name: "ferric.cgi.failures",
        attributes: vec![
            (
                "error.type",
                MetricAttributeValue::StaticStr("non_zero_exit_code"),
            ),
            (
                "ferric.cgi.exit_code",
                MetricAttributeValue::String(exit_code_str),
            ),
        ],
        measurement: Measurement::Counter(UnsignedOrFloat::U64(1)),
        unit: Some(REQUEST_UNIT),
        description: Some("Number of CGI requests that failed with a non-zero exit code."),
        trace_context: ferric_http::trace_context::current_event_trace_context(&ctx.http),
    }));
}

/// Logs and counts the CGI program's stderr output, if it is not blank.
fn emit_stderr_events(
    events: &CompositeEventSink,
    stderr_string: &str,
    trace_context: Option<EventTraceContext>,
) {
    let stderr_string_trimmed = stderr_string.trim();
    if stderr_string_trimmed.is_empty() {
        return;
    }
    events.emit(Event::Log(LogEvent {
        level: ferric_observability::LogLevel::Warn,
        message: format!("There were CGI errors: {stderr_string_trimmed}"),
        summary: "CGI errors on stderr".into(),
        target: "ferric-http-cgi",
        attributes: vec![(
            "error.message",
            LogAttributeValue::String(stderr_string_trimmed.to_string()),
        )],
        trace_context: trace_context.clone(),
    }));
    events.emit(Event::Metric(MetricEvent {
        name: "ferric.cgi.stderr_errors",
        attributes: vec![],
        measurement: Measurement::Counter(UnsignedOrFloat::U64(1)),
        unit: Some("{error}"),
        description: Some("Number of CGI requests that produced non-empty stderr output."),
        trace_context,
    }));
}

/// Answers with a 500 error and records the failed exit on the span and access log.
fn respond_with_failed_exit(ctx: &mut HttpFileContext, exit_code_str: String) {
    let script_path = ctx.file_path.to_string_lossy().to_string();
    ctx.http.res = Some(HttpResponse::BuiltinError(500, None));
    ctx.get_span_attributes().insert(
        "error.type",
        TraceAttributeValue::StaticStr("non_zero_exit_code"),
    );
    ctx.get_span_attributes()
        .insert("http.response.status_code", TraceAttributeValue::I64(500));
    ctx.get_span_attributes().insert(
        "ferric.cgi.script_path",
        TraceAttributeValue::String(script_path.clone()),
    );
    ctx.get_span_attributes().insert(
        "ferric.cgi.exit_code",
        TraceAttributeValue::String(exit_code_str.clone()),
    );
    let log_fields = custom_access_log_fields(&mut ctx.http);
    log_fields.insert(
        "ferric.cgi.script_path".into(),
        CustomAccessLogField::String(script_path),
    );
    log_fields.insert(
        "ferric.cgi.exit_code".into(),
        CustomAccessLogField::String(exit_code_str),
    );
}

/// Answers with a 504 error and records that the program sent no headers in time.
fn respond_with_timeout(ctx: &mut HttpFileContext) {
    let script_path = ctx.file_path.to_string_lossy().to_string();
    emit_timeout(
        &ctx.http.events,
        ferric_http::trace_context::current_event_trace_context(&ctx.http),
    );
    ctx.http.res = Some(HttpResponse::BuiltinError(504, None));
    let span_attributes = ctx.get_span_attributes();
    span_attributes.insert("error.type", TraceAttributeValue::StaticStr("timeout"));
    span_attributes.insert("http.response.status_code", TraceAttributeValue::I64(504));
    span_attributes.insert(
        "ferric.cgi.script_path",
        TraceAttributeValue::String(script_path.clone()),
    );
    custom_access_log_fields(&mut ctx.http).insert(
        "ferric.cgi.script_path".into(),
        CustomAccessLogField::String(script_path),
    );
}

/// Emits the duration and request metrics and records the response on the span and access log.
fn record_success(
    ctx: &mut HttpFileContext,
    status_code: u16,
    process_duration: f64,
    exit_code_option: Option<std::process::ExitStatus>,
) {
    ctx.http.events.emit(Event::Metric(MetricEvent {
        name: "ferric.cgi.process.duration",
        attributes: vec![],
        measurement: Measurement::Histogram {
            buckets: None,
            sample: UnsignedOrFloat::F64(process_duration),
        },
        unit: Some("s"),
        description: Some("Duration of CGI process execution."),
        trace_context: ferric_http::trace_context::current_event_trace_context(&ctx.http),
    }));
    ctx.http.events.emit(Event::Metric(MetricEvent {
        name: "ferric.cgi.requests",
        attributes: vec![],
        measurement: Measurement::Counter(UnsignedOrFloat::U64(1)),
        unit: Some(REQUEST_UNIT),
        description: Some("Number of CGI requests processed."),
        trace_context: ferric_http::trace_context::current_event_trace_context(&ctx.http),
    }));

    let script_path = ctx.file_path.to_string_lossy().to_string();
    ctx.get_span_attributes().insert(
        "http.response.status_code",
        TraceAttributeValue::I64(i64::from(status_code)),
    );
    ctx.get_span_attributes().insert(
        "ferric.cgi.script_path",
        TraceAttributeValue::String(script_path.clone()),
    );
    if let Some(exit_code) = exit_code_option {
        let exit_code_str = exit_code_label(exit_code);
        ctx.get_span_attributes().insert(
            "ferric.cgi.exit_code",
            TraceAttributeValue::String(exit_code_str.clone()),
        );
        let log_fields = custom_access_log_fields(&mut ctx.http);
        log_fields.insert(
            "ferric.cgi.exit_code".into(),
            CustomAccessLogField::String(exit_code_str),
        );
    }
    custom_access_log_fields(&mut ctx.http).insert(
        "ferric.cgi.script_path".into(),
        CustomAccessLogField::String(script_path),
    );
}

#[cfg(test)]
mod tests {
    use super::default_interpreter;

    // Requirement: scripts with a known extension run through their usual interpreter, and an
    // unknown extension has no default.
    #[test]
    fn default_interpreter_maps_known_script_extensions() {
        assert_eq!(default_interpreter(".pl"), Some(&["perl"][..]));
        assert_eq!(default_interpreter(".py"), Some(&["python"][..]));
        assert_eq!(default_interpreter(".sh"), Some(&["bash"][..]));
        assert_eq!(default_interpreter(".ksh"), Some(&["ksh"][..]));
        assert_eq!(default_interpreter(".csh"), Some(&["csh"][..]));
        assert_eq!(default_interpreter(".rb"), Some(&["ruby"][..]));
        assert_eq!(default_interpreter(".php"), Some(&["php-cgi"][..]));
        assert_eq!(default_interpreter(".txt"), None);
    }

    // Requirement: Windows executables run directly, and batch and VBScript files run through
    // their Windows hosts; none of these have a default elsewhere.
    #[test]
    fn default_interpreter_maps_windows_extensions_only_on_windows() {
        let empty: &[&str] = &[];
        let expected =
            |windows_value: &'static [&'static str]| cfg!(windows).then_some(windows_value);
        assert_eq!(default_interpreter(".exe"), expected(empty));
        assert_eq!(default_interpreter(".bat"), expected(&["cmd", "/c"]));
        assert_eq!(default_interpreter(".vbs"), expected(&["cscript"]));
    }

    /// A request for a CGI program with the given text, in a new document root.
    #[cfg(unix)]
    fn program_request(
        program: &str,
        method: http::Method,
        headers: &[(&'static str, &str)],
    ) -> (tempfile::TempDir, super::HttpFileContext) {
        use std::os::unix::fs::PermissionsExt;
        use std::sync::Arc;

        use ferric_core::config::{
            ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationValue,
        };
        use http_body_util::Empty;

        use super::*;

        let root = tempfile::tempdir().unwrap();
        let script = root.path().join("cgi-bin/env.cgi");
        std::fs::create_dir(root.path().join("cgi-bin")).unwrap();
        std::fs::write(&script, program).unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut request = http::Request::new(
            Empty::new()
                .map_err(|never: std::convert::Infallible| match never {})
                .boxed_unsync(),
        );
        *request.method_mut() = method;
        for (name, value) in headers {
            request.headers_mut().append(*name, value.parse().unwrap());
        }
        let mut ctx = HttpFileContext::default();
        ctx.http.req = Some(request);
        ctx.http.hostname = Some("*.example.com".to_string());
        ctx.http
            .configuration
            .add_layer(Arc::new(ServerConfigurationBlock {
                directives: Arc::new(
                    std::iter::once((
                        "cgi".to_string(),
                        vec![ServerConfigurationDirectiveEntry {
                            args: Vec::new(),
                            children: Some(ServerConfigurationBlock {
                                directives: Arc::new(
                                    std::iter::once((
                                        "environment".to_string(),
                                        vec![ServerConfigurationDirectiveEntry {
                                            args: ["HTTP_X_FOO", "operator"]
                                                .map(|arg| {
                                                    ServerConfigurationValue::String(
                                                        arg.to_string(),
                                                        None,
                                                    )
                                                })
                                                .to_vec(),
                                            children: None,
                                            span: None,
                                        }],
                                    ))
                                    .collect(),
                                ),
                                ..Default::default()
                            }),
                            span: None,
                        }],
                    ))
                    .collect(),
                ),
                ..Default::default()
            }));
        ctx.file_root = root.path().to_path_buf();
        ctx.file_path = script;
        (root, ctx)
    }

    /// Runs the program of a request until it answers.
    #[cfg(unix)]
    #[expect(
        clippy::future_not_send,
        reason = "zincio futures belong to one thread-per-core runtime and never move between threads"
    )]
    async fn start(
        ctx: &mut super::HttpFileContext,
    ) -> http::Response<http_body_util::combinators::UnsyncBoxBody<bytes::Bytes, std::io::Error>>
    {
        use super::*;

        ctx.file = Some(
            ferric_http::file_descriptor::ReusedFile::open(&ctx.file_path)
                .await
                .unwrap(),
        );
        CgiStage.run(ctx).await.unwrap();
        let Some(HttpResponse::Custom(response)) = ctx.http.res.take() else {
            panic!("the program did not answer");
        };
        response
    }

    /// Runs a CGI program that prints its variables and returns its output.
    #[cfg(unix)]
    fn variables_received(headers: &[(&'static str, &str)]) -> String {
        variables_received_after(headers, |_ctx| {})
    }

    /// Like `variables_received`, for a request that `prepare` has changed.
    #[cfg(unix)]
    fn variables_received_after(
        headers: &[(&'static str, &str)],
        prepare: impl FnOnce(&mut super::HttpFileContext),
    ) -> String {
        use http_body_util::BodyExt;

        let (_root, mut ctx) = program_request(
            "#!/bin/sh\nprintf 'Content-Type: text/plain\\n\\n'\nenv\n",
            http::Method::GET,
            headers,
        );
        prepare(&mut ctx);
        zincio::RuntimeBuilder::new()
            .enable_timer(true)
            .build()
            .unwrap()
            .block_on(async move {
                let body = start(&mut ctx).await.into_body();
                let body = body.collect().await.unwrap().to_bytes();
                String::from_utf8(body.to_vec()).unwrap()
            })
    }

    /// Waits up to 10 seconds for the program to write a file with this name.
    #[cfg(unix)]
    #[expect(
        clippy::future_not_send,
        reason = "zincio futures belong to one thread-per-core runtime and never move between threads"
    )]
    async fn wait_for(root: &tempfile::TempDir, name: &str) -> bool {
        for _ in 0..200 {
            if root.path().join("cgi-bin").join(name).exists() {
                return true;
            }
            zincio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        false
    }

    // Requirement: a program ends when the client is gone, before or during
    // the response.
    #[cfg(unix)]
    #[test]
    fn an_abandoned_program_is_stopped() {
        use super::*;

        const RUN: &str = "trap 'touch stopped; exit' TERM\ntouch started\n\
                           while :; do sleep 0.1; done\n";
        for (output, answers) in [
            ("", false),
            ("printf 'Content-Type: text/plain\\n\\nfirst'\n", true),
        ] {
            let program = format!("#!/bin/sh\n{output}{RUN}");
            let (root, mut ctx) = program_request(&program, http::Method::GET, &[]);
            zincio::RuntimeBuilder::new()
                .enable_timer(true)
                .build()
                .unwrap()
                .block_on(async move {
                    if answers {
                        let mut body = start(&mut ctx).await.into_body();
                        body.frame().await.unwrap().unwrap();
                        assert!(!ctx.http.waits_for_backend);
                        assert!(wait_for(&root, "started").await);
                        assert!(!root.path().join("cgi-bin/stopped").exists());
                    } else {
                        let answer = std::pin::pin!(start(&mut ctx));
                        let started = std::pin::pin!(wait_for(&root, "started"));
                        tokio::select! {
                            _ = answer => panic!("the program does not answer"),
                            is_started = started => assert!(is_started),
                        }
                    }
                    // Until the program answers, the timeout of the request can tell what it waits for.
                    assert_eq!(ctx.http.waits_for_backend, !answers);
                    assert!(wait_for(&root, "stopped").await, "{program}");
                });
        }
    }

    // Requirement: the server gets to notice that the client is gone while
    // the program is quiet, before or during the response.
    #[cfg(unix)]
    #[test]
    fn a_request_is_polled_while_its_program_is_quiet() {
        use super::*;

        for output in ["", "printf 'Content-Type: text/plain\\n\\nfirst'\n"] {
            let program = format!("#!/bin/sh\n{output}exec sleep 30\n");
            let (_root, mut ctx) = program_request(&program, http::Method::GET, &[]);
            let polls = zincio::RuntimeBuilder::new()
                .enable_timer(true)
                .build()
                .unwrap()
                .block_on(async move {
                    let polls = std::cell::Cell::new(0);
                    let mut request = std::pin::pin!(async {
                        let mut body = start(&mut ctx).await.into_body();
                        body.frame().await.unwrap().unwrap();
                        body.frame().await.unwrap().unwrap();
                    });
                    let counted = std::future::poll_fn(|cx| {
                        polls.set(polls.get() + 1);
                        request.as_mut().poll(cx)
                    });
                    tokio::select! {
                        () = counted => panic!("the program is quiet"),
                        () = async {
                            // Leaves out what happens while the program starts.
                            zincio::time::sleep(std::time::Duration::from_millis(1500)).await;
                            polls.set(0);
                            zincio::time::sleep(std::time::Duration::from_millis(2500)).await;
                        } => {}
                    }
                    polls.get()
                });
            assert!(polls >= 2, "{polls} polls");
        }
    }

    /// Sets a directive in a block of the configuration of a request.
    #[cfg(unix)]
    fn set_nested(
        ctx: &mut super::HttpFileContext,
        parent: &str,
        name: &str,
        value: Option<ferric_core::config::ServerConfigurationValue>,
    ) {
        use std::sync::Arc;

        use ferric_core::config::{ServerConfigurationBlock, ServerConfigurationDirectiveEntry};

        let block = |name: &str, args, children| ServerConfigurationBlock {
            directives: Arc::new(
                std::iter::once((
                    name.to_string(),
                    vec![ServerConfigurationDirectiveEntry {
                        args,
                        children,
                        span: None,
                    }],
                ))
                .collect(),
            ),
            ..Default::default()
        };
        let children = value.map(|value| block(name, vec![value], None));
        ctx.http
            .configuration
            .add_layer(Arc::new(block(parent, Vec::new(), children)));
    }

    /// Limits the time that the program of a request can be quiet.
    #[cfg(unix)]
    fn set_output_timeout(
        ctx: &mut super::HttpFileContext,
        timeout: ferric_core::config::ServerConfigurationValue,
    ) {
        set_nested(ctx, "cgi", "output_timeout", Some(timeout));
    }

    // Requirement: who turns the `timeout` of requests off or raises it does not
    // get a new limit for CGI programs.
    #[cfg(unix)]
    #[test]
    fn the_output_timeout_follows_the_request_timeout() {
        use std::time::Duration;

        use ferric_core::config::ServerConfigurationValue::{Boolean, String as Text};

        use crate::config::CgiConfiguration;

        let minutes = |minutes| Some(Duration::from_mins(minutes));
        let text = |value: &str| Some(Text(value.to_string(), None));
        for (timeout, output_timeout, expected) in [
            (None, None, minutes(5)),
            (Some(Boolean(false, None)), None, None),
            (text("30m"), None, minutes(30)),
            (text("30m"), text("1m"), minutes(1)),
            (Some(Boolean(false, None)), text("1m"), minutes(1)),
            (text("30m"), Some(Boolean(false, None)), None),
        ] {
            let (_root, mut ctx) = program_request("", http::Method::GET, &[]);
            let case = format!("{timeout:?} {output_timeout:?}");
            set_nested(&mut ctx, "http", "timeout", timeout);
            // The host that `http` belongs to; `cgi` is in a `location` of it.
            ctx.http.configuration.mark_current_skip_noinherit();
            set_nested(&mut ctx, "cgi", "output_timeout", output_timeout);
            let config = CgiConfiguration::from_http_ctx(&ctx.http).unwrap();
            assert_eq!(config.output_timeout, expected, "{case}");
        }
    }

    // Requirement: a program that sends nothing for too long is stopped, also
    // when the server never notices that the client is gone, as with HTTP/1.1.
    #[cfg(unix)]
    #[test]
    fn a_quiet_program_is_stopped() {
        use super::*;
        use ferric_core::config::ServerConfigurationValue;

        const QUIET: &str = "trap 'touch stopped; exit' TERM\nwhile :; do sleep 0.1; done\n";
        for (output, answers) in [
            ("", false),
            ("printf 'Content-Type: text/plain\\n\\nfirst'\n", true),
        ] {
            let program = format!("#!/bin/sh\n{output}{QUIET}");
            let (root, mut ctx) = program_request(&program, http::Method::GET, &[]);
            set_output_timeout(
                &mut ctx,
                ServerConfigurationValue::String("1s".to_string(), None),
            );
            zincio::RuntimeBuilder::new()
                .enable_timer(true)
                .build()
                .unwrap()
                .block_on(async move {
                    if answers {
                        let mut body = start(&mut ctx).await.into_body();
                        let frame = body.frame().await.unwrap().unwrap();
                        assert_eq!(frame.into_data().unwrap(), "first");
                        // An error, so that the client can tell that the response is cut off.
                        let error = body.frame().await.unwrap().unwrap_err();
                        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
                        assert!(body.frame().await.is_none());
                        assert!(wait_for(&root, "stopped").await, "{program}");
                    } else {
                        ctx.file = Some(
                            ferric_http::file_descriptor::ReusedFile::open(&ctx.file_path)
                                .await
                                .unwrap(),
                        );
                        assert_eq!(CgiStage.run(&mut ctx).await.unwrap(), StageOutcome::Stop);
                        assert!(matches!(
                            ctx.http.res,
                            Some(HttpResponse::BuiltinError(504, None))
                        ));
                        assert!(wait_for(&root, "stopped").await, "{program}");
                    }
                });
        }
    }

    /// Collects the messages of the log.
    #[cfg(unix)]
    #[derive(Default)]
    struct Log {
        messages: parking_lot::Mutex<Vec<String>>,
    }

    #[cfg(unix)]
    impl ferric_observability::EventSink for Log {
        fn emit(&self, event: ferric_observability::Event) {
            if let ferric_observability::Event::Log(log) = event {
                self.messages.lock().push(log.message);
            }
        }
    }

    // Requirement: a program can write to stderr as much as it likes before it answers, and the
    // log has it, whatever the answer is.
    #[cfg(unix)]
    #[test]
    fn error_output_does_not_wait_for_an_answer() {
        use std::sync::Arc;

        use super::*;

        const WARNINGS: &str = "#!/bin/sh\nhead -c 300000 /dev/zero | tr '\\0' w >&2\n";
        for (end, status) in [
            ("printf 'Content-Type: text/plain\\n\\nbody'\n", Some(200)),
            ("exit 3\n", Some(500)),
            ("exec sleep 30\n", Some(504)),
        ] {
            let program = format!("{WARNINGS}{end}");
            let (_root, mut ctx) = program_request(&program, http::Method::GET, &[]);
            set_output_timeout(
                &mut ctx,
                ferric_core::config::ServerConfigurationValue::String("2s".to_string(), None),
            );
            let log = Arc::new(Log::default());
            ctx.http.events = CompositeEventSink::new(vec![
                Arc::clone(&log) as Arc<dyn ferric_observability::EventSink>
            ]);
            let answered = zincio::RuntimeBuilder::new()
                .enable_timer(true)
                .build()
                .unwrap()
                .block_on(async move {
                    ctx.file = Some(
                        ferric_http::file_descriptor::ReusedFile::open(&ctx.file_path)
                            .await
                            .unwrap(),
                    );
                    let result = CgiStage.run(&mut ctx).await;
                    let status = match (result, ctx.http.res.take()) {
                        (Ok(_), Some(HttpResponse::Custom(response))) => {
                            Some(response.status().as_u16())
                        }
                        (Ok(_), Some(HttpResponse::BuiltinError(status, None))) => Some(status),
                        // The server answers an error of a stage with a 500. This happens when the
                        // exit status is not there yet at the end of the output.
                        (Err(_), None) => Some(500),
                        _ => None,
                    };
                    // The log gets the output in the background.
                    zincio::time::sleep(std::time::Duration::from_millis(500)).await;
                    status
                });
            assert_eq!(answered, status, "{end}");
            let messages = std::mem::take(&mut *log.messages.lock());
            let is_logged = messages.iter().any(|message| message.contains("wwwwwwww"));
            assert!(is_logged, "{end}");
        }
    }

    /// A request body of six parts with pauses.
    #[cfg(unix)]
    fn slow_upload() -> ferric_http::HttpRequest {
        use http_body_util::BodyExt;

        let parts = futures_util::stream::unfold(0, |sent| async move {
            if sent == 6 {
                return None;
            }
            zincio::time::sleep(std::time::Duration::from_millis(400)).await;
            let part = http_body::Frame::data(bytes::Bytes::from_static(b"x"));
            Some((Ok::<_, std::io::Error>(part), sent + 1))
        });
        let body = http_body_util::StreamBody::new(send_wrapper::SendWrapper::new(Box::pin(parts)));
        let mut request = http::Request::new(body.boxed_unsync());
        request
            .headers_mut()
            .insert(http::header::CONTENT_LENGTH, 6.into());
        request
    }

    // Requirement: a program never takes a part of an upload for the whole, also when it needs
    // time to clean up, and gets the end of a complete one. The error names the upload, not the
    // program.
    #[cfg(unix)]
    #[test]
    fn a_program_whose_upload_breaks_off_is_stopped() {
        use http_body::Frame;

        use super::*;

        for breaks_off in [true, false] {
            let program = "#!/bin/bash\ntrap 'sleep 0.5; touch stopped; exit' TERM\n\
                           read -r -N 4 part\necho $part > part\n\
                           while read -r -t 0.1 -N 1 _; [ $? -gt 128 ]; do :; done\n\
                           touch complete\nprintf 'Content-Type: text/plain\\n\\ndone'\n";
            let (root, mut ctx) = program_request(program, http::Method::POST, &[]);
            let end = futures_util::stream::once(async move {
                zincio::time::sleep(std::time::Duration::from_millis(500)).await;
                if breaks_off {
                    Err(std::io::Error::other("the client is gone"))
                } else {
                    Ok(Frame::data(bytes::Bytes::new()))
                }
            });
            let start_of_body =
                futures_util::stream::iter([Ok(Frame::data(bytes::Bytes::from_static(b"part")))]);
            let parts = futures_util::StreamExt::chain(start_of_body, end);
            let parts = send_wrapper::SendWrapper::new(Box::pin(parts));
            let mut request =
                http::Request::new(http_body_util::StreamBody::new(parts).boxed_unsync());
            request
                .headers_mut()
                .insert(http::header::CONTENT_LENGTH, 100.into());
            ctx.http.req = Some(request);
            zincio::RuntimeBuilder::new()
                .enable_timer(true)
                .build()
                .unwrap()
                .block_on(async move {
                    ctx.file = Some(
                        ferric_http::file_descriptor::ReusedFile::open(&ctx.file_path)
                            .await
                            .unwrap(),
                    );
                    let result = CgiStage.run(&mut ctx).await;
                    assert_eq!(
                        result.err().map(|error| error.to_string()),
                        breaks_off.then(|| {
                            "pipeline error: the upload broke off: the client is gone".to_string()
                        })
                    );
                    let program_dir = root.path().join("cgi-bin");
                    assert!(program_dir.join("part").exists());
                    let (expected, other) = if breaks_off {
                        ("stopped", "complete")
                    } else {
                        ("complete", "stopped")
                    };
                    assert!(wait_for(&root, expected).await);
                    assert!(!program_dir.join(other).exists());
                });
        }
    }

    // Requirement: a response that has started is cut off visibly when the upload breaks off.
    #[cfg(unix)]
    #[test]
    fn a_response_ends_with_the_error_of_the_upload() {
        use http_body::Frame;

        use super::*;

        for breaks_off in [true, false] {
            let program = "#!/bin/sh\nprintf 'Content-Type: text/plain\\n\\nfirst'\ncat\n";
            let (_root, mut ctx) = program_request(program, http::Method::POST, &[]);
            let (cut, is_cut) = tokio::sync::oneshot::channel::<()>();
            let parts = futures_util::stream::once(async move {
                is_cut.await.unwrap();
                if breaks_off {
                    Err(std::io::Error::other("the client is gone"))
                } else {
                    Ok(Frame::data(bytes::Bytes::from_static(b" second")))
                }
            });
            let parts = send_wrapper::SendWrapper::new(Box::pin(parts));
            let mut request =
                http::Request::new(http_body_util::StreamBody::new(parts).boxed_unsync());
            request
                .headers_mut()
                .insert(http::header::CONTENT_LENGTH, 7.into());
            ctx.http.req = Some(request);
            zincio::RuntimeBuilder::new()
                .enable_timer(true)
                .build()
                .unwrap()
                .block_on(async move {
                    let mut body = start(&mut ctx).await.into_body();
                    let first = body.frame().await.unwrap().unwrap();
                    assert_eq!(first.into_data().unwrap(), "first");
                    cut.send(()).unwrap();
                    let rest = body.collect().await;
                    if breaks_off {
                        let error = rest.unwrap_err().to_string();
                        assert_eq!(error, "the upload broke off: the client is gone");
                    } else {
                        assert_eq!(rest.unwrap().to_bytes(), " second");
                    }
                });
        }
    }

    // Requirement: the processes that a program has started never take a part of an upload for the
    // whole either, also when the program itself has ended or when they ignore `SIGTERM`.
    #[cfg(unix)]
    #[test]
    fn the_children_of_a_program_get_no_end_of_a_cut_upload() {
        use std::time::Duration;

        use http_body::Frame;

        use super::*;

        const HEAD: &str = "printf 'Content-Type: text/plain\\n\\n'\n";
        for (trap, end) in [
            ("", format!("wait\n{HEAD}")),
            ("trap '' TERM;", format!("wait\n{HEAD}")),
            ("", HEAD.to_string()),
        ] {
            for breaks_off in [true, false] {
                let program = format!(
                    "#!/bin/sh\nexec 3<&0\n({trap} cat <&3 > got; touch complete) &\n{end}"
                );
                let (root, mut ctx) = program_request(&program, http::Method::POST, &[]);
                let start_of_body = futures_util::stream::iter([Ok(Frame::data(
                    bytes::Bytes::from_static(b"part"),
                ))]);
                let rest = futures_util::stream::once(async move {
                    zincio::time::sleep(Duration::from_millis(500)).await;
                    if breaks_off {
                        Err(std::io::Error::other("the client is gone"))
                    } else {
                        Ok(Frame::data(bytes::Bytes::new()))
                    }
                });
                let parts = futures_util::StreamExt::chain(start_of_body, rest);
                let parts = send_wrapper::SendWrapper::new(Box::pin(parts));
                let mut request =
                    http::Request::new(http_body_util::StreamBody::new(parts).boxed_unsync());
                request
                    .headers_mut()
                    .insert(http::header::CONTENT_LENGTH, 100.into());
                ctx.http.req = Some(request);
                zincio::RuntimeBuilder::new()
                    .enable_timer(true)
                    .build()
                    .unwrap()
                    .block_on(async move {
                        ctx.file = Some(
                            ferric_http::file_descriptor::ReusedFile::open(&ctx.file_path)
                                .await
                                .unwrap(),
                        );
                        let result = CgiStage.run(&mut ctx).await;
                        if let Some(HttpResponse::Custom(response)) = ctx.http.res.take() {
                            // The children keep the response open.
                            let _collected = response.into_body().collect().await;
                        }
                        let complete = root.path().join("cgi-bin/complete");
                        if breaks_off {
                            // Longer than the program has to exit.
                            zincio::time::sleep(Duration::from_secs(4)).await;
                            assert!(!complete.exists(), "{program}");
                        } else {
                            result.unwrap();
                            assert!(wait_for(&root, "complete").await, "{program}");
                        }
                    });
            }
        }
    }

    // Requirement: RFC 3875 section 4.1.2. A program gets the length of a body that the client
    // sent without one.
    #[cfg(unix)]
    #[test]
    fn a_body_without_a_length_is_measured() {
        use http_body_util::BodyExt;

        let program = "#!/bin/sh\nprintf 'Content-Type: text/plain\\n\\n'\n\
                       printf \"$CONTENT_LENGTH:\"\ncat\n";
        let (_root, mut ctx) = program_request(program, http::Method::POST, &[]);
        let parts = [&b"1234"[..], b"5678"]
            .map(|part| Ok(http_body::Frame::data(bytes::Bytes::from_static(part))));
        let body = http_body_util::StreamBody::new(futures_util::stream::iter(parts));
        ctx.http.req = Some(http::Request::new(body.boxed_unsync()));
        let output = zincio::RuntimeBuilder::new()
            .enable_timer(true)
            .build()
            .unwrap()
            .block_on(async move {
                let body = start(&mut ctx).await.into_body();
                body.collect().await.unwrap().to_bytes()
            });
        assert_eq!(output, "8:12345678");
    }

    // Requirement: a program that takes longer than the limit can finish while
    // it sends output or gets data from the client, or without a limit.
    #[cfg(unix)]
    #[test]
    fn a_long_program_can_finish() {
        use super::*;
        use ferric_core::config::ServerConfigurationValue;

        let limit = || ServerConfigurationValue::String("1s".to_string(), None);
        let head = "printf 'Content-Type: text/plain\\n\\n'";
        for (program, timeout, uploads, expected) in [
            (
                format!("{head}\nfor i in 1 2 3 4 5 6; do sleep 0.4; printf x; done"),
                limit(),
                false,
                "xxxxxx",
            ),
            (
                format!("received=$(cat)\n{head}\nprintf $received"),
                limit(),
                true,
                "xxxxxx",
            ),
            (
                format!("sleep 2.5\n{head}\nprintf x"),
                ServerConfigurationValue::Boolean(false, None),
                false,
                "x",
            ),
        ] {
            let program = format!("#!/bin/sh\n{program}\n");
            let (_root, mut ctx) = program_request(&program, http::Method::POST, &[]);
            set_output_timeout(&mut ctx, timeout);
            if uploads {
                ctx.http.req = Some(slow_upload());
            }
            let body = zincio::RuntimeBuilder::new()
                .enable_timer(true)
                .build()
                .unwrap()
                .block_on(async move {
                    let body = start(&mut ctx).await.into_body();
                    body.collect().await.unwrap().to_bytes()
                });
            assert_eq!(body, expected, "{program}");
        }
    }

    // Requirement: a program that ignores the request to exit is killed.
    #[cfg(unix)]
    #[test]
    fn an_abandoned_program_cannot_refuse_to_stop() {
        use nix::sys::signal::kill;
        use nix::unistd::Pid;

        let (root, mut ctx) = program_request(
            "#!/bin/sh\ntrap '' TERM\necho $$ > id.new\nmv id.new id\n\
             printf 'Content-Type: text/plain\\n\\n'\nwhile :; do sleep 0.1; done\n",
            http::Method::GET,
            &[],
        );
        zincio::RuntimeBuilder::new()
            .enable_timer(true)
            .build()
            .unwrap()
            .block_on(async move {
                let response = start(&mut ctx).await;
                assert!(wait_for(&root, "id").await);
                let id = std::fs::read_to_string(root.path().join("cgi-bin/id")).unwrap();
                let id = Pid::from_raw(id.trim().parse().unwrap());
                assert_eq!(kill(id, None), Ok(()));
                drop(response);
                for _ in 0..200 {
                    if kill(id, None).is_err() {
                        return;
                    }
                    zincio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
                panic!("the program still runs");
            });
    }

    // Requirement: a program that dies or answers without a complete head is an error, not an
    // empty or broken page.
    #[cfg(unix)]
    #[test]
    fn a_program_without_a_response_head_is_an_error() {
        use super::*;

        for output in ["", "printf 'Set-Cookie: secret\\n'\n"] {
            let program = format!("#!/bin/sh\n{output}");
            let (_root, mut ctx) = program_request(&program, http::Method::GET, &[]);
            zincio::RuntimeBuilder::new()
                .enable_timer(true)
                .build()
                .unwrap()
                .block_on(async move {
                    ctx.file = Some(
                        ferric_http::file_descriptor::ReusedFile::open(&ctx.file_path)
                            .await
                            .unwrap(),
                    );
                    assert!(CgiStage.run(&mut ctx).await.is_err(), "{output}");
                    assert!(ctx.http.res.is_none());
                });
        }
    }

    // Requirement: a program can go on after a complete response, also when
    // the server drops the body without reading to its end.
    #[cfg(unix)]
    #[test]
    fn a_program_can_finish_after_its_response() {
        use super::*;

        for (method, head, reads_body) in [
            (http::Method::GET, "Content-Length: 5", true),
            (http::Method::GET, "Status: 204 No Content", false),
            (http::Method::HEAD, "Content-Type: text/plain", false),
        ] {
            let body = if reads_body { "first" } else { "" };
            let program =
                format!("#!/bin/sh\nprintf '{head}\\n\\n{body}'\nsleep 0.5\ntouch finished\n");
            let (root, mut ctx) = program_request(&program, method, &[]);
            zincio::RuntimeBuilder::new()
                .enable_timer(true)
                .build()
                .unwrap()
                .block_on(async move {
                    let mut response = start(&mut ctx).await;
                    if reads_body {
                        let mut length = 0;
                        while length < 5 {
                            let frame = response.body_mut().frame().await.unwrap().unwrap();
                            length += frame.data_ref().map_or(0, bytes::Bytes::len);
                        }
                    }
                    drop(response);
                    assert!(wait_for(&root, "finished").await, "{program}");
                });
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_header_with_an_underscore_does_not_reach_the_program() {
        let variables = variables_received(&[
            ("remote-user", "alice"),
            ("remote_user", "admin"),
            ("proxy", "http://attacker.example"),
        ]);
        let http_variables: Vec<_> = variables
            .lines()
            .filter(|line| line.starts_with("HTTP_REMOTE_USER=") || line.starts_with("HTTP_PROXY="))
            .collect();
        assert_eq!(http_variables, ["HTTP_REMOTE_USER=alice"]);
    }

    // Requirement: RFC 9110 section 7.6.1, the headers for the connection between the client and
    // Ferric go no further. A header with a similar name is not one of them.
    #[cfg(unix)]
    #[test]
    fn connection_headers_do_not_reach_the_program() {
        let variables = variables_received(&[
            ("connection", "keep-alive, upgrade"),
            ("keep-alive", "timeout=5"),
            ("proxy-connection", "keep-alive"),
            ("te", "trailers"),
            ("trailer", "x-digest"),
            ("upgrade", "websocket"),
            ("upgrade-insecure-requests", "1"),
        ]);
        let mut received: Vec<_> = variables
            .lines()
            .filter(|line| line.starts_with("HTTP_"))
            .collect();
        received.sort_unstable();
        assert_eq!(
            received,
            ["HTTP_UPGRADE_INSECURE_REQUESTS=1", "HTTP_X_FOO=operator"]
        );
    }

    #[cfg(unix)]
    #[test]
    fn the_server_name_is_the_requested_host() {
        let variables = variables_received(&[("host", "a.example.com:8080")]);
        assert!(
            variables
                .lines()
                .any(|line| line == "SERVER_NAME=a.example.com")
        );
        assert!(
            variables
                .lines()
                .any(|line| line == "SERVER_SOFTWARE=Ferric")
        );
    }

    // Requirement: RFC 3875 section 4.1.18, a script does not get the password that Ferric checked
    // itself, unless `pass_authorization` asks for it. `AUTH_TYPE` and `REMOTE_USER` name the user.
    #[cfg(unix)]
    #[test]
    fn a_checked_password_does_not_reach_the_program() {
        use ferric_core::config::ServerConfigurationValue::Boolean;
        use ferric_http::credentials::AcceptedCredentials;

        for (is_checked, passes, expected) in [
            (true, false, vec!["AUTH_TYPE=Basic", "REMOTE_USER=alice"]),
            (
                true,
                true,
                vec![
                    "AUTH_TYPE=Basic",
                    "HTTP_AUTHORIZATION=Basic YTpi",
                    "REMOTE_USER=alice",
                ],
            ),
            (false, false, vec!["HTTP_AUTHORIZATION=Basic YTpi"]),
        ] {
            let variables = variables_received_after(
                &[
                    ("authorization", "Basic YTpi"),
                    ("proxy-authorization", "Basic YTpi"),
                ],
                |ctx| {
                    set_nested(
                        ctx,
                        "cgi",
                        "pass_authorization",
                        Some(Boolean(passes, None)),
                    );
                    if is_checked {
                        ctx.http.auth_user = Some("alice".to_owned());
                        ctx.http
                            .insert::<AcceptedCredentials>(http::header::AUTHORIZATION);
                    }
                },
            );
            let mut received: Vec<_> = variables
                .lines()
                .filter(|line| line.contains("AUTH") || line.starts_with("REMOTE_USER="))
                .collect();
            received.sort_unstable();
            assert_eq!(received, expected);
        }
    }

    // Requirement: a script can open the files that its variables name, also when a link leads to a
    // path that is not UTF-8. Other systems do not have such paths everywhere.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_path_that_is_not_utf_8_reaches_the_program() {
        use std::os::unix::ffi::OsStrExt;

        use http_body_util::BodyExt;

        let program = "#!/bin/sh\nprintf 'Content-Type: text/plain\\n\\n'\n\
                       for path in \"$SCRIPT_FILENAME\" \"$DOCUMENT_ROOT$SCRIPT_NAME\"; do\n\
                       [ -f \"$path\" ] && printf 'found '\ndone\n";
        let (root, mut ctx) = program_request(program, http::Method::GET, &[]);
        let directory = root.path().join(std::ffi::OsStr::from_bytes(b"caf\xe9"));
        std::fs::create_dir(&directory).unwrap();
        std::fs::rename(root.path().join("cgi-bin"), directory.join("cgi-bin")).unwrap();
        std::os::unix::fs::symlink(&directory, root.path().join("link")).unwrap();
        // The dots make the server look up the real path.
        ctx.file_root = root.path().join("link/../link");
        ctx.file_path = ctx.file_root.join("cgi-bin/env.cgi");
        let output = zincio::RuntimeBuilder::new()
            .enable_timer(true)
            .build()
            .unwrap()
            .block_on(async move {
                let body = start(&mut ctx).await.into_body();
                body.collect().await.unwrap().to_bytes()
            });
        assert_eq!(output, "found found ");
    }

    // Requirement: a script gets no variable of the server's own environment, which can hold
    // secrets, except for the ones that programs need to run at all.
    #[cfg(unix)]
    #[test]
    fn the_environment_of_the_server_stays_private() {
        let variables = variables_received(&[]);
        let value = |name: &str| {
            let mut lines = variables.lines();
            lines.find_map(|line| line.strip_prefix(name)?.strip_prefix('='))
        };
        // Cargo sets this one for each test.
        assert!(std::env::var_os("CARGO_MANIFEST_DIR").is_some());
        assert_eq!(value("CARGO_MANIFEST_DIR"), None);
        assert_eq!(value("PATH"), std::env::var("PATH").ok().as_deref());
        assert_eq!(value("HTTP_X_FOO"), Some("operator"));
        assert_eq!(value("GATEWAY_INTERFACE"), Some("CGI/1.1"));
    }

    #[cfg(unix)]
    #[test]
    fn a_client_cannot_change_a_configured_variable() {
        let variables = variables_received(&[("x-foo", "client")]);
        assert!(variables.lines().any(|line| line == "HTTP_X_FOO=operator"));
    }
}
