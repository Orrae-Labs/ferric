//! Requests through the whole handler: routing, prefix stripping, pipelines
//! and the error-scoped rerun, for configurations written as an operator would.

use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use ferric_core::config::ServerConfigurationValue;
use ferric_core::pipeline::{Pipeline, PipelineError, Stage, StageOutcome};
use ferric_http::background::BackgroundRequest;
use ferric_http::span::HttpContextSpanExt;
use ferric_http::{HttpContext, HttpErrorContext, HttpFileContext, HttpResponse};
use ferric_observability::{
    AccessVisitor, CompositeEventSink, Event, EventSink, LevelStore, TraceAttributeValue,
    TraceEvent,
};
use ferric_tls::config::TlsClientAuthConfig;
use http::Response;
use http_body_util::{BodyExt, Empty, Full};
use parking_lot::Mutex;

use super::pipeline::BACKGROUND_REQUESTS;
use super::{ConnectionSecurity, RequestHandlerInput, Upload, request_handler};
use crate::client_auth::{HostPolicies, PolicyReader, PolicySource};
use crate::config::testing::{http_hosts, parse};
use crate::config::{HttpTraceSettings, ThreeStageResolver, prepare_host_config};
use crate::stages::HttpsRedirectStage;

/// Records the request path that every pipeline run sees, as a backend would
/// receive it.
struct RecordPath(Arc<Mutex<Vec<String>>>);

#[async_trait(?Send)]
impl Stage<HttpContext> for RecordPath {
    fn name(&self) -> &'static str {
        "test_record_path"
    }

    async fn run(&self, ctx: &mut HttpContext) -> Result<StageOutcome, PipelineError> {
        let path = ctx.req.as_ref().unwrap().uri().path().to_string();
        self.0.lock().push(path);
        Ok(StageOutcome::Continue)
    }
}

/// Records the `traceparent` that a backend would receive.
struct RecordTrace(Arc<Mutex<Option<String>>>);

#[async_trait(?Send)]
impl Stage<HttpContext> for RecordTrace {
    fn name(&self) -> &'static str {
        "test_record_trace"
    }

    async fn run(&self, ctx: &mut HttpContext) -> Result<StageOutcome, PipelineError> {
        let context = ctx.get::<ferric_http::trace_context::TraceContextKey>();
        *self.0.lock() = context.map(ferric_http::trace_context::format_traceparent);
        Ok(StageOutcome::Continue)
    }
}

/// Answers with the status of the `test_status` directive, standing in for a
/// stage that protects a location. With `test_take`, it uses the request up, as
/// a proxy does.
struct Guard;

#[async_trait(?Send)]
impl Stage<HttpContext> for Guard {
    fn name(&self) -> &'static str {
        "test_guard"
    }

    async fn run(&self, ctx: &mut HttpContext) -> Result<StageOutcome, PipelineError> {
        let status = ctx
            .configuration
            .get_value("test_status", true)
            .and_then(ServerConfigurationValue::as_number);
        let Some(status) = status else {
            return Ok(StageOutcome::Continue);
        };
        if ctx.configuration.get_flag("test_take", true) {
            ctx.req = None;
        }
        ctx.res = Some(HttpResponse::BuiltinError(
            u16::try_from(status).unwrap(),
            None,
        ));
        Ok(StageOutcome::Stop)
    }
}

/// Reads the body where `test_upload` is set, and then waits forever for what it
/// names, `backend` or nothing.
struct WaitAfterUpload;

#[async_trait(?Send)]
impl Stage<HttpContext> for WaitAfterUpload {
    fn name(&self) -> &'static str {
        "test_upload"
    }

    async fn run(&self, ctx: &mut HttpContext) -> Result<StageOutcome, PipelineError> {
        let Some(waits_for) = ctx.configuration.get_value("test_upload", true) else {
            return Ok(StageOutcome::Continue);
        };
        ctx.waits_for_backend = waits_for.as_str() == Some("backend");
        let body = ctx.req.take().unwrap().into_body();
        body.collect().await.unwrap();
        std::future::pending().await
    }
}

/// Learns who the client is, and then waits forever where `test_wait` is set.
/// It records the status that it is told on a cancellation.
struct Wait(Arc<Mutex<Vec<u16>>>);

#[async_trait(?Send)]
impl Stage<HttpContext> for Wait {
    fn name(&self) -> &'static str {
        "test_wait"
    }

    async fn run(&self, ctx: &mut HttpContext) -> Result<StageOutcome, PipelineError> {
        if ctx.configuration.get_flag("test_wait", true) {
            ctx.auth_user = Some("alice".to_string());
            ctx.remote_address = Some("203.0.113.9:1".parse().unwrap());
            std::future::pending::<()>().await;
        }
        Ok(StageOutcome::Continue)
    }

    fn cancelled(&self, ctx: &mut HttpContext) {
        if let Some(HttpResponse::BuiltinError(status, _)) = ctx.res {
            self.0.lock().push(status);
        }
    }
}

/// Keeps the access log as `user ip status` lines, and the names of the metrics.
#[derive(Default)]
struct Recorder {
    lines: Mutex<Vec<String>>,
    metrics: Mutex<Vec<&'static str>>,
    levels: Arc<LevelStore>,
    has_traces: bool,
    /// The spans that have started and not ended.
    open_spans: Mutex<Vec<(String, String)>>,
    ended_spans: Mutex<Vec<String>>,
    /// The spans with the attribute `test.code`, and its value.
    codes: Mutex<Vec<(String, i64)>>,
}

impl EventSink for Recorder {
    fn emit(&self, event: Event) {
        match event {
            Event::Access(access) => {
                let mut line = Line::default();
                access.visit(&mut line);
                let Line { user, ip, status } = line;
                self.lines.lock().push(format!("{user} {ip} {status}"));
            }
            Event::Metric(metric) => self.metrics.lock().push(metric.name),
            Event::Trace(TraceEvent::StartSpan { key, name, .. }) => {
                self.open_spans
                    .lock()
                    .push((key.into_owned(), name.into_owned()));
            }
            Event::Trace(TraceEvent::EndSpan {
                key,
                name,
                attributes,
                ..
            }) => {
                let span = (key.into_owned(), name.into_owned());
                for (attribute, value) in attributes {
                    if let ("test.code", TraceAttributeValue::I64(code)) = (attribute, value) {
                        self.codes.lock().push((span.1.clone(), code));
                    }
                }
                self.open_spans.lock().retain(|open| *open != span);
                self.ended_spans.lock().push(span.1);
            }
            Event::Log(_) => {}
        }
    }

    fn processes_traces(&self) -> bool {
        self.has_traces
    }

    fn processes_access(&self) -> bool {
        true
    }

    fn levels(&self) -> Option<&Arc<LevelStore>> {
        Some(&self.levels)
    }
}

#[derive(Default)]
struct Line {
    user: String,
    ip: String,
    status: u64,
}

impl AccessVisitor for Line {
    fn field_string(&mut self, name: &str, value: &str) {
        match name {
            "auth_user" => self.user = value.to_string(),
            "client_ip" => self.ip = value.to_string(),
            _ => {}
        }
    }

    fn field_u64(&mut self, name: &str, value: u64) {
        if name == "status" {
            self.status = value;
        }
    }

    fn field_f64(&mut self, _name: &str, _value: f64) {}

    fn field_bool(&mut self, _name: &str, _value: bool) {}
}

/// Prepends the `test_rewrite` value to the request path.
struct Rewrite;

#[async_trait(?Send)]
impl Stage<HttpContext> for Rewrite {
    fn name(&self) -> &'static str {
        "test_rewrite"
    }

    async fn run(&self, ctx: &mut HttpContext) -> Result<StageOutcome, PipelineError> {
        if let Some(prefix) = ctx
            .configuration
            .get_value("test_rewrite", true)
            .and_then(|value| value.as_str())
        {
            let request = ctx.req.as_mut().unwrap();
            *request.uri_mut() = format!("{prefix}{}", request.uri().path()).parse().unwrap();
        }
        Ok(StageOutcome::Continue)
    }
}

/// Answers 200 for every request that resolves to a file.
struct ServeFile;

#[async_trait(?Send)]
impl Stage<HttpFileContext> for ServeFile {
    fn name(&self) -> &'static str {
        "test_serve_file"
    }

    async fn run(&self, ctx: &mut HttpFileContext) -> Result<StageOutcome, PipelineError> {
        ctx.http.res = Some(HttpResponse::Custom(Response::new(
            Full::from("file").map_err(|e| match e {}).boxed_unsync(),
        )));
        Ok(StageOutcome::Stop)
    }
}

struct TestServer {
    pipeline: Pipeline<HttpContext>,
    file_pipeline: Pipeline<HttpFileContext>,
    error_pipeline: Pipeline<HttpErrorContext>,
    before_tls_pipeline: Pipeline<HttpContext>,
    resolver: ThreeStageResolver,
    seen_paths: Arc<Mutex<Vec<String>>>,
    seen_trace: Arc<Mutex<Option<String>>>,
    trace_settings: Arc<HttpTraceSettings>,
    timeout: Option<std::time::Duration>,
    cancelled: Arc<Mutex<Vec<u16>>>,
    recorder: Arc<Recorder>,
}

impl TestServer {
    fn new(config: &str) -> Self {
        let configuration = parse(config);
        let hosts = http_hosts(&configuration);
        let mut client_auth = HostPolicies::default();
        for (filters, block) in &hosts {
            let tls = block
                .directives
                .get("tls")
                .and_then(|entries| entries.last()?.children.clone())
                .unwrap_or_default();
            let policy = PolicyReader::default()
                .policy(TlsClientAuthConfig::from_config(&tls).unwrap(), String::new);
            client_auth.insert(filters, PolicySource::Stated(policy));
        }
        let seen_paths = Arc::new(Mutex::new(Vec::new()));
        let seen_trace = Arc::default();
        let cancelled = Arc::new(Mutex::new(Vec::new()));
        Self {
            pipeline: Pipeline::new()
                .add_stage(Arc::new(Rewrite))
                .add_stage(Arc::new(RecordPath(Arc::clone(&seen_paths))))
                .add_stage(Arc::new(RecordTrace(Arc::clone(&seen_trace))))
                .add_stage(Arc::new(Guard))
                .add_stage(Arc::new(WaitAfterUpload))
                .add_stage(Arc::new(Wait(Arc::clone(&cancelled)))),
            file_pipeline: Pipeline::new().add_stage(Arc::new(ServeFile)),
            error_pipeline: Pipeline::new(),
            before_tls_pipeline: Pipeline::new().add_stage(Arc::new(HttpsRedirectStage)),
            resolver: ThreeStageResolver::from_prepared_with_global(
                prepare_host_config(hosts).unwrap(),
                configuration.global_config,
                client_auth,
            ),
            seen_paths,
            seen_trace,
            trace_settings: Arc::default(),
            timeout: None,
            cancelled,
            recorder: Arc::default(),
        }
    }

    /// Requests `path` and returns the status and the paths the pipeline runs
    /// saw.
    #[expect(
        clippy::future_not_send,
        reason = "stages are `async_trait(?Send)`; the tests run on a current-thread runtime"
    )]
    async fn get(&self, path: &str) -> (u16, Vec<String>) {
        let request = http::Request::get(path)
            .header(http::header::HOST, "localhost")
            .body(Empty::new().map_err(|e| match e {}).boxed_unsync())
            .unwrap();
        self.request(request, &ConnectionSecurity::Cleartext, None)
            .await
    }

    #[expect(
        clippy::future_not_send,
        reason = "stages are `async_trait(?Send)`; the tests run on a current-thread runtime"
    )]
    async fn request<B>(
        &self,
        request: http::Request<B>,
        security: &ConnectionSecurity,
        https_port: Option<u16>,
    ) -> (u16, Vec<String>)
    where
        B: http_body::Body<Data = Bytes, Error = std::io::Error> + Send + Unpin + 'static,
    {
        self.seen_paths.lock().clear();
        let response = self.respond(request, security, https_port).await;
        let seen_paths = std::mem::take(&mut *self.seen_paths.lock());
        (response.status().as_u16(), seen_paths)
    }

    /// The page for `/` on `host`.
    #[expect(
        clippy::future_not_send,
        reason = "stages are `async_trait(?Send)`; the tests run on a current-thread runtime"
    )]
    async fn error_page(&self, host: &str) -> String {
        let request = http::Request::get("/")
            .header(http::header::HOST, host)
            .body(Empty::new().map_err(|e| match e {}).boxed_unsync())
            .unwrap();
        let response = self
            .respond(request, &ConnectionSecurity::Cleartext, None)
            .await;
        let page = response.into_body().collect().await.unwrap().to_bytes();
        String::from_utf8_lossy(&page).into_owned()
    }

    #[expect(
        clippy::future_not_send,
        reason = "stages are `async_trait(?Send)`; the tests run on a current-thread runtime"
    )]
    async fn respond<B>(
        &self,
        request: http::Request<B>,
        security: &ConnectionSecurity,
        https_port: Option<u16>,
    ) -> Response<super::ResponseBody>
    where
        B: http_body::Body<Data = Bytes, Error = std::io::Error> + Send + Unpin + 'static,
    {
        let hostname = request.headers().get(http::header::HOST);
        let hostname = Some(
            hostname
                .map_or("localhost", |host| host.to_str().unwrap())
                .to_owned(),
        );
        let (request, upload) = Upload::watch(request);
        request_handler(
            request,
            RequestHandlerInput {
                pipeline: &self.pipeline,
                file_pipeline: &self.file_pipeline,
                error_pipeline: &self.error_pipeline,
                config_resolver: &self.resolver,
                local_address: Some("127.0.0.1:80".parse().unwrap()),
                remote_address: Some("127.0.0.1:12345".parse().unwrap()),
                unix_socket_path: None,
                hostname,
                security,
                before_tls_pipeline: &self.before_tls_pipeline,
                http3_client_auth: None,
                https_port,
                listener_port: None,
                events: CompositeEventSink::new(vec![self.recorder.clone()]),
                timeout_duration: self.timeout,
                upload,
                host_control_plane_metadata: None,
                host_control_plane_span_links: None,
                trace_settings: Arc::clone(&self.trace_settings),
            },
        )
        .await
        .unwrap()
    }
}

/// A web root with an empty file for each of `files`, and its path quoted for
/// a configuration file.
fn web_root(files: &[&str]) -> (tempfile::TempDir, String) {
    let root = tempfile::tempdir().unwrap();
    for file in files {
        let path = root.path().join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, b"").unwrap();
    }
    let quoted = format!("{:?}", root.path().display().to_string());
    (root, quoted)
}

// Requirement: the error-scoped rerun handles the same path as the first run.
// Stripping the location prefix again would turn `/a/nope/admin/s.txt` into
// `/admin/s.txt` and serve the file that `/a/admin` protects.
#[tokio::test(flavor = "current_thread")]
async fn error_rerun_strips_the_location_prefix_once() {
    let (_dir, root) = web_root(&["admin/s.txt"]);
    let server = TestServer::new(&format!(
        "*:80 {{
            root {root}
            location /a {{
                handle_error 404 {{
                    test_marker
                }}
            }}
            location /a/admin {{
                test_status 401
            }}
        }}"
    ));

    assert_eq!(
        server.get("/a/admin/s.txt").await,
        (401, vec!["/s.txt".to_string()])
    );
    assert_eq!(
        server.get("/a/nope/admin/s.txt").await,
        (
            404,
            vec![
                "/nope/admin/s.txt".to_string(),
                "/nope/admin/s.txt".to_string()
            ]
        )
    );
}

// Requirement: a `handle_error` block applies with and without a status code,
// also when the stage that failed has used the request up.
#[tokio::test(flavor = "current_thread")]
async fn error_blocks_apply_after_the_request_is_used_up() {
    for block in ["handle_error 502", "handle_error"] {
        let server = TestServer::new(&format!(
            "*:80 {{
                test_status 502
                test_take
                {block} {{
                    test_status 503
                }}
            }}"
        ));
        let paths = vec!["/a".to_string(), "/a".to_string()];
        assert_eq!(server.get("/a").await, (503, paths), "{block}");
    }
}

// Requirement: `request.host` is the host that the request names, not the name
// of the block that answers.
#[tokio::test(flavor = "current_thread")]
async fn the_request_host_is_the_one_that_the_client_names() {
    let server = TestServer::new(
        "*:80 {
            admin_email \"<{{request.host}}>\"
            test_status 500
        }
        *.example.com:80 {
            admin_email \"<{{request.host}}>\"
            test_status 500
        }",
    );
    for host in ["a.example.com", "other.example"] {
        let page = server.error_page(host).await;
        assert!(page.contains(&format!("&lt;{host}&gt;")), "{host}: {page}");
    }
}

// Requirement: `admin_email` supports interpolation, also of request variables.
#[tokio::test(flavor = "current_thread")]
async fn the_admin_email_can_have_request_variables() {
    let server = TestServer::new(
        "*:80 {
            admin_email \"admin@{{request.header.host}}\"
            test_status 500
        }",
    );
    let page = server.error_page("a.example").await;
    assert!(page.contains("admin@a.example"), "{page}");
}

// Requirement: a rewrite that both runs apply starts from the request path in
// each of them.
#[tokio::test(flavor = "current_thread")]
async fn error_rerun_starts_from_the_path_before_rewrites() {
    let server = TestServer::new(
        "*:80 {
            location /a {
                test_rewrite /app/v2
                handle_error 404 {
                    test_marker
                }
            }
        }",
    );

    assert_eq!(
        server.get("/a/x").await,
        (404, vec!["/app/v2/x".to_string(), "/app/v2/x".to_string()])
    );
}

// Requirement: spellings of one path are one location. The later block must
// not replace the earlier one and its protection.
#[tokio::test(flavor = "current_thread")]
async fn spellings_of_one_location_are_merged() {
    for (first, second) in [
        ("/admin", "/admin/"),
        ("/admin/", "/admin"),
        ("/a/b", "a//b/"),
    ] {
        for (first_directive, second_directive) in [
            ("test_status 401", "test_marker"),
            ("test_marker", "test_status 401"),
        ] {
            let server = TestServer::new(&format!(
                "*:80 {{
                    location {first} {{
                        {first_directive}
                    }}
                    location {second} {{
                        {second_directive}
                    }}
                }}"
            ));
            let (status, _) = server.get(&format!("{first}/x")).await;
            assert_eq!(status, 401, "{first} {second} {first_directive}");
        }
    }
}

// Requirement: a dot segment behind an encoded slash cannot take a request
// past the location that guards the path, neither to a file nor to a backend.
#[tokio::test(flavor = "current_thread")]
async fn encoded_dot_segments_do_not_bypass_a_location() {
    let (_dir, root) = web_root(&["admin/s.txt"]);
    let server = TestServer::new(&format!(
        "*:80 {{
            root {root}
            location /admin {{
                test_status 401
            }}
        }}"
    ));

    for path in [
        "/x/..%2Fadmin/s.txt",
        "/x%2F..%2Fadmin/s.txt",
        "/%2e%2e%2fadmin/s.txt",
    ] {
        assert_eq!(server.get(path).await, (400, Vec::new()), "{path}");
    }
    // These name `/admin/s.txt`, so the guard answers.
    for path in [
        "/x/%2e%2e/admin/s.txt",
        "/x%2Fy/../admin/s.txt",
        "/%2Fadmin/s.txt",
    ] {
        let (status, _) = server.get(path).await;
        assert_eq!(status, 401, "{path}");
    }
}

// Requirement: the path left after stripping the location prefix is the part
// that was routed below it.
#[tokio::test(flavor = "current_thread")]
async fn encoded_dot_segments_do_not_shift_the_stripped_prefix() {
    let server = TestServer::new(
        "*:80 {
            location /a {
                test_marker
                location /admin {
                    test_status 401
                }
            }
        }",
    );

    assert_eq!(
        server.get("/a/admin/%2e%2e/../a/x").await,
        (404, vec!["/x".to_string()])
    );
}

// Requirement: an encoded slash behind the location's name does not take the
// next part of the path away with the prefix. `/a%2Fx/admin` is `/a/x/admin`,
// so it must not reach `/admin` below `/a`.
#[tokio::test(flavor = "current_thread")]
async fn encoded_slash_after_the_location_does_not_shift_the_path() {
    let (_dir, root) = web_root(&["admin/s.txt"]);
    let config = |http: &str| {
        format!(
            "{{
                http {{
                    {http}
                }}
            }}
            *:80 {{
                root {root}
                location /a {{
                    location /admin {{
                        test_status 401
                    }}
                }}
            }}"
        )
    };
    for http in ["url_sanitize", "url_sanitize false"] {
        let server = TestServer::new(&config(http));
        for path in ["/a/admin/s.txt", "/a%2Fadmin/s.txt", "/a/%2Fadmin/s.txt"] {
            let (status, _) = server.get(path).await;
            assert_eq!(status, 401, "{path} {http}");
        }
        assert_eq!(
            server.get("/a%2Fx/admin/s.txt").await,
            (404, vec!["/x/admin/s.txt".to_string()]),
            "{http}"
        );
    }
    let server = TestServer::new(&config("url_sanitize false"));
    assert_eq!(
        server.get("//a/admin/s.txt").await,
        (401, vec!["/s.txt".to_string()])
    );
    let (status, _) = server.get("/admin/../a/x/s.txt").await;
    assert_eq!(status, 404);
}

// Requirement: a location guards its path in every spelling, whichever the
// configuration uses.
#[tokio::test(flavor = "current_thread")]
async fn encoded_characters_do_not_bypass_a_location() {
    let (_dir, root) = web_root(&["a+b/s.txt", "a b/s.txt", "\u{17c}@/s.txt", "100%/s.txt"]);
    for (locations, requests) in [
        (
            vec!["/a+b", "/a%2Bb", "/%61+b"],
            vec!["/a+b", "/a%2Bb", "/a%2bb", "/%61%2Bb"],
        ),
        (vec!["/a b", "/a%20b"], vec!["/a%20b", "/%61%20b"]),
        (
            vec!["/\u{17c}@", "/%C5%BC@", "/%c5%bc%40"],
            vec!["/%C5%BC@", "/%c5%bc%40"],
        ),
        (vec!["/100%", "/100%25"], vec!["/100%25", "/10%30%25"]),
    ] {
        for location in locations {
            let server = TestServer::new(&format!(
                "*:80 {{
                    root {root}
                    location \"{location}\" {{
                        test_status 401
                    }}
                }}"
            ));
            for request in &requests {
                let (status, seen) = server.get(&format!("{request}/s.txt")).await;
                assert_eq!(status, 401, "{location} {request}");
                assert_eq!(seen, ["/s.txt"], "{location} {request}");
            }
        }
    }
}

// Requirement: an `if` block that guards a path applies to every spelling that
// reaches the file.
#[tokio::test(flavor = "current_thread")]
async fn encoded_characters_do_not_bypass_a_path_condition() {
    let (_dir, root) = web_root(&["admin/s.txt"]);
    let server = TestServer::new(&format!(
        r#"
match admin {{
    request.uri.path ~ "^/admin(/|$)"
}}

*:80 {{
    root {root}
    if admin {{
        test_status 401
    }}
}}
"#
    ));

    for path in [
        "/admin/s.txt",
        "/%61dmin/s.txt",
        "/%2Fadmin/s.txt",
        "/%2F%2fadmin/s.txt",
        "/admin%2Fs.txt",
        // The path is not UTF-8, so it names no file, but a backend may use it.
        "/%61dmin/%FF",
    ] {
        let (status, _) = server.get(path).await;
        assert_eq!(status, 401, "{path}");
    }
}

// Requirement: an `if` guard on the path covers the requests that a `location`
// for the path covers, also when the backend gets the path as it was sent.
#[tokio::test(flavor = "current_thread")]
async fn path_conditions_agree_with_locations() {
    for sanitize in [true, false] {
        for guard in [
            "match guarded {
                request.uri.path ~ \"^/admin(/|$)\"
            }
            if guarded {
                test_status 403
            }",
            "location /admin {
                test_status 403
            }",
        ] {
            let server = TestServer::new(&format!(
                "{{
                    http {{
                        url_sanitize {sanitize}
                        url_reject_backslash false
                    }}
                }}
                *:80 {{
                    {guard}
                }}"
            ));
            for (path, status) in [
                ("/admin", 403),
                ("/admin/x", 403),
                ("/%61dmin", 403),
                ("//admin", 403),
                ("/./admin", 403),
                ("/x/../admin", 403),
                ("/x/%2e%2e/admin", 403),
                ("/%2Fadmin", 403),
                ("/admin%2Fx", 403),
                ("/admin%5Cx", 403),
                ("/admin/../x", 404),
                ("/administrator", 404),
            ] {
                assert_eq!(
                    server.get(path).await.0,
                    status,
                    "{path}, url_sanitize {sanitize}, {guard}"
                );
            }
        }
    }
}

// Requirement: a connection whose handshake did not do the host's client
// authentication reaches nothing of that host.
#[tokio::test(flavor = "current_thread")]
async fn misdirected_requests_reach_no_stage() {
    let (_dir, root) = web_root(&["s.txt"]);
    let handshake = |peer_identity| ConnectionSecurity::Tls {
        server_name: None,
        client_auth: Arc::default(),
        peer_identity,
        params: None,
    };
    let server = TestServer::new(&format!(
        "*:80 {{\n root {root}\n tls {{\n client_auth\n client_auth_ca webpki\n }}\n}}
         localhost:80 {{\n root {root}\n tls {{\n client_auth\n client_auth_ca webpki\n }}\n}}"
    ));
    let certificate = vec![rustls::pki_types::CertificateDer::from(vec![1])];
    let matching = |peer_identity| ConnectionSecurity::Tls {
        server_name: None,
        client_auth: server.resolver.client_auth(None, "localhost").unwrap(),
        peer_identity,
        params: None,
    };

    let request = http::Request::get("/s.txt")
        .body(Empty::new().map_err(|e| match e {}).boxed_unsync())
        .unwrap();
    let security = matching(Some(certificate.clone()));
    assert_eq!(server.request(request, &security, None).await.0, 200);
    for security in [
        handshake(None),
        handshake(Some(certificate)),
        matching(None),
    ] {
        for path in ["/s.txt", "/nope", "/..%2f"] {
            let request = http::Request::get(path)
                .body(Empty::new().map_err(|e| match e {}).boxed_unsync())
                .unwrap();
            assert_eq!(
                server.request(request, &security, None).await,
                (421, vec![]),
                "{path} {security:?}"
            );
        }
    }
}

// Requirement: on every protocol, a request whose host is not a valid authority
// gets 400 and reaches no stage.
#[tokio::test(flavor = "current_thread")]
async fn requests_with_an_invalid_host_are_refused() {
    let (_dir, root) = web_root(&["s.txt"]);
    let server = TestServer::new(&format!("*:80 {{\n root {root}\n}}"));

    for version in [
        http::Version::HTTP_10,
        http::Version::HTTP_11,
        http::Version::HTTP_2,
        http::Version::HTTP_3,
    ] {
        for (uri, host, status) in [
            ("/s.txt", "localhost", 200),
            ("/s.txt", "localhost/admin", 400),
            ("http://user@localhost/s.txt", "localhost", 400),
        ] {
            let request = http::Request::get(uri)
                .version(version)
                .header(http::header::HOST, host)
                .body(Empty::new().map_err(|e| match e {}).boxed_unsync())
                .unwrap();
            let (actual, seen_paths) = server
                .request(request, &ConnectionSecurity::Cleartext, None)
                .await;
            assert_eq!(actual, status, "{version:?} {uri} {host}");
            assert_eq!(seen_paths.is_empty(), status == 400, "{version:?} {uri}");
        }
    }
}

// Requirement: an HTTP/2 or HTTP/3 request says which host it is for (RFC 9110
// section 7.2, RFC 9114 section 4.3.1), like one over HTTP/1.1, where the
// connection refuses it. HTTP/1.0 has no such rule.
#[tokio::test(flavor = "current_thread")]
async fn requests_without_a_host_are_refused() {
    let (_dir, root) = web_root(&["s.txt"]);
    let server = TestServer::new(&format!("*:80 {{\n root {root}\n}}"));
    for (version, uri, status) in [
        (http::Version::HTTP_10, "/s.txt", 200),
        (http::Version::HTTP_2, "/s.txt", 400),
        (http::Version::HTTP_3, "/s.txt", 400),
        (http::Version::HTTP_2, "http://localhost/s.txt", 200),
        (http::Version::HTTP_3, "http://localhost/s.txt", 200),
    ] {
        let request = http::Request::get(uri)
            .version(version)
            .body(Empty::new().map_err(|e| match e {}).boxed_unsync())
            .unwrap();
        let (actual, seen_paths) = server
            .request(request, &ConnectionSecurity::Cleartext, None)
            .await;
        assert_eq!(actual, status, "{version:?} {uri}");
        assert_eq!(seen_paths.is_empty(), status == 400, "{version:?} {uri}");
    }
}

// Requirement: without TLS, a host that authenticates its clients in the TLS
// handshake answers with the redirect or not at all, whatever the request and
// the configuration say about HTTPS.
#[tokio::test(flavor = "current_thread")]
async fn hosts_with_client_auth_are_not_served_without_tls() {
    let (_dir, root) = web_root(&["s.txt"]);
    let trust = "client_ip_from_header x-forwarded-for {\n trusted_proxy 127.0.0.1\n}";
    let redirecting = TestServer::new(&format!(
        "*:80 {{\n root {root}\n {trust}\n tls {{\n client_auth\n client_auth_ca webpki\n }}\n}}"
    ));
    let not_redirecting = TestServer::new(&format!(
        "*:80 {{\n root {root}\n {trust}\n https_redirect false\n tls {{\n client_auth\n client_auth_ca webpki\n }}\n}}"
    ));

    let cases = [
        ("GET", "/s.txt", None, Some(443), 308, 421),
        ("GET", "/nope", None, Some(443), 308, 421),
        ("GET", "/s.txt", Some("https"), Some(443), 421, 421),
        ("GET", "/s.txt", Some("HTTPS"), Some(443), 421, 421),
        ("GET", "/s.txt", Some("http"), Some(443), 308, 421),
        ("GET", "/s.txt", None, None, 421, 421),
        ("GET", "/s.txt", None, Some(80), 421, 421),
        ("OPTIONS", "*", Some("https"), Some(443), 421, 421),
        (
            "CONNECT",
            "localhost:80",
            Some("https"),
            Some(443),
            421,
            421,
        ),
    ];
    for (method, target, forwarded_proto, https_port, redirecting_status, status) in cases {
        for (server, expected) in [
            (&redirecting, redirecting_status),
            (&not_redirecting, status),
        ] {
            let mut request = http::Request::builder()
                .method(method)
                .uri(target)
                .header(http::header::HOST, "localhost");
            if let Some(proto) = forwarded_proto {
                request = request.header("x-forwarded-proto", proto);
            }
            let request = request
                .body(Empty::new().map_err(|e| match e {}).boxed_unsync())
                .unwrap();
            assert_eq!(
                server
                    .request(request, &ConnectionSecurity::Cleartext, https_port)
                    .await,
                (expected, vec![]),
                "{method} {target}, X-Forwarded-Proto {forwarded_proto:?}, port {https_port:?}"
            );
        }
    }
}

// Requirement: `remote.ip` is the address that a trusted proxy reports in every
// condition, wherever the directive for it is, also when an error is handled.
#[tokio::test(flavor = "current_thread")]
async fn conditions_see_the_client_ip_that_a_trusted_proxy_reports() {
    let (_dir, root) = web_root(&["s.txt"]);
    let trust = |proxy: &str| {
        format!("client_ip_from_header x-forwarded-for {{\n trusted_proxy {proxy}\n }}")
    };
    // The blocks with the directive, the client IP in the header, and the
    // status. The peer is 127.0.0.1.
    let (trusted, other) = (trust("127.0.0.1"), trust("192.0.2.50"));
    let cases = [
        (["", "", ""], "203.0.113.5", 200),
        ([&trusted, "", ""], "203.0.113.5", 403),
        (["", &trusted, ""], "203.0.113.5", 403),
        (["", "", &trusted], "203.0.113.5", 403),
        (["", &trusted, &other], "203.0.113.5", 200),
        (["", &other, ""], "203.0.113.5", 200),
        // The address of the proxy, sent by a client.
        (["", &trusted, ""], "127.0.0.1, 203.0.113.5", 403),
        (["", &trusted, ""], "127.0.0.1", 200),
    ];
    for ([global, host, location], forwarded_for, status) in cases {
        let server = TestServer::new(&format!(
            "{{\n {global}\n}}
             match internal {{\n remote.ip == \"127.0.0.1\"\n}}
             *:80 {{
                 root {root}
                 {host}
                 location /a {{\n {location}\n}}
                 if_not internal {{\n test_status 403\n}}
             }}"
        ));
        let request = || {
            http::Request::get("/a/s.txt")
                .header("x-forwarded-for", forwarded_for)
                .body(Empty::new().map_err(|e| match e {}).boxed_unsync())
                .unwrap()
        };
        let answer = server.request(request(), &ConnectionSecurity::Cleartext, None);
        let context = format!("{global:?} {host:?} {location:?} {forwarded_for}");
        assert_eq!(answer.await.0, status, "{context}");
    }
}

// Requirement: a CONNECT runs through the pipeline, over HTTP/3 as over HTTP/2.
// The page of the pipeline is no tunnel, so the client must not take it for one.
#[tokio::test(flavor = "current_thread")]
async fn a_page_does_not_answer_a_connect() {
    let server = TestServer::new("*:80 {\ntest_status 200\n}");
    for version in [http::Version::HTTP_2, http::Version::HTTP_3] {
        let request = http::Request::connect("example.com:443")
            .version(version)
            .body(Empty::new().map_err(|e| match e {}).boxed_unsync())
            .unwrap();
        let (status, stages) = server
            .request(request, &ConnectionSecurity::Cleartext, None)
            .await;
        assert_eq!((status, stages.len()), (501, 1), "{version:?}");
    }
}

// Requirement: a request that the client cancels is logged and counted once,
// with what is known about it. Its stages learn about it, too.
#[tokio::test(flavor = "current_thread")]
async fn a_cancelled_request_is_logged_counted_and_traced() {
    let (_dir, root) = web_root(&["s.txt"]);
    let mut server = TestServer::new(&format!(
        "*:80 {{\n root {root}\n location /wait {{\n test_wait\n }}\n}}"
    ));
    server.recorder = Arc::new(Recorder {
        has_traces: true,
        ..Recorder::default()
    });

    let levels = Arc::clone(&server.recorder.levels);
    let active_requests = || {
        let readings = levels.readings();
        readings
            .iter()
            .map(|level| (level.metric.name, level.amount))
            .collect::<Vec<_>>()
    };
    let mut waiting = Box::pin(server.get("/wait"));
    let elapsed = tokio::time::timeout(std::time::Duration::from_millis(20), &mut waiting).await;
    assert!(elapsed.is_err(), "the request waits");
    assert_eq!(active_requests(), [("http.server.active_requests", 1)]);
    drop(waiting);
    assert_eq!(active_requests(), [("http.server.active_requests", 0)]);
    assert_eq!(
        std::mem::take(&mut *server.recorder.lines.lock()),
        ["alice 203.0.113.9 499"]
    );
    assert_eq!(std::mem::take(&mut *server.cancelled.lock()), [499]);
    // Inner spans end before the ones around them.
    assert_eq!(*server.recorder.open_spans.lock(), []);
    assert!(
        server.recorder.ended_spans.lock().ends_with(
            &[
                "ferric.stage.test_wait",
                "ferric.pipeline.execute",
                "ferric.request"
            ]
            .map(String::from)
        )
    );
    let cancelled = std::mem::take(&mut *server.recorder.metrics.lock());

    assert_eq!(server.get("/s.txt").await.0, 200);
    assert_eq!(*server.recorder.lines.lock(), ["- 127.0.0.1 200"]);
    assert!(server.cancelled.lock().is_empty());
    assert_eq!(cancelled, *server.recorder.metrics.lock());
    assert_ne!(cancelled, [""; 0]);
}

// Requirement: the sampled flag only changes together with the parent id (W3C Trace Context, section
// 3.2.2.5.1). Without a trace exporter, Ferric passes the parent id of the client on.
#[tokio::test(flavor = "current_thread")]
async fn a_trace_that_ferric_does_not_join_stays_sampled() {
    const TRACE: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-";
    let mut server = TestServer::new("*:80 {\n test_status 204\n}");
    server.trace_settings = Arc::new(HttpTraceSettings {
        trust_request: true,
        ..HttpTraceSettings::default()
    });
    let request = |traceparent: Option<&str>| {
        let request = http::Request::get("/").header("host", "localhost");
        let request = match traceparent {
            Some(traceparent) => request.header("traceparent", traceparent),
            None => request,
        };
        let body = Empty::new().map_err(|never| match never {}).boxed_unsync();
        request.body(body).unwrap()
    };
    let security = ConnectionSecurity::Cleartext;
    for flags in ["01", "00"] {
        let traceparent = format!("{TRACE}{flags}");
        server
            .request(request(Some(&traceparent)), &security, None)
            .await;
        assert_eq!(server.seen_trace.lock().take(), Some(traceparent));
    }
    // Nobody records the span of a trace that Ferric starts itself.
    server.request(request(None), &security, None).await;
    let generated = server.seen_trace.lock().take().unwrap();
    assert!(generated.ends_with("-00"), "{generated}");
}

/// A body that `chunks` arrive of. The rest never comes if `is_complete` is not
/// set.
struct SlowBody {
    chunks: u8,
    is_complete: bool,
}

impl http_body::Body for SlowBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Bytes>, std::io::Error>>> {
        if self.chunks > 0 {
            self.chunks -= 1;
            let frame = http_body::Frame::data(Bytes::from_static(b"chunk"));
            return std::task::Poll::Ready(Some(Ok(frame)));
        }
        if self.is_complete {
            std::task::Poll::Ready(None)
        } else {
            std::task::Poll::Pending
        }
    }
}

// Requirement: 408 says that the request did not arrive completely in time, after which a client may
// repeat it (RFC 9110 section 15.5.9). If a backend was too slow, it is 504 (section 15.6.5), and
// else 503 (section 15.6.4).
#[test]
fn the_status_of_a_timeout_names_who_was_too_slow() {
    let runtime = zincio::RuntimeBuilder::new().enable_timer(true).build();
    runtime.unwrap().block_on(async {
        let (_dir, root) = web_root(&[]);
        let mut server = TestServer::new(&format!(
            "*:80 {{\n root {root}\n location /backend {{\n test_upload backend\n }}\n \
             location /other {{\n test_upload other\n }}\n location /wait {{\n test_wait\n }}\n}}"
        ));
        server.timeout = Some(std::time::Duration::from_millis(20));
        for (path, chunks, is_complete, status) in [
            ("/backend", 2, true, 504),
            ("/backend", 0, true, 504),
            ("/backend", 2, false, 408),
            ("/backend", 0, false, 408),
            ("/other", 1, true, 503),
            ("/other", 1, false, 408),
            // Nobody asked the client for the body, so it is not to blame.
            ("/wait", 1, false, 503),
        ] {
            let body = SlowBody {
                chunks,
                is_complete,
            };
            let request = http::Request::post(path).header("host", "localhost");
            let request = request.body(body).unwrap();
            let received = server.request(request, &ConnectionSecurity::Cleartext, None);
            assert_eq!(received.await.0, status, "{path} {chunks} {is_complete}");
        }
    });
}

/// Puts its error code on its span.
struct NameError;

#[async_trait(?Send)]
impl Stage<HttpErrorContext> for NameError {
    fn name(&self) -> &'static str {
        "test_name_error"
    }

    async fn run(&self, ctx: &mut HttpErrorContext) -> Result<StageOutcome, PipelineError> {
        let code = TraceAttributeValue::I64(i64::from(ctx.error_code));
        ctx.get_span_attributes().insert("test.code", code);
        Ok(StageOutcome::Continue)
    }
}

// Requirement (tracing.md): each stage of the error pipeline has a span, with the attributes
// that it sets, inside the span of the pipeline.
#[tokio::test(flavor = "current_thread")]
async fn stages_of_the_error_pipeline_have_spans() {
    let mut server = TestServer::new("*:80 {\n test_status 404\n}");
    server.error_pipeline = Pipeline::new().add_stage(Arc::new(NameError));
    server.recorder = Arc::new(Recorder {
        has_traces: true,
        ..Recorder::default()
    });
    assert_eq!(server.get("/").await.0, 404);
    assert_eq!(*server.recorder.open_spans.lock(), []);
    let ended = server.recorder.ended_spans.lock().clone();
    let stage = "ferric.stage.test_name_error";
    let position = |name: &str| ended.iter().position(|ended| ended == name);
    assert!(position(stage).is_some(), "{ended:?}");
    assert!(
        position(stage) < position("ferric.pipeline.execute_error"),
        "{ended:?}"
    );
    let codes = server.recorder.codes.lock().clone();
    assert_eq!(codes, [(stage.to_string(), 404)]);
}

/// Answers 200 at once, and has the rest of the pipeline run in the background. It
/// records the status that comes back from there.
struct AnswerFirst(Arc<Mutex<Vec<u16>>>);

#[async_trait(?Send)]
impl Stage<HttpContext> for AnswerFirst {
    fn name(&self) -> &'static str {
        "test_answer_first"
    }

    async fn run(&self, ctx: &mut HttpContext) -> Result<StageOutcome, PipelineError> {
        if ctx.variables.contains_key("in_background") {
            return Ok(StageOutcome::Continue);
        }
        let mut context = ctx.background_get().unwrap();
        let variables = &mut context.variables;
        variables.insert("in_background".to_owned(), String::new());
        ctx.background = Some(Box::new(BackgroundRequest {
            stage: "test_answer_first",
            context,
        }));
        ctx.res = Some(HttpResponse::BuiltinError(200, None));
        Ok(StageOutcome::Stop)
    }

    async fn run_inverse(&self, ctx: &mut HttpContext) -> Result<(), PipelineError> {
        if ctx.variables.contains_key("in_background") {
            // Like a stage that reads the body of a stalled backend.
            if ctx.req.as_ref().unwrap().uri().path() == "/stalls" {
                zincio::time::sleep(std::time::Duration::from_millis(150)).await;
            }
            let status = match &ctx.res {
                None => 404,
                Some(HttpResponse::BuiltinError(status, _)) => *status,
                Some(HttpResponse::Custom(response)) => response.status().as_u16(),
                Some(HttpResponse::Abort) => 0,
            };
            self.0.lock().push(status);
        }
        Ok(())
    }
}

// Requirement: a background request runs the stages after the one that asked for it,
// with the path that the location left, and the file pipeline as any other request. It
// has a time limit for all of it, and doesn't run when too many others do.
// The stages before, such as a rate limit, don't count it, and no access log has it.
#[test]
fn a_background_request_goes_on_from_the_stage_that_asked() {
    let (_dir, root) = web_root(&["s.txt"]);
    for (path, statuses) in [
        ("/a/s.txt", vec![200]),
        ("/a/nope", vec![404]),
        ("/a/guarded", vec![403]),
        // Cut off by the time limit, so nothing comes back.
        ("/a/hangs", vec![]),
        ("/a/stalls", vec![]),
        ("/a/crowded", vec![]),
    ] {
        // No other test has background requests.
        let _others =
            (path == "/a/crowded").then(|| BACKGROUND_REQUESTS.try_acquire_many(64).unwrap());
        let mut server = TestServer::new(&format!(
            "*:80 {{
                root {root}
                location /a {{ }}
                location /a/guarded {{ test_status 403 }}
                location /a/hangs {{ test_wait }}
            }}"
        ));
        let before = Arc::new(Mutex::new(Vec::new()));
        let returned = Arc::new(Mutex::new(Vec::new()));
        server.pipeline = Pipeline::new()
            .add_stage(Arc::new(RecordPath(Arc::clone(&before))))
            .add_stage(Arc::new(AnswerFirst(Arc::clone(&returned))))
            .add_stage(Arc::new(RecordPath(Arc::clone(&server.seen_paths))))
            .add_stage(Arc::new(Guard))
            .add_stage(Arc::new(Wait(Arc::clone(&server.cancelled))));
        server.timeout = Some(std::time::Duration::from_millis(100));

        let runtime = zincio::RuntimeBuilder::new().enable_timer(true).build();
        runtime.unwrap().block_on(async move {
            assert_eq!(server.get(path).await, (200, vec![]), "{path}");
            zincio::time::sleep(std::time::Duration::from_millis(250)).await;
            assert_eq!(*returned.lock(), statuses, "{path}");
            let runs = usize::from(path != "/a/crowded");
            assert_eq!(server.seen_paths.lock().len(), runs);
            assert_eq!(before.lock().len(), 1);
            assert_eq!(server.recorder.lines.lock().len(), 1);
        });
    }
}
