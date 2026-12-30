#![no_main]

use std::net::SocketAddr;
use std::sync::Arc;

use ferric_core::pipeline::Pipeline;
use ferric_http::{HttpContext, HttpErrorContext, HttpFileContext};
use ferric_http_server::fuzz::{
    ClientIpFromHeaderStage, ConnectionSecurity, HttpTraceSettings, HttpsRedirectStage,
    RequestHandlerInput, ThreeStageResolver, request_handler,
};
use ferric_observability::CompositeEventSink;
use libfuzzer_sys::fuzz_target;

#[path = "common/http_request.rs"]
mod http_request;

use http_request::parse_http_request;

fuzz_target!(|input: &[u8]| {
    let Some(request) = parse_http_request(input) else {
        return;
    };

    let pipeline: Pipeline<HttpContext> = Pipeline::new()
        .add_stage(Arc::new(ClientIpFromHeaderStage))
        .add_stage(Arc::new(HttpsRedirectStage));
    let before_tls_pipeline: Pipeline<HttpContext> = Pipeline::new();
    let file_pipeline: Pipeline<HttpFileContext> = Pipeline::new();
    let error_pipeline: Pipeline<HttpErrorContext> = Pipeline::new();
    let resolver: ThreeStageResolver = ThreeStageResolver::new();
    let events = CompositeEventSink::new(vec![]);

    let local_address = SocketAddr::from(([127, 0, 0, 1], 80));
    let remote_address = SocketAddr::from(([127, 0, 0, 1], 12345));

    #[expect(
        clippy::expect_used,
        reason = "a fuzz target has no caller to return the error to, and without a runtime it checks nothing"
    )]
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime should build");

    rt.block_on(async {
        let _result = request_handler(
            request,
            RequestHandlerInput {
                pipeline: &pipeline,
                file_pipeline: &file_pipeline,
                error_pipeline: &error_pipeline,
                config_resolver: &resolver,
                local_address: Some(local_address),
                remote_address: Some(remote_address),
                unix_socket_path: None,
                hostname: Some("localhost".to_string()),
                security: &ConnectionSecurity::Cleartext,
                before_tls_pipeline: &before_tls_pipeline,
                http3_client_auth: None,
                https_port: None,
                listener_port: None,
                events,
                timeout_duration: None,
                upload: None,
                host_control_plane_metadata: None,
                host_control_plane_span_links: None,
                trace_settings: Arc::new(HttpTraceSettings::default()),
            },
        )
        .await;

        // The handler must not panic for any valid HTTP request.
        // Errors (400, 404, 500, etc.) are expected and returned as responses.
    });
});
