use std::sync::Arc;

use ferric_core::pipeline::{PipelineError, Stage, StageOutcome};
use ferric_http::HttpFileContext;

use super::common::{Backend, base_environment, execute, finish_environment};
use crate::client::FcgiClient;
use crate::config::{FcgiConfiguration, Mode};

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct FcgiFileStage {
    client: Arc<FcgiClient>,
}

impl FcgiFileStage {
    pub(crate) const fn new(client: Arc<FcgiClient>) -> Self {
        Self { client }
    }

    #[expect(
        clippy::future_not_send,
        reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime and never move between threads"
    )]
    async fn run_once(
        &self,
        ctx: &mut HttpFileContext,
        config: FcgiConfiguration,
    ) -> Result<StageOutcome, PipelineError> {
        let extensions = match &config.mode {
            Mode::Pass => return Ok(StageOutcome::Continue),
            Mode::Scripts { extensions } => extensions,
        };

        if !ctx
            .file_path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| extensions.contains(&format!(".{}", e.to_lowercase())))
        {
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

        let original_request_uri = ctx
            .http
            .original_uri
            .as_ref()
            .unwrap_or_else(|| request.uri());
        let env_builder = base_environment(&ctx.http, &request);

        let script_filename = ctx.file_path.to_string_lossy().into_owned();

        let file_path = std::path::absolute(&ctx.file_path)
            .map_err(|error| PipelineError::custom(error.to_string()))?;
        let file_root = std::path::absolute(&ctx.file_root)
            .map_err(|error| PipelineError::custom(error.to_string()))?;

        // `cegla` automatically adds leading `/` to `PATH_INFO` env variable name,
        // so strip it here to avoid double slashes in the env var value.
        let path_info = ctx
            .path_info
            .as_deref()
            .and_then(|path_info| path_info.strip_prefix('/'));
        let env_builder = env_builder
            .server("Ferric".to_string())
            .script_path(&file_path, &file_root, path_info)
            .request_uri(original_request_uri);
        let env_builder = finish_environment(env_builder, &ctx.http, &config.environment);
        ferric_http::cgi::remove_overridden_headers(
            request.headers_mut(),
            config.environment.keys(),
        );
        ferric_http::cgi::remove_credentials(
            &ctx.http,
            request.headers_mut(),
            config.passes_authorization,
        );

        let backend = Backend {
            url: &config.backend_server,
            keepalive: config.keepalive,
            local_limit: config.local_limit,
            script_filename: Some(script_filename),
        };
        execute(&self.client, &mut ctx.http, request, env_builder, backend).await
    }
}

#[async_trait::async_trait(?Send)]
impl Stage<HttpFileContext> for FcgiFileStage {
    fn name(&self) -> &'static str {
        "fcgi"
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
        config.is_some_and(|b| b.has_directive("fcgi") || b.has_directive("fcgi_php"))
    }

    async fn run(&self, ctx: &mut HttpFileContext) -> Result<StageOutcome, PipelineError> {
        let configs = FcgiConfiguration::from_http_ctx(&ctx.http);
        if configs.is_empty() {
            return Ok(StageOutcome::Continue);
        }
        for config in configs {
            match self.run_once(ctx, config).await? {
                StageOutcome::Continue => {}
                StageOutcome::Stop => return Ok(StageOutcome::Stop),
            }
        }
        Ok(StageOutcome::Continue)
    }
}
