use std::collections::HashSet;
use std::sync::Arc;

use ferric_core::config::{
    ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationValue,
};
use ferric_core::pipeline::{PipelineError, Stage, StageOutcome};
use ferric_http::HttpContext;

use super::common::{Backend, base_environment, execute, finish_environment};
use crate::client::FcgiClient;
use crate::config::{FcgiConfiguration, Mode};

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct FcgiPassStage {
    client: Arc<FcgiClient>,
}

impl FcgiPassStage {
    pub(crate) const fn new(client: Arc<FcgiClient>) -> Self {
        Self { client }
    }

    #[expect(
        clippy::future_not_send,
        reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime and never move between threads"
    )]
    async fn run_once(
        &self,
        ctx: &mut HttpContext,
        config: FcgiConfiguration,
    ) -> Result<StageOutcome, PipelineError> {
        match &config.mode {
            Mode::Pass => {}
            Mode::Scripts { .. } => return Ok(StageOutcome::Continue),
        }

        let Some(request) = ctx.req.take() else {
            return Ok(StageOutcome::Continue);
        };

        let Some(mut request) =
            ferric_http::cgi::with_content_length(ctx, request, config.request_buffer).await
        else {
            return Ok(StageOutcome::Stop);
        };
        ferric_http::connection::remove_connection_headers(request.headers_mut());
        ferric_http::cgi::remove_ambiguous_headers(request.headers_mut());

        if let Some(tc) = ctx.get::<ferric_http::trace_context::TraceContextKey>() {
            ferric_http::trace_context::inject_trace_headers(request.headers_mut(), tc);
        }

        let original_request_uri = ctx.original_uri.as_ref().unwrap_or_else(|| request.uri());
        let env_builder = base_environment(ctx, &request)
            .server("Ferric".to_string())
            .whole_path_info(ferric_http::cgi::whole_path_info(request.uri()))
            .request_uri(original_request_uri);
        let env_builder = finish_environment(env_builder, ctx, &config.environment);
        ferric_http::cgi::remove_overridden_headers(
            request.headers_mut(),
            config.environment.keys(),
        );
        ferric_http::cgi::remove_credentials(
            ctx,
            request.headers_mut(),
            config.passes_authorization,
        );

        let backend = Backend {
            url: &config.backend_server,
            keepalive: config.keepalive,
            local_limit: config.local_limit,
            script_filename: None,
        };
        execute(&self.client, ctx, request, env_builder, backend).await
    }
}

/// Makes the script index files the default of `index`, for all blocks with scripts together.
fn add_index_files(ctx: &mut HttpContext, configs: &[FcgiConfiguration]) {
    if ctx.configuration.get_entry("index", false).is_some() {
        return;
    }
    let extensions = configs
        .iter()
        .filter_map(|config| match &config.mode {
            Mode::Scripts { extensions } => Some(extensions),
            Mode::Pass => None,
        })
        .flatten()
        .map(String::as_str)
        .collect();
    let index_files = default_index_files(&extensions);
    if index_files.is_empty() {
        return;
    }
    let entry = ServerConfigurationDirectiveEntry {
        args: index_files
            .into_iter()
            .map(|name| ServerConfigurationValue::String(name.to_owned(), None))
            .collect(),
        children: None,
        span: None,
    };
    let block = ServerConfigurationBlock {
        directives: Arc::new(std::iter::once(("index".to_owned(), vec![entry])).collect()),
        ..ServerConfigurationBlock::default()
    };
    ctx.configuration.add_layer(Arc::new(block));
}

/// Index files to inject when no `index` directive is set: the script index files for the
/// configured extensions, then the static ones. Empty when no extension has a script index.
fn default_index_files(extensions: &HashSet<&str>) -> Vec<&'static str> {
    let mut index_files: Vec<&'static str> = [(".php", "index.php"), (".cgi", "index.cgi")]
        .into_iter()
        .filter(|(extension, _)| extensions.contains(extension))
        .map(|(_, index_file)| index_file)
        .collect();
    if !index_files.is_empty() {
        index_files.extend(["index.html", "index.htm", "index.xhtml"]);
    }
    index_files
}

#[async_trait::async_trait(?Send)]
impl Stage<HttpContext> for FcgiPassStage {
    fn name(&self) -> &'static str {
        "fcgi_pass"
    }

    fn constraints(&self) -> Vec<ferric_core::registry::StageConstraint> {
        vec![
            ferric_core::registry::StageConstraint::Before("reverse_proxy".to_string()),
            ferric_core::registry::StageConstraint::After("forward_proxy".to_string()),
            // Without the forward proxy in the build, nothing else orders these.
            ferric_core::registry::StageConstraint::After("client_ip_from_header".to_string()),
            ferric_core::registry::StageConstraint::After("https_redirect".to_string()),
            ferric_core::registry::StageConstraint::After("http_response".to_string()),
            ferric_core::registry::StageConstraint::After("abuse_protection".to_string()),
            ferric_core::registry::StageConstraint::After("rate_limit".to_string()),
            ferric_core::registry::StageConstraint::After("basicauth".to_string()),
            ferric_core::registry::StageConstraint::After("forwarded_auth".to_string()),
        ]
    }

    fn is_applicable(
        &self,
        config: Option<&ferric_core::config::ServerConfigurationBlock>,
    ) -> bool {
        config.is_some_and(|b| b.has_directive("fcgi") || b.has_directive("fcgi_php"))
    }

    async fn run(&self, ctx: &mut HttpContext) -> Result<StageOutcome, PipelineError> {
        let configs = FcgiConfiguration::from_http_ctx(ctx);
        if configs.is_empty() {
            return Ok(StageOutcome::Continue);
        }
        add_index_files(ctx, &configs);
        for config in configs {
            match self.run_once(ctx, config).await? {
                StageOutcome::Continue => {}
                StageOutcome::Stop => return Ok(StageOutcome::Stop),
            }
        }
        Ok(StageOutcome::Continue)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct NamedStage(&'static str);

    #[async_trait::async_trait(?Send)]
    impl Stage<HttpContext> for NamedStage {
        fn name(&self) -> &str {
            self.0
        }

        async fn run(&self, _ctx: &mut HttpContext) -> Result<StageOutcome, PipelineError> {
            Ok(StageOutcome::Continue)
        }
    }

    // Requirement: the application gets a request only after the access checks, also in a build
    // without the forward proxy, which orders them otherwise.
    #[test]
    fn access_checks_run_before_the_application() {
        let registry = ferric_core::registry::StageRegistry::<HttpContext>::new();
        registry.register(|| Arc::new(FcgiPassStage::new(Arc::new(FcgiClient::new(None)))));
        for name in ["basicauth", "forwarded_auth", "http_response"] {
            registry.register(move || Arc::new(NamedStage(name)));
        }
        let order: Vec<String> = registry
            .get_ordered_factories()
            .unwrap()
            .iter()
            .map(|factory| factory().name().to_string())
            .collect();
        assert_eq!(order.last().unwrap(), "fcgi_pass", "{order:?}");
    }

    // Requirement: with an application for `.php` and one for `.cgi`, a directory can have either
    // index file.
    #[tokio::test]
    async fn the_index_files_of_all_blocks_are_added() {
        let block = |extension: &str| {
            let entry = |value| ServerConfigurationDirectiveEntry {
                args: vec![value],
                children: None,
                span: None,
            };
            let text = |value: &str| ServerConfigurationValue::String(value.to_owned(), None);
            let children = ServerConfigurationBlock {
                directives: Arc::new(
                    [
                        ("extension", text(extension)),
                        ("backend", text("tcp://127.0.0.1:9")),
                        ("pass", ServerConfigurationValue::Boolean(false, None)),
                    ]
                    .into_iter()
                    .map(|(name, value)| (name.to_owned(), vec![entry(value)]))
                    .collect(),
                ),
                ..ServerConfigurationBlock::default()
            };
            ServerConfigurationDirectiveEntry {
                args: Vec::new(),
                children: Some(children),
                span: None,
            }
        };
        let blocks = vec![block(".php"), block(".cgi")];
        let mut ctx = HttpContext::default();
        ctx.configuration
            .add_layer(Arc::new(ServerConfigurationBlock {
                directives: Arc::new(std::iter::once(("fcgi".to_owned(), blocks)).collect()),
                ..ServerConfigurationBlock::default()
            }));
        let stage = FcgiPassStage::new(Arc::new(FcgiClient::new(None)));
        assert_eq!(stage.run(&mut ctx).await.unwrap(), StageOutcome::Continue);

        let index = ctx.configuration.get_entry("index", false).unwrap();
        let names: Vec<_> = index.args.iter().filter_map(|name| name.as_str()).collect();
        assert_eq!(names[..2], ["index.php", "index.cgi"]);
    }

    #[test]
    fn php_and_cgi_put_their_index_files_first() {
        assert_eq!(
            default_index_files(&HashSet::from([".cgi", ".php"])),
            [
                "index.php",
                "index.cgi",
                "index.html",
                "index.htm",
                "index.xhtml"
            ]
        );
    }

    #[test]
    fn cgi_alone_adds_only_its_index_file() {
        assert_eq!(
            default_index_files(&HashSet::from([".cgi"])),
            ["index.cgi", "index.html", "index.htm", "index.xhtml"]
        );
    }

    #[test]
    fn no_script_extension_injects_nothing() {
        assert_eq!(
            default_index_files(&HashSet::from([".py"])),
            Vec::<&str>::new()
        );
    }
}
