use ferric_core::pipeline::{PipelineError, Stage, StageOutcome};
use ferric_http::HttpContext;

use crate::config::CgiConfiguration;

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct CgiInjectStage;

#[async_trait::async_trait(?Send)]
impl Stage<HttpContext> for CgiInjectStage {
    fn name(&self) -> &'static str {
        "cgi_inject"
    }

    fn constraints(&self) -> Vec<ferric_core::registry::StageConstraint> {
        vec![
            ferric_core::registry::StageConstraint::Before("reverse_proxy".to_string()),
            ferric_core::registry::StageConstraint::After("forward_proxy".to_string()),
        ]
    }

    fn is_applicable(
        &self,
        config: Option<&ferric_core::config::ServerConfigurationBlock>,
    ) -> bool {
        config.is_some_and(|b| b.has_directive("cgi"))
    }

    async fn run(&self, ctx: &mut HttpContext) -> Result<StageOutcome, PipelineError> {
        let Some(config) = CgiConfiguration::from_http_ctx(ctx) else {
            return Ok(StageOutcome::Continue);
        };

        ferric_http::cgi::add_script_index_files(
            ctx,
            config.additional_extensions.iter().map(String::as_str),
        );

        Ok(StageOutcome::Continue)
    }
}
