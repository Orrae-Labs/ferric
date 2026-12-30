use std::collections::HashSet;

use ferric_core::config::validator::validate_single_entry_or_off;
use ferric_http::cgi::validate_backend;

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ScgiConfigurationValidator;

impl ferric_core::config::validator::ConfigurationValidator for ScgiConfigurationValidator {
    fn validate_block(
        &self,
        config: &ferric_core::config::ServerConfigurationBlock,
        ctx: &mut ferric_core::config::validator::ConfigurationValidatorContext,
    ) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
        let used_directives = &mut ctx.used_directives;
        for entry in config.directives.get("scgi").into_iter().flatten() {
            used_directives.insert("scgi".to_string());
            validate_backend(entry)?;
            let Some(scgi) = &entry.children else {
                continue;
            };
            let mut sub = HashSet::from(["backend".to_string()]);
            ferric_http::cgi::validate_environment(scgi)?;
            sub.insert("environment".to_string());
            ferric_http::cgi::validate_request_buffer(scgi)?;
            sub.insert("request_buffer".to_string());
            ferric_http::cgi::validate_pass_authorization(scgi)?;
            sub.insert("pass_authorization".to_string());
            ferric_core::check_unused_subdirectives!(
                scgi,
                sub,
                &mut ctx.diagnostics,
                ctx.scope.clone()
            );
        }
        validate_single_entry_or_off(config, "scgi")
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use ferric_core::config::validator::{ConfigurationValidator, ConfigurationValidatorContext};
    use ferric_core::config::{
        ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationValue,
    };

    use super::*;

    // Requirement: no `scgi` is ignored without an error, whether it has no backend or a second
    // block replaces its settings. `false` at the end turns the one of a snippet off.
    #[test]
    fn a_directive_without_effect_is_refused() {
        let url = || ServerConfigurationValue::String("tcp://127.0.0.1:4000".to_owned(), None);
        let off = || ServerConfigurationValue::Boolean(false, None);
        for (directives, is_valid) in [
            (vec![vec![url()]], true),
            (vec![vec![]], false),
            (vec![vec![url()], vec![url()]], false),
            (vec![vec![url()], vec![off()]], true),
        ] {
            let case = format!("{directives:?}");
            let entries = directives
                .into_iter()
                .map(|args| ServerConfigurationDirectiveEntry {
                    args,
                    children: None,
                    span: None,
                })
                .collect();
            let block = ServerConfigurationBlock {
                directives: Arc::new(std::iter::once(("scgi".to_owned(), entries)).collect()),
                ..Default::default()
            };
            let mut ctx = ConfigurationValidatorContext {
                used_directives: HashSet::new(),
                is_global: false,
                scoped_validators: std::rc::Rc::default(),
                diagnostics: Vec::new(),
                scope: None,
            };
            let result = ScgiConfigurationValidator.validate_block(&block, &mut ctx);
            assert_eq!(result.is_ok(), is_valid, "{case}: {result:?}");
        }
    }
}
