use ferric_core::config::ServerConfigurationValue;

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
        ferric_core::validate_directive!(config, used_directives, scgi, optional args(1) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::Boolean(_, _)], {
            let mut sub = std::collections::HashSet::new();
            ferric_core::validate_nested!(scgi, used(sub), backend, args(1) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)]);
            ferric_core::validate_nested!(scgi, used(sub), environment, args(2) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _), ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)]);
            ferric_http::cgi::validate_request_buffer(scgi)?;
            sub.insert("request_buffer".to_string());
            ferric_http::cgi::validate_pass_authorization(scgi)?;
            sub.insert("pass_authorization".to_string());
            ferric_core::check_unused_subdirectives!(scgi, sub, &mut ctx.diagnostics, ctx.scope.clone());
        });

        Ok(())
    }
}
