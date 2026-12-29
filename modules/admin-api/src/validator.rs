use ferric_core::config::validator::{
    ConfigurationValidationError, ConfigurationValidator, ConfigurationValidatorContext,
    entry_span, validate_single_entry,
};
use ferric_core::config::{ServerConfigurationBlock, ServerConfigurationValue};

use crate::config::parse_listen;

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct AdminConfigurationValidator;

impl ConfigurationValidator for AdminConfigurationValidator {
    fn validate_block(
        &self,
        config: &ferric_core::config::ServerConfigurationBlock,
        ctx: &mut ferric_core::config::validator::ConfigurationValidatorContext,
    ) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
        let is_global = ctx.is_global;
        let used_directives = &mut ctx.used_directives;

        if is_global {
            validate_single_entry(config, "admin")?;
            ferric_core::validate_directive!(config, used_directives, admin, optional
                args(1) => [ServerConfigurationValue::Boolean(_, _)], {

                let mut sub = std::collections::HashSet::new();

                ferric_core::validate_nested!(admin, used(sub), listen, args(1) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)]);

                validate_single_listen(admin)?;

                ferric_core::validate_nested!(admin, used(sub), auth_token, optional args(1) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)]);

                ferric_core::validate_nested!(admin, used(sub), health, optional args(1) => [ServerConfigurationValue::Boolean(_, _)] | args(0) => [ServerConfigurationValue::Boolean(_, _)]);
                ferric_core::validate_nested!(admin, used(sub), status, optional args(1) => [ServerConfigurationValue::Boolean(_, _)] | args(0) => [ServerConfigurationValue::Boolean(_, _)]);
                ferric_core::validate_nested!(admin, used(sub), config, optional args(1) => [ServerConfigurationValue::Boolean(_, _)] | args(0) => [ServerConfigurationValue::Boolean(_, _)]);
                ferric_core::validate_nested!(admin, used(sub), reload, optional args(1) => [ServerConfigurationValue::Boolean(_, _)] | args(0) => [ServerConfigurationValue::Boolean(_, _)]);
                ferric_core::validate_nested!(admin, used(sub), reload_get, optional args(1) => [ServerConfigurationValue::Boolean(_, _)] | args(0) => [ServerConfigurationValue::Boolean(_, _)]);
                ferric_core::validate_nested!(admin, used(sub), runtime, optional args(1) => [ServerConfigurationValue::Boolean(_, _)] | args(0) => [ServerConfigurationValue::Boolean(_, _)]);

                add_admin_best_practice_diagnostics(admin, ctx);
                ferric_core::check_unused_subdirectives!(admin, sub, &mut ctx.diagnostics, ctx.scope.clone());
            });
            validate_values(config)?;
        }

        Ok(())
    }
}

fn validate_single_listen(
    admin: &ServerConfigurationBlock,
) -> Result<(), ConfigurationValidationError> {
    let entries = admin.directives.get("listen");
    entries
        .and_then(|entries| entries.get(1))
        .map_or(Ok(()), |second| {
            Err(ConfigurationValidationError::from(
                "Invalid directive 'listen': the admin API listens on one address, so only one `listen` is allowed in `admin`",
            )
            .with_span(entry_span(second)))
        })
}

/// Checks the values of the `admin` block that Ferric uses.
fn validate_values(config: &ServerConfigurationBlock) -> Result<(), ConfigurationValidationError> {
    let enabled_blocks = config
        .directives
        .get("admin")
        .into_iter()
        .flatten()
        .filter(|entry| entry.get_flag())
        .filter_map(|entry| entry.children.as_ref());
    for block in enabled_blocks {
        for entry in block.directives.get("listen").into_iter().flatten() {
            parse_listen(entry).map_err(|error| {
                ConfigurationValidationError::from(format!(
                    "Invalid `listen` in the `admin` block - {error}"
                ))
                .with_span(entry_span(entry))
            })?;
        }
        for entry in block.directives.get("auth_token").into_iter().flatten() {
            entry.get_secret().map_err(|error| {
                ConfigurationValidationError::from(format!(
                    "Invalid `auth_token` in the `admin` block - {error}"
                ))
                .with_span(entry_span(entry))
            })?;
        }
    }
    Ok(())
}

fn add_admin_best_practice_diagnostics(
    admin: &ServerConfigurationBlock,
    ctx: &mut ConfigurationValidatorContext,
) {
    let listen_entry = admin
        .directives
        .get("listen")
        .and_then(|entries| entries.last());
    let is_exposed = listen_entry
        .and_then(|entry| parse_listen(entry).ok())
        .is_some_and(|address| !address.ip().is_loopback());

    if is_exposed && !admin.directives.contains_key("auth_token") {
        ctx.add_best_practice_violation(
            "`admin.listen` is not bound to a loopback address and no `auth_token` is configured; the admin API is unauthenticated and should only be reachable through a trusted local or protected management path",
            listen_entry.and_then(entry_span),
        );
    }
}
