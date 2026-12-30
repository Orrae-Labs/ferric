use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ferric_core::config::ServerConfigurationDirectiveEntry;
use ferric_core::config::validator::{
    ConfigurationValidationError, ConfigurationValidator, ConfigurationValidatorContext,
    entry_span, validate_single_entry_or_off,
};
use ipnet::IpNet;

use crate::config::{ip_denied, parse_forward_proxy_block};

/// The directives in a `forward_proxy` block.
const DIRECTIVES: [&str; 6] = [
    "allow_domains",
    "allow_ports",
    "deny_ips",
    "connect_method",
    "http_version",
    "tunnel_timeout",
];

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ForwardProxyConfigurationValidator;

impl ConfigurationValidator for ForwardProxyConfigurationValidator {
    fn validate_block(
        &self,
        config: &ferric_core::config::ServerConfigurationBlock,
        ctx: &mut ferric_core::config::validator::ConfigurationValidatorContext,
    ) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
        let used_directives = &mut ctx.used_directives;
        if let Some(entries) = config.directives.get("forward_proxy") {
            used_directives.insert("forward_proxy".to_string());
            validate_single_entry_or_off(config, "forward_proxy")?;
            validate_forward_proxy_entries(entries, ctx)?;
        }
        Ok(())
    }
}

fn validate_forward_proxy_entries(
    entries: &[ServerConfigurationDirectiveEntry],
    ctx: &mut ConfigurationValidatorContext,
) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
    for entry in entries {
        if entry.args.len() > 1 {
            return Err(ConfigurationValidationError::from(
                "The `forward_proxy` directive may have at most one boolean argument",
            )
            .with_span(entry_span(entry)));
        }
        if let Some(arg) = entry.args.first()
            && arg.as_boolean().is_none()
        {
            return Err(ConfigurationValidationError::from(
                "Invalid `forward_proxy` — expected a boolean",
            )
            .with_span(entry_span(entry)));
        }

        if let Some(block) = &entry.children {
            validate_forward_proxy_block(block, ctx)?;
        }
    }
    Ok(())
}

fn validate_forward_proxy_block(
    block: &ferric_core::config::ServerConfigurationBlock,
    ctx: &mut ConfigurationValidatorContext,
) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
    let config = parse_forward_proxy_block(block)?;

    for entry in block.directives.get("allow_domains").into_iter().flatten() {
        if entry
            .args
            .iter()
            .any(|pattern| pattern.as_str() == Some("*"))
        {
            ctx.add_best_practice_violation(
                "`allow_domains \"*\"` permits proxying to any public domain; restrict forward proxy access to the destinations your clients actually need",
                entry_span(entry),
            );
        }
    }
    if let Some(entries) = block.directives.get("deny_ips") {
        add_deny_ips_best_practice_diagnostics(&config.deny_ips, entries, ctx);
    }

    let known: std::collections::HashSet<String> = DIRECTIVES.map(str::to_owned).into();
    ferric_core::check_unused_subdirectives!(block, known, &mut ctx.diagnostics, ctx.scope.clone());
    Ok(())
}

fn add_deny_ips_best_practice_diagnostics(
    deny_ips: &[IpNet],
    entries: &[ServerConfigurationDirectiveEntry],
    ctx: &mut ConfigurationValidatorContext,
) {
    let loopback_v4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let loopback_v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
    let metadata = IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254));

    if [loopback_v4, loopback_v6, metadata]
        .into_iter()
        .any(|ip| !ip_denied(deny_ips, ip))
    {
        ctx.add_best_practice_violation(
            "Custom `deny_ips` overrides the built-in forward-proxy deny list; include loopback and cloud metadata ranges unless this proxy is isolated by stronger network controls",
            entries.first().and_then(entry_span),
        );
    }
}

#[cfg(test)]
mod tests {
    use ferric_core::config::ServerConfigurationValue;

    use super::*;

    // Requirement: the validator refuses what a request could not be served with, and reports a
    // configuration that is open to every destination.
    #[test]
    fn a_block_is_checked_and_open_lists_are_reported() {
        for (directive, argument, reports) in [
            ("allow_domains", "*.example.com", Some(0)),
            ("allow_domains", "*", Some(1)),
            ("allow_domains", "*example.com", None),
            ("deny_ips", "192.0.2.1", Some(1)),
            ("deny_ips", "localhost", None),
        ] {
            let entry = ServerConfigurationDirectiveEntry {
                args: vec![ServerConfigurationValue::String(argument.to_owned(), None)],
                ..ServerConfigurationDirectiveEntry::default()
            };
            let block = ferric_core::config::ServerConfigurationBlock {
                directives: std::sync::Arc::new(
                    std::iter::once((directive.to_owned(), vec![entry])).collect(),
                ),
                ..ferric_core::config::ServerConfigurationBlock::default()
            };
            let mut ctx = ConfigurationValidatorContext {
                used_directives: std::collections::HashSet::default(),
                is_global: false,
                scoped_validators: std::rc::Rc::default(),
                diagnostics: Vec::new(),
                scope: None,
            };
            let result = validate_forward_proxy_block(&block, &mut ctx);
            let found = result.ok().map(|()| ctx.diagnostics.len());
            assert_eq!(found, reports, "{directive} {argument}");
        }
    }
}
