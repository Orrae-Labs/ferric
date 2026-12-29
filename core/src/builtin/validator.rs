//! Built-in configuration validator for core directives.
//!
//! Validates runtime, `strict_hosts`, TCP, Unix socket, observability, and
//! control plane directives that are part of the core server.

use crate::config::validator::{
    ConfigurationValidationError, entry_span, validate_scoped_block, validate_single_entry,
};
use crate::config::{
    ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationValue,
};
use crate::{validate_directive, validate_nested};

/// Validator for core configuration directives.
///
/// Registered by [`BuiltinModuleLoader`](super::BuiltinModuleLoader) to
/// validate global and per-host configuration blocks. Handles runtime,
/// TCP, Unix socket, observability, and control plane directives.
pub struct BuiltinConfigurationValidator;

impl crate::config::validator::ConfigurationValidator for BuiltinConfigurationValidator {
    fn validate_block(
        &self,
        config: &crate::config::ServerConfigurationBlock,
        ctx: &mut crate::config::validator::ConfigurationValidatorContext,
    ) -> Result<(), ConfigurationValidationError> {
        let is_global = ctx.is_global;
        let used_directives = &mut ctx.used_directives;

        if is_global {
            validate_directive!(config, used_directives, runtime, no_args, {
                let mut sub = std::collections::HashSet::new();
                validate_nested!(runtime, used(sub), io_uring, optional args(1) => [ServerConfigurationValue::Boolean(_, _)] | args(0) => [ServerConfigurationValue::Boolean(_, _)]);
                validate_nested!(runtime, used(sub), cpu_affinity, args(*) => [ServerConfigurationValue::Number(_, _)]);
                crate::check_unused_subdirectives!(
                    runtime,
                    sub,
                    &mut ctx.diagnostics,
                    ctx.scope.clone()
                );
            });

            validate_directive!(config, used_directives, strict_hosts, optional args(1) => [ServerConfigurationValue::Boolean(_, _)] | args(0) => [ServerConfigurationValue::Boolean(_, _)], {
                // Enforced by the configuration adapter while merging host blocks.
                let _ = strict_hosts;
            });

            validate_single_entry(config, "tcp")?;
            validate_directive!(config, used_directives, tcp, no_args, {
                let mut sub = std::collections::HashSet::new();
                validate_nested!(tcp, used(sub), listen, args(*) => [ServerConfigurationValue::String(_, _)]);
                validate_listen_addresses(tcp)?;
                validate_nested!(tcp, used(sub), send_buf, args(1) => [ServerConfigurationValue::Number(_, _)]);
                validate_nested!(tcp, used(sub), recv_buf, args(1) => [ServerConfigurationValue::Number(_, _)]);
                validate_nested!(tcp, used(sub), backlog, args(1) => [ServerConfigurationValue::Number(_, _)]);
                validate_nested!(tcp, used(sub), multipath, args(1) => [ServerConfigurationValue::Boolean(_, _)] | args(0) => [ServerConfigurationValue::Boolean(_, _)]);
                crate::check_unused_subdirectives!(
                    tcp,
                    sub,
                    &mut ctx.diagnostics,
                    ctx.scope.clone()
                );
            });

            #[cfg(unix)]
            {
                validate_unix_directives(config, ctx)?;
            }
            #[cfg(not(unix))]
            {
                if let Some(unix_entry) = config.directives.get("unix").and_then(|d| d.last()) {
                    return Err(ConfigurationValidationError::from(
                        "Unix socket listeners cannot be used with non-Unix systems.",
                    )
                    .with_span(unix_entry.span.clone()));
                }
            }
        }

        validate_observability_directives(config, ctx)?;

        validate_control_plane_directives(config, ctx);

        Ok(())
    }
}

/// Refuses a `listen` without an address, which would open the ports on every address.
fn validate_listen_addresses(
    tcp: &ServerConfigurationBlock,
) -> Result<(), ConfigurationValidationError> {
    let mut entries = tcp.directives.get("listen").into_iter().flatten();
    entries
        .find(|entry| entry.args.is_empty())
        .map_or(Ok(()), |entry| {
            Err(ConfigurationValidationError::from(
                "Invalid directive 'listen': expected at least one address, such as `listen 127.0.0.1`",
            )
            .with_span(entry_span(entry)))
        })
}

/// Checks that each `control_plane.metadata` entry has one string value.
fn validate_control_plane_metadata(
    control_plane: &crate::config::ServerConfigurationBlock,
    ctx: &mut crate::config::validator::ConfigurationValidatorContext,
) {
    use crate::config::ServerConfigurationValue;

    if let Some(metadata_entries) = control_plane.directives.get("metadata")
        && let Some(metadata_entry) = metadata_entries.last()
        && let Some(metadata_children) = metadata_entry.children.as_ref()
    {
        for (key, entries) in metadata_children.directives.iter() {
            if let Some(entry) = entries.last()
                && !matches!(
                    entry.args.first(),
                    Some(
                        ServerConfigurationValue::String(_, _)
                            | ServerConfigurationValue::InterpolatedString(_, _)
                    )
                )
            {
                ctx.diagnostics.push(ctx.create_diagnostic(
                                crate::config::validator::ConfigurationValidatorDiagnosticKind::InvalidConfiguration,
                                format!("`{key}` in `control_plane.metadata` must have a single string value"),
                                entry_span(entry),
                            ));
            }
        }
    }
}

/// Checks that a `control_plane.span_links` ID directive (`trace_id` or
/// `span_id`) is a string of exactly `hex_len` hex characters.
fn validate_span_link_hex_id(
    link_children: &crate::config::ServerConfigurationBlock,
    name: &str,
    hex_len: usize,
    ctx: &mut crate::config::validator::ConfigurationValidatorContext,
) {
    let Some(entries) = link_children.directives.get(name) else {
        return;
    };
    for entry in entries {
        let Some(value) = entry.get_value() else {
            continue;
        };
        let message = match value.as_str() {
            Some(id) if id.len() == hex_len && id.chars().all(|c| c.is_ascii_hexdigit()) => {
                continue;
            }
            Some(id) => format!(
                "`{name}` in `control_plane.span_links` must be exactly {hex_len} hex characters, got `{id}`"
            ),
            None => format!("`{name}` in `control_plane.span_links` must be a string"),
        };
        ctx.diagnostics.push(ctx.create_diagnostic(
            crate::config::validator::ConfigurationValidatorDiagnosticKind::InvalidConfiguration,
            message,
            entry_span(entry),
        ));
    }
}

/// Validate the `control_plane` directive, which carries control plane metadata
/// (e.g. Kubernetes resource version, cluster name) and static OpenTelemetry
/// span links for cross-plane traceability.
fn validate_control_plane_directives(
    config: &crate::config::ServerConfigurationBlock,
    ctx: &mut crate::config::validator::ConfigurationValidatorContext,
) {
    use crate::config::ServerConfigurationValue;

    validate_directive!(config, ctx.used_directives, control_plane, optional, {
        let Some(control_plane) = control_plane else {
            return;
        };
        let mut sub = std::collections::HashSet::new();
        validate_nested!(control_plane, used(sub), metadata, optional);
        validate_nested!(control_plane, used(sub), span_links, optional);
        crate::check_unused_subdirectives!(
            control_plane,
            sub,
            &mut ctx.diagnostics,
            ctx.scope.clone()
        );
        // The `metadata` block holds arbitrary `key "value"` directives defined
        // by the control plane. Each directive is accepted as-is; we do not
        // constrain the key names or require them to be pre-registered.
        validate_control_plane_metadata(control_plane, ctx);
        if let Some(span_links_entries) = control_plane.directives.get("span_links") {
            for link_entry in span_links_entries {
                if let Some(link_children) = link_entry.children.as_ref() {
                    let mut link_sub = std::collections::HashSet::new();
                    validate_nested!(link_children, used(link_sub), trace_id, optional);
                    validate_nested!(link_children, used(link_sub), span_id, optional);
                    validate_nested!(link_children, used(link_sub), sampled, optional);
                    validate_nested!(link_children, used(link_sub), attributes, optional);
                    crate::check_unused_subdirectives!(
                        link_children,
                        link_sub,
                        &mut ctx.diagnostics,
                        ctx.scope.clone()
                    );
                    validate_span_link_hex_id(link_children, "trace_id", 32, ctx);
                    validate_span_link_hex_id(link_children, "span_id", 16, ctx);
                    if let Some(sampled_entries) = link_children.directives.get("sampled")
                        && let Some(sampled_entry) = sampled_entries.last()
                        && !matches!(
                            sampled_entry.args.first(),
                            Some(ServerConfigurationValue::Boolean(_, _)) | None
                        )
                    {
                        ctx.diagnostics.push(ctx.create_diagnostic(
                                    crate::config::validator::ConfigurationValidatorDiagnosticKind::InvalidConfiguration,
                                    "`sampled` in `control_plane.span_links` must be a boolean".to_string(),
                                    entry_span(sampled_entry),
                                ));
                    }
                }
            }
        }
    });
}

fn validate_observability_directives(
    config: &crate::config::ServerConfigurationBlock,
    ctx: &mut crate::config::validator::ConfigurationValidatorContext,
) -> Result<(), ConfigurationValidationError> {
    // Observability settings
    validate_directive!(config, ctx.used_directives, observability, optional
        args(1) => [ServerConfigurationValue::Boolean(_, _)],
        {
            validate_scoped_block(observability, ctx, "provider", "observability", None)?;
    });

    // Alias: log /path/to/access.log { ... } -> observability { provider file; access_log /path/to/access.log; ... }
    validate_directive!(config, ctx.used_directives, log, optional
        args(1) => [ServerConfigurationValue::Boolean(_, _)]
        | args(1) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)],
        {
            validate_observability_alias(log, ctx, "log", &[("provider", "file"), ("access_log", "placeholder.log")])?;
    });

    // Alias: error_log /path/to/error.log { ... } -> observability { provider file; error_log /path/to/error.log; ... }
    validate_directive!(config, ctx.used_directives, error_log, optional
        args(1) => [ServerConfigurationValue::Boolean(_, _)]
        | args(1) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)],
        {
            validate_observability_alias(error_log, ctx, "error_log", &[("provider", "file"), ("error_log", "placeholder.log")])?;
    });

    // Alias: console_log { ... } -> observability { provider console; ... }
    validate_directive!(config, ctx.used_directives, console_log, optional
        args(1) => [ServerConfigurationValue::Boolean(_, _)],
        {
            validate_observability_alias(console_log, ctx, "console_log", &[("provider", "console")])?;
    });

    add_log_rotation_best_practice_diagnostics(config, ctx);

    Ok(())
}

/// Validates the block of a directive that stands for an `observability` block with the `derived`
/// directives. They have the value that `alias` itself gives them, so the block cannot set them.
fn validate_observability_alias(
    block: &ServerConfigurationBlock,
    ctx: &mut crate::config::validator::ConfigurationValidatorContext,
    alias: &str,
    derived: &[(&str, &str)],
) -> Result<(), ConfigurationValidationError> {
    let mut block = block.clone();
    let directives = std::sync::Arc::make_mut(&mut block.directives);
    for (name, value) in derived {
        let entry = ServerConfigurationDirectiveEntry {
            args: vec![ServerConfigurationValue::String((*value).to_string(), None)],
            children: None,
            span: None,
        };
        if let Some(nested) = directives.insert((*name).to_string(), vec![entry]) {
            return Err(ConfigurationValidationError::from(format!(
                "Invalid directive '{alias}': `{name}` is not allowed in its block, because `{alias}` sets it; use an `observability` block instead"
            ))
            .with_span(nested.first().and_then(entry_span)));
        }
    }
    validate_scoped_block(&block, ctx, "provider", "observability", None)
}

fn add_log_rotation_best_practice_diagnostics(
    config: &ServerConfigurationBlock,
    ctx: &mut crate::config::validator::ConfigurationValidatorContext,
) {
    if let Some(entries) = config.directives.get("log") {
        for entry in entries {
            if directive_has_path_arg(entry)
                && !entry
                    .children
                    .as_ref()
                    .is_some_and(|block| block.directives.contains_key("access_log_rotate_size"))
            {
                ctx.add_best_practice_violation(
                    "`log` writes to a file without built-in rotation; configure `access_log_rotate_size` or ensure an external log rotation policy manages it",
                    entry_span(entry),
                );
            }
        }
    }

    if let Some(entries) = config.directives.get("error_log") {
        for entry in entries {
            if directive_has_path_arg(entry)
                && !entry
                    .children
                    .as_ref()
                    .is_some_and(|block| block.directives.contains_key("error_log_rotate_size"))
            {
                ctx.add_best_practice_violation(
                    "`error_log` writes to a file without built-in rotation; configure `error_log_rotate_size` or ensure an external log rotation policy manages it",
                    entry_span(entry),
                );
            }
        }
    }
}

fn directive_has_path_arg(entry: &ServerConfigurationDirectiveEntry) -> bool {
    matches!(
        entry.args.first(),
        Some(
            ServerConfigurationValue::String(_, _)
                | ServerConfigurationValue::InterpolatedString(_, _)
        )
    )
}

#[cfg(unix)]
fn validate_unix_directives(
    config: &ServerConfigurationBlock,
    ctx: &mut crate::config::validator::ConfigurationValidatorContext,
) -> Result<(), ConfigurationValidationError> {
    validate_directive!(config, ctx.used_directives, unix, args(1) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)], {
        let mut sub = std::collections::HashSet::new();
        validate_nested!(unix, used(sub), backlog, optional args(1) => [ServerConfigurationValue::Number(_, _)]);
        validate_nested!(unix, used(sub), mode, optional args(1) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _) | ServerConfigurationValue::Number(_, _)]);
        validate_nested!(unix, used(sub), owner, optional args(1) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _) | ServerConfigurationValue::Number(_, _)]);
        validate_nested!(unix, used(sub), group, optional args(1) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _) | ServerConfigurationValue::Number(_, _)]);
        crate::check_unused_subdirectives!(
            unix,
            sub,
            &mut ctx.diagnostics,
            ctx.scope.clone()
        );
    });

    // Validate unix paths and subdirective values (outside validate_directive! to avoid per-entry duplication)
    {
        let mut seen_unix_paths = std::collections::HashSet::new();
        for unix_entry in config.directives.get("unix").unwrap_or(&Vec::new()) {
            if let Some(path_arg) = unix_entry.args.first()
                && let Some(s) = path_arg.as_str()
            {
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    ctx.diagnostics.push(ctx.create_diagnostic(
                            crate::config::validator::ConfigurationValidatorDiagnosticKind::InvalidConfiguration,
                            "unix socket path cannot be empty",
                            unix_entry.span.clone(),
                        ));
                } else if trimmed.contains('\0') {
                    ctx.diagnostics.push(ctx.create_diagnostic(
                            crate::config::validator::ConfigurationValidatorDiagnosticKind::InvalidConfiguration,
                            "unix socket path contains NUL byte",
                            unix_entry.span.clone(),
                        ));
                } else if trimmed.len() >= 108 {
                    ctx.diagnostics.push(ctx.create_diagnostic(
                            crate::config::validator::ConfigurationValidatorDiagnosticKind::InvalidConfiguration,
                            format!("unix socket path too long ({} >= 108)", trimmed.len()),
                            unix_entry.span.clone(),
                        ));
                } else if !seen_unix_paths.insert(trimmed.to_string()) {
                    ctx.diagnostics.push(ctx.create_diagnostic(
                            crate::config::validator::ConfigurationValidatorDiagnosticKind::InvalidConfiguration,
                            format!("duplicate unix socket path '{trimmed}'"),
                            unix_entry.span.clone(),
                        ));
                }
            }
            if let Some(children) = unix_entry.children.as_ref() {
                if let Some(mode_entries) = children.directives.get("mode") {
                    for mode_entry in mode_entries {
                        let Some(mode_arg) = mode_entry.args.first() else {
                            continue;
                        };
                        let is_valid = match mode_arg {
                            ServerConfigurationValue::InterpolatedString(_, _) => {
                                // Interpolated strings are validated at runtime, skip static check
                                true
                            }
                            ServerConfigurationValue::String(s, _) => {
                                // Octal string like "0660" or "0o660" or decimal octal digits
                                let trimmed = s.trim();
                                let octal_str = trimmed
                                    .strip_prefix("0o")
                                    .or_else(|| trimmed.strip_prefix("0O"))
                                    .unwrap_or(trimmed);
                                !octal_str.is_empty()
                                    && octal_str.chars().all(|c| c.is_ascii_digit() && c <= '7')
                                    && u32::from_str_radix(octal_str, 8).is_ok_and(|v| v <= 0o777)
                            }
                            ServerConfigurationValue::Number(n, _) => *n >= 0 && *n <= 0o777,
                            ServerConfigurationValue::Float(..)
                            | ServerConfigurationValue::Boolean(..) => false,
                        };
                        if !is_valid {
                            ctx.diagnostics.push(ctx.create_diagnostic(
                                crate::config::validator::ConfigurationValidatorDiagnosticKind::InvalidConfiguration,
                                "unix `mode` must be an octal permission like \"0660\" (0..0o777) or a number 0..511",
                                mode_entry.span.clone(),
                            ));
                        }
                    }
                }
                if let Some(backlog_entries) = children.directives.get("backlog") {
                    for be in backlog_entries {
                        if let Some(ServerConfigurationValue::Number(n, _)) = be.args.first()
                            && *n < -1
                        {
                            ctx.diagnostics.push(ctx.create_diagnostic(
                                    crate::config::validator::ConfigurationValidatorDiagnosticKind::InvalidConfiguration,
                                    "unix `backlog` must be >= -1",
                                    be.span.clone(),
                                ));
                        }
                    }
                }
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::validator::{ConfigurationValidator, ConfigurationValidatorContext};

    fn entry(
        args: &[&str],
        children: Option<ServerConfigurationBlock>,
    ) -> ServerConfigurationDirectiveEntry {
        ServerConfigurationDirectiveEntry {
            args: args
                .iter()
                .map(|&text| ServerConfigurationValue::String(text.to_owned(), None))
                .collect(),
            children,
            span: None,
        }
    }

    fn block(
        name: &str,
        entries: Vec<ServerConfigurationDirectiveEntry>,
    ) -> ServerConfigurationBlock {
        ServerConfigurationBlock {
            directives: std::sync::Arc::new(std::iter::once((name.to_owned(), entries)).collect()),
            ..ServerConfigurationBlock::default()
        }
    }

    // Requirement: a `listen` that names no address does not open the ports on all of them.
    #[test]
    fn listen_needs_an_address() {
        let validate = |listens: &[&[&str]]| {
            let listens = listens.iter().map(|args| entry(args, None)).collect();
            let config = block("tcp", vec![entry(&[], Some(block("listen", listens)))]);
            let mut ctx = ConfigurationValidatorContext {
                used_directives: std::collections::HashSet::new(),
                is_global: true,
                scoped_validators: std::rc::Rc::default(),
                diagnostics: Vec::new(),
                scope: None,
            };
            BuiltinConfigurationValidator
                .validate_block(&config, &mut ctx)
                .map_err(|error| error.to_string())
        };
        assert_eq!(validate(&[&["127.0.0.1"], &["127.0.0.2", "::1"]]), Ok(()));
        for listens in [&[&[][..]][..], &[&["127.0.0.1"], &[]]] {
            let error = validate(listens).unwrap_err();
            assert!(error.contains("at least one address"), "{error}");
        }
    }

    // Requirement: docs/configuration/observability/logging.md: `log` and `error_log` write to the
    // file they name, and `console_log` to the console. Their blocks cannot change that.
    #[test]
    fn a_log_directive_refuses_another_target_in_its_block() {
        let validate = |alias: &str, args: &[&str], nested: &str| {
            let nested = block(nested, vec![entry(&["console"], None)]);
            let config = block(alias, vec![entry(args, Some(nested))]);
            let mut ctx = ConfigurationValidatorContext {
                used_directives: std::collections::HashSet::new(),
                is_global: true,
                scoped_validators: std::rc::Rc::default(),
                diagnostics: Vec::new(),
                scope: None,
            };
            validate_observability_directives(&config, &mut ctx).unwrap_err()
        };
        for (alias, args, nested) in [
            ("log", &["a.log"][..], "provider"),
            ("log", &["a.log"], "access_log"),
            ("error_log", &["a.log"], "provider"),
            ("error_log", &["a.log"], "error_log"),
            ("console_log", &[], "provider"),
        ] {
            let error = validate(alias, args, nested).to_string();
            let expected = format!("`{nested}` is not allowed in its block");
            assert!(error.contains(&expected), "{error}");
        }
        // This one fails only later, since no module is loaded here.
        let error = validate("log", &["a.log"], "format").to_string();
        assert!(!error.contains("not allowed"), "{error}");
    }
}
