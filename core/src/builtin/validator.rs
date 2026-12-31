//! Built-in configuration validator for core directives.
//!
//! Validates runtime, `strict_hosts`, `shutdown_timeout`, TCP, Unix socket, observability, and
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
                validate_nested!(runtime, used(sub), cpu_affinity, args(*) => [ServerConfigurationValue::Number(0.., _)]);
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

            if let Some(entries) = config.directives.get("shutdown_timeout") {
                used_directives.insert("shutdown_timeout".to_owned());
                entries.iter().try_for_each(validate_shutdown_timeout)?;
            }

            validate_single_entry(config, "tcp")?;
            validate_directive!(config, used_directives, tcp, no_args, {
                let mut sub = std::collections::HashSet::new();
                validate_nested!(tcp, used(sub), listen, args(*) => [ServerConfigurationValue::String(_, _)]);
                validate_listen_addresses(tcp)?;
                validate_nested!(tcp, used(sub), send_buf, args(1) => [ServerConfigurationValue::Number(_, _)]);
                validate_nested!(tcp, used(sub), recv_buf, args(1) => [ServerConfigurationValue::Number(_, _)]);
                validate_nested!(tcp, used(sub), backlog, args(1) => [ServerConfigurationValue::Number(_, _)]);
                validate_nested!(tcp, used(sub), multipath, args(1) => [ServerConfigurationValue::Boolean(_, _)] | args(0) => [ServerConfigurationValue::Boolean(_, _)]);
                validate_nested!(tcp, used(sub), kernel_tls, args(1) => [ServerConfigurationValue::Boolean(_, _)] | args(0) => [ServerConfigurationValue::Boolean(_, _)]);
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

        validate_control_plane_directives(config, ctx)
    }
}

/// Checks that a `shutdown_timeout` has one duration.
fn validate_shutdown_timeout(
    entry: &ServerConfigurationDirectiveEntry,
) -> Result<(), ConfigurationValidationError> {
    if let [value] = entry.args.as_slice()
        && value.as_duration().is_some()
        && entry.children.is_none()
    {
        return Ok(());
    }
    Err(ConfigurationValidationError::from(
        "Invalid directive 'shutdown_timeout': expected one duration of at most 100 years, such as \
         `shutdown_timeout \"30s\"`, or `0` to wait for nothing",
    )
    .with_span(entry_span(entry)))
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

/// Checks a block of `key "value"` directives, whose names can be any.
fn validate_texts(
    block: &ServerConfigurationBlock,
    name: &str,
) -> Result<(), ConfigurationValidationError> {
    for (key, entries) in block.directives.iter() {
        for entry in entries {
            if !matches!(
                entry.args.as_slice(),
                [ServerConfigurationValue::String(_, _)
                    | ServerConfigurationValue::InterpolatedString(_, _)]
            ) || entry.children.is_some()
            {
                return Err(ConfigurationValidationError::from(format!(
                    "Invalid directive '{name}': `{key}` must have one string value"
                ))
                .with_span(entry_span(entry)));
            }
        }
    }
    Ok(())
}

/// Checks an ID of `control_plane.span_links`, which is `length` hex characters that are not all
/// zero: <https://www.w3.org/TR/trace-context/#trace-id>.
fn validate_span_link_id(
    link: &ServerConfigurationBlock,
    name: &str,
    length: usize,
) -> Result<(), ConfigurationValidationError> {
    let Some(entry) = link.directives.get(name).and_then(|entries| entries.last()) else {
        return Err(ConfigurationValidationError::from(format!(
            "Invalid directive 'span_links': `{name}` is missing"
        ))
        .with_span(link.span.clone()));
    };
    let id = entry.get_value().and_then(ServerConfigurationValue::as_str);
    let is_valid = id.is_some_and(|id| {
        id.len() == length
            && id.bytes().all(|byte| byte.is_ascii_hexdigit())
            && id.bytes().any(|byte| byte != b'0')
    });
    if is_valid {
        return Ok(());
    }
    Err(ConfigurationValidationError::from(format!(
        "Invalid directive 'span_links': `{name}` must be {length} hex characters that are not all zero"
    ))
    .with_span(entry_span(entry)))
}

/// Validate the `control_plane` directive, which carries control plane metadata
/// (e.g. Kubernetes resource version, cluster name) and static OpenTelemetry
/// span links for cross-plane traceability.
fn validate_control_plane_directives(
    config: &ServerConfigurationBlock,
    ctx: &mut crate::config::validator::ConfigurationValidatorContext,
) -> Result<(), ConfigurationValidationError> {
    validate_directive!(config, ctx.used_directives, control_plane, no_args, {
        let mut sub = std::collections::HashSet::new();
        validate_nested!(control_plane, used(sub), metadata, no_args);
        validate_nested!(control_plane, used(sub), span_links, no_args);
        crate::check_unused_subdirectives!(
            control_plane,
            sub,
            &mut ctx.diagnostics,
            ctx.scope.clone()
        );
        validate_nested!(control_plane, metadata, {
            validate_texts(metadata, "metadata")?;
        });
        validate_nested!(control_plane, span_links, {
            let mut sub = std::collections::HashSet::new();
            validate_nested!(span_links, used(sub), trace_id, args(1) => [ServerConfigurationValue::String(_, _)]);
            validate_nested!(span_links, used(sub), span_id, args(1) => [ServerConfigurationValue::String(_, _)]);
            validate_nested!(span_links, used(sub), sampled, optional args(1) => [ServerConfigurationValue::Boolean(_, _)]);
            validate_nested!(span_links, used(sub), attributes, no_args);
            crate::check_unused_subdirectives!(
                span_links,
                sub,
                &mut ctx.diagnostics,
                ctx.scope.clone()
            );
            validate_span_link_id(span_links, "trace_id", 32)?;
            validate_span_link_id(span_links, "span_id", 16)?;
            validate_nested!(span_links, attributes, {
                validate_texts(attributes, "attributes")?;
            });
        });
    });
    Ok(())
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
    validate_directive!(config, ctx.used_directives, log, args(1) => [
            ServerConfigurationValue::Boolean(false, _)
                | ServerConfigurationValue::String(_, _)
                | ServerConfigurationValue::InterpolatedString(_, _)
        ],
        {
            validate_observability_alias(log, ctx, "log", &[("provider", "file"), ("access_log", "placeholder.log")])?;
    });

    // Alias: error_log /path/to/error.log { ... } -> observability { provider file; error_log /path/to/error.log; ... }
    validate_directive!(config, ctx.used_directives, error_log, args(1) => [
            ServerConfigurationValue::Boolean(false, _)
                | ServerConfigurationValue::String(_, _)
                | ServerConfigurationValue::InterpolatedString(_, _)
        ],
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

/// Checks the form of the `unix` directives. The HTTP server, which listens on them, checks the
/// values.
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

    // Requirement: a stop waits for as long as the directive says, so a value that is no
    // duration is refused, also if a later one applies.
    #[test]
    fn the_shutdown_timeout_is_a_duration() {
        let validate = |values: &[&[&str]]| {
            let entries = values.iter().map(|args| entry(args, None)).collect();
            BuiltinConfigurationValidator
                .validate_block(&block("shutdown_timeout", entries), &mut context(true))
                .map_err(|error| error.to_string())
        };
        for value in ["0", "30s", "1.5", "5m"] {
            assert_eq!(validate(&[&[value]]), Ok(()), "{value}");
        }
        for values in [
            &[&[][..]][..],
            &[&["soon"]],
            &[&["-1s"]],
            &[&["1s", "2s"]],
            &[&["soon"], &["5s"]],
        ] {
            let error = validate(values).unwrap_err();
            assert!(error.contains("expected one duration"), "{error}");
        }
    }

    fn context(is_global: bool) -> ConfigurationValidatorContext {
        ConfigurationValidatorContext {
            used_directives: std::collections::HashSet::new(),
            is_global,
            scoped_validators: std::rc::Rc::default(),
            diagnostics: Vec::new(),
            scope: None,
        }
    }

    fn error_of(config: &ServerConfigurationBlock) -> Option<String> {
        BuiltinConfigurationValidator
            .validate_block(config, &mut context(true))
            .err()
            .map(|error| error.to_string())
    }

    fn values(args: Vec<ServerConfigurationValue>) -> ServerConfigurationDirectiveEntry {
        ServerConfigurationDirectiveEntry {
            args,
            ..ServerConfigurationDirectiveEntry::default()
        }
    }

    // Requirement: docs/configuration/observability/logging.md: `log` and `error_log` name the
    // file to write to, or are `false`.
    #[test]
    fn a_log_directive_needs_its_path() {
        let boolean = |value| values(vec![ServerConfigurationValue::Boolean(value, None)]);
        for alias in ["log", "error_log"] {
            for entry in [entry(&[], None), boolean(true), entry(&["a", "b"], None)] {
                let error = error_of(&block(alias, vec![entry])).unwrap();
                assert!(error.contains("Invalid directive"), "{error}");
                assert!(!error.contains("provider"), "{error}");
            }
            // The provider is what is missing for a path here, since no module is loaded.
            for entry in [entry(&["a.log"], None), boolean(false)] {
                let error = error_of(&block(alias, vec![entry])).unwrap_or_default();
                assert!(!error.contains("Invalid directive"), "{error}");
            }
        }
    }

    // Requirement: docs/configuration/server/core-directives.md: `cpu_affinity` takes core IDs.
    #[test]
    fn a_negative_core_id_is_refused() {
        let config = |id| {
            let ids = values(vec![
                ServerConfigurationValue::Number(0, None),
                ServerConfigurationValue::Number(id, None),
            ]);
            block(
                "runtime",
                vec![entry(&[], Some(block("cpu_affinity", vec![ids])))],
            )
        };
        assert_eq!(error_of(&config(1)), None);
        assert!(error_of(&config(-1)).unwrap().contains("cpu_affinity"));
    }

    // Requirement: a control plane setting that no signal can carry is an error. A trace ID and
    // a span ID are hex and not all zero (W3C Trace Context, 3.2.2.3 and 3.2.2.4).
    #[test]
    fn unusable_control_plane_settings_are_refused() {
        const TRACE_ID: &str = "4bf92f3577b34da6a3ce929d0e0e4736";
        const SPAN_ID: &str = "00f067aa0ba902b7";
        let control_plane = |name: &str, children| {
            let children = block(name, vec![entry(&[], Some(children))]);
            block("control_plane", vec![entry(&[], Some(children))])
        };
        let link = |ids: &[(&str, &str)]| {
            let mut link = ServerConfigurationBlock::default();
            for (name, id) in ids {
                std::sync::Arc::make_mut(&mut link.directives)
                    .insert((*name).to_owned(), vec![entry(&[id], None)]);
            }
            error_of(&control_plane("span_links", link))
        };
        assert_eq!(link(&[("trace_id", TRACE_ID), ("span_id", SPAN_ID)]), None);
        for ids in [
            &[("trace_id", TRACE_ID)][..],
            &[("span_id", SPAN_ID)],
            &[("trace_id", &"0".repeat(32)), ("span_id", SPAN_ID)],
            &[("trace_id", TRACE_ID), ("span_id", &"0".repeat(16))],
            &[("trace_id", SPAN_ID), ("span_id", SPAN_ID)],
            &[("trace_id", TRACE_ID), ("span_id", "00f067aa0ba902bg")],
        ] {
            assert!(link(ids).is_some(), "{ids:?}");
        }

        let metadata = |args: &[&str]| {
            error_of(&control_plane(
                "metadata",
                block("cluster", vec![entry(args, None)]),
            ))
        };
        assert_eq!(metadata(&["a"]), None);
        for args in [&[][..], &["a", "b"]] {
            assert!(metadata(args).unwrap().contains("`cluster`"), "{args:?}");
        }
        let with_argument = block("control_plane", vec![entry(&["a"], None)]);
        assert!(error_of(&with_argument).is_some());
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
