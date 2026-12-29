use std::collections::HashMap;

use cidr::IpCidr;
use ferric_core::config::validator::{
    ConfigurationValidationError, ConfigurationValidatorContext,
    ConfigurationValidatorDiagnosticKind, entry_span, first_entry_span, validate_scoped_block,
    validate_single_entry,
};
use ferric_core::config::{
    ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationMatcherExpr,
    ServerConfigurationMatcherOperand, ServerConfigurationMatcherOperator,
    ServerConfigurationValue,
};
use ferric_core::{check_unused_subdirectives, validate_directive, validate_nested};

use ferric_http::file_descriptor::SymlinkMode;
use ferric_http::variables::is_variable_name;

use crate::config::{
    BlockDirective, PrepareError, block_argument, check_client_ip_is_unconditional, check_matcher,
    handle_error_codes, path_segments,
};
use crate::handler::file_pipeline::is_index_name;

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct HttpConfigurationValidator;

impl ferric_core::config::validator::ConfigurationValidator for HttpConfigurationValidator {
    fn validate_block(
        &self,
        config: &ferric_core::config::ServerConfigurationBlock,
        ctx: &mut ferric_core::config::validator::ConfigurationValidatorContext,
    ) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
        let is_global = ctx.is_global;
        // Before the settings of nested `tls` directives, which have no effect.
        crate::server::check_tls_is_used(config)?;
        if is_global {
            validate_default_ports(config, ctx)?;
            #[cfg(unix)]
            crate::server::UnixHttpModule::validate_listeners(config)
                .map_err(|e| ConfigurationValidationError::from(e.to_string()))?;
        }

        validate_directive!(config, ctx.used_directives, tls, optional
            args(1) => [ServerConfigurationValue::Boolean(_, _)]
            | args(2) => [
                ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _),
                ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)
            ],
            {
              validate_scoped_block(tls, ctx, "provider", "tls", Some("manual"))?;
        });
        check_tls_providers(config)?;

        validate_http_block(config, ctx)?;

        validate_directive!(config, ctx.used_directives, root, args(1) => [
            ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)
        ], {});
        validate_directive!(config, ctx.used_directives, disable_symlinks, optional args(1) => [
            ServerConfigurationValue::Boolean(_, _) | ServerConfigurationValue::String(_, _)
        ] | args(0) => [
            ServerConfigurationValue::Boolean(_, _)
        ], {});
        check_symlink_modes(config)?;

        validate_directive!(config, ctx.used_directives, admin_email, args(1) => [
            ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)
        ], {});

        validate_directive!(config, ctx.used_directives, index, optional args(?), {});
        check_index_names(config)?;

        validate_directive!(config, ctx.used_directives, trailing_slash_redirect, optional args(1) => [
            ServerConfigurationValue::Boolean(_, _)
        ], {});

        validate_directive!(config, ctx.used_directives, https_redirect, optional args(1) => [
            ServerConfigurationValue::Boolean(_, _)
        ], {});

        validate_client_ip_from_header(config, ctx)?;

        validate_subblocks(config, ctx)?;

        if !is_global {
            add_http_only_best_practice_diagnostics(config, ctx);
            add_location_best_practice_diagnostics(config, ctx);
        }

        Ok(())
    }
}

/// Refuses `disable_symlinks` values that no request could apply.
fn check_symlink_modes(
    config: &ServerConfigurationBlock,
) -> Result<(), ConfigurationValidationError> {
    let entries = config.directives.get("disable_symlinks");
    for entry in entries.into_iter().flatten() {
        for value in &entry.args {
            SymlinkMode::from_config_value(value).map_err(|error| {
                ConfigurationValidationError::from(error.to_string()).with_span(entry_span(entry))
            })?;
        }
    }
    Ok(())
}

/// Refuses `index` names that are no text or lead out of the requested directory.
fn check_index_names(
    config: &ServerConfigurationBlock,
) -> Result<(), ConfigurationValidationError> {
    for entry in config.directives.get("index").into_iter().flatten() {
        let is_text = |value: &ServerConfigurationValue| {
            matches!(
                value,
                ServerConfigurationValue::String(_, _)
                    | ServerConfigurationValue::InterpolatedString(_, _)
            )
        };
        if !entry.args.iter().all(is_text) {
            return Err(ConfigurationValidationError::from(
                "`index` takes file names. Put quotes around a name that is a number or a boolean",
            )
            .with_span(entry_span(entry)));
        }
        let mut names = entry
            .args
            .iter()
            .filter_map(ServerConfigurationValue::as_str);
        if let Some(name) = names.find(|name| !is_index_name(name)) {
            return Err(ConfigurationValidationError::from(format!(
                "`index` takes names of files in the requested directory, but `{name}` is an \
                 absolute path or has `..`"
            ))
            .with_span(entry_span(entry)));
        }
    }
    Ok(())
}

/// Refuses a `tls` directive that turns TLS on without a provider. Only the
/// shorthand `tls <cert> <key>` implies one.
fn check_tls_providers(
    config: &ServerConfigurationBlock,
) -> Result<(), ConfigurationValidationError> {
    for entry in config.directives.get("tls").into_iter().flatten() {
        let is_disabled = entry
            .args
            .first()
            .and_then(ServerConfigurationValue::as_boolean)
            == Some(false);
        let has_provider = entry
            .children
            .as_ref()
            .is_some_and(|children| children.get_value("provider").is_some());
        if !is_disabled && !has_provider && entry.args.len() != 2 {
            return Err(ConfigurationValidationError::from(
                "`tls` has no `provider`. Use `tls { provider acme }` or \
                 `tls { provider local }` for an automatic certificate, or \
                 `provider manual` with `cert` and `key`",
            )
            .with_span(entry_span(entry)));
        }
    }
    Ok(())
}

fn validate_default_ports(
    config: &ServerConfigurationBlock,
    ctx: &mut ConfigurationValidatorContext,
) -> Result<(), ConfigurationValidationError> {
    validate_directive!(config, ctx.used_directives, default_http_port, optional args(1) => [
        ServerConfigurationValue::Number(_, _)
            | ServerConfigurationValue::Boolean(_, _)
    ], {});

    validate_directive!(config, ctx.used_directives, default_https_port, optional args(1) => [
        ServerConfigurationValue::Number(_, _)
            | ServerConfigurationValue::Boolean(_, _)
    ], {});

    if config
        .get_value("default_http_port")
        .and_then(ServerConfigurationValue::as_number)
        .is_some_and(|p| !(0..=65535).contains(&p))
    {
        return Err(ConfigurationValidationError::from(
            "default_http_port must be a number between 0 and 65535",
        )
        .with_span(
            config
                .directives
                .get("default_http_port")
                .and_then(|d| d.last())
                .and_then(|d| d.span.clone()),
        ));
    }
    if config
        .get_value("default_https_port")
        .and_then(ServerConfigurationValue::as_number)
        .is_some_and(|p| !(0..=65535).contains(&p))
    {
        return Err(ConfigurationValidationError::from(
            "default_https_port must be a number between 0 and 65535",
        )
        .with_span(
            config
                .directives
                .get("default_https_port")
                .and_then(|d| d.last())
                .and_then(|d| d.span.clone()),
        ));
    }

    if config
        .get_value("default_http_port")
        .and_then(ServerConfigurationValue::as_boolean)
        == Some(false)
        && config
            .get_value("default_https_port")
            .and_then(ServerConfigurationValue::as_boolean)
            == Some(false)
    {
        ctx.add_best_practice_violation(
            "`default_http_port false` and `default_https_port false` disable implicit listeners for host blocks without explicit ports",
            config.span.clone(),
        );
    }
    Ok(())
}

fn validate_http_block(
    config: &ServerConfigurationBlock,
    ctx: &mut ConfigurationValidatorContext,
) -> Result<(), ConfigurationValidationError> {
    let is_global = ctx.is_global;
    validate_single_entry(config, "http")?;
    validate_directive!(config, ctx.used_directives, http, no_args, {
        let mut sub = std::collections::HashSet::new();

        validate_nested!(http, used(sub), protocols, args(*) => [ServerConfigurationValue::String(_, _)]);
        if let Some(protocols) = http.directives.get("protocols").and_then(|p| p.last())
            && let Err(e) = crate::server::resolve_http_protocols(Some(http))
        {
            return Err(
                ferric_core::config::validator::ConfigurationValidationError::from(e)
                    .with_span(protocols.span.clone()),
            );
        }

        validate_nested!(http, used(sub), options_allowed_methods, args(1) => [
            ServerConfigurationValue::String(_, _)
                | ServerConfigurationValue::InterpolatedString(_, _)
        ]);
        validate_timeout(http)?;
        // The value is sent as an `Allow` response header.
        if let Some(entry) = http
            .directives
            .get("options_allowed_methods")
            .and_then(|entries| entries.last())
            && let Some(ServerConfigurationValue::String(value, span)) = entry.args.first()
            && http::HeaderValue::from_str(value).is_err()
        {
            return Err(ferric_core::config::validator::ConfigurationValidationError::from(
                        "`options_allowed_methods` value is not a valid `Allow` header value; it must not contain control bytes or line breaks",
                    ).with_span(span.clone()));
        }

        validate_nested!(http, used(sub), timeout, args(1) => [
            ServerConfigurationValue::Number(_, _)
                | ServerConfigurationValue::Boolean(false, _)
                | ServerConfigurationValue::String(_, _)
                | ServerConfigurationValue::InterpolatedString(_, _)
        ]);

        if is_global {
            validate_nested!(http, used(sub), url_sanitize, optional args(1) => [ServerConfigurationValue::Boolean(_, _)] | args(0) => [ServerConfigurationValue::Boolean(_, _)]);
            validate_nested!(http, used(sub), url_reject_backslash, optional args(1) => [ServerConfigurationValue::Boolean(_, _)] | args(0) => [ServerConfigurationValue::Boolean(_, _)]);
        }

        validate_nested!(http, used(sub), h1_enable_early_hints, optional args(1) => [ServerConfigurationValue::Boolean(_, _)] | args(0) => [ServerConfigurationValue::Boolean(_, _)]);

        validate_nested!(http, used(sub), early_hints, optional);

        validate_nested!(http, used(sub), h2_initial_window_size, args(1) => [ServerConfigurationValue::Number(_, _)]);
        validate_nested!(http, used(sub), h2_max_frame_size, args(1) => [ServerConfigurationValue::Number(_, _)]);
        validate_nested!(http, used(sub), h2_max_concurrent_streams, args(1) => [ServerConfigurationValue::Number(_, _)]);
        validate_nested!(http, used(sub), h2_max_header_list_size, args(1) => [ServerConfigurationValue::Number(_, _)]);
        validate_nested!(http, used(sub), h2_enable_connect_protocol, optional args(1) => [ServerConfigurationValue::Boolean(_, _)] | args(0) => [ServerConfigurationValue::Boolean(_, _)]);
        if let Err(e) = crate::server::validate_http_settings(Some(http)) {
            return Err(
                ferric_core::config::validator::ConfigurationValidationError::from(e)
                    .with_span(http.span.clone()),
            );
        }

        validate_nested!(http, used(sub), h3_qpack_max_table_capacity, args(1) => [ServerConfigurationValue::Number(_, _)]);
        validate_nested!(http, used(sub), h3_qpack_blocked_streams, args(1) => [ServerConfigurationValue::Number(_, _)]);
        validate_nested!(http, used(sub), h3_max_field_section_size, args(1) => [ServerConfigurationValue::Number(_, _)]);
        validate_nested!(http, used(sub), h3_enable_connect_protocol, optional args(1) => [ServerConfigurationValue::Boolean(_, _)] | args(0) => [ServerConfigurationValue::Boolean(_, _)]);

        validate_single_entry(http, "trace")?;
        validate_nested!(http, used(sub), trace, {
            let mut trace_sub = std::collections::HashSet::new();
            validate_nested!(trace, used(trace_sub), generate, optional args(1) => [ServerConfigurationValue::Boolean(_, _)] | args(0) => [ServerConfigurationValue::Boolean(_, _)]);
            validate_nested!(trace, used(trace_sub), trust_request, optional args(1) => [ServerConfigurationValue::Boolean(_, _)] | args(0) => [ServerConfigurationValue::Boolean(_, _)]);
            check_unused_subdirectives!(trace, trace_sub, &mut ctx.diagnostics, ctx.scope.clone());
        });

        validate_nested!(http, used(sub), trace_sampling, {
            if let Some(entries) = http.directives.get("trace_sampling") {
                for entry in entries {
                    ferric_observability::sampler::validate_trace_sampling_directive(entry, ctx)?;
                }
            }
        });

        // PROXY protocol. The PROXY header is parsed before the request, so
        // this setting only applies from the global `http` block or from the
        // host block without a hostname.
        validate_nested!(http, used(sub), protocol_proxy, optional args(1) => [
            ServerConfigurationValue::Boolean(_, _)
        ] | args(0) => [
            ServerConfigurationValue::Boolean(_, _)
        ]);
        if last_flag(http, "protocol_proxy") == Some(true) {
            ctx.add_best_practice_violation(
                "`protocol_proxy` trusts client-provided PROXY protocol addresses; enable it only on listeners reachable exclusively by trusted load balancers",
                first_entry_span(http, "protocol_proxy"),
            );
        }

        add_http_block_best_practice_diagnostics(http, ctx);
        check_unused_subdirectives!(http, sub, &mut ctx.diagnostics, ctx.scope.clone());
    });
    Ok(())
}

/// Refuses a `timeout` that is no duration. Loading would use the default one
/// instead.
fn validate_timeout(http: &ServerConfigurationBlock) -> Result<(), ConfigurationValidationError> {
    for entry in http.directives.get("timeout").into_iter().flatten() {
        let is_usable = entry.args.first().is_some_and(|value| {
            value.as_boolean() == Some(false) || value.as_duration().is_some()
        });
        if !is_usable {
            return Err(ConfigurationValidationError::from(
                "Invalid `timeout` in the `http` block: expected a duration of at most 100 years, or `false`",
            )
            .with_span(entry_span(entry)));
        }
    }
    Ok(())
}

fn validate_client_ip_from_header(
    config: &ServerConfigurationBlock,
    ctx: &mut ConfigurationValidatorContext,
) -> Result<(), ConfigurationValidationError> {
    if let Some(entries) = config.directives.get("client_ip_from_header") {
        ctx.used_directives
            .insert("client_ip_from_header".to_string());
        for entry in entries {
            if entry.args.len() != 1 {
                return Err(ConfigurationValidationError::from(format!(
                    "Invalid directive 'client_ip_from_header': expected 1 argument, got {}",
                    entry.args.len()
                ))
                .with_span(entry_span(entry)));
            }
            if !matches!(
                entry.args.first(),
                Some(
                    ServerConfigurationValue::String(_, _)
                        | ServerConfigurationValue::InterpolatedString(_, _)
                )
            ) {
                return Err(ConfigurationValidationError::from(
                    "Invalid directive 'client_ip_from_header': argument type mismatch",
                )
                .with_span(entry_span(entry)));
            }

            if let Some(children) = &entry.children {
                for directive_name in children.directives.keys() {
                    if directive_name != "trusted_proxy" {
                        return Err(ConfigurationValidationError::from(format!(
                            "Invalid directive 'client_ip_from_header': unknown nested directive '{directive_name}'"
                        ))
                        .with_span(entry_span(entry)));
                    }
                }

                if let Some(trusted_proxy_entries) = children.directives.get("trusted_proxy") {
                    ctx.used_directives.insert("trusted_proxy".to_string());
                    let mut has_trusted_proxy = false;
                    for trusted_proxy_entry in trusted_proxy_entries {
                        if trusted_proxy_entry.args.is_empty() {
                            return Err(ConfigurationValidationError::from(
                                "Invalid directive 'trusted_proxy': expected at least one IP or CIDR",
                            )
                            .with_span(entry_span(trusted_proxy_entry)));
                        }

                        for arg in &trusted_proxy_entry.args {
                            if !matches!(
                                arg,
                                ServerConfigurationValue::String(_, _)
                                    | ServerConfigurationValue::InterpolatedString(_, _)
                            ) {
                                return Err(ConfigurationValidationError::from(
                                    "Invalid directive 'trusted_proxy': argument type mismatch",
                                )
                                .with_span(entry_span(trusted_proxy_entry)));
                            }

                            let Some(expanded) = arg.as_string_with_interpolations(&HashMap::<
                                String,
                                String,
                            >::new(
                            )) else {
                                return Err(ConfigurationValidationError::from(
                                    "Invalid directive 'trusted_proxy': argument type mismatch",
                                )
                                .with_span(entry_span(trusted_proxy_entry)));
                            };
                            if expanded.parse::<IpCidr>().is_err() {
                                return Err(ConfigurationValidationError::from(format!(
                                    "Invalid directive 'trusted_proxy': '{expanded}' is not a valid IP or CIDR"
                                ))
                                .with_span(entry_span(trusted_proxy_entry)));
                            }
                            has_trusted_proxy = true;
                            if expanded == "0.0.0.0/0" || expanded == "::/0" {
                                ctx.add_best_practice_violation(
                                    "`trusted_proxy` trusts every source address; restrict forwarded client IP headers to reverse proxies you control",
                                    trusted_proxy_entry.span.clone(),
                                );
                            }
                        }
                    }
                    if !has_trusted_proxy {
                        ctx.add_best_practice_violation(
                            "`client_ip_from_header` has no trusted proxy ranges, so forwarded client IP headers and `X-Forwarded-Proto` will be ignored",
                            entry.span.clone(),
                        );
                    }
                } else {
                    ctx.add_best_practice_violation(
                        "`client_ip_from_header` should include `trusted_proxy` ranges for the reverse proxies allowed to supply client IP headers and `X-Forwarded-Proto`",
                        entry.span.clone(),
                    );
                }
            } else {
                ctx.add_best_practice_violation(
                    "`client_ip_from_header` should include a nested `trusted_proxy` block because Ferric ignores forwarded client IP headers and `X-Forwarded-Proto` from other addresses",
                    entry.span.clone(),
                );
            }
        }
    }
    Ok(())
}

/// Reports what makes loading refuse `entry`, at its position.
fn prepare_error(
    error: &PrepareError,
    entry: &ServerConfigurationDirectiveEntry,
) -> ConfigurationValidationError {
    ConfigurationValidationError::from(error.to_string()).with_span(entry_span(entry))
}

/// Validates that `if` or `if_not` directives have blocks and name defined
/// matchers whose conditions can work.
fn validate_conditional_blocks(
    config: &ServerConfigurationBlock,
    ctx: &mut ConfigurationValidatorContext,
    block_directive: BlockDirective,
) -> Result<(), ConfigurationValidationError> {
    let directive = block_directive.name();
    let Some(entries) = config.directives.get(directive) else {
        return Ok(());
    };
    ctx.used_directives.insert(directive.to_string());
    for entry in entries {
        let Some(children) = &entry.children else {
            return Err(ConfigurationValidationError::from(format!(
                "`{directive}` directive must have a block"
            ))
            .with_span(entry_span(entry)));
        };
        check_host_only_directives(children, block_directive)?;
        check_client_ip_is_unconditional(children, block_directive)
            .map_err(|e| prepare_error(&e, entry))?;
        let name = block_argument(entry, block_directive).map_err(|e| prepare_error(&e, entry))?;
        let Some(matcher) = config.matchers.get(name) else {
            return Err(ConfigurationValidationError::from(format!(
                "Undefined matcher '{name}' for `{directive}` block"
            ))
            .with_span(entry_span(entry)));
        };
        if let Err(error) = check_matcher(&matcher.exprs) {
            return Err(ConfigurationValidationError::from(format!(
                "Invalid matcher '{name}' for `{directive}` block: {error}"
            ))
            .with_span(entry_span(entry)));
        }
        for expr in &matcher.exprs {
            if let Some(message) = condition_warning(name, expr) {
                let span = matcher.span.clone();
                ctx.diagnostics.push(ctx.create_diagnostic(
                    ConfigurationValidatorDiagnosticKind::SecurityWarning,
                    message,
                    span,
                ));
            }
        }
    }
    Ok(())
}

/// What a condition of the matcher `name` may do other than its author expects.
fn condition_warning(name: &str, expr: &ServerConfigurationMatcherExpr) -> Option<String> {
    match &expr.right {
        ServerConfigurationMatcherOperand::String(text) if is_variable_name(text) => Some(format!(
            "Matcher '{name}' compares with the text `{text}`, not with the variable of that name; to use the variable, write \"{{{{{text}}}}}\""
        )),
        ServerConfigurationMatcherOperand::Identifier(variable)
            if expr.op == ServerConfigurationMatcherOperator::NotRegex
                // Its value is fixed, and was checked before.
                && !variable.starts_with("env.") =>
        {
            Some(format!(
                "Matcher '{name}' takes the pattern of `!~` from the variable `{variable}`; the condition is not met when the variable is unset or is no valid pattern, so an `if` block that denies access can be passed"
            ))
        }
        ServerConfigurationMatcherOperand::String(_)
        | ServerConfigurationMatcherOperand::Identifier(_)
        | ServerConfigurationMatcherOperand::Integer(_)
        | ServerConfigurationMatcherOperand::Float(_) => None,
    }
}

/// Refuses directives in a nested block that Ferric reads before it knows which
/// nested blocks apply, so that they would have no effect there.
fn check_host_only_directives(
    block: &ServerConfigurationBlock,
    directive: BlockDirective,
) -> Result<(), ConfigurationValidationError> {
    let http_settings = block
        .directives
        .get("http")
        .into_iter()
        .flatten()
        .filter_map(|entry| entry.children.as_ref())
        .flat_map(|http| http.directives.iter())
        .filter(|(name, _)| *name != "options_allowed_methods");
    let host_only = block
        .directives
        .iter()
        .filter(|(name, _)| {
            matches!(
                name.as_str(),
                "observability" | "log" | "error_log" | "console_log"
            )
        })
        .chain(http_settings)
        .min_by_key(|(name, _)| *name);
    let Some((name, entries)) = host_only else {
        return Ok(());
    };
    Err(ConfigurationValidationError::from(format!(
        "`{name}` has no effect in a `{}` block, because Ferric reads it before it matches the \
         request with such blocks. Move it to the host block or to the global block",
        directive.name()
    ))
    .with_span(entries.first().and_then(entry_span)))
}

/// Validates that `if`, `if_not`, `location` and `handle_error` directives
/// have blocks and arguments they can use.
fn validate_subblocks(
    config: &ServerConfigurationBlock,
    ctx: &mut ConfigurationValidatorContext,
) -> Result<(), ConfigurationValidationError> {
    for directive in [BlockDirective::If, BlockDirective::IfNot] {
        validate_conditional_blocks(config, ctx, directive)?;
    }
    if config.directives.contains_key("location") {
        ctx.used_directives.insert("location".to_string());
        for location_block in config
            .directives
            .get("location")
            .iter()
            .flat_map(|v| v.iter())
        {
            let Some(children) = &location_block.children else {
                return Err(ConfigurationValidationError::from(
                    "`location` directive must have a block",
                )
                .with_span(entry_span(location_block)));
            };
            check_host_only_directives(children, BlockDirective::Location)?;
            block_argument(location_block, BlockDirective::Location)
                .map_err(|e| prepare_error(&e, location_block))?;
        }
    }
    if config.directives.contains_key("handle_error") {
        ctx.used_directives.insert("handle_error".to_string());
        for handle_error_block in config
            .directives
            .get("handle_error")
            .iter()
            .flat_map(|v| v.iter())
        {
            let Some(children) = &handle_error_block.children else {
                return Err(ConfigurationValidationError::from(
                    "`handle_error` directive must have a block",
                )
                .with_span(entry_span(handle_error_block)));
            };
            check_host_only_directives(children, BlockDirective::HandleError)?;
            check_client_ip_is_unconditional(children, BlockDirective::HandleError)
                .map_err(|e| prepare_error(&e, handle_error_block))?;
            handle_error_codes(handle_error_block)
                .map_err(|e| prepare_error(&e, handle_error_block))?;
            warn_about_public_error_blocks(children, ctx);
        }
    }
    Ok(())
}

/// Reports `basic_auth false` and `auth_to false` in a `handle_error` block that can answer with
/// more than a `status`. The request runs again under such a block, so every handler of the host
/// answers it without a login.
fn warn_about_public_error_blocks(
    block: &ServerConfigurationBlock,
    ctx: &mut ConfigurationValidatorContext,
) {
    let entries = |name| block.directives.get(name).into_iter().flatten();
    let answers_every_path = entries("status").any(|status| {
        status.children.as_ref().is_none_or(|options| {
            !options.directives.contains_key("url") && !options.directives.contains_key("regex")
        })
    });
    if answers_every_path {
        return;
    }
    for name in ["basic_auth", "auth_to"] {
        let is_off = |entry: &&ServerConfigurationDirectiveEntry| {
            matches!(
                entry.args.first(),
                Some(ServerConfigurationValue::Boolean(false, _))
            )
        };
        let Some(off) = entries(name).find(is_off) else {
            continue;
        };
        if entries(name).all(|entry| is_off(&entry)) {
            ctx.diagnostics.push(ctx.create_diagnostic(
                ConfigurationValidatorDiagnosticKind::SecurityWarning,
                format!(
                    "`{name} false` in a `handle_error` block without a `status` for every path; after such an error, Ferric answers the original request without this login, also with files and applications. Add a `status` without `url` and `regex`, or remove `{name} false`"
                ),
                entry_span(off),
            ));
        }
    }
    for directive in ["location", "if", "if_not"] {
        for nested in entries(directive).filter_map(|entry| entry.children.as_ref()) {
            warn_about_public_error_blocks(nested, ctx);
        }
    }
}

fn last_flag(block: &ServerConfigurationBlock, directive: &str) -> Option<bool> {
    block
        .directives
        .get(directive)
        .and_then(|entries| entries.last())
        .map(ServerConfigurationDirectiveEntry::get_flag)
}

fn add_http_block_best_practice_diagnostics(
    http: &ServerConfigurationBlock,
    ctx: &mut ConfigurationValidatorContext,
) {
    if last_flag(http, "url_sanitize") == Some(false) {
        ctx.add_best_practice_violation(
            "`url_sanitize false` disables request path traversal normalization before routing; keep URL sanitization enabled unless a specific backend requires raw paths",
            first_entry_span(http, "url_sanitize"),
        );
    }

    if last_flag(http, "url_reject_backslash") == Some(false) {
        ctx.add_best_practice_violation(
            "`url_reject_backslash false` permits backslashes in request paths; keep rejection enabled to avoid backend path interpretation issues",
            first_entry_span(http, "url_reject_backslash"),
        );
    }

    if last_flag(http, "timeout") == Some(false) {
        ctx.add_best_practice_violation(
            "`timeout false` disables request pipeline timeouts; configure a bounded timeout to reduce slow request resource exhaustion",
            first_entry_span(http, "timeout"),
        );
    }

    if let Some(entries) = http.directives.get("options_allowed_methods") {
        for entry in entries {
            if let Some(methods) = entry
                .args
                .first()
                .and_then(|value| value.as_string_with_interpolations(&HashMap::new()))
            {
                let has_sensitive_method = methods.split(',').map(str::trim).any(|method| {
                    method.eq_ignore_ascii_case("TRACE") || method.eq_ignore_ascii_case("CONNECT")
                });
                if has_sensitive_method {
                    ctx.add_best_practice_violation(
                        "`options_allowed_methods` advertises TRACE or CONNECT; avoid exposing methods you do not intentionally support",
                        entry_span(entry),
                    );
                }
            }
        }
    }
}

fn add_location_best_practice_diagnostics(
    config: &ServerConfigurationBlock,
    ctx: &mut ConfigurationValidatorContext,
) {
    let mut unique_pathnames = std::collections::HashSet::new();

    for entry in config.directives.get("location").unwrap_or(&vec![]) {
        if let Some(pathname) = entry.args.first().and_then(|value| value.as_str()) {
            // `/admin` and `/admin/` are one location.
            if !unique_pathnames.insert(path_segments(pathname)) {
                ctx.add_best_practice_violation(
                    format!("`location` block with duplicate pathname: {pathname}"),
                    entry_span(entry),
                );
            }
        }
    }
}

/// Emit a best-practice violation when a non-localhost host block has no TLS
/// configuration, reminding the operator to ensure TLS termination happens
/// somewhere in the request path.
fn add_http_only_best_practice_diagnostics(
    config: &ServerConfigurationBlock,
    ctx: &mut ConfigurationValidatorContext,
) {
    if config.directives.contains_key("tls") {
        return;
    }

    if let Some(scope) = &ctx.scope
        && let Some(hostname) = extract_hostname_from_scope(scope)
        && !is_localhost_hostname(&hostname)
    {
        ctx.add_best_practice_violation(
                    "HTTP-only deployment detected. Ensure TLS termination is performed by an upstream proxy or load balancer.",
                    config.span.clone(),
                );
    }
}

// FIXME: for a scope like `http port 80 host example.com`, `nth(1)` is the
// port number, so this returns `None` and the HTTP-only diagnostic never fires.
fn extract_hostname_from_scope(scope: &str) -> Option<String> {
    let rest = scope.strip_prefix("http ")?;
    let after_port = rest.split_whitespace().nth(1)?;
    let hostname = after_port.strip_prefix("host ")?;
    Some(hostname.split_whitespace().next()?.to_string())
}

fn is_localhost_hostname(hostname: &str) -> bool {
    let lower = hostname.to_ascii_lowercase();
    lower == "localhost"
        || lower == "127.0.0.1"
        || lower == "::1"
        || lower == "[::1]"
        || lower.starts_with("127.")
        || lower.ends_with(".localhost")
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;
    use crate::config::testing::{
        CLIENT_IP_IN_BLOCKS, REFUSED_BLOCK_ARGUMENTS, client_ip_in_block, http_hosts, parse,
    };

    /// Validates the subblocks of every host block of `config`.
    fn validate(config: &str) -> Result<(), String> {
        warnings(config).map(drop)
    }

    /// The messages of the diagnostics for the blocks of all hosts.
    fn warnings(config: &str) -> Result<Vec<String>, String> {
        let mut messages = Vec::new();
        for (_, block) in http_hosts(&parse(config)) {
            let mut ctx = ConfigurationValidatorContext {
                used_directives: HashSet::new(),
                is_global: false,
                scoped_validators: std::rc::Rc::new(HashMap::new()),
                diagnostics: Vec::new(),
                scope: None,
            };
            validate_subblocks(&block, &mut ctx).map_err(|e| e.to_string())?;
            messages.extend(ctx.diagnostics.into_iter().map(|d| d.message));
        }
        Ok(messages)
    }

    // Requirement: no `trace` block replaces another one without an error.
    #[test]
    fn a_second_trace_block_is_refused() {
        let validate = |traces: &str| {
            let config = parse(&format!("example.com:80 {{\nhttp {{\n{traces}\n}}\n}}"));
            let (_, block) = http_hosts(&config).remove(0);
            let mut ctx = ConfigurationValidatorContext {
                used_directives: HashSet::new(),
                is_global: false,
                scoped_validators: std::rc::Rc::new(HashMap::new()),
                diagnostics: Vec::new(),
                scope: None,
            };
            validate_http_block(&block, &mut ctx).map_err(|e| e.to_string())
        };
        let first = "trace {\ngenerate false\n}";
        assert_eq!(validate(first), Ok(()));
        let error = validate(&format!("{first}\ntrace {{\ntrust_request\n}}")).unwrap_err();
        assert!(error.contains("only one `trace` block"), "{error}");
    }

    // Requirement: `ferric validate` tells when a client could keep `!~` from
    // being met with a pattern that does not compile.
    #[test]
    fn a_variable_pattern_of_not_regex_is_reported() {
        for (condition, warned) in [
            ("remote.ip !~ \"{{request.header.x_pattern}}\"", true),
            ("remote.ip !~ \"^10\"", false),
            ("remote.ip ~ \"{{request.header.x_pattern}}\"", false),
            ("remote.ip != \"{{request.header.x_pattern}}\"", false),
        ] {
            for directive in ["if", "if_not"] {
                let messages = warnings(&format!(
                    "match test {{\n{condition}\n}}\nexample.com:80 {{\n{directive} test {{\nstatus 403\n}}\n}}"
                ))
                .unwrap();
                let is_reported = messages.iter().any(|m| m.contains("`!~`"));
                assert_eq!(is_reported, warned, "{directive} {condition}: {messages:?}");
            }
        }
    }

    // Requirement: `ferric validate` tells when a `handle_error` block makes the content of a
    // host with a login public.
    #[test]
    fn an_error_block_without_a_login_is_reported() {
        let one_path = "status 401 {\nurl /login\nbody x\n}";
        for (block, warned) in [
            ("basic_auth false", true),
            ("auth_to false", true),
            (&*format!("basic_auth false\n{one_path}"), true),
            ("basic_auth false\nstatus 401 {\nregex \"^/a\"\n}", true),
            ("location /a {\nbasic_auth false\n}", true),
            ("basic_auth false\nstatus 401 {\nbody x\n}", false),
            (&*format!("{one_path}\nstatus 401\nbasic_auth false"), false),
            ("status 401\nlocation /a {\nauth_to false\n}", false),
            ("auth_to false\nauth_to \"http://auth/\"", false),
            (one_path, false),
        ] {
            let messages = warnings(&format!(
                "example.com:80 {{\nhandle_error 401 {{\n{block}\n}}\n}}"
            ))
            .unwrap();
            let is_reported = messages.iter().any(|m| m.contains("`handle_error`"));
            assert_eq!(is_reported, warned, "{block}: {messages:?}");
        }
    }

    // Requirement: `ferric validate` tells when a condition compares with the
    // name of a variable instead of its value.
    #[test]
    fn a_variable_name_as_text_is_reported() {
        for (condition, warned) in [
            ("\"en\" in request.header.accept_language", true),
            ("\"en\" in \"{{request.header.accept_language}}\"", false),
            ("request.host == \"server.ip\"", true),
            ("request.host == server.example.com", false),
            ("request.method in \"GET,POST\"", false),
            ("request.uri.path ~ \"^/request.uri\"", false),
        ] {
            let messages = warnings(&format!(
                "match test {{\n{condition}\n}}\nexample.com:80 {{\nif test {{\nstatus 403\n}}\n}}"
            ))
            .unwrap();
            let is_reported = messages.iter().any(|m| m.contains("write \"{{"));
            assert_eq!(is_reported, warned, "{condition}: {messages:?}");
        }
    }

    // Requirement: `ferric validate` refuses a timeout that cannot be applied.
    #[test]
    fn unusable_timeouts_are_refused() {
        for (timeout, valid) in [
            ("30", true),
            ("\"30s\"", true),
            ("false", true),
            ("9223372036854775807", false),
            ("\"9000000000000000000s\"", false),
            ("\"soon\"", false),
        ] {
            let block = parse(&format!("{{\ntimeout {timeout}\n}}")).global_config;
            assert_eq!(validate_timeout(&block).is_ok(), valid, "{timeout}");
        }
    }

    // Requirement: `ferric validate` refuses a `tls` directive that no
    // listener can use.
    #[test]
    fn tls_without_a_provider_is_refused() {
        for (tls, valid) in [
            ("tls", false),
            ("tls true", false),
            ("tls {\nclient_auth\n}", false),
            ("tls {\ncert \"/c.pem\"\nkey \"/k.pem\"\n}", false),
            ("tls false", true),
            ("tls {\nprovider local\n}", true),
            ("tls \"/c.pem\" \"/k.pem\"", true),
            ("tls \"/c.pem\" \"/k.pem\" {\nclient_auth\n}", true),
        ] {
            let config = parse(&format!("{{\n{tls}\n}}")).global_config;
            let result = check_tls_providers(&config).map_err(|error| error.to_string());
            assert_eq!(result.is_ok(), valid, "{tls}: {result:?}");
        }
    }

    // Requirement: a value that no request could apply is an error of the
    // configuration, not of every request.
    #[test]
    fn unknown_symlink_modes_are_refused() {
        for (value, valid) in [
            ("", true),
            ("true", true),
            ("false", true),
            ("if_not_owner", true),
            ("disable_not_owner", false),
            ("yes", false),
        ] {
            let config = parse(&format!("{{\ndisable_symlinks {value}\n}}")).global_config;
            assert_eq!(check_symlink_modes(&config).is_ok(), valid, "{value}");
        }
    }

    // Requirement: HTTP/2 limits that Ferric cannot apply are refused when the
    // configuration is checked (they are 32-bit values, RFC 9113 section 6.5.1).
    #[test]
    fn http2_limits_that_do_not_fit_are_refused() {
        for name in ["h2_max_concurrent_streams", "h2_max_header_list_size"] {
            for (value, valid) in [
                ("0", true),
                ("4294967295", true),
                ("4294967296", false),
                ("-1", false),
            ] {
                let config = parse(&format!("{{\nhttp {{\n{name} {value}\n}}\n}}")).global_config;
                let mut ctx = ConfigurationValidatorContext {
                    used_directives: HashSet::new(),
                    is_global: true,
                    scoped_validators: std::rc::Rc::new(HashMap::new()),
                    diagnostics: Vec::new(),
                    scope: None,
                };
                let result = validate_http_block(&config, &mut ctx).map_err(|e| e.to_string());
                assert_eq!(result.is_ok(), valid, "{name} {value}: {result:?}");
            }
        }
    }

    // Requirement: a directive that has no effect in a nested block is refused
    // there.
    #[test]
    fn settings_of_a_host_are_refused_in_nested_blocks() {
        for (settings, refused) in [
            ("log \"/a.log\"", Some("log")),
            ("error_log \"/a.log\"", Some("error_log")),
            ("console_log", Some("console_log")),
            ("observability {\nprovider otlp\n}", Some("observability")),
            ("http {\ntimeout 5\n}", Some("timeout")),
            ("http {\nprotocol_proxy\n}", Some("protocol_proxy")),
            ("http {\ntrace {\ngenerate\n}\n}", Some("trace")),
            ("http {\noptions_allowed_methods GET\n}", None),
            ("control_plane {\nname a\n}", None),
        ] {
            for block in ["location /a", "if any", "if_not any", "handle_error 404"] {
                let result = validate(&format!(
                    "match any {{ request.method == GET }}\nexample.com:80 {{\n{block} {{\n{settings}\n}}\n}}"
                ));
                match (result, refused) {
                    (Ok(()), None) => {}
                    (Err(message), Some(name)) => assert!(
                        message.starts_with(&format!("`{name}` has no effect")),
                        "{message}"
                    ),
                    (result, _) => panic!("{block} {settings}: {result:?}"),
                }
            }
        }
    }

    // Requirement: an `index` name that would never be used is an error.
    #[test]
    fn index_names_outside_the_directory_are_refused() {
        for (names, refused) in [
            ("index.html index.htm", None),
            ("app/index.html ./index.html ..index.html", None),
            ("index.html /index.php", Some("/index.php")),
            ("\"../shared/index.html\"", Some("../shared/index.html")),
            ("app/../index.html", Some("app/../index.html")),
            ("a.html\nindex /b.html", Some("/b.html")),
            ("\"{{env.FERRIC_TEST_INDEX}}\"", None),
            ("index.html 404", Some("number")),
            ("false", Some("boolean")),
        ] {
            let config = parse(&format!("{{\nindex {names}\n}}")).global_config;
            let message = check_index_names(&config).err().map(|e| e.to_string());
            match (&message, refused) {
                (None, None) => {}
                (Some(message), Some(name)) => assert!(message.contains(name), "{message}"),
                _ => panic!("{names}: {message:?}"),
            }
        }
    }

    // Requirement: `ferric validate` refuses the block arguments that loading
    // refuses.
    #[test]
    fn unusable_block_arguments_are_refused() {
        for (directive, message) in REFUSED_BLOCK_ARGUMENTS {
            let config = format!(
                "match any {{ request.method == GET }}\nexample.com:80 {{\n{directive} {{\nstatus 403\n}}\n}}"
            );
            assert_eq!(validate(&config).unwrap_err(), *message, "{directive}");
        }
    }

    // Requirement: `ferric validate` refuses a matcher whose regex does not
    // compile, as loading it does.
    #[test]
    fn invalid_regex_in_a_used_matcher_is_refused() {
        for directive in ["if", "if_not"] {
            let error = validate(&format!(
                r#"
match admin {{
    request.uri.path ~ "^/admin("
}}

example.com:80 {{
    {directive} admin {{
        status 403
    }}
}}
"#
            ))
            .unwrap_err();
            assert!(
                error.starts_with(&format!(
                    "Invalid matcher 'admin' for `{directive}` block: Invalid regex pattern"
                )),
                "{error}"
            );
        }
    }

    // Requirement: `ferric validate` refuses a guard whose secret is missing.
    #[test]
    fn a_missing_environment_variable_in_a_used_matcher_is_refused() {
        for directive in ["if", "if_not"] {
            let error = validate(&format!(
                "match authorized {{\nrequest.header.x_api_key == \"{{{{env.FERRIC_TEST_UNSET}}}}\"\n}}\n\
                 example.com:80 {{\n{directive} authorized {{\nstatus 403\n}}\n}}"
            ))
            .unwrap_err();
            assert!(
                error.starts_with(&format!(
                    "Invalid matcher 'authorized' for `{directive}` block: The environment variable 'FERRIC_TEST_UNSET' is not set"
                )),
                "{error}"
            );
        }
    }

    // Requirement: `ferric validate` refuses what loading refuses.
    #[test]
    fn a_client_ip_that_depends_on_a_condition_is_refused() {
        for (directive, valid) in CLIENT_IP_IN_BLOCKS {
            let result = validate(&client_ip_in_block(directive));
            assert_eq!(result.is_ok(), *valid, "{directive}: {result:?}");
        }
    }
}
