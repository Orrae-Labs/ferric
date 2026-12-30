use std::collections::HashMap;
use std::str::FromStr;

use ferric_core::config::parse_duration;
use ferric_core::config::validator::{
    ConfigurationValidationError, ConfigurationValidator, ConfigurationValidatorContext,
    entry_span, first_entry_span,
};
use ferric_core::config::{
    ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationSpan,
    ServerConfigurationValue,
};
use http::header::HeaderName;

use crate::config::tls_files::{
    CredentialEntries, TlsFileError, fixed_ca_path, read_ca_bundle, read_credentials,
};
use crate::config::{
    depends_on_request, parse_active_health_check, parse_affinity_entry, parse_algorithm,
    parse_proxy_header,
};
use crate::types::backend_url::BackendUrl;
use crate::types::flapping::MAX_FLAPPING_TRANSITIONS;
use crate::types::health::UpstreamHealthCheckConfig;
use crate::types::srv::srv_scheme;

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ProxyConfigurationValidator;

impl ConfigurationValidator for ProxyConfigurationValidator {
    fn validate_block(
        &self,
        config: &ServerConfigurationBlock,
        ctx: &mut ferric_core::config::validator::ConfigurationValidatorContext,
    ) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
        let is_global = ctx.is_global;
        let used_directives = &mut ctx.used_directives;
        if is_global && config.directives.contains_key("proxy_concurrent_conns") {
            used_directives.insert("proxy_concurrent_conns".to_string());
            validate_number(config, "proxy_concurrent_conns", 1)?;
        }
        if let Some(entries) = config.directives.get("proxy") {
            used_directives.insert("proxy".to_string());
            validate_proxy_entries(entries, ctx)?;
            if let [_, .., last] = entries.as_slice() {
                ctx.add_best_practice_violation(
                    "`proxy` is set several times in this block, and only the last one is used; to use several backends, list them as `upstream` in one `proxy` block",
                    entry_span(last),
                );
            }
        }
        Ok(())
    }
}

fn validate_proxy_entries(
    entries: &[ServerConfigurationDirectiveEntry],
    ctx: &mut ConfigurationValidatorContext,
) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
    for entry in entries {
        if entry.args.len() > 1 {
            return Err(ConfigurationValidationError::from(
                "The `proxy` directive may have at most one shorthand upstream argument",
            )
            .with_span(entry_span(entry)));
        }
        for arg in &entry.args {
            if arg.as_string_with_interpolations(&HashMap::new()).is_none() {
                return Err(ConfigurationValidationError::from(
                    "Invalid proxy upstream URL — expected a string",
                )
                .with_span(entry_span(entry)));
            }
            validate_upstream_url(arg, entry)?;
        }
        if let Some(block) = &entry.children {
            validate_proxy_block(block, ctx)?;
            if block_flag(block, "http3_only") == Some(true) {
                validate_http3_only(entry, block)?;
            }
        }
    }
    Ok(())
}

fn validate_lb_algorithm(
    block: &ServerConfigurationBlock,
    ctx: &mut ConfigurationValidatorContext,
    sub: &mut std::collections::HashSet<String>,
) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
    ferric_core::validate_nested!(block, used(sub), algorithm, args(1) => [ServerConfigurationValue::String(_, _)]);
    if let Some(algorithm) = block.directives.get("algorithm").and_then(|a| a.last())
        && algorithm
            .args
            .first()
            .is_some_and(|v| v.as_str() == Some("p2c_ewma"))
        && let Some(algo_children) = &algorithm.children
    {
        let mut sub = std::collections::HashSet::new();
        ferric_core::validate_nested!(algo_children, used(sub), alpha, args(1) => [ServerConfigurationValue::Number(_, _) | ServerConfigurationValue::Float(_, _)]);
        ferric_core::validate_nested!(algo_children, used(sub), connection_penalty, args(1) => [ServerConfigurationValue::Number(_, _) | ServerConfigurationValue::Float(_, _)]);
        if algo_children.directives.contains_key("decay_half_life") {
            sub.insert("decay_half_life".to_string());
        }
        validate_duration(algo_children, "decay_half_life")?;
        if algo_children.directives.contains_key("default_ewma") {
            sub.insert("default_ewma".to_string());
        }
        validate_duration(algo_children, "default_ewma")?;

        ferric_core::check_unused_subdirectives!(
            algo_children,
            sub,
            &mut ctx.diagnostics,
            ctx.scope.clone()
        );
    }
    // With the parser of the requests, which would fail each of them.
    if let Some(algorithm) = block.directives.get("algorithm").and_then(|a| a.last()) {
        parse_algorithm(algorithm).map_err(|error| {
            ConfigurationValidationError::from(error).with_span(entry_span(algorithm))
        })?;
    }

    Ok(())
}

/// Checks `affinity` with the parser of the requests, which would fail each of
/// them. Without a type, Ferric ignores it, so it stays unused.
fn validate_affinity(
    block: &ServerConfigurationBlock,
    sub: &mut std::collections::HashSet<String>,
) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
    if let Some(entry) = block.directives.get("affinity").and_then(|a| a.last())
        && let Some(affinity_type) = entry.args.first().and_then(|v| v.as_str())
    {
        parse_affinity_entry(affinity_type, entry).map_err(|e| {
            ConfigurationValidationError::from(format!("Invalid `affinity`: {e}"))
                .with_span(entry_span(entry))
        })?;
        sub.insert("affinity".to_string());
    }
    Ok(())
}

fn validate_proxy_block(
    block: &ServerConfigurationBlock,
    ctx: &mut ConfigurationValidatorContext,
) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
    let mut sub = std::collections::HashSet::new();

    validate_lb_algorithm(block, ctx, &mut sub)?;
    validate_affinity(block, &mut sub)?;
    validate_circuit_breaker_directives(block, ctx, &mut sub)?;
    ferric_core::validate_nested!(block, used(sub), retry_connection, optional args(1) => [ServerConfigurationValue::Boolean(_, _)] | args(0) => [ServerConfigurationValue::Boolean(_, _)]);
    validate_retry_budget_directives(block, ctx, &mut sub)?;
    if block.directives.contains_key("max_retries_per_upstream") {
        sub.insert("max_retries_per_upstream".to_string());
    }
    validate_number(block, "max_retries_per_upstream", 0)?;
    if block.directives.contains_key("retry_interval") {
        sub.insert("retry_interval".to_string());
    }
    validate_duration(block, "retry_interval")?;
    validate_duration_or_false(block, "tunnel_timeout", &mut sub)?;
    ferric_core::validate_nested!(block, used(sub), keepalive, optional args(1) => [ServerConfigurationValue::Boolean(_, _)] | args(0) => [ServerConfigurationValue::Boolean(_, _)]);
    ferric_core::validate_nested!(block, used(sub), http2, optional args(1) => [ServerConfigurationValue::Boolean(_, _)] | args(0) => [ServerConfigurationValue::Boolean(_, _)]);
    ferric_core::validate_nested!(block, used(sub), http2_only, optional args(1) => [ServerConfigurationValue::Boolean(_, _)] | args(0) => [ServerConfigurationValue::Boolean(_, _)]);
    ferric_core::validate_nested!(block, used(sub), http3_only, optional args(1) => [ServerConfigurationValue::Boolean(_, _)] | args(0) => [ServerConfigurationValue::Boolean(_, _)]);
    ferric_core::validate_nested!(block, used(sub), metrics_resolved_ip, optional args(1) => [ServerConfigurationValue::Boolean(_, _)] | args(0) => [ServerConfigurationValue::Boolean(_, _)]);
    ferric_core::validate_nested!(block, used(sub), intercept_errors, optional args(1) => [ServerConfigurationValue::Boolean(_, _)] | args(0) => [ServerConfigurationValue::Boolean(_, _)]);
    ferric_core::validate_nested!(block, used(sub), no_verification, optional args(1) => [ServerConfigurationValue::Boolean(_, _)] | args(0) => [ServerConfigurationValue::Boolean(_, _)]);
    if block_flag(block, "no_verification") == Some(true) {
        ctx.add_best_practice_violation(
            "`proxy.no_verification` disables TLS certificate verification for HTTPS upstreams; use it only for testing or tightly controlled internal networks",
            first_entry_span(block, "no_verification"),
        );
    }
    ferric_core::validate_nested!(block, used(sub), ca, args(1) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)]);
    validate_ca_bundle(block, ctx)?;
    ferric_core::validate_nested!(block, used(sub), proxy_header, optional args(1) => [ServerConfigurationValue::String(_, _)]);
    if let Some(entry) = block.directives.get("proxy_header").and_then(|h| h.last())
        && let Some(version) = entry.args.first().and_then(|v| v.as_str())
    {
        parse_proxy_header(version).map_err(|error| {
            ConfigurationValidationError::from(error).with_span(entry_span(entry))
        })?;
    }
    if block.directives.contains_key("request_header") {
        sub.insert("request_header".to_string());
    }
    validate_request_header(block)?;
    validate_upstream_directives(block, ctx, &mut sub)?;
    validate_srv_directives(block, ctx, &mut sub)?;

    ferric_core::check_unused_subdirectives!(block, sub, &mut ctx.diagnostics, ctx.scope.clone());
    Ok(())
}

/// Refuses what cannot work together with `http3_only`, for the `block` of `proxy`.
fn validate_http3_only(
    proxy: &ServerConfigurationDirectiveEntry,
    block: &ServerConfigurationBlock,
) -> Result<(), ConfigurationValidationError> {
    let refuse = |reason: String, span| {
        Err(ConfigurationValidationError::from(format!("`http3_only` {reason}")).with_span(span))
    };
    for name in ["http2", "http2_only"] {
        if block_flag(block, name) == Some(true) {
            return refuse(
                format!("uses HTTP/3 for every request, so `{name}` cannot be set as well"),
                first_entry_span(block, name),
            );
        }
    }
    if block.directives.contains_key("proxy_header") {
        return refuse(
            "cannot be used with `proxy_header`, as HTTP/3 has no PROXY protocol header".to_owned(),
            first_entry_span(block, "proxy_header"),
        );
    }
    let entries = |name| block.directives.get(name).into_iter().flatten();
    for upstream in std::iter::once(proxy).chain(entries("upstream")) {
        if let Some(Ok(url)) = upstream.args.first().and_then(fixed_url)
            && !url.uses_tls()
        {
            return refuse(
                format!("needs an `https://` URL, as HTTP/3 always uses TLS, but got `{url}`"),
                entry_span(upstream),
            );
        }
    }
    for upstream in entries("upstream").filter_map(|upstream| upstream.children.as_ref()) {
        if upstream.directives.contains_key("unix") {
            return refuse(
                "cannot reach a `unix` socket, as HTTP/3 uses UDP".to_owned(),
                first_entry_span(upstream, "unix"),
            );
        }
    }
    for srv in entries("srv") {
        let name = srv.args.first().and_then(ServerConfigurationValue::as_str);
        if name.is_some_and(|name| srv_scheme(name) != "https") {
            return refuse(
                "needs an `srv` name that starts with `_https.`, as HTTP/3 always uses TLS"
                    .to_owned(),
                entry_span(srv),
            );
        }
    }
    Ok(())
}

fn validate_number(
    block: &ServerConfigurationBlock,
    name: &str,
    min: i64,
) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
    if let Some(entries) = block.directives.get(name) {
        for e in entries {
            if let Some(number) = e
                .args
                .first()
                .and_then(ferric_core::config::ServerConfigurationValue::as_number)
            {
                if number < min {
                    return Err(ConfigurationValidationError::from(format!(
                        "Invalid `{name}` — must be >= {min}"
                    ))
                    .with_span(entry_span(e)));
                }
            } else {
                return Err(ConfigurationValidationError::from(format!(
                    "Invalid `{name}` — expected a number"
                ))
                .with_span(entry_span(e)));
            }
        }
    }
    Ok(())
}

/// Rejects `dns_servers` with an entry that is not an IP address.
fn validate_dns_servers(
    block: &ServerConfigurationBlock,
) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
    for entry in block.directives.get("dns_servers").into_iter().flatten() {
        if let Some(servers) = entry.args.first().and_then(|value| value.as_str()) {
            crate::config::parse_dns_servers(servers).map_err(|error| {
                ConfigurationValidationError::from(error).with_span(entry_span(entry))
            })?;
        }
    }
    Ok(())
}

/// Rejects a `priority` outside 0 to 65535, which the parser would otherwise clamp.
fn validate_priority(
    block: &ServerConfigurationBlock,
) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
    for entry in block.directives.get("priority").into_iter().flatten() {
        let in_range = entry
            .args
            .first()
            .and_then(ServerConfigurationValue::as_number)
            .is_some_and(|priority| u16::try_from(priority).is_ok());
        if !in_range {
            return Err(ConfigurationValidationError::from(format!(
                "Invalid `priority`: must be between 0 and {}",
                u16::MAX
            ))
            .with_span(entry_span(entry)));
        }
    }
    Ok(())
}

fn validate_duration(
    block: &ServerConfigurationBlock,
    name: &str,
) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
    if let Some(entries) = block.directives.get(name) {
        for entry in entries {
            let argument = entry.args.first();
            let checked = match argument.and_then(|v| v.as_str()) {
                Some(duration) => parse_duration(duration)
                    .map(|_| ())
                    .map_err(|error| format!("Invalid `{name}` duration: {error}")),
                None if argument.is_some_and(|v| v.as_duration().is_some()) => Ok(()),
                None => Err(format!(
                    "Invalid `{name}`: expected a duration such as `5s`, or a number of seconds"
                )),
            };
            checked.map_err(|error| {
                ConfigurationValidationError::from(error).with_span(entry_span(entry))
            })?;
        }
    }
    Ok(())
}

/// Checks the directive `name`, a duration that breaks what it limits if it is
/// zero.
fn validate_positive_duration(
    block: &ServerConfigurationBlock,
    name: &str,
) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
    validate_nonzero_duration(block, name, "")
}

/// Like [`validate_positive_duration`], for a duration where zero looks like a way to turn
/// something off. `off_hint` tells what does so.
fn validate_nonzero_duration(
    block: &ServerConfigurationBlock,
    name: &str,
    off_hint: &str,
) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
    validate_duration(block, name)?;
    let zero = block
        .directives
        .get(name)
        .into_iter()
        .flatten()
        .find(|entry| {
            entry
                .args
                .first()
                .and_then(ServerConfigurationValue::as_duration)
                .is_some_and(|duration| duration.is_zero())
        });
    zero.map_or(Ok(()), |entry| {
        Err(ConfigurationValidationError::from(format!(
            "Invalid `{name}` duration: it must be longer than zero{off_hint}"
        ))
        .with_span(entry_span(entry)))
    })
}

/// Checks the directive `name`, a duration longer than zero or `false`.
fn validate_duration_or_false(
    block: &ServerConfigurationBlock,
    name: &str,
    used: &mut std::collections::HashSet<String>,
) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
    let Some(timeout) = block.directives.get(name) else {
        return Ok(());
    };
    used.insert(name.to_string());
    let is_off = |entry: &ServerConfigurationDirectiveEntry| {
        entry
            .args
            .first()
            .and_then(ServerConfigurationValue::as_boolean)
            == Some(false)
    };
    if timeout.iter().all(is_off) {
        return Ok(());
    }
    validate_positive_duration(block, name)
}

fn validate_request_header(
    block: &ServerConfigurationBlock,
) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
    if let Some(entries) = block.directives.get("request_header") {
        for entry in entries {
            let Some(first_arg) = entry.args.first() else {
                return Err(ConfigurationValidationError::from(
                    "request_header requires at least one argument",
                )
                .with_span(entry_span(entry)));
            };
            let first = first_arg.as_str().ok_or_else(|| {
                ConfigurationValidationError::from("The header name must be a string")
                    .with_span(entry_span(entry))
            })?;
            // `-Name` removes a header and takes no value; `+Name` and `Name` need one.
            let (name, needs_value) = first.strip_prefix('-').map_or_else(
                || (first.strip_prefix('+').unwrap_or(first), true),
                |name| (name, false),
            );
            HeaderName::from_str(name).map_err(|parse_err| {
                ConfigurationValidationError::from(format!(
                    "Invalid header name '{name}': {parse_err}"
                ))
                .with_span(entry_span(entry))
            })?;
            if needs_value
                && entry
                    .args
                    .get(1)
                    .and_then(|v| v.as_string_with_interpolations(&HashMap::new()))
                    .is_none()
            {
                return Err(ConfigurationValidationError::from(
                    "request_header requires a value for add/replace operations",
                )
                .with_span(entry_span(entry)));
            }
        }
    }
    Ok(())
}

/// The URL that every request gets from `value`, or `None` if it depends on the
/// request.
fn fixed_url(value: &ServerConfigurationValue) -> Option<Result<BackendUrl, String>> {
    if depends_on_request(value) {
        return None;
    }
    value
        .as_string_with_interpolations(&HashMap::new())
        .map(|url| BackendUrl::parse(&url))
}

fn validate_upstream_url(
    value: &ServerConfigurationValue,
    entry: &ServerConfigurationDirectiveEntry,
) -> Result<(), ConfigurationValidationError> {
    fixed_url(value)
        .transpose()
        .map(|_| ())
        .map_err(|error| ConfigurationValidationError::from(error).with_span(entry_span(entry)))
}

fn validate_upstream_directives(
    block: &ServerConfigurationBlock,
    ctx: &mut ConfigurationValidatorContext,
    parent_used: &mut std::collections::HashSet<String>,
) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
    if let Some(entries) = block.directives.get("upstream") {
        parent_used.insert("upstream".to_string());
        for e in entries {
            if e.args
                .first()
                .and_then(|v| v.as_string_with_interpolations(&HashMap::new()))
                .is_none()
            {
                return Err(ConfigurationValidationError::from(
                    "The `upstream` directive requires a URL argument",
                )
                .with_span(entry_span(e)));
            }
            if let Some(value) = e.args.first() {
                validate_upstream_url(value, e)?;
            }
            if let Some(up_block) = &e.children {
                validate_upstream_block(up_block, ctx)?;
                validate_client_certificate(up_block, ctx)?;
                refuse_unused_client_certificate(e, up_block)?;
            }
        }
    }
    Ok(())
}

fn validate_upstream_block(
    block: &ServerConfigurationBlock,
    ctx: &mut ConfigurationValidatorContext,
) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
    let mut sub = std::collections::HashSet::new();

    validate_active_check_directives(block, ctx, &mut sub)?;
    ferric_core::validate_nested!(block, used(sub), limit, args(1) => [ServerConfigurationValue::Number(_, _)]);
    validate_number(block, "limit", 1)?;
    if block.directives.contains_key("idle_timeout") {
        sub.insert("idle_timeout".to_string());
    }
    validate_duration(block, "idle_timeout")?;
    ferric_core::validate_nested!(block, used(sub), unix, args(1) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)]);
    ferric_core::validate_nested!(block, used(sub), weight, args(1) => [ServerConfigurationValue::Number(_, _)]);
    validate_number(block, "weight", 1)?;
    ferric_core::validate_nested!(block, used(sub), priority, args(1) => [ServerConfigurationValue::Number(_, _)]);
    validate_priority(block)?;
    ferric_core::validate_nested!(block, used(sub), cert, args(1) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)]);
    ferric_core::validate_nested!(block, used(sub), key, args(1) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)]);
    ferric_core::validate_nested!(block, used(sub), logical_dns, optional args(1) => [ServerConfigurationValue::Boolean(_, _)] | args(0) => [ServerConfigurationValue::Boolean(_, _)]);
    ferric_core::validate_nested!(block, used(sub), dns_servers, args(1) => [ServerConfigurationValue::String(_, _)]);
    validate_dns_servers(block)?;
    validate_duration_or_false(block, "connection_timeout", &mut sub)?;
    // STUB: Intentional platform stub. The `unix` subdirective is rejected on non-Unix
    // platforms; on Unix the full validation below applies.
    #[cfg(not(unix))]
    if block.directives.contains_key("unix") {
        return Err(ConfigurationValidationError::from(
            "Unix sockets are not supported on this platform",
        )
        .with_span(first_entry_span(block, "unix")));
    }

    ferric_core::check_unused_subdirectives!(block, sub, &mut ctx.diagnostics, ctx.scope.clone());
    Ok(())
}

/// Refuses `cert` on an SRV record whose backends Ferric connects to without
/// TLS.
fn refuse_unused_srv_client_certificate(
    entry: &ServerConfigurationDirectiveEntry,
    block: &ServerConfigurationBlock,
) -> Result<(), ConfigurationValidationError> {
    let without_tls = entry
        .args
        .first()
        .and_then(ServerConfigurationValue::as_str)
        .is_some_and(|name| srv_scheme(name) != "https");
    if without_tls && block.directives.contains_key("cert") {
        return Err(ConfigurationValidationError::from(
            "`cert` has no effect on this `srv` upstream; only names that start with `_https.` use TLS",
        )
        .with_span(first_entry_span(block, "cert")));
    }
    Ok(())
}

/// Checks that the client certificate of an `upstream` or `srv` block can be
/// used.
fn validate_client_certificate(
    block: &ServerConfigurationBlock,
    ctx: &mut ConfigurationValidatorContext,
) -> Result<(), ConfigurationValidationError> {
    let span = || first_entry_span(block, "cert").or_else(|| first_entry_span(block, "key"));
    let paths = CredentialEntries::of(block)
        .map_err(|e| ConfigurationValidationError::from(e.to_string()).with_span(span()))?
        .and_then(CredentialEntries::fixed_paths);
    let Some((cert, key)) = paths else {
        return Ok(());
    };
    match read_credentials(&cert, &key) {
        Ok(_) => Ok(()),
        Err(problem) => report_tls_file_problem(&problem, span(), ctx),
    }
}

/// Checks that the CA bundle of a `proxy` block can be used.
fn validate_ca_bundle(
    block: &ServerConfigurationBlock,
    ctx: &mut ConfigurationValidatorContext,
) -> Result<(), ConfigurationValidationError> {
    let bundle =
        fixed_ca_path(block).and_then(|path| path.as_deref().map(read_ca_bundle).transpose());
    match bundle {
        Ok(_) => Ok(()),
        Err(problem) => report_tls_file_problem(&problem, first_entry_span(block, "ca"), ctx),
    }
}

/// Refuses a TLS file with unusable contents.
///
/// The file may be absent or unreadable where the configuration is only
/// checked, so that is advice here. Ferric refuses it when it loads the
/// configuration.
fn report_tls_file_problem(
    problem: &TlsFileError,
    span: Option<ServerConfigurationSpan>,
    ctx: &mut ConfigurationValidatorContext,
) -> Result<(), ConfigurationValidationError> {
    match problem {
        TlsFileError::Read { .. } => {
            ctx.add_best_practice_violation(problem.to_string(), span);
            Ok(())
        }
        TlsFileError::Unpaired { .. }
        | TlsFileError::NotAPath { .. }
        | TlsFileError::Pem { .. }
        | TlsFileError::NoUsableCa { .. }
        | TlsFileError::Credential { .. } => {
            Err(ConfigurationValidationError::from(problem.to_string()).with_span(span))
        }
    }
}

/// Refuses `cert` on an upstream that Ferric connects to without TLS.
fn refuse_unused_client_certificate(
    entry: &ServerConfigurationDirectiveEntry,
    block: &ServerConfigurationBlock,
) -> Result<(), ConfigurationValidationError> {
    let without_tls = entry
        .args
        .first()
        .and_then(fixed_url)
        .is_some_and(|url| url.is_ok_and(|url| !url.uses_tls()));
    if without_tls && block.directives.contains_key("cert") {
        return Err(ConfigurationValidationError::from(
            "`cert` needs an upstream with an `https://` URL",
        )
        .with_span(first_entry_span(block, "cert")));
    }
    Ok(())
}

fn validate_srv_directives(
    block: &ServerConfigurationBlock,
    ctx: &mut ferric_core::config::validator::ConfigurationValidatorContext,
    parent_used: &mut std::collections::HashSet<String>,
) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
    if let Some(entries) = block.directives.get("srv") {
        parent_used.insert("srv".to_string());
        for e in entries {
            if e.args
                .first()
                .and_then(|v| v.as_string_with_interpolations(&HashMap::new()))
                .is_none()
            {
                return Err(ConfigurationValidationError::from(
                    "The `srv` directive requires an SRV record name argument",
                )
                .with_span(entry_span(e)));
            }
            if let Some(srv_block) = &e.children {
                validate_srv_block(srv_block, ctx)?;
                validate_client_certificate(srv_block, ctx)?;
                refuse_unused_srv_client_certificate(e, srv_block)?;
            }
        }
    }
    Ok(())
}

fn validate_srv_block(
    block: &ServerConfigurationBlock,
    ctx: &mut ferric_core::config::validator::ConfigurationValidatorContext,
) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
    let mut sub = std::collections::HashSet::new();

    validate_active_check_directives(block, ctx, &mut sub)?;
    if block.directives.contains_key("limit") {
        sub.insert("limit".to_string());
    }
    validate_number(block, "limit", 1)?;
    if block.directives.contains_key("idle_timeout") {
        sub.insert("idle_timeout".to_string());
    }
    validate_duration(block, "idle_timeout")?;
    validate_duration_or_false(block, "connection_timeout", &mut sub)?;
    ferric_core::validate_nested!(block, used(sub), dns_servers, args(1) => [ServerConfigurationValue::String(_, _)]);
    validate_dns_servers(block)?;
    ferric_core::validate_nested!(block, used(sub), weight, args(1) => [ServerConfigurationValue::Number(_, _)]);
    validate_number(block, "weight", 1)?;
    ferric_core::validate_nested!(block, used(sub), priority, args(1) => [ServerConfigurationValue::Number(_, _)]);
    validate_priority(block)?;
    ferric_core::validate_nested!(block, used(sub), cert, args(1) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)]);
    ferric_core::validate_nested!(block, used(sub), key, args(1) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)]);

    ferric_core::check_unused_subdirectives!(block, sub, &mut ctx.diagnostics, ctx.scope.clone());
    Ok(())
}

fn validate_active_check_directives(
    block: &ServerConfigurationBlock,
    ctx: &mut ConfigurationValidatorContext,
    parent_used: &mut std::collections::HashSet<String>,
) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
    if let Some(ac_entry) = block.directives.get("active_check").and_then(|d| d.last()) {
        parent_used.insert("active_check".to_string());
        if let Some(active_block) = ac_entry.children.as_ref() {
            let mut sub = std::collections::HashSet::new();

            ferric_core::validate_nested!(active_block, used(sub), uri, args(1) => [ServerConfigurationValue::String(_, _)]);
            ferric_core::validate_nested!(active_block, used(sub), method, args(1) => [ServerConfigurationValue::String(_, _)]);
            if active_block.directives.contains_key("interval") {
                sub.insert("interval".to_string());
            }
            validate_positive_duration(active_block, "interval")?;
            if active_block.directives.contains_key("timeout") {
                sub.insert("timeout".to_string());
            }
            validate_positive_duration(active_block, "timeout")?;
            ferric_core::validate_nested!(active_block, used(sub), expect_status, args(1) => [ServerConfigurationValue::String(_, _)]);
            if active_block
                .directives
                .contains_key("response_time_threshold")
            {
                sub.insert("response_time_threshold".to_string());
            }
            validate_positive_duration(active_block, "response_time_threshold")?;
            ferric_core::validate_nested!(active_block, used(sub), body_match, args(1) => [ServerConfigurationValue::String(_, _)]);
            if active_block.directives.contains_key("consecutive_fails") {
                sub.insert("consecutive_fails".to_string());
            }
            validate_number(active_block, "consecutive_fails", 1)?;
            if active_block.directives.contains_key("consecutive_passes") {
                sub.insert("consecutive_passes".to_string());
            }
            validate_number(active_block, "consecutive_passes", 1)?;
            ferric_core::validate_nested!(active_block, used(sub), no_verification, optional args(1) => [ServerConfigurationValue::Boolean(_, _)] | args(0) => [ServerConfigurationValue::Boolean(_, _)]);
            if block_flag(active_block, "no_verification") == Some(true) {
                ctx.add_best_practice_violation(
                "`active_check.no_verification` disables TLS certificate verification for health checks; keep verification enabled unless probes target a strictly internal endpoint",
                first_entry_span(active_block, "no_verification"),
            );
            }

            // With the parser of the requests, which would fail each of them.
            parse_active_health_check(active_block, &mut UpstreamHealthCheckConfig::default())
                .map_err(|error| {
                    ConfigurationValidationError::from(error).with_span(entry_span(ac_entry))
                })?;

            ferric_core::check_unused_subdirectives!(
                active_block,
                sub,
                &mut ctx.diagnostics,
                ctx.scope.clone()
            );
        }
    }

    Ok(())
}

fn validate_circuit_breaker_directives(
    block: &ServerConfigurationBlock,
    ctx: &mut ConfigurationValidatorContext,
    parent_used: &mut std::collections::HashSet<String>,
) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
    if let Some(cb_entry) = block
        .directives
        .get("circuit_breaker")
        .and_then(|d| d.last())
    {
        parent_used.insert("circuit_breaker".to_string());
        if let Some(cb_block) = cb_entry.children.as_ref() {
            let mut sub = std::collections::HashSet::new();

            if cb_block.directives.contains_key("max_fails") {
                sub.insert("max_fails".to_string());
            }
            validate_number(cb_block, "max_fails", 1)?;
            if cb_block.directives.contains_key("window") {
                sub.insert("window".to_string());
            }
            validate_nonzero_duration(
                cb_block,
                "window",
                "; use `circuit_breaker false` to turn the circuit breaker off",
            )?;
            if cb_block.directives.contains_key("open_duration") {
                sub.insert("open_duration".to_string());
            }
            validate_duration(cb_block, "open_duration")?;
            if cb_block.directives.contains_key("consecutive_passes") {
                sub.insert("consecutive_passes".to_string());
            }
            validate_number(cb_block, "consecutive_passes", 1)?;
            ferric_core::validate_nested!(cb_block, used(sub), record_5xx, optional args(1) => [ServerConfigurationValue::Boolean(_, _)] | args(0) => [ServerConfigurationValue::Boolean(_, _)]);
            if cb_block.directives.contains_key("latency_threshold") {
                sub.insert("latency_threshold".to_string());
            }
            validate_positive_duration(cb_block, "latency_threshold")?;
            if cb_block.directives.contains_key("flapping_transitions") {
                sub.insert("flapping_transitions".to_string());
            }
            validate_number(cb_block, "flapping_transitions", 0)?;
            validate_flapping_transitions(cb_block)?;
            if cb_block.directives.contains_key("flapping_window") {
                sub.insert("flapping_window".to_string());
            }
            validate_nonzero_duration(
                cb_block,
                "flapping_window",
                "; use `flapping_transitions 0` to turn flapping detection off",
            )?;
            if cb_block.directives.contains_key("slow_start") {
                sub.insert("slow_start".to_string());
            }
            validate_duration(cb_block, "slow_start")?;

            ferric_core::check_unused_subdirectives!(
                cb_block,
                sub,
                &mut ctx.diagnostics,
                ctx.scope.clone()
            );
        }
    }

    Ok(())
}

/// Rejects a `flapping_transitions` that needs a history longer than Ferric keeps.
fn validate_flapping_transitions(
    block: &ServerConfigurationBlock,
) -> Result<(), ConfigurationValidationError> {
    for entry in block
        .directives
        .get("flapping_transitions")
        .into_iter()
        .flatten()
    {
        let is_kept = entry
            .args
            .first()
            .and_then(ServerConfigurationValue::as_number)
            .and_then(|count| usize::try_from(count).ok())
            .is_some_and(|count| count <= MAX_FLAPPING_TRANSITIONS);
        if !is_kept {
            return Err(ConfigurationValidationError::from(format!(
                "Invalid `flapping_transitions`: must be between 0 and {MAX_FLAPPING_TRANSITIONS}"
            ))
            .with_span(entry_span(entry)));
        }
    }
    Ok(())
}

fn validate_retry_budget_directives(
    block: &ServerConfigurationBlock,
    ctx: &mut ConfigurationValidatorContext,
    parent_used: &mut std::collections::HashSet<String>,
) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
    if let Some(rb_entry) = block.directives.get("retry_budget").and_then(|d| d.last()) {
        parent_used.insert("retry_budget".to_string());
        if let Some(rb_block) = rb_entry.children.as_ref() {
            let mut sub = std::collections::HashSet::new();

            if rb_block.directives.contains_key("max_retry_rate") {
                sub.insert("max_retry_rate".to_string());
            }
            if let Some(entries) = rb_block.directives.get("max_retry_rate") {
                for e in entries {
                    if let Some(arg) = e.args.first() {
                        let rate = arg
                            .as_number()
                            .map(|n| ferric_core::cast::i64_to_f64(n) / 100.0)
                            .or_else(|| arg.as_float());
                        match rate {
                            Some(r) if (0.0..=1.0).contains(&r) => {}
                            _ => {
                                return Err(ConfigurationValidationError::from(
                                    "Invalid `retry_budget.max_retry_rate` — must be between 0.0 and 1.0 (or 0-100 as percentage)",
                                )
                                .with_span(entry_span(e)));
                            }
                        }
                    } else {
                        return Err(ConfigurationValidationError::from(
                            "Invalid `retry_budget.max_retry_rate` — expected a number",
                        )
                        .with_span(entry_span(e)));
                    }
                }
            }
            if rb_block.directives.contains_key("max_tokens") {
                sub.insert("max_tokens".to_string());
            }
            validate_number(rb_block, "max_tokens", 1)?;
            if rb_block.directives.contains_key("refill_rate") {
                sub.insert("refill_rate".to_string());
            }
            if let Some(entries) = rb_block.directives.get("refill_rate") {
                for e in entries {
                    if let Some(arg) = e.args.first() {
                        let rate = arg
                            .as_number()
                            .map(ferric_core::cast::i64_to_f64)
                            .or_else(|| arg.as_float());
                        match rate {
                            Some(r) if r >= 0.0 => {}
                            _ => {
                                return Err(ConfigurationValidationError::from(
                                    "Invalid `retry_budget.refill_rate` — must be non-negative",
                                )
                                .with_span(entry_span(e)));
                            }
                        }
                    } else {
                        return Err(ConfigurationValidationError::from(
                            "Invalid `retry_budget.refill_rate` — expected a number",
                        )
                        .with_span(entry_span(e)));
                    }
                }
            }

            ferric_core::check_unused_subdirectives!(
                rb_block,
                sub,
                &mut ctx.diagnostics,
                ctx.scope.clone()
            );
        }
    }

    Ok(())
}

fn block_flag(block: &ServerConfigurationBlock, directive: &str) -> Option<bool> {
    block
        .directives
        .get(directive)
        .and_then(|entries| entries.last())
        .map(ServerConfigurationDirectiveEntry::get_flag)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use ferric_core::config::ServerConfigurationInterpolatedStringPart;

    use super::*;

    fn context() -> ConfigurationValidatorContext {
        ConfigurationValidatorContext {
            used_directives: std::collections::HashSet::new(),
            is_global: false,
            scoped_validators: std::rc::Rc::default(),
            diagnostics: Vec::new(),
            scope: None,
        }
    }

    fn with_priority(priority: i64) -> ServerConfigurationBlock {
        ServerConfigurationBlock {
            directives: Arc::new(
                std::iter::once((
                    "priority".to_owned(),
                    vec![ServerConfigurationDirectiveEntry {
                        args: vec![ServerConfigurationValue::Number(priority, None)],
                        ..ServerConfigurationDirectiveEntry::default()
                    }],
                ))
                .collect(),
            ),
            ..ServerConfigurationBlock::default()
        }
    }

    /// A block with `affinity` and one directive in the block of that.
    fn with_affinity(affinity: &str, directive: &str, value: &str) -> ServerConfigurationBlock {
        let block = |name: &str, value: &str, children| ServerConfigurationBlock {
            directives: Arc::new(
                std::iter::once((
                    name.to_owned(),
                    vec![ServerConfigurationDirectiveEntry {
                        args: vec![ServerConfigurationValue::String(value.to_owned(), None)],
                        children,
                        span: None,
                    }],
                ))
                .collect(),
            ),
            ..ServerConfigurationBlock::default()
        };
        block("affinity", affinity, Some(block(directive, value, None)))
    }

    #[test]
    fn affinity_is_not_reported_as_unused() {
        for (affinity, directive, value) in [
            ("cookie", "name", "sticky"),
            ("cookie", "path", "/app"),
            ("cookie", "domain", "example.com"),
            ("cookie", "domain", ""),
            ("cookie", "name", "srv[id]"),
            ("header", "name", "x-user-id"),
            ("ip", "name", "ignored"),
            ("hash", "variable", "request.header.x-user-id"),
        ] {
            let mut ctx = context();
            let block = with_affinity(affinity, directive, value);
            validate_proxy_block(&block, &mut ctx).unwrap();
            assert!(ctx.diagnostics.is_empty(), "{:?}", ctx.diagnostics);
        }
    }

    #[test]
    fn affinity_that_fails_each_request_is_rejected() {
        for (affinity, directive, value, reason) in [
            ("cokie", "name", "sticky", "affinity type"),
            ("cookie", "samesite", "maybe", "samesite"),
            ("cookie", "samesite", "none", "requires `secure`"),
            ("cookie", "name", "sticky; Secure", "`name`"),
            ("cookie", "name", "__Host-sticky", "requires `secure`"),
            ("cookie", "path", "/; Domain=example.com", "`path`"),
            ("cookie", "ttl", "1 day", "`ttl`"),
            ("cookie", "domain", "example.com\n", "`domain`"),
            ("header", "nam", "x-user-id", "'name'"),
            ("header", "name", "x user", "header name"),
            ("hash", "name", "x-user-id", "'variable'"),
        ] {
            let block = with_affinity(affinity, directive, value);
            let error = validate_proxy_block(&block, &mut context()).unwrap_err();
            assert!(error.to_string().contains(reason), "{error}");
        }
    }

    // Requirement: a cookie setting that would have no effect is refused.
    #[test]
    fn affinity_cookie_settings_cannot_have_variables() {
        for (directive, kind) in [
            ("name", "string"),
            ("path", "string"),
            ("domain", "string"),
            ("samesite", "string"),
            ("ttl", "duration"),
        ] {
            let variable = ServerConfigurationInterpolatedStringPart::Variable("env.X".to_owned());
            let entry = |args, children| ServerConfigurationDirectiveEntry {
                args,
                children,
                span: None,
            };
            let block = |name: &str, entry| ServerConfigurationBlock {
                directives: Arc::new(std::iter::once((name.to_owned(), vec![entry])).collect()),
                ..ServerConfigurationBlock::default()
            };
            let value = ServerConfigurationValue::InterpolatedString(vec![variable], None);
            let cookie = block(directive, entry(vec![value], None));
            let keyword = ServerConfigurationValue::String("cookie".to_owned(), None);
            let affinity = block("affinity", entry(vec![keyword], Some(cookie)));
            let error = validate_proxy_block(&affinity, &mut context()).unwrap_err();
            let expected = format!("Invalid `{directive}`: the value must be a {kind}");
            assert!(error.to_string().contains(&expected), "{error}");
        }
    }

    // Requirement: an idle timeout that would not be applied is refused.
    #[test]
    fn an_idle_timeout_is_a_duration() {
        for (value, is_valid) in [
            (
                ServerConfigurationValue::String("5s".to_owned(), None),
                true,
            ),
            (ServerConfigurationValue::Boolean(false, None), false),
        ] {
            let entry = ServerConfigurationDirectiveEntry {
                args: vec![value],
                children: None,
                span: None,
            };
            let block = ServerConfigurationBlock {
                directives: Arc::new(
                    std::iter::once(("idle_timeout".to_owned(), vec![entry])).collect(),
                ),
                ..ServerConfigurationBlock::default()
            };
            for validate in [validate_upstream_block, validate_srv_block] {
                let result = validate(&block, &mut context());
                assert_eq!(result.is_ok(), is_valid, "{:?}", block.directives);
            }
        }
    }

    // Requirement: the timeouts for connections and tunnels can be turned off, as
    // documented, and are known in the blocks that have them.
    #[test]
    fn some_timeouts_are_a_duration_or_false() {
        for (value, is_valid) in [
            (ServerConfigurationValue::Boolean(false, None), true),
            (
                ServerConfigurationValue::String("5s".to_owned(), None),
                true,
            ),
            (ServerConfigurationValue::Boolean(true, None), false),
            (
                ServerConfigurationValue::String("soon".to_owned(), None),
                false,
            ),
        ] {
            for (name, validate) in [
                (
                    "connection_timeout",
                    validate_upstream_block as fn(&_, &mut _) -> _,
                ),
                ("connection_timeout", validate_srv_block),
                ("tunnel_timeout", validate_proxy_block),
            ] {
                let entry = ServerConfigurationDirectiveEntry {
                    args: vec![value.clone()],
                    children: None,
                    span: None,
                };
                let block = ServerConfigurationBlock {
                    directives: Arc::new(std::iter::once((name.to_owned(), vec![entry])).collect()),
                    ..ServerConfigurationBlock::default()
                };
                let mut context = context();
                let result = validate(&block, &mut context);
                assert_eq!(result.is_ok(), is_valid, "{:?}", block.directives);
                assert!(context.diagnostics.is_empty());
            }
        }
    }

    // Requirement: a zero that would break every request, tunnel or probe, or turn
    // off a circuit breaker without a word, is refused. Other zeros have a meaning.
    #[test]
    fn a_duration_is_not_zero_where_that_breaks_something() {
        fn block(
            name: &str,
            args: &[&str],
            children: Option<ServerConfigurationBlock>,
        ) -> ServerConfigurationBlock {
            let entry = ServerConfigurationDirectiveEntry {
                args: args
                    .iter()
                    .map(|arg| ServerConfigurationValue::String((*arg).to_owned(), None))
                    .collect(),
                children,
                span: None,
            };
            ServerConfigurationBlock {
                directives: Arc::new(std::iter::once((name.to_owned(), vec![entry])).collect()),
                ..ServerConfigurationBlock::default()
            }
        }
        type Validate = fn(
            &ServerConfigurationBlock,
            &mut ConfigurationValidatorContext,
        ) -> Result<(), ConfigurationValidationError>;
        let cases: [(Validate, Option<&str>, &str, bool); 12] = [
            (validate_proxy_block, None, "tunnel_timeout", false),
            (validate_upstream_block, None, "connection_timeout", false),
            (validate_srv_block, None, "connection_timeout", false),
            (
                validate_upstream_block,
                Some("active_check"),
                "interval",
                false,
            ),
            (
                validate_upstream_block,
                Some("active_check"),
                "timeout",
                false,
            ),
            (
                validate_upstream_block,
                Some("active_check"),
                "response_time_threshold",
                false,
            ),
            (
                validate_proxy_block,
                Some("circuit_breaker"),
                "window",
                false,
            ),
            (
                validate_proxy_block,
                Some("circuit_breaker"),
                "latency_threshold",
                false,
            ),
            (
                validate_proxy_block,
                Some("circuit_breaker"),
                "flapping_window",
                false,
            ),
            (
                validate_proxy_block,
                Some("circuit_breaker"),
                "slow_start",
                true,
            ),
            (validate_proxy_block, None, "retry_interval", true),
            (validate_upstream_block, None, "idle_timeout", true),
        ];
        for (validate, parent, name, is_zero_valid) in cases {
            for (value, is_valid) in [("0.1s", true), ("0s", is_zero_valid)] {
                let mut config = block(name, &[value], None);
                if let Some(parent) = parent {
                    config = block(parent, &[], Some(config));
                }
                match validate(&config, &mut context()) {
                    Ok(()) => assert!(is_valid, "{name} {value}"),
                    Err(error) => {
                        assert!(!is_valid, "{name} {value}: {error}");
                        assert!(error.to_string().contains("longer than zero"), "{error}");
                    }
                }
            }
        }
    }

    // Requirement: the error for a zero window names a directive that turns the check off, and
    // that directive is valid.
    #[test]
    fn a_zero_window_error_names_what_to_use() {
        fn block(name: &str, entry: ServerConfigurationDirectiveEntry) -> ServerConfigurationBlock {
            ServerConfigurationBlock {
                directives: Arc::new(std::iter::once((name.to_owned(), vec![entry])).collect()),
                ..ServerConfigurationBlock::default()
            }
        }
        let with_arg = |arg| ServerConfigurationDirectiveEntry {
            args: vec![arg],
            ..ServerConfigurationDirectiveEntry::default()
        };
        let in_breaker = |name, arg| {
            let entry = ServerConfigurationDirectiveEntry {
                children: Some(block(name, with_arg(arg))),
                ..ServerConfigurationDirectiveEntry::default()
            };
            block("circuit_breaker", entry)
        };
        let off = ServerConfigurationValue::Boolean(false, None);
        for (name, off_hint, valid) in [
            (
                "window",
                "circuit_breaker false",
                block("circuit_breaker", with_arg(off)),
            ),
            (
                "flapping_window",
                "flapping_transitions 0",
                in_breaker(
                    "flapping_transitions",
                    ServerConfigurationValue::Number(0, None),
                ),
            ),
        ] {
            let zero = ServerConfigurationValue::String("0s".to_owned(), None);
            let error = validate_proxy_block(&in_breaker(name, zero), &mut context())
                .unwrap_err()
                .to_string();
            assert!(error.contains(off_hint), "{error}");
            validate_proxy_block(&valid, &mut context()).unwrap();
        }
    }

    // Requirement: the settings in the block of `algorithm` are checked, and only those.
    #[test]
    fn settings_of_p2c_ewma_are_checked() {
        let algorithm = |name: &str, value: &str| {
            let block = |name: &str, value: &str, children| ServerConfigurationBlock {
                directives: Arc::new(
                    std::iter::once((
                        name.to_owned(),
                        vec![ServerConfigurationDirectiveEntry {
                            args: vec![ServerConfigurationValue::String(value.to_owned(), None)],
                            children,
                            span: None,
                        }],
                    ))
                    .collect(),
                ),
                ..ServerConfigurationBlock::default()
            };
            block("algorithm", "p2c_ewma", Some(block(name, value, None)))
        };
        for (name, value, reports) in [
            ("decay_half_life", "20s", 0),
            ("default_ewma", "1s", 0),
            ("half_life", "20s", 1),
        ] {
            let mut ctx = context();
            validate_proxy_block(&algorithm(name, value), &mut ctx).unwrap();
            assert_eq!(ctx.diagnostics.len(), reports, "{:?}", ctx.diagnostics);
        }
        for name in ["decay_half_life", "default_ewma"] {
            let error = validate_proxy_block(&algorithm(name, "soon"), &mut context());
            assert!(error.unwrap_err().to_string().contains(name));
        }
    }

    // Requirement: `ferric doctor` tells that a `proxy` in the same block has no effect.
    #[test]
    fn several_proxy_directives_in_a_block_are_reported() {
        for (count, reports) in [(1, 0), (2, 1), (3, 1)] {
            let entry = ServerConfigurationDirectiveEntry {
                args: vec![ServerConfigurationValue::String(
                    "http://127.0.0.1:3000".to_owned(),
                    None,
                )],
                ..ServerConfigurationDirectiveEntry::default()
            };
            let directives = std::iter::once(("proxy".to_owned(), vec![entry; count]));
            let block = ServerConfigurationBlock {
                directives: Arc::new(directives.collect()),
                ..ServerConfigurationBlock::default()
            };
            let mut ctx = context();
            ProxyConfigurationValidator
                .validate_block(&block, &mut ctx)
                .unwrap();
            assert_eq!(ctx.diagnostics.len(), reports, "{:?}", ctx.diagnostics);
        }
    }

    /// A block with the directive `name`.
    fn with(
        name: &str,
        args: Vec<ServerConfigurationValue>,
        children: Option<ServerConfigurationBlock>,
    ) -> ServerConfigurationBlock {
        let entry = ServerConfigurationDirectiveEntry {
            args,
            children,
            span: None,
        };
        ServerConfigurationBlock {
            directives: Arc::new(std::iter::once((name.to_owned(), vec![entry])).collect()),
            ..ServerConfigurationBlock::default()
        }
    }

    // Requirement: a value that Ferric would ignore, replace or fail each request for does not pass
    // validation, and one that it applies passes and is known.
    #[test]
    fn values_are_valid_if_requests_can_use_them() {
        type Wrap = fn(ServerConfigurationBlock) -> ServerConfigurationBlock;
        let text = |text: &str| ServerConfigurationValue::String(text.to_owned(), None);
        let number = |number| ServerConfigurationValue::Number(number, None);
        let float = |number| ServerConfigurationValue::Float(number, None);
        let flag = |flag| ServerConfigurationValue::Boolean(flag, None);
        let in_upstream: Wrap = |block| {
            let url = ServerConfigurationValue::String("http://backend".to_owned(), None);
            with("upstream", vec![url], Some(block))
        };
        let in_srv: Wrap = |block| {
            let name = ServerConfigurationValue::String("_http._tcp.backend".to_owned(), None);
            with("srv", vec![name], Some(block))
        };
        let in_proxy: Wrap = |block| block;
        let in_check: Wrap = |block| {
            let name = ServerConfigurationValue::String("_http._tcp.backend".to_owned(), None);
            let check = with("active_check", Vec::new(), Some(block));
            with("srv", vec![name], Some(check))
        };
        let in_ewma: Wrap = |block| {
            let name = ServerConfigurationValue::String("p2c_ewma".to_owned(), None);
            with("algorithm", vec![name], Some(block))
        };
        let in_breaker: Wrap = |block| with("circuit_breaker", Vec::new(), Some(block));
        let name = vec![
            ServerConfigurationInterpolatedStringPart::String("_http._tcp.".to_owned()),
            ServerConfigurationInterpolatedStringPart::Variable("request.host".to_owned()),
        ];
        for (wrap, directive, value, is_valid) in [
            (in_proxy, "upstream", text("HTTPS://backend:8443/app"), true),
            (in_proxy, "upstream", text("backend:8080"), false),
            (in_proxy, "upstream", text("http://user@backend"), false),
            (in_proxy, "metrics_resolved_ip", flag(true), true),
            (in_proxy, "metrics_resolved_ip", text("yes"), false),
            (
                in_proxy,
                "srv",
                ServerConfigurationValue::InterpolatedString(name, None),
                true,
            ),
            (in_proxy, "algorithm", text("round_robin"), true),
            (in_proxy, "algorithm", text("roundrobin"), false),
            (in_proxy, "proxy_header", text("v2"), true),
            (in_proxy, "proxy_header", text("v3"), false),
            (in_proxy, "retry_interval", number(1), true),
            (in_proxy, "retry_interval", float(0.5), true),
            (in_proxy, "retry_interval", number(-1), false),
            (in_proxy, "tunnel_timeout", number(60), true),
            (in_proxy, "tunnel_timeout", number(0), false),
            (in_upstream, "limit", number(1), true),
            (in_upstream, "limit", number(0), false),
            (in_upstream, "weight", number(1), true),
            (in_upstream, "weight", number(0), false),
            (in_srv, "limit", number(0), false),
            (in_srv, "weight", number(-1), false),
            (in_check, "method", text("head"), true),
            (in_check, "method", text("POST"), false),
            (in_check, "expect_status", text("2xx, 3xx"), true),
            (in_check, "expect_status", text("999"), false),
            (in_ewma, "alpha", number(1), true),
            (in_ewma, "alpha", float(0.5), true),
            (in_ewma, "alpha", number(0), false),
            (in_ewma, "alpha", float(1.5), false),
            (in_ewma, "decay_half_life", number(0), false),
            (in_ewma, "connection_penalty", number(0), true),
            (in_ewma, "connection_penalty", float(-0.5), false),
            (in_breaker, "flapping_transitions", number(1000), true),
            (in_breaker, "flapping_transitions", number(1001), false),
            (in_breaker, "flapping_transitions", number(i64::MAX), false),
        ] {
            let case = format!("{directive} {value:?}");
            let mut ctx = context();
            let block = wrap(with(directive, vec![value], None));
            let result = validate_proxy_block(&block, &mut ctx);
            assert_eq!(result.is_ok(), is_valid, "{case}: {result:?}");
            if let Err(error) = result {
                assert!(
                    error.to_string().contains(&format!("`{directive}`"))
                        || error.to_string().contains(directive),
                    "{error}"
                );
            }
            let unused: Vec<_> = ctx
                .diagnostics
                .iter()
                .filter(|diagnostic| diagnostic.message.contains(directive))
                .collect();
            assert!(!is_valid || unused.is_empty(), "{case}: {unused:?}");
        }
    }

    // Requirement: a limit that would not be applied is refused.
    #[test]
    fn a_connection_limit_must_be_positive() {
        let check = |limit: ServerConfigurationValue| {
            let mut ctx = context();
            ctx.is_global = true;
            let entry = ServerConfigurationDirectiveEntry {
                args: vec![limit],
                ..ServerConfigurationDirectiveEntry::default()
            };
            let directives = std::iter::once(("proxy_concurrent_conns".to_owned(), vec![entry]));
            ProxyConfigurationValidator.validate_block(
                &ServerConfigurationBlock {
                    directives: Arc::new(directives.collect()),
                    ..ServerConfigurationBlock::default()
                },
                &mut ctx,
            )
        };
        assert!(check(ServerConfigurationValue::Number(1, None)).is_ok());
        for refused in [
            ServerConfigurationValue::Number(0, None),
            ServerConfigurationValue::Number(-1, None),
            ServerConfigurationValue::Boolean(false, None),
        ] {
            let error = check(refused).unwrap_err().to_string();
            assert!(error.contains("`proxy_concurrent_conns`"), "{error}");
        }
    }

    #[test]
    fn a_dns_server_that_is_not_an_address_is_rejected() {
        let block = |servers: &str| {
            let entry = ServerConfigurationDirectiveEntry {
                args: vec![ServerConfigurationValue::String(servers.to_owned(), None)],
                ..ServerConfigurationDirectiveEntry::default()
            };
            let directives = std::iter::once(("dns_servers".to_owned(), vec![entry]));
            ServerConfigurationBlock {
                directives: Arc::new(directives.collect()),
                ..ServerConfigurationBlock::default()
            }
        };
        let valid = block("192.0.2.1, 2001:db8::1");
        validate_upstream_block(&valid, &mut context()).unwrap();
        validate_srv_block(&valid, &mut context()).unwrap();
        let invalid = block("192.0.2.1,dns.example");
        for error in [
            validate_upstream_block(&invalid, &mut context()).unwrap_err(),
            validate_srv_block(&invalid, &mut context()).unwrap_err(),
        ] {
            assert!(error.to_string().contains("`dns.example`"), "{error}");
        }
    }

    #[test]
    fn priority_outside_u16_is_rejected_in_upstream_and_srv_blocks() {
        for priority in [-1, 65_536] {
            let block = with_priority(priority);
            let upstream = validate_upstream_block(&block, &mut context()).unwrap_err();
            let srv = validate_srv_block(&block, &mut context()).unwrap_err();
            assert!(upstream.to_string().contains("`priority`"), "{upstream}");
            assert!(srv.to_string().contains("`priority`"), "{srv}");
        }
    }

    #[test]
    fn priority_bounds_are_accepted() {
        for priority in [0, 65_535] {
            let block = with_priority(priority);
            assert!(validate_upstream_block(&block, &mut context()).is_ok());
            assert!(validate_srv_block(&block, &mut context()).is_ok());
        }
    }

    fn upstream(url: &str, directives: &[(&str, &str)]) -> ServerConfigurationBlock {
        let entry = |value: &str, children| ServerConfigurationDirectiveEntry {
            args: vec![ServerConfigurationValue::String(value.to_owned(), None)],
            children,
            span: None,
        };
        let block = |directives| ServerConfigurationBlock {
            directives: Arc::new(directives),
            ..ServerConfigurationBlock::default()
        };
        let (ca, credential): (Vec<_>, Vec<_>) = directives
            .iter()
            .map(|(name, value)| ((*name).to_owned(), vec![entry(value, None)]))
            .partition(|(name, _)| name == "ca");
        let upstream = entry(url, Some(block(credential.into_iter().collect())));
        block(
            ca.into_iter()
                .chain(std::iter::once(("upstream".to_owned(), vec![upstream])))
                .collect(),
        )
    }

    #[test]
    fn unusable_client_certificates_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let empty = dir.path().join("empty.pem");
        std::fs::write(&empty, "").unwrap();
        let empty = empty.to_str().unwrap();
        for (url, directives, reason) in [
            ("https://b", vec![("ca", empty)], empty),
            ("https://b", vec![("cert", empty)], "`cert` needs `key`"),
            ("https://b", vec![("key", empty)], "`key` needs `cert`"),
            ("https://b", vec![("cert", empty), ("key", empty)], empty),
            (
                "HTTP://b",
                vec![("cert", "/absent.crt"), ("key", "/absent.key")],
                "`https://`",
            ),
        ] {
            let error = validate_proxy_block(&upstream(url, &directives), &mut context())
                .unwrap_err()
                .to_string();
            assert!(error.contains(reason), "{error}");
        }
    }

    #[test]
    fn a_client_certificate_needs_an_https_service() {
        let validate = |name: &str| {
            let directives = [("cert", "/absent.crt"), ("key", "/absent.key")];
            let block = upstream(name, &directives).directives["upstream"].clone();
            let block = ServerConfigurationBlock {
                directives: Arc::new(std::iter::once(("srv".to_owned(), block)).collect()),
                ..ServerConfigurationBlock::default()
            };
            validate_proxy_block(&block, &mut context()).map_err(|e| e.to_string())
        };
        assert!(validate("_https._tcp.backend.example").is_ok());
        let error = validate("_http._tcp.backend.example").unwrap_err();
        assert!(error.contains("`_https.`"), "{error}");
    }

    // `ferric validate` also runs where the files do not exist, such as on the
    // examples in the documentation.
    #[test]
    fn an_absent_client_certificate_is_advice() {
        let mut ctx = context();
        let block = upstream(
            "https://b",
            &[("cert", "/absent.crt"), ("key", "/absent.key")],
        );
        validate_proxy_block(&block, &mut ctx).unwrap();
        assert!(
            ctx.diagnostics
                .iter()
                .any(|diagnostic| diagnostic.message.contains("/absent.crt"))
        );
    }
}
