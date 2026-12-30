//! Configuration parsing for the reverse proxy module.

mod directives;
mod resilience;
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) mod tls_files;
mod types;
mod upstream;

use std::error::Error;
use std::sync::Arc;
use std::time::Duration;

use ferric_core::config::{
    ServerConfigurationBlock, ServerConfigurationDirectiveEntry,
    ServerConfigurationInterpolatedStringPart, ServerConfigurationValue,
};

#[cfg_attr(
    not(feature = "fuzz"),
    expect(
        unreachable_pub,
        reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
    )
)]
pub use self::types::P2cEwmaParams;
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) use self::types::{CircuitBreakerConfig, ProxyConfig, RetryBudgetConfig};
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) use crate::types::affinity::{AffinityConfig, AffinityType};

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) use self::directives::parse_affinity_entry;
use self::directives::parse_request_header_entry;
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) use self::resilience::parse_active_health_check;
use self::resilience::{parse_circuit_breaker, parse_retry_budget};
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) use self::upstream::parse_dns_servers;
use self::upstream::parse_upstream_entry;
use crate::proxy::UpstreamTls;
use crate::types::lb::LoadBalancerAlgorithm;
use crate::types::upstream::{ConnectionSetup, ProxyHeader, UpstreamProtocol};

fn entries_of<'a>(
    block: Option<&'a ServerConfigurationBlock>,
    name: &str,
) -> &'a [ServerConfigurationDirectiveEntry] {
    block
        .and_then(|block| block.directives.get(name))
        .map_or(&[], Vec::as_slice)
}

/// The first argument of the last entry of a directive, which is the one that counts.
fn last_arg(entries: &[ServerConfigurationDirectiveEntry]) -> Option<&ServerConfigurationValue> {
    entries.last().and_then(|entry| entry.args.first())
}

fn last_str(entries: &[ServerConfigurationDirectiveEntry]) -> Option<&str> {
    last_arg(entries).and_then(ServerConfigurationValue::as_str)
}

fn last_string(
    entries: &[ServerConfigurationDirectiveEntry],
    ctx: &ferric_http::HttpContext,
) -> Option<String> {
    last_arg(entries).and_then(|arg| arg.as_string_with_interpolations(ctx))
}

fn last_number(entries: &[ServerConfigurationDirectiveEntry]) -> Option<i64> {
    last_arg(entries).and_then(ServerConfigurationValue::as_number)
}

/// Integers are not converted.
fn last_float(entries: &[ServerConfigurationDirectiveEntry]) -> Option<f64> {
    last_arg(entries).and_then(ServerConfigurationValue::as_float)
}

fn last_duration(entries: &[ServerConfigurationDirectiveEntry]) -> Option<Duration> {
    last_arg(entries).and_then(ServerConfigurationValue::as_duration)
}

/// A bare directive counts as `true`.
fn last_flag(entries: &[ServerConfigurationDirectiveEntry]) -> Option<bool> {
    entries
        .last()
        .map(ServerConfigurationDirectiveEntry::get_flag)
}

fn last_positive_u64(entries: &[ServerConfigurationDirectiveEntry]) -> Option<u64> {
    last_number(entries)
        .filter(|number| *number > 0)
        .and_then(|number| u64::try_from(number).ok())
}

/// Whether `value` has a variable other than `env.NAME`.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn depends_on_request(value: &ServerConfigurationValue) -> bool {
    match value {
        ServerConfigurationValue::InterpolatedString(parts, _) => {
            parts.iter().any(|part| match part {
                ServerConfigurationInterpolatedStringPart::Variable(name) => {
                    !name.starts_with("env.")
                }
                ServerConfigurationInterpolatedStringPart::String(_) => false,
            })
        }
        ServerConfigurationValue::String(..)
        | ServerConfigurationValue::Number(..)
        | ServerConfigurationValue::Float(..)
        | ServerConfigurationValue::Boolean(..) => false,
    }
}

/// Whether each request can give the `proxy` block other backends.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn backends_depend_on_request(ctx: &ferric_http::HttpContext) -> bool {
    ctx.configuration
        .get_entry("proxy", false)
        .is_some_and(upstreams_have_variables)
}

fn upstreams_have_variables(proxy: &ServerConfigurationDirectiveEntry) -> bool {
    let children = proxy.children.as_ref();
    let upstreams = entries_of(children, "upstream");
    let sockets = upstreams
        .iter()
        .flat_map(|upstream| entries_of(upstream.children.as_ref(), "unix"));
    std::iter::once(proxy)
        .chain(upstreams)
        .chain(entries_of(children, "srv"))
        .chain(sockets)
        .any(|entry| entry.args.iter().any(depends_on_request))
}

/// Parse proxy configuration from a server configuration block.
///
/// # Errors
///
/// Returns an error when a `proxy` sub-directive has an invalid value (an
/// upstream URL, unknown algorithm, PROXY header version, affinity type or
/// header name),
/// or when a CA bundle or client certificate cannot be used.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn parse_proxy_config(
    ctx: &ferric_http::HttpContext,
    tls: &Arc<UpstreamTls>,
) -> Result<Option<ProxyConfig>, Box<dyn Error + Send + Sync>> {
    let Some(entry) = ctx.configuration.get_entry("proxy", false) else {
        return Ok(None);
    };
    let mut cfg = ProxyConfig {
        // Before any file is read, so that a connection made with the files of
        // an earlier load is never taken for a current one.
        generation: crate::connections::current_generation(),
        tls: Arc::clone(tls),
        ..ProxyConfig::default()
    };

    for arg in &entry.args {
        if let Some(url) = arg.as_string_with_interpolations(ctx) {
            cfg.upstreams.push(upstream::upstream_from_url(&url)?);
        }
    }

    if let Some(children) = &entry.children {
        parse_proxy_block(children, &mut cfg, ctx)?;
    }

    if cfg.upstreams.is_empty() {
        return Ok(None);
    }
    let connection = ConnectionSetup {
        protocol: UpstreamProtocol::from_flags(cfg.http2, cfg.http2_only, cfg.http3_only),
        no_verification: cfg.no_verification,
        ca_bundle: cfg.ca_bundle.clone(),
        proxy_header: cfg.proxy_header,
    };
    for upstream in &mut cfg.upstreams {
        // The validation cannot check a URL that depends on the request.
        if cfg.http3_only {
            upstream.check_http3()?;
        }
        upstream.set_connection_setup(connection.clone());
    }

    Ok(Some(cfg))
}

/// Parses the `p2c_ewma` algorithm's sub-block.
///
/// # Errors
///
/// Returns an error for a value that is out of its range.
fn parse_p2c_ewma(children: &ServerConfigurationBlock) -> Result<P2cEwmaParams, String> {
    let mut ewma_params = P2cEwmaParams::default();
    let number = |entries: &[ServerConfigurationDirectiveEntry]| {
        last_number(entries)
            .map(ferric_core::cast::i64_to_f64)
            .or_else(|| last_float(entries))
    };
    let seconds = |entries: &[ServerConfigurationDirectiveEntry]| {
        last_duration(entries).map(|duration| duration.as_secs_f64())
    };
    for (name, entries) in children.directives.iter() {
        match name.as_str() {
            "alpha" => {
                ewma_params.alpha = number(entries)
                    .filter(|alpha| *alpha > 0.0 && *alpha <= 1.0)
                    .ok_or("Invalid `alpha`: expected a number greater than 0 and at most 1")?;
            }
            "decay_half_life" => {
                ewma_params.decay_half_life_secs = seconds(entries)
                    .filter(|half_life| *half_life > 0.0)
                    .ok_or("Invalid `decay_half_life`: expected a duration longer than zero")?;
            }
            "connection_penalty" => {
                ewma_params.connection_penalty = number(entries)
                    .filter(|penalty| *penalty >= 0.0)
                    .ok_or("Invalid `connection_penalty`: expected a number of at least 0")?;
            }
            // Zero is a latency that a clock can give.
            "default_ewma" => {
                ewma_params.default_ewma =
                    seconds(entries).ok_or("Invalid `default_ewma`: expected a duration")?;
            }
            _ => {}
        }
    }
    Ok(ewma_params)
}

/// Parses the `algorithm` directive.
///
/// # Errors
///
/// Returns an error for an unknown algorithm or an invalid setting of it.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn parse_algorithm(
    entry: &ServerConfigurationDirectiveEntry,
) -> Result<LoadBalancerAlgorithm, String> {
    let algorithm = entry
        .args
        .first()
        .and_then(ServerConfigurationValue::as_str)
        .ok_or("Invalid `algorithm`: expected a name")?;
    Ok(match algorithm {
        "random" => LoadBalancerAlgorithm::Random,
        "round_robin" => LoadBalancerAlgorithm::RoundRobin,
        "least_conn" => LoadBalancerAlgorithm::LeastConnections,
        "two_random" => LoadBalancerAlgorithm::TwoRandomChoices,
        "p2c_ewma" => LoadBalancerAlgorithm::P2cEwma(
            entry
                .children
                .as_ref()
                .map_or_else(|| Ok(P2cEwmaParams::default()), parse_p2c_ewma)?,
        ),
        _ => {
            return Err(format!(
                "Invalid `algorithm`: `{algorithm}` is not one of `random`, `round_robin`, `least_conn`, `two_random` and `p2c_ewma`"
            ));
        }
    })
}

/// Parses the version of `proxy_header`.
///
/// # Errors
///
/// Returns an error for an unknown version.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn parse_proxy_header(version: &str) -> Result<ProxyHeader, String> {
    match version {
        "v1" => Ok(ProxyHeader::V1),
        "v2" => Ok(ProxyHeader::V2),
        _ => Err(format!(
            "Invalid `proxy_header`: `{version}` is neither `v1` nor `v2`"
        )),
    }
}

/// Parses the flag-valued directives of a `proxy` block. Returns `false` if
/// `name` is not one of them.
fn parse_proxy_flag(
    name: &str,
    entries: &[ServerConfigurationDirectiveEntry],
    cfg: &mut ProxyConfig,
) -> bool {
    let target = match name {
        "retry_connection" => &mut cfg.retry_connection,
        "keepalive" => &mut cfg.keepalive,
        "http2" => &mut cfg.http2,
        "http2_only" => &mut cfg.http2_only,
        "http3_only" => &mut cfg.http3_only,
        "intercept_errors" => &mut cfg.intercept_errors,
        "no_verification" => &mut cfg.no_verification,
        "metrics_resolved_ip" => &mut cfg.metrics_resolved_ip,
        _ => return false,
    };
    if let Some(flag) = last_flag(entries) {
        *target = flag;
    }
    true
}

fn parse_proxy_block(
    block: &ServerConfigurationBlock,
    cfg: &mut ProxyConfig,
    ctx: &ferric_http::HttpContext,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    for (name, entries) in block.directives.iter() {
        if parse_proxy_flag(name, entries, cfg) {
            continue;
        }
        match name.as_str() {
            "upstream" => {
                for entry in entries {
                    parse_upstream_entry(entry, cfg, ctx)?;
                }
            }
            "srv" => {
                for entry in entries {
                    upstream::parse_srv_entry(entry, cfg, ctx)?;
                }
            }
            "algorithm" => {
                if let Some(entry) = entries.last() {
                    cfg.algorithm = parse_algorithm(entry)?;
                }
            }
            "circuit_breaker" => {
                if let Some(enabled) = last_flag(entries) {
                    cfg.circuit_breaker = enabled.then(|| {
                        let mut circuit_breaker = CircuitBreakerConfig::default();
                        if let Some(children) = entries.last().and_then(|e| e.children.as_ref()) {
                            parse_circuit_breaker(children, &mut circuit_breaker);
                        }
                        circuit_breaker
                    });
                }
            }
            "max_retries_per_upstream" => {
                if let Some(retries) = last_number(entries)
                    && retries >= 0
                {
                    cfg.max_retries_per_upstream = u32::try_from(retries).unwrap_or(u32::MAX);
                }
            }
            "tunnel_timeout" => {
                if last_flag(entries) == Some(false) {
                    cfg.tunnel_timeout = None;
                } else if let Some(timeout) = last_duration(entries) {
                    cfg.tunnel_timeout = Some(timeout);
                }
            }
            "retry_interval" => {
                if let Some(interval) = last_duration(entries) {
                    cfg.retry_interval = interval;
                }
            }
            "retry_budget" => {
                if last_flag(entries) == Some(true) {
                    let mut retry_budget = RetryBudgetConfig::default();
                    if let Some(children) = entries.last().and_then(|e| e.children.as_ref()) {
                        parse_retry_budget(children, &mut retry_budget);
                    }
                    cfg.retry_budget = Some(retry_budget);
                }
            }
            "ca" => cfg.ca_bundle = tls_files::ca_bundle(cfg.tls.files(), block, ctx)?,
            "proxy_header" => {
                if let Some(version) = last_str(entries) {
                    cfg.proxy_header = Some(parse_proxy_header(version)?);
                }
            }
            "request_header" => {
                for entry in entries {
                    parse_request_header_entry(entry, cfg, ctx)?;
                }
            }
            "affinity" => {
                if let Some(entry) = entries.last()
                    && let Some(affinity_type) = entry
                        .args
                        .first()
                        .and_then(ServerConfigurationValue::as_str)
                {
                    cfg.affinity = Some(parse_affinity_entry(affinity_type, entry)?);
                }
            }
            _ => {}
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    fn ewma_block(directives: &[(&str, &str)]) -> ServerConfigurationBlock {
        ServerConfigurationBlock {
            directives: Arc::new(
                directives
                    .iter()
                    .map(|(name, value)| {
                        (
                            (*name).to_owned(),
                            vec![ServerConfigurationDirectiveEntry {
                                args: vec![ServerConfigurationValue::String(
                                    (*value).to_owned(),
                                    None,
                                )],
                                ..ServerConfigurationDirectiveEntry::default()
                            }],
                        )
                    })
                    .collect(),
            ),
            ..ServerConfigurationBlock::default()
        }
    }

    #[test]
    fn default_ewma_sets_the_default_and_keeps_the_half_life() {
        let params = parse_p2c_ewma(&ewma_block(&[
            ("decay_half_life", "20s"),
            ("default_ewma", "0.25s"),
        ]))
        .unwrap();
        assert!(
            (params.default_ewma - 0.25).abs() < 1e-9,
            "{}",
            params.default_ewma
        );
        assert!(
            (params.decay_half_life_secs - 20.0).abs() < 1e-9,
            "{}",
            params.decay_half_life_secs
        );
    }

    /// An entry with one argument, where `{name}` is a variable.
    fn entry(
        argument: &str,
        directives: &[(&str, ServerConfigurationDirectiveEntry)],
    ) -> ServerConfigurationDirectiveEntry {
        let parts = argument
            .split(['{', '}'])
            .enumerate()
            .map(|(index, part)| {
                if index % 2 == 0 {
                    ServerConfigurationInterpolatedStringPart::String(part.to_owned())
                } else {
                    ServerConfigurationInterpolatedStringPart::Variable(part.to_owned())
                }
            })
            .collect();
        ServerConfigurationDirectiveEntry {
            args: vec![ServerConfigurationValue::InterpolatedString(parts, None)],
            children: Some(ServerConfigurationBlock {
                directives: Arc::new(
                    directives
                        .iter()
                        .map(|(name, entry)| ((*name).to_owned(), vec![entry.clone()]))
                        .collect(),
                ),
                ..ServerConfigurationBlock::default()
            }),
            ..ServerConfigurationDirectiveEntry::default()
        }
    }

    #[test]
    fn variables_of_the_request_make_the_backends_depend_on_it() {
        let blocks = |variable: &str| {
            let value = entry(&format!("a{{{variable}}}"), &[]);
            let socket = entry("http://localhost", &[("unix", value.clone())]);
            [
                entry("", &[("upstream", value.clone())]),
                entry("", &[("srv", value.clone())]),
                entry("", &[("upstream", socket)]),
                value,
            ]
        };
        for block in blocks("request.header.x_shard") {
            assert!(upstreams_have_variables(&block), "{block:?}");
        }
        for block in blocks("env.BACKEND") {
            assert!(!upstreams_have_variables(&block), "{block:?}");
        }
        // A certificate does not decide which backend a client gets.
        let certificate = entry("{request.host}.crt", &[]);
        let upstream = entry("https://a", &[("cert", certificate)]);
        let block = entry("", &[("upstream", upstream)]);
        assert!(!upstreams_have_variables(&block));
    }

    type Directive<'a> = (&'a str, ServerConfigurationDirectiveEntry);

    fn block_of(directives: Vec<Directive<'_>>) -> ServerConfigurationBlock {
        let mut block = ServerConfigurationBlock::default();
        let map = Arc::make_mut(&mut block.directives);
        for (name, entry) in directives {
            map.entry(name.to_owned()).or_default().push(entry);
        }
        block
    }

    fn with_children<'a>(
        name: &'a str,
        value: &str,
        children: Vec<Directive<'_>>,
    ) -> Directive<'a> {
        let entry = ServerConfigurationDirectiveEntry {
            args: vec![ServerConfigurationValue::String(value.to_owned(), None)],
            children: Some(block_of(children)),
            span: None,
        };
        (name, entry)
    }

    fn bare<'a>(name: &'a str, children: Vec<Directive<'_>>) -> Directive<'a> {
        let entry = ServerConfigurationDirectiveEntry {
            children: Some(block_of(children)),
            ..ServerConfigurationDirectiveEntry::default()
        };
        (name, entry)
    }

    fn disabled(name: &str) -> Directive<'_> {
        let entry = ServerConfigurationDirectiveEntry {
            args: vec![ServerConfigurationValue::Boolean(false, None)],
            ..ServerConfigurationDirectiveEntry::default()
        };
        (name, entry)
    }

    fn parse(proxies: Vec<Vec<Directive<'_>>>) -> ProxyConfig {
        let proxies = proxies
            .into_iter()
            .map(|directives| bare("proxy", directives))
            .collect();
        let mut ctx = ferric_http::HttpContext::default();
        ctx.configuration.add_layer(Arc::new(block_of(proxies)));
        parse_proxy_config(&ctx, &Arc::default()).unwrap().unwrap()
    }

    fn only_upstream(config: &ProxyConfig) -> String {
        let [crate::types::upstream::Upstream::Static(upstream)] = config.upstreams.as_slice()
        else {
            panic!("{} upstreams", config.upstreams.len());
        };
        format!("{upstream:?}")
    }

    // Requirement: of a repeated directive with one value, the last one counts, as for the other
    // directives of Ferric.
    #[test]
    fn the_last_of_a_repeated_directive_counts() {
        let value = |name, value| with_children(name, value, Vec::new());
        let one = |url| vec![with_children("upstream", url, Vec::new())];
        let config = parse(vec![one("http://first"), one("http://second")]);
        assert!(only_upstream(&config).contains("http://second"));

        let config = parse(vec![vec![
            with_children(
                "upstream",
                "http://backend",
                vec![
                    bare("active_check", vec![value("uri", "/first")]),
                    bare("active_check", vec![value("uri", "/second")]),
                ],
            ),
            value("algorithm", "random"),
            value("algorithm", "round_robin"),
            value("proxy_header", "v1"),
            value("proxy_header", "v2"),
            value("retry_interval", "1s"),
            value("retry_interval", "2s"),
            bare("http2", Vec::new()),
            disabled("http2"),
            bare("circuit_breaker", Vec::new()),
            disabled("circuit_breaker"),
            bare("retry_budget", Vec::new()),
            disabled("retry_budget"),
            with_children("affinity", "header", vec![value("name", "x-first")]),
            with_children("affinity", "header", vec![value("name", "x-second")]),
        ]]);
        assert!(matches!(
            config.algorithm,
            LoadBalancerAlgorithm::RoundRobin
        ));
        assert!(matches!(config.proxy_header, Some(ProxyHeader::V2)));
        assert_eq!(config.retry_interval, Duration::from_secs(2));
        assert!(!config.http2);
        assert!(config.circuit_breaker.is_none());
        assert!(config.retry_budget.is_none());
        assert!(format!("{:?}", config.affinity).contains("x-second"));
        assert!(only_upstream(&config).contains("/second"));
    }
}
