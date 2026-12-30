use std::error::Error;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use ferric_core::config::ServerConfigurationDirectiveEntry;

use super::resilience::parse_active_health_check;
use super::types::ProxyConfig;
use super::{
    last_arg, last_duration, last_flag, last_number, last_str, last_string,
    tls_files::client_credentials,
};
use crate::types::backend_url::BackendUrl;
use crate::types::health::UpstreamHealthCheckConfig;
use crate::types::srv::srv_scheme;
use crate::types::upstream::SrvUpstream;
use crate::types::upstream::{
    BackendSettings, ConnectTarget, MtlsCredentials, StaticUpstream, Upstream, UpstreamInner,
};

const DEFAULT_CONNECTION_TIMEOUT: Duration = Duration::from_secs(2);
const DEFAULT_KEEPALIVE_IDLE_TIMEOUT: Duration = Duration::from_mins(1);

/// The `connection_timeout` directive.
enum ConnectTimeout {
    Default,
    /// `connection_timeout false`.
    Disabled,
    After(Duration),
}

/// The addresses in the value of `dns_servers`. An empty value means the
/// servers of the system. Empty entries do not count, such as the one after a
/// comma at the end.
///
/// # Errors
///
/// Names the first entry that is not an IP address. Without it, lookups could
/// go to other servers than the configured ones, as with only empty entries.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn parse_dns_servers(servers: &str) -> Result<Vec<IpAddr>, String> {
    if servers.trim().is_empty() {
        return Ok(Vec::new());
    }
    let servers = servers
        .split(',')
        .map(str::trim)
        .filter(|server| !server.is_empty())
        .map(|server| {
            server.parse().map_err(|_| {
                format!("Invalid `dns_servers`: `{server}` is not an IP address without a port")
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    if servers.is_empty() {
        return Err("Invalid `dns_servers`: it has no IP address".to_owned());
    }
    Ok(servers)
}

/// Sub-directives shared by `upstream` and `srv` blocks.
struct CommonUpstreamOptions {
    limit: Option<usize>,
    idle_timeout: Option<Duration>,
    connection_timeout: ConnectTimeout,
    health_check_config: UpstreamHealthCheckConfig,
    weight: u32,
    priority: u16,
    dns_servers: Vec<IpAddr>,
}

impl CommonUpstreamOptions {
    fn new() -> Self {
        Self {
            limit: None,
            idle_timeout: None,
            connection_timeout: ConnectTimeout::Default,
            health_check_config: UpstreamHealthCheckConfig::default(),
            weight: 1,
            priority: 0,
            dns_servers: Vec::new(),
        }
    }

    /// Applies one shared sub-directive. Unknown names are ignored.
    fn apply(
        &mut self,
        name: &str,
        entries: &[ServerConfigurationDirectiveEntry],
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        match name {
            "limit" => {
                if let Some(limit) = last_number(entries).filter(|limit| *limit > 0) {
                    self.limit = Some(usize::try_from(limit).unwrap_or(usize::MAX));
                }
            }
            "idle_timeout" => {
                if let Some(timeout) = last_duration(entries) {
                    self.idle_timeout = Some(timeout);
                }
            }
            "connection_timeout" => {
                if let Some(arg) = last_arg(entries) {
                    if arg.as_boolean() == Some(false) {
                        self.connection_timeout = ConnectTimeout::Disabled;
                    } else if let Some(duration) = arg.as_duration() {
                        self.connection_timeout = ConnectTimeout::After(duration);
                    }
                }
            }
            "dns_servers" => {
                if let Some(servers) = last_str(entries) {
                    self.dns_servers = parse_dns_servers(servers)?;
                }
            }
            "weight" => {
                if let Some(weight) = last_number(entries).filter(|weight| *weight > 0) {
                    self.weight = u32::try_from(weight).unwrap_or(u32::MAX);
                }
            }
            "priority" => {
                if let Some(priority) = last_number(entries) {
                    self.priority =
                        u16::try_from(priority).unwrap_or(if priority < 0 { 0 } else { u16::MAX });
                }
            }
            "active_check" => {
                if let Some(enabled) = last_flag(entries) {
                    self.health_check_config.enabled = enabled;
                    if enabled
                        && let Some(children) = entries.last().and_then(|e| e.children.as_ref())
                    {
                        parse_active_health_check(children, &mut self.health_check_config)?;
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Fills in default timeouts and builds the shared upstream settings.
    fn into_parts(self, mtls: Option<Arc<MtlsCredentials>>) -> (UpstreamInner, Vec<IpAddr>) {
        let connection_timeout = match self.connection_timeout {
            ConnectTimeout::Default => Some(DEFAULT_CONNECTION_TIMEOUT),
            ConnectTimeout::Disabled => None,
            ConnectTimeout::After(timeout) => Some(timeout),
        };
        let inner = UpstreamInner {
            limit: self.limit,
            weight: self.weight,
            mtls,
            priority: self.priority,
            connection_timeout,
            idle_timeout: self.idle_timeout.unwrap_or(DEFAULT_KEEPALIVE_IDLE_TIMEOUT),
            settings: Arc::new(BackendSettings {
                health_check: self.health_check_config,
                ..BackendSettings::default()
            }),
        };
        (inner, self.dns_servers)
    }
}

/// A backend from `proxy <url>`, which gets the defaults of an `upstream` block.
///
/// # Errors
///
/// Returns an error for an invalid URL.
pub(super) fn upstream_from_url(url: &str) -> Result<Upstream, String> {
    let url = BackendUrl::parse(url)?;
    let (inner, dns_servers) = CommonUpstreamOptions::new().into_parts(None);
    let target = ConnectTarget::new(&url, None, false, dns_servers);
    Ok(Upstream::Static(StaticUpstream { url, target, inner }))
}

/// Parses an `upstream` entry and appends it to `cfg.upstreams`.
///
/// # Errors
///
/// Returns an error when the URL is missing or invalid, a client certificate cannot be
/// used or would not be used, or the `active_check` block is invalid.
pub(super) fn parse_upstream_entry(
    entry: &ServerConfigurationDirectiveEntry,
    cfg: &mut ProxyConfig,
    ctx: &ferric_http::HttpContext,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    let url = entry
        .args
        .first()
        .and_then(|v| v.as_string_with_interpolations(ctx))
        .ok_or("upstream requires a URL argument")?;
    let url = BackendUrl::parse(&url)?;

    let mut options = CommonUpstreamOptions::new();
    let mut unix_socket: Option<String> = None;
    let mut logical_dns: bool = false;
    let mut mtls = None;

    if let Some(block) = &entry.children {
        mtls = client_credentials(cfg.tls.files(), block, ctx)?;
        for (name, entries) in block.directives.iter() {
            match name.as_str() {
                "unix" => {
                    if let Some(path) = last_string(entries, ctx) {
                        unix_socket = Some(path);
                    }
                }
                "logical_dns" => {
                    if let Some(flag) = last_flag(entries) {
                        logical_dns = flag;
                    }
                }
                other => options.apply(other, entries)?,
            }
        }
    }

    // The URL can depend on the request, so the validator cannot catch this.
    if mtls.is_some() && !url.uses_tls() {
        return Err(format!("`cert` needs an upstream with an `https://` URL, not `{url}`").into());
    }
    let (inner, dns_servers) = options.into_parts(mtls);
    let target = ConnectTarget::new(&url, unix_socket, logical_dns, dns_servers);
    cfg.upstreams
        .push(Upstream::Static(StaticUpstream { url, target, inner }));

    Ok(())
}

/// Parses an `srv` entry and appends it to `cfg.upstreams`.
///
/// # Errors
///
/// Returns an error when the SRV name is missing, a client certificate cannot be
/// used or would not be used, or the `active_check` block is invalid.
#[inline]
pub(super) fn parse_srv_entry(
    entry: &ServerConfigurationDirectiveEntry,
    cfg: &mut ProxyConfig,
    ctx: &ferric_http::HttpContext,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    let srv_name = entry
        .args
        .first()
        .and_then(|v| v.as_string_with_interpolations(ctx))
        .ok_or("srv requires an SRV record name argument")?;

    let mut options = CommonUpstreamOptions::new();
    let mut mtls = None;
    if let Some(block) = &entry.children {
        mtls = client_credentials(cfg.tls.files(), block, ctx)?;
        for (name, entries) in block.directives.iter() {
            options.apply(name, entries)?;
        }
    }

    if mtls.is_some() && srv_scheme(&srv_name) != "https" {
        return Err(format!(
            "`cert` needs an `srv` name that starts with `_https.`, not `{srv_name}`"
        )
        .into());
    }
    let (inner, dns_servers) = options.into_parts(mtls);
    cfg.upstreams.push(Upstream::Srv(SrvUpstream {
        srv_name,
        dns_servers,
        inner,
    }));

    Ok(())
}

#[cfg(test)]
mod tests {
    use ferric_core::config::ServerConfigurationValue;

    use super::*;

    #[test]
    fn dns_servers_are_all_used_or_refused() {
        assert_eq!(parse_dns_servers(" ").unwrap(), Vec::<IpAddr>::new());
        assert_eq!(
            parse_dns_servers("192.0.2.1, 2001:db8::1").unwrap(),
            [
                IpAddr::from([192, 0, 2, 1]),
                "2001:db8::1".parse::<IpAddr>().unwrap()
            ]
        );
        for with_empty_entries in ["192.0.2.1,", ", 192.0.2.1 ,, "] {
            assert_eq!(
                parse_dns_servers(with_empty_entries).unwrap(),
                [IpAddr::from([192, 0, 2, 1])]
            );
        }
        for refused in [
            "dns.example",
            "192.0.2.1,192.0.2.300",
            "192.0.2.1:53",
            ",",
            " , ,",
        ] {
            let entry = ServerConfigurationDirectiveEntry {
                args: vec![ServerConfigurationValue::String(refused.to_owned(), None)],
                ..ServerConfigurationDirectiveEntry::default()
            };
            let error = CommonUpstreamOptions::new()
                .apply("dns_servers", &[entry])
                .unwrap_err()
                .to_string();
            assert!(error.contains("`dns_servers`"), "{error}");
        }
    }

    #[test]
    fn connection_timeout_can_be_left_out_disabled_or_set() {
        let timeout = |argument: Option<ServerConfigurationValue>| {
            let mut options = CommonUpstreamOptions::new();
            let entry = ServerConfigurationDirectiveEntry {
                args: argument.into_iter().collect(),
                ..ServerConfigurationDirectiveEntry::default()
            };
            options.apply("connection_timeout", &[entry]).unwrap();
            options.into_parts(None).0.connection_timeout
        };
        assert_eq!(timeout(None), Some(Duration::from_secs(2)));
        assert_eq!(
            timeout(Some(ServerConfigurationValue::Boolean(false, None))),
            None
        );
        assert_eq!(
            timeout(Some(ServerConfigurationValue::String(
                "5s".to_owned(),
                None
            ))),
            Some(Duration::from_secs(5))
        );
    }
}
