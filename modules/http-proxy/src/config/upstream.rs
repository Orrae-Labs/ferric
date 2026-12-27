use std::error::Error;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use ferron_core::config::ServerConfigurationDirectiveEntry;

use super::resilience::parse_active_health_check;
use super::types::ProxyConfig;
use super::{
    DEFAULT_CONNECTION_TIMEOUT_MS, DEFAULT_KEEPALIVE_IDLE_TIMEOUT_MS, first_arg, first_duration,
    first_flag, first_number, first_str, first_string, tls_files::client_credentials,
};
use crate::types::health::UpstreamHealthCheckConfig;
use crate::types::srv::srv_scheme;
use crate::types::upstream::{
    BackendSettings, MtlsCredentials, StaticUpstream, Upstream, UpstreamInner,
};
use crate::types::upstream::{SrvUpstream, uses_tls};

/// Sub-directives shared by `upstream` and `srv` blocks.
struct CommonUpstreamOptions {
    limit: Option<usize>,
    idle_timeout: Option<Duration>,
    connection_timeout: Option<Duration>,
    connection_timeout_disabled: bool,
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
            connection_timeout: None,
            connection_timeout_disabled: false,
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
                if let Some(limit) = first_number(entries).filter(|limit| *limit > 0) {
                    self.limit = Some(usize::try_from(limit).unwrap_or(usize::MAX));
                }
            }
            "idle_timeout" => {
                if let Some(timeout) = first_duration(entries) {
                    self.idle_timeout = Some(timeout);
                }
            }
            "connection_timeout" => {
                if let Some(arg) = first_arg(entries) {
                    if arg.as_boolean() == Some(false) {
                        self.connection_timeout_disabled = true;
                    } else if let Some(duration) = arg.as_duration() {
                        self.connection_timeout = Some(duration);
                    }
                }
            }
            "dns_servers" => {
                if let Some(servers) = first_str(entries) {
                    self.dns_servers = servers
                        .split(',')
                        .filter_map(|s| s.trim().parse::<IpAddr>().ok())
                        .collect();
                }
            }
            "weight" => {
                if let Some(weight) = first_number(entries).filter(|weight| *weight > 0) {
                    self.weight = u32::try_from(weight).unwrap_or(u32::MAX);
                }
            }
            "priority" => {
                if let Some(priority) = first_number(entries) {
                    self.priority =
                        u16::try_from(priority).unwrap_or(if priority < 0 { 0 } else { u16::MAX });
                }
            }
            "active_check" => {
                if let Some(enabled) = first_flag(entries) {
                    self.health_check_config.enabled = enabled;
                    if enabled
                        && let Some(children) = entries.first().and_then(|e| e.children.as_ref())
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
        let connection_timeout = if self.connection_timeout_disabled {
            self.connection_timeout
        } else {
            self.connection_timeout
                .or(Some(Duration::from_millis(DEFAULT_CONNECTION_TIMEOUT_MS)))
        };
        let inner = UpstreamInner {
            limit: self.limit,
            weight: self.weight,
            mtls,
            priority: self.priority,
            connection_timeout,
            idle_timeout: self
                .idle_timeout
                .unwrap_or(Duration::from_millis(DEFAULT_KEEPALIVE_IDLE_TIMEOUT_MS)),
            settings: Arc::new(BackendSettings {
                health_check: self.health_check_config,
                ..BackendSettings::default()
            }),
        };
        (inner, self.dns_servers)
    }
}

/// Parses an `upstream` entry and appends it to `cfg.upstreams`.
///
/// # Errors
///
/// Returns an error when the URL is missing, a client certificate cannot be
/// used or would not be used, or the `active_check` block is invalid.
#[inline]
pub(super) fn parse_upstream_entry(
    entry: &ServerConfigurationDirectiveEntry,
    cfg: &mut ProxyConfig,
    ctx: &ferron_http::HttpContext,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    let url = entry
        .args
        .first()
        .and_then(|v| v.as_string_with_interpolations(ctx))
        .ok_or("upstream requires a URL argument")?;

    let mut options = CommonUpstreamOptions::new();
    let mut unix_socket: Option<String> = None;
    let mut logical_dns: bool = false;
    let mut mtls = None;

    if let Some(block) = &entry.children {
        mtls = client_credentials(block, ctx)?;
        for (name, entries) in block.directives.iter() {
            match name.as_str() {
                "unix" => {
                    if let Some(path) = first_string(entries, ctx) {
                        unix_socket = Some(path);
                    }
                }
                "logical_dns" => {
                    if let Some(flag) = first_flag(entries) {
                        logical_dns = flag;
                    }
                }
                other => options.apply(other, entries)?,
            }
        }
    }

    // The URL can depend on the request, so the validator cannot catch this.
    if mtls.is_some() && !uses_tls(&url) {
        return Err(format!("`cert` needs an upstream with an `https://` URL, not `{url}`").into());
    }
    let (inner, dns_servers) = options.into_parts(mtls);
    cfg.upstreams.push(Upstream::Static(StaticUpstream {
        url,
        unix_socket,
        logical_dns,
        dns_servers,
        inner,
    }));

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
    ctx: &ferron_http::HttpContext,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    let srv_name = entry
        .args
        .first()
        .and_then(|v| v.as_string_with_interpolations(ctx))
        .ok_or("srv requires an SRV record name argument")?;

    let mut options = CommonUpstreamOptions::new();
    let mut mtls = None;
    if let Some(block) = &entry.children {
        mtls = client_credentials(block, ctx)?;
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
