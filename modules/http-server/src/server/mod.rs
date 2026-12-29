//! HTTP server implementation
//!
//! # Why two HTTP modules?
//!
//! `server/` is split into two `Module` implementations that share `HttpServerConfig`
//! construction but have different lifecycles:
//!
//! * `BasicHttpModule`: TCP (and QUIC) per-port. One instance per `ServerConfigurationPort`
//!   (e.g. `:80` and `:443`). Each instance owns its `HttpServerConfig` built from that
//!   port's hosts, its `TcpListenerHandle`/`Http3Port`, and its `port`/`https_port`.
//!   Port-scoped state makes reload/merge logic simple (`loader.rs` expands `*:80`/`*:443`).
//!
//! * `UnixHttpModule` (`#[cfg(unix)]` only): global Unix domain sockets. Exactly one
//!   instance for the whole server, built from the *merged* host list of all `http` ports
//!   (`loader.rs` collects `all_hosts`). It has no TCP port and owns only
//!   `UnixListenerHandle`s. Remaining Unix-specific concerns — path validation, `sun_path`
//!   length, duplicate detection, `mode`/`owner`/`group` (octal string), stale-socket
//!   unlink, parent-dir creation via `socket2` — live in `unix.rs`.
//!
//! Both call `build_server_config` with a `Listener`, so TLS, observability and
//! connection options are resolved identically. The `Listener` variant decides whether
//! `tls` directives apply and whether hosts without one get implicit (ACME/local) TLS.

use std::borrow::Cow;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use arc_swap::ArcSwap;
use ferric_core::Module;
use ferric_core::config::validator::ConfigurationValidationError;
use ferric_core::config::{
    ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationHostFilters,
    ServerConfigurationValue,
};
use ferric_core::listeners::{HeldPort, bind_when_released, try_bind};
use ferric_core::pipeline::Pipeline;
use ferric_core::runtime::Runtime;
use ferric_http::{HttpContext, HttpErrorContext, HttpFileContext};
use ferric_observability::sampler::TraceSamplingConfig;
use ferric_observability::{ObservabilityConfigExtractor, ObservabilityContext};
use ferric_tls::TlsContext;
use ferric_tls::config::TlsClientAuthConfig;
use parking_lot::Mutex;

use crate::client_auth::{
    ClientAuthPolicy, HostPolicies, HttpsPolicies, PolicyReader, PolicySource,
};
use crate::config::{
    HttpTraceSettings, ThreeStageResolver, prepare_host_config, resolve_trace_settings,
};
use crate::server::quic::{BoundQuicListener, Http3Port, QuicCertResolvers, QuicTlsResolver};
use crate::server::tls_resolve::{HostMap, HostTlsSettings, TlsHostMap};

mod client_auth_conflicts;
mod client_auth_suppliers;
#[cfg(test)]
mod client_auth_tests;
mod common;
mod default_address;
mod fair_io;
mod ignored_client_auth;
mod native_sockets;
mod quic;
mod tcp;
mod tls_resolve;
#[cfg(unix)]
mod unix;

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) use client_auth_conflicts::{BlockMerging, block_name, check_merged_client_auth};
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) use client_auth_suppliers::{CheckedListener, ConfiguredBlocks, SupplierCheck};
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) use ignored_client_auth::check_tls_is_used;

type ObservabilityProviderEntry = (
    Arc<dyn ferric_core::providers::Provider<ObservabilityContext>>,
    Arc<ferric_core::config::ServerConfigurationBlock>,
    Option<Arc<std::collections::BTreeMap<String, String>>>,
    Option<Arc<Vec<ferric_observability::control_plane::SpanLinkConfig>>>,
);

/// The state of an HTTP server module that a reload replaces as a whole.
struct HttpServerConfig {
    pub pipeline: Arc<Pipeline<HttpContext>>,
    pub file_pipeline: Arc<Pipeline<HttpFileContext>>,
    pub error_pipeline: Arc<Pipeline<HttpErrorContext>>,
    pub global_config: Arc<ferric_core::config::ServerConfigurationBlock>,
    pub config_resolver: Arc<crate::config::ThreeStageResolver>,
    /// The TLS settings by host, or `None` for a listener without TLS.
    pub tls_resolver: Option<Arc<TlsHostMap>>,
    /// The stages that may answer for a host with `client_auth` on a connection
    /// without TLS.
    pub before_tls_pipeline: Arc<Pipeline<HttpContext>>,
    pub quic_tls_resolver: Option<Arc<QuicTlsResolver>>,
    pub http_connection_options_resolver:
        Arc<self::tls_resolve::HostMap<common::HttpConnectionOptions>>,
    pub observability_resolver: Arc<self::tls_resolve::HostMap<Vec<ObservabilityProviderEntry>>>,
    /// Per-host `http { trace { generate, trust_request }, trace_sampling }` settings.
    ///
    /// Looked up per request because the request span and the propagated trace
    /// context are created before location resolution.
    pub trace_settings_resolver: Arc<self::tls_resolve::HostMap<Arc<HttpTraceSettings>>>,
    /// Parsed trace sampling configuration from the *global*
    /// `http { trace_sampling ... }` block.
    ///
    /// Used for sinks that are resolved before a request (and therefore a host)
    /// is known: listener, TLS handshake, and connection errors. Per-request
    /// sinks use `trace_settings_resolver` instead.
    pub trace_sampling: ferric_observability::sampler::TraceSamplingConfig,
    /// Whether PROXY protocol v1/v2 parsing is enabled for this listener.
    ///
    /// The PROXY header is read while accepting the connection, before the
    /// request (and therefore the host) exists. Ferric reads the setting from
    /// the global `http` block or from the host block without a hostname for
    /// this port. A named host block cannot enable it.
    pub proxy_protocol_enabled: bool,
    /// How long a client has for everything before HTTP. The host is not known
    /// until the client names it, so one host with `client_auth` counts for
    /// the whole listener.
    pub connection_setup_timeout: std::time::Duration,
    /// Sent when a reload replaces this configuration, to shut down its
    /// connections gracefully.
    pub reload: Arc<native_sockets::ReloadSignal>,
    /// The HTTPS port of each host, for HTTP-to-HTTPS redirects and URL
    /// generation.
    ///
    /// Hosts that name the port of this listener and hosts that name none can
    /// share it, and only the latter have an HTTPS listener of their own.
    /// The port that plain HTTP requests are redirected to, for each host.
    pub https_redirects: Arc<HttpsRedirects>,
    /// The port that the listener accepts connections on, or `None` for Unix
    /// sockets. The PROXY protocol does not change it.
    pub port: Option<u16>,
}

type ConfigArcSwap = Arc<ArcSwap<HttpServerConfig>>;

type HostBlock = (ServerConfigurationHostFilters, ServerConfigurationBlock);

/// The TCP port of a listener, and how the configuration of a host chose it.
#[derive(Clone, Copy)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum TcpPort {
    /// A port that a host block names. It has no HTTPS counterpart to redirect
    /// to, and only `tls` directives enable TLS on it.
    Explicit { port: u16 },
    /// The default HTTP or HTTPS port, for host blocks that name no port.
    Default {
        port: u16,
        /// The default HTTPS port, or `None` when HTTPS is disabled.
        https_port: Option<u16>,
    },
}

impl TcpPort {
    pub(crate) const fn number(self) -> u16 {
        match self {
            Self::Explicit { port } | Self::Default { port, .. } => port,
        }
    }

    /// The port of the HTTPS listener that requests are redirected to, unless
    /// this is the HTTPS listener itself.
    const fn https_port(self) -> Option<u16> {
        match self {
            Self::Explicit { .. } => None,
            Self::Default { port, https_port } => match https_port {
                Some(https_port) if https_port != port => Some(https_port),
                Some(_) | None => None,
            },
        }
    }
}

/// What a server configuration is built for.
#[derive(Clone, Copy)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum Listener {
    Tcp(TcpPort),
    /// All Unix sockets. They have no HTTPS counterpart to redirect to, and
    /// only `tls` directives of host blocks enable TLS on them.
    #[cfg(unix)]
    Unix,
}

/// The port given to TLS providers for Unix sockets, which have none.
#[cfg(unix)]
const UNIX_TLS_PORT: u16 = 443;

impl Listener {
    const fn https_port(self) -> Option<u16> {
        match self {
            Self::Tcp(port) => port.https_port(),
            #[cfg(unix)]
            Self::Unix => None,
        }
    }

    /// The TCP port, or `None` for Unix sockets.
    #[cfg_attr(
        not(unix),
        expect(
            clippy::unnecessary_wraps,
            reason = "only Unix has listeners without a port"
        )
    )]
    const fn port(self) -> Option<u16> {
        match self {
            Self::Tcp(port) => Some(port.number()),
            #[cfg(unix)]
            Self::Unix => None,
        }
    }

    const fn tls_port(self) -> u16 {
        match self {
            Self::Tcp(port) => port.number(),
            #[cfg(unix)]
            Self::Unix => UNIX_TLS_PORT,
        }
    }

    /// This listener, as it is for the host with `filters`. The hosts in
    /// `explicit_hosts` name its port.
    fn for_host(
        self,
        filters: &ServerConfigurationHostFilters,
        explicit_hosts: &[ServerConfigurationHostFilters],
    ) -> Self {
        match self {
            Self::Tcp(port) if explicit_hosts.contains(filters) => Self::Tcp(TcpPort::Explicit {
                port: port.number(),
            }),
            Self::Tcp(_) => self,
            #[cfg(unix)]
            Self::Unix => self,
        }
    }

    const fn is_explicit(self) -> bool {
        match self {
            Self::Tcp(TcpPort::Explicit { .. }) => true,
            Self::Tcp(TcpPort::Default { .. }) => false,
            #[cfg(unix)]
            Self::Unix => false,
        }
    }

    /// Whether `tls` directives of host blocks apply. The plaintext default
    /// port ignores them.
    fn serves_tls(self) -> bool {
        match self {
            Self::Tcp(TcpPort::Explicit { .. }) => true,
            Self::Tcp(TcpPort::Default { port, https_port }) => https_port == Some(port),
            #[cfg(unix)]
            Self::Unix => true,
        }
    }

    /// Whether host blocks without a `tls` directive can get TLS.
    fn allows_implicit_tls(self) -> bool {
        match self {
            Self::Tcp(TcpPort::Explicit { .. }) => false,
            Self::Tcp(TcpPort::Default { port, https_port }) => https_port == Some(port),
            #[cfg(unix)]
            Self::Unix => false,
        }
    }
}

/// One block per host with all directives of its blocks, for the settings that
/// are read before routing. Where only one entry counts, only the one of the
/// last block with the directive is kept.
fn merge_host_blocks(host_blocks: &[HostBlock]) -> Vec<HostBlock> {
    let mut hosts: Vec<HostBlock> = Vec::new();
    for (filters, block) in host_blocks {
        let Some((_, existing)) = hosts.iter_mut().find(|(other, _)| other == filters) else {
            hosts.push((filters.clone(), block.clone()));
            continue;
        };
        let http = layered_http_config(existing, block);
        let directives = Arc::make_mut(&mut existing.directives);
        for (name, entries) in block.directives.iter() {
            match name.as_str() {
                "tls" | "control_plane" => {
                    directives.insert(name.clone(), entries.clone());
                }
                "http" => {
                    let entry = ServerConfigurationDirectiveEntry {
                        children: http.clone(),
                        ..ServerConfigurationDirectiveEntry::default()
                    };
                    directives.insert(name.clone(), vec![entry]);
                }
                _ => directives
                    .entry(name.clone())
                    .or_default()
                    .extend(entries.iter().cloned()),
            }
        }
    }
    hosts
}

#[inline]
fn get_host_config_iter(
    hosts: &[HostBlock],
) -> impl Iterator<Item = &ferric_core::config::ServerConfigurationBlock> + '_ {
    hosts
        .iter()
        .flat_map(|(_, block)| get_blocks_config_iter(block))
}

#[inline]
fn get_blocks_config_iter<'a>(
    block: &'a ferric_core::config::ServerConfigurationBlock,
) -> Box<dyn Iterator<Item = &'a ferric_core::config::ServerConfigurationBlock> + 'a> {
    Box::new(
        std::iter::once(block)
            .chain(
                block
                    .directives
                    .get("if")
                    .map_or_else(|| ([]).iter(), |entries| entries.iter())
                    .filter_map(|entry| entry.children.as_ref())
                    .flat_map(get_blocks_config_iter),
            )
            .chain(
                block
                    .directives
                    .get("if_not")
                    .map_or_else(|| ([]).iter(), |entries| entries.iter())
                    .filter_map(|entry| entry.children.as_ref())
                    .flat_map(get_blocks_config_iter),
            )
            .chain(
                block
                    .directives
                    .get("handle_error")
                    .map_or_else(|| ([]).iter(), |entries| entries.iter())
                    .filter_map(|entry| entry.children.as_ref())
                    .flat_map(get_blocks_config_iter),
            )
            .chain(
                block
                    .directives
                    .get("location")
                    .map_or_else(|| ([]).iter(), |entries| entries.iter())
                    .filter_map(|entry| entry.children.as_ref())
                    .flat_map(get_blocks_config_iter),
            ),
    )
}

#[inline]
fn format_location(
    block_name: Option<&str>,
    span: Option<&ferric_core::config::ServerConfigurationSpan>,
) -> String {
    use std::fmt::Write as _;

    // Writing to a `String` cannot fail, so the `fmt::Result`s are ignored.
    let mut location = String::new();
    if let Some(name) = block_name {
        let _written = write!(location, "block '{name}'");
    }
    if let Some(span) = span {
        if let Some(file) = &span.file {
            let _written = write!(location, "in file '{file}' ");
        }
        let _written = write!(location, "at line {}, column {}", span.line, span.column);
    }
    location
}

#[inline]
fn tcp_config(global_config: &ServerConfigurationBlock) -> Option<&ServerConfigurationBlock> {
    global_config
        .directives
        .get("tcp")
        .and_then(|entries| entries.last())
        .and_then(|entry| entry.children.as_ref())
}

fn resolve_tcp_buffer_size(
    tcp_config: Option<&ServerConfigurationBlock>,
    directive: &str,
) -> anyhow::Result<Option<usize>> {
    let Some(value) = tcp_config.and_then(|config| config.get_value(directive)) else {
        return Ok(None);
    };

    let Some(size) = value.as_number() else {
        anyhow::bail!("tcp.{directive} must be a number");
    };

    Ok(Some(usize::try_from(size).map_err(|_| {
        anyhow::anyhow!("tcp.{directive} must be a non-negative integer")
    })?))
}

/// The addresses of all `listen` directives, without repeated ones, or every address of the
/// system if there is no such directive.
fn resolve_tcp_addresses(
    tcp_config: Option<&ServerConfigurationBlock>,
    port: u16,
) -> anyhow::Result<Vec<SocketAddr>> {
    let mut addresses = Vec::new();
    let entries = tcp_config.and_then(|config| config.directives.get("listen"));
    for value in entries.into_iter().flatten().flat_map(|entry| &entry.args) {
        let listen = value
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("tcp.listen must be a string"))?;
        let address = if let Ok(address) = listen.parse::<SocketAddr>() {
            if address.port() != port {
                anyhow::bail!(
                    "tcp.listen address port {} does not match the configured HTTP port {}",
                    address.port(),
                    port
                );
            }
            address
        } else {
            SocketAddr::new(
                listen
                    .parse::<IpAddr>()
                    .map_err(|_| anyhow::anyhow!("Invalid tcp.listen address '{listen}'"))?,
                port,
            )
        };
        if !addresses.contains(&address) {
            addresses.push(address);
        }
    }
    if addresses.is_empty() {
        let defaults = default_address::default_addresses().iter();
        addresses.extend(defaults.map(|address| SocketAddr::new(*address, port)));
    }
    Ok(addresses)
}

/// The size of a listener's queue of new connections. `-1` is the largest that
/// the system allows.
fn backlog_size(value: &ServerConfigurationValue) -> anyhow::Result<i32> {
    value
        .as_number()
        .and_then(|size| i32::try_from(size).ok())
        .filter(|size| *size >= -1)
        .ok_or_else(|| anyhow::anyhow!("must be an integer between -1 (no limit) and {}", i32::MAX))
}

/// The listeners of `port`, one for each address.
fn resolve_tcp_listener_options(
    global_config: &ServerConfigurationBlock,
    port: u16,
) -> anyhow::Result<Vec<tcp::TcpListenerOptions>> {
    let tcp_config = tcp_config(global_config);

    let multipath = tcp_config.is_some_and(|config| config.get_flag("multipath"));

    let backlog = tcp_config
        .and_then(|config| config.get_value("backlog"))
        .map(backlog_size)
        .transpose()
        .map_err(|error| anyhow::anyhow!("tcp.backlog {error}"))?;

    let send_buffer_size = resolve_tcp_buffer_size(tcp_config, "send_buf")?;
    let recv_buffer_size = resolve_tcp_buffer_size(tcp_config, "recv_buf")?;
    let options = |address| tcp::TcpListenerOptions {
        address,
        send_buffer_size,
        recv_buffer_size,
        backlog,
        multipath,
    };
    let addresses = resolve_tcp_addresses(tcp_config, port)?;
    Ok(addresses.into_iter().map(options).collect())
}

#[inline]
fn http_config(config: &ServerConfigurationBlock) -> Option<&ServerConfigurationBlock> {
    config
        .directives
        .get("http")
        .and_then(|entries| entries.last())
        .and_then(|entry| entry.children.as_ref())
}

fn resolve_http_u32(
    http_config: Option<&ServerConfigurationBlock>,
    directive: &str,
) -> anyhow::Result<Option<u32>> {
    resolve_http_u32_in_range(http_config, directive, None)
}

/// Protocol-mandated bounds for `h2_initial_window_size`.
const H2_INITIAL_WINDOW_SIZE_RANGE: std::ops::RangeInclusive<u32> = 0..=(1 << 31) - 1;

/// Protocol-mandated bounds for `h2_max_frame_size`.
const H2_MAX_FRAME_SIZE_RANGE: std::ops::RangeInclusive<u32> = 16_384..=16_777_215;

/// Bounds for `h3_qpack_max_table_capacity`, which is memory that each
/// connection may use.
const H3_QPACK_MAX_TABLE_CAPACITY_RANGE: std::ops::RangeInclusive<u64> = 0..=(1 << 30) - 1;

/// Bounds of an HTTP/3 setting: a variable-length integer of QUIC.
const H3_SETTING_RANGE: std::ops::RangeInclusive<u64> = 0..=(1 << 62) - 1;

fn resolve_http_u32_in_range(
    http_config: Option<&ServerConfigurationBlock>,
    directive: &str,
    valid_range: Option<std::ops::RangeInclusive<u32>>,
) -> anyhow::Result<Option<u32>> {
    let Some(value) = http_config.and_then(|config| config.get_value(directive)) else {
        return Ok(None);
    };

    let Some(size) = value.as_number() else {
        anyhow::bail!("http.{directive} must be a number");
    };

    let parsed = u32::try_from(size)
        .map_err(|_| anyhow::anyhow!("http.{directive} must be a non-negative integer"))?;

    if let Some(range) = valid_range
        && !range.contains(&parsed)
    {
        anyhow::bail!(
            "http.{directive} must be between {} and {}",
            range.start(),
            range.end()
        );
    }

    Ok(Some(parsed))
}

fn resolve_http_u64_in_range(
    http_config: Option<&ServerConfigurationBlock>,
    directive: &str,
    valid_range: &std::ops::RangeInclusive<u64>,
) -> anyhow::Result<Option<u64>> {
    let Some(value) = http_config.and_then(|config| config.get_value(directive)) else {
        return Ok(None);
    };

    let Some(size) = value.as_number() else {
        anyhow::bail!("http.{directive} must be a number");
    };

    let parsed = u64::try_from(size)
        .map_err(|_| anyhow::anyhow!("http.{directive} must be a non-negative integer"))?;
    if !valid_range.contains(&parsed) {
        anyhow::bail!(
            "http.{directive} must be between {} and {}",
            valid_range.start(),
            valid_range.end()
        );
    }

    Ok(Some(parsed))
}

/// The `h3_*` settings of an `http` block.
fn resolve_http3_settings(
    http_config: Option<&ServerConfigurationBlock>,
) -> anyhow::Result<common::Http3Settings> {
    Ok(common::Http3Settings {
        qpack_max_table_capacity: resolve_http_u64_in_range(
            http_config,
            "h3_qpack_max_table_capacity",
            &H3_QPACK_MAX_TABLE_CAPACITY_RANGE,
        )?,
        qpack_blocked_streams: resolve_http_u64_in_range(
            http_config,
            "h3_qpack_blocked_streams",
            &H3_SETTING_RANGE,
        )?,
        max_field_section_size: resolve_http_u64_in_range(
            http_config,
            "h3_max_field_section_size",
            &H3_SETTING_RANGE,
        )?,
    })
}

/// Check the `http` block settings that have protocol-mandated value ranges.
///
/// Called from the configuration validator so that `ferric validate` reports
/// out-of-range values instead of leaving them to fail at server start.
///
/// # Errors
///
/// Returns an error when a numeric `h2_*` or `h3_*` setting is not an integer in
/// its range.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn validate_http_settings(
    http_config: Option<&ServerConfigurationBlock>,
) -> anyhow::Result<()> {
    resolve_http_u32_in_range(
        http_config,
        "h2_initial_window_size",
        Some(H2_INITIAL_WINDOW_SIZE_RANGE),
    )?;
    resolve_http_u32_in_range(
        http_config,
        "h2_max_frame_size",
        Some(H2_MAX_FRAME_SIZE_RANGE),
    )?;
    resolve_http_u32(http_config, "h2_max_concurrent_streams")?;
    resolve_http_u32(http_config, "h2_max_header_list_size")?;
    resolve_http3_settings(http_config)?;
    Ok(())
}

/// Layers the `http` block of `config` over that of `base`: of the global
/// block, or of a less specific block for the same host.
///
/// Connection options are read from host scope before routing, so the two
/// `http` blocks are layered per directive here. A directive that `config`
/// does not set keeps the value of `base`, which matches how directives in
/// every other Ferric block inherit. Replacing the whole block would silently
/// drop the settings that `config` does not mention.
fn layered_http_config(
    base: &ServerConfigurationBlock,
    config: &ServerConfigurationBlock,
) -> Option<ServerConfigurationBlock> {
    let base_http = http_config(base);
    let Some(http) = http_config(config) else {
        return base_http.cloned();
    };

    let mut directives: rustc_hash::FxHashMap<String, Vec<ServerConfigurationDirectiveEntry>> =
        base_http.map_or_else(rustc_hash::FxHashMap::default, |block| {
            (*block.directives).clone()
        });
    for (directive, entries) in http.directives.iter() {
        directives.insert(directive.clone(), entries.clone());
    }

    Some(ServerConfigurationBlock {
        directives: Arc::new(directives),
        matchers: rustc_hash::FxHashMap::default(),
        span: None,
    })
}

/// Reads the `protocols` directive of an `http` block. Without the
/// directive, the default protocols are enabled.
///
/// # Errors
///
/// Returns an error when a value is not a string or not a supported
/// protocol, when no protocol is enabled, or when both `h1` and `h2c` are.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn resolve_http_protocols(
    http_config: Option<&ServerConfigurationBlock>,
) -> anyhow::Result<common::HttpProtocols> {
    let Some(protocols_entry) = http_config
        .and_then(|config| config.directives.get("protocols"))
        .and_then(|entries| entries.last())
    else {
        return Ok(common::HttpProtocols::default());
    };

    let enabled = protocols_entry
        .args
        .iter()
        .map(|value| {
            let name = value
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("http.protocols values must be strings"))?;
            match name {
                "h1" => Ok(common::ProtocolName::H1),
                "h2" => Ok(common::ProtocolName::H2),
                "h2c" => Ok(common::ProtocolName::H2c),
                "h3" => Ok(common::ProtocolName::H3),
                unsupported => anyhow::bail!("Unsupported HTTP protocol '{unsupported}'"),
            }
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    Ok(common::HttpProtocols::from_enabled(&enabled)?)
}

fn resolve_http_connection_options(
    global_config: &ServerConfigurationBlock,
    config: &ServerConfigurationBlock,
) -> anyhow::Result<common::HttpConnectionOptions> {
    let effective_http = layered_http_config(global_config, config);
    let http_config = effective_http.as_ref();
    Ok(common::HttpConnectionOptions {
        timeout: http_config
            .and_then(|config| config.get_value("timeout"))
            .map_or(Some(std::time::Duration::from_secs(300)), |value| {
                if value.as_boolean().unwrap_or(true) {
                    Some(
                        value
                            .as_duration()
                            .unwrap_or(std::time::Duration::from_secs(300)),
                    )
                } else {
                    None
                }
            }),
        protocols: resolve_http_protocols(http_config)?,
        h1_enable_early_hints: http_config
            .is_some_and(|config| config.get_flag("h1_enable_early_hints")),
        h2: common::Http2Settings {
            // SETTINGS_MAX_FRAME_SIZE and SETTINGS_INITIAL_WINDOW_SIZE have
            // protocol-mandated bounds. Advertising a value outside them makes
            // conforming clients treat the connection as malformed.
            initial_window_size: resolve_http_u32_in_range(
                http_config,
                "h2_initial_window_size",
                Some(H2_INITIAL_WINDOW_SIZE_RANGE),
            )?,
            max_frame_size: resolve_http_u32_in_range(
                http_config,
                "h2_max_frame_size",
                Some(H2_MAX_FRAME_SIZE_RANGE),
            )?,
            max_concurrent_streams: resolve_http_u32(http_config, "h2_max_concurrent_streams")?,
            max_header_list_size: resolve_http_u32(http_config, "h2_max_header_list_size")?,
            enable_connect_protocol: http_config
                .is_some_and(|config| config.get_flag("h2_enable_connect_protocol")),
        },
        h3: resolve_http3_settings(http_config)?,
        proxy_protocol_enabled: http_config.is_some_and(|config| config.get_flag("protocol_proxy")),
    })
}

fn implicit_tls_applicable(
    applied: &HostMap<usize>,
    host_config: &ServerConfigurationHostFilters,
) -> bool {
    let mut covered_by = None;
    let ip = host_config.ip;
    let mut host = host_config.host.as_deref();
    for _ in 0..2 {
        let Some(directive) = applied.lookup(ip, host) else {
            return covered_by.is_none();
        };
        if covered_by.is_some_and(|other| other != directive) {
            // Maybe different levels have different resolvers,
            // like *.api.example.com and *.example.com...
            return false;
        }
        covered_by = Some(directive);

        if host.is_some_and(|h| h == "*" || h.starts_with("*.")) {
            // Nested wildcards...
            break;
        }

        host = if let Some(host) = host {
            host.trim_end_matches('.')
                .split_once('.')
                .map(|(_, remaining)| remaining)
        } else {
            break;
        };
    }

    covered_by.is_some()
}

/// TLS resolvers collected from the `tls` directives of a port's hosts.
struct TlsResolvers {
    tcp: TlsHostMap,
    /// Certificate resolvers of the hosts that serve HTTP/3.
    quic: Option<QuicCertResolvers>,
}

impl TlsResolvers {
    const fn new() -> Self {
        Self {
            tcp: TlsHostMap::new(),
            quic: None,
        }
    }
}

/// A `tls` directive that gives a host its TLS on a listener.
struct AppliedTls<'a> {
    filters: &'a ServerConfigurationHostFilters,
    host_block: &'a ServerConfigurationBlock,
    entry: Cow<'a, ServerConfigurationDirectiveEntry>,
    client_auth: Arc<ClientAuthPolicy>,
}

/// The policy that a `tls` directive of the host with `filters`, or of the
/// global block, states.
///
/// # Errors
///
/// Returns an error if [`TlsClientAuthConfig::from_config`] refuses a setting.
fn client_auth_of(
    entry: &ServerConfigurationDirectiveEntry,
    filters: Option<&ServerConfigurationHostFilters>,
    policy_reader: &mut PolicyReader,
) -> Result<Arc<ClientAuthPolicy>, ConfigurationValidationError> {
    if is_tls_disabled(entry) {
        return Ok(Arc::default());
    }
    let client_auth = TlsClientAuthConfig::from_config(&tls_children_with_shorthand(entry))?;
    Ok(policy_reader.policy(client_auth, || {
        let block = filters.map_or_else(|| "the global block".to_owned(), host_label);
        format!(
            "`tls` of {block} {}",
            format_location(None, entry.span.as_ref())
        )
    }))
}

/// The name of a host block in messages.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn host_label(filters: &ServerConfigurationHostFilters) -> String {
    match (&filters.host, filters.ip) {
        (Some(host), Some(ip)) => format!("host {host:?} on {ip}"),
        (Some(host), None) => format!("host {host:?}"),
        (None, Some(ip)) => format!("address {ip}"),
        (None, None) => "the default host".to_owned(),
    }
}

/// The `tls` directives that give each host of a listener its TLS, those of
/// host blocks first. Without any, the listener does not serve TLS.
///
/// Both the TLS settings and the client authentication policies of a listener
/// are made from this list, so they cannot differ.
fn applied_tls<'a>(
    registry: Option<&ferric_core::registry::Registry>,
    hosts: &'a [HostBlock],
    global_config: &'a ServerConfigurationBlock,
    listener: Listener,
    explicit_hosts: &[ServerConfigurationHostFilters],
    policy_reader: &mut PolicyReader,
) -> Result<Vec<AppliedTls<'a>>, ConfigurationValidationError> {
    let mut applied = Vec::new();
    // The index of the directive in `applied`.
    let mut applied_by_host = HostMap::new();
    // The hosts that a `tls` directive of a block with this port covers.
    let mut explicit_tls = HostMap::new();
    for (filters, host_block) in hosts {
        let listener = listener.for_host(filters, explicit_hosts);
        if !listener.serves_tls() {
            continue;
        }
        for entry in enabled_tls_entries(host_block) {
            if listener.is_explicit() {
                insert_by_host(&mut explicit_tls, filters, ());
            }
            insert_by_host(&mut applied_by_host, filters, applied.len());
            applied.push(AppliedTls {
                filters,
                host_block,
                entry: Cow::Borrowed(entry),
                client_auth: client_auth_of(entry, Some(filters), policy_reader)?,
            });
        }
    }

    // Automatic TLS depends on the `tls` directives of every host.
    for (filters, host_block) in hosts {
        if !listener
            .for_host(filters, explicit_hosts)
            .allows_implicit_tls()
            || host_block.directives.contains_key("tls")
            || explicit_tls
                .lookup(filters.ip, filters.host.as_deref())
                .is_some()
            || !implicit_tls_applicable(&applied_by_host, filters)
        {
            continue;
        }
        let covered_by = applied_by_host
            .lookup(filters.ip, filters.host.as_deref())
            .and_then(|&index| applied.get(index));
        let asks_for_certificate =
            covered_by.is_some_and(|applied: &AppliedTls<'_>| applied.client_auth.is_enabled());
        for entry in implicit_tls_entries(registry, global_config, filters, asks_for_certificate) {
            let client_auth = client_auth_of(&entry, None, policy_reader)?;
            insert_by_host(&mut applied_by_host, filters, applied.len());
            applied.push(AppliedTls {
                filters,
                host_block,
                entry,
                client_auth,
            });
        }
    }
    Ok(applied)
}

/// The `tls` directives for a host without one: those of the global block when
/// it has any, else one for the automatically selected provider, if one
/// applies.
///
/// A block that covers the host and has `client_auth` also counts as the
/// host's TLS. An automatic certificate would open the host to clients without
/// a certificate, although nothing in the configuration says so.
fn implicit_tls_entries<'a>(
    registry: Option<&ferric_core::registry::Registry>,
    global_config: &'a ServerConfigurationBlock,
    filters: &ServerConfigurationHostFilters,
    covered_with_client_auth: bool,
) -> Vec<Cow<'a, ServerConfigurationDirectiveEntry>> {
    if global_config.directives.contains_key("tls") {
        return enabled_tls_entries(global_config)
            .map(Cow::Borrowed)
            .collect();
    }
    if covered_with_client_auth {
        return Vec::new();
    }
    let provider = match crate::tls_auto::select_auto_tls_provider(
        registry,
        filters.host.as_deref(),
        filters.ip,
    ) {
        crate::tls_auto::TlsAutoSelection::Local => "local",
        crate::tls_auto::TlsAutoSelection::Acme => "acme",
        crate::tls_auto::TlsAutoSelection::None => return Vec::new(),
    };
    vec![Cow::Owned(crate::tls_auto::create_synthetic_tls_directive(
        provider,
    ))]
}

/// The client authentication policies of the handshakes on the default HTTPS
/// port. When that port is disabled, `host_blocks` are the hosts that would
/// use it.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn https_policies(
    registry: Option<&ferric_core::registry::Registry>,
    host_blocks: &[HostBlock],
    global_config: &ServerConfigurationBlock,
    port: u16,
    explicit_hosts: &[ServerConfigurationHostFilters],
) -> Result<HttpsPolicies, ConfigurationValidationError> {
    let hosts = merge_host_blocks(host_blocks);
    let listener = Listener::Tcp(TcpPort::Default {
        port,
        https_port: Some(port),
    });
    let mut policies = HttpsPolicies::default();
    for applied in applied_tls(
        registry,
        &hosts,
        global_config,
        listener,
        explicit_hosts,
        &mut PolicyReader::default(),
    )? {
        policies.insert(applied.filters, applied.client_auth);
    }
    Ok(policies)
}

/// Notes in `policies` which hosts the HTTPS `listener` has TLS for.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn add_hosts_with_tls(
    policies: &mut HttpsPolicies,
    registry: Option<&ferric_core::registry::Registry>,
    host_blocks: &[HostBlock],
    global_config: &ServerConfigurationBlock,
    port: TcpPort,
    explicit_hosts: &[ServerConfigurationHostFilters],
) -> Result<(), ConfigurationValidationError> {
    for applied in applied_tls(
        registry,
        &merge_host_blocks(host_blocks),
        global_config,
        Listener::Tcp(port),
        explicit_hosts,
        &mut PolicyReader::default(),
    )? {
        policies.insert_served(applied.filters);
    }
    Ok(())
}

/// The client authentication policy of every host of a listener.
fn host_policies(
    hosts: &[HostBlock],
    applied: &[AppliedTls<'_>],
    listener: Listener,
    explicit_hosts: &[ServerConfigurationHostFilters],
    https_policies: &Arc<HttpsPolicies>,
    policy_reader: &mut PolicyReader,
) -> Result<HostPolicies, ConfigurationValidationError> {
    let listener_serves_tls = !applied.is_empty();
    let mut policies = HostPolicies::new(Arc::clone(https_policies));
    for (filters, host_block) in hosts {
        let applied = applied
            .iter()
            .rev()
            .find(|applied| applied.filters == filters);
        let stated = host_block
            .directives
            .get("tls")
            .and_then(|entries| entries.last());
        let source = match (applied, stated) {
            (Some(applied), _) => PolicySource::Stated(Arc::clone(&applied.client_auth)),
            // Handshakes for the host are those of a less specific block.
            (None, Some(stated)) if listener_serves_tls && is_tls_disabled(stated) => {
                PolicySource::LessSpecificBlock
            }
            (None, Some(stated)) => {
                PolicySource::Stated(client_auth_of(stated, Some(filters), policy_reader)?)
            }
            (None, None) => match listener.for_host(filters, explicit_hosts) {
                Listener::Tcp(TcpPort::Explicit { .. }) => PolicySource::LessSpecificBlock,
                Listener::Tcp(TcpPort::Default { .. }) => PolicySource::HttpsPort,
                #[cfg(unix)]
                Listener::Unix => PolicySource::HttpsPortAndLessSpecificBlock,
            },
        };
        policies.insert(filters, source);
    }
    Ok(policies)
}

/// The HTTPS port that plain HTTP requests are redirected to, if there is one.
#[derive(Clone, Copy)]
enum RedirectPort {
    Always(Option<u16>),
    /// The host has `tls false`. The port only counts for names and addresses
    /// that another block serves over TLS there. Without the redirect, content
    /// that is protected there could be read over plain HTTP.
    IfServedOverTls(Option<u16>),
}

impl RedirectPort {
    /// The port for a host block without the directives of other hosts.
    fn new(
        listener: Listener,
        host_block: &ServerConfigurationBlock,
        global_config: &ServerConfigurationBlock,
    ) -> Self {
        let is_off = turns_tls_off(host_block).or_else(|| turns_tls_off(global_config));
        if is_off == Some(true) {
            Self::IfServedOverTls(listener.https_port())
        } else {
            Self::Always(listener.https_port())
        }
    }
}

/// Where each host of a listener redirects plain HTTP requests to.
#[expect(
    unreachable_pub,
    reason = "a field of the configuration that the `fuzz` facade makes public has this type"
)]
pub struct HttpsRedirects {
    ports: HostMap<RedirectPort>,
    https_policies: Arc<HttpsPolicies>,
}

impl HttpsRedirects {
    /// Hosts without a block get the port of the listener.
    fn new(listener: Listener, https_policies: &Arc<HttpsPolicies>) -> Self {
        let mut ports = HostMap::new();
        ports.insert(None, None, RedirectPort::Always(listener.https_port()));
        Self {
            ports,
            https_policies: Arc::clone(https_policies),
        }
    }

    /// The HTTPS port for a request to `hostname` on a connection to `ip`.
    fn port_for(&self, ip: Option<IpAddr>, hostname: Option<&str>) -> Option<u16> {
        match *self.ports.lookup(ip, hostname)? {
            RedirectPort::Always(port) => port,
            RedirectPort::IfServedOverTls(port) => {
                port.filter(|_| self.https_policies.has_tls(ip, hostname))
            }
        }
    }
}

/// Whether the `tls` directives of a block turn TLS off. `None` without any.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn turns_tls_off(block: &ServerConfigurationBlock) -> Option<bool> {
    let entries = block.directives.get("tls")?;
    Some(entries.iter().all(is_tls_disabled))
}

/// Whether a `tls` directive turns TLS off (`tls false`).
fn is_tls_disabled(entry: &ServerConfigurationDirectiveEntry) -> bool {
    entry
        .args
        .first()
        .and_then(ServerConfigurationValue::as_boolean)
        .is_some_and(|v| !v)
}

/// The `tls` directives of a block that turn TLS on.
fn enabled_tls_entries(
    config: &ServerConfigurationBlock,
) -> impl DoubleEndedIterator<Item = &ServerConfigurationDirectiveEntry> {
    config
        .directives
        .get("tls")
        .into_iter()
        .flatten()
        .filter(|entry| !is_tls_disabled(entry))
}

/// Inserts `value` for the host filters: by IP and hostname, hostname, IP,
/// or as the root value when the host block has neither.
fn insert_by_host<T>(
    host_map: &mut HostMap<T>,
    filters: &ServerConfigurationHostFilters,
    value: T,
) {
    host_map.insert(filters.ip, filters.host.as_deref(), value);
}

/// The connection options of a host block layered over the global block.
fn host_connection_options(
    global_config: &ServerConfigurationBlock,
    host_block: &ServerConfigurationBlock,
) -> anyhow::Result<common::HttpConnectionOptions> {
    resolve_http_connection_options(global_config, host_block).map_err(|e| {
        anyhow::anyhow!(
            "Can't determine HTTP connection options ({}): {e}",
            format_location(None, host_block.span.as_ref())
        )
    })
}

/// The children of a `tls` directive. The shorthand form
/// `tls /path/cert.pem /path/key.pem` becomes the `manual` provider with
/// `cert` and `key`.
fn tls_children_with_shorthand(
    tls1: &ServerConfigurationDirectiveEntry,
) -> ServerConfigurationBlock {
    let mut children = tls1.children.clone().unwrap_or_default();
    let (Some(cert), Some(key)) = (
        tls1.args
            .first()
            .and_then(|v| v.as_string_with_interpolations(&HashMap::new())),
        tls1.args
            .get(1)
            .and_then(|v| v.as_string_with_interpolations(&HashMap::new())),
    ) else {
        return children;
    };
    let mut directives = (*children.directives).clone();
    for (name, value) in [
        ("provider", "manual".to_string()),
        ("cert", cert),
        ("key", key),
    ] {
        directives.insert(
            name.to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![ServerConfigurationValue::String(value, None)],
                ..Default::default()
            }],
        );
    }
    children.directives = Arc::new(directives);
    children
}

/// Builds the provider entry of an observability block, or `None` when the
/// block names no provider or the provider is not registered.
fn global_observability_entry(
    registry: &ferric_core::registry::Registry,
    global_config: &ServerConfigurationBlock,
    observability_block: ServerConfigurationBlock,
) -> Option<ObservabilityProviderEntry> {
    // Error will be handled by host-level extraction if provider is missing there
    let observability_provider_name = observability_block
        .get_value("provider")
        .and_then(|v| v.as_str())?
        .to_string();
    let provider = registry
        .get_provider_registry::<ObservabilityContext>()?
        .get(&observability_provider_name)?;
    let cp_config =
        ferric_observability::control_plane::ControlPlaneConfig::from_block(global_config);
    let cp_metadata = cp_config.as_ref().map(|c| c.metadata.clone());
    let cp_span_links = cp_config.as_ref().map(|c| c.span_links.clone());
    Some((
        provider,
        Arc::new(observability_block),
        cp_metadata,
        cp_span_links,
    ))
}

/// The observability providers of the global configuration.
fn global_observability_entries(
    registry: &ferric_core::registry::Registry,
    global_config: &ServerConfigurationBlock,
) -> Vec<ObservabilityProviderEntry> {
    ObservabilityConfigExtractor::new(global_config)
        .extract_observability_blocks()
        .into_iter()
        .filter_map(|observability_block| {
            global_observability_entry(registry, global_config, observability_block)
        })
        .collect()
}

/// Registers the observability providers of a host block (explicit blocks
/// and aliases) for its host filters.
fn register_host_observability(
    registry: &ferric_core::registry::Registry,
    (filters, host_block): (&ServerConfigurationHostFilters, &ServerConfigurationBlock),
    global_config: &ServerConfigurationBlock,
    observability_resolver: &mut HostMap<Vec<ObservabilityProviderEntry>>,
) -> Result<(), Box<dyn std::error::Error>> {
    let observability_extractor = ObservabilityConfigExtractor::new(host_block);
    let mut entries: Vec<ObservabilityProviderEntry> = Vec::new();
    for observability_block in observability_extractor.extract_observability_blocks() {
        let observability_provider_name = observability_block
            .get_value("provider")
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "Observability provider not specified ({})",
                    format_location(None, observability_block.span.as_ref())
                )
            })?
            .as_str()
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "Observability provider must be a string ({})",
                    format_location(None, observability_block.span.as_ref())
                )
            })?;

        let Some(observability_registry) = registry.get_provider_registry::<ObservabilityContext>()
        else {
            continue;
        };
        let observability_provider = observability_registry
            .get(observability_provider_name)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "Observability provider '{observability_provider_name}' not found ({})",
                    format_location(None, observability_block.span.as_ref())
                )
            })?;

        let observability_block_arc = Arc::new(observability_block);

        // Extract control_plane metadata and span links from the host block,
        // falling back to the global block when the host defines none.
        // This mirrors `ControlPlaneConfig::from_layered` whole-block
        // precedence used for post-resolution events.
        let cp_config =
            ferric_observability::control_plane::ControlPlaneConfig::from_block(host_block)
                .or_else(|| {
                    ferric_observability::control_plane::ControlPlaneConfig::from_block(
                        global_config,
                    )
                });
        let cp_metadata = cp_config.as_ref().map(|c| c.metadata.clone());
        let cp_span_links = cp_config.as_ref().map(|c| c.span_links.clone());

        let entry: ObservabilityProviderEntry = (
            observability_provider,
            observability_block_arc.clone(),
            cp_metadata,
            cp_span_links,
        );
        let mut context = ObservabilityContext {
            sink: None,
            control_plane_metadata: entry.2.clone(),
            log_config: observability_block_arc,
        };
        // Runs the provider once at load time so it starts its shared event
        // channel; the sink it builds here is not used. An error is ignored
        // because connections build their own sinks from the entry.
        let _warm_up_result = entry.0.execute(&mut context);
        entries.push(entry);
    }
    if !entries.is_empty() {
        insert_by_host(observability_resolver, filters, entries);
    }
    Ok(())
}

/// Builds the request, file and error pipelines from the stages that any of
/// the port's blocks uses.
///
/// # Errors
///
/// Returns an error when no HTTP stage registry is registered.
fn build_pipelines(
    registry: &ferric_core::registry::Registry,
    global_config: &ServerConfigurationBlock,
    hosts: &[HostBlock],
) -> anyhow::Result<(
    ferric_core::pipeline::Pipeline<HttpContext>,
    ferric_core::pipeline::Pipeline<HttpFileContext>,
    ferric_core::pipeline::Pipeline<HttpErrorContext>,
)> {
    // Build a merged config from global + all host blocks so that
    // `is_applicable` includes a stage if any host uses its directive.
    let port_config_merged = ServerConfigurationBlock::merge_from(
        std::iter::once(global_config).chain(get_host_config_iter(hosts)),
    );
    let merged_config = Some(&port_config_merged);
    let pipeline = registry
        .get_stage_registry::<HttpContext>()
        .ok_or_else(|| anyhow::anyhow!("HTTP stage registry not found"))?
        .build_with_config(merged_config);
    let file_pipeline = registry
        .get_stage_registry::<HttpFileContext>()
        .map_or_default(|registry| registry.build_with_config(merged_config));
    let error_pipeline = registry
        .get_stage_registry::<HttpErrorContext>()
        .map_or_default(|registry| registry.build_with_config(merged_config));
    Ok((pipeline, file_pipeline, error_pipeline))
}

/// The stages that may answer for a host with `client_auth` before the TLS
/// handshake: the redirect to HTTPS and the ACME challenge, which the
/// certificate of the host can depend on.
const BEFORE_TLS_STAGES: [&str; 3] = ["acme_http01", "client_ip_from_header", "https_redirect"];

/// The `trace_sampling` setting of the global `http` block.
fn trace_sampling_config(global_config: &ServerConfigurationBlock) -> TraceSamplingConfig {
    global_config
        .directives
        .get("http")
        .and_then(|entries| entries.last())
        .and_then(|e| e.children.as_ref())
        .and_then(|c| c.directives.get("trace_sampling"))
        .and_then(|entries| entries.last())
        .map_or_else(
            TraceSamplingConfig::default,
            ferric_observability::sampler::parse_trace_sampling_config,
        )
}

/// TCP/QUIC HTTP listener — one instance per TCP port.
/// See module-level docs for why this is separate from `UnixHttpModule`.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct BasicHttpModule {
    config: ConfigArcSwap,
    /// The sockets for `start`, if the port was free.
    bound: Mutex<Option<BoundPort>>,
    listeners: Mutex<Vec<tcp::TcpListenerHandle>>,
    /// HTTP/3 on each address, also on one that a reload has removed, while it
    /// still has connections.
    http3: Mutex<HashMap<SocketAddr, Arc<Http3Port>>>,
}

/// Sockets of one port, which do not serve connections yet.
struct BoundPort {
    tcp: Vec<tcp::BoundTcpListener>,
    quic: Vec<BoundQuicListener>,
    held_port: Arc<HeldPort>,
}

impl BoundPort {
    /// Binds the sockets of `missing`, all or none.
    fn bind(missing: &MissingListeners, port: u16) -> io::Result<Self> {
        let tcp = missing.tcp.iter().copied().map(tcp::BoundTcpListener::bind);
        let tcp = tcp.collect::<io::Result<_>>()?;
        let quic = missing.http3.iter().copied().map(BoundQuicListener::bind);
        let quic = quic
            .collect::<io::Result<_>>()
            .map_err(|e| io::Error::new(e.kind(), format!("cannot serve HTTP/3: {e}")))?;
        Ok(Self {
            tcp,
            quic,
            held_port: Arc::new(HeldPort::new(port)),
        })
    }
}

/// The listeners that a configuration needs and that do not run.
struct MissingListeners {
    tcp: Vec<tcp::TcpListenerOptions>,
    http3: Vec<SocketAddr>,
}

impl MissingListeners {
    const fn is_empty(&self) -> bool {
        self.tcp.is_empty() && self.http3.is_empty()
    }
}

/// Whether a socket on one of `others` can keep one on `address` from being
/// bound. All have the same port.
fn overlaps_any(address: SocketAddr, others: &[SocketAddr]) -> bool {
    others.iter().any(|other| {
        address == *other || address.ip().is_unspecified() || other.ip().is_unspecified()
    })
}

impl BasicHttpModule {
    /// Builds the configuration of a listener. When a host has several blocks,
    /// the later one takes precedence. `listener` tells how its port
    /// was chosen, except for the hosts in `explicit_hosts`, which name it.
    fn build_server_config(
        registry: &Arc<ferric_core::registry::Registry>,
        host_blocks: &[HostBlock],
        global_config: &Arc<ferric_core::config::ServerConfigurationBlock>,
        listener: Listener,
        explicit_hosts: &[ServerConfigurationHostFilters],
        https_policies: &Arc<HttpsPolicies>,
    ) -> Result<HttpServerConfig, Box<dyn std::error::Error>> {
        let hosts = &merge_host_blocks(host_blocks);
        let mut http_connection_options_resolver = HostMap::new();
        let mut observability_resolver = HostMap::new();
        let mut trace_settings_resolver: HostMap<Arc<HttpTraceSettings>> = HostMap::new();
        let mut https_redirects = HttpsRedirects::new(listener, https_policies);

        // Global trace settings act as the fallback for every host. Each host
        // below re-resolves the settings with its own block layered on top, so
        // this root entry only serves requests that match no host block at all.
        trace_settings_resolver.insert(
            None,
            None,
            Arc::new(resolve_trace_settings(Some(global_config.as_ref()), None)),
        );

        // The PROXY protocol header arrives before the request, so it cannot be
        // enabled per named host. Read it from the global `http` block and let
        // the host block without a hostname override it below.
        let mut proxy_protocol_enabled =
            http_config(global_config).is_some_and(|config| config.get_flag("protocol_proxy"));

        let global_observability_entries = global_observability_entries(registry, global_config);
        if !global_observability_entries.is_empty() {
            observability_resolver.insert(None, None, global_observability_entries);
        }

        for (filters, host_block) in hosts {
            let listener = listener.for_host(filters, explicit_hosts);
            insert_by_host(
                &mut https_redirects.ports,
                filters,
                RedirectPort::new(listener, host_block, global_config),
            );

            let http_connection_options = host_connection_options(global_config, host_block)?;
            if filters.host.is_none() && filters.ip.is_none() {
                proxy_protocol_enabled = http_connection_options.proxy_protocol_enabled;
            }
            insert_by_host(
                &mut http_connection_options_resolver,
                filters,
                http_connection_options,
            );

            // Trace settings are resolved per host because the request span is
            // created before location resolution. Layer the host block over the
            // global block exactly like `resolve_http_connection_options` does.
            let trace_settings = Arc::new(resolve_trace_settings(
                Some(global_config.as_ref()),
                Some(host_block),
            ));
            insert_by_host(&mut trace_settings_resolver, filters, trace_settings);

            register_host_observability(
                registry,
                (filters, host_block),
                global_config,
                &mut observability_resolver,
            )?;
        }

        let mut policy_reader = PolicyReader::default();
        let applied = applied_tls(
            Some(registry),
            hosts,
            global_config,
            listener,
            explicit_hosts,
            &mut policy_reader,
        )?;
        let tls_resolvers =
            Self::tls_resolvers(registry, global_config, &applied, listener.tls_port())?;

        let (pipeline, file_pipeline, error_pipeline) =
            build_pipelines(registry, global_config, hosts)?;
        let before_tls_pipeline = registry
            .get_stage_registry::<HttpContext>()
            .ok_or_else(|| anyhow::anyhow!("HTTP stage registry not found"))?
            .build_matching(|stage| BEFORE_TLS_STAGES.contains(&stage.name()));

        Ok(HttpServerConfig {
            pipeline: Arc::new(pipeline),
            file_pipeline: Arc::new(file_pipeline),
            error_pipeline: Arc::new(error_pipeline),
            global_config: Arc::clone(global_config),
            config_resolver: Arc::new(ThreeStageResolver::from_prepared_with_global(
                prepare_host_config(host_blocks.to_vec())?,
                Arc::clone(global_config),
                host_policies(
                    hosts,
                    &applied,
                    listener,
                    explicit_hosts,
                    https_policies,
                    &mut policy_reader,
                )?,
            )),
            tls_resolver: (!applied.is_empty()).then(|| Arc::new(tls_resolvers.tcp)),
            before_tls_pipeline: Arc::new(before_tls_pipeline),
            quic_tls_resolver: tls_resolvers
                .quic
                .map(|quic_resolver| QuicTlsResolver::new(quic_resolver).map(Arc::new))
                .transpose()?,
            http_connection_options_resolver: Arc::new(http_connection_options_resolver),
            observability_resolver: Arc::new(observability_resolver),
            trace_settings_resolver: Arc::new(trace_settings_resolver),
            trace_sampling: trace_sampling_config(global_config),
            proxy_protocol_enabled,
            connection_setup_timeout: common::connection_setup_timeout(
                applied
                    .iter()
                    .any(|applied| applied.client_auth.is_enabled()),
            ),
            reload: Arc::default(),
            https_redirects: Arc::new(https_redirects),
            port: listener.port(),
        })
    }

    /// Runs the TLS provider of each directive in `applied`.
    fn tls_resolvers(
        registry: &Arc<ferric_core::registry::Registry>,
        global_config: &ServerConfigurationBlock,
        applied: &[AppliedTls<'_>],
        port: u16,
    ) -> Result<TlsResolvers, Box<dyn std::error::Error>> {
        let mut tls_resolvers = TlsResolvers::new();
        for applied in applied {
            Self::apply_tls(registry, global_config, applied, port, &mut tls_resolvers)?;
        }
        Ok(tls_resolvers)
    }

    fn apply_tls(
        registry: &Arc<ferric_core::registry::Registry>,
        global_config: &ServerConfigurationBlock,
        applied: &AppliedTls<'_>,
        port: u16,
        tls_resolvers: &mut TlsResolvers,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let AppliedTls {
            filters,
            host_block,
            entry: tls1,
            client_auth,
        } = applied;
        let http_connection_options = host_connection_options(global_config, host_block)?;
        let children = tls_children_with_shorthand(tls1);

        let tls_provider_name = children
            .get_value("provider")
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "TLS provider not specified ({})",
                    format_location(None, tls1.span.as_ref())
                )
            })?
            .as_str()
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "TLS provider must be a string ({})",
                    format_location(None, tls1.span.as_ref())
                )
            })?
            .to_owned();

        let Some(tls_registry) = registry.get_provider_registry::<TlsContext>() else {
            return Ok(());
        };
        let tls_provider = tls_registry.get(&tls_provider_name).ok_or_else(|| {
            anyhow::anyhow!(
                "TLS provider '{tls_provider_name}' not found ({})",
                format_location(None, tls1.span.as_ref())
            )
        })?;

        let mut tls_resolver_ctx = TlsContext {
            config: children,
            alpn: {
                let alpn_protocols = http_connection_options.alpn_protocols();
                (!alpn_protocols.is_empty()).then_some(alpn_protocols)
            },
            domain: (*filters).clone(),
            port,
            resolver: None,
            registry: Arc::clone(registry),
        };
        tls_provider.execute(&mut tls_resolver_ctx)?;
        let tls_resolver_sub = tls_resolver_ctx.resolver.ok_or_else(|| {
            anyhow::anyhow!(
                "TLS resolver '{tls_provider_name}' not found ({})",
                format_location(None, tls1.span.as_ref())
            )
        })?;
        if http_connection_options.protocols.http3() {
            insert_by_host(
                tls_resolvers.quic.get_or_insert_default(),
                filters,
                tls_resolver_sub.get_tls_config().cert_resolver.clone(),
            );
        }
        insert_by_host(
            &mut tls_resolvers.tcp,
            filters,
            Arc::new(HostTlsSettings {
                resolver: tls_resolver_sub,
                client_auth: Arc::clone(client_auth),
            }),
        );

        Ok(())
    }

    /// Builds the HTTP module of one TCP port from its host blocks.
    ///
    /// # Errors
    ///
    /// Returns an error when the configuration cannot be built: invalid
    /// `http` connection options, a missing or failing TLS or observability
    /// provider, no HTTP stage registry, or host blocks that cannot be
    /// prepared for routing.
    pub(crate) fn new(
        registry: &Arc<ferric_core::registry::Registry>,
        hosts: &[HostBlock],
        global_config: &Arc<ferric_core::config::ServerConfigurationBlock>,
        port: TcpPort,
        explicit_hosts: &[ServerConfigurationHostFilters],
        https_policies: &Arc<HttpsPolicies>,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let config = Self::build_server_config(
            registry,
            hosts,
            global_config,
            Listener::Tcp(port),
            explicit_hosts,
            https_policies,
        )?;
        Ok(Self {
            config: Arc::new(ArcSwap::new(Arc::new(config))),
            bound: Mutex::new(None),
            listeners: Mutex::new(Vec::new()),
            http3: Mutex::default(),
        })
    }

    /// Binds the sockets for `start`, so that a port that cannot be used
    /// refuses the configuration. Leaves this to `start` if another listener of
    /// Ferric still has the port.
    ///
    /// # Errors
    ///
    /// Returns an error that names the port when a socket cannot be bound, or
    /// when the `tcp` directive is invalid.
    pub(crate) fn bind(&self) -> anyhow::Result<()> {
        let config = self.config.load();
        let (options, port) = listener_options(&config)?;
        let missing = self.missing(&options, &config);
        *self.bound.lock() = try_bind(port, || BoundPort::bind(&missing, port))
            .map_err(|e| start_error(port, &e))?;
        Ok(())
    }

    /// What `options` need for `config`, except for what runs.
    fn missing(
        &self,
        options: &[tcp::TcpListenerOptions],
        config: &HttpServerConfig,
    ) -> MissingListeners {
        let listeners = self.listeners.lock();
        let is_running = |options: &tcp::TcpListenerOptions| {
            listeners
                .iter()
                .any(|listener| listener.options() == options)
        };
        let tcp = options.iter().filter(|options| !is_running(options));
        let tcp = tcp.copied().collect();
        drop(listeners);
        let http3 = if config.quic_tls_resolver.is_some() {
            let ports = self.http3.lock();
            let is_stopped =
                |address: &SocketAddr| ports.get(address).is_none_or(|port| port.is_stopped());
            let addresses = options.iter().map(|options| options.address);
            addresses.filter(is_stopped).collect()
        } else {
            Vec::new()
        };
        MissingListeners { tcp, http3 }
    }

    /// Whether `start` succeeded for the TCP port.
    pub(crate) fn is_started(&self) -> bool {
        !self.listeners.lock().is_empty()
    }

    /// Rebuilds the configuration from host blocks. The running configuration
    /// stays until [`PendingReload::apply`].
    ///
    /// # Errors
    ///
    /// Returns an error when the configuration cannot be built: invalid
    /// `http` connection options, a missing or failing TLS or observability
    /// provider, no HTTP stage registry, or host blocks that cannot be
    /// prepared for routing.
    pub(crate) fn reload(
        self: &Arc<Self>,
        registry: &Arc<ferric_core::registry::Registry>,
        hosts: &[HostBlock],
        global_config: &Arc<ferric_core::config::ServerConfigurationBlock>,
        port: TcpPort,
        explicit_hosts: &[ServerConfigurationHostFilters],
        https_policies: &Arc<HttpsPolicies>,
    ) -> Result<PendingReload, Box<dyn std::error::Error>> {
        let new_config = Self::build_server_config(
            registry,
            hosts,
            global_config,
            Listener::Tcp(port),
            explicit_hosts,
            https_policies,
        )?;
        let (options, port) = listener_options(&new_config)?;
        Ok(PendingReload {
            running: Arc::clone(&self.config),
            config: Arc::new(new_config),
            listeners: Some(ListenersReload {
                module: Arc::clone(self),
                options,
                port,
                bound: None,
            }),
        })
    }
}

/// The new configuration of a running module. A reload builds all of them
/// before it applies any, so that one that cannot be used changes none.
#[must_use]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct PendingReload {
    running: ConfigArcSwap,
    config: Arc<HttpServerConfig>,
    /// `None` for Unix sockets, which have their own sockets to bind.
    listeners: Option<ListenersReload>,
}

/// The listeners that a running port has with its new configuration.
struct ListenersReload {
    module: Arc<BasicHttpModule>,
    options: Vec<tcp::TcpListenerOptions>,
    port: u16,
    /// The new ones, unless one that ends still has an address.
    bound: Option<BoundPort>,
}

impl ListenersReload {
    /// Binds the sockets of the new listeners. Leaves this to `start` if a
    /// listener that ends is in the way.
    fn bind(&mut self, config: &HttpServerConfig) -> io::Result<()> {
        let missing = self.module.missing(&self.options, config);
        if missing.is_empty() {
            return Ok(());
        }
        self.bound = match BoundPort::bind(&missing, self.port) {
            Err(error)
                if error.kind() == io::ErrorKind::AddrInUse && self.has_obstacle(&missing) =>
            {
                None
            }
            bound => Some(bound?),
        };
        Ok(())
    }

    /// Whether a listener that ends has an address that a missing one needs.
    fn has_obstacle(&self, missing: &MissingListeners) -> bool {
        let tcp: Vec<_> = self
            .module
            .listeners
            .lock()
            .iter()
            .map(tcp::TcpListenerHandle::options)
            .filter(|options| !self.options.contains(options))
            .map(|options| options.address)
            .collect();
        let http3: Vec<_> = self
            .module
            .http3
            .lock()
            .iter()
            .filter(|(address, port)| !self.has_address(**address) && !port.is_stopped())
            .map(|(address, _)| *address)
            .collect();
        let mut missing_tcp = missing.tcp.iter().map(|options| options.address);
        let mut missing_http3 = missing.http3.iter().copied();
        missing_tcp.any(|address| overlaps_any(address, &tcp))
            || missing_http3.any(|address| overlaps_any(address, &http3))
    }

    fn has_address(&self, address: SocketAddr) -> bool {
        self.options
            .iter()
            .any(|options| options.address == address)
    }

    /// Ends the listeners that the new configuration does not have.
    fn apply(self, config: &HttpServerConfig) {
        let mut listeners = self.module.listeners.lock();
        listeners.retain(|listener| self.options.contains(listener.options()));
        drop(listeners);
        self.module.http3.lock().retain(|address, port| {
            let is_needed = self.has_address(*address);
            port.set_enabled(is_needed && config.quic_tls_resolver.is_some());
            is_needed || !port.is_stopped()
        });
        *self.module.bound.lock() = self.bound;
    }
}

impl PendingReload {
    /// Binds the sockets that the new configuration needs, so that an address
    /// that cannot be used refuses it.
    ///
    /// # Errors
    ///
    /// Returns an error that names the port when a socket cannot be bound.
    pub(crate) fn bind(&mut self) -> anyhow::Result<()> {
        if let Some(listeners) = &mut self.listeners {
            let bound = listeners.bind(&self.config);
            bound.map_err(|e| start_error(listeners.port, &e))?;
        }
        Ok(())
    }

    /// Replaces the running configuration and gracefully shuts down the
    /// connections that use it.
    pub(crate) fn apply(self) {
        if let Some(listeners) = self.listeners {
            listeners.apply(&self.config);
        }
        let replaced_config = self.running.swap(self.config);
        replaced_config.reload.send();
    }
}

/// The listeners and the number of the TCP port that `config` is for.
fn listener_options(
    config: &HttpServerConfig,
) -> anyhow::Result<(Vec<tcp::TcpListenerOptions>, u16)> {
    let port = config.port.filter(|port| *port != 0).unwrap_or(80);
    let options = resolve_tcp_listener_options(&config.global_config, port)?;
    Ok((options, port))
}

fn start_error(port: u16, error: &io::Error) -> anyhow::Error {
    anyhow::anyhow!("Failed to start HTTP server on port {port}: {error}")
}

impl Module for BasicHttpModule {
    fn name(&self) -> &'static str {
        "http-server"
    }

    fn accepts_clients(&self) -> bool {
        true
    }

    /// Starts the port, or for a port that runs only what a reload has changed.
    fn start(&self, runtime: &mut Runtime) -> Result<(), Box<dyn std::error::Error>> {
        let config = self.config.load_full();
        let (options, port) = listener_options(&config)?;
        for http3 in self.http3.lock().values() {
            runtime.spawn_secondary_task(Arc::clone(http3).stop_when_drained());
        }
        let bound = self.bound.lock().take();
        // An error of HTTP/3 does not keep the port from serving TCP.
        let mut http3_started =
            bound.map_or(Ok(()), |bound| self.start_bound(bound, port, runtime));

        // What was in the way of the rest has ended or ends now. HTTP/3 can take
        // longer, since its connections need the socket.
        let mut missing = self.missing(&options, &config);
        let missing_http3 = std::mem::take(&mut missing.http3);
        if !missing.is_empty() {
            let bound = bind_missing(missing, port, runtime)?;
            self.start_bound(bound, port, runtime)?;
        }
        if http3_started.is_ok() && !missing_http3.is_empty() {
            let missing = MissingListeners {
                tcp: Vec::new(),
                http3: missing_http3,
            };
            http3_started = bind_missing(missing, port, runtime)
                .and_then(|bound| self.start_bound(bound, port, runtime));
        }
        Ok(http3_started?)
    }
}

/// Binds the sockets of `missing` once the previous listeners have ended.
fn bind_missing(
    missing: MissingListeners,
    port: u16,
    runtime: &Runtime,
) -> anyhow::Result<BoundPort> {
    runtime
        .block_on(bind_when_released(port, move || {
            BoundPort::bind(&missing, port)
        }))
        .map_err(|e| start_error(port, &e))
}

impl BasicHttpModule {
    /// Starts the listeners of `bound`.
    ///
    /// # Errors
    ///
    /// Returns an error that names the port when HTTP/3 cannot be set up. The
    /// other listeners run then.
    fn start_bound(
        &self,
        bound: BoundPort,
        port: u16,
        runtime: &mut Runtime,
    ) -> anyhow::Result<()> {
        let mut http3_started = Ok(());
        // First, so that the first response over TCP can advertise HTTP/3.
        for quic in bound.quic {
            match quic::QuicListenerHandle::start(&quic, &bound.held_port, &self.config, runtime) {
                Ok(listener) => self.http3_port(quic.address()).serve(listener),
                Err(e) => {
                    http3_started = Err(anyhow::anyhow!(
                        "Failed to start HTTP/3 server on port {port}: {e}"
                    ));
                }
            }
        }
        for tcp in bound.tcp {
            let http3 = self.http3_port(tcp.address());
            let listener =
                tcp::TcpListenerHandle::start(tcp, &bound.held_port, &http3, &self.config, runtime);
            self.listeners.lock().push(listener);
        }
        http3_started
    }

    fn http3_port(&self, address: SocketAddr) -> Arc<Http3Port> {
        Arc::clone(self.http3.lock().entry(address).or_default())
    }
}

impl Drop for BasicHttpModule {
    fn drop(&mut self) {
        self.listeners.lock().clear();
        for http3 in self.http3.lock().values() {
            http3.stop();
        }
        self.config.load().reload.send();
    }
}

/// Global Unix domain socket HTTP listener — one instance for the whole server
/// (Unix only, merged hosts). See module-level docs for why this is separate
/// from `BasicHttpModule`.
#[cfg(unix)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct UnixHttpModule {
    config: ConfigArcSwap,
    /// The sockets for `start`: new ones, and ones with other options.
    bound: Mutex<Vec<unix::BoundUnixListener>>,
    listeners: Mutex<Vec<unix::UnixListenerHandle>>,
}

#[cfg(unix)]
impl UnixHttpModule {
    /// Checks the `unix` directives before anything is started.
    ///
    /// # Errors
    ///
    /// Returns an error that names the directive that cannot be applied.
    pub(crate) fn validate_listeners(
        global_config: &ServerConfigurationBlock,
    ) -> anyhow::Result<()> {
        unix::resolve_unix_listener_options(global_config).map(drop)
    }

    /// Builds the Unix socket module from the hosts of every `http` port.
    ///
    /// # Errors
    ///
    /// Returns an error when the configuration cannot be built: invalid
    /// `http` connection options, a missing or failing TLS or observability
    /// provider, no HTTP stage registry, or host blocks that cannot be
    /// prepared for routing.
    pub(crate) fn new(
        registry: &Arc<ferric_core::registry::Registry>,
        global_config: &Arc<ServerConfigurationBlock>,
        all_hosts: &[HostBlock],
        https_policies: &Arc<HttpsPolicies>,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let cfg = BasicHttpModule::build_server_config(
            registry,
            all_hosts,
            global_config,
            Listener::Unix,
            &[],
            https_policies,
        )?;
        Ok(Self {
            config: Arc::new(ArcSwap::new(Arc::new(cfg))),
            bound: Mutex::new(Vec::new()),
            listeners: Mutex::new(Vec::new()),
        })
    }

    /// Binds the sockets of the `unix` directives that no running listener
    /// serves, so that one that cannot be used refuses the configuration.
    ///
    /// # Errors
    ///
    /// Returns an error that names the socket that cannot be bound.
    pub(crate) fn bind(&self, global_config: &ServerConfigurationBlock) -> anyhow::Result<()> {
        // Left over if a later module refused the previous reload.
        self.bound.lock().clear();
        let listeners = self.listeners.lock();
        let mut bound = Vec::new();
        // The socket files of the directives before the current one.
        let mut files = std::collections::HashSet::new();
        let all_options = unix::resolve_unix_listener_options(global_config)?;
        let paths = all_options.iter().map(|options| options.path.clone());
        let paths: Vec<_> = paths.collect();
        for options in all_options {
            // The path of a running listener can now have another name, for
            // example through a symbolic link, so the file tells them apart.
            let file = unix::FileId::at(&options.path).ok();
            if file.is_some_and(|file| !files.insert(file)) {
                anyhow::bail!(
                    "another `unix` directive has the socket file of '{}'",
                    options.path.display()
                );
            }
            if listeners.iter().any(|listener| listener.serves(&options)) {
                continue;
            }
            let replaces_running = listeners.iter().any(|l| Some(l.file_id()) == file);
            let path = options.path.clone();
            let listener = unix::BoundUnixListener::bind(options, replaces_running, &paths)
                .map_err(|e| start_unix_error(&path, &e))?;
            files.insert(listener.file_id());
            bound.push(listener);
        }
        drop(listeners);
        *self.bound.lock() = bound;
        Ok(())
    }

    /// Rebuilds the configuration from the hosts of every `http` port. The
    /// running configuration stays until [`PendingReload::apply`].
    ///
    /// # Errors
    ///
    /// Returns an error when the configuration cannot be built: invalid
    /// `http` connection options, a missing or failing TLS or observability
    /// provider, no HTTP stage registry, or host blocks that cannot be
    /// prepared for routing.
    pub(crate) fn reload(
        &self,
        registry: &Arc<ferric_core::registry::Registry>,
        global_config: &Arc<ServerConfigurationBlock>,
        all_hosts: &[HostBlock],
        https_policies: &Arc<HttpsPolicies>,
    ) -> Result<PendingReload, Box<dyn std::error::Error>> {
        let new_cfg = BasicHttpModule::build_server_config(
            registry,
            all_hosts,
            global_config,
            Listener::Unix,
            &[],
            https_policies,
        )?;
        Ok(PendingReload {
            running: Arc::clone(&self.config),
            config: Arc::new(new_cfg),
            listeners: None,
        })
    }
}

#[cfg(unix)]
impl Drop for UnixHttpModule {
    fn drop(&mut self) {
        self.listeners.lock().clear();
        self.config.load().reload.send();
    }
}

#[cfg(unix)]
fn start_unix_error(path: &std::path::Path, error: &io::Error) -> anyhow::Error {
    anyhow::anyhow!(
        "Failed to start HTTP server on unix:{}: {error}",
        path.display()
    )
}

#[cfg(unix)]
impl Module for UnixHttpModule {
    fn name(&self) -> &'static str {
        "http-server-unix"
    }

    fn accepts_clients(&self) -> bool {
        true
    }

    fn start(&self, runtime: &mut Runtime) -> Result<(), Box<dyn std::error::Error>> {
        let config = self.config.load_full();
        let options = unix::resolve_unix_listener_options(&config.global_config)?;
        let bound = std::mem::take(&mut *self.bound.lock());
        let mut listeners = self.listeners.lock();
        let started = bound.into_iter().try_for_each(|bound| {
            let path = bound.path().to_path_buf();
            let listener = unix::UnixListenerHandle::start(bound, &self.config, runtime)
                .map_err(|e| start_unix_error(&path, &e))?;
            listeners.retain(|previous| previous.path() != path);
            listeners.push(listener);
            anyhow::Ok(())
        });
        // Only now, because a new listener can have replaced the file of one of
        // these under another name. Before that, the file would be removed.
        listeners.retain(|listener| options.iter().any(|o| o.path == listener.path()));
        drop(listeners);
        Ok(started?)
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv6Addr;

    use super::*;
    use ferric_core::config::ServerConfigurationValue;
    use rustc_hash::FxHashMap;

    fn entry(
        args: Vec<ServerConfigurationValue>,
        children: Option<ServerConfigurationBlock>,
    ) -> Vec<ServerConfigurationDirectiveEntry> {
        vec![ServerConfigurationDirectiveEntry {
            args,
            children,
            span: None,
        }]
    }

    fn block(
        directives: Vec<(&str, Vec<ServerConfigurationDirectiveEntry>)>,
    ) -> ServerConfigurationBlock {
        ServerConfigurationBlock {
            directives: Arc::new(
                directives
                    .into_iter()
                    .map(|(name, entries)| (name.to_string(), entries))
                    .collect::<FxHashMap<String, Vec<ServerConfigurationDirectiveEntry>>>(),
            ),
            matchers: FxHashMap::default(),
            span: None,
        }
    }

    fn http_block(
        directives: Vec<(&str, Vec<ServerConfigurationDirectiveEntry>)>,
    ) -> ServerConfigurationBlock {
        block(vec![("http", entry(Vec::new(), Some(block(directives))))])
    }

    fn str_value(value: &str) -> ServerConfigurationValue {
        ServerConfigurationValue::String(value.to_string(), None)
    }

    fn num(value: i64) -> ServerConfigurationValue {
        ServerConfigurationValue::Number(value, None)
    }

    // Requirement: Ferric listens on the addresses of every `listen`, whether they are in one
    // directive or in several.
    #[test]
    fn repeated_listen_directives_add_up() {
        let addresses = |listens: &[&[&str]]| {
            let entries = listens
                .iter()
                .flat_map(|listen| {
                    entry(
                        listen.iter().map(|address| str_value(address)).collect(),
                        None,
                    )
                })
                .collect();
            let tcp = block(vec![("listen", entries)]);
            let global = block(vec![("tcp", entry(Vec::new(), Some(tcp)))]);
            let options = resolve_tcp_listener_options(&global, 8080).unwrap();
            options
                .iter()
                .map(|options| options.address.to_string())
                .collect::<Vec<_>>()
        };
        let both = ["127.0.0.1:8080", "127.0.0.2:8080"];
        assert_eq!(addresses(&[&["127.0.0.1", "127.0.0.2"]]), both);
        assert_eq!(addresses(&[&["127.0.0.1"], &["127.0.0.2"]]), both);
        assert_eq!(
            addresses(&[&["127.0.0.1"], &["127.0.0.2", "127.0.0.1:8080"]]),
            both
        );
        let defaults = default_address::default_addresses().iter();
        let defaults: Vec<_> = defaults
            .map(|address| SocketAddr::new(*address, 8080).to_string())
            .collect();
        assert_eq!(addresses(&[]), defaults);
    }

    #[test]
    fn host_http_block_inherits_unset_directives_from_global_block() {
        let global = http_block(vec![
            ("timeout", entry(vec![str_value("42s")], None)),
            ("h2_max_concurrent_streams", entry(vec![num(7)], None)),
        ]);
        let host = http_block(vec![("protocols", entry(vec![str_value("h1")], None))]);

        let options = resolve_http_connection_options(&global, &host).unwrap();

        assert_eq!(
            options.timeout,
            Some(std::time::Duration::from_secs(42)),
            "host block must inherit `timeout` from the global block"
        );
        assert_eq!(
            options.h2.max_concurrent_streams,
            Some(7),
            "host block must inherit `h2_max_concurrent_streams` from the global block"
        );
        assert!(
            options.protocols
                == common::HttpProtocols::from_enabled(&[common::ProtocolName::H1]).unwrap(),
            "host block must override `protocols`, got {:?}",
            options.protocols
        );
    }

    #[test]
    fn host_http_block_overrides_directives_it_sets() {
        let global = http_block(vec![("timeout", entry(vec![str_value("42s")], None))]);
        let host = http_block(vec![("timeout", entry(vec![str_value("5s")], None))]);

        let options = resolve_http_connection_options(&global, &host).unwrap();

        assert_eq!(options.timeout, Some(std::time::Duration::from_secs(5)));
    }

    #[test]
    fn host_without_http_block_uses_global_block() {
        let global = http_block(vec![("protocols", entry(vec![str_value("h2")], None))]);
        let host = block(vec![("root", entry(vec![str_value("/srv")], None))]);

        let options = resolve_http_connection_options(&global, &host).unwrap();

        assert!(
            options.protocols
                == common::HttpProtocols::from_enabled(&[common::ProtocolName::H2]).unwrap(),
            "expected the global `protocols` to apply, got {:?}",
            options.protocols
        );
    }

    #[test]
    fn h2_max_frame_size_outside_protocol_range_is_rejected() {
        for size in ["1", "16383", "16777216"] {
            let block = http_block(vec![(
                "h2_max_frame_size",
                entry(vec![num(size.parse().unwrap())], None),
            )]);
            let err = resolve_http_connection_options(&block, &block).unwrap_err();
            assert!(
                err.to_string().contains("between 16384 and 16777215"),
                "unexpected error for h2_max_frame_size {size}: {err}"
            );
        }
    }

    #[test]
    fn h2_max_frame_size_inside_protocol_range_is_accepted() {
        for size in ["16384", "65536", "16777215"] {
            let block = http_block(vec![(
                "h2_max_frame_size",
                entry(vec![num(size.parse().unwrap())], None),
            )]);
            let options = resolve_http_connection_options(&block, &block).unwrap();
            assert_eq!(options.h2.max_frame_size, Some(size.parse().unwrap()));
        }
    }

    #[test]
    fn h2_initial_window_size_above_protocol_maximum_is_rejected() {
        let block = http_block(vec![(
            "h2_initial_window_size",
            entry(vec![num(1_i64 << 31)], None),
        )]);
        let err = resolve_http_connection_options(&block, &block).unwrap_err();
        assert!(
            err.to_string().contains("between 0 and 2147483647"),
            "unexpected error: {err}"
        );
    }

    // Requirement: a setting that cannot be sent to clients is a configuration
    // error, also in the validator, and not a broken connection.
    #[test]
    fn h3_settings_outside_their_range_are_rejected() {
        for (directive, max) in [
            ("h3_qpack_max_table_capacity", (1_i64 << 30) - 1),
            ("h3_qpack_blocked_streams", (1 << 62) - 1),
            ("h3_max_field_section_size", (1 << 62) - 1),
        ] {
            for (value, accepted) in [(0, true), (max, true), (max + 1, false), (-1, false)] {
                let block = http_block(vec![(directive, entry(vec![num(value)], None))]);
                for error in [
                    resolve_http_connection_options(&block, &block).err(),
                    validate_http_settings(http_config(&block)).err(),
                ] {
                    assert_eq!(error.is_none(), accepted, "{directive} {value}: {error:?}");
                    assert!(error.is_none_or(|error| error.to_string().contains(directive)));
                }
            }
        }
    }

    #[test]
    fn connection_options_without_any_http_block_use_defaults() {
        let host = block(vec![("root", entry(vec![str_value("/srv")], None))]);

        let options = resolve_http_connection_options(&host, &host).unwrap();

        assert_eq!(options.timeout, Some(std::time::Duration::from_secs(300)));
        assert_eq!(
            options.protocols,
            common::HttpProtocols::from_enabled(&[
                common::ProtocolName::H1,
                common::ProtocolName::H2,
                common::ProtocolName::H3,
            ])
            .unwrap()
        );
    }

    fn protocols(names: &[&str]) -> anyhow::Result<common::HttpProtocols> {
        let http = block(vec![(
            "protocols",
            entry(names.iter().map(|name| str_value(name)).collect(), None),
        )]);
        resolve_http_protocols(Some(&http))
    }

    #[test]
    fn protocols_choose_one_cleartext_protocol() {
        use common::CleartextProtocol;

        for (names, cleartext, http1) in [
            (&["h1"][..], Some(CleartextProtocol::Http1), true),
            (&["h2c", "h2"], Some(CleartextProtocol::Http2), false),
            (&["h2", "h3"], None, false),
        ] {
            let protocols = protocols(names).unwrap();
            assert_eq!(protocols.cleartext(), cleartext, "{names:?}");
            assert_eq!(protocols.http1(), http1, "{names:?}");
        }
    }

    #[test]
    fn invalid_protocol_lists_are_rejected() {
        use common::{HttpProtocols, HttpProtocolsError, ProtocolName};

        assert_eq!(
            HttpProtocols::from_enabled(&[]),
            Err(HttpProtocolsError::NoneEnabled)
        );
        assert_eq!(
            HttpProtocols::from_enabled(&[ProtocolName::H1, ProtocolName::H2c]),
            Err(HttpProtocolsError::H1WithH2c)
        );
        for (names, message) in [
            (
                &[][..],
                "http.protocols must enable at least one supported protocol",
            ),
            (
                &["h1", "h2c"],
                "Plaintext HTTP/1.x and HTTP/2 over cleartext are mutually exclusive",
            ),
            (&["h1", "h2c", "h4"], "Unsupported HTTP protocol 'h4'"),
        ] {
            assert_eq!(protocols(names).unwrap_err().to_string(), message);
        }
    }

    #[test]
    fn tcp_listener_tls_depends_on_how_the_port_was_chosen() {
        // (port, serves `tls` directives, allows implicit TLS, HTTPS port)
        for (port, serves_tls, implicit, https_port) in [
            (TcpPort::Explicit { port: 8080 }, true, false, None),
            (
                TcpPort::Default {
                    port: 443,
                    https_port: Some(443),
                },
                true,
                true,
                None,
            ),
            (
                TcpPort::Default {
                    port: 80,
                    https_port: Some(443),
                },
                false,
                false,
                Some(443),
            ),
            (
                TcpPort::Default {
                    port: 80,
                    https_port: None,
                },
                false,
                false,
                None,
            ),
        ] {
            let listener = Listener::Tcp(port);
            assert_eq!(listener.serves_tls(), serves_tls);
            assert_eq!(listener.allows_implicit_tls(), implicit);
            assert_eq!(listener.https_port(), https_port);
        }
    }

    struct TestTlsResolver(Arc<rustls::ServerConfig>);

    impl ferric_tls::TlsResolver for TestTlsResolver {
        fn get_tls_config(&self) -> Arc<rustls::ServerConfig> {
            Arc::clone(&self.0)
        }
    }

    struct TestTlsProvider;

    impl ferric_core::providers::Provider<TlsContext> for TestTlsProvider {
        fn name(&self) -> &'static str {
            "test"
        }

        fn execute(&self, ctx: &mut TlsContext) -> Result<(), Box<dyn std::error::Error>> {
            let config = ferric_tls::builder::server_config_builder()?
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(common::NoCertResolver));
            ctx.resolver = Some(Arc::new(TestTlsResolver(Arc::new(config))));
            Ok(())
        }
    }

    // Requirement: a host that names the default HTTP port does not change
    // what the other hosts on that port do.
    #[test]
    fn a_host_that_names_a_port_changes_only_itself() {
        let registry = ferric_core::registry::RegistryBuilder::new()
            .with_provider::<TlsContext, _>(|| Arc::new(TestTlsProvider))
            .build();
        registry.register_stage::<HttpContext, _>(|| Arc::new(UnusedStage));
        let configuration = crate::config::testing::parse(
            r"
implicit.example {
    tls {
        provider test
    }
}

explicit.example:80 {
}
",
        );
        let config = BasicHttpModule::build_server_config(
            &registry,
            &crate::config::testing::http_hosts(&configuration),
            &configuration.global_config,
            Listener::Tcp(TcpPort::Default {
                port: 80,
                https_port: Some(443),
            }),
            &[ServerConfigurationHostFilters {
                ip: None,
                host: Some("explicit.example".to_string()),
            }],
            &Arc::default(),
        )
        .unwrap();

        for (hostname, https_port) in [
            ("implicit.example", Some(443)),
            ("explicit.example", None),
            ("unknown.example", Some(443)),
        ] {
            let found = config
                .https_redirects
                .port_for(Some(IpAddr::V6(Ipv6Addr::LOCALHOST)), Some(hostname));
            assert_eq!(found, https_port, "{hostname}");
        }
        assert!(config.tls_resolver.is_none());
    }

    // Requirement: a certificate that the operator set up for a port is served
    // for the hosts that share the port, instead of an automatic one.
    #[test]
    fn a_certificate_for_the_port_covers_hosts_without_a_port() {
        let registry = ferric_core::registry::RegistryBuilder::new()
            .with_provider::<TlsContext, _>(|| Arc::new(TestTlsProvider))
            .build();
        registry.register_stage::<HttpContext, _>(|| Arc::new(UnusedStage));
        for (explicit, covered) in [("*", true), ("*.example.test", true), ("other.test", false)] {
            // The global `tls` stands for automatic TLS.
            let configuration = crate::config::testing::parse(&format!(
                "{{\n tls {{\n provider test\n }}\n}}
                 {explicit}:443 {{\n tls {{\n provider test\n }}\n}}
                 app.example.test {{\n root /x\n}}"
            ));
            let host = (explicit != "*").then(|| explicit.to_string());
            let config = BasicHttpModule::build_server_config(
                &registry,
                &crate::config::testing::http_hosts(&configuration),
                &configuration.global_config,
                Listener::Tcp(TcpPort::Default {
                    port: 443,
                    https_port: Some(443),
                }),
                &[ServerConfigurationHostFilters { ip: None, host }],
                &Arc::default(),
            )
            .unwrap();
            let resolver = config.tls_resolver.as_ref().unwrap();
            let settings_of = |hostname: &str| resolver.lookup(None, Some(hostname));
            let app = settings_of("app.example.test").expect("the host has TLS");
            let explicit_name = explicit.replace('*', "unknown");
            let explicit = settings_of(&explicit_name).unwrap();
            assert_eq!(Arc::ptr_eq(app, explicit), covered, "{explicit_name}");
        }
    }

    // Requirement: a reload with the same configuration changes nothing. A
    // redirect to HTTPS would send a proxy in front of the socket in circles.
    #[cfg(unix)]
    #[test]
    fn a_unix_socket_has_no_https_port_before_and_after_a_reload() {
        let registry = ferric_core::registry::RegistryBuilder::new().build();
        registry.register_stage::<HttpContext, _>(|| Arc::new(UnusedStage));
        let configuration = crate::config::testing::parse("example.test {\n root /x\n}");
        let hosts = crate::config::testing::http_hosts(&configuration);
        let module = UnixHttpModule::new(
            &registry,
            &configuration.global_config,
            &hosts,
            &Arc::default(),
        )
        .unwrap();
        for reload in [false, true] {
            if reload {
                module
                    .reload(
                        &registry,
                        &configuration.global_config,
                        &hosts,
                        &Arc::default(),
                    )
                    .unwrap()
                    .apply();
            }
            let https_port = module
                .config
                .load()
                .https_redirects
                .port_for(None, Some("example.test"));
            assert_eq!(https_port, None, "after a reload: {reload}");
        }
    }

    // Requirement: a request may not use a host whose client authentication
    // the handshake of its connection did not do. The policies of two names
    // are equal exactly when one handshake is enough for both.
    #[test]
    fn client_auth_policy_is_that_of_the_host() {
        let registry = ferric_core::registry::RegistryBuilder::new()
            .with_provider::<TlsContext, _>(|| Arc::new(TestTlsProvider))
            .build();
        registry.register_stage::<HttpContext, _>(|| Arc::new(UnusedStage));
        let configuration = crate::config::testing::parse(
            r#"
*:443 {
    tls {
        provider test
    }
}

public.example:443 {
    tls {
        provider test
        client_auth false
        client_auth_ca "/other-ca.pem"
    }
}

admin.example:443 {
    tls {
        provider test
        client_auth
        client_auth_ca "/ca.pem"
    }
}

admin2.example:443 {
    tls {
        provider test
        client_auth true
        client_auth_ca "/ca.pem"
    }
}

other-ca.example:443 {
    tls {
        provider test
        client_auth
        client_auth_ca "/other-ca.pem"
    }
}

optional.example:443 {
    tls {
        provider test
        client_auth
        client_auth_required false
        client_auth_ca "/ca.pem"
    }
}

*.wild.example:443 {
    tls {
        provider test
        client_auth
        client_auth_ca "/ca.pem"
    }
}

no-tls-block.wild.example:443 {
}
"#,
        );
        let config = BasicHttpModule::build_server_config(
            &registry,
            &crate::config::testing::http_hosts(&configuration),
            &configuration.global_config,
            Listener::Tcp(TcpPort::Explicit { port: 443 }),
            &[],
            &Arc::default(),
        )
        .unwrap();
        let handshake = |ip, hostname| {
            let tls = config.tls_resolver.as_ref().unwrap().lookup(ip, hostname);
            Arc::clone(&tls.unwrap().client_auth)
        };
        let ip = Some(IpAddr::V6(Ipv6Addr::LOCALHOST));

        let public = handshake(ip, None);
        let admin = handshake(ip, Some("admin.example"));
        for (hostname, same_as_public, same_as_admin) in [
            ("unknown.example", true, false),
            ("public.example", true, false),
            ("admin.example", false, true),
            ("admin2.example", false, true),
            ("other-ca.example", false, false),
            ("optional.example", false, false),
            ("a.wild.example", false, true),
            ("no-tls-block.wild.example", false, true),
        ] {
            for ip in [ip, None] {
                let policy = config.config_resolver.client_auth(ip, hostname).unwrap();
                assert_eq!(policy, handshake(ip, Some(hostname)), "{hostname}");
                assert_eq!(policy == public, same_as_public, "{hostname}");
                assert_eq!(policy == admin, same_as_admin, "{hostname}");
            }
        }
    }

    /// Host blocks of every kind. `root` names the CA of the block, so that the
    /// lookups of both can be compared.
    fn blocks_with_their_own_ca() -> String {
        [
            "*",
            "192.0.2.1",
            "::1",
            "*.pub.test",
            "a.b.pub.test",
            "*.b.pub.test",
            "*.multi.test",
            "test",
            "pub.test",
        ]
        .iter()
        .enumerate()
        .map(|(index, name)| {
            let name = if name.contains(':') {
                format!("[{name}]")
            } else {
                (*name).to_string()
            };
            format!(
                "{name}:443 {{\n root \"/{index}\"\n tls {{\n provider test\n \
                 client_auth\n client_auth_ca \"/{index}\"\n }}\n}}\n"
            )
        })
        .collect::<Vec<_>>()
        .concat()
    }

    // Requirement: the client authentication policy of a request is that of
    // the host block that serves it, however the client writes the host. A
    // client that finds a name for which they differ gets past the 421 check.
    #[test]
    fn routing_and_client_auth_use_the_same_host_block() {
        let registry = ferric_core::registry::RegistryBuilder::new()
            .with_provider::<TlsContext, _>(|| Arc::new(TestTlsProvider))
            .build();
        registry.register_stage::<HttpContext, _>(|| Arc::new(UnusedStage));
        let configuration = crate::config::testing::parse(&blocks_with_their_own_ca());
        let config = BasicHttpModule::build_server_config(
            &registry,
            &crate::config::testing::http_hosts(&configuration),
            &configuration.global_config,
            Listener::Tcp(TcpPort::Explicit { port: 443 }),
            &[],
            &Arc::default(),
        )
        .unwrap();
        let tls_resolver = config.tls_resolver.as_ref().unwrap();

        for host in [
            "",
            ".",
            ":443",
            "*",
            "*.",
            "*.*",
            "other.test",
            "pub.test",
            "PUB.test.",
            "pub.test.:443",
            "*.pub.test",
            "*.PUB.test.:443",
            "a.*.pub.test",
            "x.*.pub.test",
            "x.y.pub.test",
            "*.b.pub.test",
            "a.*.b.pub.test",
            "a.b.pub.test",
            "a.b.*",
            "a..pub.test",
            ".pub.test",
            "*..pub.test",
            "%2a.pub.test",
            "user@a.pub.test",
            "a.multi.test",
            "*.*.multi.test",
            "192.0.2.1",
            "192.0.2.1:443",
            "[::1]",
            "[::1]:443",
            "[*.pub.test]",
            "::1",
        ] {
            let hostname = common::normalize_host_for_lookup(host);
            for ip in [None, Some("192.0.2.1"), Some("::1"), Some("192.0.2.9")] {
                let ip = ip.map(|ip| ip.parse().unwrap());
                let resolution = config
                    .config_resolver
                    .resolve(
                        ip,
                        hostname.as_deref().unwrap_or_default(),
                        "/",
                        &HttpContext::default(),
                    )
                    .unwrap();
                let served_by = resolution
                    .configuration
                    .get_value("root", false)
                    .and_then(ServerConfigurationValue::as_str)
                    .unwrap();
                let policy = config
                    .config_resolver
                    .client_auth(ip, hostname.as_deref().unwrap_or_default())
                    .unwrap();
                assert!(
                    format!("{policy:?}").contains(&format!("{served_by:?}")),
                    "{host} on {ip:?} is served by {served_by}, but uses {policy:?}"
                );
                let handshake = tls_resolver.lookup(ip, hostname.as_deref()).unwrap();
                assert_eq!(handshake.client_auth, policy, "{host} on {ip:?}");
            }
        }
    }

    fn precedence_block(name: &str, limit: u32, http: &str, tls: &str) -> String {
        format!(
            "example.test {{
                root /{name}
                proxy http://{name}.test
                basic_auth {{
                    realm {name}
                }}
                cache {{
                    max_response_size {limit}
                }}
                header +X-Test {name}
                http {{
                    h2_max_concurrent_streams {limit}
                    {http}
                }}
                tls {{
                    provider test
                    {tls}
                }}
            }}"
        )
    }

    // Requirement: of two blocks for one host, the later one wins for every
    // setting of which only one entry counts, and `http` directives are taken
    // one by one. Settings that add up come from both blocks.
    #[test]
    fn the_last_block_of_a_host_takes_precedence() {
        let registry = ferric_core::registry::RegistryBuilder::new()
            .with_provider::<TlsContext, _>(|| Arc::new(TestTlsProvider))
            .build();
        registry.register_stage::<HttpContext, _>(|| Arc::new(UnusedStage));
        let first = precedence_block("first", 1, "h2_max_header_list_size 1\n url_test first", "");
        let second = precedence_block("second", 2, "", "client_auth\n client_auth_ca webpki");
        for (blocks, winner) in [([&first, &second], "second"), ([&second, &first], "first")] {
            let hosts: Vec<_> = blocks
                .iter()
                .flat_map(|block| {
                    crate::config::testing::http_hosts(&crate::config::testing::parse(block))
                })
                .collect();
            let config = BasicHttpModule::build_server_config(
                &registry,
                &hosts,
                &Arc::default(),
                Listener::Tcp(TcpPort::Explicit { port: 443 }),
                &[],
                &Arc::default(),
            )
            .unwrap();
            let second_wins = winner == "second";

            let limit = if second_wins { 2 } else { 1 };
            let host = Some("example.test");
            let connection_options = config
                .http_connection_options_resolver
                .lookup(None, host)
                .unwrap();
            assert_eq!(connection_options.h2.max_concurrent_streams, Some(limit));
            assert_eq!(connection_options.h2.max_header_list_size, Some(1));
            assert_eq!(
                config
                    .config_resolver
                    .client_auth(None, "example.test")
                    .unwrap()
                    .is_enabled(),
                second_wins
            );

            let resolution = config
                .config_resolver
                .resolve(None, "example.test", "/", &HttpContext::default())
                .unwrap();
            let configuration = resolution.configuration;
            let root = configuration.get_value("root", false).unwrap();
            assert_eq!(root.as_str(), Some(format!("/{winner}").as_str()));
            let nested = |block, directive| {
                configuration
                    .get_nested_value(block, directive, false)
                    .and_then(ServerConfigurationValue::as_str)
            };
            assert_eq!(nested("basic_auth", "realm"), Some(winner));
            // Only the first block has it.
            assert_eq!(nested("http", "url_test"), Some("first"));
            // The consumers of these read the first of all entries.
            for (directive, value) in [
                ("proxy", format!("http://{winner}.test")),
                ("cache", format!("Number({limit},")),
            ] {
                let entries = configuration.get_entries(directive, false);
                assert_eq!(entries.len(), 2, "{directive}");
                let text = format!("{:?}", entries[0]);
                assert!(text.contains(&value), "{text}");
            }
            let headers: Vec<_> = configuration
                .get_entries_in_application_order("header", false)
                .iter()
                .filter_map(|entry| entry.args.last()?.as_str())
                .collect();
            assert_eq!(headers.len(), 2);
            assert_eq!(headers.last(), Some(&winner));
        }
    }

    /// A server configuration with TLS, and with the PROXY protocol for TCP.
    fn tls_server_config() -> Arc<HttpServerConfig> {
        let registry = ferric_core::registry::RegistryBuilder::new()
            .with_provider::<TlsContext, _>(|| Arc::new(TestTlsProvider))
            .build();
        registry.register_stage::<HttpContext, _>(|| Arc::new(UnusedStage));
        let configuration = crate::config::testing::parse(
            "{\n http {\n protocol_proxy\n }\n}\n*:443 {\n tls {\n provider test\n }\n}\n",
        );
        let config = BasicHttpModule::build_server_config(
            &registry,
            &crate::config::testing::http_hosts(&configuration),
            &configuration.global_config,
            Listener::Tcp(TcpPort::Explicit { port: 443 }),
            &[],
            &Arc::default(),
        )
        .unwrap();
        assert!(config.proxy_protocol_enabled && config.tls_resolver.is_some());
        Arc::new(config)
    }

    // Requirement: a user has time to choose a certificate or to enter the PIN
    // of a smart card, which browsers ask for during the handshake.
    #[test]
    fn a_listener_with_client_auth_gives_more_time() {
        let registry = ferric_core::registry::RegistryBuilder::new()
            .with_provider::<TlsContext, _>(|| Arc::new(TestTlsProvider))
            .build();
        registry.register_stage::<HttpContext, _>(|| Arc::new(UnusedStage));
        for (client_auth, seconds) in [
            ("", 15),
            ("client_auth false", 15),
            ("client_auth\n client_auth_ca webpki", 60),
        ] {
            let configuration = crate::config::testing::parse(&format!(
                "public.test {{\n tls {{\n provider test\n }}\n}}
                 mtls.test {{\n tls {{\n provider test\n {client_auth}\n }}\n}}"
            ));
            let config = BasicHttpModule::build_server_config(
                &registry,
                &crate::config::testing::http_hosts(&configuration),
                &configuration.global_config,
                Listener::Tcp(TcpPort::Explicit { port: 443 }),
                &[],
                &Arc::default(),
            )
            .unwrap();
            assert_eq!(
                config.connection_setup_timeout,
                std::time::Duration::from_secs(seconds),
                "{client_auth:?}"
            );
        }
    }

    /// Runs `connection` and checks that it ends without the client doing
    /// anything more.
    fn assert_ends(connection: impl Future<Output = ()> + 'static) {
        zincio::RuntimeBuilder::new()
            .enable_timer(true)
            .build()
            .unwrap()
            .block_on(async {
                zincio::time::timeout(std::time::Duration::from_secs(10), connection)
                    .await
                    .expect("the connection should have been closed");
            });
    }

    // Requirement: a client that stops sending before the TLS handshake is
    // done cannot hold a connection open.
    #[test]
    fn a_silent_client_is_disconnected() {
        use std::io::Write as _;

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        for sent in [
            "",
            "PROXY TCP4 ",
            "PROXY TCP4 192.0.2.1 192.0.2.2 1 443\r\n",
        ] {
            let mut client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            client.write_all(sent.as_bytes()).unwrap();
            let (socket, _) = listener.accept().unwrap();
            socket.set_nonblocking(true).unwrap();
            let config = tls_server_config();
            assert_ends(async move {
                let socket = zincio::net::TcpStream::from_std(socket).unwrap();
                tcp::serve_tcp_connection(
                    socket.into_poll().unwrap(),
                    config,
                    common::ConnectionSetup::start(std::time::Duration::from_millis(50)),
                    Arc::default(),
                )
                .await;
            });
            drop(client);
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_silent_client_is_disconnected_from_a_unix_socket() {
        let (client, socket) = std::os::unix::net::UnixStream::pair().unwrap();
        socket.set_nonblocking(true).unwrap();
        let config = tls_server_config();
        assert_ends(async move {
            let socket = zincio::net::UnixStream::from_std(socket).unwrap();
            let accepted = unix::AcceptedUnix {
                server_config: config,
                unix_path: "/run/test.sock".into(),
                setup: common::ConnectionSetup::start(std::time::Duration::from_millis(50)),
            };
            unix::serve_unix_connection(socket.into_poll().unwrap(), accepted).await;
        });
        drop(client);
    }

    struct UnusedStage;

    #[async_trait::async_trait(?Send)]
    impl ferric_core::pipeline::Stage<HttpContext> for UnusedStage {
        fn name(&self) -> &'static str {
            "unused"
        }

        async fn run(
            &self,
            _ctx: &mut HttpContext,
        ) -> Result<ferric_core::pipeline::StageOutcome, ferric_core::pipeline::PipelineError>
        {
            Ok(ferric_core::pipeline::StageOutcome::Continue)
        }
    }
}
