//! TLS types shared by all TLS provider modules.
//!
//! This crate defines the traits and configuration types that TLS providers
//! (manual, ACME, HTTP, local) implement to deliver TLS termination.
//!
//! # Key types
//!
//! - [`TlsContext`] — configuration context passed to TLS providers.
//! - [`TlsResolver`] — trait for resolving TLS configuration at handshake time.
//! - [`TlsInnerSocket`] — the underlying TCP or Unix socket before TLS wrapping.
//!
//! # For module authors
//!
//! Implement [`TlsResolver`] to provide TLS certificates and configuration
//! for a specific host. The resolver is called during the TLS handshake to
//! obtain the `rustls::ServerConfig`.

#![forbid(unsafe_code)]

use std::sync::Arc;

use ferric_core::config::{ServerConfigurationBlock, ServerConfigurationHostFilters};
use rustls::ServerConfig;
use tokio_rustls::StartHandshake;
use tokio_rustls::server::TlsStream;

/// Reusable TLS builder utilities (crypto providers, ticketers, client verifiers).
pub mod builder;
/// Certification paths with the trust anchors that they match.
pub mod certification_path;
/// TLS connections to other servers.
pub mod client;
/// Certificate revocation lists for client certificates.
pub mod client_crl;
/// Shared TLS configuration types and parsing.
pub mod config;
/// TLS directive registration for the configuration system.
pub mod directives;
/// Keys for Encrypted Client Hello.
pub mod ech;
/// HTTP endpoints that TLS providers ask about a hostname.
pub mod endpoint;
mod key_file;
/// The choice of a certificate by the trust anchors of the client.
pub mod merkle_tree;
pub mod negotiation;
/// Unified TLS observability helpers shared by every TLS provider.
#[cfg(feature = "observability")]
pub mod observability;
/// Limits and bookkeeping for on-demand certificate requests.
pub mod on_demand;
/// TLS session ticket key management.
pub mod tickets;
/// The identity of a set of trusted certificate authorities.
pub mod trust_anchors;

/// TLS connection parameters extracted after a successful handshake.
///
/// Carries the negotiated protocol version and cipher suite so they can be
/// propagated to trace spans and per-host metrics without requiring the TLS
/// stream to be kept alive.
#[derive(Clone, Debug)]
pub struct TlsConnectionParams {
    /// Negotiated protocol version, e.g. `"TLSv1.3"`.
    pub protocol_version: String,
    /// Negotiated cipher suite IANA name, e.g. `"TLS_AES_256_GCM_SHA384"`.
    pub cipher_suite: String,
}

/// Configuration context passed to TLS provider implementations.
///
/// A TLS provider reads the configuration block, ALPN protocols, host
/// filters, and port to produce a [`TlsResolver`] that rustls calls
/// during each TLS handshake.
pub struct TlsContext {
    /// The server configuration block for the TLS provider.
    pub config: ServerConfigurationBlock,
    /// ALPN protocol negotiation values (e.g. `["h2", "http/1.1"]`).
    pub alpn: Option<Vec<Vec<u8>>>,
    /// Host filter rules for this TLS configuration.
    pub domain: ServerConfigurationHostFilters,
    /// The port this TLS configuration applies to.
    pub port: u16,
    /// The resolver that provides TLS configuration at handshake time.
    pub resolver: Option<Arc<dyn TlsResolver>>,
    /// The server's registry, for providers that look up other providers
    /// (the ACME provider resolves its DNS-01 provider here).
    pub registry: Arc<ferric_core::registry::Registry>,
}

/// The host name or IP address of a host block, for logs and metrics. `*` is the
/// block for all hosts.
#[must_use]
pub fn host_name(filters: &ServerConfigurationHostFilters) -> String {
    filters
        .host
        .clone()
        .or_else(|| filters.ip.map(|ip| ip.to_canonical().to_string()))
        .unwrap_or_else(|| "*".to_string())
}

/// Resolves TLS configuration for incoming connections.
///
/// Implement this trait to provide per-host or per-connection TLS
/// configuration. The resolver is called during the TLS handshake to
/// obtain the `rustls::ServerConfig` and optional TLS connection parameters.
#[async_trait::async_trait(?Send)]
pub trait TlsResolver: Send + Sync {
    /// Complete a TLS handshake on the given connection.
    ///
    /// The default implementation calls [`get_tls_config`](TlsResolver::get_tls_config)
    /// and completes the handshake. Override this to customize handshake behavior
    /// (e.g. SNI-based certificate selection, logging).
    #[inline]
    async fn handshake(
        &self,
        io: StartHandshake<TlsInnerSocket>,
    ) -> Result<Option<TlsStream<TlsInnerSocket>>, std::io::Error> {
        Ok(Some(io.into_stream(self.get_tls_config()).await?))
    }

    /// Get the `rustls::ServerConfig` for this connection.
    fn get_tls_config(&self) -> Arc<ServerConfig>;

    /// Why the resolver has no usable certificate for `server_name`, the SNI
    /// hostname of a handshake, if the background task of the provider failed to
    /// get one.
    #[inline]
    fn get_tls_background_error(&self, _server_name: Option<&str>) -> Option<String> {
        None
    }
}

/// The underlying transport socket before TLS wrapping.
///
/// Supports both TCP and Unix domain sockets. This is passed to the
/// [`TlsResolver::handshake`] method to complete the TLS handshake.
pub enum TlsInnerSocket {
    Tcp(zincio::net::PollTcpStream),
    #[cfg(unix)]
    Unix(zincio::net::PollUnixStream),
}

impl tokio::io::AsyncRead for TlsInnerSocket {
    #[inline]
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            #[cfg(unix)]
            Self::Unix(s) => std::pin::Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl tokio::io::AsyncWrite for TlsInnerSocket {
    #[inline]
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            #[cfg(unix)]
            Self::Unix(s) => std::pin::Pin::new(s).poll_write(cx, buf),
        }
    }

    #[inline]
    fn poll_write_vectored(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(s) => std::pin::Pin::new(s).poll_write_vectored(cx, bufs),
            #[cfg(unix)]
            Self::Unix(s) => std::pin::Pin::new(s).poll_write_vectored(cx, bufs),
        }
    }

    #[inline]
    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => std::pin::Pin::new(s).poll_flush(cx),
            #[cfg(unix)]
            Self::Unix(s) => std::pin::Pin::new(s).poll_flush(cx),
        }
    }

    #[inline]
    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            #[cfg(unix)]
            Self::Unix(s) => std::pin::Pin::new(s).poll_shutdown(cx),
        }
    }

    #[inline]
    fn is_write_vectored(&self) -> bool {
        match self {
            Self::Tcp(s) => s.is_write_vectored(),
            #[cfg(unix)]
            Self::Unix(s) => s.is_write_vectored(),
        }
    }
}

impl From<zincio::net::PollTcpStream> for TlsInnerSocket {
    #[inline]
    fn from(stream: zincio::net::PollTcpStream) -> Self {
        Self::Tcp(stream)
    }
}

#[cfg(unix)]
impl From<zincio::net::PollUnixStream> for TlsInnerSocket {
    #[inline]
    fn from(stream: zincio::net::PollUnixStream) -> Self {
        Self::Unix(stream)
    }
}

#[cfg(unix)]
impl std::os::fd::AsRawFd for TlsInnerSocket {
    #[inline]
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        match self {
            Self::Tcp(s) => s.as_raw_fd(),
            Self::Unix(s) => s.as_raw_fd(),
        }
    }
}

#[cfg(windows)]
impl std::os::windows::io::AsRawSocket for TlsInnerSocket {
    #[inline]
    fn as_raw_socket(&self) -> std::os::windows::io::RawSocket {
        match self {
            Self::Tcp(s) => s.as_raw_socket(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Requirement: a host block without a name is `*` in logs and metrics.
    #[test]
    fn a_block_for_all_hosts_has_a_name() {
        let name = |ip: Option<&str>, host: Option<&str>| {
            host_name(&ServerConfigurationHostFilters {
                ip: ip.map(|ip| ip.parse().unwrap()),
                host: host.map(ToString::to_string),
            })
        };
        assert_eq!(name(None, None), "*");
        assert_eq!(name(Some("::ffff:192.0.2.1"), None), "192.0.2.1");
        assert_eq!(name(None, Some("example.com")), "example.com");
    }
}
