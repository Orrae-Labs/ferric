//! New HTTP/3 connections for the pool.

use std::cell::RefCell;
use std::net::{SocketAddr, ToSocketAddrs as _};
use std::rc::{Rc, Weak};
use std::sync::Arc;
use std::time::Instant;

use ferric_http::HttpContext;
use zincio_quinn::ZincioRuntime;

use super::pool::{
    PoolTarget, classify_connect_error, log_connect_failure, log_tls_failure, server_name,
};
use crate::ProxyMetrics;
use crate::http3::{self, DialError};
use crate::send_request::SendRequestWrapper;
use crate::types::error::{ProxyError, Transport};

/// The UDP sockets that the QUIC connections of this thread share, for IPv4 and IPv6.
/// They close with the last connection.
#[derive(Default)]
struct QuicSockets {
    ipv4: Weak<quinn::Endpoint>,
    ipv6: Weak<quinn::Endpoint>,
}

thread_local! {
    static QUIC_SOCKETS: RefCell<QuicSockets> = RefCell::default();
}

fn quic_socket(remote: SocketAddr) -> std::io::Result<Rc<quinn::Endpoint>> {
    QUIC_SOCKETS.with_borrow_mut(|sockets| {
        let socket = match remote {
            SocketAddr::V4(_) => &mut sockets.ipv4,
            SocketAddr::V6(_) => &mut sockets.ipv6,
        };
        if let Some(endpoint) = socket.upgrade() {
            return Ok(endpoint);
        }
        let endpoint = http3::open_endpoint(remote, Arc::new(ZincioRuntime))?;
        let endpoint = Rc::new(endpoint);
        *socket = Rc::downgrade(&endpoint);
        Ok(endpoint)
    })
}

/// Looks the addresses of a host up, on a thread where that can block.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn look_up(host: String, port: u16) -> std::io::Result<Vec<SocketAddr>> {
    let lookup = move || Ok((host.as_str(), port).to_socket_addrs()?.collect());
    zincio::spawn_blocking(lookup)
        .await
        .map_err(std::io::Error::other)?
}

/// Connects to the backend over QUIC and starts HTTP/3.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
pub(super) async fn connect_http3(
    ctx: &HttpContext,
    target: &PoolTarget<'_>,
    metrics: &mut ProxyMetrics,
) -> Result<SendRequestWrapper, ProxyError> {
    let tls_config = target.tls_config()?;
    let name = server_name(target.host()?)?;
    let name = name.to_str();
    let label = target.upstream.connect_to.map_or_else(
        || format!("{name}:{}", target.port()),
        |address| address.to_string(),
    );
    let addresses = match target.upstream.connect_to {
        Some(address) => Ok(vec![address]),
        None => look_up(name.clone().into_owned(), target.port()).await,
    };
    let start = Instant::now();
    let dialed = match addresses {
        Ok(addresses) => {
            http3::dial(
                addresses,
                &name,
                tls_config,
                target.purpose(),
                quic_socket,
                zincio::time::sleep,
            )
            .await
        }
        Err(error) => Err(DialError::Socket(error)),
    };
    let error = match dialed {
        Ok((conn, socket)) => {
            metrics.tls_handshake_time_secs += start.elapsed().as_secs_f64();
            return Ok(SendRequestWrapper::http3(conn, socket, target.purpose()));
        }
        Err(DialError::Tls(error)) => return Err(ProxyError::TlsConfig(error)),
        Err(DialError::Connection(reason)) if http3::is_tls_failure(&reason) => {
            let reason = http3::describe(&reason);
            metrics.tls_handshake_failures += 1;
            log_tls_failure(ctx, &label, &reason);
            return Err(ProxyError::TlsHandshakeFailed(std::io::Error::other(
                reason,
            )));
        }
        Err(DialError::Connection(reason)) => {
            let kind = match reason {
                quinn::ConnectionError::TimedOut => std::io::ErrorKind::TimedOut,
                quinn::ConnectionError::VersionMismatch
                | quinn::ConnectionError::TransportError(_)
                | quinn::ConnectionError::ConnectionClosed(_)
                | quinn::ConnectionError::ApplicationClosed(_)
                | quinn::ConnectionError::Reset
                | quinn::ConnectionError::LocallyClosed
                | quinn::ConnectionError::CidsExhausted => std::io::ErrorKind::ConnectionRefused,
            };
            std::io::Error::new(kind, http3::describe(&reason))
        }
        Err(DialError::Socket(error)) => error,
    };
    log_connect_failure(ctx, Transport::Quic, &label, &error);
    Err(classify_connect_error(Transport::Quic, error))
}
