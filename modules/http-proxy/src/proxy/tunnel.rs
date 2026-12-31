use std::pin::Pin;
use std::task::{Context, Poll};

use ferric_http::tunnel::{TunnelFailure, TunnelLimits};
use h2::Reason;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use zincio_http::Http3ResponseBody;
use zincio_hyper::ZincioIo;

use crate::backend_message::BackendBody;
use crate::http2::{Http2ResponseBody, Http2Tunnel};

#[derive(Debug)]
pub(super) enum TunnelError {
    /// With the error of `hyper`, if it had one.
    BackendUpgrade(Option<hyper::Error>),
    ClientUpgrade,
    Copy(TunnelFailure),
}

impl TunnelError {
    pub(super) const fn summary(&self) -> &'static str {
        match self {
            Self::BackendUpgrade(_) => "Reverse proxy: backend HTTP upgrade failed",
            Self::ClientUpgrade => "Reverse proxy: frontend HTTP upgrade failed",
            Self::Copy(_) => "Reverse proxy: HTTP upgrade tunneling failed",
        }
    }

    pub(super) fn detail(&self) -> Option<String> {
        match self {
            Self::BackendUpgrade(error) => error.as_ref().map(ToString::to_string),
            Self::ClientUpgrade => None,
            Self::Copy(error) => Some(error.to_string()),
        }
    }
}

/// The backend side of an accepted upgrade.
pub(super) enum BackendTunnel {
    /// The response with what `hyper` left in it.
    Hyper(http::Response<()>),
    Http2(Box<Http2ResponseBody>),
    Http3(Box<Http3ResponseBody>),
}

/// The bytes of [`BackendTunnel`].
pub(super) enum OpenBackendTunnel {
    Hyper(ZincioIo<hyper::upgrade::Upgraded>),
    Http2(Http2Tunnel),
    Http3(zincio_http::Upgraded),
}

impl BackendTunnel {
    pub(super) fn new(response: &http::response::Parts, body: BackendBody) -> Self {
        match body {
            BackendBody::Hyper(_) => Self::Hyper(http::Response::from_parts(response.clone(), ())),
            BackendBody::Http2(body) => Self::Http2(body),
            BackendBody::Http3 { body, .. } => Self::Http3(body),
        }
    }

    pub(super) async fn open(self, limits: TunnelLimits) -> Result<OpenBackendTunnel, TunnelError> {
        match self {
            Self::Hyper(response) => hyper::upgrade::on(response)
                .await
                .map(|upgraded| OpenBackendTunnel::Hyper(ZincioIo::new(upgraded)))
                .map_err(|error| TunnelError::BackendUpgrade(Some(error))),
            Self::Http2(body) => body
                .into_tunnel()
                .map(OpenBackendTunnel::Http2)
                .ok_or(TunnelError::BackendUpgrade(None)),
            Self::Http3(body) => {
                let (upgraded, sending) = body
                    .into_tunnel(Some(limits.half_closed))
                    .map_err(|_no_tunnel| TunnelError::BackendUpgrade(None))?;
                zincio::spawn_detached(sending);
                Ok(OpenBackendTunnel::Http3(upgraded))
            }
        }
    }
}

impl OpenBackendTunnel {
    /// Keeps the backend from taking what it got for all there is. `hyper` does not
    /// offer that for HTTP/1.
    pub(super) fn abort(self) {
        match self {
            Self::Hyper(_) => {}
            Self::Http2(tunnel) => tunnel.abort(Reason::CANCEL),
            Self::Http3(upgraded) => upgraded.abort(),
        }
    }

    /// Like [`abort`](Self::abort), because of what the backend sent.
    pub(super) fn abort_malformed(self) {
        match self {
            Self::Hyper(_) => {}
            Self::Http2(tunnel) => tunnel.abort(Reason::PROTOCOL_ERROR),
            Self::Http3(upgraded) => upgraded.abort_malformed(),
        }
    }
}

impl AsyncRead for OpenBackendTunnel {
    #[inline]
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Hyper(io) => Pin::new(io).poll_read(cx, buf),
            Self::Http2(io) => Pin::new(io).poll_read(cx, buf),
            Self::Http3(io) => Pin::new(io).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for OpenBackendTunnel {
    #[inline]
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Hyper(io) => Pin::new(io).poll_write(cx, buf),
            Self::Http2(io) => Pin::new(io).poll_write(cx, buf),
            Self::Http3(io) => Pin::new(io).poll_write(cx, buf),
        }
    }

    #[inline]
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Hyper(io) => Pin::new(io).poll_flush(cx),
            Self::Http2(io) => Pin::new(io).poll_flush(cx),
            Self::Http3(io) => Pin::new(io).poll_flush(cx),
        }
    }

    #[inline]
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Hyper(io) => Pin::new(io).poll_shutdown(cx),
            Self::Http2(io) => Pin::new(io).poll_shutdown(cx),
            Self::Http3(io) => Pin::new(io).poll_shutdown(cx),
        }
    }
}
