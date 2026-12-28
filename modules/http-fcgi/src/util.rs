use std::pin::Pin;

use bytes::Buf;
use cegla_fcgi::client::ResponseGuard;
use tokio::io::{AsyncRead, AsyncWrite};

use pin_project_lite::pin_project;

use crate::ConnpoolItem;

#[cfg(unix)]
pin_project! {
    #[project = ConnectedSocketProj]
    pub enum ConnectedSocket {
        Tcp {
            #[pin]
            socket: zincio::net::PollTcpStream,
        },
        Unix {
            #[pin]
            socket: zincio::net::PollUnixStream,
        },
    }
}

#[cfg(not(unix))]
pin_project! {
    #[project = ConnectedSocketProj]
    pub enum ConnectedSocket {
        Tcp {
            #[pin]
            socket: zincio::net::PollTcpStream,
        },
    }
}

impl ConnectedSocket {
    #[expect(
        clippy::future_not_send,
        reason = "zincio sockets belong to one thread-per-core runtime and never move between threads"
    )]
    pub(crate) async fn connect_tcp(addr: &str) -> Result<Self, std::io::Error> {
        let socket = zincio::net::TcpStream::connect(addr).await?;
        socket.set_nodelay(true)?;
        ferron_core::tcp::enable_keepalive(&socket);
        Ok(Self::Tcp {
            socket: socket.into_poll()?,
        })
    }

    #[cfg(unix)]
    #[expect(
        clippy::future_not_send,
        reason = "zincio sockets belong to one thread-per-core runtime and never move between threads"
    )]
    pub(crate) async fn connect_unix(path: &str) -> Result<Self, std::io::Error> {
        Ok(Self::Unix {
            socket: zincio::net::UnixStream::connect(path).await?.into_poll()?,
        })
    }

    /// STUB: Intentional platform stub. Unix sockets are unavailable on non-Unix platforms;
    /// the full implementation is the `#[cfg(unix)]` variant above.
    /// Returns a ready future so callers await it like the Unix variant.
    #[cfg(not(unix))]
    pub(crate) fn connect_unix(_path: &str) -> std::future::Ready<Result<Self, std::io::Error>> {
        std::future::ready(Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "Unix sockets are not supports on non-Unix platforms.",
        )))
    }
}

impl AsyncRead for ConnectedSocket {
    #[inline]
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.project() {
            ConnectedSocketProj::Tcp { socket } => socket.poll_read(cx, buf),
            #[cfg(unix)]
            ConnectedSocketProj::Unix { socket } => socket.poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for ConnectedSocket {
    #[inline]
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self.project() {
            ConnectedSocketProj::Tcp { socket } => socket.poll_write(cx, buf),
            #[cfg(unix)]
            ConnectedSocketProj::Unix { socket } => socket.poll_write(cx, buf),
        }
    }

    #[inline]
    fn poll_write_vectored(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self.project() {
            ConnectedSocketProj::Tcp { socket } => socket.poll_write_vectored(cx, bufs),
            #[cfg(unix)]
            ConnectedSocketProj::Unix { socket } => socket.poll_write_vectored(cx, bufs),
        }
    }

    #[inline]
    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.project() {
            ConnectedSocketProj::Tcp { socket } => socket.poll_flush(cx),
            #[cfg(unix)]
            ConnectedSocketProj::Unix { socket } => socket.poll_flush(cx),
        }
    }

    #[inline]
    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.project() {
            ConnectedSocketProj::Tcp { socket } => socket.poll_shutdown(cx),
            #[cfg(unix)]
            ConnectedSocketProj::Unix { socket } => socket.poll_shutdown(cx),
        }
    }

    #[inline]
    fn is_write_vectored(&self) -> bool {
        match self {
            Self::Tcp { socket } => socket.is_write_vectored(),
            #[cfg(unix)]
            Self::Unix { socket } => socket.is_write_vectored(),
        }
    }
}

/// A response body that keeps its connection until it is dropped. The application is stopped
/// if that happens before the end of the response.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct TrackedBody<B> {
    body: Pin<Box<B>>,
    guard: ResponseGuard,
    /// Bytes until the announced end, which the server doesn't read past.
    remaining: Option<u64>,
    _connection: ConnpoolItem,
}

impl<B> TrackedBody<B> {
    /// `length` is the announced length of the body, or 0 if the server drops the body
    /// although the client is still there.
    pub(crate) fn new(
        body: B,
        mut guard: ResponseGuard,
        length: Option<u64>,
        connection: ConnpoolItem,
    ) -> Self {
        if length == Some(0) {
            guard.finish();
        }
        Self {
            body: Box::pin(body),
            guard,
            remaining: length,
            _connection: connection,
        }
    }
}

impl<B: http_body::Body> http_body::Body for TrackedBody<B> {
    type Data = B::Data;
    type Error = B::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        let frame = std::task::ready!(self.body.as_mut().poll_frame(cx));
        match &frame {
            None => self.guard.finish(),
            Some(Ok(frame)) => {
                if let (Some(remaining), Some(data)) = (self.remaining, frame.data_ref()) {
                    let length = u64::try_from(data.remaining()).unwrap_or(u64::MAX);
                    let remaining = remaining.saturating_sub(length);
                    self.remaining = Some(remaining);
                    if remaining == 0 {
                        self.guard.finish();
                    }
                }
            }
            Some(Err(_)) => {}
        }
        std::task::Poll::Ready(frame)
    }
}
