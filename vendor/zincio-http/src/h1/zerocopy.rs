#[cfg(unix)]
use std::{
    os::fd::{AsFd, BorrowedFd, OwnedFd},
    sync::Arc,
};
use std::{
    pin::Pin,
    task::{Context, Poll},
};

#[cfg(all(
    any(target_os = "linux", target_os = "freebsd"),
    feature = "h1-zerocopy"
))]
use http::Response;
#[cfg(unix)]
use http_body::Body;

#[cfg(all(
    any(target_os = "linux", target_os = "freebsd"),
    feature = "h1-zerocopy"
))]
use super::{Http1, HttpProtocol};

/// A file to send as a response body, installed by [`install_zerocopy_fd`].
#[cfg(unix)]
#[derive(Clone)]
pub struct ZerocopyResponse {
    file: Arc<OwnedFd>,
}

#[cfg(unix)]
impl ZerocopyResponse {
    /// The descriptor to send the body from.
    #[inline]
    #[must_use]
    pub fn as_fd(&self) -> BorrowedFd<'_> {
        self.file.as_fd()
    }
}

/// A file to send as a response body. Nothing sends one on this platform.
#[cfg(not(unix))]
#[derive(Clone)]
pub struct ZerocopyResponse;

/// Offers the connection handler the file `fd` for sending the response body,
/// so that the bytes need not pass through user space (Linux and FreeBSD only).
///
/// The file must have the content of the body from its start. Its cursor is
/// neither used nor moved. The body stays alive until the file has been sent.
#[cfg(unix)]
pub fn install_zerocopy_fd(response: &mut http::Response<impl Body>, fd: impl Into<OwnedFd>) {
    response.extensions_mut().insert(ZerocopyResponse {
        file: Arc::new(fd.into()),
    });
}

/// How a connection handler sends a response body from a [`ZerocopyResponse`].
pub(super) trait ZerocopySend<Io> {
    /// Whether such bodies are sent this way at all; otherwise the response's
    /// own body is sent.
    const IS_ENABLED: bool;

    /// Sends at most `len` bytes of `file`, starting at `offset`, and returns
    /// how many, with 0 for the end of the file.
    fn poll_send(
        &self,
        io: Pin<&mut Io>,
        cx: &mut Context<'_>,
        file: &ZerocopyResponse,
        offset: u64,
        len: usize,
    ) -> Poll<std::io::Result<usize>>;
}

/// Responses are sent from their bodies only ([`Http1`](super::Http1)).
pub(super) struct NoZerocopy;

impl<Io> ZerocopySend<Io> for NoZerocopy {
    const IS_ENABLED: bool = false;

    #[inline]
    fn poll_send(
        &self,
        _io: Pin<&mut Io>,
        _cx: &mut Context<'_>,
        _file: &ZerocopyResponse,
        _offset: u64,
        _len: usize,
    ) -> Poll<std::io::Result<usize>> {
        Poll::Ready(Err(std::io::ErrorKind::Unsupported.into()))
    }
}

/// A stream that can send a part of a file itself.
#[cfg(unix)]
pub trait ZerocopyWrite {
    /// Sends at most `len` bytes of `file`, starting at `offset`, after
    /// everything written to the stream so far. Returns how many bytes it sent,
    /// with 0 for the end of the file.
    ///
    /// Other responses can send the same file at the same time, and a duplicate
    /// of a descriptor shares its cursor. So this must not use the cursor.
    fn poll_send_file(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        file: BorrowedFd<'_>,
        offset: u64,
        len: usize,
    ) -> Poll<std::io::Result<usize>>;
}

/// The stream's own [`ZerocopyWrite`] ([`Http1::zerocopy_by_io`]).
#[cfg(all(
    any(target_os = "linux", target_os = "freebsd"),
    feature = "h1-zerocopy"
))]
pub(super) struct ByIo;

#[cfg(all(
    any(target_os = "linux", target_os = "freebsd"),
    feature = "h1-zerocopy"
))]
impl<Io: ZerocopyWrite> ZerocopySend<Io> for ByIo {
    const IS_ENABLED: bool = true;

    #[inline]
    fn poll_send(
        &self,
        io: Pin<&mut Io>,
        cx: &mut Context<'_>,
        file: &ZerocopyResponse,
        offset: u64,
        len: usize,
    ) -> Poll<std::io::Result<usize>> {
        io.poll_send_file(cx, file.as_fd(), offset, len)
    }
}

/// `sendfile` with an offset of its own.
#[cfg(all(
    any(target_os = "linux", target_os = "freebsd"),
    feature = "h1-zerocopy"
))]
fn send_file_at(
    socket: BorrowedFd<'_>,
    file: BorrowedFd<'_>,
    offset: u64,
    len: usize,
) -> std::io::Result<usize> {
    #[cfg(target_os = "linux")]
    {
        let mut offset = i64::try_from(offset).map_err(std::io::Error::other)?;
        Ok(nix::sys::sendfile::sendfile64(
            socket,
            file,
            Some(&mut offset),
            len,
        )?)
    }
    #[cfg(target_os = "freebsd")]
    {
        use nix::sys::sendfile::{SfFlags, sendfile};

        let offset = offset.try_into().map_err(std::io::Error::other)?;
        let (result, sent) = sendfile(
            file,
            socket,
            offset,
            Some(len),
            None,
            None,
            SfFlags::empty(),
            0,
        );
        // An error can come after a part has been sent.
        if sent == 0 {
            result?;
        }
        usize::try_from(sent).map_err(std::io::Error::other)
    }
}

#[cfg(all(
    any(target_os = "linux", target_os = "freebsd"),
    feature = "h1-zerocopy"
))]
macro_rules! impl_zerocopy_write {
    ($socket:ty) => {
        impl ZerocopyWrite for $socket {
            #[inline]
            fn poll_send_file(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                file: BorrowedFd<'_>,
                offset: u64,
                len: usize,
            ) -> Poll<std::io::Result<usize>> {
                loop {
                    std::task::ready!(zincio::io::AsyncWritePoll::poll_writable(&*self, cx))?;
                    match self.try_io_writable(|| send_file_at(self.as_fd(), file, offset, len)) {
                        Err(error)
                            if matches!(
                                error.kind(),
                                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                            ) => {}
                        sent => return Poll::Ready(sent),
                    }
                }
            }
        }
    };
}

#[cfg(all(
    any(target_os = "linux", target_os = "freebsd"),
    feature = "h1-zerocopy"
))]
impl_zerocopy_write!(zincio::net::PollTcpStream);
#[cfg(all(
    any(target_os = "linux", target_os = "freebsd"),
    feature = "h1-zerocopy"
))]
impl_zerocopy_write!(zincio::net::PollUnixStream);

/// An HTTP/1.x connection handler that has the stream send response bodies
/// from files itself ([`ZerocopyWrite`]), without copies in user space.
///
/// Obtain an instance via [`Http1::zerocopy_by_io`]. It sends responses that
/// [`install_zerocopy_fd`] has marked this way, and all others like [`Http1`].
///
/// Only available on Linux and FreeBSD.
#[cfg(all(
    any(target_os = "linux", target_os = "freebsd"),
    feature = "h1-zerocopy"
))]
pub struct Http1Zerocopy<Io> {
    pub(super) inner: Http1<Io>,
}

#[cfg(all(
    any(target_os = "linux", target_os = "freebsd"),
    feature = "h1-zerocopy"
))]
#[expect(
    clippy::future_not_send,
    reason = "a connection stays on the thread that accepted it, so its stream and handler need not be `Send`"
)]
impl<Io> HttpProtocol for Http1Zerocopy<Io>
where
    Io: tokio::io::AsyncRead + tokio::io::AsyncWrite + ZerocopyWrite + Unpin + 'static,
{
    fn handle_with_error_fn<F, Fut, ResB, ResBE, ResE, EF, EFut, EResB, EResBE, EResE>(
        self,
        request_fn: F,
        error_fn: EF,
    ) -> impl std::future::Future<Output = Result<(), std::io::Error>>
    where
        F: Fn(http::Request<super::Incoming>) -> Fut + 'static,
        Fut: std::future::Future<Output = Result<Response<ResB>, ResE>> + 'static,
        ResB: Body<Data = bytes::Bytes, Error = ResBE> + Unpin + 'static,
        ResE: std::error::Error + 'static,
        ResBE: std::error::Error + 'static,
        EF: FnOnce(crate::RequestRejection) -> EFut,
        EFut: std::future::Future<Output = Result<Response<EResB>, EResE>>,
        EResB: Body<Data = bytes::Bytes, Error = EResBE> + Unpin + 'static,
        EResE: std::error::Error + 'static,
        EResBE: std::error::Error + 'static,
    {
        self.inner
            .handle_with_error_fn_and_zerocopy(request_fn, error_fn, ByIo)
    }

    fn handle<F, Fut, ResB, ResBE, ResE>(
        self,
        request_fn: F,
    ) -> impl std::future::Future<Output = Result<(), std::io::Error>>
    where
        F: Fn(http::Request<super::Incoming>) -> Fut + 'static,
        Fut: std::future::Future<Output = Result<Response<ResB>, ResE>> + 'static,
        ResB: Body<Data = bytes::Bytes, Error = ResBE> + Unpin + 'static,
        ResE: std::error::Error + 'static,
        ResBE: std::error::Error + 'static,
    {
        self.handle_with_error_fn(request_fn, super::rejection_response)
    }
}
