use std::{
    cell::RefCell,
    io::IoSlice,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use bytes::BytesMut;
use http::HeaderMap;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

/// A stream that the request body is read from while early hints are written to it.
///
/// Both run in one task, so the stream is only ever borrowed for the length of a poll.
pub(super) struct SharedIo<'a, 'io, Io>(pub(super) &'a RefCell<&'io mut Io>);

impl<Io> SharedIo<'_, '_, Io> {
    #[inline]
    fn poll_io<T>(
        &self,
        poll: impl FnOnce(Pin<&mut Io>) -> Poll<std::io::Result<T>>,
    ) -> Poll<std::io::Result<T>>
    where
        Io: Unpin,
    {
        let mut io = self.0.try_borrow_mut().map_err(std::io::Error::other)?;
        poll(Pin::new(&mut **io))
    }
}

impl<Io: AsyncRead + Unpin> AsyncRead for SharedIo<'_, '_, Io> {
    #[inline]
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.poll_io(|io| io.poll_read(cx, buf))
    }
}

impl<Io: AsyncWrite + Unpin> AsyncWrite for SharedIo<'_, '_, Io> {
    #[inline]
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.poll_io(|io| io.poll_write(cx, buf))
    }

    #[inline]
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        self.poll_io(|io| io.poll_write_vectored(cx, bufs))
    }

    #[inline]
    fn is_write_vectored(&self) -> bool {
        self.0.try_borrow().is_ok_and(|io| io.is_write_vectored())
    }

    #[inline]
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.poll_io(|io| io.poll_flush(cx))
    }

    #[inline]
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.poll_io(|io| io.poll_shutdown(cx))
    }
}

/// Waits for `future` for at most `limit`.
#[inline]
#[expect(
    clippy::future_not_send,
    reason = "a connection stays on the thread that accepted it, so its stream and handler need not be `Send`"
)]
pub(super) async fn within<T>(
    limit: Option<Duration>,
    future: impl Future<Output = std::io::Result<T>>,
) -> std::io::Result<T> {
    let Some(limit) = limit else {
        return future.await;
    };
    zincio::time::timeout(limit, future)
        .await
        .unwrap_or_else(|_elapsed| Err(std::io::ErrorKind::TimedOut.into()))
}

/// Reads what the stream has into `read_buf`, and returns how many bytes, with 0 for its end.
#[inline]
pub(super) async fn fill_buf(
    io: &mut (impl AsyncRead + Unpin),
    read_buf: &mut BytesMut,
) -> std::io::Result<usize> {
    if read_buf.capacity() - read_buf.len() < 1024 {
        read_buf.reserve(1024);
    }
    io.read_buf(read_buf).await
}

/// Writes an interim response. If this fails, a part of it can be out already, so nothing may
/// follow on the connection.
///
/// `limit` is how long the client may take nothing of it.
#[expect(
    clippy::future_not_send,
    reason = "a connection stays on the thread that accepted it, so its stream and handler need not be `Send`"
)]
async fn write_interim(
    io: &mut (impl AsyncWrite + Unpin),
    limit: Option<Duration>,
    mut unsent: &[u8],
) -> std::io::Result<()> {
    while !unsent.is_empty() {
        let written = within(limit, io.write(unsent)).await?;
        if written == 0 {
            return Err(std::io::ErrorKind::WriteZero.into());
        }
        unsent = unsent
            .get(written..)
            .ok_or_else(|| std::io::Error::other("the stream took more than it was given"))?;
    }
    within(limit, io.flush()).await
}

#[inline]
#[expect(
    clippy::future_not_send,
    reason = "a connection stays on the thread that accepted it, so its stream and handler need not be `Send`"
)]
pub(super) async fn write_100_continue(
    io: &mut (impl AsyncWrite + Unpin),
    limit: Option<Duration>,
) -> std::io::Result<()> {
    write_interim(io, limit, b"HTTP/1.1 100 Continue\r\n\r\n").await
}

#[inline]
#[expect(
    clippy::future_not_send,
    reason = "a connection stays on the thread that accepted it, so its stream and handler need not be `Send`"
)]
pub(super) async fn write_early_hints(
    io: &mut (impl AsyncWrite + Unpin),
    limit: Option<Duration>,
    headers: HeaderMap,
) -> std::io::Result<()> {
    let mut head = b"HTTP/1.1 103 Early Hints\r\n".to_vec();
    let mut current_header_name = None;
    for (name, value) in headers {
        if let Some(name) = name {
            current_header_name = Some(name);
        }
        if let Some(current_header_name) = &current_header_name {
            head.extend_from_slice(current_header_name.as_str().as_bytes());
            if value.is_empty() {
                head.extend_from_slice(b":\r\n");
                continue;
            }
            head.extend_from_slice(b": ");
            head.extend_from_slice(value.as_bytes());
            head.extend_from_slice(b"\r\n");
        }
    }
    head.extend_from_slice(b"\r\n");

    write_interim(io, limit, &head).await
}
