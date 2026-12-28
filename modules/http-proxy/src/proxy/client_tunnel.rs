//! The client side of a tunnel over one stream of HTTP/2.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use zincio_http::Upgraded;

/// How often a write is tried again at once. Usually the task of the stream
/// only has to run once to make room.
const IMMEDIATE_RETRIES: u32 = 8;
const FIRST_DELAY: Duration = Duration::from_millis(1);
const MAX_DELAY: Duration = Duration::from_millis(64);

type Timer = Pin<Box<dyn Future<Output = ()>>>;

/// The stream of a client, made usable for a tunnel.
///
/// FIXME: this works around defects of the upgraded streams in `zincio-http`
/// 0.4.17, and is not needed once they are fixed there:
/// - A write that has to wait is not woken, so the end of a message stays in
///   the proxy until something else happens on the tunnel.
/// - A shutdown discards data that was written, but not sent yet. Dropping the
///   stream sends that data, and then ends the stream too.
pub(super) struct ClientTunnel {
    /// `None` once the backend has ended the tunnel.
    stream: Option<Upgraded>,
    blocked_writes: u32,
    timer: Option<Timer>,
    /// The next delay before a write is tried again.
    delay: Duration,
}

impl ClientTunnel {
    pub(super) const fn new(stream: Upgraded) -> Self {
        Self {
            stream: Some(stream),
            blocked_writes: 0,
            timer: None,
            delay: FIRST_DELAY,
        }
    }
}

impl AsyncRead for ClientTunnel {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let Some(stream) = &mut this.stream else {
            return Poll::Ready(Ok(()));
        };
        Pin::new(stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for ClientTunnel {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let Some(stream) = &mut this.stream else {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        };
        loop {
            if let Poll::Ready(result) = Pin::new(&mut *stream).poll_write(cx, buf) {
                this.blocked_writes = 0;
                this.timer = None;
                this.delay = FIRST_DELAY;
                return Poll::Ready(result);
            }
            this.blocked_writes = this.blocked_writes.saturating_add(1);
            if this.blocked_writes <= IMMEDIATE_RETRIES {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            let delay = this.delay;
            let timer = this
                .timer
                .get_or_insert_with(|| Box::pin(zincio::time::sleep(delay)));
            ready!(timer.as_mut().poll(cx));
            this.timer = None;
            this.delay = delay.saturating_mul(2).min(MAX_DELAY);
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Some(stream) = &mut self.get_mut().stream else {
            return Poll::Ready(Ok(()));
        };
        Pin::new(stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().stream = None;
        Poll::Ready(Ok(()))
    }
}
