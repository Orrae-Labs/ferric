//! The copying between the two sides of a tunnel, and when it ends although
//! neither side says so.

use std::cell::Cell;
use std::io;
use std::pin::{Pin, pin};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// How long a tunnel may be silent after one side has ended. The other side
/// often never ends its own, and would hold a connection of the `limit`.
pub(super) const HALF_CLOSED_TIMEOUT: Duration = Duration::from_secs(60);

/// How long a tunnel stays open without a byte in either direction.
#[derive(Clone, Copy, Debug)]
pub(super) struct TunnelLimits {
    /// While both sides are open. `None` for no limit.
    pub idle: Option<Duration>,
    /// After one side has ended.
    pub half_closed: Duration,
}

impl TunnelLimits {
    pub(super) fn new(idle: Option<Duration>) -> Self {
        Self {
            idle,
            half_closed: idle.map_or(HALF_CLOSED_TIMEOUT, |idle| idle.min(HALF_CLOSED_TIMEOUT)),
        }
    }
}

/// Why a tunnel ended without an error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TunnelEnd {
    /// Both sides have ended.
    Closed,
    /// No byte came for as long as the limits allow.
    Silent,
}

/// Why there is no tunnel, or no longer.
#[derive(Debug)]
pub(super) enum TunnelError {
    /// The connection to the backend could not be taken over.
    Backend(hyper::Error),
    /// The connection to the client could not be taken over.
    Client,
    /// One of the two streams failed.
    Copy(io::Error),
}

impl TunnelError {
    pub(super) const fn summary(&self) -> &'static str {
        match self {
            Self::Backend(_) => "Reverse proxy: backend HTTP upgrade failed",
            Self::Client => "Reverse proxy: frontend HTTP upgrade failed",
            Self::Copy(_) => "Reverse proxy: HTTP upgrade tunneling failed",
        }
    }

    pub(super) fn detail(&self) -> Option<String> {
        match self {
            Self::Backend(error) => Some(error.to_string()),
            Self::Client => None,
            Self::Copy(error) => Some(error.to_string()),
        }
    }
}

type Timer = Pin<Box<dyn Future<Output = ()>>>;

/// What both sides of a tunnel have done.
struct Activity {
    last: Cell<Instant>,
    is_half_closed: Cell<bool>,
}

impl Activity {
    fn record(&self) {
        self.last.set(Instant::now());
    }

    fn deadline(&self, limits: TunnelLimits) -> Option<Instant> {
        let limit = if self.is_half_closed.get() {
            Some(limits.half_closed)
        } else {
            limits.idle
        };
        self.last.get().checked_add(limit?)
    }
}

/// One side of a tunnel. It records each byte that it takes or gives.
struct Watched<'a, S> {
    stream: S,
    activity: &'a Activity,
}

impl<S: AsyncRead + Unpin> AsyncRead for Watched<'_, S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let filled = buf.filled().len();
        let has_room = buf.remaining() > 0;
        let poll = Pin::new(&mut this.stream).poll_read(cx, buf);
        if matches!(poll, Poll::Ready(Ok(()))) && has_room {
            if buf.filled().len() == filled {
                this.activity.is_half_closed.set(true);
            }
            this.activity.record();
        }
        poll
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Watched<'_, S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let poll = Pin::new(&mut this.stream).poll_write(cx, buf);
        if matches!(poll, Poll::Ready(Ok(1..))) {
            this.activity.record();
        }
        poll
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }
}

/// Copies in both directions until both sides have ended, one fails, or no byte
/// comes for as long as `limits` allow. Closes both streams.
///
/// # Errors
///
/// Returns the first error of either stream.
#[expect(
    clippy::future_not_send,
    reason = "zincio sockets and timers belong to one thread-per-core runtime and never move between threads"
)]
pub(super) async fn copy_tunnel(
    client: impl AsyncRead + AsyncWrite + Unpin,
    backend: impl AsyncRead + AsyncWrite + Unpin,
    limits: TunnelLimits,
) -> Result<TunnelEnd, TunnelError> {
    let activity = Activity {
        last: Cell::new(Instant::now()),
        is_half_closed: Cell::new(false),
    };
    let mut client = Watched {
        stream: client,
        activity: &activity,
    };
    let mut backend = Watched {
        stream: backend,
        activity: &activity,
    };
    let mut copy = pin!(tokio::io::copy_bidirectional(&mut client, &mut backend));
    // It can be early, because later bytes only move the deadline.
    let mut timer: Option<(Instant, Timer)> = None;
    std::future::poll_fn(|cx| {
        if let Poll::Ready(copied) = copy.as_mut().poll(cx) {
            return Poll::Ready(match copied {
                Ok(_bytes) => Ok(TunnelEnd::Closed),
                Err(error) => Err(TunnelError::Copy(error)),
            });
        }
        loop {
            let Some(deadline) = activity.deadline(limits) else {
                return Poll::Pending;
            };
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Poll::Ready(Ok(TunnelEnd::Silent));
            }
            let (_, sleep) = match &mut timer {
                Some(timer) if timer.0 <= deadline => timer,
                late => late.insert((deadline, Box::pin(zincio::time::sleep(left)))),
            };
            if sleep.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
            timer = None;
        }
    })
    .await
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream, duplex};

    use super::*;

    const SHORT: Duration = Duration::from_millis(300);
    const LONG: Duration = Duration::from_secs(30);

    /// Runs `script` with the far ends of a tunnel, and returns how the tunnel
    /// ended and when.
    fn tunnel<F: Future<Output = (DuplexStream, DuplexStream)> + 'static>(
        limits: TunnelLimits,
        script: impl FnOnce(DuplexStream, DuplexStream) -> F + 'static,
    ) -> (TunnelEnd, Duration) {
        let runtime = zincio::RuntimeBuilder::new()
            .enable_timer(true)
            .build()
            .unwrap();
        runtime.block_on(async move {
            let (client, near_client) = duplex(1024);
            let (backend, near_backend) = duplex(1024);
            let start = Instant::now();
            let copy = async {
                let end = copy_tunnel(near_client, near_backend, limits)
                    .await
                    .unwrap();
                (end, start.elapsed())
            };
            let (end, _open_until_the_end) = tokio::join!(copy, script(client, backend));
            end
        })
    }

    async fn pass(from: &mut DuplexStream, to: &mut DuplexStream) {
        from.write_all(b"x").await.unwrap();
        assert_eq!(to.read_u8().await.unwrap(), b'x');
    }

    // Requirement: a tunnel ends after the idle limit without a byte in either
    // direction, and a byte in one of them starts it anew.
    #[test]
    fn a_silent_tunnel_ends() {
        let limits = TunnelLimits {
            idle: Some(SHORT),
            half_closed: LONG,
        };
        let (end, after) = tunnel(limits, |mut client, mut backend| async move {
            for _ in 0..3 {
                zincio::time::sleep(SHORT / 2).await;
                pass(&mut client, &mut backend).await;
                zincio::time::sleep(SHORT / 2).await;
                pass(&mut backend, &mut client).await;
            }
            (client, backend)
        });
        assert_eq!(end, TunnelEnd::Silent);
        assert!(after >= SHORT * 7 / 2 && after < LONG, "{after:?}");
    }

    // Requirement: once one side has ended, whichever it is, the tunnel ends
    // after the shorter limit, but not while the other side still sends.
    #[test]
    fn a_half_closed_tunnel_ends_once_it_is_silent() {
        for idle in [None, Some(LONG)] {
            for is_client_first in [true, false] {
                let limits = TunnelLimits {
                    idle,
                    half_closed: SHORT,
                };
                let (end, after) = tunnel(limits, move |client, backend| async move {
                    let (mut ended, mut open) = if is_client_first {
                        (client, backend)
                    } else {
                        (backend, client)
                    };
                    // Nothing limits the silence before that.
                    zincio::time::sleep(SHORT * 2).await;
                    ended.shutdown().await.unwrap();
                    for _ in 0..4 {
                        zincio::time::sleep(SHORT / 2).await;
                        pass(&mut open, &mut ended).await;
                    }
                    (ended, open)
                });
                assert_eq!(end, TunnelEnd::Silent, "{idle:?} {is_client_first}");
                assert!(after >= SHORT * 9 / 2 && after < LONG, "{after:?}");
            }
        }
    }

    // Requirement: a tunnel that both sides end is closed at once.
    #[test]
    fn a_tunnel_ends_with_both_sides() {
        let limits = TunnelLimits::new(None);
        let (end, after) = tunnel(limits, |mut client, mut backend| async move {
            client.shutdown().await.unwrap();
            backend.shutdown().await.unwrap();
            (client, backend)
        });
        assert_eq!(end, TunnelEnd::Closed);
        assert!(after < HALF_CLOSED_TIMEOUT, "{after:?}");
    }

    #[test]
    fn the_idle_limit_also_bounds_a_half_closed_tunnel() {
        for (idle, half_closed) in [
            (None, HALF_CLOSED_TIMEOUT),
            (Some(HALF_CLOSED_TIMEOUT * 60), HALF_CLOSED_TIMEOUT),
            (Some(SHORT), SHORT),
        ] {
            assert_eq!(TunnelLimits::new(idle).half_closed, half_closed);
        }
    }
}
