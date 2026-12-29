//! The copying between the two sides of a tunnel of a proxy, and when it ends
//! although neither side says so.

use std::cell::Cell;
use std::io;
use std::pin::{Pin, pin};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// How long a tunnel may be silent after one side has ended. The other side
/// often never ends its own, and would hold a connection of the `limit`.
const HALF_CLOSED_TIMEOUT: Duration = Duration::from_secs(60);

/// How long a tunnel stays open without a byte in either direction.
#[derive(Clone, Copy, Debug)]
pub struct TunnelLimits {
    /// While both sides are open. `None` for no limit.
    pub idle: Option<Duration>,
    /// After one side has ended.
    pub half_closed: Duration,
}

impl TunnelLimits {
    /// The limits of a tunnel with this one while both sides are open.
    #[must_use]
    pub fn new(idle: Option<Duration>) -> Self {
        Self {
            idle,
            half_closed: idle.map_or(HALF_CLOSED_TIMEOUT, |idle| idle.min(HALF_CLOSED_TIMEOUT)),
        }
    }
}

/// How a tunnel ended.
#[derive(Debug)]
pub struct TunnelEnd {
    pub cause: EndCause,
    /// The client had ended its side, and the backend stream has taken all of
    /// its data and the end of it. A reset of the backend would then only
    /// destroy what is still on the way (RFC 9110 section 9.3.6).
    pub is_upload_complete: bool,
}

/// Why a tunnel ended.
#[derive(Debug)]
pub enum EndCause {
    /// Both sides have ended.
    Closed,
    /// No byte came for as long as the limits allow.
    Silent,
    /// A stream failed.
    Failed(TunnelFailure),
}

/// The first error in a tunnel.
#[derive(Debug)]
pub struct TunnelFailure {
    /// The side whose stream failed.
    pub side: TunnelSide,
    pub error: io::Error,
}

impl std::fmt::Display for TunnelFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let side = match self.side {
            TunnelSide::Client => "client",
            TunnelSide::Backend => "backend",
        };
        write!(f, "{side} connection: {}", self.error)
    }
}

/// One end of a tunnel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TunnelSide {
    Client,
    Backend,
}

type Timer = Pin<Box<zincio::time::Sleep>>;

/// What both sides of a tunnel have done.
struct Activity {
    last: Cell<Instant>,
    is_half_closed: Cell<bool>,
    is_upload_complete: Cell<bool>,
    /// The side of the last error.
    failed: Cell<TunnelSide>,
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

/// One side of a tunnel. It records each byte that it takes or gives, its end
/// and its errors.
struct Watched<'a, S> {
    stream: S,
    side: TunnelSide,
    activity: &'a Activity,
}

impl<S> Watched<'_, S> {
    fn watch<T>(&self, poll: Poll<io::Result<T>>) -> Poll<io::Result<T>> {
        if matches!(poll, Poll::Ready(Err(_))) {
            self.activity.failed.set(self.side);
        }
        poll
    }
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
        this.watch(poll)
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
        this.watch(poll)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let poll = Pin::new(&mut this.stream).poll_flush(cx);
        this.watch(poll)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let poll = Pin::new(&mut this.stream).poll_shutdown(cx);
        // It comes after all that the other side sent.
        if matches!(poll, Poll::Ready(Ok(()))) && this.side == TunnelSide::Backend {
            this.activity.is_upload_complete.set(true);
        }
        this.watch(poll)
    }
}

/// Copies in both directions until both sides have ended, one fails, or no byte
/// comes for as long as `limits` allow.
///
/// Only [`EndCause::Closed`] is a regular end of the data in both directions.
/// After any other, the caller has to reset the streams that did not get all of
/// it.
#[expect(
    clippy::future_not_send,
    reason = "zincio sockets and timers belong to one thread-per-core runtime and never move between threads"
)]
pub async fn copy_tunnel(
    client: impl AsyncRead + AsyncWrite + Unpin,
    backend: impl AsyncRead + AsyncWrite + Unpin,
    limits: TunnelLimits,
) -> TunnelEnd {
    let activity = Activity {
        last: Cell::new(Instant::now()),
        is_half_closed: Cell::new(false),
        is_upload_complete: Cell::new(false),
        failed: Cell::new(TunnelSide::Client),
    };
    let mut client = Watched {
        stream: client,
        side: TunnelSide::Client,
        activity: &activity,
    };
    let mut backend = Watched {
        stream: backend,
        side: TunnelSide::Backend,
        activity: &activity,
    };
    let mut copy = pin!(tokio::io::copy_bidirectional(&mut client, &mut backend));
    // It can be early, because later bytes only move the deadline.
    let mut timer: Option<(Instant, Timer)> = None;
    let cause = std::future::poll_fn(|cx| {
        if let Poll::Ready(copied) = copy.as_mut().poll(cx) {
            return Poll::Ready(match copied {
                Ok(_bytes) => EndCause::Closed,
                Err(error) => EndCause::Failed(TunnelFailure {
                    side: activity.failed.get(),
                    error,
                }),
            });
        }
        loop {
            let Some(deadline) = activity.deadline(limits) else {
                return Poll::Pending;
            };
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Poll::Ready(EndCause::Silent);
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
    .await;
    TunnelEnd {
        cause,
        is_upload_complete: activity.is_upload_complete.get(),
    }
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
                let end = copy_tunnel(near_client, near_backend, limits).await;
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
        std::assert_matches!(end.cause, EndCause::Silent, "{end:?}");
        assert!(!end.is_upload_complete);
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
                std::assert_matches!(end.cause, EndCause::Silent, "{end:?}");
                assert_eq!(end.is_upload_complete, is_client_first);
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
        std::assert_matches!(end.cause, EndCause::Closed, "{end:?}");
        assert!(end.is_upload_complete);
        assert!(after < HALF_CLOSED_TIMEOUT, "{after:?}");
    }

    // Requirement: the upload is complete only once the backend has all of it, whichever side fails.
    #[test]
    fn a_failure_names_its_side_and_what_became_of_the_upload() {
        for (upload, side, is_complete) in [
            (1, TunnelSide::Client, true),
            // More than the backend takes, which reads nothing.
            (4096, TunnelSide::Client, false),
            (1, TunnelSide::Backend, false),
        ] {
            let (end, _) = tunnel(TunnelLimits::new(None), async move |client, backend| {
                let (mut failing, mut open) = match side {
                    TunnelSide::Client => (client, backend),
                    TunnelSide::Backend => (backend, client),
                };
                if side == TunnelSide::Client {
                    failing.write_all(&vec![0; upload]).await.unwrap();
                }
                drop(failing);
                zincio::time::sleep(SHORT).await;
                open.write_all(b"x").await.unwrap();
                // Both ends are given back.
                (open, duplex(1).0)
            });
            let EndCause::Failed(failure) = &end.cause else {
                panic!("{end:?}");
            };
            assert_eq!(failure.side, side);
            assert_eq!(end.is_upload_complete, is_complete, "{upload} {side:?}");
        }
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
