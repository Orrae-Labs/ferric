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
    /// After one side has ended, or the client has left.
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

#[derive(Debug)]
pub struct TunnelEnd {
    pub cause: EndCause,
    /// The client had ended its side, and the backend stream has taken all of
    /// its data and the end of it. A reset of the backend would then only
    /// destroy what is still on the way (RFC 9110 section 9.3.6).
    pub is_upload_complete: bool,
}

#[derive(Debug)]
pub enum EndCause {
    Closed,
    /// No byte came for as long as the limits allow.
    Silent,
    /// The server stops and does not wait for the tunnel any more.
    Aborted,
    Failed(TunnelFailure),
}

/// The first error in a tunnel.
#[derive(Debug)]
pub struct TunnelFailure {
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TunnelSide {
    Client,
    Backend,
}

trait Clock {
    type Sleep: Future<Output = ()>;

    fn now(&self) -> Instant;

    fn sleep(&self, duration: Duration) -> Self::Sleep;
}

struct RuntimeClock;

impl Clock for RuntimeClock {
    type Sleep = zincio::time::Sleep;

    fn now(&self) -> Instant {
        Instant::now()
    }

    fn sleep(&self, duration: Duration) -> Self::Sleep {
        zincio::time::sleep(duration)
    }
}

/// What both sides of a tunnel have done.
struct Activity<'a, C> {
    clock: &'a C,
    last: Cell<Instant>,
    is_half_closed: Cell<bool>,
    is_upload_complete: Cell<bool>,
    /// The side of the last error.
    failed: Cell<TunnelSide>,
}

impl<C: Clock> Activity<'_, C> {
    fn record(&self) {
        self.last.set(self.clock.now());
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
struct Watched<'a, S, C> {
    stream: S,
    side: TunnelSide,
    activity: &'a Activity<'a, C>,
}

impl<S, C> Watched<'_, S, C> {
    fn watch<T>(&self, poll: Poll<io::Result<T>>) -> Poll<io::Result<T>> {
        if matches!(poll, Poll::Ready(Err(_))) {
            self.activity.failed.set(self.side);
        }
        poll
    }
}

impl<S: AsyncRead + Unpin, C: Clock> AsyncRead for Watched<'_, S, C> {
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

impl<S: AsyncWrite + Unpin, C: Clock> AsyncWrite for Watched<'_, S, C> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let poll = Pin::new(&mut this.stream).poll_write(cx, buf);
        match poll {
            // The copying takes this for an error of its own.
            Poll::Ready(Ok(0)) if !buf.is_empty() => this.activity.failed.set(this.side),
            Poll::Ready(Ok(1..)) => this.activity.record(),
            Poll::Ready(Ok(0) | Err(_)) | Poll::Pending => {}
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

/// Copies in both directions until both sides have ended, one fails, no byte
/// comes for as long as `limits` allow, or the server stops and does not wait any
/// longer.
///
/// While the backend takes nothing, nobody reads from the client, so that its
/// end does not show there. `client_left` tells it. What it had sent before still
/// has the time to arrive.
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
    client_left: impl Future<Output = ()>,
    limits: TunnelLimits,
) -> TunnelEnd {
    let aborted = ferric_core::shutdown::client_work_aborted();
    copy_with_clock(client, backend, client_left, aborted, limits, &RuntimeClock).await
}

#[expect(
    clippy::future_not_send,
    reason = "zincio sockets and timers belong to one thread-per-core runtime and never move between threads"
)]
async fn copy_with_clock<C: Clock>(
    client: impl AsyncRead + AsyncWrite + Unpin,
    backend: impl AsyncRead + AsyncWrite + Unpin,
    client_left: impl Future<Output = ()>,
    aborted: impl Future<Output = ()>,
    limits: TunnelLimits,
    clock: &C,
) -> TunnelEnd {
    let activity = Activity {
        clock,
        last: Cell::new(clock.now()),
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
    let mut client_left = pin!(client_left);
    let mut aborted = pin!(aborted);
    // It can be early, because later bytes only move the deadline.
    let mut timer: Option<(Instant, Pin<Box<C::Sleep>>)> = None;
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
        if aborted.as_mut().poll(cx).is_ready() {
            return Poll::Ready(EndCause::Aborted);
        }
        // Once this is so, it is not polled any more.
        if !activity.is_half_closed.get() && client_left.as_mut().poll(cx).is_ready() {
            activity.is_half_closed.set(true);
            activity.record();
        }
        loop {
            let Some(deadline) = activity.deadline(limits) else {
                return Poll::Pending;
            };
            let left = deadline.saturating_duration_since(clock.now());
            if left.is_zero() {
                return Poll::Ready(EndCause::Silent);
            }
            let (_, sleep) = match &mut timer {
                Some(timer) if timer.0 <= deadline => timer,
                late => late.insert((deadline, Box::pin(clock.sleep(left)))),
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
    use std::future::pending;
    use std::rc::Rc;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::task::{Wake, Waker};

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream, duplex};

    use super::*;

    const SHORT: Duration = Duration::from_millis(300);
    const LONG: Duration = Duration::from_secs(30);

    /// A clock that [`ManualClock::run`] moves on.
    #[derive(Clone)]
    struct ManualClock {
        now: Rc<Cell<Instant>>,
        /// The end of the first sleep to end, among those polled last.
        next_end: Rc<Cell<Option<Instant>>>,
    }

    struct ManualSleep {
        clock: ManualClock,
        end: Instant,
    }

    #[derive(Default)]
    struct WakeFlag(AtomicBool);

    impl Clock for ManualClock {
        type Sleep = ManualSleep;

        fn now(&self) -> Instant {
            self.now.get()
        }

        fn sleep(&self, duration: Duration) -> ManualSleep {
            ManualSleep {
                clock: self.clone(),
                end: self.now() + duration,
            }
        }
    }

    impl Future for ManualSleep {
        type Output = ();

        fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
            if self.clock.now() >= self.end {
                return Poll::Ready(());
            }
            let next_end = &self.clock.next_end;
            next_end.set(Some(
                next_end.get().map_or(self.end, |next| next.min(self.end)),
            ));
            Poll::Pending
        }
    }

    impl Wake for WakeFlag {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::Relaxed);
        }
    }

    impl ManualClock {
        fn new() -> Self {
            Self {
                now: Rc::new(Cell::new(Instant::now())),
                next_end: Rc::default(),
            }
        }

        /// Runs `future`, which has to poll all of its sleeps whenever it is
        /// polled. Time only passes while nothing else is left to do.
        fn run<F: Future>(&self, future: F) -> F::Output {
            let mut future = pin!(future);
            let woken = Arc::new(WakeFlag::default());
            let waker = Waker::from(Arc::clone(&woken));
            loop {
                self.next_end.set(None);
                if let Poll::Ready(output) = future.as_mut().poll(&mut Context::from_waker(&waker))
                {
                    return output;
                }
                if !woken.0.swap(false, Ordering::Relaxed) {
                    self.now.set(self.next_end.get().unwrap());
                }
            }
        }
    }

    /// Runs `script` with the far ends of a tunnel, and returns how the tunnel
    /// ended and when.
    fn tunnel<F: Future<Output = (DuplexStream, DuplexStream)>>(
        limits: TunnelLimits,
        script: impl FnOnce(DuplexStream, DuplexStream, ManualClock) -> F,
    ) -> (TunnelEnd, Duration) {
        let clock = ManualClock::new();
        clock.run(async {
            let (client, near_client) = duplex(1024);
            let (backend, near_backend) = duplex(1024);
            let start = clock.now();
            let copy = async {
                let end = copy_with_clock(
                    near_client,
                    near_backend,
                    pending(),
                    pending(),
                    limits,
                    &clock,
                )
                .await;
                (end, clock.now() - start)
            };
            let (end, _open_until_the_end) =
                tokio::join!(copy, script(client, backend, clock.clone()));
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
        let (end, after) = tunnel(limits, |mut client, mut backend, clock| async move {
            for _ in 0..3 {
                clock.sleep(SHORT / 2).await;
                pass(&mut client, &mut backend).await;
                clock.sleep(SHORT / 2).await;
                pass(&mut backend, &mut client).await;
            }
            (client, backend)
        });
        std::assert_matches!(end.cause, EndCause::Silent, "{end:?}");
        assert!(!end.is_upload_complete);
        assert_eq!(after, SHORT * 4);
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
                let (end, after) = tunnel(limits, move |client, backend, clock| async move {
                    let (mut ended, mut open) = if is_client_first {
                        (client, backend)
                    } else {
                        (backend, client)
                    };
                    // Nothing limits the silence before that.
                    clock.sleep(SHORT * 2).await;
                    ended.shutdown().await.unwrap();
                    for _ in 0..4 {
                        clock.sleep(SHORT / 2).await;
                        pass(&mut open, &mut ended).await;
                    }
                    (ended, open)
                });
                std::assert_matches!(end.cause, EndCause::Silent, "{end:?}");
                assert_eq!(end.is_upload_complete, is_client_first);
                assert_eq!(after, SHORT * 5);
            }
        }
    }

    // Requirement: a tunnel that the server does not wait for any more does not
    // count as closed, so that both sides get a reset.
    #[test]
    fn a_stop_aborts_a_tunnel() {
        let clock = ManualClock::new();
        let (_client, near_client) = duplex(16);
        let (_backend, near_backend) = duplex(16);
        let copy = copy_with_clock(
            near_client,
            near_backend,
            pending(),
            clock.sleep(SHORT),
            TunnelLimits::new(None),
            &clock,
        );
        let end = clock.run(copy);
        std::assert_matches!(end.cause, EndCause::Aborted, "{end:?}");
    }

    // Requirement: a client that has left does not hold a tunnel whose backend
    // takes nothing, but what it has sent arrives as long as the backend takes it.
    #[test]
    fn a_tunnel_of_a_client_that_left_ends_once_it_is_silent() {
        let limits = TunnelLimits {
            idle: None,
            half_closed: SHORT,
        };
        let clock = ManualClock::new();
        let end = clock.run(async {
            let (mut client, near_client) = duplex(1 << 20);
            let (mut backend, near_backend) = duplex(4);
            client.write_all(&vec![7; 1 << 16]).await.unwrap();
            let left = clock.sleep(SHORT * 2);
            let copy = copy_with_clock(near_client, near_backend, left, pending(), limits, &clock);
            let start = clock.now();
            let copy = async { (copy.await, clock.now() - start) };
            let taken = async {
                clock.sleep(SHORT * 2).await;
                let mut taken = [0; 4];
                for _ in 0..4 {
                    clock.sleep(SHORT / 2).await;
                    backend.read_exact(&mut taken).await.unwrap();
                    assert_eq!(taken, [7; 4]);
                }
                backend
            };
            tokio::join!(copy, taken).0
        });
        std::assert_matches!(end.0.cause, EndCause::Silent, "{end:?}");
        assert!(!end.0.is_upload_complete);
        assert_eq!(end.1, SHORT * 5);
    }

    // Requirement: a tunnel that both sides end is closed at once.
    #[test]
    fn a_tunnel_ends_with_both_sides() {
        let limits = TunnelLimits::new(None);
        let (end, after) = tunnel(limits, |mut client, mut backend, _clock| async move {
            client.shutdown().await.unwrap();
            backend.shutdown().await.unwrap();
            (client, backend)
        });
        std::assert_matches!(end.cause, EndCause::Closed, "{end:?}");
        assert!(end.is_upload_complete);
        assert_eq!(after, Duration::ZERO);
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
            let (end, _) = tunnel(
                TunnelLimits::new(None),
                async move |client, backend, clock| {
                    let (mut failing, mut open) = match side {
                        TunnelSide::Client => (client, backend),
                        TunnelSide::Backend => (backend, client),
                    };
                    if side == TunnelSide::Client {
                        failing.write_all(&vec![0; upload]).await.unwrap();
                    }
                    drop(failing);
                    clock.sleep(SHORT).await;
                    open.write_all(b"x").await.unwrap();
                    // Both ends are given back.
                    (open, duplex(1).0)
                },
            );
            let EndCause::Failed(failure) = &end.cause else {
                panic!("{end:?}");
            };
            assert_eq!(failure.side, side);
            assert_eq!(end.is_upload_complete, is_complete, "{upload} {side:?}");
        }
    }

    // Requirement: a failure names the side that takes no more data without an error of its own.
    #[test]
    fn a_side_that_takes_nothing_is_the_one_that_failed() {
        for side in [TunnelSide::Client, TunnelSide::Backend] {
            let mut no_room = [];
            let full = tokio::io::join(tokio::io::empty(), io::Cursor::new(&mut no_room[..]));
            let sending = tokio::io::join(&b"x"[..], tokio::io::sink());
            let clock = ManualClock::new();
            let limits = TunnelLimits::new(None);
            let end = clock.run(async {
                match side {
                    TunnelSide::Client => {
                        copy_with_clock(full, sending, pending(), pending(), limits, &clock).await
                    }
                    TunnelSide::Backend => {
                        copy_with_clock(sending, full, pending(), pending(), limits, &clock).await
                    }
                }
            });
            let EndCause::Failed(failure) = &end.cause else {
                panic!("{end:?}");
            };
            assert_eq!(failure.error.kind(), io::ErrorKind::WriteZero);
            assert_eq!(failure.side, side);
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
