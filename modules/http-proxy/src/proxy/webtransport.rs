//! Relays WebTransport sessions (draft-ietf-webtrans-http3-17) between a client and a
//! backend, which both speak HTTP/3.
//!
//! Each session has a connection to the backend of its own. A connection can then have
//! one session only, for which QUIC does all of the flow control.

use std::cell::Cell;
use std::future::poll_fn;
use std::io;
use std::pin::{Pin, pin};
use std::rc::Rc;
use std::task::{Context, Poll, ready};
use std::time::Instant;

use bytes::Bytes;
use ferric_http::tunnel::{EndCause, TunnelEnd, TunnelFailure, TunnelLimits, TunnelSide};
use futures_util::StreamExt as _;
use futures_util::future::LocalBoxFuture;
use futures_util::stream::FuturesUnordered;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use zincio_http::{
    TransportError, WebTransport, WebTransportOffer, WebTransportStream, WebTransportStreamKind,
    is_webtransport,
};

use super::ext_connect::tunnel_protocol;

/// `WT_CLOSE_SESSION` (section 6).
const CLOSE_SESSION: u64 = 0x2843;

/// The code of an application and a message of up to 1024 bytes.
const CLOSE_SESSION_LENGTHS: std::ops::RangeInclusive<u64> = 4..=4 + 1024;

/// `WT_MAX_DATA`, `WT_MAX_STREAMS`, `WT_DATA_BLOCKED` and `WT_STREAMS_BLOCKED` (section
/// 5.6) are between two neighbours. Without flow control they mean nothing.
const FLOW_CONTROL: [u64; 6] = [
    0x190b_4d3d,
    0x190b_4d3f,
    0x190b_4d40,
    0x190b_4d41,
    0x190b_4d43,
    0x190b_4d44,
];

/// `WT_MAX_STREAM_DATA` and `WT_STREAM_DATA_BLOCKED`, which HTTP/3 leaves to QUIC (section
/// 5.4).
const PROHIBITED: [u64; 2] = [0x190b_4d3e, 0x190b_4d42];

/// How much of the capsules is read at once. There are only a few in a session.
const CAPSULE_BUFFER: usize = 1024;

/// How many datagrams go one way until the streams get their turn.
const DATAGRAMS_PER_TURN: usize = 64;

/// Whether a request asks for a session over HTTP/3.
pub(super) fn asks_for_session<B>(request: &http::Request<B>) -> bool {
    request.version() == http::Version::HTTP_3
        && tunnel_protocol(request.method(), request.version(), request.headers())
            .is_some_and(|protocol| protocol.to_str().is_ok_and(is_webtransport))
}

/// Both ends of a session.
pub(super) struct Sessions {
    client: WebTransport,
    backend: WebTransport,
}

impl Sessions {
    /// Takes them out of the request and the response.
    pub(super) fn take(request: &http::Extensions, response: &http::Extensions) -> Option<Self> {
        let take = |extensions: &http::Extensions| extensions.get::<WebTransportOffer>()?.take();
        Some(Self {
            client: take(request)?,
            backend: take(response)?,
        })
    }
}

/// When something last went through a session.
type LastActivity = Rc<Cell<Instant>>;

/// Relays everything of a session until it ends or is silent for longer than `limits`
/// allow. `client` and `backend` are the tunnels of its `CONNECT` requests.
#[expect(
    clippy::future_not_send,
    reason = "zincio sockets and timers belong to one thread-per-core runtime and never move between threads"
)]
pub(super) async fn relay(
    sessions: Sessions,
    client: impl AsyncRead + AsyncWrite + Unpin,
    backend: impl AsyncRead + AsyncWrite + Unpin,
    client_left: impl Future<Output = ()>,
    limits: TunnelLimits,
) -> TunnelEnd {
    let activity: LastActivity = Rc::new(Cell::new(Instant::now()));
    let (client_reader, client_writer) = tokio::io::split(client);
    let (backend_reader, backend_writer) = tokio::io::split(backend);
    let mut upload = pin!(relay_capsules(
        (client_reader, TunnelSide::Client),
        (backend_writer, TunnelSide::Backend),
        &activity,
    ));
    let mut download = pin!(relay_capsules(
        (backend_reader, TunnelSide::Backend),
        (client_writer, TunnelSide::Client),
        &activity,
    ));
    let mut client_left = pin!(client_left);
    let mut aborted = pin!(ferric_core::shutdown::client_work_aborted());
    let (mut has_uploaded, mut has_downloaded) = (false, false);
    // Its drop ends all streams of the session.
    let mut traffic = Some(Traffic {
        sessions,
        streams: FuturesUnordered::new(),
        activity: Rc::clone(&activity),
    });
    let mut timer: Option<(Instant, Pin<Box<zincio::time::Sleep>>)> = None;
    let cause = poll_fn(|cx| {
        if aborted.as_mut().poll(cx).is_ready() {
            return Poll::Ready(EndCause::Aborted);
        }
        // The session is over as soon as one side closes it (section 6).
        if !has_uploaded && let Poll::Ready(end) = upload.as_mut().poll(cx) {
            if let Err(failure) = end {
                return Poll::Ready(EndCause::Failed(failure));
            }
            has_uploaded = true;
            traffic = None;
        }
        if !has_downloaded && let Poll::Ready(end) = download.as_mut().poll(cx) {
            if let Err(failure) = end {
                return Poll::Ready(EndCause::Failed(failure));
            }
            has_downloaded = true;
            traffic = None;
        }
        if has_uploaded && has_downloaded {
            return Poll::Ready(EndCause::Closed);
        }
        if let Some(open) = &mut traffic {
            // The tunnels tell why a connection ended.
            let is_over = client_left.as_mut().poll(cx).is_ready() || open.poll(cx).is_ready();
            if is_over {
                traffic = None;
                activity.set(Instant::now());
            }
        }
        let limit = if traffic.is_some() {
            limits.idle
        } else {
            Some(limits.half_closed)
        };
        loop {
            let Some(deadline) = limit.and_then(|limit| activity.get().checked_add(limit)) else {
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
        is_upload_complete: has_uploaded,
    }
}

/// The side whose capsules ended the session because they are not valid.
pub(super) fn malformed_side(end: &TunnelEnd) -> Option<TunnelSide> {
    match &end.cause {
        EndCause::Failed(failure) if failure.error.get_ref()?.is::<InvalidCapsule>() => {
            Some(failure.side)
        }
        EndCause::Failed(_) | EndCause::Closed | EndCause::Silent | EndCause::Aborted => None,
    }
}

/// The streams and datagrams of a session.
struct Traffic {
    sessions: Sessions,
    streams: FuturesUnordered<LocalBoxFuture<'static, ()>>,
    activity: LastActivity,
}

impl Traffic {
    /// Is ready when one of the connections has ended.
    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let Sessions { client, backend } = &mut self.sessions;
        for is_upload in [true, false] {
            let (from, to) = if is_upload {
                (&mut *client, &*backend)
            } else {
                (&mut *backend, &*client)
            };
            while let Poll::Ready(stream) = from.poll_accept(cx) {
                self.activity.set(Instant::now());
                let opening = to.open(stream.kind());
                let activity = Rc::clone(&self.activity);
                self.streams
                    .push(Box::pin(relay_stream(stream, opening, activity)));
            }
            if poll_datagrams(from, to, &self.activity, cx).is_ready() {
                return Poll::Ready(());
            }
        }
        while self.streams.poll_next_unpin(cx) == Poll::Ready(Some(())) {}
        Poll::Pending
    }
}

/// Passes on the datagrams that have come. Is ready when the connection has ended.
fn poll_datagrams(
    from: &mut WebTransport,
    to: &WebTransport,
    activity: &Cell<Instant>,
    cx: &mut Context<'_>,
) -> Poll<()> {
    for _ in 0..DATAGRAMS_PER_TURN {
        let Ok(datagram) = ready!(from.poll_datagram(cx)) else {
            return Poll::Ready(());
        };
        activity.set(Instant::now());
        to.send_datagram(&datagram);
    }
    // More may be there.
    cx.waker().wake_by_ref();
    Poll::Pending
}

/// Relays a stream that one side has opened to one that `opening` opens on the other.
#[expect(
    clippy::future_not_send,
    reason = "the activity belongs to the task of the session"
)]
async fn relay_stream(
    mut from: WebTransportStream,
    opening: impl Future<Output = Result<WebTransportStream, TransportError>>,
    activity: LastActivity,
) {
    let mut to = match opening.await {
        Ok(to) => to,
        Err(TransportError::Stopped { code }) => {
            from.stop(code);
            return;
        }
        // The connection has ended, and with it the session.
        Err(_) => return,
    };
    let mut there = Direction::Reading;
    let mut back = match from.kind() {
        WebTransportStreamKind::Bidirectional => Direction::Reading,
        WebTransportStreamKind::Unidirectional => Direction::Ended,
    };
    poll_fn(|cx| {
        let there = there.poll_copy(&mut from, &mut to, &activity, cx);
        let back = back.poll_copy(&mut to, &mut from, &activity, cx);
        if there.is_ready() && back.is_ready() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
}

/// One direction of a stream.
enum Direction {
    Reading,
    /// What was read and is not written yet.
    Writing(Bytes),
    Ended,
}

impl Direction {
    /// Copies until the end, and passes on how either side ends it.
    fn poll_copy(
        &mut self,
        from: &mut WebTransportStream,
        to: &mut WebTransportStream,
        activity: &Cell<Instant>,
        cx: &mut Context<'_>,
    ) -> Poll<()> {
        loop {
            let written = match self {
                Self::Ended => return Poll::Ready(()),
                Self::Writing(data) => {
                    let written = ready!(to.poll_send(cx, data));
                    activity.set(Instant::now());
                    written
                }
                Self::Reading => match to.poll_stopped(cx) {
                    Poll::Ready(stopped) => stopped,
                    Poll::Pending => Ok(()),
                },
            };
            *self = match written {
                Ok(()) => {
                    *self = Self::Reading;
                    ready!(Self::poll_read(from, to, cx))
                }
                Err(error) => {
                    if let TransportError::Stopped { code } = error {
                        from.stop(code);
                    }
                    Self::Ended
                }
            };
        }
    }

    fn poll_read(
        from: &mut WebTransportStream,
        to: &mut WebTransportStream,
        cx: &mut Context<'_>,
    ) -> Poll<Self> {
        match ready!(from.poll_receive(cx)) {
            Ok(Some(data)) => return Poll::Ready(Self::Writing(data)),
            Ok(None) => to.finish(),
            Err(TransportError::Reset { code }) => to.reset(code),
            // The connection has ended. The drop of `to` resets it.
            Err(_) => {}
        }
        Poll::Ready(Self::Ended)
    }
}

/// Copies the capsules of one side to the other, up to the end of the session.
#[expect(
    clippy::future_not_send,
    reason = "zincio sockets belong to one thread-per-core runtime and never move between threads"
)]
async fn relay_capsules(
    (mut from, from_side): (impl AsyncRead + Unpin, TunnelSide),
    (mut to, to_side): (impl AsyncWrite + Unpin, TunnelSide),
    activity: &Cell<Instant>,
) -> Result<(), TunnelFailure> {
    let read_failure = |error| TunnelFailure {
        side: from_side,
        error,
    };
    let write_failure = |error| TunnelFailure {
        side: to_side,
        error,
    };
    let mut capsules = Capsules::default();
    let mut buffer = [0; CAPSULE_BUFFER];
    let mut passed_on = Vec::new();
    while !capsules.is_session_closed() {
        let length = from.read(&mut buffer).await.map_err(read_failure)?;
        activity.set(Instant::now());
        let input = buffer.get(..length).unwrap_or_default();
        if input.is_empty() {
            capsules.end().map_err(read_failure)?;
            break;
        }
        passed_on.clear();
        capsules
            .filter(input, &mut passed_on)
            .map_err(read_failure)?;
        to.write_all(&passed_on).await.map_err(write_failure)?;
    }
    to.shutdown().await.map_err(write_failure)
}

/// What becomes of a capsule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fate {
    PassedOn,
    Dropped,
    ClosesSession,
}

#[derive(Debug, Default)]
enum CapsuleState {
    /// At the type or length, or before the next capsule.
    #[default]
    Head,
    Payload {
        fate: Fate,
        left: u64,
    },
    SessionClosed,
}

/// Reads capsules (RFC 9297 section 3.2) as they come, without keeping their content.
#[derive(Debug, Default)]
struct Capsules {
    state: CapsuleState,
    /// What has come of the type and length, at most 16 bytes.
    head: Vec<u8>,
}

impl Capsules {
    const fn is_session_closed(&self) -> bool {
        matches!(self.state, CapsuleState::SessionClosed)
    }

    /// Checks that the data does not end within a capsule.
    fn end(&self) -> io::Result<()> {
        if matches!(self.state, CapsuleState::Head) && self.head.is_empty() {
            Ok(())
        } else {
            Err(invalid("the session ended within a capsule"))
        }
    }

    /// Appends what the other side has to get of `input` to `passed_on`.
    fn filter(&mut self, mut input: &[u8], passed_on: &mut Vec<u8>) -> io::Result<()> {
        while let Some((&first, rest)) = input.split_first() {
            match &mut self.state {
                CapsuleState::SessionClosed => {
                    return Err(invalid("data came after the end of the session"));
                }
                CapsuleState::Head => {
                    input = rest;
                    self.head.push(first);
                    let Some((kind, length)) = parse_head(&self.head) else {
                        continue;
                    };
                    let fate = fate(kind, length)?;
                    if fate != Fate::Dropped {
                        passed_on.extend_from_slice(&self.head);
                    }
                    self.head.clear();
                    self.state = CapsuleState::Payload { fate, left: length };
                }
                CapsuleState::Payload { fate, left } => {
                    let length =
                        usize::try_from(*left).map_or(input.len(), |left| left.min(input.len()));
                    let (payload, rest) = input.split_at(length);
                    if *fate != Fate::Dropped {
                        passed_on.extend_from_slice(payload);
                    }
                    *left -= ferric_core::cast::usize_to_u64(length);
                    input = rest;
                }
            }
            if let CapsuleState::Payload { fate, left: 0 } = self.state {
                self.state = if fate == Fate::ClosesSession {
                    CapsuleState::SessionClosed
                } else {
                    CapsuleState::Head
                };
            }
        }
        Ok(())
    }
}

fn fate(kind: u64, length: u64) -> io::Result<Fate> {
    if PROHIBITED.contains(&kind) {
        return Err(invalid("a capsule is not allowed over HTTP/3"));
    }
    if kind == CLOSE_SESSION {
        return if CLOSE_SESSION_LENGTHS.contains(&length) {
            Ok(Fate::ClosesSession)
        } else {
            Err(invalid("a capsule has an invalid length"))
        };
    }
    Ok(if FLOW_CONTROL.contains(&kind) {
        Fate::Dropped
    } else {
        // Also those that Ferric does not know (RFC 9297 section 3.2).
        Fate::PassedOn
    })
}

/// What is wrong with the capsules of a side.
#[derive(Debug)]
struct InvalidCapsule(&'static str);

impl std::fmt::Display for InvalidCapsule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for InvalidCapsule {}

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, InvalidCapsule(reason))
}

/// The type and length of a capsule, once both are there.
fn parse_head(head: &[u8]) -> Option<(u64, u64)> {
    let (kind, rest) = parse_varint(head)?;
    let (length, _) = parse_varint(rest)?;
    Some((kind, length))
}

/// A variable-length integer (RFC 9000 section 16), and what follows it.
fn parse_varint(bytes: &[u8]) -> Option<(u64, &[u8])> {
    let first = *bytes.first()?;
    let (integer, rest) = bytes.split_at_checked(1 << (first >> 6))?;
    let value = integer
        .iter()
        .skip(1)
        .fold(u64::from(first & 0x3f), |value, &byte| {
            (value << 8) | u64::from(byte)
        });
    Some((value, rest))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `WT_CLOSE_SESSION` with code 7 and the message `bye`.
    const CLOSE: &[u8] = b"\x68\x43\x07\0\0\0\x07bye";
    /// `WT_DRAIN_SESSION`.
    const DRAIN: &[u8] = b"\x80\0\x78\xae\0";
    /// `WT_MAX_DATA` with the value 9.
    const MAX_DATA: &[u8] = b"\x99\x0b\x4d\x3d\x01\x09";

    /// Filters `input` in pieces of `size`.
    fn filter(input: &[u8], size: usize) -> io::Result<(Vec<u8>, Capsules)> {
        let mut capsules = Capsules::default();
        let mut passed_on = Vec::new();
        for piece in input.chunks(size) {
            capsules.filter(piece, &mut passed_on)?;
        }
        Ok((passed_on, capsules))
    }

    // Requirement: a proxy passes on all capsules (RFC 9297 section 3.2) but those of the
    // flow control, which are for one connection only (section 5.6).
    #[test]
    fn only_flow_control_is_dropped() {
        let unknown = b"\x17\x03abc";
        let input = [DRAIN, MAX_DATA, unknown, MAX_DATA, CLOSE].concat();
        for size in 1..=input.len() {
            let (passed_on, capsules) = filter(&input, size).unwrap();
            assert_eq!(passed_on, [DRAIN, unknown, CLOSE].concat());
            assert!(capsules.is_session_closed());
        }
    }

    // Requirement: malformed capsules end the session (RFC 9297 section 3.3), and so does
    // anything after its end (section 6).
    #[test]
    fn malformed_capsules_are_errors() {
        for input in [
            &[CLOSE, b"\0"].concat()[..],
            b"\x68\x43\x03\0\0\0",
            b"\x68\x43\x44\x05\0\0\0\0",
            b"\x99\x0b\x4d\x3e\x01\x09",
            b"\x99\x0b\x4d\x42\x01\x09",
        ] {
            assert!(filter(input, 100).is_err(), "{input:?}");
        }
        for (input, is_whole) in [
            (&b""[..], true),
            (DRAIN, true),
            (b"\x17\x03ab", false),
            (b"\x68", false),
        ] {
            let (_, capsules) = filter(input, 100).unwrap();
            assert_eq!(capsules.end().is_ok(), is_whole, "{input:?}");
        }
    }
}
