//! WebTransport over HTTP/3 (draft-ietf-webtrans-http3-17, and what differs from it in
//! draft-ietf-webtrans-http3-02, the version of Chrome 158).
//!
//! A connection has one session at a time. Flow control of sessions is therefore
//! not needed, and this endpoint does not offer it (Sections 5.1 and 5.2): the
//! limits of QUIC apply. The stream of the `CONNECT` request is an ordinary
//! tunnel, whose capsules are the business of the application.

use std::collections::VecDeque;
use std::future::poll_fn;
use std::sync::Arc;
use std::task::{Context, Poll, Waker, ready};

use bytes::{Buf as _, Bytes, BytesMut};
use http::{HeaderMap, HeaderName, HeaderValue};
use parking_lot::Mutex;
use tokio::sync::watch;

use crate::Protocol;
use crate::h3::error::{H3Error, TransportError};
use crate::h3::frame::{parse_varint, write_varint};
use crate::h3::settings::{PeerSettings, WebTransportVersions};
use crate::h3::stream::SharedCodecs;
use crate::h3::transport::{self, BidiStream, RecvStream, SendStream, UniStream};
use crate::h3::{ConnResetState, Role, is_request_stream};

/// The `:protocol` of a `CONNECT` request that asks for a session (Section 9.1).
pub const WEBTRANSPORT_PROTOCOL: &str = "webtransport-h3";
/// The same in draft-ietf-webtrans-http3-02 (Section 3.3).
const DRAFT02_PROTOCOL: &str = "webtransport";

/// The header with which a client offers draft-ietf-webtrans-http3-02 (Section 6).
const DRAFT02_OFFER: HeaderName = HeaderName::from_static("sec-webtransport-http3-draft02");
/// The header with which a server selects a version (Section 6 of the same).
const SELECTED_DRAFT: HeaderName = HeaderName::from_static("sec-webtransport-http3-draft");
const DRAFT02: HeaderValue = HeaderValue::from_static("draft02");

/// The version of a session. It belongs to one connection, so a proxy can have another one
/// on each side.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Version {
    Draft17,
    Draft02,
}

impl Version {
    /// The version of a `CONNECT` request with this `:protocol`, if it asks for a session.
    pub(super) fn from_protocol(protocol: &str) -> Option<Self> {
        match protocol {
            WEBTRANSPORT_PROTOCOL => Some(Self::Draft17),
            DRAFT02_PROTOCOL => Some(Self::Draft02),
            _ => None,
        }
    }

    pub(super) fn protocol(self) -> Protocol {
        Protocol::from_static(match self {
            Self::Draft17 => WEBTRANSPORT_PROTOCOL,
            Self::Draft02 => DRAFT02_PROTOCOL,
        })
    }

    /// Sets the headers of a request that are about the version.
    pub(super) fn offer(self, headers: &mut HeaderMap) {
        headers.remove(DRAFT02_OFFER);
        match self {
            Self::Draft17 => {}
            Self::Draft02 => {
                headers.insert(DRAFT02_OFFER, HeaderValue::from_static("1"));
            }
        }
    }

    /// Sets the headers of a successful response that are about the version.
    pub(super) fn select(self, headers: &mut HeaderMap) {
        Self::remove_selected(headers);
        match self {
            Self::Draft17 => {}
            Self::Draft02 => {
                headers.insert(SELECTED_DRAFT, DRAFT02);
            }
        }
    }

    pub(super) fn remove_selected(headers: &mut HeaderMap) {
        headers.remove(SELECTED_DRAFT);
    }
}

/// Whether a `CONNECT` request with this `:protocol` asks for a WebTransport session, in any
/// version that this crate supports.
#[must_use]
pub fn is_webtransport(protocol: &str) -> bool {
    Version::from_protocol(protocol).is_some()
}

/// The type of a unidirectional stream of a session (Section 4.2).
pub(super) const STREAM_TYPE_WEBTRANSPORT: u64 = 0x54;
/// The first value on a bidirectional stream of a session (Section 4.3). As the
/// type of a frame it is reserved.
pub(super) const WEBTRANSPORT_SIGNAL: u64 = 0x41;

/// `WT_BUFFERED_STREAM_REJECTED` (Section 9.5).
const BUFFERED_STREAM_REJECTED: u64 = 0x3994_bd84;
/// `WT_SESSION_GONE` (Section 9.5).
const SESSION_GONE: u64 = 0x170d_7b68;
/// `H3_DATAGRAM_ERROR` (RFC 9297 Section 5.2).
const DATAGRAM_ERROR: u64 = 0x33;

/// The largest quarter stream ID (RFC 9297 Section 2.1).
const MAX_QUARTER_STREAM_ID: u64 = (1 << 60) - 1;

/// How many streams can wait for their session to accept them. What the peer
/// sends on them waits in the windows of QUIC.
const MAX_WAITING_STREAMS: usize = 256;

/// Either kind of QUIC stream.
enum RawStream {
    Bidi(Box<dyn BidiStream>),
    Uni(Box<dyn UniStream>),
}

impl RawStream {
    fn recv(&mut self) -> &mut dyn RecvStream {
        match self {
            Self::Bidi(stream) => stream.as_mut(),
            Self::Uni(stream) => stream.as_mut(),
        }
    }

    fn send(&mut self) -> &mut dyn SendStream {
        match self {
            Self::Bidi(stream) => stream.as_mut(),
            Self::Uni(stream) => stream.as_mut(),
        }
    }
}

/// A stream of the peer that no session has accepted yet.
struct WaitingStream {
    stream: RawStream,
    /// What was read of it, without the parts of its header that are known.
    unread: BytesMut,
    /// Whether the header starts with [`WEBTRANSPORT_SIGNAL`].
    awaits_signal: bool,
    session_id: Option<u64>,
}

/// Why a stream cannot belong to a session.
enum HeaderError {
    /// It ended before its header did.
    Incomplete,
    /// The connection has to end with this error.
    Violation(H3Error),
}

impl WaitingStream {
    /// Reads the header up to the session ID.
    fn poll_session_id(&mut self, cx: &mut Context<'_>) -> Poll<Result<u64, HeaderError>> {
        loop {
            if let Some(id) = self.session_id {
                return Poll::Ready(Ok(id));
            }
            if let Some((value, length)) = parse_varint(&self.unread) {
                self.unread.advance(length);
                if self.awaits_signal {
                    if value != WEBTRANSPORT_SIGNAL {
                        return Poll::Ready(Err(HeaderError::Violation(H3Error::StreamCreation)));
                    }
                    self.awaits_signal = false;
                } else if is_request_stream(value) {
                    self.session_id = Some(value);
                } else {
                    return Poll::Ready(Err(HeaderError::Violation(H3Error::Id)));
                }
                continue;
            }
            match ready!(self.stream.recv().poll_recv(cx)) {
                Ok(Some(data)) => self.unread.extend_from_slice(&data),
                Ok(None) | Err(_) => return Poll::Ready(Err(HeaderError::Incomplete)),
            }
        }
    }

    /// Refuses both directions.
    fn reject(mut self, code: u64) {
        let mut cx = Context::from_waker(Waker::noop());
        if matches!(self.stream, RawStream::Bidi(_)) {
            // Fails only on a stream that has ended already.
            let _already_ended = self.stream.send().poll_reset(&mut cx, code);
        }
        let _already_ended = self.stream.send().poll_stop_sending(&mut cx, code);
    }
}

#[derive(Default)]
struct State {
    /// The open session.
    open: Option<u64>,
    /// The last session that has ended or was refused.
    over: Option<u64>,
    waiting: VecDeque<WaitingStream>,
    /// Wakes the open session when a stream comes.
    waker: Option<Waker>,
}

impl State {
    fn is_over(&self, id: u64) -> bool {
        self.open != Some(id) && self.over.is_some_and(|over| id <= over)
    }
}

/// What the sessions of a connection share with its driver.
pub(super) struct Sessions {
    transport: Arc<dyn transport::WebTransport>,
    conn_state: Arc<Mutex<ConnResetState>>,
    codecs: Arc<SharedCodecs>,
    role: Role,
    state: Mutex<State>,
    /// What the peer supports, once its settings have come.
    support: watch::Sender<Option<WebTransportVersions>>,
}

/// Why a session cannot begin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Refusal {
    /// The connection has an open session (Section 5.2).
    Busy,
    /// The peer lacks something that WebTransport needs (Section 3.1).
    Unsupported,
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Busy => "the connection already has a WebTransport session",
            Self::Unsupported => "the settings of the client do not allow WebTransport",
        })
    }
}

impl Sessions {
    pub(super) fn new(
        transport: Arc<dyn transport::WebTransport>,
        conn_state: Arc<Mutex<ConnResetState>>,
        codecs: Arc<SharedCodecs>,
        role: Role,
    ) -> Arc<Self> {
        Arc::new(Self {
            transport,
            conn_state,
            codecs,
            role,
            state: Mutex::default(),
            support: watch::Sender::default(),
        })
    }

    /// Takes the settings of the peer (Section 3.1).
    pub(super) fn apply_settings(&self, peer: &PeerSettings) {
        let has_datagrams = peer.datagrams() && self.transport.has_datagrams();
        let versions = peer.webtransport();
        let is_server_ready =
            self.role == Role::Server || (versions.draft17 && peer.enable_connect_protocol());
        self.support.send_replace(Some(WebTransportVersions {
            draft17: has_datagrams && is_server_ready && self.transport.has_reliable_resets(),
            // Implies the extended CONNECT (draft-ietf-webtrans-http3-02 Section 3.2).
            draft02: has_datagrams && versions.draft02,
        }));
    }

    /// The newest version that the peer supports. There is none before its settings come.
    pub(super) fn newest_version(&self) -> Option<Version> {
        let support = (*self.support.borrow())?;
        if support.draft17 {
            Some(Version::Draft17)
        } else {
            support.draft02.then_some(Version::Draft02)
        }
    }

    fn supports(&self, version: Version) -> bool {
        let support = *self.support.borrow();
        support.is_some_and(|support| match version {
            Version::Draft17 => support.draft17,
            Version::Draft02 => support.draft02,
        })
    }

    pub(super) async fn wait_for_settings(&self) {
        let mut support = self.support.subscribe();
        // The sender lives as long as `self`.
        let _known = support.wait_for(Option::is_some).await;
    }

    /// Begins the session of the `CONNECT` stream `id`. Its streams get `priority`.
    pub(super) fn begin(
        self: &Arc<Self>,
        id: u64,
        version: Version,
        priority: i32,
    ) -> Result<WebTransport, Refusal> {
        let refusal = if !self.supports(version) {
            Some(Refusal::Unsupported)
        } else if *self.state.lock().open.get_or_insert(id) == id {
            None
        } else {
            Some(Refusal::Busy)
        };
        if let Some(refusal) = refusal {
            // Its streams can still come, and would take the place of others.
            let mut state = self.state.lock();
            state.over = state.over.max(Some(id));
            drop(state);
            self.reject_waiting(|session| session == id);
            return Err(refusal);
        }
        Ok(WebTransport {
            id,
            sessions: Arc::clone(self),
            priority,
            next_datagram: None,
        })
    }

    /// Takes a unidirectional stream whose type is read.
    pub(super) fn add_uni(&self, stream: Box<dyn UniStream>, unread: BytesMut) {
        self.add(RawStream::Uni(stream), unread, false);
    }

    /// Takes a bidirectional stream, from the start or after the signal.
    pub(super) fn add_bidi(
        &self,
        stream: Box<dyn BidiStream>,
        unread: BytesMut,
        awaits_signal: bool,
    ) {
        self.add(RawStream::Bidi(stream), unread, awaits_signal);
    }

    fn add(&self, stream: RawStream, unread: BytesMut, awaits_signal: bool) {
        let mut stream = WaitingStream {
            stream,
            unread,
            awaits_signal,
            session_id: None,
        };
        // Mostly the header has come with the stream. If not, the open session waits
        // for the rest.
        let mut cx = Context::from_waker(Waker::noop());
        let id = match stream.poll_session_id(&mut cx) {
            Poll::Ready(Ok(id)) => Some(id),
            Poll::Ready(Err(error)) => {
                self.report(&error);
                return;
            }
            Poll::Pending => None,
        };
        let mut state = self.state.lock();
        if id.is_some_and(|id| state.is_over(id)) {
            drop(state);
            stream.reject(SESSION_GONE);
        } else if state.waiting.len() >= MAX_WAITING_STREAMS {
            drop(state);
            stream.reject(BUFFERED_STREAM_REJECTED);
        } else {
            state.waiting.push_back(stream);
            let waker = state.waker.take();
            drop(state);
            if let Some(waker) = waker {
                waker.wake();
            }
        }
    }

    fn report(&self, error: &HeaderError) {
        if let HeaderError::Violation(error) = error {
            self.close_connection(error.code());
        }
    }

    /// Lets the driver close the connection with an error.
    fn close_connection(&self, code: u64) {
        self.conn_state.lock().close_code = Some(code);
        self.codecs.wake_driver();
    }

    /// The next stream of the session `id`.
    fn poll_accept(&self, id: u64, cx: &mut Context<'_>) -> Poll<WebTransportStream> {
        let mut state = self.state.lock();
        let over = state.over;
        let mut index = 0;
        while let Some(stream) = state.waiting.get_mut(index) {
            let session_id = stream.poll_session_id(cx);
            let is_for_later = match &session_id {
                Poll::Pending => true,
                Poll::Ready(Ok(other)) => *other > id && Some(*other) > over,
                Poll::Ready(Err(_)) => false,
            };
            if is_for_later {
                index += 1;
                continue;
            }
            let Some(stream) = state.waiting.remove(index) else {
                break;
            };
            match session_id {
                Poll::Ready(Ok(other)) if other == id => {
                    return Poll::Ready(WebTransportStream::accepted(stream));
                }
                Poll::Ready(Ok(_)) => stream.reject(SESSION_GONE),
                Poll::Ready(Err(error)) => self.report(&error),
                Poll::Pending => {}
            }
        }
        state.waker = Some(cx.waker().clone());
        Poll::Pending
    }

    /// Ends the session `id`, with the streams that it has not accepted.
    fn end(&self, id: u64) {
        let mut state = self.state.lock();
        state.open = None;
        state.over = state.over.max(Some(id));
        state.waker = None;
        drop(state);
        self.reject_waiting(|session| session <= id);
    }

    /// Refuses the streams whose session is one of those.
    fn reject_waiting(&self, is_gone: impl Fn(u64) -> bool) {
        let mut state = self.state.lock();
        let (gone, waiting) = std::mem::take(&mut state.waiting)
            .into_iter()
            .partition::<VecDeque<_>, _>(|stream| stream.session_id.is_some_and(&is_gone));
        state.waiting = waiting;
        drop(state);
        for stream in gone {
            stream.reject(SESSION_GONE);
        }
    }
}

/// An open WebTransport session.
///
/// Its end is that of its `CONNECT` stream, so drop the session and its streams with the
/// tunnel of the request, and end the tunnel with them. A stream that is dropped before
/// its end is reset with `WT_SESSION_GONE`.
pub struct WebTransport {
    id: u64,
    sessions: Arc<Sessions>,
    /// That of its streams, for the transport.
    priority: i32,
    next_datagram: Option<transport::ReadingDatagram>,
}

impl WebTransport {
    /// The next stream that the peer opens.
    pub fn poll_accept(&self, cx: &mut Context<'_>) -> Poll<WebTransportStream> {
        let mut stream = ready!(self.sessions.poll_accept(self.id, cx));
        stream.stream.send().set_priority(self.priority);
        Poll::Ready(stream)
    }

    /// Opens a stream as soon as the peer allows one more.
    ///
    /// # Errors
    ///
    /// Fails if the connection ends, or the peer does not want the stream.
    pub fn open(
        &self,
        kind: WebTransportStreamKind,
    ) -> impl Future<Output = Result<WebTransportStream, TransportError>> + Send + use<> {
        let transport = Arc::clone(&self.sessions.transport);
        let id = self.id;
        let priority = self.priority;
        async move {
            let (stream, start) = match kind {
                WebTransportStreamKind::Bidirectional => (
                    RawStream::Bidi(transport.open_bidi().await?),
                    WEBTRANSPORT_SIGNAL,
                ),
                WebTransportStreamKind::Unidirectional => (
                    RawStream::Uni(transport.open_uni().await?),
                    STREAM_TYPE_WEBTRANSPORT,
                ),
            };
            let mut header = BytesMut::new();
            write_varint(start, &mut header);
            write_varint(id, &mut header);
            let mut stream = WebTransportStream {
                stream,
                kind,
                unread: Bytes::new(),
                header_length: header.len() as u64,
                can_send: true,
                can_receive: kind == WebTransportStreamKind::Bidirectional,
            };
            stream.stream.send().set_priority(priority);
            poll_fn(|cx| stream.poll_send(cx, &header)).await?;
            Ok(stream)
        }
    }

    /// The next datagram of the peer. Is an error once the connection has ended.
    ///
    /// # Errors
    ///
    /// Fails with the reason of that end.
    pub fn poll_datagram(&mut self, cx: &mut Context<'_>) -> Poll<Result<Bytes, TransportError>> {
        loop {
            let next = self
                .next_datagram
                .get_or_insert_with(|| self.sessions.transport.read_datagram());
            let datagram = ready!(next.as_mut().poll(cx));
            self.next_datagram = None;
            let mut datagram = datagram?;
            match parse_varint(&datagram) {
                Some((quarter_id, length)) if quarter_id <= MAX_QUARTER_STREAM_ID => {
                    if quarter_id == self.id / 4 {
                        datagram.advance(length);
                        return Poll::Ready(Ok(datagram));
                    }
                    // For a session that is not open. Datagrams can get lost.
                }
                Some(_) | None => self.sessions.close_connection(DATAGRAM_ERROR),
            }
        }
    }

    /// Sends a datagram. It can get lost at any time, and does so if it is too large
    /// for the path.
    pub fn send_datagram(&self, payload: &[u8]) {
        let mut datagram = BytesMut::with_capacity(8 + payload.len());
        write_varint(self.id / 4, &mut datagram);
        datagram.extend_from_slice(payload);
        self.sessions.transport.send_datagram(datagram.freeze());
    }
}

impl std::fmt::Debug for WebTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebTransport")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl Drop for WebTransport {
    fn drop(&mut self) {
        self.sessions.end(self.id);
    }
}

/// The session of a request or response, in its extensions. The session ends with the
/// last clone, unless somebody takes it.
#[derive(Clone, Debug)]
pub struct WebTransportOffer(Arc<Mutex<Option<WebTransport>>>);

impl WebTransportOffer {
    pub(super) fn new(session: WebTransport) -> Self {
        Self(Arc::new(Mutex::new(Some(session))))
    }

    /// The session, unless it was taken before.
    #[must_use]
    pub fn take(&self) -> Option<WebTransport> {
        self.0.lock().take()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WebTransportStreamKind {
    Bidirectional,
    /// Only the side that opens it sends.
    Unidirectional,
}

/// A stream of a session.
pub struct WebTransportStream {
    stream: RawStream,
    kind: WebTransportStreamKind,
    /// What came with the header.
    unread: Bytes,
    /// The length of the header that this side has sent.
    header_length: u64,
    can_send: bool,
    can_receive: bool,
}

impl WebTransportStream {
    fn accepted(stream: WaitingStream) -> Self {
        let kind = match stream.stream {
            RawStream::Bidi(_) => WebTransportStreamKind::Bidirectional,
            RawStream::Uni(_) => WebTransportStreamKind::Unidirectional,
        };
        Self {
            stream: stream.stream,
            kind,
            unread: stream.unread.freeze(),
            header_length: 0,
            can_send: kind == WebTransportStreamKind::Bidirectional,
            can_receive: true,
        }
    }

    #[must_use]
    pub const fn kind(&self) -> WebTransportStreamKind {
        self.kind
    }

    /// The next data of the peer, or `None` at the end.
    ///
    /// # Errors
    ///
    /// [`TransportError::Reset`] if the peer resets the stream, after the data that it
    /// still wanted to arrive.
    pub fn poll_receive(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Bytes>, TransportError>> {
        if !self.unread.is_empty() {
            return Poll::Ready(Ok(Some(std::mem::take(&mut self.unread))));
        }
        if !self.can_receive {
            return Poll::Ready(Ok(None));
        }
        let received = ready!(self.stream.recv().poll_recv(cx));
        self.can_receive = matches!(received, Ok(Some(_)));
        Poll::Ready(received)
    }

    /// Sends all of `data`. While it is pending, call it again with the same data.
    ///
    /// # Errors
    ///
    /// [`TransportError::Stopped`] if the peer wants no more. The stream is then reset
    /// with the code of the peer.
    pub fn poll_send(
        &mut self,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<Result<(), TransportError>> {
        let sent = ready!(self.stream.send().poll_send(cx, data));
        self.note_stop(sent);
        Poll::Ready(sent)
    }

    /// Waits until the peer stops the stream, or has all of it.
    ///
    /// # Errors
    ///
    /// Like [`poll_send`](Self::poll_send).
    pub fn poll_stopped(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), TransportError>> {
        let stopped = ready!(self.stream.send().poll_stopped(cx));
        self.note_stop(stopped);
        Poll::Ready(stopped)
    }

    fn note_stop(&mut self, result: Result<(), TransportError>) {
        if let Err(TransportError::Stopped { code }) = result {
            self.reset(code);
        }
    }

    /// Ends the sending side. The peer gets all that was sent.
    pub fn finish(&mut self) {
        if std::mem::take(&mut self.can_send) {
            let mut cx = Context::from_waker(Waker::noop());
            // Fails only on a stream that has ended already.
            let _already_ended = self.stream.send().poll_finish(&mut cx);
        }
    }

    /// Resets the sending side with a code as it goes over the wire. The peer still
    /// gets all that was sent.
    ///
    /// A relay does not know how much of it the first sender wants to arrive, and has to
    /// deliver at least that (Section 4.4).
    pub fn reset(&mut self, code: u64) {
        let length = self.stream.send().bytes_sent();
        self.reset_after(code, length);
    }

    fn reset_after(&mut self, code: u64, length: u64) {
        if std::mem::take(&mut self.can_send) {
            let mut cx = Context::from_waker(Waker::noop());
            // Fails only on a stream that has ended already.
            let _already_ended = self.stream.send().poll_reset_at(&mut cx, code, length);
        }
    }

    /// Asks the peer to send no more, with a code as it goes over the wire.
    pub fn stop(&mut self, code: u64) {
        self.unread.clear();
        if std::mem::take(&mut self.can_receive) {
            let mut cx = Context::from_waker(Waker::noop());
            // Fails only on a stream that has ended already.
            let _already_ended = self.stream.send().poll_stop_sending(&mut cx, code);
        }
    }
}

impl std::fmt::Debug for WebTransportStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebTransportStream")
            .field("kind", &self.kind)
            .field("can_send", &self.can_send)
            .field("can_receive", &self.can_receive)
            .finish_non_exhaustive()
    }
}

impl Drop for WebTransportStream {
    fn drop(&mut self) {
        let sent = self.stream.send().bytes_sent();
        self.reset_after(SESSION_GONE, self.header_length.min(sent));
        self.stop(SESSION_GONE);
    }
}

/// A stream of the client whose start was read to tell a request from a stream of a
/// session.
pub(super) struct StartedStream {
    stream: Box<dyn BidiStream>,
    start: BytesMut,
    /// How the receiving side ended, if it has.
    end: Option<Result<Option<Bytes>, TransportError>>,
}

impl StartedStream {
    pub(super) fn new(stream: Box<dyn BidiStream>) -> Self {
        Self {
            stream,
            start: BytesMut::new(),
            end: None,
        }
    }

    /// Whether this is a request, or at least no stream of a session.
    pub(super) async fn is_request(&mut self) -> bool {
        loop {
            if let Some((signal, length)) = parse_varint(&self.start) {
                let is_request = signal != WEBTRANSPORT_SIGNAL;
                if !is_request {
                    self.start.advance(length);
                }
                return is_request;
            }
            match poll_fn(|cx| self.stream.poll_recv(cx)).await {
                Ok(Some(data)) => self.start.extend_from_slice(&data),
                end @ (Ok(None) | Err(_)) => {
                    self.end = Some(end);
                    return true;
                }
            }
        }
    }

    /// The stream, and what was read of it after the signal.
    pub(super) fn into_parts(self) -> (Box<dyn BidiStream>, BytesMut) {
        (self.stream, self.start)
    }
}

impl RecvStream for StartedStream {
    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<Result<Option<Bytes>, TransportError>> {
        if !self.start.is_empty() {
            return Poll::Ready(Ok(Some(std::mem::take(&mut self.start).freeze())));
        }
        if let Some(end) = &self.end {
            return Poll::Ready(end.clone());
        }
        self.stream.poll_recv(cx)
    }

    fn id(&self) -> u64 {
        self.stream.id()
    }
}

impl SendStream for StartedStream {
    fn poll_send(&mut self, cx: &mut Context<'_>, data: &[u8]) -> Poll<Result<(), TransportError>> {
        self.stream.poll_send(cx, data)
    }

    fn bytes_sent(&self) -> u64 {
        self.stream.bytes_sent()
    }

    fn set_priority(&mut self, priority: i32) {
        self.stream.set_priority(priority);
    }

    fn poll_stopped(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), TransportError>> {
        self.stream.poll_stopped(cx)
    }

    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), TransportError>> {
        self.stream.poll_finish(cx)
    }

    fn poll_reset(&mut self, cx: &mut Context<'_>, code: u64) -> Poll<Result<(), TransportError>> {
        self.stream.poll_reset(cx, code)
    }

    fn poll_reset_at(
        &mut self,
        cx: &mut Context<'_>,
        code: u64,
        reliable_size: u64,
    ) -> Poll<Result<(), TransportError>> {
        self.stream.poll_reset_at(cx, code, reliable_size)
    }

    fn poll_stop_sending(
        &mut self,
        cx: &mut Context<'_>,
        code: u64,
    ) -> Poll<Result<(), TransportError>> {
        self.stream.poll_stop_sending(cx, code)
    }
}

impl BidiStream for StartedStream {}
