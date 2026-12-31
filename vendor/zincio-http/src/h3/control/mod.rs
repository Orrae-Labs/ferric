//! HTTP/3 control plane: the control stream, QPACK streams, and the
//! connection-level state that governs them (RFC 9114 Section 6).
//!
//! This is the connection driver's control half. It owns:
//!
//! - the three outbound unidirectional streams this endpoint must open
//!   (control, QPACK encoder, QPACK decoder) via [`ControlStreams::poll_init`],
//!   the SETTINGS frame that must be its control stream's first frame, and
//!   the `GOAWAY/CANCEL_PUSH/MAX_PUSH_ID` frames the driver queues with the
//!   `send_*` methods and writes with [`ControlStreams::poll_flush`];
//! - the peer's inbound unidirectional streams, classified by stream
//!   type, and the peer's control stream, validated frame by frame
//!   ([`ControlStreams::poll_read`]);
//! - the QPACK decoder (sized by our own SETTINGS at construction) and
//!   encoder (created once the peer's SETTINGS bound its dynamic table).
//!   The encoder's stream instructions and the decoder's acknowledgements
//!   flow out on the QPACK streams; field sections the decoder unblocks
//!   are queued for the request-stream handler.
//!
//! Rules enforced here, all from RFC 9114 Section 6.2: a second control
//! stream, a push stream (server side), or a duplicate QPACK stream is
//! `H3_STREAM_CREATION_ERROR`; a push stream (client side) is `H3_ID_ERROR`, as
//! this client allows no push; an unknown (including reserved/grease) stream
//! type is ignored, reading it is aborted (never a connection
//! error); the first frame of the control stream must be SETTINGS
//! (`H3_MISSING_SETTINGS` otherwise);
//! a second SETTINGS or any `DATA/HEADERS/PUSH_PROMISE` on the control
//! stream is `H3_FRAME_UNEXPECTED`; a `CANCEL_PUSH` for a push this endpoint
//! never promised or allowed is `H3_ID_ERROR`; a reduced `MAX_PUSH_ID` is
//! `H3_ID_ERROR`, and any from a server is `H3_FRAME_UNEXPECTED`; the same goes for a
//! `PRIORITY_UPDATE` that names no request stream (RFC 9218 Section 7.2);
//! the peer closing any critical stream, also with a reset, or refusing one of
//! ours is `H3_CLOSED_CRITICAL_STREAM`.
//!
//! The peer's QPACK decoder stream tells the encoder which entries of its table
//! the peer has, and which it no longer refers to.

use std::collections::VecDeque;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::{Bytes, BytesMut};
use futures_util::ready;
use parking_lot::Mutex;

use crate::h3::error::{H3Error, TransportError};
use crate::h3::frame::{self, Frame, FrameDecoder, FrameError, FrameType, WholeFrame};
use crate::h3::qpack::{Encoder, QpackError};
use crate::h3::settings::{LocalSettings, PeerSettings};
use crate::h3::stream::SharedCodecs;
use crate::h3::transport::{Connection, UniStream};
use crate::h3::webtransport::{STREAM_TYPE_WEBTRANSPORT, Sessions};
use crate::h3::{ConnResetState, Role, is_request_stream};

/// Uni stream type: control stream (RFC 9114 Section 6.2.1).
pub(super) const STREAM_TYPE_CONTROL: u64 = 0x0;
/// Uni stream type: push stream (RFC 9114 Section 6.2.2).
pub(super) const STREAM_TYPE_PUSH: u64 = 0x1;
/// Uni stream type: QPACK encoder stream (RFC 9204 Section 4.2).
pub(super) const STREAM_TYPE_QPACK_ENCODER: u64 = 0x2;
/// Uni stream type: QPACK decoder stream (RFC 9204 Section 4.4).
pub(super) const STREAM_TYPE_QPACK_DECODER: u64 = 0x3;
/// [`STREAM_TYPE_QPACK_ENCODER`] as it is sent.
const QPACK_ENCODER_STREAM_START: &[u8] = &[0x02];
/// [`STREAM_TYPE_QPACK_DECODER`] as it is sent.
const QPACK_DECODER_STREAM_START: &[u8] = &[0x03];

/// A control-plane failure, each mapped to the connection error code the
/// driver closes with (see [`ControlError::h3_code`]).
#[derive(Debug)]
pub(super) enum ControlError {
    /// The transport failed.
    Transport(TransportError),
    /// The peer closed, reset or refused a critical stream (control, QPACK
    /// encoder or decoder; `H3_CLOSED_CRITICAL_STREAM`).
    ClosedCriticalStream,
    /// The control stream's first frame was not SETTINGS
    /// (`H3_MISSING_SETTINGS`).
    MissingSettings,
    /// A duplicate control/QPACK stream, or a push stream on the server
    /// (`H3_STREAM_CREATION_ERROR`).
    StreamCreation,
    /// A second SETTINGS, or a frame that is not permitted on the control
    /// stream (`H3_FRAME_UNEXPECTED`).
    FrameUnexpected,
    /// A malformed frame payload (`H3_FRAME_ERROR`).
    Frame,
    /// Reserved or duplicate setting identifiers (`H3_SETTINGS_ERROR`).
    Settings,
    /// A frame longer than this endpoint buffers, or too many without an
    /// effect (`H3_EXCESSIVE_LOAD`; RFC 9114 Sections 7.1 and 10.5).
    ExcessiveLoad,
    /// A `CANCEL_PUSH` for a never-promised push, a push that was not allowed, a
    /// reduced `MAX_PUSH_ID`, or a GOAWAY that raises its ID or names no request
    /// (`H3_ID_ERROR`).
    Id,
    /// The peer's QPACK encoder stream was malformed (RFC 9204 Section 6
    /// error family `0x02xx`).
    Qpack(QpackError),
}

impl ControlError {
    /// The connection error code to close with.
    #[inline]
    pub(super) fn h3_code(&self) -> u64 {
        match self {
            Self::Transport(_) => H3Error::GeneralProtocol.code(),
            Self::ClosedCriticalStream => H3Error::ClosedCriticalStream.code(),
            Self::MissingSettings => H3Error::MissingSettings.code(),
            Self::StreamCreation => H3Error::StreamCreation.code(),
            Self::FrameUnexpected => H3Error::FrameUnexpected.code(),
            Self::Frame => H3Error::FrameError.code(),
            Self::Settings => H3Error::Settings.code(),
            Self::ExcessiveLoad => H3Error::ExcessiveLoad.code(),
            Self::Id => H3Error::Id.code(),
            Self::Qpack(err) => u64::from(err.code()),
        }
    }
}

impl ControlError {
    /// Whether the peer closed the connection without an error.
    pub(super) fn is_orderly_close(&self) -> bool {
        matches!(self, Self::Transport(error) if error.is_orderly_close())
    }

    /// Whether the peer only took its critical streams down, which a client
    /// may do once the connection shuts down.
    #[inline]
    pub(super) const fn is_teardown(&self) -> bool {
        matches!(self, Self::Transport(_) | Self::ClosedCriticalStream)
    }
}

impl From<TransportError> for ControlError {
    /// A failure of a stream. All of the control plane are critical once their
    /// type is known, and an abrupt end closes them like any other (RFC 9114
    /// Section 6.2.1, RFC 9204 Section 4.2).
    #[inline]
    fn from(err: TransportError) -> Self {
        match err {
            TransportError::Reset { .. } | TransportError::Stopped { .. } => {
                Self::ClosedCriticalStream
            }
            TransportError::Closed { .. }
            | TransportError::Transport
            | TransportError::Timeout
            | TransportError::Other => Self::Transport(err),
        }
    }
}

impl std::fmt::Display for ControlError {
    #[inline]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(self, f)
    }
}

impl std::error::Error for ControlError {}

#[inline]
const fn map_frame_error(err: FrameError) -> ControlError {
    match err {
        FrameError::Frame => ControlError::Frame,
        FrameError::Unexpected(_) => ControlError::FrameUnexpected,
        FrameError::Settings => ControlError::Settings,
        FrameError::ExcessiveLoad => ControlError::ExcessiveLoad,
    }
}

/// Reads a chunk from a stream that the peer must not close (RFC 9114 Section
/// 6.2.1). `None` when nothing has arrived.
fn read_critical_stream(
    stream: &mut dyn UniStream,
    cx: &mut Context<'_>,
) -> Result<Option<Bytes>, ControlError> {
    match stream.poll_recv(cx)? {
        Poll::Ready(Some(chunk)) => Ok(Some(chunk)),
        Poll::Ready(None) => Err(ControlError::ClosedCriticalStream),
        Poll::Pending => Ok(None),
    }
}

/// How many batches of QPACK instructions may wait for each QPACK stream. A
/// peer that lets requests run but does not read these streams reaches it.
const MAX_QUEUED_INSTRUCTIONS: usize = 1024;

/// A control-plane event for the connection driver.
#[derive(Debug)]
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "no driver needs the ID of a `MAX_PUSH_ID`, the tests check it"
    )
)]
pub(super) enum ControlEvent {
    /// The peer's SETTINGS, the first frame of its control stream.
    Settings(PeerSettings),
    /// The peer's GOAWAY. From a client, `id` is the first push that it
    /// rejects, and says nothing about its requests; from a server, it is the
    /// first request stream that is not processed (RFC 9114 Section 5.2).
    Goaway { id: u64 },
    /// The peer's `MAX_PUSH_ID` (client to server; a server never sends it).
    MaxPushId { id: u64 },
    /// The client's `PRIORITY_UPDATE` for a request stream, with a Priority Field Value.
    PriorityUpdate { id: u64, value: Bytes },
}

/// The peer's control stream plus its frame decoder.
struct PeerControl {
    stream: Box<dyn UniStream>,
    decoder: FrameDecoder,
}

/// A freshly accepted uni stream whose type varint is still being read.
struct PendingUni {
    stream: Box<dyn UniStream>,
    buf: BytesMut,
}

/// The connection's control plane (RFC 9114 Section 6).
///
/// Owned by the connection driver on its single task: `poll_init` opens
/// and primes the outbound streams, `poll_read` accepts and services the
/// peer's streams and yields [`ControlEvent`]s, `poll_flush` writes
/// everything queued on the outbound streams.
pub(super) struct ControlStreams {
    role: Role,
    local: LocalSettings,
    peer: PeerSettings,

    // Outbound streams and their pending bytes.
    out_control: Option<Box<dyn UniStream>>,
    control_buf: BytesMut,
    out_encoder: Option<Box<dyn UniStream>>,
    out_decoder: Option<Box<dyn UniStream>>,
    encoder_pending: VecDeque<Bytes>,
    decoder_pending: VecDeque<Bytes>,

    // Inbound streams.
    in_control: Option<PeerControl>,
    in_encoder: Option<Box<dyn UniStream>>,
    in_decoder: Option<Box<dyn UniStream>>,
    pending_uni: Option<PendingUni>,

    // The connection's QPACK codecs, shared with the request streams. The
    // decoder's capacity is fixed by our own SETTINGS; the encoder is
    // replaced when the peer's SETTINGS bound its table.
    shared: Arc<SharedCodecs>,

    /// Where the streams of WebTransport sessions go, if they are allowed.
    sessions: Option<Arc<Sessions>>,

    settings_received: bool,
    max_push_id: Option<u64>,
    goaway_sent: Option<u64>,
    goaway_received: Option<u64>,

    events: VecDeque<ControlEvent>,
}

impl ControlStreams {
    /// Creates the control plane for a connection with the given local
    /// settings. The QPACK decoder is sized by them; nothing is sent until
    /// [`ControlStreams::poll_init`].
    #[inline]
    pub(super) fn new(role: Role, local: LocalSettings) -> Self {
        let shared = Arc::new(SharedCodecs::new(&local));
        Self {
            role,
            local,
            peer: PeerSettings::default(),
            out_control: None,
            control_buf: BytesMut::new(),
            out_encoder: None,
            out_decoder: None,
            encoder_pending: VecDeque::new(),
            decoder_pending: VecDeque::new(),
            in_control: None,
            in_encoder: None,
            in_decoder: None,
            pending_uni: None,
            shared,
            sessions: None,
            settings_received: false,
            max_push_id: None,
            goaway_sent: None,
            goaway_received: None,
            events: VecDeque::new(),
        }
    }

    /// Allows WebTransport sessions, if the settings offer them and the connection can
    /// have them.
    pub(super) fn allow_sessions(
        &mut self,
        conn: &dyn Connection,
        conn_state: &Arc<Mutex<ConnResetState>>,
    ) -> Option<Arc<Sessions>> {
        if self.local.webtransport {
            self.sessions = conn.webtransport().map(|transport| {
                Sessions::new(
                    transport,
                    Arc::clone(conn_state),
                    Arc::clone(&self.shared),
                    self.role,
                )
            });
        }
        self.sessions.clone()
    }

    /// The QPACK codecs shared with the connection's request streams.
    ///
    /// The decoder's capacity is fixed by our own SETTINGS; the encoder is
    /// replaced once the peer's SETTINGS bound its table (see
    /// [`ControlStreams::poll_read`]).
    #[inline]
    pub(super) const fn shared(&self) -> &Arc<SharedCodecs> {
        &self.shared
    }

    /// Field sections the peer's encoder stream unblocked, drained for the
    /// request-stream handler.
    #[inline]
    #[cfg(test)]
    pub(super) fn take_unblocked(&self) -> Vec<crate::h3::qpack::UnblockedSection> {
        self.shared
            .unblocked
            .lock()
            .drain()
            .flat_map(|(_, sections)| sections)
            .collect()
    }

    /// Whether the peer's SETTINGS frame was received.
    #[inline]
    #[cfg(test)]
    pub(super) const fn settings_received(&self) -> bool {
        self.settings_received
    }

    /// The peer's `MAX_PUSH_ID`, once received.
    #[inline]
    #[cfg(test)]
    pub(super) const fn max_push_id(&self) -> Option<u64> {
        self.max_push_id
    }

    /// The ID this endpoint announced in its GOAWAY, once sent.
    #[inline]
    pub(super) const fn goaway_sent(&self) -> Option<u64> {
        self.goaway_sent
    }

    /// Whether a GOAWAY has been sent; the driver then rejects request
    /// streams from the announced ID on and closes with `H3_NO_ERROR` once
    /// they drain.
    #[inline]
    #[cfg(test)]
    pub(super) const fn shutting_down(&self) -> bool {
        self.goaway_sent.is_some()
    }

    /// Opens the control, QPACK encoder, and QPACK decoder streams and
    /// queues the SETTINGS frame that must open the control stream.
    /// Idempotent; call until `Ready`.
    #[inline]
    pub(super) fn poll_init(
        &mut self,
        conn: &mut dyn Connection,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), ControlError>> {
        if self.out_control.is_none() {
            let stream = ready!(conn.poll_open_uni(cx).map_err(ControlError::from))?;
            self.out_control = Some(stream);
            // RFC 9114 Section 6.2.1: the control stream's first byte is
            // its type; the SETTINGS frame that opens it comes right after.
            let mut settings = BytesMut::new();
            frame::write_varint(STREAM_TYPE_CONTROL, &mut settings);
            Frame::Settings(self.local.to_frame()).encode(&mut settings);
            self.control_buf.extend_from_slice(&settings);
        }
        if self.out_encoder.is_none() {
            let stream = ready!(conn.poll_open_uni(cx).map_err(ControlError::from))?;
            self.out_encoder = Some(stream);
            // RFC 9204 Section 4.2: the encoder stream starts with its
            // type byte before any instruction.
            self.encoder_pending
                .push_back(Bytes::from_static(QPACK_ENCODER_STREAM_START));
        }
        if self.out_decoder.is_none() {
            let stream = ready!(conn.poll_open_uni(cx).map_err(ControlError::from))?;
            self.out_decoder = Some(stream);
            // RFC 9204 Section 4.4: the decoder stream starts with its
            // type byte before any instruction.
            self.decoder_pending
                .push_back(Bytes::from_static(QPACK_DECODER_STREAM_START));
        }
        Poll::Ready(Ok(()))
    }

    /// Writes everything queued on the outbound control and QPACK streams.
    /// Call until `Ready`. Also fails when the peer refuses one of them.
    #[inline]
    pub(super) fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), ControlError>> {
        self.check_stopped(cx)?;
        let flushed = self.poll_write_queued(cx);
        if self.encoder_pending.len().max(self.decoder_pending.len()) > MAX_QUEUED_INSTRUCTIONS {
            return Poll::Ready(Err(ControlError::ExcessiveLoad));
        }
        flushed
    }

    /// Whether the peer refuses an outbound stream, also while there is nothing
    /// to write. The end of the connection is left to the reads.
    fn check_stopped(&mut self, cx: &mut Context<'_>) -> Result<(), ControlError> {
        let streams = [
            &mut self.out_control,
            &mut self.out_encoder,
            &mut self.out_decoder,
        ];
        for stream in streams.into_iter().flatten() {
            if let Poll::Ready(Err(error @ TransportError::Stopped { .. })) =
                stream.poll_stopped(cx)
            {
                return Err(error.into());
            }
        }
        Ok(())
    }

    #[inline]
    fn poll_write_queued(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), ControlError>> {
        if let Some(stream) = self.out_control.as_mut()
            && !self.control_buf.is_empty()
        {
            ready!(
                stream
                    .poll_send(cx, &self.control_buf)
                    .map_err(ControlError::from)?
            );
            self.control_buf.clear();
        }
        if let Some(stream) = self.out_encoder.as_mut() {
            while let Some(bytes) = self.encoder_pending.front() {
                match stream.poll_send(cx, bytes).map_err(ControlError::from)? {
                    Poll::Ready(()) => {
                        self.encoder_pending.pop_front();
                    }
                    Poll::Pending => return Poll::Pending,
                }
            }
        }
        if let Some(stream) = self.out_decoder.as_mut() {
            while let Some(bytes) = self.decoder_pending.front() {
                match stream.poll_send(cx, bytes).map_err(ControlError::from)? {
                    Poll::Ready(()) => {
                        self.decoder_pending.pop_front();
                    }
                    Poll::Pending => return Poll::Pending,
                }
            }
        }
        Poll::Ready(Ok(()))
    }

    /// Queues a GOAWAY frame for the control stream and remembers `id` as
    /// the first request stream this endpoint will not process. Only the first
    /// GOAWAY is sent; later calls are no-ops.
    #[inline]
    pub(super) fn send_goaway(&mut self, id: u64) {
        if self.goaway_sent.is_some() {
            return;
        }
        let mut buf = BytesMut::new();
        Frame::Goaway(id).encode(&mut buf);
        self.control_buf.extend_from_slice(&buf);
        self.goaway_sent = Some(id);
    }

    /// Queues a `MAX_PUSH_ID` frame (client side only).
    #[inline]
    #[cfg(test)]
    pub(super) fn send_max_push_id(&mut self, id: u64) {
        let mut buf = BytesMut::new();
        Frame::MaxPushId(id).encode(&mut buf);
        self.control_buf.extend_from_slice(&buf);
    }

    /// Queues a `CANCEL_PUSH` frame (client side only).
    #[inline]
    #[cfg(test)]
    pub(super) fn send_cancel_push(&mut self, push_id: u64) {
        let mut buf = BytesMut::new();
        Frame::CancelPush(push_id).encode(&mut buf);
        self.control_buf.extend_from_slice(&buf);
    }

    /// Drains the shared encoder stream queue (split-Mutex version).
    #[inline]
    pub(super) fn queue_encoder_streams_from_shared(&mut self, shared: &SharedCodecs) {
        let mut pending = shared.encoder_stream.lock();
        if !pending.is_empty() {
            self.encoder_pending.append(&mut *pending);
        }
    }

    /// Queues the QPACK decoder instructions of the request streams, such as
    /// Section Acknowledgments and Stream Cancellations.
    #[inline]
    pub(super) fn queue_decoder_stream_from_shared(&mut self) {
        let mut decoder = self.shared.decoder.lock();
        if decoder.has_decoder_stream() {
            self.decoder_pending
                .push_back(decoder.take_decoder_stream());
        }
    }

    /// Accepts and services the peer's unidirectional streams and reads
    /// its control stream, yielding at most one event per call.
    ///
    /// Polling this in a loop drains everything the peer sent; `Pending`
    /// means all inbound inputs are idle and the transport registered a
    /// wakeup for the next chunk.
    #[inline]
    pub(super) fn poll_read(
        &mut self,
        conn: &mut dyn Connection,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<ControlEvent>, ControlError>> {
        loop {
            if let Some(event) = self.events.pop_front() {
                return Poll::Ready(Ok(Some(event)));
            }
            let mut progressed = self.accept_uni(conn, cx)?;
            progressed |= self.classify_uni(cx)?.is_ready();
            progressed |= self.read_control_stream(cx)?;
            progressed |= self.read_encoder_stream(cx)?;
            progressed |= self.read_decoder_stream(cx)?;
            if !progressed {
                return Poll::Pending;
            }
        }
    }

    /// Accepts one new stream of the peer, once the type of the previous one is
    /// known (the transport delivers in order). Returns whether there was one.
    fn accept_uni(
        &mut self,
        conn: &mut dyn Connection,
        cx: &mut Context<'_>,
    ) -> Result<bool, ControlError> {
        if self.pending_uni.is_some() {
            return Ok(false);
        }
        let Poll::Ready(stream) = conn.poll_accept_uni(cx)? else {
            return Ok(false);
        };
        self.pending_uni = Some(PendingUni {
            stream,
            buf: BytesMut::new(),
        });
        Ok(true)
    }

    /// Reads the peer's control stream and handles its frames. Returns whether
    /// there was anything to read.
    fn read_control_stream(&mut self, cx: &mut Context<'_>) -> Result<bool, ControlError> {
        let Some(control) = self.in_control.as_mut() else {
            return Ok(false);
        };
        let chunk = read_critical_stream(control.stream.as_mut(), cx)?;
        let mut progressed = chunk.is_some();
        if let Some(chunk) = chunk {
            control.decoder.extend(chunk);
        }
        while let Some(frame) = self.next_control_frame()? {
            progressed = true;
            self.handle_control_frame(frame)?;
        }
        Ok(progressed)
    }

    /// The next complete frame of the peer's control stream.
    fn next_control_frame(&mut self) -> Result<Option<Frame>, ControlError> {
        let Some(control) = self.in_control.as_mut() else {
            return Ok(None);
        };
        let ty = control.decoder.peek_frame_type();
        if !self.settings_received {
            // RFC 9114 Section 6.2.1: SETTINGS comes first, also before frames
            // of unknown types, which the look at the type skips.
            let skipped = control.decoder.take_ignored() > 0;
            if skipped || ty.is_some_and(|ty| ty != FrameType::Whole(WholeFrame::Settings)) {
                return Err(ControlError::MissingSettings);
            }
        }
        // RFC 9114 Sections 7.2.1, 7.2.2 and 7.2.5: these are not permitted
        // here, so their payload is not awaited.
        if let Some(
            FrameType::Data | FrameType::Whole(WholeFrame::Headers | WholeFrame::PushPromise),
        ) = ty
        {
            return Err(ControlError::FrameUnexpected);
        }
        let next = control.decoder.next_frame();
        if !self.shared.count_ignored(&mut control.decoder) {
            return Err(ControlError::ExcessiveLoad);
        }
        next.map_err(map_frame_error)
    }

    /// Reads the peer's QPACK encoder stream. Returns whether there was
    /// anything to read.
    fn read_encoder_stream(&mut self, cx: &mut Context<'_>) -> Result<bool, ControlError> {
        let Some(stream) = self.in_encoder.as_mut() else {
            return Ok(false);
        };
        let Some(chunk) = read_critical_stream(stream.as_mut(), cx)? else {
            return Ok(false);
        };
        self.feed_encoder_stream(&chunk)?;
        Ok(true)
    }

    /// Reads the peer's QPACK decoder stream. Returns whether there was
    /// anything to read.
    fn read_decoder_stream(&mut self, cx: &mut Context<'_>) -> Result<bool, ControlError> {
        let Some(stream) = self.in_decoder.as_mut() else {
            return Ok(false);
        };
        let Some(chunk) = read_critical_stream(stream.as_mut(), cx)? else {
            return Ok(false);
        };
        self.feed_decoder_stream(&chunk)?;
        Ok(true)
    }

    /// Gives the decoder what the peer's encoder sent, and the field sections
    /// that this unblocks to their request streams.
    fn feed_encoder_stream(&mut self, chunk: &[u8]) -> Result<(), ControlError> {
        let mut decoder = self.shared.decoder.lock();
        let unblocked = decoder
            .feed_encoder_stream(chunk)
            .map_err(ControlError::Qpack)?;
        let acknowledgments = decoder.take_decoder_stream();
        drop(decoder);

        let stream_ids: Vec<u64> = unblocked.iter().map(|section| section.stream_id).collect();
        let waiters = self.shared.take_waiters_for(&stream_ids);
        if !unblocked.is_empty() {
            let mut sections = self.shared.unblocked.lock();
            for section in unblocked {
                sections
                    .entry(section.stream_id)
                    .or_default()
                    .push_back(section);
            }
        }
        for waker in waiters {
            waker.wake();
        }
        if !acknowledgments.is_empty() {
            self.decoder_pending.push_back(acknowledgments);
        }
        Ok(())
    }

    /// Gives both codecs what the peer's decoder sent: the encoder tracks what
    /// the acknowledgments free (RFC 9204 Sections 2.1.1 and 4.4), and the
    /// decoder validates them.
    fn feed_decoder_stream(&self, chunk: &[u8]) -> Result<(), ControlError> {
        self.shared
            .encoder
            .lock()
            .feed_decoder_stream(chunk)
            .map_err(ControlError::Qpack)?;
        self.shared
            .decoder
            .lock()
            .feed_decoder_stream(chunk)
            .map_err(ControlError::Qpack)
    }

    /// Reads the type varint of the stream under classification and wires
    /// it to its handler. The stream stays pending while the varint is
    /// incomplete; without such a stream this is `Pending` too.
    #[inline]
    fn classify_uni(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), ControlError>> {
        let Some(mut pending) = self.pending_uni.take() else {
            return Poll::Pending;
        };
        let (ty, used) = loop {
            if let Some(parsed) = frame::parse_varint(&pending.buf) {
                break parsed;
            }
            match pending.stream.poll_recv(cx) {
                Poll::Ready(Ok(Some(chunk))) => pending.buf.extend_from_slice(&chunk),
                // The stream ended or was reset before its type, which is no
                // error (RFC 9114 Section 6.2).
                Poll::Ready(Ok(None) | Err(TransportError::Reset { .. })) => {
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err.into())),
                Poll::Pending => {
                    self.pending_uni = Some(pending);
                    return Poll::Pending;
                }
            }
        };
        let leftover = pending.buf.split_off(used);
        let stream = pending.stream;
        if ty == STREAM_TYPE_WEBTRANSPORT
            && let Some(sessions) = &self.sessions
        {
            sessions.add_uni(stream, leftover);
            return Poll::Ready(Ok(()));
        }
        match ty {
            STREAM_TYPE_CONTROL => {
                if self.in_control.is_some() {
                    return Poll::Ready(Err(ControlError::StreamCreation));
                }
                let mut decoder = self.shared.frame_decoder();
                decoder.extend(leftover.freeze());
                self.in_control = Some(PeerControl { stream, decoder });
            }
            STREAM_TYPE_PUSH => {
                return Poll::Ready(Err(match self.role {
                    // RFC 9114 Section 6.2.2: only servers can push.
                    Role::Server => ControlError::StreamCreation,
                    // RFC 9114 Section 4.6: this client sends no MAX_PUSH_ID.
                    Role::Client => ControlError::Id,
                }));
            }
            STREAM_TYPE_QPACK_ENCODER => {
                if self.in_encoder.is_some() {
                    return Poll::Ready(Err(ControlError::StreamCreation));
                }
                if !leftover.is_empty() {
                    self.feed_encoder_stream(&leftover)?;
                }
                self.in_encoder = Some(stream);
            }
            STREAM_TYPE_QPACK_DECODER => {
                if self.in_decoder.is_some() {
                    return Poll::Ready(Err(ControlError::StreamCreation));
                }
                if !leftover.is_empty() {
                    self.feed_decoder_stream(&leftover)?;
                }
                self.in_decoder = Some(stream);
            }
            _ => {
                // Unknown or reserved (grease) stream type. It is not
                // read, as it may stay open, and other streams wait
                // behind it (RFC 9114 Section 6.2). This is never a
                // connection error, so neither is a failure to stop it.
                let mut stream = stream;
                let _stopped = stream.poll_stop_sending(cx, H3Error::StreamCreation.code());
            }
        }
        Poll::Ready(Ok(()))
    }

    /// Validates one frame read from the peer's control stream.
    #[inline]
    fn handle_control_frame(&mut self, frame: Frame) -> Result<(), ControlError> {
        match frame {
            Frame::Settings(settings) => {
                if self.settings_received {
                    // RFC 9114 Section 7.2.4: a second SETTINGS frame is
                    // H3_FRAME_UNEXPECTED.
                    return Err(ControlError::FrameUnexpected);
                }
                self.settings_received = true;
                if PeerSettings::has_invalid_switch(&settings, self.local.webtransport) {
                    return Err(ControlError::Settings);
                }
                self.peer.apply(&settings);
                if let Some(sessions) = &self.sessions {
                    sessions.apply_settings(&self.peer);
                }
                {
                    *self.shared.encoder.lock() = Encoder::with_max_blocked(
                        self.peer.qpack_max_table_capacity(),
                        self.peer.qpack_blocked_streams(),
                        true,
                    );
                    *self.shared.peer_max_field_section_size.lock() =
                        self.peer.max_field_section_size();
                }
                self.events
                    .push_back(ControlEvent::Settings(self.peer.clone()));
            }
            Frame::Goaway(id) => {
                // RFC 9114 Section 5.2: a later GOAWAY must not raise the ID.
                // That of a server names a request stream.
                let is_misnamed = self.role == Role::Client && !is_request_stream(id);
                if is_misnamed || self.goaway_received.is_some_and(|previous| id > previous) {
                    return Err(ControlError::Id);
                }
                self.goaway_received = Some(id);
                self.events.push_back(ControlEvent::Goaway { id });
            }
            // RFC 9114 Section 7.2.7: a server must not send it.
            // For the second one: RFC 9218 Section 7.2.
            Frame::MaxPushId(_)
            | Frame::PriorityUpdate { .. }
            | Frame::PushPriorityUpdate { .. }
                if self.role == Role::Client =>
            {
                return Err(ControlError::FrameUnexpected);
            }
            Frame::MaxPushId(id) => {
                // RFC 9114 Section 7.2.7: the maximum push ID must not be
                // reduced.
                if let Some(prev) = self.max_push_id
                    && id < prev
                {
                    return Err(ControlError::Id);
                }
                self.max_push_id = Some(id);
                self.events.push_back(ControlEvent::MaxPushId { id });
            }
            Frame::PriorityUpdate { stream_id, value } => {
                if !is_request_stream(stream_id) {
                    return Err(ControlError::Id);
                }
                self.events.push_back(ControlEvent::PriorityUpdate {
                    id: stream_id,
                    value,
                });
            }
            // This server has promised no push.
            Frame::PushPriorityUpdate { .. } => return Err(ControlError::Id),
            Frame::CancelPush(_push_id) => {
                // RFC 9114 Section 7.2.3: a server that never sends
                // PUSH_PROMISE treats any CANCEL_PUSH as referencing a
                // push ID it never mentioned, i.e. H3_ID_ERROR. For a client
                // that allows no push, every ID is too large.
                return Err(ControlError::Id);
            }
            Frame::Data(_) | Frame::Headers(_) | Frame::PushPromise { .. } => {
                // RFC 9114 Sections 7.2.1, 7.2.2 and 7.2.5: not permitted
                // on the control stream.
                return Err(ControlError::FrameUnexpected);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
