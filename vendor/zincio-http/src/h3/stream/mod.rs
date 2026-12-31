//! HTTP/3 request stream handling (RFC 9114 Sections 4 and 6.1).
//!
//! A request stream is a bidirectional QUIC stream that carries a single
//! HTTP message exchange: the client's request HEADERS, body DATA and
//! trailers, then the server's response HEADERS, DATA and trailers. This
//! module wraps such a stream in a [`RequestStream`] that owns the frame
//! decoder, decodes and encodes field sections with the
//! connection's shared QPACK codecs, and abides by the RFC 9114 frame
//! ordering rules:
//!
//! - the first frame must be HEADERS (anything else is
//!   `H3_FRAME_UNEXPECTED`); the field section must form a valid request
//!   with exactly the RFC 9114 Section 4.3.1 pseudo-headers, appearing
//!   before any regular field
//!   (`H3_MESSAGE_ERROR` otherwise);
//! - DATA frames follow; then at most one trailing HEADERS frame, after
//!   which only unknown frames may still appear
//!   (`H3_FRAME_UNEXPECTED` otherwise);
//! - control-plane frames (SETTINGS, GOAWAY, `MAX_PUSH_ID`, `PUSH_PROMISE`,
//!   `CANCEL_PUSH`) are `H3_FRAME_UNEXPECTED` on a request stream.
//!
//! The response side encodes the response field section with the shared
//! encoder (queuing its encoder-stream instructions for the control
//! plane) and respects the peer's `SETTINGS_MAX_FIELD_SECTION_SIZE`.
//!
//! All methods are polling-based: the connection driver runs the request
//! stream on its own task, and the transport's flow control shows up as
//! `Pending`.

mod client;

use std::collections::VecDeque;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::Instant;

use bytes::{Bytes, BytesMut};
use futures_util::ready;
use http::header::{HeaderMap, HeaderName, HeaderValue};
use http::{Method, Request, StatusCode, Uri, Version};
use parking_lot::Mutex;
use rustc_hash::FxHashMap;

use crate::budget::{IGNORED_PER_REQUEST, RateBudget};
use crate::field::has_outer_whitespace;
use crate::h3::Role;
use crate::h3::error::{H3Error, TransportError};
use crate::h3::frame::{
    FRAME_DATA, FRAME_HEADERS, Frame, FrameDecoder, FrameError, FrameType, WholeFrame, write_varint,
};
use crate::h3::qpack::{Decoder, Encoder, QpackError, UnblockedSection};
use crate::h3::settings::LocalSettings;
use crate::h3::transport::BidiStream;
use crate::hpack::Header;

/// A failure on a request stream.
///
/// [`StreamError::Transport`] with a `Reset`/`Stopped` error,
/// [`StreamError::Message`] and [`StreamError::FieldsTooLarge`] are
/// stream-scoped: the driver abandons the
/// stream (counting it against the connection's reset budgets). Most
/// other variants are connection-scoped protocol errors: the driver
/// closes the connection with [`StreamError::h3_code`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum StreamError {
    /// The transport failed: the stream was reset by the peer
    /// (`TransportError::Reset`), it stopped our sending side (`Stopped`),
    /// or the connection closed underneath the stream.
    Transport(TransportError),
    /// A malformed frame or payload (`H3_FRAME_ERROR`).
    Frame,
    /// Too many frames without an effect (`H3_EXCESSIVE_LOAD`; RFC 9114
    /// Section 10.5).
    ExcessiveLoad,
    /// The headers or trailers of the request are larger than this endpoint
    /// accepts. They may be treated as malformed (`H3_MESSAGE_ERROR`; RFC 9114
    /// Section 10.5.1). QPACK stays in order, as the stream is cancelled there.
    FieldsTooLarge,
    /// An invalid message: malformed, duplicated or missing pseudo-headers,
    /// a field section that violates RFC 9114 Sections 4.2 or 4.3, or trailers
    /// with pseudo-headers (`H3_MESSAGE_ERROR`).
    Message,
    /// A frame that is not permitted on a request stream
    /// (`H3_FRAME_UNEXPECTED`).
    FrameUnexpected,
    /// The promise of a push, which this client never allows (`H3_ID_ERROR`; RFC
    /// 9114 Section 7.2.5).
    Push,
    /// The peer's QPACK encoder stream state made a field section
    /// undecodable (RFC 9204 Section 6).
    Qpack(QpackError),
    /// A field section larger than the peer's announced
    /// `SETTINGS_MAX_FIELD_SECTION_SIZE`; the peer will likely refuse it
    /// (RFC 9114 Sections 4.2.2 and 7.2.4.1). It was not encoded.
    HeadersTooBig { size: u64, limit: u64 },
}

impl StreamError {
    /// The connection error code to close with, when the error is
    /// connection-scoped.
    #[inline]
    pub(super) fn h3_code(&self) -> u64 {
        match self {
            Self::Transport(TransportError::Closed { code }) => *code,
            Self::Transport(_) => H3Error::Internal.code(),
            Self::Frame => H3Error::FrameError.code(),
            Self::ExcessiveLoad => H3Error::ExcessiveLoad.code(),
            Self::Message | Self::FieldsTooLarge | Self::HeadersTooBig { .. } => {
                H3Error::Message.code()
            }
            Self::FrameUnexpected => H3Error::FrameUnexpected.code(),
            Self::Push => H3Error::Id.code(),
            Self::Qpack(err) => u64::from(err.code()),
        }
    }

    /// Whether the message itself is at fault, and the connection is not.
    #[inline]
    pub(super) const fn is_malformed_message(&self) -> bool {
        matches!(self, Self::Message | Self::FieldsTooLarge)
    }

    /// Whether the peer closed the connection without an error.
    pub(super) fn is_orderly_close(&self) -> bool {
        matches!(self, Self::Transport(error) if error.is_orderly_close())
    }

    /// Whether the failure is stream-scoped (a reset or stop-sending from
    /// the peer), rather than a connection error.
    #[inline]
    pub(super) const fn is_stream_scoped(&self) -> bool {
        matches!(
            self,
            Self::Transport(TransportError::Reset { .. } | TransportError::Stopped { .. })
        )
    }
}

impl From<TransportError> for StreamError {
    #[inline]
    fn from(err: TransportError) -> Self {
        Self::Transport(err)
    }
}

impl From<QpackError> for StreamError {
    #[inline]
    fn from(error: QpackError) -> Self {
        match error {
            QpackError::SectionTooLarge => Self::FieldsTooLarge,
            QpackError::DecompressionFailed
            | QpackError::EncoderStream
            | QpackError::DecoderStream => Self::Qpack(error),
        }
    }
}

impl std::fmt::Display for StreamError {
    #[inline]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(self, f)
    }
}

impl std::error::Error for StreamError {}

#[inline]
const fn map_frame_error(err: FrameError) -> StreamError {
    match err {
        // A malformed frame payload anywhere is H3_FRAME_ERROR.
        FrameError::Frame => StreamError::Frame,
        // Only a HEADERS frame gets here.
        FrameError::ExcessiveLoad => StreamError::FieldsTooLarge,
        // Any control-plane frame on a request stream is
        // H3_FRAME_UNEXPECTED (RFC 9114 Sections 7.2.3-7.2.7).
        FrameError::Unexpected(_) | FrameError::Settings => StreamError::FrameUnexpected,
    }
}

/// The connection's QPACK codecs plus the state they exchange with the
/// control plane and the request streams.
///
/// One instance per connection: the control plane ([`super::control`])
/// feeds the peer's encoder stream into the decoder and drains
/// [`SharedCodecs::encoder_stream`] onto the QPACK encoder stream; every
/// request stream decodes and encodes through the same instances, so
/// dynamic table state stays coherent across the connection.
///
/// `decoder` and `encoder` are split into separate `Mutex`es so that
/// `poll_send_response` (encoder) and `decode_block` (decoder) do not
/// convoy on a single lock at high throughput.
#[derive(Debug)]
pub(super) struct SharedCodecs {
    /// Decoder for the peer's field sections, sized by our own SETTINGS.
    pub(super) decoder: Mutex<Decoder>,
    /// Encoder for our field sections. It starts without a dynamic table,
    /// the initial value of the setting (RFC 9204 Section 5), and is replaced
    /// when the peer's SETTINGS arrive.
    pub(super) encoder: Mutex<Encoder>,
    /// Encoder stream instructions (RFC 9204 Section 4.2) queued by the
    /// send path; the control plane writes them on the QPACK encoder
    /// stream.
    pub(super) encoder_stream: Mutex<VecDeque<Bytes>>,
    /// Field sections the peer's encoder stream unblocked, per stream.
    /// Each stream's sections are queued in arrival order; `take_unblocked_for`
    /// pops the oldest for that stream in O(1).
    pub(super) unblocked: Mutex<FxHashMap<u64, VecDeque<UnblockedSection>>>,
    /// The peer's `SETTINGS_MAX_FIELD_SECTION_SIZE` once its SETTINGS
    /// frame arrived; `None` means unlimited.
    pub(super) peer_max_field_section_size: Mutex<Option<u64>>,
    /// This endpoint's advertised limit, which request streams' frame
    /// decoders enforce before buffering.
    pub(super) local_max_field_section_size: Option<u64>,
    /// Whether this endpoint has offered WebTransport.
    webtransport: bool,
    /// Wakers of request-stream tasks parked on blocked QPACK sections.
    /// Keyed by stream ID; the control plane wakes only the streams whose
    /// sections were unblocked.
    pub(super) waiters: Mutex<FxHashMap<u64, Waker>>,
    /// Frames without an effect, on all streams that the peer sends.
    ignored_frames: Mutex<RateBudget>,
    /// Waker for connection driver (used for encoder stream pushes)
    pub(super) driver_waiter: Mutex<Option<Waker>>,
}

impl SharedCodecs {
    /// Creates the codecs for a connection with the given local settings.
    #[inline]
    pub(super) fn new(local: &LocalSettings) -> Self {
        let mut decoder = Decoder::new(
            local.qpack_max_table_capacity,
            usize::try_from(local.qpack_blocked_streams).unwrap_or(usize::MAX),
        );
        // The decoder rejects inbound field sections larger than the limit
        // this endpoint advertised (RFC 9114 Section 7.2.4.1); `None` means
        // unlimited.
        decoder.set_max_field_section_size(
            local
                .max_field_section_size
                .and_then(|limit| usize::try_from(limit).ok())
                .unwrap_or(usize::MAX),
        );
        Self {
            decoder: Mutex::new(decoder),
            encoder: Mutex::new(Encoder::with_max_blocked(0, 0, true)),
            encoder_stream: Mutex::new(VecDeque::new()),
            unblocked: Mutex::new(FxHashMap::default()),
            peer_max_field_section_size: Mutex::new(None),
            local_max_field_section_size: local.max_field_section_size,
            webtransport: local.webtransport,
            waiters: Mutex::new(FxHashMap::default()),
            ignored_frames: Mutex::new(RateBudget::for_ignored_frames(Instant::now())),
            driver_waiter: Mutex::new(None),
        }
    }

    /// Counts the frames that `decoder` has skipped. Returns whether the peer
    /// stays within its limit for them (RFC 9114 Section 10.5).
    #[inline]
    pub(super) fn count_ignored(&self, decoder: &mut FrameDecoder) -> bool {
        match decoder.take_ignored() {
            0 => true,
            frames => self.ignored_frames.lock().take_many(frames, Instant::now()),
        }
    }

    /// Wakes the connection driver, which writes the queued QPACK
    /// instructions and closes the connection for a recorded error.
    #[inline]
    pub(super) fn wake_driver(&self) {
        let driver = self.driver_waiter.lock().take();
        if let Some(driver) = driver {
            driver.wake();
        }
    }

    /// A decoder for the frames of the peer on one stream.
    pub(super) fn frame_decoder(&self) -> FrameDecoder {
        let mut decoder = FrameDecoder::with_max_field_section(self.local_max_field_section_size);
        if self.webtransport {
            decoder.refuse_webtransport_signal();
        }
        decoder
    }

    /// Drains and returns waiters only for the given stream IDs.
    #[inline]
    pub(super) fn take_waiters_for(&self, ids: &[u64]) -> Vec<Waker> {
        let mut waiters = self.waiters.lock();
        ids.iter().filter_map(|id| waiters.remove(id)).collect()
    }
}

/// Tracks an in-progress write so that a re-poll after a `Pending` transport
/// drains the send buffer instead of re-encoding (which would duplicate bytes).
enum PendingSend {
    None,
    Head,
    Data,
    Trailers,
}

/// The largest combined size for which a frame's header and payload are
/// coalesced into a single contiguous buffer. Coalescing turns two
/// `poll_send` calls (and their per-call transport overhead) into one at the
/// cost of copying the payload; beyond this size the copy is not worth it and
/// the payload is written on its own.
///
/// 16 KiB covers typical small responses in one write.
const WRITE_INLINE_LIMIT: usize = 16384;

/// A bidirectional HTTP/3 request stream.
///
/// Wraps a QUIC bidirectional stream ([`transport::BidiStream`]) and
/// implements the HTTP/3 framing layer: reading the request
/// ([`RequestStream::poll_headers`]), streaming the body
/// ([`RequestStream::poll_recv_data`], [`RequestStream::poll_recv_trailers`])
/// and writes the response ([`RequestStream::poll_send_response`],
/// [`RequestStream::poll_send_data`], [`RequestStream::poll_send_trailers`],
/// [`RequestStream::poll_finish`]).
#[expect(
    clippy::struct_excessive_bools,
    reason = "each flag is an event of the stream, and most of them happen in any order"
)]
pub(super) struct RequestStream {
    stream: Box<dyn BidiStream>,
    stream_id: u64,
    frame_decoder: FrameDecoder,
    shared: Arc<SharedCodecs>,
    role: Role,
    enable_connect: bool,

    // Receive state.
    awaiting_headers: bool,
    headers_blocked: bool,
    recv_data: VecDeque<Bytes>,
    trailers_lines: Option<Vec<Header>>,
    trailers_blocked: bool,
    trailers_done: bool,
    recv_finished: bool,
    /// How much of the declared `content-length` has not arrived yet; `None`
    /// without that field, and for a CONNECT request, whose stream is a tunnel.
    content_left: Option<u64>,
    /// The request is a CONNECT, so only DATA frames may follow.
    tunnel: bool,

    /// [`take_unanswered`](Self::take_unanswered) was called.
    counted: bool,

    // Send state.
    sent_headers: bool,
    sent_trailers: bool,
    /// The sending side was finished or reset.
    send_ended: bool,
    pending_send: PendingSend,
    send_buf: VecDeque<Bytes>,
}

impl RequestStream {
    /// Wraps an accepted request stream. `stream.id()` is its QUIC stream
    /// ID, used to correlate QPACK state (blocked field sections, section
    /// acknowledgements).
    #[inline]
    pub(super) fn new(
        stream: Box<dyn BidiStream>,
        shared: Arc<SharedCodecs>,
        enable_connect: bool,
    ) -> Self {
        let stream_id = stream.id();
        Self {
            stream,
            stream_id,
            frame_decoder: shared.frame_decoder(),
            shared,
            role: Role::Server,
            enable_connect,
            awaiting_headers: true,
            headers_blocked: false,
            recv_data: VecDeque::new(),
            trailers_lines: None,
            trailers_blocked: false,
            trailers_done: false,
            recv_finished: false,
            content_left: None,
            tunnel: false,
            counted: false,
            sent_headers: false,
            sent_trailers: false,
            send_ended: false,
            pending_send: PendingSend::None,
            send_buf: VecDeque::new(),
        }
    }

    /// Lets the data of streams with a higher priority go first.
    pub(super) fn set_priority(&mut self, priority: i32) {
        self.stream.set_priority(priority);
    }

    /// Builds the request and notes how much content it announces.
    #[inline]
    fn accept_request(&mut self, headers: Vec<Header>) -> Result<Option<Request<()>>, StreamError> {
        self.shared.ignored_frames.lock().give(IGNORED_PER_REQUEST);
        let (request, content_length) = build_request(headers, self.enable_connect)?;
        self.tunnel = request.method() == Method::CONNECT;
        if !self.tunnel {
            self.content_left = content_length;
        }
        Ok(Some(request))
    }

    /// Checks at the end of the content that all of it arrived (RFC 9114
    /// Section 4.1.2).
    #[inline]
    const fn end_content(&self) -> Result<(), StreamError> {
        match self.content_left {
            None | Some(0) => Ok(()),
            Some(_) => Err(StreamError::Message),
        }
    }

    /// Records a failure that surfaced while the content was read. The
    /// application may ignore its body error, so the stream or, for a
    /// connection error, the connection is ended here.
    ///
    /// Returns the code to close the connection with, if any.
    pub(super) fn fail_recv(&mut self, cx: &mut Context<'_>, error: &StreamError) -> Option<u64> {
        match error {
            StreamError::Message | StreamError::FieldsTooLarge => {
                let code = error.h3_code();
                // Fails only on a stream that has ended already.
                let _already_ended = self.poll_reset(cx, code);
                let _already_ended = self.poll_stop_sending(cx, code);
                None
            }
            StreamError::Frame
            | StreamError::ExcessiveLoad
            | StreamError::FrameUnexpected
            | StreamError::Push
            | StreamError::Qpack(_) => Some(error.h3_code()),
            StreamError::Transport(_) | StreamError::HeadersTooBig { .. } => None,
        }
    }

    /// Polls for the initial HEADERS frame and decodes it into the
    /// request. `Ok(None)` when the stream ended without one.
    #[inline]
    pub(super) fn poll_headers(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Request<()>>, StreamError>> {
        let head = ready!(self.poll_head(cx))?;
        Poll::Ready(head.map_or(Ok(None), |fields| self.accept_request(fields)))
    }

    /// Polls for the HEADERS frame that begins a message. `Ok(None)` when the
    /// stream ended without one.
    ///
    /// While the field section is blocked on a QPACK dynamic table entry,
    /// polls `Pending`; it returns once the control plane's processing of
    /// the peer's encoder stream unblocks it.
    #[inline]
    fn poll_head(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Vec<Header>>, StreamError>> {
        if self.headers_blocked {
            let section = take_unblocked_for(&self.shared, self.stream_id, cx);
            if let Some(section) = section {
                self.headers_blocked = false;
                self.awaiting_headers = false;
                return Poll::Ready(section.headers.map(Some).map_err(StreamError::from));
            }
            return Poll::Pending;
        }
        if !self.awaiting_headers {
            return Poll::Ready(Ok(None));
        }
        match ready!(self.poll_frame(cx)?) {
            None => {
                self.awaiting_headers = false;
                self.finish_recv();
                Poll::Ready(Ok(None))
            }
            Some(Frame::Headers(block)) => match self.decode_block(&block) {
                Ok(Some(headers)) => {
                    self.awaiting_headers = false;
                    Poll::Ready(Ok(Some(headers)))
                }
                Ok(None) => {
                    self.headers_blocked = true;
                    // Registers the waker.
                    self.poll_head(cx)
                }
                Err(err) => Poll::Ready(Err(err)),
            },
            Some(_) => {
                // RFC 9114 Section 4.1: the first frame of a message must be
                // HEADERS.
                Poll::Ready(Err(StreamError::FrameUnexpected))
            }
        }
    }

    /// Polls for the next chunk of the request body.
    ///
    /// `Ok(None)` when the body is complete (the stream ended or the
    /// trailers HEADERS frame arrived); any buffered trailers are then
    /// available via [`RequestStream::poll_recv_trailers`]. A frame after
    /// the trailers is `H3_FRAME_UNEXPECTED`.
    #[inline]
    pub(super) fn poll_recv_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Bytes>, StreamError>> {
        if let Some(data) = self.recv_data.pop_front() {
            return Poll::Ready(Ok(Some(data)));
        }
        // Blocked trailers have arrived, so the body before them is over.
        if self.recv_finished || self.trailers_blocked {
            return Poll::Ready(Ok(None));
        }
        if self.awaiting_headers || self.headers_blocked {
            // The request is not past its HEADERS yet; the driver must
            // poll headers first.
            return Poll::Pending;
        }
        if self.trailers_done {
            // After the trailers, only unknown frames may appear.
            match ready!(self.poll_after_trailers(cx)?) {
                Some(()) => {
                    self.finish_recv();
                    return Poll::Ready(Ok(None));
                }
                None => return Poll::Pending,
            }
        }
        match ready!(self.poll_frame(cx)?) {
            None => {
                self.finish_recv();
                Poll::Ready(self.end_content().map(|()| None))
            }
            Some(Frame::Data(data)) => {
                if let Some(left) = self.content_left {
                    let Some(left) = left.checked_sub(data.len() as u64) else {
                        return Poll::Ready(Err(StreamError::Message));
                    };
                    self.content_left = Some(left);
                }
                Poll::Ready(Ok(Some(data)))
            }
            // RFC 9114 Section 4.4.
            Some(Frame::Headers(_)) if self.tunnel => {
                Poll::Ready(Err(StreamError::FrameUnexpected))
            }
            Some(Frame::Headers(block)) => {
                self.end_content()?;
                // Trailers: the body is over. The field section is
                // buffered and validated by poll_recv_trailers.
                match self.decode_block(&block) {
                    Ok(Some(headers)) => {
                        self.trailers_done = true;
                        self.trailers_lines = Some(headers);
                        Poll::Ready(Ok(None))
                    }
                    Ok(None) => {
                        self.trailers_blocked = true;
                        Poll::Ready(Ok(None))
                    }
                    Err(err) => Poll::Ready(Err(err)),
                }
            }
            Some(_) => Poll::Ready(Err(StreamError::FrameUnexpected)),
        }
    }

    /// Polls for the request's trailers, decoded into a `HeaderMap`.
    ///
    /// `Ok(None)` when there were none. Any known frame after the trailers
    /// is `H3_FRAME_UNEXPECTED` (RFC 9114 Section 4.1).
    #[inline]
    pub(super) fn poll_recv_trailers(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<HeaderMap>, StreamError>> {
        if let Some(lines) = self.trailers_lines.take() {
            return Poll::Ready(header_map(lines).map(Some));
        }
        if self.trailers_blocked {
            if let Some(section) = take_unblocked_for(&self.shared, self.stream_id, cx) {
                self.trailers_blocked = false;
                self.trailers_done = true;
                return Poll::Ready(header_map(section.headers?).map(Some));
            }
            return Poll::Pending;
        }
        if self.recv_finished {
            return Poll::Ready(Ok(None));
        }
        if self.awaiting_headers || self.headers_blocked {
            return Poll::Pending;
        }
        if self.trailers_done {
            match ready!(self.poll_after_trailers(cx)?) {
                Some(()) => {
                    self.finish_recv();
                    return Poll::Ready(Ok(None));
                }
                None => return Poll::Pending,
            }
        }
        match ready!(self.poll_frame(cx)?) {
            None => {
                self.finish_recv();
                Poll::Ready(Ok(None))
            }
            Some(Frame::Headers(block)) => match self.decode_block(&block) {
                Ok(Some(headers)) => {
                    self.trailers_done = true;
                    Poll::Ready(header_map(headers).map(Some))
                }
                Ok(None) => {
                    self.trailers_blocked = true;
                    // Registers the waker.
                    self.poll_recv_trailers(cx)
                }
                Err(err) => Poll::Ready(Err(err)),
            },
            Some(Frame::Data(_)) => {
                // Data after the body was reported over: the caller
                // polled trailers before the body was done, or the
                // peer violated the frame ordering.
                Poll::Ready(Err(StreamError::FrameUnexpected))
            }
            Some(_) => Poll::Ready(Err(StreamError::FrameUnexpected)),
        }
    }

    /// Writes the response: the HEADERS frame for `status` and `headers`.
    ///
    /// The field section is encoded with the shared encoder (queuing its
    /// encoder-stream instructions) and must fit the peer's
    /// `SETTINGS_MAX_FIELD_SECTION_SIZE`. Informational responses (1xx:
    /// 100 Continue, 103 Early Hints) may precede the final one; only one
    /// final response may be sent.
    #[inline]
    pub(super) fn poll_send_response(
        &mut self,
        cx: &mut Context<'_>,
        status: StatusCode,
        headers: &HeaderMap,
    ) -> Poll<Result<(), StreamError>> {
        if self.sent_headers && !status.is_informational() {
            // RFC 9114 Section 4.1: a second response on the same stream
            // is invalid; the server resets it.
            return Poll::Ready(Err(StreamError::Message));
        }
        ready!(self.poll_send_head(cx, || {
            let status = Header::new(
                Bytes::from_static(b":status"),
                Bytes::copy_from_slice(status.as_str().as_bytes()),
            );
            Ok(std::iter::once(status)
                .chain(
                    headers
                        .iter()
                        .map(|(name, value)| Header::from_field(name, value)),
                )
                .collect())
        }))?;
        self.sent_headers |= !status.is_informational();
        Poll::Ready(Ok(()))
    }

    /// Writes the HEADERS frame that begins a message. `fields` is only called
    /// for a new frame, not to go on with one that the transport had no room for.
    #[inline]
    fn poll_send_head(
        &mut self,
        cx: &mut Context<'_>,
        fields: impl FnOnce() -> Result<Vec<Header>, StreamError>,
    ) -> Poll<Result<(), StreamError>> {
        match &self.pending_send {
            PendingSend::Head => ready!(self.poll_write(cx, Bytes::new()))?,
            PendingSend::None => {
                let (frame_header, field_section) = self.encode_headers(&fields()?)?;
                self.pending_send = PendingSend::Head;
                ready!(self.poll_write_parts(cx, frame_header, field_section))?;
            }
            PendingSend::Data | PendingSend::Trailers => {
                return Poll::Ready(Err(StreamError::Message));
            }
        }
        self.pending_send = PendingSend::None;
        Poll::Ready(Ok(()))
    }

    /// Writes one DATA frame with `data`.
    #[inline]
    pub(super) fn poll_send_data(
        &mut self,
        cx: &mut Context<'_>,
        data: Bytes,
    ) -> Poll<Result<(), StreamError>> {
        match &self.pending_send {
            PendingSend::Data => {
                // Re-poll after a Pending transport: just drain send_buf.
                ready!(self.poll_write(cx, Bytes::new()))?;
                self.pending_send = PendingSend::None;
                Poll::Ready(Ok(()))
            }
            PendingSend::None => {
                let mut frame_header =
                    BytesMut::with_capacity(1 + crate::h3::frame::varint_size(data.len() as u64));
                write_varint(FRAME_DATA, &mut frame_header);
                write_varint(data.len() as u64, &mut frame_header);
                self.pending_send = PendingSend::Data;
                ready!(self.poll_write_parts(cx, frame_header.freeze(), data))?;
                self.pending_send = PendingSend::None;
                Poll::Ready(Ok(()))
            }
            PendingSend::Head | PendingSend::Trailers => Poll::Ready(Err(StreamError::Message)),
        }
    }

    /// Writes the trailers HEADERS frame. No DATA may follow.
    #[inline]
    pub(super) fn poll_send_trailers(
        &mut self,
        cx: &mut Context<'_>,
        trailers: &HeaderMap,
    ) -> Poll<Result<(), StreamError>> {
        if !self.sent_headers {
            return Poll::Ready(Err(StreamError::Message));
        }
        match &self.pending_send {
            PendingSend::Trailers => {
                // Re-poll after a Pending transport: just drain send_buf.
                ready!(self.poll_write(cx, Bytes::new()))?;
                self.pending_send = PendingSend::None;
                Poll::Ready(Ok(()))
            }
            PendingSend::None => {
                let mut lines = Vec::with_capacity(trailers.len());
                for (name, value) in trailers {
                    if name.as_str().starts_with(':') {
                        return Poll::Ready(Err(StreamError::Message));
                    }
                    if connection_specific(name.as_str().as_bytes(), value.as_bytes()) {
                        continue;
                    }
                    lines.push(Header::from_field(name, value));
                }
                let (frame_header, field_section) = self.encode_headers(&lines)?;
                self.pending_send = PendingSend::Trailers;
                ready!(self.poll_write_parts(cx, frame_header, field_section))?;
                self.pending_send = PendingSend::None;
                self.sent_trailers = true;
                Poll::Ready(Ok(()))
            }
            PendingSend::Head | PendingSend::Data => Poll::Ready(Err(StreamError::Message)),
        }
    }

    /// Answers a request that has not been read with `status` alone. Without
    /// room for that, the stream is reset.
    pub(super) fn refuse(&mut self, cx: &mut Context<'_>, status: StatusCode) {
        let mut answered = self.poll_send_response(cx, status, &HeaderMap::new());
        if matches!(answered, Poll::Ready(Ok(()))) {
            answered = self.poll_finish(cx);
        }
        if !matches!(answered, Poll::Ready(Ok(()))) {
            // Fails only on a stream that has ended already.
            let _already_ended = self.poll_reset(cx, H3Error::Message.code());
        }
    }

    /// Finishes the response (`FIN`), after all queued data was written.
    #[inline]
    pub(super) fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamError>> {
        ready!(self.poll_write(cx, Bytes::new())?);
        ready!(self.stream.poll_finish(cx)).map_err(StreamError::Transport)?;
        self.send_ended = true;
        Poll::Ready(Ok(()))
    }

    /// Waits until the peer stops the stream or reads the stream to completion.
    #[inline]
    pub(super) fn poll_stopped(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamError>> {
        self.stream.poll_stopped(cx).map_err(StreamError::Transport)
    }

    /// Whether the request has no final response head yet. True only once, so
    /// that a request which ends without one counts once.
    pub(super) const fn take_unanswered(&mut self) -> bool {
        !std::mem::replace(&mut self.counted, true) && !self.sent_headers
    }

    /// Wakes the driver of the connection, which closes it for a recorded error.
    pub(super) fn wake_driver(&self) {
        self.shared.wake_driver();
    }

    /// While a write waits for the peer: how much the transport has taken so far.
    pub(super) fn waiting_write(&self) -> Option<u64> {
        match self.pending_send {
            PendingSend::None => None,
            PendingSend::Head | PendingSend::Data | PendingSend::Trailers => {
                Some(self.stream.bytes_sent())
            }
        }
    }

    /// Resets the sending side of the stream with `code` (RFC 9114
    /// Section 4.1), discarding buffered data.
    #[inline]
    pub(super) fn poll_reset(
        &mut self,
        cx: &mut Context<'_>,
        code: u64,
    ) -> Poll<Result<(), StreamError>> {
        ready!(self.stream.poll_reset(cx, code)).map_err(StreamError::Transport)?;
        self.send_ended = true;
        Poll::Ready(Ok(()))
    }

    /// Stops the peer from sending on the stream with `code`.
    #[inline]
    pub(super) fn poll_stop_sending(
        &mut self,
        cx: &mut Context<'_>,
        code: u64,
    ) -> Poll<Result<(), StreamError>> {
        self.stream
            .poll_stop_sending(cx, code)
            .map_err(StreamError::Transport)
    }

    /// Encodes a field section with the shared encoder, enforces the peer's
    /// field-section size limit, and returns the HEADERS frame header plus
    /// its field section as separate byte ranges. Keeping the body separate
    /// lets the transport write the QPACK output without copying it again.
    #[inline]
    fn encode_headers(&self, lines: &[Header]) -> Result<(Bytes, Bytes), StreamError> {
        // Before the encoder adds fields to its table: the peer has to learn
        // of each addition (RFC 9204 Section 4.3).
        let limit = *self.shared.peer_max_field_section_size.lock();
        if let Some(limit) = limit {
            let size = lines.iter().map(|header| header.size() as u64).sum();
            if size > limit {
                return Err(StreamError::HeadersTooBig { size, limit });
            }
        }
        let section = self
            .shared
            .encoder
            .lock()
            .encode_section_with_ack_base(self.stream_id, lines);
        let block = section.block;
        let encoder_stream = section.encoder_stream;
        if !encoder_stream.is_empty() {
            self.shared.encoder_stream.lock().push_back(encoder_stream);
            self.shared.wake_driver();
        }
        let mut frame_header =
            BytesMut::with_capacity(1 + crate::h3::frame::varint_size(block.len() as u64));
        write_varint(FRAME_HEADERS, &mut frame_header);
        write_varint(block.len() as u64, &mut frame_header);
        Ok((frame_header.freeze(), block))
    }

    /// Decodes one encoded field section with the shared decoder, marking
    /// it blocked when a dynamic table entry is missing.
    #[inline]
    fn decode_block(&self, block: &[u8]) -> Result<Option<Vec<Header>>, StreamError> {
        let mut decoder = self.shared.decoder.lock();
        let headers = decoder.decode_block(block, self.stream_id);
        let acknowledged = decoder.has_decoder_stream();
        drop(decoder);
        if acknowledged {
            self.shared.wake_driver();
        }
        headers.map_err(StreamError::from)
    }

    /// Marks the stream's receive side complete: the peer ended its send
    /// side, so no further field sections can arrive on this stream. The
    /// decoder's per-stream field-section budget for it is released.
    ///
    /// Only the peer's stream end triggers this, so every field section of
    /// the stream (headers, trailers) has decoded by now; a blocked
    /// section would have suspended frame reads before the end was
    /// observable.
    #[inline]
    fn finish_recv(&mut self) {
        self.recv_finished = true;
        self.shared.decoder.lock().stream_finished(self.stream_id);
    }

    /// After the trailers, reads and discards unknown frames; a known
    /// frame is `H3_FRAME_UNEXPECTED` (RFC 9114 Section 4.1).
    ///
    /// `Ok(Some(()))` when the stream ended cleanly after the trailers.
    #[inline]
    fn poll_after_trailers(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<()>, StreamError>> {
        loop {
            match ready!(self.poll_frame(cx)?) {
                None => return Poll::Ready(Ok(Some(()))),
                Some(frame) => {
                    if frame.is_known() {
                        return Poll::Ready(Err(StreamError::FrameUnexpected));
                    }
                    // Unknown frames are ignored.
                }
            }
        }
    }

    /// Reads frames until one is available (buffering chunks into the
    /// frame decoder, the way a real transport delivers them). A stream
    /// that ends mid-frame is `H3_FRAME_ERROR`.
    #[inline]
    fn poll_frame(&mut self, cx: &mut Context<'_>) -> Poll<Result<Option<Frame>, StreamError>> {
        loop {
            // RFC 9114 Sections 7.2.3-7.2.7: control-plane frames (CANCEL_PUSH,
            // SETTINGS, PUSH_PROMISE, GOAWAY, MAX_PUSH_ID, and PRIORITY_UPDATE of
            // RFC 9218 Section 7.2) MUST NOT appear on a
            // request stream and are H3_FRAME_UNEXPECTED, even when malformed,
            // so reject them at the type level before the decoder parses them.
            // Only a client may get a PUSH_PROMISE, and this one allows no push.
            match self.frame_decoder.peek_frame_type() {
                Some(FrameType::Whole(WholeFrame::PushPromise)) if self.role == Role::Client => {
                    return Poll::Ready(Err(StreamError::Push));
                }
                Some(FrameType::Whole(
                    WholeFrame::CancelPush
                    | WholeFrame::Settings
                    | WholeFrame::PushPromise
                    | WholeFrame::Goaway
                    | WholeFrame::MaxPushId
                    | WholeFrame::PriorityUpdate
                    | WholeFrame::PushPriorityUpdate,
                )) => return Poll::Ready(Err(StreamError::FrameUnexpected)),
                Some(FrameType::Data | FrameType::Whole(WholeFrame::Headers)) | None => {}
            }
            let next = self.frame_decoder.next_frame();
            if !self.shared.count_ignored(&mut self.frame_decoder) {
                return Poll::Ready(Err(StreamError::ExcessiveLoad));
            }
            match next {
                Ok(Some(frame)) => return Poll::Ready(Ok(Some(frame))),
                Ok(None) => {}
                Err(err) => return Poll::Ready(Err(map_frame_error(err))),
            }
            if let Some(chunk) = ready!(self.stream.poll_recv(cx))? {
                self.frame_decoder.extend(chunk);
            } else {
                if self.frame_decoder.is_mid_frame() {
                    return Poll::Ready(Err(StreamError::Frame));
                }
                self.recv_finished = true;
                return Poll::Ready(Ok(None));
            }
        }
    }

    /// Queues `bytes` behind any bytes already waiting on the transport
    /// and drains the queue.
    #[inline]
    fn poll_write(&mut self, cx: &mut Context<'_>, bytes: Bytes) -> Poll<Result<(), StreamError>> {
        if !bytes.is_empty() {
            self.send_buf.push_back(bytes);
        }
        while let Some(bytes) = self.send_buf.front() {
            match self.stream.poll_send(cx, bytes) {
                Poll::Ready(Ok(())) => {
                    self.send_buf.pop_front();
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err.into())),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }

    /// Queues two adjacent byte ranges before draining. HTTP/3 frame headers
    /// are tiny while DATA and QPACK field sections can be large. A small
    /// pair is coalesced into one contiguous buffer so the transport sees a
    /// single write; a large payload stays separate to avoid copying it.
    #[inline]
    fn poll_write_parts(
        &mut self,
        cx: &mut Context<'_>,
        first: Bytes,
        second: Bytes,
    ) -> Poll<Result<(), StreamError>> {
        if first.is_empty() {
            if second.is_empty() {
                return self.poll_write(cx, Bytes::new());
            }
            self.send_buf.push_back(second);
            return self.poll_write(cx, Bytes::new());
        }
        if second.is_empty() {
            self.send_buf.push_back(first);
            return self.poll_write(cx, Bytes::new());
        }
        if first.len() + second.len() <= WRITE_INLINE_LIMIT {
            let mut combined = BytesMut::with_capacity(first.len() + second.len());
            combined.extend_from_slice(&first);
            combined.extend_from_slice(&second);
            self.send_buf.push_back(combined.freeze());
        } else {
            self.send_buf.push_back(first);
            self.send_buf.push_back(second);
        }
        self.poll_write(cx, Bytes::new())
    }
}

impl Drop for RequestStream {
    /// Releases what the connection keeps for the stream. If the message of the
    /// peer was not read to its end, the peer is told to stop sending it (RFC
    /// 9114 Section 4.1) and that its field sections may go unread (RFC 9204
    /// Section 2.2.2.2).
    ///
    /// The drop of the transport stream finishes it, so a message that is not
    /// complete is reset before, or the peer would take it for a whole one.
    fn drop(&mut self) {
        let mut cx = Context::from_waker(Waker::noop());
        let (unread_code, unsent_error) = match self.role {
            Role::Server => (H3Error::NoError.code(), H3Error::Internal),
            Role::Client => (H3Error::RequestCancelled.code(), H3Error::RequestCancelled),
        };
        if !self.send_ended {
            // Fails only on a stream that has ended already.
            let _already_ended = self.poll_reset(&mut cx, unsent_error.code());
        }
        if self.recv_finished {
            self.shared.decoder.lock().stream_finished(self.stream_id);
        } else {
            // Fails only on a stream that has ended already.
            let _already_ended = self.poll_stop_sending(&mut cx, unread_code);
            let cancellation = self.shared.decoder.lock().stream_cancelled(self.stream_id);
            if !cancellation.is_empty() {
                self.shared.wake_driver();
            }
        }
        self.shared.unblocked.lock().remove(&self.stream_id);
        self.shared.waiters.lock().remove(&self.stream_id);
    }
}

/// Takes the oldest unblocked field section for `stream_id`.
#[expect(
    clippy::needless_pass_by_ref_mut,
    reason = "`cx` has the type that every `poll` function takes"
)]
#[inline]
fn take_unblocked_for(
    shared: &Arc<SharedCodecs>,
    stream_id: u64,
    cx: &mut Context<'_>,
) -> Option<UnblockedSection> {
    let mut unblocked = shared.unblocked.lock();
    let section = unblocked.get_mut(&stream_id).and_then(VecDeque::pop_front);
    if unblocked.get(&stream_id).is_some_and(VecDeque::is_empty) {
        unblocked.remove(&stream_id);
    }
    drop(unblocked);
    if section.is_none() {
        // The control plane wakes this task once the peer's encoder stream
        // unblocks a section.
        shared.waiters.lock().insert(stream_id, cx.waker().clone());
    }
    section
}

/// Builds an `http::Request` from a decoded field section, enforcing the
/// RFC 9114 Section 4.3 pseudo-header rules:
///
/// - pseudo-headers must precede all regular fields;
/// - duplicate pseudo-headers and unknown ones are `H3_MESSAGE_ERROR`;
/// - `:method`, `:scheme`, `:path` and `:authority` or `Host` are required
///   (except CONNECT, which requires only `:authority`, plus `:scheme`, `:path` and `:protocol` for
///   an extended CONNECT; a plain CONNECT must not carry `:scheme`/`:path`);
/// - `:protocol` is only valid on CONNECT requests (RFC 9220).
///
/// Also returns the declared `content-length`.
#[inline]
fn build_request(
    headers: Vec<Header>,
    enable_connect: bool,
) -> Result<(Request<()>, Option<u64>), StreamError> {
    let mut method = None;
    let mut scheme = None;
    let mut authority = None;
    let mut path = None;
    let mut protocol = None;
    let mut regular = Vec::new();
    let mut pseudo_done = false;
    let mut content_length = None;

    for header in headers {
        let name = header.name();
        if has_outer_whitespace(header.value()) {
            return Err(StreamError::Message);
        }
        if name.first() == Some(&b':') {
            if pseudo_done {
                // RFC 9114 Section 4.3: pseudo-headers must precede
                // regular fields.
                return Err(StreamError::Message);
            }
            let value = header.value_bytes().clone();
            match name {
                b":method" => take_pseudo(&mut method, value)?,
                b":scheme" => take_pseudo(&mut scheme, value)?,
                b":authority" => take_pseudo(&mut authority, value)?,
                b":path" => take_pseudo(&mut path, value)?,
                b":protocol" => take_pseudo(&mut protocol, value)?,
                _ => return Err(StreamError::Message),
            }
        } else {
            pseudo_done = true;
            if connection_specific(name, header.value()) {
                return Err(StreamError::Message);
            }
            if name == b"content-length" {
                let length = parse_content_length(header.value())?;
                match content_length.replace(length) {
                    None => {}
                    // The application sees each line and may refuse them (RFC
                    // 9110 Section 8.6), as over HTTP/1.1 and HTTP/2.
                    Some(previous) if previous == length => {}
                    Some(_) => return Err(StreamError::Message),
                }
            }
            regular.push((
                field_name(name)?,
                header.field_value().map_err(|_| StreamError::Message)?,
            ));
        }
    }

    let method = Method::from_bytes(&method.ok_or(StreamError::Message)?)
        .map_err(|_| StreamError::Message)?;
    let connect = method == Method::CONNECT;
    let extended = protocol.is_some();
    if extended && (!connect || !enable_connect) {
        // RFC 9220 Section 3: `:protocol` only in CONNECT requests.
        // This would indicate an extended CONNECT request.
        return Err(StreamError::Message);
    }
    let authority = target_authority(authority, &regular)?;
    let uri = if connect && !extended {
        // RFC 9114 Section 4.4: a plain CONNECT carries only `:method` and
        // `:authority`; `:scheme` and `:path` must be omitted.
        if scheme.is_some() || path.is_some() {
            return Err(StreamError::Message);
        }
        // With a scheme, the URI would get the path `/`.
        let uri = Uri::builder()
            .authority(authority.as_ref())
            .build()
            .map_err(|_| StreamError::Message)?;
        if uri.port_u16().is_none() {
            return Err(StreamError::Message);
        }
        uri
    } else {
        // RFC 8441 Section 4, which RFC 9220 Section 3 takes over: an
        // extended CONNECT has the same target as any other request.
        let scheme = scheme.ok_or(StreamError::Message)?;
        let path = path.ok_or(StreamError::Message)?;
        // RFC 9114 Section 4.3.1: an absolute path with an optional query, or
        // `*` for OPTIONS. The parser would drop a fragment silently.
        let asterisk = path.as_ref() == b"*" && method == Method::OPTIONS;
        if !(path.starts_with(b"/") || asterisk) || path.contains(&b'#') {
            return Err(StreamError::Message);
        }
        build_uri(&scheme, &authority, &path)?
    };

    let mut request = Request::new(());
    *request.method_mut() = method;
    *request.uri_mut() = uri;
    *request.version_mut() = Version::HTTP_3;
    for (name, value) in regular {
        // `try_append` reports the header map's capacity instead of
        // panicking: a field section can carry more distinct names than the
        // map holds, and the size budget alone does not rule that out.
        if request.headers_mut().try_append(name, value).is_err() {
            return Err(StreamError::Message);
        }
    }
    if let Some(protocol) = protocol {
        let protocol = crate::ext::Protocol::from_bytes(&protocol).ok_or(StreamError::Message)?;
        request.extensions_mut().insert(protocol);
    }
    Ok((request, content_length))
}

/// RFC 9110 Section 8.6: `Content-Length` is digits only.
#[inline]
fn parse_content_length(value: &[u8]) -> Result<u64, StreamError> {
    if !value.iter().all(u8::is_ascii_digit) {
        return Err(StreamError::Message);
    }
    std::str::from_utf8(value)
        .ok()
        .and_then(|value| value.parse().ok())
        .ok_or(StreamError::Message)
}

#[inline]
fn take_pseudo(slot: &mut Option<Bytes>, value: Bytes) -> Result<(), StreamError> {
    if slot.is_some() {
        // RFC 9114 Section 4.3.1: exactly one value for each.
        return Err(StreamError::Message);
    }
    *slot = Some(value);
    Ok(())
}

/// The authority of the target (RFC 9114 Section 4.3.1): `:authority`, or the
/// `Host` field without it. Both name the same host if both are there, and
/// neither is empty or holds user information.
#[inline]
fn target_authority(
    authority: Option<Bytes>,
    regular: &[(HeaderName, HeaderValue)],
) -> Result<Bytes, StreamError> {
    let mut hosts = regular
        .iter()
        .filter(|(name, _)| *name == http::header::HOST)
        .map(|(_, value)| value.as_bytes());
    let authority = match authority {
        Some(authority) => authority,
        None => Bytes::copy_from_slice(hosts.next().ok_or(StreamError::Message)?),
    };
    if authority.is_empty()
        || authority.starts_with(b":")
        || authority.contains(&b'@')
        || hosts.any(|host| !host.eq_ignore_ascii_case(&authority))
    {
        return Err(StreamError::Message);
    }
    Ok(authority)
}

/// Assembles the URI from its parts, which skips the combined string that
/// parsing a whole URI would need.
#[inline]
fn build_uri(scheme: &[u8], authority: &[u8], path: &[u8]) -> Result<Uri, StreamError> {
    Uri::builder()
        .scheme(scheme)
        .authority(authority)
        .path_and_query(path)
        .build()
        .map_err(|_| StreamError::Message)
}

/// A connection-specific field, which makes an HTTP/3 message malformed (RFC 9114
/// Section 4.2): `TE` is allowed only as `trailers` (h3spec
/// "MUST treat a request with connection as malformed" and its siblings.)
#[inline]
fn connection_specific(name: &[u8], value: &[u8]) -> bool {
    const FIELDS: [&[u8]; 5] = [
        b"connection",
        b"keep-alive",
        b"proxy-connection",
        b"transfer-encoding",
        b"upgrade",
    ];
    FIELDS.iter().any(|f| name.eq_ignore_ascii_case(f))
        || (name.eq_ignore_ascii_case(b"te") && !value.eq_ignore_ascii_case(b"trailers"))
}

/// A field name, which in HTTP/3 must be lowercase: `HeaderName` accepts
/// `X-Upper` and lowercases it (RFC 9114 Section 4.2).
#[inline]
fn field_name(name: &[u8]) -> Result<HeaderName, StreamError> {
    if name.iter().any(u8::is_ascii_uppercase) {
        return Err(StreamError::Message);
    }
    HeaderName::from_bytes(name).map_err(|_| StreamError::Message)
}

/// Converts the decoded fields of a trailer section, which holds no
/// pseudo-headers (RFC 9114 Section 4.3).
#[inline]
fn header_map(headers: Vec<Header>) -> Result<HeaderMap, StreamError> {
    // `try_with_capacity` reports the map's capacity instead of panicking
    // on a section with more fields than the map can ever hold.
    let mut map = HeaderMap::try_with_capacity(headers.len()).unwrap_or_default();
    for header in headers {
        let name = header.name();
        if name.first() == Some(&b':')
            || connection_specific(name, header.value())
            || has_outer_whitespace(header.value())
        {
            return Err(StreamError::Message);
        }
        let name = field_name(name)?;
        let value = header.field_value().map_err(|_| StreamError::Message)?;
        // `try_append` reports the map's capacity instead of panicking.
        if map.try_append(name, value).is_err() {
            return Err(StreamError::Message);
        }
    }
    Ok(map)
}

#[cfg(test)]
mod tests;
