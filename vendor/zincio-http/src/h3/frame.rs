//! HTTP/3 frame codec (RFC 9114 Section 7).
//!
//! Frames on HTTP/3 streams have the layout `Type (i), Length (i), Frame
//! Payload (..)` where `Type` and `Length` are QUIC variable-length
//! integers (RFC 9000 Section 16). This module provides:
//!
//! - [`FrameDecoder`]: an incremental, buffer-owning decoder. The driver
//!   feeds received bytes in and pulls completed [`Frame`]s out; `Ok(None)`
//!   means more input is needed. The payload of a DATA frame comes out as it
//!   arrives. Unknown and reserved (grease) frame types are skipped without
//!   surfacing or being stored, per RFC 9114 Section 7.2.8.
//! - [`Frame::encode`]: the corresponding serializer.
//!
//! Parse-level validation follows RFC 9114 Section 7.1: a frame payload
//! must contain exactly the fields identified for its type: extra bytes
//! and truncated fields are `H3_FRAME_ERROR`. A variable-length integer may
//! use more bytes than it needs (RFC 9000 Section 16). HTTP/2 frame types without an HTTP/3 equivalent
//! (PRIORITY, PING, `WINDOW_UPDATE`, CONTINUATION) are `H3_FRAME_UNEXPECTED`
//! (Section 7.2.8).
//!
//! What this module deliberately does *not* enforce, as it is the driver's
//! (connection-state) job:
//!
//! - stream-type rules (which frame types are legal on which stream, and
//!   that SETTINGS is first on the control stream),
//! - `SETTINGS_MAX_FIELD_SECTION_SIZE` limits on `HEADERS/PUSH_PROMISE`
//!   payloads,
//! - push ID / stream ID semantics (`H3_ID_ERROR`).
//!
//! A clean end of stream (FIN) while `is_mid_frame()` means the last frame
//! was truncated; RFC 9114 Section 7.1 requires that be treated as
//! `H3_FRAME_ERROR` by the driver.

use std::collections::VecDeque;

use bytes::{BufMut, Bytes, BytesMut};
use rustc_hash::FxHashMap;

use crate::h3::webtransport::WEBTRANSPORT_SIGNAL;

/// The largest value a QUIC variable-length integer can carry.
pub(super) const MAX_VARINT: u64 = (1 << 62) - 1;

/// Maximum number of setting identifiers accepted in one SETTINGS frame
/// (RFC 9114 Section 7.2.4).
///
/// Fewer than ten identifiers are defined; the implementation sends five.
/// A frame carrying more than this is abusive and is rejected with `H3_SETTINGS_ERROR`.
pub const MAX_SETTINGS_ENTRIES: usize = 32;

/// Maximum SETTINGS frame payload in bytes.
///
/// With [`MAX_SETTINGS_ENTRIES`] entries of at most 16 bytes each (two
/// 8-byte varints) no legitimate payload exceeds 512 bytes; this leaves
/// 8x headroom while preventing an attacker from forcing the decoder to
/// buffer megabytes before parsing. Oversized payloads are rejected with
/// `H3_SETTINGS_ERROR` as soon as the length is declared, without waiting
/// for (or buffering) the full payload.
pub const MAX_SETTINGS_PAYLOAD: u64 = 4096;

/// Maximum payload in bytes of a frame that is parsed as a whole.
///
/// QUIC varint lengths reach 2^62-1, but buffering an unbounded payload
/// before parsing is a memory-exhaustion vector. This ceiling (parity with
/// HTTP/2's `MAX_FRAME_SIZE_LIMIT`) bounds per-frame buffering; larger
/// declared lengths are rejected with `H3_EXCESSIVE_LOAD` immediately.
/// DATA and unknown frames can be longer, because they are not buffered.
pub const MAX_FRAME_PAYLOAD: u64 = 16_777_215;

/// Maximum `PRIORITY_UPDATE` payload in bytes. The known parameters need less than ten.
const MAX_PRIORITY_PAYLOAD: u64 = 4096;

/// `DATA` frame type (RFC 9114 Section 7.2.1).
pub(super) const FRAME_DATA: u64 = 0x0;
/// `HEADERS` frame type (RFC 9114 Section 7.2.2).
pub(super) const FRAME_HEADERS: u64 = 0x1;
/// `CANCEL_PUSH` frame type (RFC 9114 Section 7.2.3).
pub(super) const FRAME_CANCEL_PUSH: u64 = 0x3;
/// `SETTINGS` frame type (RFC 9114 Section 7.2.4).
pub(super) const FRAME_SETTINGS: u64 = 0x4;
/// `PUSH_PROMISE` frame type (RFC 9114 Section 7.2.5).
pub(super) const FRAME_PUSH_PROMISE: u64 = 0x5;
/// `GOAWAY` frame type (RFC 9114 Section 7.2.6).
pub(super) const FRAME_GOAWAY: u64 = 0x7;
/// `MAX_PUSH_ID` frame type (RFC 9114 Section 7.2.7).
pub(super) const FRAME_MAX_PUSH_ID: u64 = 0xd;

/// `PRIORITY_UPDATE` frame type for a request stream (RFC 9218 Section 7.2).
pub(super) const FRAME_PRIORITY_UPDATE: u64 = 0xf_0700;
/// `PRIORITY_UPDATE` frame type for a push stream (RFC 9218 Section 7.2).
pub(super) const FRAME_PUSH_PRIORITY_UPDATE: u64 = 0xf_0701;

/// `SETTINGS_QPACK_MAX_TABLE_CAPACITY` (RFC 9204 Section 5).
///
/// Consumed by the control-stream driver when interpreting peer SETTINGS.
pub(super) const SETTINGS_QPACK_MAX_TABLE_CAPACITY: u64 = 0x1;
/// `SETTINGS_MAX_FIELD_SECTION_SIZE` (RFC 9114 Section 7.2.4.1).
///
/// Consumed by the control-stream driver when interpreting peer SETTINGS.
pub(super) const SETTINGS_MAX_FIELD_SECTION_SIZE: u64 = 0x6;
/// `SETTINGS_QPACK_BLOCKED_STREAMS` (RFC 9204 Section 5).
///
/// Consumed by the control-stream driver when interpreting peer SETTINGS.
pub(super) const SETTINGS_QPACK_BLOCKED_STREAMS: u64 = 0x7;
/// `SETTINGS_ENABLE_CONNECT_PROTOCOL` (RFC 9114 Section 7.2.4.1).
///
/// Consumed by the control-stream driver when interpreting peer SETTINGS.
pub(super) const SETTINGS_ENABLE_CONNECT_PROTOCOL: u64 = 0x8;
/// `SETTINGS_H3_DATAGRAM` (RFC 9297 Section 2.1.1).
pub(super) const SETTINGS_H3_DATAGRAM: u64 = 0x33;
/// `SETTINGS_WT_ENABLED` (draft-ietf-webtrans-http3-17 Section 9.2).
pub(super) const SETTINGS_WT_ENABLED: u64 = 0x20b8_933b;
/// `SETTINGS_ENABLE_WEBTRANSPORT` (draft-ietf-webtrans-http3-02 Section 8.2).
pub(super) const SETTINGS_ENABLE_WEBTRANSPORT: u64 = 0x2b60_3742;

/// A single SETTINGS parameter: `(identifier, value)`.
pub(super) type Setting = (u64, u64);

/// A parsed `SETTINGS` frame payload (RFC 9114 Section 7.2.4).
///
/// Settings are kept in wire order. Reserved (grease) identifiers are
/// dropped on decode and may be added for encoding; unknown identifiers
/// are preserved and ignored by the driver.
///
/// Duplicate detection is O(1) per entry via an index map (first value
/// wins, matching the previous linear-scan semantics), so parsing is O(n)
/// overall rather than O(n^2).
#[derive(Debug, Clone, Default)]
pub struct Settings {
    entries: Vec<Setting>,
    /// Index of first-seen value per identifier (insertion order is kept
    /// in `entries`, which may hold wire duplicates for re-encoding).
    lookup: FxHashMap<u64, u64>,
}

impl PartialEq for Settings {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.entries == other.entries
    }
}

impl Eq for Settings {}

impl Settings {
    /// An empty SETTINGS payload.
    #[inline]
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends a `(identifier, value)` parameter in wire order.
    #[inline]
    pub fn insert(&mut self, id: u64, value: u64) {
        self.entries.push((id, value));
        self.lookup.entry(id).or_insert(value);
    }

    /// The value of the first parameter with `id`, if any.
    #[inline]
    #[must_use]
    pub fn get(&self, id: u64) -> Option<u64> {
        self.lookup.get(&id).copied()
    }

    /// The parameters in wire order.
    #[inline]
    pub fn iter(&self) -> impl Iterator<Item = Setting> + '_ {
        self.entries.iter().copied()
    }

    /// Number of parameters held (wire order, including any duplicates
    /// added via [`Settings::insert`]).
    #[inline]
    #[must_use]
    pub const fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the payload holds no parameters.
    #[inline]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// An HTTP/3 frame (RFC 9114 Section 7.2).
///
/// `Data` and `Headers` payloads are opaque byte ranges. `Data` is the
/// streamed body chunk (the driver may hand it to the body reader
/// without copying); `Headers` and `PushPromise` field sections are
/// QPACK-encoded and decoded by the driver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    /// `DATA`: a chunk of the request or response body. The decoder returns
    /// one for each part of the payload that arrives, so a long frame gives
    /// several.
    Data(Bytes),
    /// `HEADERS`: the QPACK-encoded field section.
    Headers(Bytes),
    /// `SETTINGS`: connection parameters (first frame of a control
    /// stream).
    Settings(Settings),
    /// `CANCEL_PUSH`: push ID whose push the peer should abandon.
    CancelPush(u64),
    /// `PUSH_PROMISE`: push ID plus the promised request's QPACK-encoded
    /// field section.
    PushPromise { push_id: u64, field_section: Bytes },
    /// `GOAWAY`: the highest stream ID (server) or push ID (client) the
    /// sender will process.
    Goaway(u64),
    /// `MAX_PUSH_ID`: the highest push ID the server may use.
    MaxPushId(u64),
    /// `PRIORITY_UPDATE`: the new priority of the response on a request stream, as a
    /// Priority Field Value.
    PriorityUpdate { stream_id: u64, value: Bytes },
    /// `PRIORITY_UPDATE`: the new priority of a push.
    PushPriorityUpdate { push_id: u64, value: Bytes },
}

impl Frame {
    /// Whether this is one of the known HTTP/3 frame types (RFC 9114
    /// Section 7.2).
    ///
    /// The decoder never surfaces unknown or reserved (grease) frame types;
    /// they are consumed and skipped (Section 7.2.8), so every frame it
    /// returns is by construction a known type. This method documents the
    /// request-stream rule (Section 4.1) that after the trailers only
    /// unknown frames may still appear.
    #[inline]
    pub const fn is_known(&self) -> bool {
        matches!(
            self,
            Self::Data(_)
                | Self::Headers(_)
                | Self::Settings(_)
                | Self::CancelPush(_)
                | Self::PushPromise { .. }
                | Self::Goaway(_)
                | Self::MaxPushId(_)
                | Self::PriorityUpdate { .. }
                | Self::PushPriorityUpdate { .. }
        )
    }

    /// Serializes this frame (type, length, payload) into `dst`.
    #[inline]
    pub fn encode(&self, dst: &mut BytesMut) {
        match self {
            Self::Data(payload) => {
                write_varint(FRAME_DATA, dst);
                write_varint(payload.len() as u64, dst);
                dst.extend_from_slice(payload);
            }
            Self::Headers(payload) => {
                write_varint(FRAME_HEADERS, dst);
                write_varint(payload.len() as u64, dst);
                dst.extend_from_slice(payload);
            }
            Self::Settings(settings) => {
                write_varint(FRAME_SETTINGS, dst);
                let len: usize = settings
                    .entries
                    .iter()
                    .map(|(id, value)| varint_size(*id) + varint_size(*value))
                    .sum();
                write_varint(len as u64, dst);
                for (id, value) in &settings.entries {
                    write_varint(*id, dst);
                    write_varint(*value, dst);
                }
            }
            Self::CancelPush(push_id) => {
                write_varint(FRAME_CANCEL_PUSH, dst);
                write_varint(varint_size(*push_id) as u64, dst);
                write_varint(*push_id, dst);
            }
            Self::PushPromise {
                push_id,
                field_section,
            } => {
                write_varint(FRAME_PUSH_PROMISE, dst);
                write_varint((varint_size(*push_id) + field_section.len()) as u64, dst);
                write_varint(*push_id, dst);
                dst.extend_from_slice(field_section);
            }
            Self::Goaway(stream_id) => {
                write_varint(FRAME_GOAWAY, dst);
                write_varint(varint_size(*stream_id) as u64, dst);
                write_varint(*stream_id, dst);
            }
            Self::MaxPushId(push_id) => {
                write_varint(FRAME_MAX_PUSH_ID, dst);
                write_varint(varint_size(*push_id) as u64, dst);
                write_varint(*push_id, dst);
            }
            Self::PriorityUpdate { stream_id, value } => {
                encode_priority_update(FRAME_PRIORITY_UPDATE, *stream_id, value, dst);
            }
            Self::PushPriorityUpdate { push_id, value } => {
                encode_priority_update(FRAME_PUSH_PRIORITY_UPDATE, *push_id, value, dst);
            }
        }
    }
}

fn encode_priority_update(ty: u64, id: u64, value: &[u8], dst: &mut BytesMut) {
    write_varint(ty, dst);
    write_varint((varint_size(id) + value.len()) as u64, dst);
    write_varint(id, dst);
    dst.extend_from_slice(value);
}

/// Errors raised by [`FrameDecoder::next_frame`].
///
/// Each variant corresponds to a distinct RFC 9114 connection error code
/// (see [`FrameError::h3_code`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    /// `H3_FRAME_ERROR` (0x0106): the frame payload does not exactly match
    /// the fields identified for its type (RFC 9114 Sections 7.1 and 10.8).
    Frame,
    /// `H3_FRAME_UNEXPECTED` (0x0105): an HTTP/2 frame type with no
    /// HTTP/3 equivalent (PRIORITY, PING, `WINDOW_UPDATE`, CONTINUATION;
    /// RFC 9114 Section 7.2.8).
    Unexpected(u64),
    /// `H3_SETTINGS_ERROR` (0x0109): a reserved setting identifier
    /// (0x00, 0x02-0x05) or a duplicate identifier in one SETTINGS frame
    /// (RFC 9114 Section 7.2.4).
    Settings,
    /// `H3_EXCESSIVE_LOAD` (0x0107): a frame longer than this endpoint is
    /// willing to buffer (RFC 9114 Section 7.1), refused from its declared
    /// length. On a request stream this is only a field section, and only
    /// fails the request.
    ExcessiveLoad,
}

impl FrameError {
    /// The RFC 9114 connection error code for this error.
    #[must_use]
    pub const fn h3_code(self) -> u64 {
        use crate::h3::H3Error;
        match self {
            Self::Frame => H3Error::FrameError.code(),
            Self::Unexpected(_) => H3Error::FrameUnexpected.code(),
            Self::Settings => H3Error::Settings.code(),
            Self::ExcessiveLoad => H3Error::ExcessiveLoad.code(),
        }
    }
}

/// Incremental HTTP/3 frame decoder.
///
/// The decoder owns its buffer: the driver calls [`FrameDecoder::extend`]
/// with every received chunk and [`FrameDecoder::next_frame`] once per
/// event-loop turn, draining as many complete frames as are buffered.
///
/// The buffer is a `VecDeque<Bytes>` that keeps each QUIC chunk intact.
/// `extend` is zero-copy (push), and `DATA` payloads are returned as
/// refcounted slices of the chunks they arrive in, never copied.
#[derive(Debug, Default)]
pub struct FrameDecoder {
    bufs: VecDeque<Bytes>,
    len: usize,
    /// How much of the current `DATA` payload has not been returned yet.
    data_left: u64,
    /// How much of the current unknown frame's payload is still to skip.
    skip_left: u64,
    /// Empty DATA frames, unknown frames and `PRIORITY_UPDATE` since the last
    /// [`FrameDecoder::take_ignored`].
    ignored: u64,
    /// The largest HEADERS or `PUSH_PROMISE` payload buffered: this endpoint's
    /// `SETTINGS_MAX_FIELD_SECTION_SIZE` (an encoded field section is not
    /// larger than the decoded one it counts). `None`: [`MAX_FRAME_PAYLOAD`].
    max_field_section: Option<u64>,
    /// Whether the type of [`WEBTRANSPORT_SIGNAL`] is an error.
    refuses_webtransport_signal: bool,
}

impl FrameDecoder {
    /// A decoder with an empty buffer.
    #[inline]
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A decoder that refuses HEADERS and `PUSH_PROMISE` frames longer than
    /// `max` before buffering them.
    #[inline]
    #[must_use]
    pub fn with_max_field_section(max: Option<u64>) -> Self {
        Self {
            max_field_section: max,
            ..Self::default()
        }
    }

    /// Refuses the signal of a WebTransport stream, which is no frame and can only be
    /// the start of a stream (draft-ietf-webtrans-http3-17 Section 4.3).
    pub(super) const fn refuse_webtransport_signal(&mut self) {
        self.refuses_webtransport_signal = true;
    }

    /// Appends received bytes to the input buffer.
    #[inline]
    pub fn extend(&mut self, data: Bytes) {
        if data.is_empty() {
            return;
        }
        self.len += data.len();
        self.bufs.push_back(data);
    }

    /// Bytes buffered but not yet consumed by a frame.
    #[inline]
    #[must_use]
    pub const fn buffered(&self) -> usize {
        self.len
    }

    /// How many frames have been read since the last call that have no effect, or next to
    /// none: empty DATA frames, those of unknown types, and `PRIORITY_UPDATE`.
    #[inline]
    pub(super) const fn take_ignored(&mut self) -> u64 {
        std::mem::replace(&mut self.ignored, 0)
    }

    /// Whether the input so far ends inside a frame. At the end of the
    /// stream that is `H3_FRAME_ERROR` (RFC 9114 Section 7.1).
    #[inline]
    #[must_use]
    pub const fn is_mid_frame(&self) -> bool {
        self.len != 0 || self.data_left != 0 || self.skip_left != 0
    }

    /// Pops the next complete frame, or the next part of a `DATA` frame, if
    /// any.
    ///
    /// Returns `Ok(None)` when the buffer does not yet hold a complete
    /// frame; callers must extend the buffer and poll again. Unknown and
    /// reserved frame types are consumed and skipped (RFC 9114 Section
    /// 7.2.8); a known frame behind them is still returned.
    ///
    /// # Errors
    ///
    /// Fails when a frame breaks a rule of RFC 9114 Section 7. This is a
    /// connection error.
    #[inline]
    pub fn next_frame(&mut self) -> Result<Option<Frame>, FrameError> {
        loop {
            if self.data_left > 0 {
                return Ok(self.take_front(self.data_left).map(|data| {
                    self.data_left -= data.len() as u64;
                    Frame::Data(data)
                }));
            }
            let Some((ty, type_len)) = self.next_known_type()? else {
                return Ok(None);
            };
            let Some((len, len_len)) = self.parse_varint_at(type_len) else {
                return Ok(None);
            };
            let header_len = type_len + len_len;
            let FrameType::Whole(kind) = ty else {
                self.advance(header_len);
                if len == 0 {
                    self.ignored += 1;
                    return Ok(Some(Frame::Data(Bytes::new())));
                }
                self.data_left = len;
                continue;
            };
            // Checked before the payload is awaited, so that an abusive
            // length costs no more than the header that declares it.
            let len = kind.check_len(len, self.max_field_section)?;
            if header_len + len > self.len {
                return Ok(None);
            }
            self.advance(header_len);
            if matches!(
                kind,
                WholeFrame::PriorityUpdate | WholeFrame::PushPriorityUpdate
            ) {
                self.ignored += 1;
            }
            let payload = self.take_bytes(len);
            return kind.parse(payload).map(Some);
        }
    }

    /// Skips unknown frames, then returns the type of the frame that follows
    /// and the length of its type field.
    #[inline]
    fn next_known_type(&mut self) -> Result<Option<(FrameType, usize)>, FrameError> {
        loop {
            while self.skip_left > 0 {
                let Some(skipped) = self.take_front(self.skip_left) else {
                    return Ok(None);
                };
                self.skip_left -= skipped.len() as u64;
            }
            let Some((ty, type_len)) = self.parse_varint_at(0) else {
                return Ok(None);
            };
            let is_misplaced_signal = self.refuses_webtransport_signal && ty == WEBTRANSPORT_SIGNAL;
            if is_misplaced_signal || matches!(ty, 0x02 | 0x06 | 0x08 | 0x09) {
                return Err(FrameError::Unexpected(ty));
            }
            if let Some(known) = FrameType::from_code(ty) {
                return Ok(Some((known, type_len)));
            }
            let Some((len, len_len)) = self.parse_varint_at(type_len) else {
                return Ok(None);
            };
            self.advance(type_len + len_len);
            self.skip_left = len;
            self.ignored += 1;
        }
    }

    /// Returns the type of the next known frame without consuming it, or `None`
    /// when its type varint is incomplete or a payload comes first. Used to pre-reject control-plane
    /// frames on request streams (RFC 9114 Sections 7.2.3-7.2.7) before the
    /// decoder parses (and would otherwise accept or mismatch) them.
    #[inline]
    pub(super) fn peek_frame_type(&mut self) -> Option<FrameType> {
        if self.data_left > 0 {
            return None;
        }
        // `next_frame` reports the error, which is not consumed here.
        let (ty, _) = self.next_known_type().ok().flatten()?;
        Some(ty)
    }

    #[inline]
    fn byte_at(&self, offset: usize) -> Option<u8> {
        let mut remaining = offset;
        for buf in &self.bufs {
            let Some(past) = remaining.checked_sub(buf.len()) else {
                return buf.get(remaining).copied();
            };
            remaining = past;
        }
        None
    }

    #[inline]
    fn parse_varint_at(&self, offset: usize) -> Option<(u64, usize)> {
        let first = self.byte_at(offset)?;
        let len = 1usize << (first >> 6);
        let mut value = u64::from(first & 0x3f);
        for i in 1..len {
            let b = self.byte_at(offset + i)?;
            value = (value << 8) | u64::from(b);
        }
        Some((value, len))
    }

    /// Drops the oldest `count` bytes, which must be buffered.
    #[inline]
    fn advance(&mut self, count: usize) {
        let mut remaining = count;
        while remaining > 0 {
            remaining -= self.take_buffered(remaining).len();
        }
    }

    /// Takes the oldest chunk, or its first `max` bytes if it is longer, from
    /// a buffer that holds at least `max` bytes.
    #[inline]
    fn take_buffered(&mut self, max: usize) -> Bytes {
        #[expect(
            clippy::expect_used,
            reason = "callers compare `max` with `len`, which counts the bytes of `bufs`; going on without them would misread the stream"
        )]
        self.take_front(max as u64)
            .expect("`len` counts the buffered bytes")
    }

    /// Takes the oldest chunk, or its first `max` bytes if it is longer.
    #[inline]
    fn take_front(&mut self, max: u64) -> Option<Bytes> {
        let mut front = self.bufs.pop_front()?;
        let taken = match usize::try_from(max) {
            Ok(max) if max < front.len() => {
                let taken = front.split_to(max);
                self.bufs.push_front(front);
                taken
            }
            _ => front,
        };
        self.len -= taken.len();
        Some(taken)
    }

    /// Takes the oldest `count` bytes, which must be buffered, and copies them
    /// only if they are spread over several chunks.
    #[inline]
    fn take_bytes(&mut self, count: usize) -> Bytes {
        if count == 0 {
            return Bytes::new();
        }
        let first = self.take_buffered(count);
        if first.len() == count {
            return first;
        }
        let mut joined = BytesMut::with_capacity(count);
        joined.extend_from_slice(&first);
        while joined.len() < count {
            let part = self.take_buffered(count - joined.len());
            joined.extend_from_slice(&part);
        }
        joined.freeze()
    }
}

/// A frame type that HTTP/3 defines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FrameType {
    /// `DATA`, whose payload is returned as it arrives.
    Data,
    /// A type whose payload is awaited and parsed as a whole.
    Whole(WholeFrame),
}

/// The types of the frames that are parsed as a whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WholeFrame {
    Headers,
    CancelPush,
    Settings,
    PushPromise,
    Goaway,
    MaxPushId,
    PriorityUpdate,
    PushPriorityUpdate,
}

impl FrameType {
    /// The type with this code, or `None` for an unknown or reserved one.
    #[inline]
    const fn from_code(code: u64) -> Option<Self> {
        Some(match code {
            FRAME_DATA => Self::Data,
            FRAME_HEADERS => Self::Whole(WholeFrame::Headers),
            FRAME_CANCEL_PUSH => Self::Whole(WholeFrame::CancelPush),
            FRAME_SETTINGS => Self::Whole(WholeFrame::Settings),
            FRAME_PUSH_PROMISE => Self::Whole(WholeFrame::PushPromise),
            FRAME_GOAWAY => Self::Whole(WholeFrame::Goaway),
            FRAME_MAX_PUSH_ID => Self::Whole(WholeFrame::MaxPushId),
            FRAME_PRIORITY_UPDATE => Self::Whole(WholeFrame::PriorityUpdate),
            FRAME_PUSH_PRIORITY_UPDATE => Self::Whole(WholeFrame::PushPriorityUpdate),
            _ => return None,
        })
    }
}

impl WholeFrame {
    /// Refuses a declared payload length that this type cannot have, or that
    /// is more than this endpoint buffers.
    #[inline]
    fn check_len(self, len: u64, max_field_section: Option<u64>) -> Result<usize, FrameError> {
        let max = match self {
            Self::Settings if len > MAX_SETTINGS_PAYLOAD => return Err(FrameError::Settings),
            Self::Headers | Self::PushPromise => {
                max_field_section.map_or(MAX_FRAME_PAYLOAD, |max| max.min(MAX_FRAME_PAYLOAD))
            }
            Self::PriorityUpdate | Self::PushPriorityUpdate => MAX_PRIORITY_PAYLOAD,
            Self::Settings | Self::CancelPush | Self::Goaway | Self::MaxPushId => MAX_FRAME_PAYLOAD,
        };
        if len > max {
            return Err(FrameError::ExcessiveLoad);
        }
        // One varint, of at most 8 bytes.
        if matches!(self, Self::CancelPush | Self::Goaway | Self::MaxPushId) && len > 8 {
            return Err(FrameError::Frame);
        }
        usize::try_from(len).map_err(|_| FrameError::ExcessiveLoad)
    }

    /// Parses the complete payload of a frame of this type.
    #[inline]
    fn parse(self, payload: Bytes) -> Result<Frame, FrameError> {
        Ok(match self {
            Self::Headers => Frame::Headers(payload),
            Self::CancelPush => Frame::CancelPush(take_varint(&payload)?),
            Self::Settings => Frame::Settings(parse_settings(&payload)?),
            Self::PushPromise => {
                let (push_id, id_len) = parse_varint(&payload).ok_or(FrameError::Frame)?;
                Frame::PushPromise {
                    push_id,
                    field_section: payload.slice(id_len..),
                }
            }
            Self::Goaway => Frame::Goaway(take_varint(&payload)?),
            Self::MaxPushId => Frame::MaxPushId(take_varint(&payload)?),
            Self::PriorityUpdate => {
                let (stream_id, id_len) = parse_varint(&payload).ok_or(FrameError::Frame)?;
                Frame::PriorityUpdate {
                    stream_id,
                    value: payload.slice(id_len..),
                }
            }
            Self::PushPriorityUpdate => {
                let (push_id, id_len) = parse_varint(&payload).ok_or(FrameError::Frame)?;
                Frame::PushPriorityUpdate {
                    push_id,
                    value: payload.slice(id_len..),
                }
            }
        })
    }
}

/// Reserved grease identifiers: `0x1f * N + 0x21` (RFC 9114 Sections 7.2.8
/// and 7.2.4.1). They must be ignored, never interpreted.
#[inline]
const fn is_grease(v: u64) -> bool {
    v >= 0x21 && (v - 0x21).is_multiple_of(0x1f)
}

#[inline]
const fn is_reserved_setting(id: u64) -> bool {
    matches!(id, 0x00 | 0x02..=0x05)
}

#[inline]
fn parse_settings(payload: &[u8]) -> Result<Settings, FrameError> {
    if payload.len() as u64 > MAX_SETTINGS_PAYLOAD {
        return Err(FrameError::Settings);
    }
    let mut settings = Settings::new();
    let mut rest = payload;
    // Bound the entry count so a many-entry frame is rejected after
    // bounded work.
    let mut count: usize = 0;
    // Grease identifiers are not kept, but a repeated one is still a
    // duplicate (RFC 9114 Section 7.2.4.1; h3spec "treats a
    // repeated setting identifier as an error whatever its value").
    let mut grease = Vec::new();
    while !rest.is_empty() {
        let (id, after_id) = split_varint(rest).ok_or(FrameError::Frame)?;
        let (value, after_value) = split_varint(after_id).ok_or(FrameError::Frame)?;
        rest = after_value;
        count += 1;
        if count > MAX_SETTINGS_ENTRIES {
            return Err(FrameError::Settings);
        }
        if is_reserved_setting(id) {
            return Err(FrameError::Settings);
        }
        if settings.get(id).is_some() || grease.contains(&id) {
            return Err(FrameError::Settings);
        }
        if is_grease(id) {
            grease.push(id);
        } else {
            settings.insert(id, value);
        }
    }
    Ok(settings)
}

/// Parses the single variable-length integer that must fill `buf` exactly
/// (used for `CANCEL_PUSH`, GOAWAY, `MAX_PUSH_ID`, and the `PUSH_PROMISE` push
/// ID). A truncated integer, or trailing bytes, is
/// `H3_FRAME_ERROR` (RFC 9114 Sections 7.1 and 10.8).
#[inline]
fn take_varint(buf: &[u8]) -> Result<u64, FrameError> {
    match split_varint(buf) {
        Some((value, [])) => Ok(value),
        Some(_) | None => Err(FrameError::Frame),
    }
}

/// Parses a QUIC variable-length integer (RFC 9000 Section 16) from the
/// front of `buf`. Also returns its encoded length.
///
/// Returns `None` when `buf` is shorter than the encoding. A value may use
/// more bytes than it needs.
///
/// The control plane uses this to read uni stream type varints before a
/// stream is assigned its role.
#[inline]
pub(super) fn parse_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let (value, rest) = split_varint(buf)?;
    Some((value, buf.len() - rest.len()))
}

/// Like [`parse_varint`], but returns what follows the integer.
#[inline]
fn split_varint(buf: &[u8]) -> Option<(u64, &[u8])> {
    let (&first, rest) = buf.split_first()?;
    let len = 1usize << (first >> 6);
    let (continuation, rest) = rest.split_at_checked(len - 1)?;
    let value = continuation
        .iter()
        .fold(u64::from(first & 0x3f), |value, &byte| {
            (value << 8) | u64::from(byte)
        });
    Some((value, rest))
}

/// The encoded length of `value` as a QUIC variable-length integer.
#[inline]
pub(super) const fn varint_size(value: u64) -> usize {
    if value < (1 << 6) {
        1
    } else if value < (1 << 14) {
        2
    } else if value < (1 << 30) {
        4
    } else {
        8
    }
}

/// Encodes `value` as a QUIC variable-length integer (RFC 9000 Section
/// 16). Panics in debug builds if `value` does not fit.
#[inline]
pub(super) fn write_varint(value: u64, dst: &mut BytesMut) {
    debug_assert!(value <= MAX_VARINT, "varint out of range: {value:#x}");
    let [.., b4, b5, b6, b7] = value.to_be_bytes();
    if value < (1 << 6) {
        dst.put_u8(b7);
    } else if value < (1 << 14) {
        dst.put_slice(&[0b0100_0000 | b6, b7]);
    } else if value < (1 << 30) {
        dst.put_slice(&[0b1000_0000 | b4, b5, b6, b7]);
    } else {
        dst.put_u64((0b11 << 62) | value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[inline]
    fn decode_all(decoder: &mut FrameDecoder) -> Result<Vec<Frame>, FrameError> {
        let mut frames = Vec::new();
        while let Some(frame) = decoder.next_frame()? {
            frames.push(frame);
        }
        Ok(frames)
    }

    #[inline]
    fn encode_frames(frames: &[Frame]) -> Bytes {
        let mut buf = BytesMut::new();
        for frame in frames {
            frame.encode(&mut buf);
        }
        buf.freeze()
    }

    #[test]
    fn round_trip_all_frame_types() {
        let mut settings = Settings::new();
        settings.insert(SETTINGS_QPACK_MAX_TABLE_CAPACITY, 4096);
        settings.insert(SETTINGS_MAX_FIELD_SECTION_SIZE, 100);
        settings.insert(SETTINGS_QPACK_BLOCKED_STREAMS, 2);
        settings.insert(0x21, 7); // grease: preserved on encode, ignored on decode

        let frames = [
            Frame::Data(Bytes::from_static(b"hello world")),
            Frame::Headers(Bytes::from_static(b"\x3f\xbd\x01")),
            Frame::Settings(settings),
            Frame::CancelPush(7),
            Frame::PushPromise {
                push_id: 1,
                field_section: Bytes::from_static(b"\x05\x00\x80"),
            },
            Frame::Goaway(2),
            Frame::MaxPushId(0),
            Frame::Data(Bytes::new()),
            Frame::Headers(Bytes::new()),
        ];
        let mut decoder = FrameDecoder::new();
        decoder.extend(encode_frames(&frames));
        let got = decode_all(&mut decoder).expect("all frames parse");

        // Reserved grease setting is dropped, everything else round-trips.
        let mut expected = frames.to_vec();
        expected[2] = Frame::Settings(settings_without_grease());
        assert_eq!(got, expected);
    }

    #[inline]
    fn settings_without_grease() -> Settings {
        let mut s = Settings::new();
        s.insert(SETTINGS_QPACK_MAX_TABLE_CAPACITY, 4096);
        s.insert(SETTINGS_MAX_FIELD_SECTION_SIZE, 100);
        s.insert(SETTINGS_QPACK_BLOCKED_STREAMS, 2);
        s
    }

    #[test]
    fn incremental_byte_at_a_time() {
        let wire = encode_frames(&[
            Frame::Headers(Bytes::from_static(b"abc")),
            Frame::Data(Bytes::from_static(b"xy")),
        ]);
        let mut decoder = FrameDecoder::new();
        let mut got: Vec<Frame> = Vec::new();
        for (i, &byte) in wire.iter().enumerate() {
            decoder.extend(Bytes::copy_from_slice(&[byte]));
            while let Some(frame) = decoder.next_frame().unwrap() {
                got.push(frame);
            }
            if i < 4 {
                assert!(got.is_empty(), "frame appeared early at byte {i}");
            }
            if i == 4 {
                // The full HEADERS frame appears exactly when its last
                // byte lands.
                assert_eq!(got, vec![Frame::Headers(Bytes::from_static(b"abc"))]);
            }
        }
        assert_eq!(
            got,
            vec![
                Frame::Headers(Bytes::from_static(b"abc")),
                Frame::Data(Bytes::from_static(b"x")),
                Frame::Data(Bytes::from_static(b"y")),
            ]
        );
        assert!(!decoder.is_mid_frame());
    }

    // Requirement: a body is delivered while it arrives, so the receive
    // buffer never grows with the length of a frame. Slices of the received
    // chunks are returned, not copies.
    #[test]
    fn data_payload_is_delivered_as_it_arrives() {
        let mut decoder = FrameDecoder::new();
        let mut header = BytesMut::new();
        write_varint(FRAME_DATA, &mut header);
        write_varint(MAX_VARINT, &mut header);
        decoder.extend(header.freeze());
        assert_eq!(decoder.next_frame(), Ok(None));
        for _ in 0..3 {
            let chunk = Bytes::from(vec![7; 1200]);
            let address = chunk.as_ptr();
            decoder.extend(chunk);
            let Ok(Some(Frame::Data(data))) = decoder.next_frame() else {
                panic!("the payload that arrived is returned");
            };
            assert_eq!((data.len(), data.as_ptr()), (1200, address));
            assert_eq!(decoder.next_frame(), Ok(None));
            assert_eq!(decoder.buffered(), 0);
            // The end of the stream here would cut the frame short.
            assert!(decoder.is_mid_frame());
        }
    }

    // Requirement: unknown frames are skipped, however long they are, and
    // nothing of them is kept (RFC 9114 Section 9).
    #[test]
    fn unknown_frames_are_skipped_without_being_stored() {
        let mut wire = BytesMut::new();
        write_varint(0x21, &mut wire);
        write_varint(MAX_FRAME_PAYLOAD + 10, &mut wire);
        let mut decoder = FrameDecoder::new();
        decoder.extend(wire.freeze());
        let chunk = Bytes::from(vec![0; 65_535]);
        for _ in 0..(MAX_FRAME_PAYLOAD / 65_535) {
            decoder.extend(chunk.clone());
            assert_eq!(decoder.next_frame(), Ok(None));
            assert_eq!(decoder.buffered(), 0);
        }
        assert!(decoder.is_mid_frame());
        decoder.extend(chunk.slice(..265));
        decoder.extend(Bytes::from_static(b"\x01\x02ok"));
        assert_eq!(
            decoder.next_frame(),
            Ok(Some(Frame::Headers(Bytes::from_static(b"ok"))))
        );
        assert!(!decoder.is_mid_frame());
    }

    #[test]
    fn truncated_prefixes_are_incomplete() {
        // Type byte only.
        let mut decoder = FrameDecoder::new();
        decoder.extend(Bytes::from_static(&[0x01]));
        assert_eq!(decoder.next_frame().unwrap(), None);
        // Type + length, no payload yet.
        decoder.extend(Bytes::from_static(&[0x05]));
        assert_eq!(decoder.next_frame().unwrap(), None);
        // Partial payload.
        decoder.extend(Bytes::from_static(b"he"));
        assert_eq!(decoder.next_frame().unwrap(), None);
        // Rest of the payload completes the frame.
        decoder.extend(Bytes::from_static(b"llo"));
        assert_eq!(
            decode_all(&mut decoder).unwrap(),
            vec![Frame::Headers(Bytes::from_static(b"hello"))]
        );

        // A frame declaring an absurd length (far beyond
        // MAX_FRAME_PAYLOAD) is rejected from its header without
        // buffering or allocating the payload.
        let mut decoder = FrameDecoder::new();
        decoder.extend(Bytes::from_static(&[
            0x01, 0xc0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        ]));
        assert_eq!(decoder.next_frame().unwrap_err(), FrameError::ExcessiveLoad);
        assert_eq!(decoder.buffered(), 10);
    }

    #[test]
    fn forbidden_http2_frames() {
        for ty in [0x02u8, 0x06, 0x08, 0x09] {
            let mut decoder = FrameDecoder::new();
            decoder.extend(Bytes::copy_from_slice(&[ty, 0x01, 0x00]));
            let err = decoder.next_frame().unwrap_err();
            assert_eq!(err, FrameError::Unexpected(u64::from(ty)));
            assert_eq!(err.h3_code(), 0x0105);
        }
    }

    #[test]
    fn unknown_and_grease_frames_are_skipped() {
        // Unknown type 0x42 with payload, grease 0x21/0x40/0x5f with
        // arbitrary payload, between two known frames.
        let mut wire = BytesMut::new();
        Frame::Headers(Bytes::from_static(b"first")).encode(&mut wire);
        write_varint(0x42, &mut wire);
        write_varint(3, &mut wire);
        wire.extend_from_slice(b"xyz");
        write_varint(0x21, &mut wire);
        write_varint(2, &mut wire);
        wire.extend_from_slice(&[0xde, 0xad]);
        Frame::Data(Bytes::from_static(b"last")).encode(&mut wire);

        let mut decoder = FrameDecoder::new();
        decoder.extend(wire.freeze());
        let frames = decode_all(&mut decoder).unwrap();
        assert_eq!(
            frames,
            vec![
                Frame::Headers(Bytes::from_static(b"first")),
                Frame::Data(Bytes::from_static(b"last")),
            ]
        );
        assert_eq!(decoder.buffered(), 0);
    }

    #[test]
    fn settings_payload_validation() {
        // Empty SETTINGS is legal.
        let mut decoder = FrameDecoder::new();
        decoder.extend(Bytes::from_static(&[0x04, 0x00]));
        assert_eq!(
            decode_all(&mut decoder).unwrap(),
            vec![Frame::Settings(Settings::new())]
        );

        // Duplicate identifier -> H3_SETTINGS_ERROR.
        let mut wire = BytesMut::new();
        Frame::Settings({
            let mut s = Settings::new();
            s.insert(0x06, 1);
            s.insert(0x06, 2);
            s
        })
        .encode(&mut wire);
        let mut decoder = FrameDecoder::new();
        decoder.extend(wire.freeze());
        let err = decoder.next_frame().unwrap_err();
        assert_eq!(err, FrameError::Settings);
        assert_eq!(err.h3_code(), 0x0109);

        // Reserved identifiers -> H3_SETTINGS_ERROR (RFC 9114 Sections
        // 7.2.4.1 and 11.2.2).
        for id in [0x00, 0x02, 0x03, 0x04, 0x05] {
            let mut wire = BytesMut::new();
            Frame::Settings({
                let mut s = Settings::new();
                s.insert(id, 0);
                s
            })
            .encode(&mut wire);
            let mut decoder = FrameDecoder::new();
            decoder.extend(wire.freeze());
            assert_eq!(decoder.next_frame().unwrap_err(), FrameError::Settings);
        }

        // Unknown identifier is preserved (the driver ignores it), known
        // ones surface.
        let mut s = Settings::new();
        s.insert(0x0100, 5);
        s.insert(SETTINGS_ENABLE_CONNECT_PROTOCOL, 1);
        let mut wire = BytesMut::new();
        Frame::Settings(s.clone()).encode(&mut wire);
        let mut decoder = FrameDecoder::new();
        decoder.extend(wire.freeze());
        let frames = decode_all(&mut decoder).unwrap();
        let [Frame::Settings(got), ..] = frames.as_slice() else {
            panic!("expected Settings, got {frames:?}");
        };
        assert_eq!(got.get(0x0100), Some(5));
        assert_eq!(got.get(SETTINGS_ENABLE_CONNECT_PROTOCOL), Some(1));

        // Odd-length payload (a lone identifier) -> H3_FRAME_ERROR.
        let mut decoder = FrameDecoder::new();
        decoder.extend(Bytes::from_static(&[0x04, 0x01, 0x06]));
        assert_eq!(decoder.next_frame().unwrap_err(), FrameError::Frame);
    }

    #[inline]
    fn distinct_test_ids(n: usize) -> Vec<u64> {
        // Distinct, non-reserved, non-grease identifiers for entry-cap
        // tests (grease `0x21 + 0x1f*k` and reserved ones are
        // skipped so every entry is inserted).
        let mut ids = Vec::new();
        let mut id = 0x1000u64;
        while ids.len() < n {
            if !is_reserved_setting(id) && !is_grease(id) {
                ids.push(id);
            }
            id += 1;
        }
        ids
    }

    #[test]
    fn settings_lookup_returns_first_value() {
        // `get` keeps the previous linear-scan semantics (first value
        // wins) while running in O(1).
        let mut s = Settings::new();
        s.insert(0x06, 1);
        s.insert(0x06, 2);
        assert_eq!(s.get(0x06), Some(1));
        assert_eq!(s.len(), 2);
        assert!(!s.is_empty());
        assert!(Settings::new().is_empty());
    }

    #[test]
    fn settings_rejects_too_many_entries() {
        // More than MAX_SETTINGS_ENTRIES distinct identifiers ->
        // H3_SETTINGS_ERROR after bounded work. The wire payload stays
        // under MAX_SETTINGS_PAYLOAD here, so this isolates the entry
        // cap (not the length cap).
        let mut s = Settings::new();
        for id in distinct_test_ids(MAX_SETTINGS_ENTRIES + 1) {
            s.insert(id, 0);
        }
        let mut wire = BytesMut::new();
        Frame::Settings(s).encode(&mut wire);
        assert!((wire.len() as u64) < MAX_SETTINGS_PAYLOAD + 16);
        let mut decoder = FrameDecoder::new();
        decoder.extend(wire.freeze());
        assert_eq!(decoder.next_frame().unwrap_err(), FrameError::Settings);
    }

    #[test]
    fn settings_at_cap_parses() {
        // Exactly MAX_SETTINGS_ENTRIES distinct identifiers is accepted.
        let mut s = Settings::new();
        for id in distinct_test_ids(MAX_SETTINGS_ENTRIES) {
            s.insert(id, 0);
        }
        let mut wire = BytesMut::new();
        Frame::Settings(s).encode(&mut wire);
        let mut decoder = FrameDecoder::new();
        decoder.extend(wire.freeze());
        let frame = decoder.next_frame().unwrap().unwrap();
        let Frame::Settings(got) = frame else {
            panic!("expected Settings, got {frame:?}");
        };
        assert_eq!(got.len(), MAX_SETTINGS_ENTRIES);
    }

    #[test]
    fn settings_rejects_oversized_payload_without_buffering() {
        // A SETTINGS length declaration beyond MAX_SETTINGS_PAYLOAD is
        // rejected from the header alone (H3_SETTINGS_ERROR), without
        // waiting for or buffering the payload.
        let mut wire = BytesMut::new();
        write_varint(FRAME_SETTINGS, &mut wire);
        write_varint(MAX_SETTINGS_PAYLOAD + 1, &mut wire);
        let header_len = wire.len();
        let mut decoder = FrameDecoder::new();
        decoder.extend(wire.freeze());
        assert_eq!(decoder.next_frame().unwrap_err(), FrameError::Settings);
        assert_eq!(decoder.buffered(), header_len);
    }

    #[test]
    fn oversized_frames_rejected_from_header() {
        // A buffered frame declaring beyond MAX_FRAME_PAYLOAD is rejected
        // immediately (H3_EXCESSIVE_LOAD) instead of buffering unboundedly.
        let mut wire = BytesMut::new();
        write_varint(FRAME_HEADERS, &mut wire);
        write_varint(MAX_FRAME_PAYLOAD + 1, &mut wire);
        let mut decoder = FrameDecoder::new();
        decoder.extend(wire.freeze());
        let err = decoder.next_frame().unwrap_err();
        assert_eq!(err, FrameError::ExcessiveLoad);
        assert_eq!(err.h3_code(), 0x0107);
    }

    #[test]
    fn a_one_gib_goaway_is_refused_from_its_header() {
        // h3spec's "MUST NOT buffer a frame longer than ..." case.
        let mut decoder = FrameDecoder::new();
        decoder.extend(Bytes::from_static(&[
            0x07, 0xc0, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00,
        ]));
        assert_eq!(decoder.next_frame().unwrap_err(), FrameError::ExcessiveLoad);
    }

    #[test]
    fn varint_frames_longer_than_a_varint_are_refused_unbuffered() {
        for ty in [FRAME_CANCEL_PUSH, FRAME_GOAWAY, FRAME_MAX_PUSH_ID] {
            let mut wire = BytesMut::new();
            write_varint(ty, &mut wire);
            write_varint(9, &mut wire);
            let header_len = wire.len();
            let mut decoder = FrameDecoder::new();
            decoder.extend(wire.freeze());
            assert_eq!(decoder.next_frame().unwrap_err(), FrameError::Frame);
            assert_eq!(decoder.buffered(), header_len);
        }
    }

    #[test]
    fn headers_over_the_field_section_limit_are_refused_unbuffered() {
        let mut wire = BytesMut::new();
        write_varint(FRAME_HEADERS, &mut wire);
        write_varint(65_537, &mut wire);
        let mut decoder = FrameDecoder::with_max_field_section(Some(65_536));
        decoder.extend(wire.freeze());
        assert_eq!(decoder.next_frame().unwrap_err(), FrameError::ExcessiveLoad);
        // At the limit it waits for the payload.
        let mut wire = BytesMut::new();
        write_varint(FRAME_HEADERS, &mut wire);
        write_varint(65_536, &mut wire);
        let mut decoder = FrameDecoder::with_max_field_section(Some(65_536));
        decoder.extend(wire.freeze());
        assert_eq!(decoder.next_frame(), Ok(None));
    }

    #[test]
    fn a_repeated_grease_setting_is_a_duplicate() {
        // h3spec's "treats a repeated setting identifier as an error
        // whatever its value": 0x40 (a grease value) twice.
        let mut decoder = FrameDecoder::new();
        decoder.extend(Bytes::from_static(&[
            0x04, 0x06, 0x40, 0x40, 0x00, 0x40, 0x40, 0x00,
        ]));
        assert_eq!(decoder.next_frame().unwrap_err(), FrameError::Settings);
    }

    #[test]
    fn fixed_value_frames_reject_bad_payloads() {
        // CANCEL_PUSH with no payload -> H3_FRAME_ERROR.
        let mut decoder = FrameDecoder::new();
        decoder.extend(Bytes::from_static(&[0x03, 0x00]));
        assert_eq!(decoder.next_frame().unwrap_err(), FrameError::Frame);

        // CANCEL_PUSH with trailing bytes -> H3_FRAME_ERROR.
        let mut decoder = FrameDecoder::new();
        decoder.extend(Bytes::from_static(&[0x03, 0x02, 0x01, 0x00]));
        assert_eq!(decoder.next_frame().unwrap_err(), FrameError::Frame);

        // GOAWAY with a minimal 1-byte value parses.
        let mut decoder = FrameDecoder::new();
        decoder.extend(Bytes::from_static(&[0x07, 0x01, 0x05]));
        assert_eq!(decode_all(&mut decoder).unwrap(), vec![Frame::Goaway(5)]);

        // Longer encodings than necessary of the ID, the type and the length
        // are valid (RFC 9000 Section 16).
        for wire in [
            &[0x07, 0x02, 0x40, 0x05][..],
            &[0x40, 0x07, 0x01, 0x05],
            &[0x07, 0xc0, 0, 0, 0, 0, 0, 0, 0x01, 0x05],
        ] {
            let mut decoder = FrameDecoder::new();
            decoder.extend(Bytes::copy_from_slice(wire));
            assert_eq!(decode_all(&mut decoder).unwrap(), vec![Frame::Goaway(5)]);
        }
    }

    #[test]
    fn push_promise_shapes() {
        // push ID plus field section.
        let mut decoder = FrameDecoder::new();
        decoder.extend(Bytes::from_static(&[0x05, 0x04, 0x01, b'a', b'b', b'c']));
        assert_eq!(
            decode_all(&mut decoder).unwrap(),
            vec![Frame::PushPromise {
                push_id: 1,
                field_section: Bytes::from_static(b"abc"),
            }]
        );

        // Empty field section.
        let mut decoder = FrameDecoder::new();
        decoder.extend(Bytes::from_static(&[0x05, 0x01, 0x01]));
        assert_eq!(
            decode_all(&mut decoder).unwrap(),
            vec![Frame::PushPromise {
                push_id: 1,
                field_section: Bytes::new(),
            }]
        );

        // Missing push ID -> H3_FRAME_ERROR.
        let mut decoder = FrameDecoder::new();
        decoder.extend(Bytes::from_static(&[0x05, 0x00]));
        assert_eq!(decoder.next_frame().unwrap_err(), FrameError::Frame);
    }

    #[test]
    fn varint_edge_encodings() {
        // Boundaries: 2^6-1 (1 byte), 2^6 (2 bytes), 2^14-1, 2^14, 2^30-1,
        // 2^30, 2^62-1 (max).
        for value in [
            (1 << 6) - 1,
            1 << 6,
            (1 << 14) - 1,
            1 << 14,
            (1 << 30) - 1,
            1 << 30,
            MAX_VARINT,
        ] {
            let mut wire = BytesMut::new();
            write_varint(value, &mut wire);
            assert_eq!(wire.len(), varint_size(value));
            let (got, n) = parse_varint(&wire).unwrap();
            assert_eq!(got, value);
            assert_eq!(n, wire.len());
        }

        // Longer encodings than necessary.
        assert_eq!(parse_varint(&[0x40, 0x00]), Some((0, 2)));
        assert_eq!(parse_varint(&[0x80, 0x00, 0x00, 0x40]), Some((64, 4)));
        assert_eq!(parse_varint(&[0x40, 0x40]), Some((64, 2)));
        // Truncated.
        assert_eq!(parse_varint(&[0x40]), None);
        assert_eq!(parse_varint(&[]), None);
    }

    #[test]
    fn clean_eof_with_truncated_frame_is_detectable() {
        let mut decoder = FrameDecoder::new();
        decoder.extend(Bytes::from_static(&[0x01, 0x05, b'a', b'b']));
        assert_eq!(decoder.next_frame().unwrap(), None);
        // Driver's clean-FIN check -> H3_FRAME_ERROR.
        assert!(decoder.is_mid_frame());
    }
}
