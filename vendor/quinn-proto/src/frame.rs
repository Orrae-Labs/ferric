use std::{
    fmt::{self, Write},
    mem,
    ops::{Range, RangeInclusive},
};

use bytes::{Buf, BufMut, Bytes};
use tinyvec::TinyVec;

use crate::{
    Dir, MAX_CID_SIZE, RESET_TOKEN_SIZE, ResetToken, StreamId, TransportError, TransportErrorCode,
    VarInt,
    cast::from_usize,
    coding::{self, BufExt, BufMutExt, UnexpectedEnd},
    range_set::ArrayRangeSet,
    shared::{ConnectionId, EcnCodepoint},
};

/// A QUIC frame type
#[derive(Copy, Clone, Eq, PartialEq)]
pub struct FrameType(u64);

impl FrameType {
    fn stream(self) -> Option<StreamInfo> {
        let flags = u8::try_from(self.0).ok()?;
        STREAM_TYS.contains(&self.0).then_some(StreamInfo(flags))
    }
    fn datagram(self) -> Option<DatagramInfo> {
        let flags = u8::try_from(self.0).ok()?;
        DATAGRAM_TYS
            .contains(&self.0)
            .then_some(DatagramInfo(flags))
    }
}

impl coding::Codec for FrameType {
    fn decode<B: Buf>(buf: &mut B) -> coding::Result<Self> {
        Ok(Self(buf.get_var()?))
    }
    fn encode<B: BufMut>(&self, buf: &mut B) {
        buf.write_var(self.0);
    }
}

pub(crate) trait FrameStruct {
    /// Smallest number of bytes this type of frame is guaranteed to fit within.
    const SIZE_BOUND: usize;
}

/// What a frame needs that has a type of one byte and one other field of at most eight
pub(crate) const ONE_FIELD_SIZE_BOUND: usize = 1 + VarInt::MAX_SIZE;

/// What a frame needs that has a type of one byte and two other fields of at most eight
pub(crate) const TWO_FIELDS_SIZE_BOUND: usize = 1 + 2 * VarInt::MAX_SIZE;

macro_rules! frame_types {
    {$($name:ident = $val:expr,)*} => {
        impl FrameType {
            $(pub(crate) const $name: FrameType = FrameType($val);)*
        }

        impl fmt::Debug for FrameType {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match self.0 {
                    $($val => f.write_str(stringify!($name)),)*
                    _ => write!(f, "Type({:02x})", self.0)
                }
            }
        }

        impl fmt::Display for FrameType {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match self.0 {
                    $($val => f.write_str(stringify!($name)),)*
                    ty if STREAM_TYS.contains(&ty) => f.write_str("STREAM"),
                    ty if DATAGRAM_TYS.contains(&ty) => f.write_str("DATAGRAM"),
                    _ => write!(f, "<unknown {:02x}>", self.0),
                }
            }
        }
    }
}

/// The bits in the type of a STREAM frame (RFC 9000 section 19.8)
const STREAM_FIN: u8 = 0x01;
const STREAM_LEN: u8 = 0x02;
const STREAM_OFF: u8 = 0x04;

/// The bit in the type of a DATAGRAM frame that has a length (RFC 9221 section 4)
const DATAGRAM_LEN: u8 = 0x01;

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
struct StreamInfo(u8);

impl StreamInfo {
    const fn fin(self) -> bool {
        self.0 & STREAM_FIN != 0
    }
    const fn len(self) -> bool {
        self.0 & STREAM_LEN != 0
    }
    const fn off(self) -> bool {
        self.0 & STREAM_OFF != 0
    }
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
struct DatagramInfo(u8);

impl DatagramInfo {
    const fn len(self) -> bool {
        self.0 & DATAGRAM_LEN != 0
    }
}

frame_types! {
    PADDING = 0x00,
    PING = 0x01,
    ACK = 0x02,
    ACK_ECN = 0x03,
    RESET_STREAM = 0x04,
    STOP_SENDING = 0x05,
    CRYPTO = 0x06,
    NEW_TOKEN = 0x07,
    // STREAM
    MAX_DATA = 0x10,
    MAX_STREAM_DATA = 0x11,
    MAX_STREAMS_BIDI = 0x12,
    MAX_STREAMS_UNI = 0x13,
    DATA_BLOCKED = 0x14,
    STREAM_DATA_BLOCKED = 0x15,
    STREAMS_BLOCKED_BIDI = 0x16,
    STREAMS_BLOCKED_UNI = 0x17,
    NEW_CONNECTION_ID = 0x18,
    RETIRE_CONNECTION_ID = 0x19,
    PATH_CHALLENGE = 0x1a,
    PATH_RESPONSE = 0x1b,
    CONNECTION_CLOSE = 0x1c,
    APPLICATION_CLOSE = 0x1d,
    HANDSHAKE_DONE = 0x1e,
    // Reliable stream resets
    RESET_STREAM_AT = 0x24,
    // ACK Frequency
    ACK_FREQUENCY = 0xaf,
    IMMEDIATE_ACK = 0x1f,
    // DATAGRAM
}

const STREAM_TYS: RangeInclusive<u64> = RangeInclusive::new(0x08, 0x0f);
const DATAGRAM_TYS: RangeInclusive<u64> = RangeInclusive::new(0x30, 0x31);

#[derive(Debug)]
pub(crate) enum Frame {
    Padding,
    Ping,
    Ack(Ack),
    ResetStream(ResetStream),
    ResetStreamAt(ResetStreamAt),
    StopSending(StopSending),
    Crypto(Crypto),
    NewToken(NewToken),
    Stream(Stream),
    MaxData(VarInt),
    MaxStreamData { id: StreamId, offset: u64 },
    MaxStreams { dir: Dir, count: u64 },
    DataBlocked { offset: u64 },
    StreamDataBlocked { id: StreamId, offset: u64 },
    StreamsBlocked { dir: Dir, limit: u64 },
    NewConnectionId(NewConnectionId),
    RetireConnectionId { sequence: u64 },
    PathChallenge(u64),
    PathResponse(u64),
    Close(Close),
    Datagram(Datagram),
    AckFrequency(AckFrequency),
    ImmediateAck,
    HandshakeDone,
}

impl Frame {
    pub(crate) const fn ty(&self) -> FrameType {
        use Frame::{
            Ack, AckFrequency, Close, Crypto, DataBlocked, Datagram, HandshakeDone, ImmediateAck,
            MaxData, MaxStreamData, MaxStreams, NewConnectionId, NewToken, Padding, PathChallenge,
            PathResponse, Ping, ResetStream, ResetStreamAt, RetireConnectionId, StopSending,
            Stream, StreamDataBlocked, StreamsBlocked,
        };
        match *self {
            Padding => FrameType::PADDING,
            ResetStream(_) => FrameType::RESET_STREAM,
            ResetStreamAt(_) => FrameType::RESET_STREAM_AT,
            Close(self::Close::Connection(_)) => FrameType::CONNECTION_CLOSE,
            Close(self::Close::Application(_)) => FrameType::APPLICATION_CLOSE,
            MaxData(_) => FrameType::MAX_DATA,
            MaxStreamData { .. } => FrameType::MAX_STREAM_DATA,
            MaxStreams { dir: Dir::Bi, .. } => FrameType::MAX_STREAMS_BIDI,
            MaxStreams { dir: Dir::Uni, .. } => FrameType::MAX_STREAMS_UNI,
            Ping => FrameType::PING,
            DataBlocked { .. } => FrameType::DATA_BLOCKED,
            StreamDataBlocked { .. } => FrameType::STREAM_DATA_BLOCKED,
            StreamsBlocked { dir: Dir::Bi, .. } => FrameType::STREAMS_BLOCKED_BIDI,
            StreamsBlocked { dir: Dir::Uni, .. } => FrameType::STREAMS_BLOCKED_UNI,
            StopSending { .. } => FrameType::STOP_SENDING,
            RetireConnectionId { .. } => FrameType::RETIRE_CONNECTION_ID,
            Ack(_) => FrameType::ACK,
            Stream(ref stream) => {
                let mut ty = *STREAM_TYS.start();
                if stream.fin {
                    ty |= STREAM_FIN as u64;
                }
                if stream.offset != 0 {
                    ty |= STREAM_OFF as u64;
                }
                FrameType(ty)
            }
            PathChallenge(_) => FrameType::PATH_CHALLENGE,
            PathResponse(_) => FrameType::PATH_RESPONSE,
            NewConnectionId { .. } => FrameType::NEW_CONNECTION_ID,
            Crypto(_) => FrameType::CRYPTO,
            NewToken(_) => FrameType::NEW_TOKEN,
            Datagram(_) => FrameType(*DATAGRAM_TYS.start()),
            AckFrequency(_) => FrameType::ACK_FREQUENCY,
            ImmediateAck => FrameType::IMMEDIATE_ACK,
            HandshakeDone => FrameType::HANDSHAKE_DONE,
        }
    }

    /// Whether 0-RTT packets can have this frame (RFC 9000 section 12.4, table 3)
    pub(crate) const fn is_allowed_in_0rtt(&self) -> bool {
        match self {
            Self::Ack(_)
            | Self::Crypto(_)
            | Self::NewToken(_)
            | Self::RetireConnectionId { .. }
            | Self::PathResponse(_)
            | Self::Close(Close::Connection(_))
            | Self::HandshakeDone => false,
            Self::Padding
            | Self::Ping
            | Self::ResetStream(_)
            | Self::ResetStreamAt(_)
            | Self::StopSending(_)
            | Self::Stream(_)
            | Self::MaxData(_)
            | Self::MaxStreamData { .. }
            | Self::MaxStreams { .. }
            | Self::DataBlocked { .. }
            | Self::StreamDataBlocked { .. }
            | Self::StreamsBlocked { .. }
            | Self::NewConnectionId(_)
            | Self::PathChallenge(_)
            | Self::Close(Close::Application(_))
            | Self::Datagram(_)
            | Self::AckFrequency(_)
            | Self::ImmediateAck => true,
        }
    }

    pub(crate) const fn is_ack_eliciting(&self) -> bool {
        !matches!(*self, Self::Ack(_) | Self::Padding | Self::Close(_))
    }
}

#[derive(Clone, Debug)]
pub(crate) enum Close {
    Connection(ConnectionClose),
    Application(ApplicationClose),
}

impl Close {
    pub(crate) fn encode<W: BufMut>(&self, out: &mut W, max_len: usize) {
        match *self {
            Self::Connection(ref close) => close.encode(out, max_len),
            Self::Application(ref close) => close.encode(out, max_len),
        }
    }

    pub(crate) const fn is_transport_layer(&self) -> bool {
        matches!(*self, Self::Connection(_))
    }
}

impl From<TransportError> for Close {
    fn from(error: TransportError) -> Self {
        Self::Connection(error.into())
    }
}
impl From<ConnectionClose> for Close {
    fn from(close: ConnectionClose) -> Self {
        Self::Connection(close)
    }
}
impl From<ApplicationClose> for Close {
    fn from(close: ApplicationClose) -> Self {
        Self::Application(close)
    }
}

/// Reason given by the transport for closing the connection
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionClose {
    /// Class of error as encoded in the specification
    pub error_code: TransportErrorCode,
    /// Type of frame that caused the close
    pub frame_type: Option<FrameType>,
    /// Human-readable reason for the close
    pub reason: Bytes,
}

impl fmt::Display for ConnectionClose {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.error_code.fmt(f)?;
        if !self.reason.as_ref().is_empty() {
            f.write_str(": ")?;
            f.write_str(&String::from_utf8_lossy(&self.reason))?;
        }
        Ok(())
    }
}

impl From<TransportError> for ConnectionClose {
    fn from(error: TransportError) -> Self {
        Self {
            error_code: error.code,
            frame_type: error.frame,
            reason: error.reason.into(),
        }
    }
}

impl FrameStruct for ConnectionClose {
    const SIZE_BOUND: usize = 1 + 3 * VarInt::MAX_SIZE;
}

impl ConnectionClose {
    pub(crate) fn encode<W: BufMut>(&self, out: &mut W, max_len: usize) {
        out.write(FrameType::CONNECTION_CLOSE); // 1 byte
        out.write(self.error_code); // <= 8 bytes
        let ty = self.frame_type.map_or(0, |ty| ty.0);
        out.write_var(ty); // <= 8 bytes
        let max_len = max_len.saturating_sub(
            1 + VarInt(self.error_code.into()).size()
                + VarInt(ty).size()
                + VarInt(from_usize(self.reason.len())).size(),
        );
        write_reason(&self.reason, max_len, out);
    }
}

/// Writes the reason for closing a connection, cut to `max_len`
fn write_reason<W: BufMut>(reason: &[u8], max_len: usize, out: &mut W) {
    let reason = reason.get(..max_len).unwrap_or(reason);
    out.write_var(from_usize(reason.len())); // <= 8 bytes
    out.put_slice(reason); // whatever's left
}

/// Reason given by an application for closing the connection
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplicationClose {
    /// Application-specific reason code
    pub error_code: VarInt,
    /// Human-readable reason for the close
    pub reason: Bytes,
}

impl fmt::Display for ApplicationClose {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.reason.as_ref().is_empty() {
            self.error_code.fmt(f)?;
        } else {
            f.write_str(&String::from_utf8_lossy(&self.reason))?;
            f.write_str(" (code ")?;
            self.error_code.fmt(f)?;
            f.write_str(")")?;
        }
        Ok(())
    }
}

impl FrameStruct for ApplicationClose {
    const SIZE_BOUND: usize = TWO_FIELDS_SIZE_BOUND;
}

impl ApplicationClose {
    pub(crate) fn encode<W: BufMut>(&self, out: &mut W, max_len: usize) {
        out.write(FrameType::APPLICATION_CLOSE); // 1 byte
        out.write(self.error_code); // <= 8 bytes
        let max_len = max_len.saturating_sub(
            1 + self.error_code.size() + VarInt(from_usize(self.reason.len())).size(),
        );
        write_reason(&self.reason, max_len, out);
    }
}

#[derive(Clone, Eq, PartialEq)]
pub(crate) struct Ack {
    pub largest: u64,
    pub delay: u64,
    pub additional: Bytes,
    pub ecn: Option<EcnCounts>,
}

impl fmt::Debug for Ack {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut ranges = "[".to_string();
        let mut first = true;
        for range in self {
            if !first {
                ranges.push(',');
            }
            write!(ranges, "{range:?}")?;
            first = false;
        }
        ranges.push(']');

        f.debug_struct("Ack")
            .field("largest", &self.largest)
            .field("delay", &self.delay)
            .field("ecn", &self.ecn)
            .field("ranges", &ranges)
            .finish_non_exhaustive()
    }
}

impl<'a> IntoIterator for &'a Ack {
    type Item = RangeInclusive<u64>;
    type IntoIter = AckIter<'a>;

    fn into_iter(self) -> AckIter<'a> {
        AckIter::new(self.largest, &self.additional)
    }
}

impl Ack {
    /// Writes a frame for `ranges`, or nothing if there are none
    pub(crate) fn encode<W: BufMut>(
        delay: u64,
        ranges: &ArrayRangeSet,
        ecn: Option<&EcnCounts>,
        buf: &mut W,
    ) {
        let mut rest = ranges.iter().rev();
        let Some(first) = rest.next() else {
            return;
        };
        let largest = first.end - 1;
        let first_size = first.end - first.start;
        buf.write(if ecn.is_some() {
            FrameType::ACK_ECN
        } else {
            FrameType::ACK
        });
        buf.write_var(largest);
        buf.write_var(delay);
        buf.write_var(from_usize(ranges.len()) - 1);
        buf.write_var(first_size - 1);
        let mut prev = first.start;
        for block in rest {
            let size = block.end - block.start;
            buf.write_var(prev - block.end - 1);
            buf.write_var(size - 1);
            prev = block.start;
        }
        if let Some(counts) = ecn {
            counts.encode(buf);
        }
    }
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) struct EcnCounts {
    pub ect0: u64,
    pub ect1: u64,
    pub ce: u64,
}

impl std::ops::AddAssign<EcnCodepoint> for EcnCounts {
    fn add_assign(&mut self, rhs: EcnCodepoint) {
        match rhs {
            EcnCodepoint::Ect0 => {
                self.ect0 += 1;
            }
            EcnCodepoint::Ect1 => {
                self.ect1 += 1;
            }
            EcnCodepoint::Ce => {
                self.ce += 1;
            }
        }
    }
}

impl EcnCounts {
    pub(crate) const ZERO: Self = Self {
        ect0: 0,
        ect1: 0,
        ce: 0,
    };

    pub(crate) fn encode<W: BufMut>(&self, out: &mut W) {
        out.write_var(self.ect0);
        out.write_var(self.ect1);
        out.write_var(self.ce);
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Stream {
    pub(crate) id: StreamId,
    pub(crate) offset: u64,
    pub(crate) fin: bool,
    pub(crate) data: Bytes,
}

impl FrameStruct for Stream {
    const SIZE_BOUND: usize = 1 + 3 * VarInt::MAX_SIZE;
}

/// Metadata from a stream frame
#[derive(Debug, Clone)]
pub(crate) struct StreamMeta {
    pub(crate) id: StreamId,
    pub(crate) offsets: Range<u64>,
    pub(crate) fin: bool,
}

// This manual implementation exists because `Default` is not implemented for `StreamId`
impl Default for StreamMeta {
    fn default() -> Self {
        Self {
            id: StreamId(0),
            offsets: 0..0,
            fin: false,
        }
    }
}

impl StreamMeta {
    pub(crate) fn encode<W: BufMut>(&self, length: bool, out: &mut W) {
        let mut ty = *STREAM_TYS.start();
        if self.offsets.start != 0 {
            ty |= u64::from(STREAM_OFF);
        }
        if length {
            ty |= u64::from(STREAM_LEN);
        }
        if self.fin {
            ty |= u64::from(STREAM_FIN);
        }
        out.write_var(ty); // 1 byte
        out.write(self.id); // <=8 bytes
        if self.offsets.start != 0 {
            out.write_var(self.offsets.start); // <=8 bytes
        }
        if length {
            out.write_var(self.offsets.end - self.offsets.start); // <=8 bytes
        }
    }
}

/// A vector of [`StreamMeta`] with optimization for the single element case
pub(crate) type StreamMetaVec = TinyVec<[StreamMeta; 1]>;

#[derive(Debug, Clone)]
pub(crate) struct Crypto {
    pub(crate) offset: u64,
    pub(crate) data: Bytes,
}

impl Crypto {
    pub(crate) const SIZE_BOUND: usize = TWO_FIELDS_SIZE_BOUND;

    pub(crate) fn encode<W: BufMut>(&self, out: &mut W) {
        out.write(FrameType::CRYPTO);
        out.write_var(self.offset);
        out.write_var(from_usize(self.data.len()));
        out.put_slice(&self.data);
    }
}

#[derive(Debug, Clone)]
pub(crate) struct NewToken {
    pub(crate) token: Bytes,
}

impl NewToken {
    pub(crate) fn encode<W: BufMut>(&self, out: &mut W) {
        out.write(FrameType::NEW_TOKEN);
        out.write_var(from_usize(self.token.len()));
        out.put_slice(&self.token);
    }

    pub(crate) fn size(&self) -> usize {
        1 + VarInt(from_usize(self.token.len())).size() + self.token.len()
    }
}

pub(crate) struct Iter {
    bytes: Bytes,
    last_ty: Option<FrameType>,
}

impl Iter {
    pub(crate) fn new(payload: Bytes) -> Result<Self, TransportError> {
        if payload.is_empty() {
            // "An endpoint MUST treat receipt of a packet containing no frames as a
            // connection error of type PROTOCOL_VIOLATION."
            // https://www.rfc-editor.org/rfc/rfc9000.html#name-frames-and-frame-types
            return Err(TransportError::PROTOCOL_VIOLATION(
                "packet payload is empty",
            ));
        }

        Ok(Self {
            bytes: payload,
            last_ty: None,
        })
    }

    fn take_len(&mut self) -> Result<Bytes, UnexpectedEnd> {
        let len = self.bytes.get_var()?;
        let len = usize::try_from(len).map_err(|_| UnexpectedEnd)?;
        if len > self.bytes.remaining() {
            return Err(UnexpectedEnd);
        }
        Ok(self.bytes.split_to(len))
    }

    fn try_next(&mut self) -> Result<Frame, IterErr> {
        let ty = self.bytes.get::<FrameType>()?;
        self.last_ty = Some(ty);
        Ok(match ty {
            FrameType::PADDING => {
                // An Initial packet can be padding for the most part
                let run = self.bytes.iter().take_while(|&&byte| byte == 0).count();
                self.bytes.advance(run);
                Frame::Padding
            }
            FrameType::RESET_STREAM => Frame::ResetStream(ResetStream {
                id: self.bytes.get()?,
                error_code: self.bytes.get()?,
                final_offset: self.bytes.get()?,
            }),
            FrameType::RESET_STREAM_AT => self.reset_stream_at()?,
            FrameType::CONNECTION_CLOSE => Frame::Close(Close::Connection(ConnectionClose {
                error_code: self.bytes.get()?,
                frame_type: {
                    let ty = self.bytes.get_var()?;
                    if ty == 0 { None } else { Some(FrameType(ty)) }
                },
                reason: self.take_len()?,
            })),
            FrameType::APPLICATION_CLOSE => Frame::Close(Close::Application(ApplicationClose {
                error_code: self.bytes.get()?,
                reason: self.take_len()?,
            })),
            FrameType::MAX_DATA => Frame::MaxData(self.bytes.get()?),
            FrameType::MAX_STREAM_DATA => Frame::MaxStreamData {
                id: self.bytes.get()?,
                offset: self.bytes.get_var()?,
            },
            FrameType::MAX_STREAMS_BIDI => Frame::MaxStreams {
                dir: Dir::Bi,
                count: self.bytes.get_var()?,
            },
            FrameType::MAX_STREAMS_UNI => Frame::MaxStreams {
                dir: Dir::Uni,
                count: self.bytes.get_var()?,
            },
            FrameType::PING => Frame::Ping,
            FrameType::DATA_BLOCKED => Frame::DataBlocked {
                offset: self.bytes.get_var()?,
            },
            FrameType::STREAM_DATA_BLOCKED => Frame::StreamDataBlocked {
                id: self.bytes.get()?,
                offset: self.bytes.get_var()?,
            },
            FrameType::STREAMS_BLOCKED_BIDI => Frame::StreamsBlocked {
                dir: Dir::Bi,
                limit: self.bytes.get_var()?,
            },
            FrameType::STREAMS_BLOCKED_UNI => Frame::StreamsBlocked {
                dir: Dir::Uni,
                limit: self.bytes.get_var()?,
            },
            FrameType::STOP_SENDING => Frame::StopSending(StopSending {
                id: self.bytes.get()?,
                error_code: self.bytes.get()?,
            }),
            FrameType::RETIRE_CONNECTION_ID => Frame::RetireConnectionId {
                sequence: self.bytes.get_var()?,
            },
            FrameType::ACK | FrameType::ACK_ECN => self.ack(ty == FrameType::ACK_ECN)?,
            FrameType::PATH_CHALLENGE => Frame::PathChallenge(self.bytes.get()?),
            FrameType::PATH_RESPONSE => Frame::PathResponse(self.bytes.get()?),
            FrameType::NEW_CONNECTION_ID => self.new_connection_id()?,
            FrameType::CRYPTO => Frame::Crypto(Crypto {
                offset: self.bytes.get_var()?,
                data: self.take_len()?,
            }),
            FrameType::NEW_TOKEN => Frame::NewToken(NewToken {
                token: self.take_len()?,
            }),
            FrameType::HANDSHAKE_DONE => Frame::HandshakeDone,
            FrameType::ACK_FREQUENCY => Frame::AckFrequency(AckFrequency {
                sequence: self.bytes.get()?,
                ack_eliciting_threshold: self.bytes.get()?,
                request_max_ack_delay: self.bytes.get()?,
                reordering_threshold: self.bytes.get()?,
            }),
            FrameType::IMMEDIATE_ACK => Frame::ImmediateAck,
            _ => self.stream_or_datagram(ty)?,
        })
    }

    fn stream_or_datagram(&mut self, ty: FrameType) -> Result<Frame, IterErr> {
        if let Some(info) = ty.stream() {
            Ok(Frame::Stream(Stream {
                id: self.bytes.get()?,
                offset: if info.off() { self.bytes.get_var()? } else { 0 },
                fin: info.fin(),
                data: self.data(info.len())?,
            }))
        } else if let Some(info) = ty.datagram() {
            Ok(Frame::Datagram(Datagram {
                data: self.data(info.len())?,
            }))
        } else {
            Err(IterErr::InvalidFrameId)
        }
    }

    /// The data at the end of a frame, which has a length or goes to the end of the packet
    fn data(&mut self, has_length: bool) -> Result<Bytes, UnexpectedEnd> {
        if has_length {
            self.take_len()
        } else {
            Ok(mem::take(&mut self.bytes))
        }
    }

    fn ack(&mut self, with_ecn: bool) -> Result<Frame, IterErr> {
        let largest = self.bytes.get_var()?;
        let delay = self.bytes.get_var()?;
        let extra_blocks = self.bytes.get_var()?;
        let len = scan_ack_blocks(&self.bytes, largest, extra_blocks)?;
        Ok(Frame::Ack(Ack {
            delay,
            largest,
            additional: self.bytes.split_to(len),
            ecn: if with_ecn {
                Some(EcnCounts {
                    ect0: self.bytes.get_var()?,
                    ect1: self.bytes.get_var()?,
                    ce: self.bytes.get_var()?,
                })
            } else {
                None
            },
        }))
    }

    fn reset_stream_at(&mut self) -> Result<Frame, IterErr> {
        let frame = ResetStreamAt {
            id: self.bytes.get()?,
            error_code: self.bytes.get()?,
            final_offset: self.bytes.get()?,
            reliable_size: self.bytes.get()?,
        };
        if frame.reliable_size > frame.final_offset {
            return Err(IterErr::Malformed);
        }
        Ok(Frame::ResetStreamAt(frame))
    }

    fn new_connection_id(&mut self) -> Result<Frame, IterErr> {
        let sequence = self.bytes.get_var()?;
        let retire_prior_to = self.bytes.get_var()?;
        if retire_prior_to > sequence {
            return Err(IterErr::Malformed);
        }
        let length = usize::from(self.bytes.get::<u8>()?);
        if length > MAX_CID_SIZE || length == 0 {
            return Err(IterErr::Malformed);
        }
        if length > self.bytes.remaining() {
            return Err(IterErr::UnexpectedEnd);
        }
        let id = ConnectionId::new(&self.bytes.split_to(length));
        if self.bytes.remaining() < RESET_TOKEN_SIZE {
            return Err(IterErr::UnexpectedEnd);
        }
        let mut reset_token = [0; RESET_TOKEN_SIZE];
        self.bytes.copy_to_slice(&mut reset_token);
        Ok(Frame::NewConnectionId(NewConnectionId {
            sequence,
            retire_prior_to,
            id,
            reset_token: reset_token.into(),
        }))
    }
}

impl Iterator for Iter {
    type Item = Result<Frame, InvalidFrame>;
    fn next(&mut self) -> Option<Self::Item> {
        if !self.bytes.has_remaining() {
            return None;
        }
        match self.try_next() {
            Ok(frame) => Some(Ok(frame)),
            Err(error) => {
                // Corrupt frame, skip it and everything that follows
                self.bytes.clear();
                Some(Err(InvalidFrame {
                    ty: self.last_ty,
                    reason: error.reason(),
                }))
            }
        }
    }
}

#[derive(Debug)]
pub(crate) struct InvalidFrame {
    pub(crate) ty: Option<FrameType>,
    pub(crate) reason: &'static str,
}

impl From<InvalidFrame> for TransportError {
    fn from(err: InvalidFrame) -> Self {
        Self {
            frame: err.ty,
            ..Self::FRAME_ENCODING_ERROR(err.reason)
        }
    }
}

/// Validate exactly `count` ACK ranges in `buf` and return the number of bytes they cover
fn scan_ack_blocks(mut buf: &[u8], largest: u64, count: u64) -> Result<usize, IterErr> {
    let total_len = buf.remaining();
    let first_block = buf.get_var()?;
    let mut smallest = largest.checked_sub(first_block).ok_or(IterErr::Malformed)?;
    for _ in 0..count {
        let gap = buf.get_var()?;
        smallest = smallest.checked_sub(gap + 2).ok_or(IterErr::Malformed)?;
        let block = buf.get_var()?;
        smallest = smallest.checked_sub(block).ok_or(IterErr::Malformed)?;
    }
    Ok(total_len - buf.remaining())
}

enum IterErr {
    UnexpectedEnd,
    InvalidFrameId,
    Malformed,
}

impl IterErr {
    const fn reason(&self) -> &'static str {
        use IterErr::{InvalidFrameId, Malformed, UnexpectedEnd};
        match *self {
            UnexpectedEnd => "unexpected end",
            InvalidFrameId => "invalid frame ID",
            Malformed => "malformed",
        }
    }
}

impl From<UnexpectedEnd> for IterErr {
    fn from(_: UnexpectedEnd) -> Self {
        Self::UnexpectedEnd
    }
}

#[derive(Debug, Clone)]
pub(crate) struct AckIter<'a> {
    largest: u64,
    data: &'a [u8],
}

impl<'a> AckIter<'a> {
    const fn new(largest: u64, data: &'a [u8]) -> Self {
        Self { largest, data }
    }
}

impl Iterator for AckIter<'_> {
    type Item = RangeInclusive<u64>;
    fn next(&mut self) -> Option<RangeInclusive<u64>> {
        let block = self.data.get_var().ok()?;
        let largest = self.largest;
        if let Ok(gap) = self.data.get_var() {
            self.largest -= block + gap + 2;
        }
        Some(largest - block..=largest)
    }
}

#[derive(Debug, Copy, Clone)]
pub(crate) struct ResetStream {
    pub(crate) id: StreamId,
    pub(crate) error_code: VarInt,
    pub(crate) final_offset: VarInt,
}

impl FrameStruct for ResetStream {
    const SIZE_BOUND: usize = 1 + 3 * VarInt::MAX_SIZE;
}

impl ResetStream {
    pub(crate) fn encode<W: BufMut>(&self, out: &mut W) {
        out.write(FrameType::RESET_STREAM); // 1 byte
        out.write(self.id); // <= 8 bytes
        out.write(self.error_code); // <= 8 bytes
        out.write(self.final_offset); // <= 8 bytes
    }
}

/// Abandons a stream, but still delivers the start of its data
/// (draft-ietf-quic-reliable-stream-reset section 4)
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(crate) struct ResetStreamAt {
    pub(crate) id: StreamId,
    pub(crate) error_code: VarInt,
    pub(crate) final_offset: VarInt,
    /// How many bytes from the start of the stream are still delivered
    pub(crate) reliable_size: VarInt,
}

impl FrameStruct for ResetStreamAt {
    const SIZE_BOUND: usize = 1 + 4 * VarInt::MAX_SIZE;
}

impl ResetStreamAt {
    pub(crate) fn encode<W: BufMut>(&self, out: &mut W) {
        out.write(FrameType::RESET_STREAM_AT); // 1 byte
        out.write(self.id); // <= 8 bytes
        out.write(self.error_code); // <= 8 bytes
        out.write(self.final_offset); // <= 8 bytes
        out.write(self.reliable_size); // <= 8 bytes
    }
}

impl From<ResetStream> for ResetStreamAt {
    fn from(frame: ResetStream) -> Self {
        Self {
            id: frame.id,
            error_code: frame.error_code,
            final_offset: frame.final_offset,
            reliable_size: VarInt(0),
        }
    }
}

#[derive(Debug, Copy, Clone)]
pub(crate) struct StopSending {
    pub(crate) id: StreamId,
    pub(crate) error_code: VarInt,
}

impl FrameStruct for StopSending {
    const SIZE_BOUND: usize = TWO_FIELDS_SIZE_BOUND;
}

impl StopSending {
    pub(crate) fn encode<W: BufMut>(&self, out: &mut W) {
        out.write(FrameType::STOP_SENDING); // 1 byte
        out.write(self.id); // <= 8 bytes
        out.write(self.error_code); // <= 8 bytes
    }
}

#[derive(Debug, Copy, Clone)]
pub(crate) struct NewConnectionId {
    pub(crate) sequence: u64,
    pub(crate) retire_prior_to: u64,
    pub(crate) id: ConnectionId,
    pub(crate) reset_token: ResetToken,
}

impl NewConnectionId {
    pub(crate) fn encode<W: BufMut>(&self, out: &mut W) {
        out.write(FrameType::NEW_CONNECTION_ID);
        out.write_var(self.sequence);
        out.write_var(self.retire_prior_to);
        self.id.encode_long(out);
        out.put_slice(&self.reset_token);
    }
}

impl FrameStruct for NewConnectionId {
    const SIZE_BOUND: usize = TWO_FIELDS_SIZE_BOUND + 1 + MAX_CID_SIZE + RESET_TOKEN_SIZE;
}

/// An unreliable datagram
#[derive(Debug, Clone)]
pub struct Datagram {
    /// Payload
    pub data: Bytes,
}

impl FrameStruct for Datagram {
    const SIZE_BOUND: usize = ONE_FIELD_SIZE_BOUND;
}

impl Datagram {
    pub(crate) fn encode(&self, length: bool, out: &mut Vec<u8>) {
        let mut ty = *DATAGRAM_TYS.start();
        if length {
            ty |= u64::from(DATAGRAM_LEN);
        }
        out.write(FrameType(ty)); // 1 byte
        if length {
            out.write_var(from_usize(self.data.len())); // <= 8 bytes
        }
        out.extend_from_slice(&self.data);
    }

    pub(crate) fn size(&self, length: bool) -> usize {
        1 + if length {
            VarInt(from_usize(self.data.len())).size()
        } else {
            0
        } + self.data.len()
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(crate) struct AckFrequency {
    pub(crate) sequence: VarInt,
    pub(crate) ack_eliciting_threshold: VarInt,
    pub(crate) request_max_ack_delay: VarInt,
    pub(crate) reordering_threshold: VarInt,
}

impl AckFrequency {
    pub(crate) fn encode<W: BufMut>(&self, buf: &mut W) {
        buf.write(FrameType::ACK_FREQUENCY);
        buf.write(self.sequence);
        buf.write(self.ack_eliciting_threshold);
        buf.write(self.request_max_ack_delay);
        buf.write(self.reordering_threshold);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::coding::Codec;
    use std::assert_matches;

    fn frames(buf: Vec<u8>) -> Vec<Frame> {
        Iter::new(Bytes::from(buf))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
    }

    #[test]
    fn ack_coding() {
        const PACKETS: &[u64] = &[1, 2, 3, 5, 10, 11, 14];
        const ECN: EcnCounts = EcnCounts {
            ect0: 42,
            ect1: 24,
            ce: 12,
        };
        let mut ranges = ArrayRangeSet::new();
        for &packet in PACKETS {
            ranges.insert(packet..packet + 1);
        }
        let mut buf = Vec::new();
        Ack::encode(42, &ranges, Some(&ECN), &mut buf);
        let frames = frames(buf);
        assert_eq!(frames.len(), 1);
        let Frame::Ack(ref ack) = frames[0] else {
            panic!("incorrect frame {:?}", frames[0]);
        };
        let mut packets = ack.into_iter().flatten().collect::<Vec<_>>();
        packets.sort_unstable();
        assert_eq!(&packets[..], PACKETS);
        assert_eq!(ack.ecn, Some(ECN));
    }

    #[test]
    fn ack_frequency_coding() {
        let mut buf = Vec::new();
        let original = AckFrequency {
            sequence: VarInt(42),
            ack_eliciting_threshold: VarInt(20),
            request_max_ack_delay: VarInt(50_000),
            reordering_threshold: VarInt(1),
        };
        original.encode(&mut buf);
        let frames = frames(buf);
        assert_eq!(frames.len(), 1);
        assert_matches!(&frames[0], Frame::AckFrequency(decoded) if decoded == &original);
    }

    #[test]
    fn immediate_ack_coding() {
        let mut buf = Vec::new();
        FrameType::IMMEDIATE_ACK.encode(&mut buf);
        let frames = frames(buf);
        assert_eq!(frames.len(), 1);
        assert_matches!(&frames[0], Frame::ImmediateAck);
    }

    /// Draft section 4 of reliable stream resets: the reliable size is at most the final size
    #[test]
    fn reset_stream_at_decoding() {
        let decode = |payload: &[u8]| {
            Iter::new(Bytes::copy_from_slice(payload))
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
        };
        for (payload, reliable_size) in [(&[0x24, 2, 7, 5, 5][..], 5), (&[0x24, 2, 7, 5, 0], 0)] {
            let frame = ResetStreamAt {
                id: StreamId(2),
                error_code: VarInt(7),
                final_offset: VarInt(5),
                reliable_size: VarInt(reliable_size),
            };
            assert_matches!(decode(payload).unwrap()[..], [Frame::ResetStreamAt(x)] if x == frame);
        }
        // Each length of a varint, up to the bound
        let values = [0, 1 << 6, 1 << 14, 1 << 30, VarInt::MAX.into_inner()];
        for (value, length) in values.into_iter().zip([5, 9, 17, 33, 33]) {
            let frame = ResetStreamAt {
                id: StreamId(value),
                error_code: VarInt(value),
                final_offset: VarInt(value),
                reliable_size: VarInt(value),
            };
            let mut buf = Vec::new();
            frame.encode(&mut buf);
            assert_eq!(buf.len(), length);
            assert!(buf.len() <= ResetStreamAt::SIZE_BOUND);
            assert_matches!(decode(&buf).unwrap()[..], [Frame::ResetStreamAt(x)] if x == frame);
        }

        assert_eq!(decode(&[0x24, 2, 7, 5, 6]).unwrap_err().reason, "malformed");
        for length in 1..5 {
            decode(&[0x24, 2, 7, 5, 5][..length]).unwrap_err();
        }
    }

    #[test]
    fn padding_run_is_one_frame() {
        let mut buf = vec![0; 1100];
        buf.write(FrameType::PING);
        buf.extend_from_slice(&[0; 50]);
        let frames = frames(buf);
        assert_eq!(frames.len(), 3);
        assert_matches!(frames[0], Frame::Padding);
        assert_matches!(frames[1], Frame::Ping);
        assert_matches!(frames[2], Frame::Padding);
    }
}
