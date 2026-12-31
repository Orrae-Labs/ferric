//! HTTP/2 frame codec (RFC 9113 Section 6).
//!
//! Parses and writes the 9-octet frame header and every frame type:
//! DATA, HEADERS, PRIORITY, `RST_STREAM`, SETTINGS, `PUSH_PROMISE`, PING,
//! GOAWAY, `WINDOW_UPDATE` and CONTINUATION, including PADDED and
//! PRIORITY flags. Validation covers frame-size limits, stream-id rules,
//! settings values and field-block continuation discipline. Unknown
//! frame types are ignored (RFC 9113 Section 4.1).
//!
//! The decoder is incremental: feed it bytes with [`FrameDecoder::extend`]
//! and call [`FrameDecoder::next_frame`]; it returns `Ok(None)` until a
//! complete frame is buffered.
//!
//! Stream and connection semantics (flow control, settings tracking,
//! lifecycle) are not part of this module.

use super::error::{H2Error, Reason};
use bytes::{Bytes, BytesMut};

/// Length of the fixed frame header (RFC 9113 Section 4.1).
pub const FRAME_HEADER_LEN: usize = 9;
/// The initial maximum frame payload size (RFC 9113 Section 4.2).
pub const DEFAULT_MAX_FRAME_SIZE: usize = INITIAL_MAX_FRAME_SIZE_SETTING as usize;
/// [`DEFAULT_MAX_FRAME_SIZE`] as the value of `SETTINGS_MAX_FRAME_SIZE`.
pub(super) const INITIAL_MAX_FRAME_SIZE_SETTING: u32 = 16_384;
/// The largest settable frame payload size (2^24-1).
pub const MAX_FRAME_SIZE_LIMIT: usize = 16_777_215;
/// The initial connection flow-control window (RFC 9113 Section 6.9.1).
///
/// The connection window is always 65535 octets initially; unlike the
/// per-stream window it cannot be raised via SETTINGS, only via
/// `WINDOW_UPDATE`.
pub const DEFAULT_CONNECTION_WINDOW_SIZE: u32 = 65_535;
/// The initial per-stream flow-control window that this server advertises.
///
/// It goes out in SETTINGS (RFC 9113 Section 6.5.2). The protocol default is
/// 65535, but a larger window reduces round trips for large request bodies.
/// The window that the peer advertises to us is 65535 until its SETTINGS says
/// otherwise.
pub const DEFAULT_INITIAL_WINDOW_SIZE: u32 = 256 * 1024;
/// The least that a connection's receive window is by default.
///
/// It has room for 16 streams with the default window. It is also the most that all request bodies of a
/// connection hold in memory. It grows with the window of a stream, see
/// [`STREAMS_PER_CONNECTION_WINDOW`].
pub const MIN_CONNECTION_RECEIVE_WINDOW: u32 = 16 * DEFAULT_INITIAL_WINDOW_SIZE;
/// How many streams with a full window the connection's window has room for at
/// least, by default. When as many request bodies wait for their readers, the others
/// wait too.
pub const STREAMS_PER_CONNECTION_WINDOW: u32 = 4;
/// The largest header list a request may have by default, as counted by
/// `SETTINGS_MAX_HEADER_LIST_SIZE` (RFC 9113 Section 6.5.2).
pub const DEFAULT_MAX_HEADER_LIST_SIZE: u32 = 16_384;
/// The largest legal flow-control window (2^31-1).
pub const MAX_WINDOW_SIZE: u32 = 2_147_483_647;
/// The HTTP/2 connection preface (RFC 9113 Section 3.4).
pub const CLIENT_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

const DATA_TYPE: u8 = 0x00;
const HEADERS_TYPE: u8 = 0x01;
const PRIORITY_TYPE: u8 = 0x02;
const RST_STREAM_TYPE: u8 = 0x03;
const SETTINGS_TYPE: u8 = 0x04;
const PUSH_PROMISE_TYPE: u8 = 0x05;
const PING_TYPE: u8 = 0x06;
const GOAWAY_TYPE: u8 = 0x07;
const WINDOW_UPDATE_TYPE: u8 = 0x08;
const CONTINUATION_TYPE: u8 = 0x09;
/// RFC 9218 Section 7.1.
const PRIORITY_UPDATE_TYPE: u8 = 0x10;

/// Flag bits shared across frame types (RFC 9113 Section 6).
const FLAG_END_STREAM: u8 = 0x01;
const FLAG_ACK: u8 = 0x01;
const FLAG_END_HEADERS: u8 = 0x04;
const FLAG_PADDED: u8 = 0x08;
const FLAG_PRIORITY: u8 = 0x20;

/// Whether the sender leaves out or ignores the priorities of RFC 7540 (RFC 9218
/// Section 2.1).
pub(super) const SETTINGS_NO_RFC7540_PRIORITIES: u16 = 0x09;

/// Stream priority (RFC 9113 Section 6.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Priority {
    pub exclusive: bool,
    pub dependency: u32,
    pub weight: u8,
}

/// A SETTINGS parameter (RFC 9113 Section 6.5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Setting {
    pub id: u16,
    pub value: u32,
}

/// A parsed frame.
///
/// Payloads are zero-copy views over the decoder's buffer (kept alive by `Bytes` refcounting until the frame is
/// dropped); the connection layer reassembles field blocks from the
/// `block` fragments and applies stream semantics. Padding, when
/// present, is validated and stripped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    Data {
        stream_id: u32,
        end_stream: bool,
        data: Bytes,
        /// The Pad Length octet and the padding, which count for flow control
        /// as well (RFC 9113 Section 6.9.1).
        padding: usize,
    },
    Headers {
        stream_id: u32,
        end_stream: bool,
        end_headers: bool,
        priority: Option<Priority>,
        block: Bytes,
    },
    Priority {
        stream_id: u32,
        priority: Priority,
    },
    Reset {
        stream_id: u32,
        error_code: u32,
    },
    Settings {
        ack: bool,
        settings: Vec<Setting>,
    },
    PushPromise {
        stream_id: u32,
        end_headers: bool,
        promised_stream_id: u32,
        block: Bytes,
    },
    Ping {
        ack: bool,
        payload: [u8; 8],
    },
    GoAway {
        last_stream_id: u32,
        error_code: u32,
        debug: Bytes,
    },
    WindowUpdate {
        stream_id: u32,
        increment: u32,
    },
    Continuation {
        stream_id: u32,
        end_headers: bool,
        block: Bytes,
    },
    /// The new priority of a response (RFC 9218 Section 7.1).
    PriorityUpdate {
        prioritized_stream_id: u32,
        /// The Priority Field Value.
        value: Bytes,
    },
    /// A frame type this implementation does not understand; ignored by
    /// the connection (RFC 9113 Section 4.1).
    Unknown {
        typ: u8,
        flags: u8,
        stream_id: u32,
        payload: Bytes,
    },
}

/// Incremental frame decoder over a growing buffer.
#[derive(Debug)]
pub struct FrameDecoder {
    buf: BytesMut,
    max_frame_size: usize,
    /// The stream whose field block is open (`HEADERS/PUSH_PROMISE`
    /// without `END_HEADERS` was seen); only CONTINUATION frames for that
    /// stream may follow.
    block_stream: Option<u32>,
}

impl FrameDecoder {
    /// Creates a decoder enforcing the given maximum frame payload
    /// size.
    #[inline]
    #[must_use]
    pub fn new(max_frame_size: usize) -> Self {
        Self {
            buf: BytesMut::new(),
            max_frame_size,
            block_stream: None,
        }
    }

    /// Appends bytes to the decode buffer.
    #[inline]
    pub fn extend(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// The maximum frame payload size the peer may send.
    #[inline]
    #[must_use]
    pub const fn max_frame_size(&self) -> usize {
        self.max_frame_size
    }

    /// Sets the limit that this endpoint advertised. The peer's own
    /// `SETTINGS_MAX_FRAME_SIZE` limits what is sent to it, not what it sends
    /// (RFC 9113 Section 4.2).
    #[inline]
    pub const fn set_max_frame_size(&mut self, max_frame_size: usize) {
        self.max_frame_size = max_frame_size;
    }

    /// The stream with an open field block, if any.
    #[inline]
    #[must_use]
    pub const fn block_stream(&self) -> Option<u32> {
        self.block_stream
    }

    /// Forgets any open field block. Used when a stream is reset mid-block
    /// (e.g. a CONTINUATION flood) so subsequent frames are not all treated
    /// as protocol violations for the now-gone stream.
    #[inline]
    pub const fn clear_block(&mut self) {
        self.block_stream = None;
    }

    /// Parses the next complete frame. Returns `Ok(None)` when more
    /// bytes are needed.
    ///
    /// # Errors
    ///
    /// Fails when a frame breaks a rule of RFC 9113 Section 6. This is a
    /// connection error with the code in the [`H2Error`].
    #[inline]
    pub fn next_frame(&mut self) -> Result<Option<Frame>, H2Error> {
        let Some(&[len0, len1, len2, typ, flags, id0, id1, id2, id3]) =
            self.buf.first_chunk::<FRAME_HEADER_LEN>()
        else {
            return Ok(None);
        };

        let payload_len = u32::from_be_bytes([0, len0, len1, len2]) as usize;
        let raw_stream_id = u32::from_be_bytes([id0, id1, id2, id3]);
        // RFC 9113 Section 4.1: the high bit of the stream identifier
        // field is reserved and MUST be ignored, not treated as an
        // error.
        let stream_id = raw_stream_id & 0x7fff_ffff;

        if payload_len > self.max_frame_size {
            return Err(H2Error::frame_size(
                "frame payload exceeds SETTINGS_MAX_FRAME_SIZE",
            ));
        }

        let total = FRAME_HEADER_LEN + payload_len;
        if self.buf.len() < total {
            return Ok(None);
        }

        let _header = self.buf.split_to(FRAME_HEADER_LEN);
        let payload = self.buf.split_to(payload_len).freeze();
        let frame = parse_frame(typ, flags, stream_id, payload, self)?;
        Ok(Some(frame))
    }
}

/// Parses one complete frame payload (after the 9-octet header).
#[inline]
fn parse_frame(
    typ: u8,
    flags: u8,
    stream_id: u32,
    payload: Bytes,
    decoder: &mut FrameDecoder,
) -> Result<Frame, H2Error> {
    check_open_block(typ, stream_id, decoder.block_stream)?;
    let frame = match typ {
        DATA_TYPE => parse_data(flags, stream_id, &payload)?,
        HEADERS_TYPE => parse_headers(flags, stream_id, &payload)?,
        PRIORITY_TYPE => parse_priority(stream_id, &payload)?,
        RST_STREAM_TYPE => parse_reset(stream_id, &payload)?,
        SETTINGS_TYPE => parse_settings(flags, stream_id, &payload)?,
        PUSH_PROMISE_TYPE => parse_push_promise(flags, stream_id, &payload)?,
        PING_TYPE => parse_ping(flags, stream_id, &payload)?,
        GOAWAY_TYPE => parse_goaway(stream_id, &payload)?,
        WINDOW_UPDATE_TYPE => parse_window_update(stream_id, &payload)?,
        CONTINUATION_TYPE => Frame::Continuation {
            stream_id,
            end_headers: flags & FLAG_END_HEADERS != 0,
            block: payload,
        },
        PRIORITY_UPDATE_TYPE => parse_priority_update(stream_id, &payload)?,
        _ => Frame::Unknown {
            typ,
            flags,
            stream_id,
            payload,
        },
    };
    if matches!(typ, HEADERS_TYPE | PUSH_PROMISE_TYPE | CONTINUATION_TYPE) {
        decoder.block_stream = (flags & FLAG_END_HEADERS == 0).then_some(stream_id);
    }
    Ok(frame)
}

/// Checks that nothing comes between the frames of a field block (RFC 9113
/// Section 6.10). `open_stream` is the stream whose block has not ended.
#[inline]
const fn check_open_block(
    typ: u8,
    stream_id: u32,
    open_stream: Option<u32>,
) -> Result<(), H2Error> {
    match open_stream {
        Some(_) if typ != CONTINUATION_TYPE => Err(H2Error::protocol(
            "frame received while field block was open",
        )),
        Some(open_stream) if stream_id != open_stream => Err(H2Error::protocol(
            "CONTINUATION frame on a different stream than the open field block",
        )),
        None if typ == CONTINUATION_TYPE => Err(H2Error::protocol(
            "CONTINUATION frame without a preceding HEADERS or PUSH_PROMISE",
        )),
        Some(_) | None => Ok(()),
    }
}

/// DATA (RFC 9113 Section 6.1).
#[inline]
fn parse_data(flags: u8, stream_id: u32, payload: &Bytes) -> Result<Frame, H2Error> {
    let mut body = &payload[..];
    require_stream(stream_id)?;
    let end_stream = flags & FLAG_END_STREAM != 0;
    let pad_len = take_padding(&mut body, flags & FLAG_PADDED != 0)?;
    let data = payload_slice(payload, body, pad_len);
    Ok(Frame::Data {
        stream_id,
        end_stream,
        padding: payload.len() - data.len(),
        data,
    })
}

/// HEADERS (RFC 9113 Section 6.2).
#[inline]
fn parse_headers(flags: u8, stream_id: u32, payload: &Bytes) -> Result<Frame, H2Error> {
    let mut body = &payload[..];
    require_stream(stream_id)?;
    let end_stream = flags & FLAG_END_STREAM != 0;
    let end_headers = flags & FLAG_END_HEADERS != 0;
    let pad_len = take_padding(&mut body, flags & FLAG_PADDED != 0)?;
    let priority = if flags & FLAG_PRIORITY != 0 {
        Some(read_priority(&mut body)?)
    } else {
        None
    };
    Ok(Frame::Headers {
        stream_id,
        end_stream,
        end_headers,
        priority,
        block: payload_slice(payload, body, pad_len),
    })
}

/// PRIORITY (RFC 9113 Section 6.3).
#[inline]
fn parse_priority(stream_id: u32, mut body: &[u8]) -> Result<Frame, H2Error> {
    require_stream(stream_id)?;
    if body.len() != 5 {
        return Err(H2Error::frame_size(
            "PRIORITY frame payload must be exactly 5 octets",
        ));
    }
    let priority = read_priority(&mut body)?;
    Ok(Frame::Priority {
        stream_id,
        priority,
    })
}

/// `PRIORITY_UPDATE` (RFC 9218 Section 7.1).
#[inline]
fn parse_priority_update(stream_id: u32, payload: &Bytes) -> Result<Frame, H2Error> {
    if stream_id != 0 {
        return Err(H2Error::protocol(
            "PRIORITY_UPDATE frame must use stream identifier 0",
        ));
    }
    let Some((prioritized, _)) = payload.split_first_chunk() else {
        return Err(H2Error::frame_size(
            "PRIORITY_UPDATE frame without a prioritized stream",
        ));
    };
    let prioritized_stream_id = u32::from_be_bytes(*prioritized) & 0x7fff_ffff;
    if prioritized_stream_id == 0 {
        return Err(H2Error::protocol(
            "PRIORITY_UPDATE frame for stream identifier 0",
        ));
    }
    Ok(Frame::PriorityUpdate {
        prioritized_stream_id,
        value: payload.slice(prioritized.len()..),
    })
}

/// `RST_STREAM` (RFC 9113 Section 6.4).
#[inline]
fn parse_reset(stream_id: u32, body: &[u8]) -> Result<Frame, H2Error> {
    require_stream(stream_id)?;
    let Ok(error_code) = <[u8; 4]>::try_from(body) else {
        return Err(H2Error::frame_size(
            "RST_STREAM frame payload must be exactly 4 octets",
        ));
    };
    Ok(Frame::Reset {
        stream_id,
        error_code: u32::from_be_bytes(error_code),
    })
}

/// SETTINGS (RFC 9113 Section 6.5).
#[inline]
fn parse_settings(flags: u8, stream_id: u32, body: &[u8]) -> Result<Frame, H2Error> {
    if stream_id != 0 {
        return Err(H2Error::protocol(
            "SETTINGS frame must use stream identifier 0",
        ));
    }
    let ack = flags & FLAG_ACK != 0;
    if ack && !body.is_empty() {
        return Err(H2Error::frame_size(
            "SETTINGS frame with ACK flag must have an empty payload",
        ));
    }
    let (entries, []) = body.as_chunks::<6>() else {
        return Err(H2Error::frame_size(
            "SETTINGS frame payload must be a multiple of 6 octets",
        ));
    };
    let mut settings = Vec::with_capacity(entries.len());
    for &[id0, id1, value0, value1, value2, value3] in entries {
        let id = u16::from_be_bytes([id0, id1]);
        let value = u32::from_be_bytes([value0, value1, value2, value3]);
        validate_setting(id, value)?;
        settings.push(Setting { id, value });
    }
    Ok(Frame::Settings { ack, settings })
}

/// `PUSH_PROMISE` (RFC 9113 Section 6.6).
#[inline]
fn parse_push_promise(flags: u8, stream_id: u32, payload: &Bytes) -> Result<Frame, H2Error> {
    let mut body = &payload[..];
    require_stream(stream_id)?;
    let end_headers = flags & FLAG_END_HEADERS != 0;
    let pad_len = take_padding(&mut body, flags & FLAG_PADDED != 0)?;
    let Some((&promised_stream_id, block)) = body.split_first_chunk() else {
        return Err(H2Error::frame_size(
            "PUSH_PROMISE frame payload must be at least 4 octets",
        ));
    };
    let promised_stream_id = u32::from_be_bytes(promised_stream_id) & 0x7fff_ffff;
    if promised_stream_id == 0 {
        return Err(H2Error::protocol(
            "PUSH_PROMISE promised stream identifier is 0",
        ));
    }
    Ok(Frame::PushPromise {
        stream_id,
        end_headers,
        promised_stream_id,
        block: payload_slice(payload, block, pad_len),
    })
}

/// PING (RFC 9113 Section 6.7).
#[inline]
fn parse_ping(flags: u8, stream_id: u32, body: &[u8]) -> Result<Frame, H2Error> {
    if stream_id != 0 {
        return Err(H2Error::protocol("PING frame must use stream identifier 0"));
    }
    let Ok(payload) = body.try_into() else {
        return Err(H2Error::frame_size(
            "PING frame payload must be exactly 8 octets",
        ));
    };
    Ok(Frame::Ping {
        ack: flags & FLAG_ACK != 0,
        payload,
    })
}

/// GOAWAY (RFC 9113 Section 6.8).
#[inline]
fn parse_goaway(stream_id: u32, payload: &Bytes) -> Result<Frame, H2Error> {
    if stream_id != 0 {
        return Err(H2Error::protocol(
            "GOAWAY frame must use stream identifier 0",
        ));
    }
    let Some(&[id0, id1, id2, id3, code0, code1, code2, code3]) = payload.first_chunk::<8>() else {
        return Err(H2Error::frame_size(
            "GOAWAY frame payload must be at least 8 octets",
        ));
    };
    let last_stream_id = u32::from_be_bytes([id0, id1, id2, id3]) & 0x7fff_ffff;
    let error_code = u32::from_be_bytes([code0, code1, code2, code3]);
    Ok(Frame::GoAway {
        last_stream_id,
        error_code,
        debug: payload.slice(8..),
    })
}

/// `WINDOW_UPDATE` (RFC 9113 Section 6.9).
#[inline]
fn parse_window_update(stream_id: u32, body: &[u8]) -> Result<Frame, H2Error> {
    let Ok(increment) = <[u8; 4]>::try_from(body) else {
        return Err(H2Error::frame_size(
            "WINDOW_UPDATE frame payload must be exactly 4 octets",
        ));
    };
    let increment = u32::from_be_bytes(increment) & 0x7fff_ffff;
    if increment == 0 {
        return Err(H2Error::protocol("WINDOW_UPDATE frame with zero increment"));
    }
    Ok(Frame::WindowUpdate {
        stream_id,
        increment,
    })
}

/// A zero-copy view of `payload` covering exactly the range `body`
/// points at: the leading octets were trimmed by padding/priority
/// fields and `pad_len` trailing octets by padding.
#[inline]
fn payload_slice(payload: &Bytes, body: &[u8], pad_len: usize) -> Bytes {
    let start = payload.len() - pad_len - body.len();
    payload.slice(start..start + body.len())
}

/// Reads the pad-length octet when `padded` is set and strips that many
/// trailing octets from `body`, returning the padding length.
///
/// The padding must be strictly shorter than the payload (RFC 9113
/// Section 6.1).
#[inline]
fn take_padding(body: &mut &[u8], padded: bool) -> Result<usize, H2Error> {
    if !padded {
        return Ok(0);
    }
    let (&pad_len, padded_content) = body
        .split_first()
        .ok_or_else(|| H2Error::frame_size("PADDED frame payload too short for pad length"))?;
    let pad_len = usize::from(pad_len);
    *body = padded_content
        .len()
        .checked_sub(pad_len)
        .and_then(|content_len| padded_content.get(..content_len))
        .ok_or_else(|| {
            H2Error::protocol("padding length is the length of the frame payload or greater")
        })?;
    Ok(pad_len)
}

/// Reads the 5-octet priority fields (Exclusive + Stream Dependency +
/// Weight).
#[inline]
const fn read_priority(body: &mut &[u8]) -> Result<Priority, H2Error> {
    let Some((&[id0, id1, id2, id3, weight], rest)) = body.split_first_chunk() else {
        return Err(H2Error::frame_size(
            "frame payload too short for priority fields",
        ));
    };
    let exclusive = id0 & 0x80 != 0;
    let dependency = u32::from_be_bytes([id0, id1, id2, id3]) & 0x7fff_ffff;
    *body = rest;
    Ok(Priority {
        exclusive,
        dependency,
        weight,
    })
}

#[inline]
const fn require_stream(stream_id: u32) -> Result<(), H2Error> {
    if stream_id == 0 {
        Err(H2Error::new(
            Reason::ProtocolError,
            "frame must use a non-zero stream identifier",
        ))
    } else {
        Ok(())
    }
}

/// Validates the value of a known SETTINGS parameter (RFC 9113
/// Section 6.5.2). Unknown identifiers are accepted and ignored by the
/// caller.
#[inline]
fn validate_setting(id: u16, value: u32) -> Result<(), H2Error> {
    match id {
        0x02 => {
            // SETTINGS_ENABLE_PUSH.
            if value > 1 {
                return Err(H2Error::protocol("SETTINGS_ENABLE_PUSH must be 0 or 1"));
            }
        }
        0x04 => {
            // SETTINGS_INITIAL_WINDOW_SIZE.
            if value > MAX_WINDOW_SIZE {
                return Err(H2Error::new(
                    Reason::FlowControlError,
                    "SETTINGS_INITIAL_WINDOW_SIZE exceeds 2^31-1",
                ));
            }
        }
        0x05 if !(DEFAULT_MAX_FRAME_SIZE..=MAX_FRAME_SIZE_LIMIT).contains(&(value as usize)) => {
            // SETTINGS_MAX_FRAME_SIZE.
            return Err(H2Error::protocol(
                "SETTINGS_MAX_FRAME_SIZE outside 16384..16777215",
            ));
        }
        SETTINGS_NO_RFC7540_PRIORITIES if value > 1 => {
            return Err(H2Error::protocol(
                "SETTINGS_NO_RFC7540_PRIORITIES must be 0 or 1",
            ));
        }
        _ => {}
    }
    Ok(())
}

/// Writes frames to an output buffer. The field-block writer
/// ([`FrameWriter::write_field_block`]) splits the block across
/// HEADERS/CONTINUATION frames at the peer's frame-size limit.
#[derive(Debug, Clone, Copy, Default)]
pub struct FrameWriter {
    /// The maximum payload size the peer accepts (the peer's
    /// `SETTINGS_MAX_FRAME_SIZE`; 16384 by default).
    pub max_frame_size: usize,
}

impl FrameWriter {
    #[must_use]
    pub const fn new(max_frame_size: usize) -> Self {
        Self { max_frame_size }
    }

    #[inline]
    fn header(out: &mut Vec<u8>, payload_len: usize, typ: u8, flags: u8, stream_id: u32) {
        let [.., len0, len1, len2] = payload_len.to_be_bytes();
        let [id0, id1, id2, id3] = (stream_id & 0x7fff_ffff).to_be_bytes();
        out.extend_from_slice(&[len0, len1, len2, typ, flags, id0, id1, id2, id3]);
    }

    #[inline]
    pub fn write_data(&self, out: &mut Vec<u8>, stream_id: u32, end_stream: bool, data: &[u8]) {
        let flags = if end_stream { FLAG_END_STREAM } else { 0 };
        Self::header(out, data.len(), DATA_TYPE, flags, stream_id);
        out.extend_from_slice(data);
    }

    /// Writes a HEADERS frame (single frame, no field-block splitting).
    #[inline]
    pub fn write_headers(
        &self,
        out: &mut Vec<u8>,
        stream_id: u32,
        end_stream: bool,
        end_headers: bool,
        priority: Option<Priority>,
        block: &[u8],
    ) {
        let mut flags = 0;
        if end_stream {
            flags |= FLAG_END_STREAM;
        }
        if end_headers {
            flags |= FLAG_END_HEADERS;
        }
        let extra = if priority.is_some() { 5 } else { 0 };
        if extra != 0 {
            flags |= FLAG_PRIORITY;
        }
        Self::header(out, block.len() + extra, HEADERS_TYPE, flags, stream_id);
        if let Some(p) = priority {
            let dep = p.dependency & 0x7fff_ffff | if p.exclusive { 0x8000_0000 } else { 0 };
            out.extend_from_slice(&dep.to_be_bytes());
            out.push(p.weight);
        }
        out.extend_from_slice(block);
    }

    /// Splits a fragment that fills a frame from `block`, unless all of it fits one.
    #[inline]
    fn split_off_frame(self, block: &[u8]) -> Option<(&[u8], &[u8])> {
        block
            .split_at_checked(self.max_frame_size)
            .filter(|(_, rest)| !rest.is_empty())
    }

    /// Writes a field block as a HEADERS frame (optionally with
    /// `END_STREAM`) followed by as many CONTINUATION frames as needed to
    /// stay within the peer's frame-size limit.
    #[inline]
    pub fn write_field_block(
        &self,
        out: &mut Vec<u8>,
        stream_id: u32,
        end_stream: bool,
        block: &[u8],
    ) {
        let Some((first, mut rest)) = self.split_off_frame(block) else {
            self.write_headers(out, stream_id, end_stream, true, None, block);
            return;
        };
        self.write_headers(out, stream_id, end_stream, false, None, first);
        while let Some((fragment, after)) = self.split_off_frame(rest) {
            self.write_continuation(out, stream_id, false, fragment);
            rest = after;
        }
        self.write_continuation(out, stream_id, true, rest);
    }

    #[inline]
    pub fn write_priority(&self, out: &mut Vec<u8>, stream_id: u32, priority: Priority) {
        let dep =
            priority.dependency & 0x7fff_ffff | if priority.exclusive { 0x8000_0000 } else { 0 };
        Self::header(out, 5, PRIORITY_TYPE, 0, stream_id);
        out.extend_from_slice(&dep.to_be_bytes());
        out.push(priority.weight);
    }

    #[inline]
    pub fn write_reset(&self, out: &mut Vec<u8>, stream_id: u32, error_code: u32) {
        Self::header(out, 4, RST_STREAM_TYPE, 0, stream_id);
        out.extend_from_slice(&error_code.to_be_bytes());
    }

    #[inline]
    pub fn write_settings(&self, out: &mut Vec<u8>, settings: &[Setting]) {
        Self::header(out, settings.len() * 6, SETTINGS_TYPE, 0, 0);
        for setting in settings {
            out.extend_from_slice(&setting.id.to_be_bytes());
            out.extend_from_slice(&setting.value.to_be_bytes());
        }
    }

    #[inline]
    pub fn write_settings_ack(&self, out: &mut Vec<u8>) {
        Self::header(out, 0, SETTINGS_TYPE, FLAG_ACK, 0);
    }

    #[inline]
    pub fn write_push_promise(
        &self,
        out: &mut Vec<u8>,
        stream_id: u32,
        promised_stream_id: u32,
        block: &[u8],
    ) {
        Self::header(
            out,
            4 + block.len(),
            PUSH_PROMISE_TYPE,
            FLAG_END_HEADERS,
            stream_id,
        );
        out.extend_from_slice(&(promised_stream_id & 0x7fff_ffff).to_be_bytes());
        out.extend_from_slice(block);
    }

    #[inline]
    pub fn write_ping(&self, out: &mut Vec<u8>, payload: &[u8; 8]) {
        Self::header(out, 8, PING_TYPE, 0, 0);
        out.extend_from_slice(payload);
    }

    #[inline]
    pub fn write_ping_ack(&self, out: &mut Vec<u8>, payload: &[u8; 8]) {
        Self::header(out, 8, PING_TYPE, FLAG_ACK, 0);
        out.extend_from_slice(payload);
    }

    #[inline]
    pub fn write_goaway(
        &self,
        out: &mut Vec<u8>,
        last_stream_id: u32,
        error_code: u32,
        debug: &[u8],
    ) {
        Self::header(out, 8 + debug.len(), GOAWAY_TYPE, 0, 0);
        out.extend_from_slice(&(last_stream_id & 0x7fff_ffff).to_be_bytes());
        out.extend_from_slice(&error_code.to_be_bytes());
        out.extend_from_slice(debug);
    }

    #[inline]
    pub fn write_window_update(&self, out: &mut Vec<u8>, stream_id: u32, increment: u32) {
        Self::header(out, 4, WINDOW_UPDATE_TYPE, 0, stream_id);
        out.extend_from_slice(&(increment & 0x7fff_ffff).to_be_bytes());
    }

    #[inline]
    pub fn write_continuation(
        &self,
        out: &mut Vec<u8>,
        stream_id: u32,
        end_headers: bool,
        block: &[u8],
    ) {
        let flags = if end_headers { FLAG_END_HEADERS } else { 0 };
        Self::header(out, block.len(), CONTINUATION_TYPE, flags, stream_id);
        out.extend_from_slice(block);
    }
}

#[cfg(test)]
mod tests;
