use std::{cmp::Ordering, io, ops::Range, str};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use thiserror::Error;

use crate::{
    ConnectionId,
    cast::to_usize,
    coding::{self, BufExt, BufMutExt},
    crypto,
};

/// Decodes a QUIC packet's invariant header
///
/// Due to packet number encryption, it is impossible to fully decode a header
/// (which includes a variable-length packet number) without the keys. These are
/// usually part of the `Connection`, or can be derived from the destination CID
/// for Initial packets.
///
/// To cope with this, we decode the invariant header (which should be stable
/// across QUIC versions), which gives us the destination CID and allows us
/// to inspect the version and packet type (which depends on the version).
/// This information allows us to fully decode and decrypt the packet.
#[cfg_attr(test, derive(Clone))]
#[derive(Debug)]
pub struct PartialDecode {
    plain_header: ProtectedHeader,
    buf: io::Cursor<BytesMut>,
}

#[expect(
    clippy::len_without_is_empty,
    reason = "a packet with a header is never empty"
)]
impl PartialDecode {
    /// Begin decoding a QUIC packet from `bytes`, returning any trailing data not part of that packet
    ///
    /// # Errors
    ///
    /// If the header is not valid, or its version is not in `supported_versions`.
    pub fn new(
        bytes: BytesMut,
        cid_parser: &(impl ConnectionIdParser + ?Sized),
        supported_versions: &[u32],
        grease_quic_bit: bool,
    ) -> Result<(Self, Option<BytesMut>), PacketDecodeError> {
        let mut buf = io::Cursor::new(bytes);
        let plain_header =
            ProtectedHeader::decode(&mut buf, cid_parser, supported_versions, grease_quic_bit)?;
        let datagram_len = buf.get_ref().len();
        let packet_len = plain_header.payload_len().map_or(datagram_len, |len| {
            to_usize(buf.position().saturating_add(len))
        });
        match datagram_len.cmp(&packet_len) {
            Ordering::Equal => Ok((Self { plain_header, buf }, None)),
            Ordering::Less => Err(PacketDecodeError::InvalidHeader(
                "packet too short to contain payload length",
            )),
            Ordering::Greater => {
                let rest = Some(buf.get_mut().split_off(packet_len));
                Ok((Self { plain_header, buf }, rest))
            }
        }
    }

    /// The underlying partially-decoded packet data
    pub(crate) fn data(&self) -> &[u8] {
        self.buf.get_ref()
    }

    pub(crate) const fn initial_header(&self) -> Option<&ProtectedInitialHeader> {
        self.plain_header.as_initial()
    }

    pub(crate) const fn has_long_header(&self) -> bool {
        !matches!(self.plain_header, ProtectedHeader::Short { .. })
    }

    pub(crate) fn is_initial(&self) -> bool {
        self.space() == Some(SpaceId::Initial)
    }

    pub(crate) const fn space(&self) -> Option<SpaceId> {
        use ProtectedHeader::{Initial, Long, Retry, Short, VersionNegotiate};
        match self.plain_header {
            Initial { .. } => Some(SpaceId::Initial),
            Long {
                ty: LongType::Handshake,
                ..
            } => Some(SpaceId::Handshake),
            Long {
                ty: LongType::ZeroRtt,
                ..
            }
            | Short { .. } => Some(SpaceId::Data),
            Retry { .. } | VersionNegotiate { .. } => None,
        }
    }

    pub(crate) const fn is_0rtt(&self) -> bool {
        matches!(
            self.plain_header,
            ProtectedHeader::Long {
                ty: LongType::ZeroRtt,
                ..
            }
        )
    }

    /// The destination connection ID of the packet
    #[must_use]
    pub const fn dst_cid(&self) -> &ConnectionId {
        self.plain_header.dst_cid()
    }

    /// Length of QUIC packet being decoded
    #[must_use]
    pub fn len(&self) -> usize {
        self.buf.get_ref().len()
    }

    pub(crate) fn finish(
        self,
        header_crypto: Option<&dyn crypto::HeaderKey>,
    ) -> Result<Packet, PacketDecodeError> {
        use ProtectedHeader::{Initial, Long, Retry, Short, VersionNegotiate};
        let Self {
            plain_header,
            mut buf,
        } = self;

        let header = match plain_header {
            Initial(ProtectedInitialHeader {
                dst_cid,
                src_cid,
                token_pos,
                version,
                ..
            }) => {
                let number = Self::decrypt_header(&mut buf, header_crypto)?;
                let header_len = to_usize(buf.position());
                let mut bytes = buf.into_inner();

                let header_data = bytes.split_to(header_len).freeze();
                let token = header_data.slice(token_pos);
                return Ok(Packet {
                    header: Header::Initial(InitialHeader {
                        dst_cid,
                        src_cid,
                        token,
                        number,
                        version,
                    }),
                    header_data,
                    payload: bytes,
                });
            }
            Long {
                ty,
                dst_cid,
                src_cid,
                version,
                ..
            } => Header::Long {
                ty,
                dst_cid,
                src_cid,
                number: Self::decrypt_header(&mut buf, header_crypto)?,
                version,
            },
            Retry {
                dst_cid,
                src_cid,
                version,
            } => Header::Retry {
                dst_cid,
                src_cid,
                version,
            },
            Short { spin, dst_cid, .. } => {
                let number = Self::decrypt_header(&mut buf, header_crypto)?;
                let key_phase = buf
                    .get_ref()
                    .first()
                    .is_some_and(|first| first & KEY_PHASE_BIT != 0);
                Header::Short {
                    spin,
                    key_phase,
                    dst_cid,
                    number,
                }
            }
            VersionNegotiate {
                random,
                dst_cid,
                src_cid,
            } => Header::VersionNegotiate {
                random,
                dst_cid,
                src_cid,
            },
        };

        let header_len = to_usize(buf.position());
        let mut bytes = buf.into_inner();
        Ok(Packet {
            header,
            header_data: bytes.split_to(header_len).freeze(),
            payload: bytes,
        })
    }

    fn decrypt_header(
        buf: &mut io::Cursor<BytesMut>,
        header_crypto: Option<&dyn crypto::HeaderKey>,
    ) -> Result<PacketNumber, PacketDecodeError> {
        let Some(header_crypto) = header_crypto else {
            return Err(PacketDecodeError::InvalidHeader(
                "no keys for the header of the packet",
            ));
        };
        let packet_length = buf.get_ref().len();
        let pn_offset = to_usize(buf.position());
        let too_short = PacketDecodeError::InvalidHeader(
            "packet too short to extract header protection sample",
        );
        if packet_length < pn_offset + MAX_PACKET_NUMBER_LEN + header_crypto.sample_size() {
            return Err(too_short);
        }

        if header_crypto.decrypt(pn_offset, buf.get_mut()).is_err() {
            return Err(too_short);
        }

        let Some(&first) = buf.get_ref().first() else {
            return Err(too_short);
        };
        PacketNumber::decode(first, buf)
    }
}

pub(crate) struct Packet {
    pub(crate) header: Header,
    pub(crate) header_data: Bytes,
    pub(crate) payload: BytesMut,
}

impl Packet {
    pub(crate) fn reserved_bits_valid(&self) -> bool {
        let mask = match self.header {
            Header::Short { .. } => SHORT_RESERVED_BITS,
            Header::Initial(_)
            | Header::Long { .. }
            | Header::Retry { .. }
            | Header::VersionNegotiate { .. } => LONG_RESERVED_BITS,
        };
        self.header_data
            .first()
            .is_some_and(|first| first & mask == 0)
    }
}

pub(crate) struct InitialPacket {
    pub(crate) header: InitialHeader,
    pub(crate) header_data: Bytes,
    pub(crate) payload: BytesMut,
}

impl From<InitialPacket> for Packet {
    fn from(packet: InitialPacket) -> Self {
        Self {
            header: Header::Initial(packet.header),
            header_data: packet.header_data,
            payload: packet.payload,
        }
    }
}

#[cfg_attr(test, derive(Clone))]
#[derive(Debug)]
pub(crate) enum Header {
    Initial(InitialHeader),
    Long {
        ty: LongType,
        dst_cid: ConnectionId,
        src_cid: ConnectionId,
        number: PacketNumber,
        version: u32,
    },
    Retry {
        dst_cid: ConnectionId,
        src_cid: ConnectionId,
        version: u32,
    },
    Short {
        spin: bool,
        key_phase: bool,
        dst_cid: ConnectionId,
        number: PacketNumber,
    },
    VersionNegotiate {
        random: u8,
        src_cid: ConnectionId,
        dst_cid: ConnectionId,
    },
}

impl Header {
    pub(crate) fn encode(&self, buf: &mut Vec<u8>) -> PartialEncode {
        use Header::{Initial, Long, Retry, Short, VersionNegotiate};
        let start = buf.len();
        match *self {
            Initial(InitialHeader {
                ref dst_cid,
                ref src_cid,
                ref token,
                number,
                version,
            }) => {
                buf.write(u8::from(LongHeaderType::Initial) | number.tag());
                buf.write(version);
                dst_cid.encode_long(buf);
                src_cid.encode_long(buf);
                buf.write_var(token.len() as u64);
                buf.put_slice(token);
                buf.write::<u16>(0); // Placeholder for payload length; see `PartialEncode::finish`
                number.encode(buf);
                PartialEncode {
                    start,
                    header_len: buf.len() - start,
                    pn: Some((number.len(), true)),
                }
            }
            Long {
                ty,
                ref dst_cid,
                ref src_cid,
                number,
                version,
            } => {
                buf.write(u8::from(LongHeaderType::Standard(ty)) | number.tag());
                buf.write(version);
                dst_cid.encode_long(buf);
                src_cid.encode_long(buf);
                buf.write::<u16>(0); // Placeholder for payload length; see `PartialEncode::finish`
                number.encode(buf);
                PartialEncode {
                    start,
                    header_len: buf.len() - start,
                    pn: Some((number.len(), true)),
                }
            }
            Retry {
                ref dst_cid,
                ref src_cid,
                version,
            } => {
                buf.write(u8::from(LongHeaderType::Retry));
                buf.write(version);
                dst_cid.encode_long(buf);
                src_cid.encode_long(buf);
                PartialEncode {
                    start,
                    header_len: buf.len() - start,
                    pn: None,
                }
            }
            Short {
                spin,
                key_phase,
                ref dst_cid,
                number,
            } => {
                buf.write(
                    FIXED_BIT
                        | if key_phase { KEY_PHASE_BIT } else { 0 }
                        | if spin { SPIN_BIT } else { 0 }
                        | number.tag(),
                );
                buf.put_slice(dst_cid);
                number.encode(buf);
                PartialEncode {
                    start,
                    header_len: buf.len() - start,
                    pn: Some((number.len(), false)),
                }
            }
            VersionNegotiate {
                ref random,
                ref dst_cid,
                ref src_cid,
            } => {
                buf.write(LONG_HEADER_FORM | random);
                buf.write::<u32>(0);
                dst_cid.encode_long(buf);
                src_cid.encode_long(buf);
                PartialEncode {
                    start,
                    header_len: buf.len() - start,
                    pn: None,
                }
            }
        }
    }

    /// Whether the packet is encrypted on the wire
    pub(crate) const fn is_protected(&self) -> bool {
        !matches!(*self, Self::Retry { .. } | Self::VersionNegotiate { .. })
    }

    pub(crate) const fn number(&self) -> Option<PacketNumber> {
        use Header::{Initial, Long, Retry, Short, VersionNegotiate};
        match *self {
            Initial(InitialHeader { number, .. }) | Long { number, .. } | Short { number, .. } => {
                Some(number)
            }
            Retry { .. } | VersionNegotiate { .. } => None,
        }
    }

    pub(crate) const fn space(&self) -> SpaceId {
        use Header::{Initial, Long, Retry, Short, VersionNegotiate};
        match *self {
            Short { .. }
            | Long {
                ty: LongType::ZeroRtt,
                ..
            } => SpaceId::Data,
            Long {
                ty: LongType::Handshake,
                ..
            } => SpaceId::Handshake,
            Initial(_) | Retry { .. } | VersionNegotiate { .. } => SpaceId::Initial,
        }
    }

    pub(crate) const fn key_phase(&self) -> bool {
        matches!(
            *self,
            Self::Short {
                key_phase: true,
                ..
            }
        )
    }

    pub(crate) const fn is_short(&self) -> bool {
        matches!(*self, Self::Short { .. })
    }

    pub(crate) const fn is_1rtt(&self) -> bool {
        self.is_short()
    }

    pub(crate) const fn is_0rtt(&self) -> bool {
        matches!(
            *self,
            Self::Long {
                ty: LongType::ZeroRtt,
                ..
            }
        )
    }

    pub(crate) const fn dst_cid(&self) -> ConnectionId {
        use Header::{Initial, Long, Retry, Short, VersionNegotiate};
        match *self {
            Initial(InitialHeader { dst_cid, .. })
            | Long { dst_cid, .. }
            | Retry { dst_cid, .. }
            | Short { dst_cid, .. }
            | VersionNegotiate { dst_cid, .. } => dst_cid,
        }
    }
}

pub(crate) struct PartialEncode {
    pub(crate) start: usize,
    pub(crate) header_len: usize,
    // Packet number length, payload length needed
    pn: Option<(usize, bool)>,
}

impl PartialEncode {
    pub(crate) fn finish(
        self,
        buf: &mut [u8],
        header_crypto: &dyn crypto::HeaderKey,
        crypto: Option<(u64, &dyn crypto::PacketKey)>,
    ) {
        let Self { header_len, pn, .. } = self;
        let Some((pn_len, write_len)) = pn else {
            return;
        };

        let pn_pos = header_len - pn_len;
        if write_len {
            let len = buf.len() - header_len + pn_len;
            assert!(len < 1 << 14, "the length does not fit in its two bytes");
            let len = u16::try_from(len).unwrap_or(u16::MAX) | TWO_BYTE_VARINT;
            if let Some(slot) = buf.get_mut(pn_pos - 2..pn_pos) {
                slot.copy_from_slice(&len.to_be_bytes());
            }
        }

        if let Some((number, crypto)) = crypto {
            crypto.encrypt(number, buf, header_len);
        }

        debug_assert!(
            pn_pos + MAX_PACKET_NUMBER_LEN + header_crypto.sample_size() <= buf.len(),
            "packet must be padded to at least {} bytes for header protection sampling",
            pn_pos + MAX_PACKET_NUMBER_LEN + header_crypto.sample_size()
        );
        header_crypto.encrypt(pn_pos, buf);
    }
}

/// Plain packet header
#[derive(Clone, Debug)]
pub enum ProtectedHeader {
    /// An Initial packet header
    Initial(ProtectedInitialHeader),
    /// A Long packet header, as used during the handshake
    Long {
        /// Type of the Long header packet
        ty: LongType,
        /// Destination Connection ID
        dst_cid: ConnectionId,
        /// Source Connection ID
        src_cid: ConnectionId,
        /// Length of the packet payload
        len: u64,
        /// QUIC version
        version: u32,
    },
    /// A Retry packet header
    Retry {
        /// Destination Connection ID
        dst_cid: ConnectionId,
        /// Source Connection ID
        src_cid: ConnectionId,
        /// QUIC version
        version: u32,
    },
    /// A short packet header, as used during the data phase
    Short {
        /// Spin bit
        spin: bool,
        /// Destination Connection ID
        dst_cid: ConnectionId,
    },
    /// A Version Negotiation packet header
    VersionNegotiate {
        /// Random value
        random: u8,
        /// Destination Connection ID
        dst_cid: ConnectionId,
        /// Source Connection ID
        src_cid: ConnectionId,
    },
}

impl ProtectedHeader {
    const fn as_initial(&self) -> Option<&ProtectedInitialHeader> {
        match self {
            Self::Initial(header) => Some(header),
            Self::Long { .. }
            | Self::Retry { .. }
            | Self::Short { .. }
            | Self::VersionNegotiate { .. } => None,
        }
    }

    /// The destination Connection ID of the packet
    #[must_use]
    pub const fn dst_cid(&self) -> &ConnectionId {
        use ProtectedHeader::{Initial, Long, Retry, Short, VersionNegotiate};
        match self {
            Initial(ProtectedInitialHeader { dst_cid, .. })
            | Long { dst_cid, .. }
            | Retry { dst_cid, .. }
            | Short { dst_cid, .. }
            | VersionNegotiate { dst_cid, .. } => dst_cid,
        }
    }

    const fn payload_len(&self) -> Option<u64> {
        use ProtectedHeader::{Initial, Long, Retry, Short, VersionNegotiate};
        match self {
            Initial(ProtectedInitialHeader { len, .. }) | Long { len, .. } => Some(*len),
            Retry { .. } | Short { .. } | VersionNegotiate { .. } => None,
        }
    }

    /// Decode a plain header from given buffer, with given [`ConnectionIdParser`].
    ///
    /// # Errors
    ///
    /// If the header is not valid, or its version is not in `supported_versions`.
    pub fn decode(
        buf: &mut io::Cursor<BytesMut>,
        cid_parser: &(impl ConnectionIdParser + ?Sized),
        supported_versions: &[u32],
        grease_quic_bit: bool,
    ) -> Result<Self, PacketDecodeError> {
        let first = buf.get::<u8>()?;
        if !grease_quic_bit && first & FIXED_BIT == 0 {
            return Err(PacketDecodeError::InvalidHeader("fixed bit unset"));
        }
        if first & LONG_HEADER_FORM == 0 {
            let spin = first & SPIN_BIT != 0;

            Ok(Self::Short {
                spin,
                dst_cid: cid_parser.parse(buf)?,
            })
        } else {
            let version = buf.get::<u32>()?;

            let dst_cid = ConnectionId::decode_long(buf)
                .ok_or(PacketDecodeError::InvalidHeader("malformed cid"))?;
            let src_cid = ConnectionId::decode_long(buf)
                .ok_or(PacketDecodeError::InvalidHeader("malformed cid"))?;

            if version == 0 {
                let random = first & !LONG_HEADER_FORM;
                return Ok(Self::VersionNegotiate {
                    random,
                    dst_cid,
                    src_cid,
                });
            }

            if !supported_versions.contains(&version) {
                return Err(PacketDecodeError::UnsupportedVersion {
                    src_cid,
                    dst_cid,
                    version,
                });
            }

            match LongHeaderType::from_byte(first) {
                LongHeaderType::Initial => {
                    let token_len = to_usize(buf.get_var()?);
                    let token_start = to_usize(buf.position());
                    if token_len > buf.remaining() {
                        return Err(PacketDecodeError::InvalidHeader("token out of bounds"));
                    }
                    buf.advance(token_len);

                    let len = buf.get_var()?;
                    Ok(Self::Initial(ProtectedInitialHeader {
                        dst_cid,
                        src_cid,
                        token_pos: token_start..token_start + token_len,
                        len,
                        version,
                    }))
                }
                LongHeaderType::Retry => Ok(Self::Retry {
                    dst_cid,
                    src_cid,
                    version,
                }),
                LongHeaderType::Standard(ty) => Ok(Self::Long {
                    ty,
                    dst_cid,
                    src_cid,
                    len: buf.get_var()?,
                    version,
                }),
            }
        }
    }
}

/// Header of an Initial packet, before decryption
#[derive(Clone, Debug)]
pub struct ProtectedInitialHeader {
    /// Destination Connection ID
    pub dst_cid: ConnectionId,
    /// Source Connection ID
    pub src_cid: ConnectionId,
    /// The position of a token in the packet buffer
    pub token_pos: Range<usize>,
    /// Length of the packet payload
    pub len: u64,
    /// QUIC version
    pub version: u32,
}

#[derive(Clone, Debug)]
pub(crate) struct InitialHeader {
    pub(crate) dst_cid: ConnectionId,
    pub(crate) src_cid: ConnectionId,
    pub(crate) token: Bytes,
    pub(crate) number: PacketNumber,
    pub(crate) version: u32,
}

/// A packet number as it is on the wire, without the bits that the peer knows
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) enum PacketNumber {
    U8(u8),
    U16(u16),
    U24(u32),
    U32(u32),
}

impl PacketNumber {
    pub(crate) const fn new(number: u64, largest_acked: u64) -> Self {
        // The peer can tell numbers apart that are within half of the range of the encoding. More
        // than 2^31 packets without an acknowledgement do not occur; if they did, the peer could
        // not decrypt the packet.
        let range = (number - largest_acked).saturating_mul(2);
        let [.., b3, b2, b1, b0] = number.to_be_bytes();
        if range < 1 << 8 {
            Self::U8(b0)
        } else if range < 1 << 16 {
            Self::U16(u16::from_be_bytes([b1, b0]))
        } else if range < 1 << 24 {
            Self::U24(u32::from_be_bytes([0, b2, b1, b0]))
        } else {
            Self::U32(u32::from_be_bytes([b3, b2, b1, b0]))
        }
    }

    pub(crate) const fn len(self) -> usize {
        use PacketNumber::{U8, U16, U24, U32};
        match self {
            U8(_) => 1,
            U16(_) => 2,
            U24(_) => 3,
            U32(_) => 4,
        }
    }

    pub(crate) fn encode<W: BufMut>(self, buf: &mut W) {
        use PacketNumber::{U8, U16, U24, U32};
        match self {
            U8(truncated) => buf.write(truncated),
            U16(truncated) => buf.write(truncated),
            U24(truncated) => buf.put_uint(u64::from(truncated), 3),
            U32(truncated) => buf.write(truncated),
        }
    }

    /// Decodes the packet number after a header whose first byte is `tag`
    pub(crate) fn decode<R: Buf>(tag: u8, buf: &mut R) -> Result<Self, PacketDecodeError> {
        use PacketNumber::{U8, U16, U24, U32};
        Ok(match tag & PACKET_NUMBER_LEN_BITS {
            0b00 => U8(buf.get()?),
            0b01 => U16(buf.get()?),
            0b10 => {
                let high = u32::from(buf.get::<u8>()?);
                U24((high << 16) | u32::from(buf.get::<u16>()?))
            }
            _ => U32(buf.get()?),
        })
    }

    const fn tag(self) -> u8 {
        use PacketNumber::{U8, U16, U24, U32};
        match self {
            U8(_) => 0b00,
            U16(_) => 0b01,
            U24(_) => 0b10,
            U32(_) => 0b11,
        }
    }

    pub(crate) fn expand(self, expected: u64) -> u64 {
        // From Appendix A
        use PacketNumber::{U8, U16, U24, U32};
        let truncated = match self {
            U8(number) => u64::from(number),
            U16(number) => u64::from(number),
            U24(number) | U32(number) => u64::from(number),
        };
        let bits = self.len() * 8;
        let window = 1 << bits;
        let half_window = window / 2;
        let mask = window - 1;
        // The incoming packet number should be greater than expected - half_window and less than or equal
        // to expected + half_window
        //
        // This means we can't just strip the trailing bits from expected and add the truncated
        // because that might yield a value outside the window.
        //
        // The following code calculates a candidate value and makes sure it's within the packet
        // number window.
        let candidate = (expected & !mask) | truncated;
        if expected
            .checked_sub(half_window)
            .is_some_and(|number| candidate <= number)
        {
            candidate + window
        } else if candidate > expected + half_window && candidate > window {
            candidate - window
        } else {
            candidate
        }
    }
}

/// A [`ConnectionIdParser`] implementation that assumes the connection ID is of fixed length
pub struct FixedLengthConnectionIdParser {
    expected_len: usize,
}

impl FixedLengthConnectionIdParser {
    /// Create a new instance of `FixedLengthConnectionIdParser`
    #[must_use]
    pub const fn new(expected_len: usize) -> Self {
        Self { expected_len }
    }
}

impl ConnectionIdParser for FixedLengthConnectionIdParser {
    fn parse(&self, buffer: &mut dyn Buf) -> Result<ConnectionId, PacketDecodeError> {
        (buffer.remaining() >= self.expected_len)
            .then(|| ConnectionId::from_buf(buffer, self.expected_len))
            .ok_or(PacketDecodeError::InvalidHeader("packet too small"))
    }
}

/// Parse connection id in short header packet
pub trait ConnectionIdParser {
    /// Parse a connection id from given buffer
    ///
    /// # Errors
    ///
    /// If the buffer is too short.
    fn parse(&self, buf: &mut dyn Buf) -> Result<ConnectionId, PacketDecodeError>;
}

/// Long packet type including non-uniform cases
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LongHeaderType {
    Initial,
    Retry,
    Standard(LongType),
}

impl LongHeaderType {
    fn from_byte(first: u8) -> Self {
        use {
            LongHeaderType::{Initial, Retry, Standard},
            LongType::{Handshake, ZeroRtt},
        };
        debug_assert!(first & LONG_HEADER_FORM != 0, "not a long packet");
        match (first & LONG_TYPE_BITS) >> LONG_TYPE_SHIFT {
            0x0 => Initial,
            0x1 => Standard(ZeroRtt),
            0x2 => Standard(Handshake),
            _ => Retry,
        }
    }
}

impl From<LongHeaderType> for u8 {
    fn from(ty: LongHeaderType) -> Self {
        use {
            LongHeaderType::{Initial, Retry, Standard},
            LongType::{Handshake, ZeroRtt},
        };
        match ty {
            Initial => LONG_HEADER_FORM | FIXED_BIT,
            Standard(ZeroRtt) => LONG_HEADER_FORM | FIXED_BIT | (0x1 << LONG_TYPE_SHIFT),
            Standard(Handshake) => LONG_HEADER_FORM | FIXED_BIT | (0x2 << LONG_TYPE_SHIFT),
            Retry => LONG_HEADER_FORM | FIXED_BIT | (0x3 << LONG_TYPE_SHIFT),
        }
    }
}

/// Long packet types with uniform header structure
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LongType {
    /// Handshake packet
    Handshake,
    /// 0-RTT packet
    ZeroRtt,
}

/// Packet decode error
#[derive(Debug, Error, Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum PacketDecodeError {
    /// Packet uses a QUIC version that is not supported
    #[error("unsupported version {version:x}")]
    UnsupportedVersion {
        /// Source Connection ID
        src_cid: ConnectionId,
        /// Destination Connection ID
        dst_cid: ConnectionId,
        /// The version that was unsupported
        version: u32,
    },
    /// The packet header is invalid
    #[error("invalid header: {0}")]
    InvalidHeader(&'static str),
}

impl From<coding::UnexpectedEnd> for PacketDecodeError {
    fn from(_: coding::UnexpectedEnd) -> Self {
        Self::InvalidHeader("unexpected end of packet")
    }
}

/// The longest encoding of a packet number, and how far the sample for header protection is from
/// the start of the packet number, whatever its length is (RFC 9001 section 5.4.2)
pub(crate) const MAX_PACKET_NUMBER_LEN: usize = 4;

/// The bits which say that a varint takes two bytes (RFC 9000 section 16)
const TWO_BYTE_VARINT: u16 = 0b01 << 14;

// The bits in the first byte of a packet (RFC 9000 section 17)
pub(crate) const LONG_HEADER_FORM: u8 = 0x80;
pub(crate) const FIXED_BIT: u8 = 0x40;
pub(crate) const SPIN_BIT: u8 = 0x20;
const SHORT_RESERVED_BITS: u8 = 0x18;
const LONG_RESERVED_BITS: u8 = 0x0c;
const KEY_PHASE_BIT: u8 = 0x04;
const PACKET_NUMBER_LEN_BITS: u8 = 0x03;
const LONG_TYPE_BITS: u8 = 0x30;
const LONG_TYPE_SHIFT: u32 = 4;

/// Packet number space identifiers
#[derive(Debug, Copy, Clone, Eq, PartialEq, Ord, PartialOrd)]
pub enum SpaceId {
    /// Unprotected packets, used to bootstrap the handshake
    Initial = 0,
    Handshake = 1,
    /// Application data space, used for 0-RTT and post-handshake/1-RTT packets
    Data = 2,
}

impl SpaceId {
    pub fn iter() -> impl Iterator<Item = Self> {
        [Self::Initial, Self::Handshake, Self::Data].iter().copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hex_literal::hex;
    use std::io;

    fn check_pn(typed: PacketNumber, encoded: &[u8]) {
        let mut buf = Vec::new();
        typed.encode(&mut buf);
        assert_eq!(&buf[..], encoded);
        let decoded = PacketNumber::decode(typed.tag(), &mut io::Cursor::new(&buf)).unwrap();
        assert_eq!(typed, decoded);
    }

    #[test]
    fn roundtrip_packet_numbers() {
        check_pn(PacketNumber::U8(0x7f), &hex!("7f"));
        check_pn(PacketNumber::U16(0x80), &hex!("0080"));
        check_pn(PacketNumber::U16(0x3fff), &hex!("3fff"));
        check_pn(PacketNumber::U32(0x0000_4000), &hex!("0000 4000"));
        check_pn(PacketNumber::U32(0xffff_ffff), &hex!("ffff ffff"));
    }

    #[test]
    fn pn_encode() {
        check_pn(PacketNumber::new(0x10, 0), &hex!("10"));
        check_pn(PacketNumber::new(0x100, 0), &hex!("0100"));
        check_pn(PacketNumber::new(0x10000, 0), &hex!("010000"));
    }

    #[test]
    fn pn_expand_roundtrip() {
        for expected in 0..1024 {
            for actual in expected..1024 {
                assert_eq!(actual, PacketNumber::new(actual, expected).expand(expected));
            }
        }
    }

    #[test]
    fn header_encoding() {
        use crate::Side;
        use crate::crypto::rustls::{initial_keys, initial_suite_from_provider};
        use rustls::crypto::aws_lc_rs::default_provider;

        let dcid = ConnectionId::new(&hex!("06b858ec6f80452b"));
        let provider = default_provider();

        let suite = initial_suite_from_provider(&std::sync::Arc::new(provider)).unwrap();
        let client = initial_keys(dcid, Side::Client, &suite);
        let mut buf = Vec::new();
        let header = Header::Initial(InitialHeader {
            number: PacketNumber::U8(0),
            src_cid: ConnectionId::new(&[]),
            dst_cid: dcid,
            token: Bytes::new(),
            version: crate::DEFAULT_SUPPORTED_VERSIONS[0],
        });
        let encode = header.encode(&mut buf);
        let header_len = buf.len();
        buf.resize(header_len + 16 + client.packet.local.tag_len(), 0);
        encode.finish(
            &mut buf,
            &*client.header.local,
            Some((0, &*client.packet.local)),
        );

        for byte in &buf {
            print!("{byte:02x}");
        }
        println!();
        assert_eq!(
            buf[..],
            hex!(
                "c8000000010806b858ec6f80452b00004021be
                 3ef50807b84191a196f760a6dad1e9d1c430c48952cba0148250c21c0a6a70e1"
            )[..]
        );

        let server = initial_keys(dcid, Side::Server, &suite);
        let supported_versions = crate::DEFAULT_SUPPORTED_VERSIONS.to_vec();
        let decode = PartialDecode::new(
            buf.as_slice().into(),
            &FixedLengthConnectionIdParser::new(0),
            &supported_versions,
            false,
        )
        .unwrap()
        .0;
        let mut packet = decode.finish(Some(&*server.header.remote)).unwrap();
        assert_eq!(
            packet.header_data[..],
            hex!("c0000000010806b858ec6f80452b0000402100")[..]
        );
        server
            .packet
            .remote
            .decrypt(0, &packet.header_data, &mut packet.payload)
            .unwrap();
        assert_eq!(packet.payload[..], [0; 16]);
        assert!(
            matches!(
                packet.header,
                Header::Initial(InitialHeader {
                    number: PacketNumber::U8(0),
                    ..
                })
            ),
            "unexpected header {:?}",
            packet.header
        );
    }
}
