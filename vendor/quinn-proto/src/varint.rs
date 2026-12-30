use std::fmt;

use bytes::{Buf, BufMut};
use thiserror::Error;

use crate::coding::{self, Codec, UnexpectedEnd};

/// An integer less than 2^62
///
/// Values of this type are suitable for encoding as QUIC variable-length integer.
// It would be neat if we could express to Rust that the top two bits are available for use as enum
// discriminants
#[derive(Default, Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct VarInt(pub(crate) u64);

impl VarInt {
    /// The largest representable value
    pub const MAX: Self = Self((1 << 62) - 1);

    /// How many bytes the longest encoding has
    pub(crate) const MAX_SIZE: usize = 8;

    /// Construct a `VarInt` infallibly
    #[must_use]
    pub const fn from_u32(value: u32) -> Self {
        Self(value as u64)
    }

    /// Succeeds iff `value` < 2^62
    ///
    /// # Errors
    ///
    /// If `value` is 2^62 or more.
    pub const fn from_u64(value: u64) -> Result<Self, VarIntBoundsExceeded> {
        if value <= Self::MAX.0 {
            Ok(Self(value))
        } else {
            Err(VarIntBoundsExceeded)
        }
    }

    /// Extract the integer value
    #[must_use]
    pub const fn into_inner(self) -> u64 {
        self.0
    }

    /// Compute the number of bytes needed to encode this value
    pub(crate) const fn size(self) -> usize {
        let value = self.0;
        if value < 2u64.pow(6) {
            1
        } else if value < 2u64.pow(14) {
            2
        } else if value < 2u64.pow(30) {
            4
        } else {
            8
        }
    }
}

impl From<VarInt> for u64 {
    fn from(value: VarInt) -> Self {
        value.0
    }
}

impl From<u8> for VarInt {
    fn from(value: u8) -> Self {
        Self(value.into())
    }
}

impl From<u16> for VarInt {
    fn from(value: u16) -> Self {
        Self(value.into())
    }
}

impl From<u32> for VarInt {
    fn from(value: u32) -> Self {
        Self(value.into())
    }
}

impl TryFrom<u64> for VarInt {
    type Error = VarIntBoundsExceeded;
    /// Succeeds iff `value` < 2^62
    fn try_from(value: u64) -> Result<Self, VarIntBoundsExceeded> {
        Self::from_u64(value)
    }
}

impl TryFrom<u128> for VarInt {
    type Error = VarIntBoundsExceeded;
    /// Succeeds iff `value` < 2^62
    fn try_from(value: u128) -> Result<Self, VarIntBoundsExceeded> {
        Self::from_u64(value.try_into().map_err(|_| VarIntBoundsExceeded)?)
    }
}

impl TryFrom<usize> for VarInt {
    type Error = VarIntBoundsExceeded;
    /// Succeeds iff `value` < 2^62
    fn try_from(value: usize) -> Result<Self, VarIntBoundsExceeded> {
        Self::try_from(value as u64)
    }
}

impl fmt::Debug for VarInt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl fmt::Display for VarInt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Error returned when constructing a `VarInt` from a value >= 2^62
#[derive(Debug, Copy, Clone, Eq, PartialEq, Error)]
#[error("value too large for varint encoding")]
pub struct VarIntBoundsExceeded;

impl Codec for VarInt {
    fn decode<B: Buf>(buf: &mut B) -> coding::Result<Self> {
        if !buf.has_remaining() {
            return Err(UnexpectedEnd);
        }
        let first = buf.get_u8();
        // The two highest bits tell how many bytes follow
        let (tag, high) = (first >> 6, u64::from(first & 0b0011_1111));
        let more = (1 << tag) - 1;
        if buf.remaining() < more {
            return Err(UnexpectedEnd);
        }
        Ok(Self((high << (8 * more)) | buf.get_uint(more)))
    }

    fn encode<B: BufMut>(&self, buf: &mut B) {
        debug_assert!(*self <= Self::MAX);
        let bytes @ [.., b3, b2, b1, b0] = self.0.to_be_bytes();
        // The two highest bits of the first byte tell how many bytes follow
        match self.size() {
            1 => buf.put_u8(b0),
            2 => buf.put_slice(&[0b0100_0000 | b1, b0]),
            4 => buf.put_slice(&[0b1000_0000 | b3, b2, b1, b0]),
            _ => {
                let [first, rest @ ..] = bytes;
                buf.put_u8(0b1100_0000 | first);
                buf.put_slice(&rest);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use hex_literal::hex;

    use super::*;

    /// The examples of RFC 9000, appendix A.1, and the limits of each length
    #[test]
    fn encodings() {
        for (number, encoding) in [
            (151_288_809_941_952_652, &hex!("c2197c5eff14e88c")[..]),
            (494_878_333, &hex!("9d7f3e7d")),
            (15_293, &hex!("7bbd")),
            (37, &hex!("25")),
            (0, &hex!("00")),
            ((1 << 6) - 1, &hex!("3f")),
            (1 << 6, &hex!("4040")),
            ((1 << 14) - 1, &hex!("7fff")),
            (1 << 14, &hex!("80004000")),
            ((1 << 30) - 1, &hex!("bfffffff")),
            (1 << 30, &hex!("c000000040000000")),
            (VarInt::MAX.0, &hex!("ffffffffffffffff")),
        ] {
            let mut encoded = Vec::new();
            let number = VarInt::from_u64(number).unwrap();
            number.encode(&mut encoded);
            assert_eq!(encoded, encoding);
            assert_eq!(number.size(), encoding.len());
            assert_eq!(VarInt::decode(&mut &encoding[..]), Ok(number));
            for cut in 0..encoding.len() {
                assert_eq!(VarInt::decode(&mut &encoding[..cut]), Err(UnexpectedEnd));
            }
        }
    }

    #[test]
    fn longer_encoding_than_needed() {
        assert_eq!(VarInt::decode(&mut &hex!("4025")[..]), Ok(VarInt(37)));
    }
}
