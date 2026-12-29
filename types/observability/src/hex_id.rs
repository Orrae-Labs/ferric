use std::fmt;
use std::str::FromStr;

/// An id of `DIGITS` lowercase hex digits.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct HexId<const DIGITS: usize>([u8; DIGITS]);

pub type TraceId = HexId<32>;
pub type SpanId = HexId<16>;

impl<const DIGITS: usize> HexId<DIGITS> {
    /// Takes one digit from the low four bits of each byte.
    #[must_use]
    pub fn from_low_nibbles(bytes: [u8; DIGITS]) -> Self {
        Self(bytes.map(low_nibble_digit))
    }

    /// The digits in ASCII.
    #[inline]
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; DIGITS] {
        &self.0
    }

    /// The number that the last 16 digits write.
    #[must_use]
    pub fn low_u64(&self) -> u64 {
        self.0
            .iter()
            .fold(0, |number, &digit| (number << 4) | digit_value(digit))
    }
}

fn digit_value(digit: u8) -> u64 {
    char::from(digit).to_digit(16).map_or(0, u64::from)
}

const fn low_nibble_digit(byte: u8) -> u8 {
    match byte & 0x0f {
        nibble @ 0..=9 => b'0' + nibble,
        nibble => b'a' + (nibble - 10),
    }
}

/// The text is not as many hex digits as the id has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidHexId;

impl fmt::Display for InvalidHexId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid trace or span id")
    }
}

impl std::error::Error for InvalidHexId {}

impl<const DIGITS: usize> FromStr for HexId<DIGITS> {
    type Err = InvalidHexId;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let digits: [u8; DIGITS] = text.as_bytes().try_into().map_err(|_| InvalidHexId)?;
        if !digits.iter().all(u8::is_ascii_hexdigit) {
            return Err(InvalidHexId);
        }
        Ok(Self(digits.map(|digit| digit.to_ascii_lowercase())))
    }
}

impl<const DIGITS: usize> fmt::Display for HexId<DIGITS> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0
            .iter()
            .try_for_each(|&digit| fmt::Write::write_char(f, char::from(digit)))
    }
}

impl<const DIGITS: usize> fmt::Debug for HexId<DIGITS> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "\"{self}\"")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_lowercase_hex_digits_of_an_exact_count() {
        let id: SpanId = "00F067AA0ba902b7".parse().unwrap();
        assert_eq!(id.to_string(), "00f067aa0ba902b7");
        assert_eq!(id.as_bytes(), b"00f067aa0ba902b7");
        assert_eq!(id.low_u64(), 0x00f0_67aa_0ba9_02b7);
        let id: TraceId = "ffff3577b34da6a3ce929d0e0e4736af".parse().unwrap();
        assert_eq!(id.low_u64(), 0xce92_9d0e_0e47_36af);
        for text in [
            "",
            "00f067aa0ba902b",
            "00f067aa0ba902b70",
            "00f067aa0ba902bg",
        ] {
            assert_eq!(text.parse::<SpanId>(), Err(InvalidHexId), "{text}");
        }
    }

    #[test]
    fn every_random_nibble_has_its_hex_digit() {
        let bytes = std::array::from_fn(|index| 0xf0 | u8::try_from(index).unwrap());
        let id = SpanId::from_low_nibbles(bytes);
        assert_eq!(id.to_string(), "0123456789abcdef");
    }
}
