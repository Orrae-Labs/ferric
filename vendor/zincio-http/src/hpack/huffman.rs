//! HPACK Huffman coding (RFC 7541 Appendix B).
//!
//! Encoding walks the 257-symbol code table; decoding walks a precomputed
//! finite-state machine that consumes one encoded byte per table
//! lookup (vs. one bit per walk in a binary tree). The FSM enforces the
//! RFC 7541 Section 5.2 rules: the EOS symbol must not appear in the data,
//! and trailing padding must be at most 7 bits of the EOS code's most
//! significant bits (all 1-bits).
//!
//! The code table data below is specified by RFC 7541 Appendix B; the
//! literal formatting is taken from the MIT-licensed `h2` crate's generated
//! `hpack/huffman/table.rs` (<https://github.com/hyperium/h2>). The 4-bit
//! decode DFA in `huffman_table.rs` is ported from ls-hpack
//! (<https://github.com/litespeedtech/ls-hpack>), which uses the same RFC
//! code table.

use super::HpackError;
use super::huffman_table::HUFF_DFA8;

// __HPACK_HUFFMAN_TABLE__

/// (bit length, code, most-significant bit first). Entry 256 is EOS.
const CODES: [(u8, u32); 257] = [
    (13, 0x1FF8),
    (23, 0x007F_FFD8),
    (28, 0x0FFF_FFE2),
    (28, 0x0FFF_FFE3),
    (28, 0x0FFF_FFE4),
    (28, 0x0FFF_FFE5),
    (28, 0x0FFF_FFE6),
    (28, 0x0FFF_FFE7),
    (28, 0x0FFF_FFE8),
    (24, 0x00FF_FFEA),
    (30, 0x3FFF_FFFC),
    (28, 0x0FFF_FFE9),
    (28, 0x0FFF_FFEA),
    (30, 0x3FFF_FFFD),
    (28, 0x0FFF_FFEB),
    (28, 0x0FFF_FFEC),
    (28, 0x0FFF_FFED),
    (28, 0x0FFF_FFEE),
    (28, 0x0FFF_FFEF),
    (28, 0x0FFF_FFF0),
    (28, 0x0FFF_FFF1),
    (28, 0x0FFF_FFF2),
    (30, 0x3FFF_FFFE),
    (28, 0x0FFF_FFF3),
    (28, 0x0FFF_FFF4),
    (28, 0x0FFF_FFF5),
    (28, 0x0FFF_FFF6),
    (28, 0x0FFF_FFF7),
    (28, 0x0FFF_FFF8),
    (28, 0x0FFF_FFF9),
    (28, 0x0FFF_FFFA),
    (28, 0x0FFF_FFFB),
    (6, 0x14),
    (10, 0x3F8),
    (10, 0x3F9),
    (12, 0xFFA),
    (13, 0x1FF9),
    (6, 0x15),
    (8, 0xF8),
    (11, 0x7FA),
    (10, 0x3FA),
    (10, 0x3FB),
    (8, 0xF9),
    (11, 0x7FB),
    (8, 0xFA),
    (6, 0x16),
    (6, 0x17),
    (6, 0x18),
    (5, 0x0),
    (5, 0x1),
    (5, 0x2),
    (6, 0x19),
    (6, 0x1A),
    (6, 0x1B),
    (6, 0x1C),
    (6, 0x1D),
    (6, 0x1E),
    (6, 0x1F),
    (7, 0x5C),
    (8, 0xFB),
    (15, 0x7FFC),
    (6, 0x20),
    (12, 0xFFB),
    (10, 0x3FC),
    (13, 0x1FFA),
    (6, 0x21),
    (7, 0x5D),
    (7, 0x5E),
    (7, 0x5F),
    (7, 0x60),
    (7, 0x61),
    (7, 0x62),
    (7, 0x63),
    (7, 0x64),
    (7, 0x65),
    (7, 0x66),
    (7, 0x67),
    (7, 0x68),
    (7, 0x69),
    (7, 0x6A),
    (7, 0x6B),
    (7, 0x6C),
    (7, 0x6D),
    (7, 0x6E),
    (7, 0x6F),
    (7, 0x70),
    (7, 0x71),
    (7, 0x72),
    (8, 0xFC),
    (7, 0x73),
    (8, 0xFD),
    (13, 0x1FFB),
    (19, 0x7_FFF0),
    (13, 0x1FFC),
    (14, 0x3FFC),
    (6, 0x22),
    (15, 0x7FFD),
    (5, 0x3),
    (6, 0x23),
    (5, 0x4),
    (6, 0x24),
    (5, 0x5),
    (6, 0x25),
    (6, 0x26),
    (6, 0x27),
    (5, 0x6),
    (7, 0x74),
    (7, 0x75),
    (6, 0x28),
    (6, 0x29),
    (6, 0x2A),
    (5, 0x7),
    (6, 0x2B),
    (7, 0x76),
    (6, 0x2C),
    (5, 0x8),
    (5, 0x9),
    (6, 0x2D),
    (7, 0x77),
    (7, 0x78),
    (7, 0x79),
    (7, 0x7A),
    (7, 0x7B),
    (15, 0x7FFE),
    (11, 0x7FC),
    (14, 0x3FFD),
    (13, 0x1FFD),
    (28, 0x0FFF_FFFC),
    (20, 0xF_FFE6),
    (22, 0x003F_FFD2),
    (20, 0xF_FFE7),
    (20, 0xF_FFE8),
    (22, 0x003F_FFD3),
    (22, 0x003F_FFD4),
    (22, 0x003F_FFD5),
    (23, 0x007F_FFD9),
    (22, 0x003F_FFD6),
    (23, 0x007F_FFDA),
    (23, 0x007F_FFDB),
    (23, 0x007F_FFDC),
    (23, 0x007F_FFDD),
    (23, 0x007F_FFDE),
    (24, 0x00FF_FFEB),
    (23, 0x007F_FFDF),
    (24, 0x00FF_FFEC),
    (24, 0x00FF_FFED),
    (22, 0x003F_FFD7),
    (23, 0x007F_FFE0),
    (24, 0x00FF_FFEE),
    (23, 0x007F_FFE1),
    (23, 0x007F_FFE2),
    (23, 0x007F_FFE3),
    (23, 0x007F_FFE4),
    (21, 0x001F_FFDC),
    (22, 0x003F_FFD8),
    (23, 0x007F_FFE5),
    (22, 0x003F_FFD9),
    (23, 0x007F_FFE6),
    (23, 0x007F_FFE7),
    (24, 0x00FF_FFEF),
    (22, 0x003F_FFDA),
    (21, 0x001F_FFDD),
    (20, 0xF_FFE9),
    (22, 0x003F_FFDB),
    (22, 0x003F_FFDC),
    (23, 0x007F_FFE8),
    (23, 0x007F_FFE9),
    (21, 0x001F_FFDE),
    (23, 0x007F_FFEA),
    (22, 0x003F_FFDD),
    (22, 0x003F_FFDE),
    (24, 0x00FF_FFF0),
    (21, 0x001F_FFDF),
    (22, 0x003F_FFDF),
    (23, 0x007F_FFEB),
    (23, 0x007F_FFEC),
    (21, 0x001F_FFE0),
    (21, 0x001F_FFE1),
    (22, 0x003F_FFE0),
    (21, 0x001F_FFE2),
    (23, 0x007F_FFED),
    (22, 0x003F_FFE1),
    (23, 0x007F_FFEE),
    (23, 0x007F_FFEF),
    (20, 0xF_FFEA),
    (22, 0x003F_FFE2),
    (22, 0x003F_FFE3),
    (22, 0x003F_FFE4),
    (23, 0x007F_FFF0),
    (22, 0x003F_FFE5),
    (22, 0x003F_FFE6),
    (23, 0x007F_FFF1),
    (26, 0x03FF_FFE0),
    (26, 0x03FF_FFE1),
    (20, 0xF_FFEB),
    (19, 0x7_FFF1),
    (22, 0x003F_FFE7),
    (23, 0x007F_FFF2),
    (22, 0x003F_FFE8),
    (25, 0x01FF_FFEC),
    (26, 0x03FF_FFE2),
    (26, 0x03FF_FFE3),
    (26, 0x03FF_FFE4),
    (27, 0x07FF_FFDE),
    (27, 0x07FF_FFDF),
    (26, 0x03FF_FFE5),
    (24, 0x00FF_FFF1),
    (25, 0x01FF_FFED),
    (19, 0x7_FFF2),
    (21, 0x001F_FFE3),
    (26, 0x03FF_FFE6),
    (27, 0x07FF_FFE0),
    (27, 0x07FF_FFE1),
    (26, 0x03FF_FFE7),
    (27, 0x07FF_FFE2),
    (24, 0x00FF_FFF2),
    (21, 0x001F_FFE4),
    (21, 0x001F_FFE5),
    (26, 0x03FF_FFE8),
    (26, 0x03FF_FFE9),
    (28, 0x0FFF_FFFD),
    (27, 0x07FF_FFE3),
    (27, 0x07FF_FFE4),
    (27, 0x07FF_FFE5),
    (20, 0xF_FFEC),
    (24, 0x00FF_FFF3),
    (20, 0xF_FFED),
    (21, 0x001F_FFE6),
    (22, 0x003F_FFE9),
    (21, 0x001F_FFE7),
    (21, 0x001F_FFE8),
    (23, 0x007F_FFF3),
    (22, 0x003F_FFEA),
    (22, 0x003F_FFEB),
    (25, 0x01FF_FFEE),
    (25, 0x01FF_FFEF),
    (24, 0x00FF_FFF4),
    (24, 0x00FF_FFF5),
    (26, 0x03FF_FFEA),
    (23, 0x007F_FFF4),
    (26, 0x03FF_FFEB),
    (27, 0x07FF_FFE6),
    (26, 0x03FF_FFEC),
    (26, 0x03FF_FFED),
    (27, 0x07FF_FFE7),
    (27, 0x07FF_FFE8),
    (27, 0x07FF_FFE9),
    (27, 0x07FF_FFEA),
    (27, 0x07FF_FFEB),
    (28, 0x0FFF_FFFE),
    (27, 0x07FF_FFEC),
    (27, 0x07FF_FFED),
    (27, 0x07FF_FFEE),
    (27, 0x07FF_FFEF),
    (27, 0x07FF_FFF0),
    (26, 0x03FF_FFEE),
    (30, 0x3FFF_FFFF),
];

/// Encodes `src` using the RFC 7541 Huffman code, appending the encoded
/// bytes (with EOS-prefix padding to the octet boundary) to `dst`.
///
/// The bit accumulator is drained in 32-bit chunks. It therefore holds at
/// most 61 bits (a 31-bit remainder plus the 30-bit longest code), which
/// avoids a byte-at-a-time drain for every input symbol.
#[inline]
#[cfg(test)]
pub(crate) fn encode(src: &[u8], dst: &mut Vec<u8>) {
    let encoded_len = encoded_len(src).div_ceil(8);
    dst.reserve(encoded_len);
    encode_with_len(src, dst, encoded_len);
}

/// Encodes `src` when its encoded byte length is already known.
///
/// String-literal encoding calculates this length to choose between raw and
/// Huffman forms, so accepting it here avoids a second pass over the input.
#[inline]
pub(crate) fn encode_with_len(src: &[u8], dst: &mut Vec<u8>, encoded_len: usize) {
    let dst_start = dst.len();
    let mut bits: u64 = 0;
    let mut nbits: u32 = 0;
    for &b in src {
        let (len, code) = code_of(b);
        bits = (bits << len) | u64::from(code);
        nbits += u32::from(len);

        if nbits >= 32 {
            nbits -= 32;
            // `bits` has 32 bits above the ones that stay.
            let [.., b0, b1, b2, b3] = (bits >> nbits).to_be_bytes();
            dst.extend_from_slice(&[b0, b1, b2, b3]);
            bits &= (1u64 << nbits) - 1;
        }
    }
    if nbits > 0 {
        let byte_len = nbits.div_ceil(8) as usize;
        let padded = (bits << (32 - nbits)) | ((1u64 << (32 - nbits)) - 1);
        let [.., b0, b1, b2, b3] = padded.to_be_bytes();
        dst.extend([b0, b1, b2, b3].into_iter().take(byte_len));
    }
    debug_assert_eq!(dst.len() - dst_start, encoded_len);
}

/// The length in bits and the code of `symbol`.
#[expect(
    clippy::indexing_slicing,
    reason = "`CODES` has an entry for each value of an octet"
)]
#[inline]
fn code_of(symbol: u8) -> (u8, u32) {
    CODES[usize::from(symbol)]
}

/// The entry of [`HUFF_DFA8`] for `byte` in `state`.
#[expect(
    clippy::indexing_slicing,
    reason = "`HUFF_DFA8` has an entry for each value of the 16-bit index"
)]
#[inline]
fn decode_step(state: u8, byte: u8) -> (u8, u8, [u8; 2]) {
    HUFF_DFA8[usize::from(u16::from_be_bytes([state, byte]))]
}

/// The number of bits needed to Huffman-encode `src`.
#[inline]
pub(crate) fn encoded_len(src: &[u8]) -> usize {
    src.iter().map(|&b| usize::from(code_of(b).0)).sum()
}

/// Decodes a Huffman-encoded string into `dst` (which is cleared first).
///
/// Fails per RFC 7541 Section 5.2 if the EOS symbol appears in the data,
/// if the data ends mid-code with more than 7 padding bits, or if the
/// padding is not a prefix of the EOS code. The 8-bit DFA ([`HUFF_DFA8`])
/// advances one byte per lookup (built at compile time from the 4-bit DFA),
/// so each encoded byte costs a single table lookup instead of the eight a
/// bit-by-bit walk would need.
#[inline]
pub(crate) fn decode(src: &[u8], dst: &mut Vec<u8>) -> Result<(), HpackError> {
    dst.clear();
    // The shortest HPACK Huffman code is five bits, so this is enough for
    // every valid input while avoiding the repeated growth caused by the old
    // `src.len() / 2` estimate.
    dst.reserve(
        src.len()
            .saturating_add(src.len() / 2)
            .saturating_add(src.len() / 8)
            .saturating_add(1),
    );
    let mut state: u8 = 0;
    let mut accepted = true;
    for &byte in src {
        // One lookup for the whole byte (Huffman bits are most-significant first).
        let (next_state, flags, [high, low]) = decode_step(state, byte);
        if flags & 0x04 != 0 {
            return Err(HpackError::InvalidHuffman);
        }
        if flags & 0x02 != 0 {
            dst.push(high);
        }
        if flags & 0x01 != 0 {
            dst.push(low);
        }
        accepted = flags & 0x08 != 0;
        state = next_state;
    }
    if !accepted {
        return Err(HpackError::InvalidHuffman);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dec(src: &[u8]) -> Result<Vec<u8>, HpackError> {
        let mut out = Vec::new();
        decode(src, &mut out)?;
        Ok(out)
    }

    #[test]
    fn rfc_sanity_vector() {
        // RFC 7541 Appendix B example.
        let mut out = Vec::new();
        encode(b"www.example.com", &mut out);
        assert_eq!(
            out,
            [
                0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff
            ]
        );
        assert_eq!(dec(&out).unwrap(), b"www.example.com");
    }

    #[test]
    fn single_byte_symbols() {
        // From the h2 crate's huffman tests.
        assert_eq!(dec(&[0b0011_1111]).unwrap(), b"o");
        assert_eq!(dec(&[7]).unwrap(), b"0");
        assert_eq!(dec(&[(0x21 << 2) + 3]).unwrap(), b"A");
    }

    #[test]
    fn round_trip_all_bytes() {
        let all: Vec<u8> = (0..=255u8).collect();
        let mut enc = Vec::new();
        encode(&all, &mut enc);
        assert_eq!(dec(&enc).unwrap(), all);
    }

    #[test]
    fn round_trip_common_strings() {
        for s in [
            "",
            "GET",
            "https",
            "example.com",
            "/index.html",
            "application/json; charset=utf-8",
            "xyzzy",
            "The quick brown fox jumps over the lazy dog",
        ] {
            let mut enc = Vec::new();
            encode(s.as_bytes(), &mut enc);
            assert_eq!(dec(&enc).unwrap(), s.as_bytes(), "round trip {s}");
        }
    }

    #[test]
    fn padding_ones_accepted() {
        // 'A' (100001, 6 bits) + 2 padding 1-bits.
        assert_eq!(dec(&[0x87]).unwrap(), b"A");
    }

    #[test]
    fn eos_symbol_rejected() {
        // The full EOS code (30 1-bits).
        assert_eq!(dec(&[0xff; 4]).unwrap_err(), HpackError::InvalidHuffman);
        // EOS inside data.
        assert_eq!(
            dec(&[0xff, 0xff, 0xff, 0xfc, 0x87]).unwrap_err(),
            HpackError::InvalidHuffman
        );
    }

    #[test]
    fn padding_over_7_bits_rejected() {
        // 'A' + 8 padding 1-bits: padding strictly longer than 7 bits.
        assert_eq!(
            dec(&[0x87, 0x87, 0xff]).unwrap_err(),
            HpackError::InvalidHuffman
        );
    }

    #[test]
    fn padding_not_eos_prefix_rejected() {
        // 'A' followed by 0-bits: '0' (00000) decodes, then 3 zero bits are
        // not a prefix of the EOS code.
        assert_eq!(dec(&[0x87, 0x00]).unwrap_err(), HpackError::InvalidHuffman);
    }

    #[test]
    fn truncated_code_rejected() {
        // 11000000: nothing completes and the trailing bits exceed 7.
        assert_eq!(dec(&[0xc0]).unwrap_err(), HpackError::InvalidHuffman);
        // An over-long run of 1-bits never completes.
        assert_eq!(dec(&[0xff, 0xff]).unwrap_err(), HpackError::InvalidHuffman);
    }

    #[test]
    fn empty_input() {
        assert_eq!(dec(&[]).unwrap(), b"");
    }

    #[test]
    fn encoded_len_matches_output() {
        let data = b"www.example.com\x00\xff";
        let mut enc = Vec::new();
        encode(data, &mut enc);
        assert_eq!(encoded_len(data).div_ceil(8), enc.len());
    }
}
