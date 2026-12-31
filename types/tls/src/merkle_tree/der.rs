//! A reader for the few DER structures that a Merkle Tree Certificate is taken apart into.

pub(super) const INTEGER: u8 = 0x02;
pub(super) const OBJECT_IDENTIFIER: u8 = 0x06;
pub(super) const RELATIVE_OID: u8 = 0x0d;
pub(super) const SEQUENCE: u8 = 0x30;
pub(super) const SET: u8 = 0x31;
/// The `version` of a `TBSCertificate`
pub(super) const VERSION: u8 = 0xa0;

/// The content of the element with `tag` that `bytes` starts with, and the bytes after it.
/// Lengths have the only form that DER allows, of up to four bytes.
pub(super) fn read(bytes: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let (&length, rest) = bytes.strip_prefix(&[tag])?.split_first()?;
    let (length, rest) = if length < 0x80 {
        (usize::from(length), rest)
    } else {
        let size = usize::from(length & 0x7f);
        if !(1..=4).contains(&size) {
            return None;
        }
        let (digits, rest) = rest.split_at_checked(size)?;
        let length = digits
            .iter()
            .fold(0_usize, |length, digit| length << 8 | usize::from(*digit));
        if length < 0x80 || digits.first() == Some(&0) {
            return None;
        }
        (length, rest)
    };
    rest.split_at_checked(length)
}

/// Like [`read`], for an element with nothing after it.
pub(super) fn read_only(bytes: &[u8], tag: u8) -> Option<&[u8]> {
    let (content, rest) = read(bytes, tag)?;
    rest.is_empty().then_some(content)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Requirement (X.690 section 10.1): the length is definite and has the fewest bytes.
    #[test]
    fn only_der_lengths_are_read() {
        let long = [&[SET, 0x81, 0x80][..], &[7; 0x80], &[1]].concat();
        assert_eq!(read(&long, SET), Some((&[7; 0x80][..], &[1][..])));
        assert_eq!(read_only(&long, SET), None);
        assert_eq!(read_only(&[SET, 1, 7], SET), Some(&[7][..]));
        for invalid in [
            &[][..],
            &[SET],
            &[SET, 1],
            &[SEQUENCE, 0],
            &[SET, 0x80, 0, 0],
            &[SET, 0x81, 1, 7],
            &[SET, 0x82, 0, 0x80],
            &[SET, 0x85, 1, 0, 0, 0, 0],
            &[SET, 0x84, 0xff, 0xff, 0xff, 0xff],
        ] {
            assert_eq!(read(invalid, SET), None, "{invalid:?}");
        }
    }
}
