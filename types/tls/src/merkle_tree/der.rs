//! A reader for the few DER structures that a Merkle Tree Certificate is taken apart into.

pub(super) const BOOLEAN: u8 = 0x01;
pub(super) const INTEGER: u8 = 0x02;
pub(super) const BIT_STRING: u8 = 0x03;
pub(super) const OCTET_STRING: u8 = 0x04;
pub(super) const OBJECT_IDENTIFIER: u8 = 0x06;
pub(super) const RELATIVE_OID: u8 = 0x0d;
pub(super) const SEQUENCE: u8 = 0x30;
pub(super) const SET: u8 = 0x31;
/// The `version` of a `TBSCertificate`
pub(super) const VERSION: u8 = 0xa0;
/// The `extensions` of a `TBSCertificate`
pub(super) const EXTENSIONS: u8 = 0xa3;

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

/// Like [`read`], but the first part is the whole element.
pub(super) fn split(bytes: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let (_, rest) = read(bytes, tag)?;
    bytes.split_at_checked(bytes.len() - rest.len())
}

/// The element with `tag` and `content`.
pub(super) fn write(tag: u8, content: &[u8]) -> Vec<u8> {
    let digits = content.len().to_be_bytes();
    let zeros = digits.iter().take_while(|digit| **digit == 0).count();
    let (_, digits) = digits.split_at(zeros);
    let mut element = vec![tag];
    if !matches!(digits, [] | [0..0x80]) {
        element.push(digits.iter().fold(0x80, |header, _| header + 1));
    }
    if digits.is_empty() {
        element.push(0);
    }
    element.extend([digits, content].concat());
    element
}

/// The value of the content of an `INTEGER`, if it is not negative and fits.
pub(super) fn unsigned(content: &[u8]) -> Option<u64> {
    let digits = match content {
        [0] | [1..0x80, ..] => content,
        [0, digits @ ..] if digits.first().is_some_and(|digit| *digit >= 0x80) => digits,
        _ => return None,
    };
    (digits.len() <= 8).then(|| {
        digits
            .iter()
            .fold(0, |value, digit| value << 8 | u64::from(*digit))
    })
}

/// Like [`read`], for an element with nothing after it.
pub(super) fn read_only(bytes: &[u8], tag: u8) -> Option<&[u8]> {
    let (content, rest) = read(bytes, tag)?;
    rest.is_empty().then_some(content)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn written_elements_can_be_read() {
        for length in [0, 1, 0x7f, 0x80, 0xff, 0x100, 0x1_0000] {
            let content = vec![7; length];
            assert_eq!(read_only(&write(SET, &content), SET), Some(&*content));
        }
    }

    #[test]
    fn only_minimal_unsigned_integers_are_read() {
        for (content, expected) in [
            (&[0][..], Some(0)),
            (&[0x7f], Some(0x7f)),
            (&[0, 0x80], Some(0x80)),
            (
                &[0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
                Some(u64::MAX),
            ),
            (&[1, 0, 0, 0, 0, 0, 0, 0, 0], None),
            (&[], None),
            (&[0x80], None),
            (&[0, 0x7f], None),
        ] {
            assert_eq!(unsigned(content), expected, "{content:?}");
        }
    }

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
