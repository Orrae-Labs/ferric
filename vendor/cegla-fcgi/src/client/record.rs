//! The records of `FastCGI` (section 3.3 of its specification).

use std::io::{Error, ErrorKind};

use tokio_util::bytes::{Buf, BufMut, Bytes, BytesMut};
use tokio_util::codec::Decoder;

const VERSION: u8 = 1;
const HEADER_LENGTH: usize = 8;

/// The longest content of a record that needs no padding.
const MAX_CONTENT_LENGTH: u16 = u16::MAX - 7;

/// The ID of a request. A connection has only one request at a time, because most
/// applications, PHP-FPM included, do not support more. Two IDs in turn are enough to tell
/// output for the previous request, which comes too late, from output for the current one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RequestId {
    Odd,
    Even,
}

impl RequestId {
    const fn number(self) -> u16 {
        match self {
            Self::Odd => 1,
            Self::Even => 2,
        }
    }

    /// The ID of the next request on the connection.
    pub(super) const fn next(self) -> Self {
        match self {
            Self::Odd => Self::Even,
            Self::Even => Self::Odd,
        }
    }
}

/// The records that a client sends.
#[derive(Clone, Copy)]
pub(super) enum Sent {
    BeginRequest,
    AbortRequest,
    Params,
    Stdin,
}

impl Sent {
    const fn code(self) -> u8 {
        match self {
            Self::BeginRequest => 1,
            Self::AbortRequest => 2,
            Self::Params => 4,
            Self::Stdin => 5,
        }
    }
}

/// A part of the content of a stream that fits in one record.
struct RecordContent<'a> {
    length: u16,
    bytes: &'a [u8],
}

impl<'a> RecordContent<'a> {
    const EMPTY: Self = Self {
        length: 0,
        bytes: &[],
    };

    /// Takes the longest part that fits, and returns it with the rest. `None` without content.
    fn split_first(content: &'a [u8]) -> Option<(Self, &'a [u8])> {
        if content.is_empty() {
            return None;
        }
        let length = u16::try_from(content.len())
            .map_or(MAX_CONTENT_LENGTH, |length| length.min(MAX_CONTENT_LENGTH));
        let (bytes, rest) = content.split_at_checked(usize::from(length))?;
        Some((Self { length, bytes }, rest))
    }
}

/// Appends as many records as `content` needs, which is none for empty content.
pub(super) fn append_records(
    buffer: &mut BytesMut,
    request_id: RequestId,
    kind: Sent,
    mut content: &[u8],
) {
    while let Some((part, rest)) = RecordContent::split_first(content) {
        append_record(buffer, request_id, kind, &part);
        content = rest;
    }
}

/// Appends a record without content, which ends a stream or aborts the request.
pub(super) fn append_empty_record(buffer: &mut BytesMut, request_id: RequestId, kind: Sent) {
    append_record(buffer, request_id, kind, &RecordContent::EMPTY);
}

fn append_record(
    buffer: &mut BytesMut,
    request_id: RequestId,
    kind: Sent,
    content: &RecordContent<'_>,
) {
    let &RecordContent { length, bytes } = content;
    let [padding, _] = (length.wrapping_neg() & 7).to_le_bytes();
    buffer.put_u8(VERSION);
    buffer.put_u8(kind.code());
    buffer.put_u16(request_id.number());
    buffer.put_u16(length);
    buffer.put_u8(padding);
    buffer.put_u8(0);
    buffer.put_slice(bytes);
    buffer.put_bytes(0, usize::from(padding));
}

/// The records that an application sends.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Received {
    Stdout(Bytes),
    Stderr(Bytes),
    EndRequest(ProtocolStatus),
    /// The end of a request that is not the current one.
    EndOtherRequest,
    /// A type that a client has no use for, or output for another request.
    Other,
}

/// What an application did with a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ProtocolStatus {
    Complete,
    /// The application has the given reason to refuse the request.
    Refused(&'static str),
}

impl ProtocolStatus {
    const fn from_code(code: u8) -> Self {
        match code {
            0 => Self::Complete,
            1 => Self::Refused("it accepts only one request for each connection"),
            2 => Self::Refused("it is overloaded"),
            3 => Self::Refused("it is not a responder"),
            _ => Self::Refused("it gave no known reason"),
        }
    }
}

/// Splits the output of an application into records.
pub(super) struct RecordDecoder {
    /// The only request whose records count.
    pub(super) request_id: RequestId,
}

impl Decoder for RecordDecoder {
    type Item = Received;
    type Error = Error;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        let Some(&[version, code, id_1, id_0, length_1, length_0, padding, _]) =
            src.first_chunk::<HEADER_LENGTH>()
        else {
            return Ok(None);
        };
        if version != VERSION {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "the application does not speak FastCGI",
            ));
        }
        let length = usize::from(u16::from_be_bytes([length_1, length_0]));
        let record_length = HEADER_LENGTH
            .saturating_add(length)
            .saturating_add(usize::from(padding));
        if let Some(missing) = record_length.checked_sub(src.len()).filter(|&n| n > 0) {
            src.reserve(missing);
            return Ok(None);
        }
        let mut content = src.split_to(record_length).freeze();
        content.advance(HEADER_LENGTH);
        content.truncate(length);

        if u16::from_be_bytes([id_1, id_0]) != self.request_id.number() {
            return Ok(Some(match code {
                3 => Received::EndOtherRequest,
                _ => Received::Other,
            }));
        }
        Ok(Some(match code {
            3 => {
                // The exit status of the application, then the protocol status.
                let Some(&[_, _, _, _, status, ..]) = content.first_chunk::<8>() else {
                    return Err(Error::new(
                        ErrorKind::InvalidData,
                        "the application sent an incomplete end of the request",
                    ));
                };
                Received::EndRequest(ProtocolStatus::from_code(status))
            }
            6 => Received::Stdout(content),
            7 => Received::Stderr(content),
            _ => Received::Other,
        }))
    }
}

/// Appends a variable, with its lengths in one or four bytes (section 3.4 of the specification).
///
/// # Errors
///
/// Returns an error when the name or the value has 2 GiB or more.
pub(super) fn append_variable(buffer: &mut BytesMut, name: &str, value: &str) -> Result<(), Error> {
    const LONG: u32 = 1 << 31;
    for text in [name, value] {
        match u8::try_from(text.len()) {
            Ok(length) if length < 128 => buffer.put_u8(length),
            Ok(_) | Err(_) => match u32::try_from(text.len()) {
                Ok(length) if length < LONG => buffer.put_u32(length | LONG),
                Ok(_) | Err(_) => {
                    return Err(Error::new(
                        ErrorKind::InvalidInput,
                        "a variable is too long for FastCGI",
                    ));
                }
            },
        }
    }
    buffer.put_slice(name.as_bytes());
    buffer.put_slice(value.as_bytes());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_are_padded_to_eight_bytes() {
        let mut buffer = BytesMut::new();
        append_records(&mut buffer, RequestId::Odd, Sent::Stdin, b"Hello");
        append_records(&mut buffer, RequestId::Odd, Sent::Stdin, b"12345678");
        append_records(&mut buffer, RequestId::Odd, Sent::Stdin, b"");
        append_empty_record(&mut buffer, RequestId::Odd, Sent::Stdin);
        let expected = [
            &[1, 5, 0, 1, 0, 5, 3, 0][..],
            b"Hello\0\0\0",
            &[1, 5, 0, 1, 0, 8, 0, 0],
            b"12345678",
            &[1, 5, 0, 1, 0, 0, 0, 0],
        ]
        .concat();
        assert_eq!(buffer, expected);
    }

    // Requirement: content of any length arrives complete.
    #[test]
    fn long_content_is_split() {
        let content: Vec<u8> = (0..200_000_u32).map(|i| i.to_le_bytes()[0]).collect();
        let mut buffer = BytesMut::new();
        append_records(&mut buffer, RequestId::Odd, Sent::Stdin, &content);
        let mut sent = Vec::new();
        while let Some(&header) = buffer.first_chunk::<8>() {
            let length = usize::from(u16::from_be_bytes([header[4], header[5]]));
            let record = buffer.split_to(8 + length + usize::from(header[6]));
            sent.extend_from_slice(&record[8..8 + length]);
        }
        assert_eq!(sent, content);
    }

    // Requirement: the length of a header is the length of the content that follows it, on both
    // sides of the longest content.
    #[test]
    fn a_record_has_at_most_the_longest_content() {
        for (content_length, record_lengths) in [
            (65_527, &[65_527][..]),
            (65_528, &[65_528]),
            (65_529, &[65_528, 1]),
            (65_536, &[65_528, 8]),
        ] {
            let mut buffer = BytesMut::new();
            append_records(
                &mut buffer,
                RequestId::Odd,
                Sent::Stdin,
                &vec![b'x'; content_length],
            );
            let mut lengths = Vec::new();
            while let Some(&header) = buffer.first_chunk::<8>() {
                let length = usize::from(u16::from_be_bytes([header[4], header[5]]));
                let record = buffer.split_to(8 + length + usize::from(header[6]));
                assert!(record[8..8 + length].iter().all(|&byte| byte == b'x'));
                lengths.push(length);
            }
            assert_eq!(lengths, record_lengths, "{content_length}");
        }
    }

    #[test]
    fn variables_have_short_and_long_lengths() {
        let long = "v".repeat(128);
        for (name, value, lengths) in [
            ("HOST", "localhost", &[4, 9][..]),
            ("", "", &[0, 0]),
            (&long[1..], "a", &[127, 1]),
            ("a", &long, &[1, 0x80, 0, 0, 128]),
            (&long, "a", &[0x80, 0, 0, 128, 1]),
        ] {
            let mut buffer = BytesMut::new();
            append_variable(&mut buffer, name, value).unwrap();
            let expected = [lengths, name.as_bytes(), value.as_bytes()].concat();
            assert_eq!(buffer, expected);
        }
    }

    /// Decodes output that arrives in parts of `part_length` bytes.
    fn decode(output: &[u8], part_length: usize) -> Result<Vec<Received>, Error> {
        let mut buffer = BytesMut::new();
        let mut decoder = RecordDecoder {
            request_id: RequestId::Odd,
        };
        let mut records = Vec::new();
        for part in output.chunks(part_length) {
            buffer.extend_from_slice(part);
            while let Some(record) = decoder.decode(&mut buffer)? {
                records.push(record);
            }
        }
        assert!(buffer.is_empty());
        Ok(records)
    }

    #[test]
    fn records_are_decoded_wherever_the_output_is_split() {
        let output = [
            &[1, 6, 0, 1, 0, 5, 3, 0][..],
            b"Hello\0\0\0",
            &[1, 7, 0, 1, 0, 1, 0, 0],
            b"!",
            // Another request, and a type that does not exist.
            &[1, 6, 0, 2, 0, 1, 0, 0],
            b"x",
            &[1, 3, 0, 2, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            &[1, 99, 0, 1, 0, 0, 0, 0],
            &[1, 6, 0, 1, 0, 0, 0, 0],
            &[1, 3, 0, 1, 0, 8, 0, 0, 9, 9, 9, 9, 0, 0, 0, 0],
        ]
        .concat();
        for part_length in [1, 3, 8, output.len()] {
            assert_eq!(
                decode(&output, part_length).unwrap(),
                [
                    Received::Stdout(Bytes::from_static(b"Hello")),
                    Received::Stderr(Bytes::from_static(b"!")),
                    Received::Other,
                    Received::EndOtherRequest,
                    Received::Other,
                    Received::Stdout(Bytes::new()),
                    Received::EndRequest(ProtocolStatus::Complete),
                ]
            );
        }
    }

    #[test]
    fn invalid_records_are_errors() {
        for (output, reason) in [
            (
                &b"HTTP/1.1 400 Bad Request\r\n"[..],
                "the application does not speak FastCGI",
            ),
            (
                &[1, 3, 0, 1, 0, 4, 0, 0, 0, 0, 0, 0],
                "the application sent an incomplete end of the request",
            ),
        ] {
            let error = decode(output, output.len()).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidData);
            assert_eq!(error.to_string(), reason);
        }
    }

    // Requirement: the protocol statuses of section 5.5 of the specification.
    #[test]
    fn a_protocol_status_says_why_a_request_is_refused() {
        for (code, status) in [
            (0, ProtocolStatus::Complete),
            (
                1,
                ProtocolStatus::Refused("it accepts only one request for each connection"),
            ),
            (2, ProtocolStatus::Refused("it is overloaded")),
            (3, ProtocolStatus::Refused("it is not a responder")),
            (4, ProtocolStatus::Refused("it gave no known reason")),
        ] {
            assert_eq!(ProtocolStatus::from_code(code), status, "{code}");
        }
    }
}
