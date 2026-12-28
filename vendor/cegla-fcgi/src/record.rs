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
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum RequestId {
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
    pub(crate) const fn next(self) -> Self {
        match self {
            Self::Odd => Self::Even,
            Self::Even => Self::Odd,
        }
    }
}

/// The records that a client sends.
#[derive(Clone, Copy)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum Sent {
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

/// Appends as many records as `content` needs, which is none for empty content.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn append_records(
    buffer: &mut BytesMut,
    request_id: RequestId,
    kind: Sent,
    content: &[u8],
) {
    for part in content.chunks(usize::from(MAX_CONTENT_LENGTH)) {
        append_record(buffer, request_id, kind, part);
    }
}

/// Appends a record without content, which ends a stream or aborts the request.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn append_empty_record(buffer: &mut BytesMut, request_id: RequestId, kind: Sent) {
    append_record(buffer, request_id, kind, &[]);
}

/// Appends one record. `content` has at most [`MAX_CONTENT_LENGTH`] bytes.
fn append_record(buffer: &mut BytesMut, request_id: RequestId, kind: Sent, content: &[u8]) {
    let length = u16::try_from(content.len()).unwrap_or(MAX_CONTENT_LENGTH);
    let [padding, _] = (length.wrapping_neg() & 7).to_le_bytes();
    buffer.put_u8(VERSION);
    buffer.put_u8(kind.code());
    buffer.put_u16(request_id.number());
    buffer.put_u16(length);
    buffer.put_u8(padding);
    buffer.put_u8(0);
    buffer.put_slice(content);
    buffer.put_bytes(0, usize::from(padding));
}

/// The records that an application sends.
#[derive(Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum Received {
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
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum ProtocolStatus {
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
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct RecordDecoder {
    /// The only request whose records count.
    pub(crate) request_id: RequestId,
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
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn append_variable(buffer: &mut BytesMut, name: &str, value: &str) -> Result<(), Error> {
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
        for output in [
            &b"HTTP/1.1 400 Bad Request\r\n"[..],
            &[1, 3, 0, 1, 0, 4, 0, 0, 0, 0, 0, 0],
        ] {
            assert!(decode(output, output.len()).is_err());
        }
        assert_ne!(ProtocolStatus::from_code(2), ProtocolStatus::Complete);
    }
}
