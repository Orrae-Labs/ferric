use std::fmt;
use std::io::{Error, ErrorKind};
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{Buf, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, ReadBuf};

use crate::CgiIncoming;

/// The longest response head that is accepted.
const MAX_HEAD_LENGTH: usize = 16384;

/// How much is read at once while the end of the head is not known.
const READ_LENGTH: usize = 4096;

const MAX_HEADERS: usize = 128;

/// Headers about the connection to the client, which belongs to the server. A program cannot
/// send them (RFC 3875 section 6.3.4).
const CONNECTION_HEADERS: [&str; 7] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// Why the output of a program is not a response. It is the inner error of an [`Error`] with
/// [`ErrorKind::InvalidData`].
#[derive(Debug)]
pub enum InvalidResponse {
    EndedInHead,
    HeadTooLong,
    HeadIncomplete,
    HeadSyntax(httparse::Error),
    ContentLengthNotANumber,
    ContentLengthsDiffer,
    StatusNotThreeDigits,
    /// The client would wait for a final response.
    StatusNotFinal,
    /// The status or a header is not one that a response can have.
    NotRepresentable(http::Error),
}

impl InvalidResponse {
    /// Whether an error has one of these reasons, and not another one, such as a failed read.
    #[must_use]
    pub fn is_reason_of(error: &Error) -> bool {
        error
            .get_ref()
            .is_some_and(<dyn std::error::Error + Send + Sync>::is::<Self>)
    }
}

impl fmt::Display for InvalidResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid response of the application: ")?;
        match self {
            Self::EndedInHead => f.write_str("it ended before the end of its head"),
            Self::HeadTooLong => f.write_str("its head is longer than 16 KiB"),
            Self::HeadIncomplete => f.write_str("the head is incomplete"),
            Self::HeadSyntax(error) => error.fmt(f),
            Self::ContentLengthNotANumber => f.write_str("its Content-Length is not a number"),
            Self::ContentLengthsDiffer => f.write_str("it has Content-Length headers that differ"),
            Self::StatusNotThreeDigits => f.write_str("its status is not a number of three digits"),
            Self::StatusNotFinal => f.write_str("its status is not a final one"),
            Self::NotRepresentable(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for InvalidResponse {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            // The message has these errors already.
            Self::HeadSyntax(error) => error.source(),
            Self::NotRepresentable(error) => error.source(),
            Self::EndedInHead
            | Self::HeadTooLong
            | Self::HeadIncomplete
            | Self::ContentLengthNotANumber
            | Self::ContentLengthsDiffer
            | Self::StatusNotThreeDigits
            | Self::StatusNotFinal => None,
        }
    }
}

impl From<InvalidResponse> for Error {
    fn from(reason: InvalidResponse) -> Self {
        Self::new(ErrorKind::InvalidData, reason)
    }
}

/// # Errors
///
/// Returns an error when reading fails, and when the output does not start with a complete and
/// valid head of at most 16 KiB.
pub async fn convert_to_http_response<R>(
    mut stream: R,
) -> Result<http::Response<CgiIncoming<CgiResponseInner<R>>>, Error>
where
    R: AsyncRead + Unpin + 'static,
{
    let mut received = BytesMut::new();
    let head_length = read_head(&mut stream, &mut received).await?;
    let head = received.split_to(head_length);

    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let httparse::Status::Complete((_, headers)) =
        httparse::parse_headers(&head, &mut headers).map_err(InvalidResponse::HeadSyntax)?
    else {
        return Err(InvalidResponse::HeadIncomplete.into());
    };

    let mut response_builder = http::Response::builder();
    let mut status_code = None;
    let mut content_length = None;
    let mut is_redirect = false;
    for header in headers {
        if header.name.eq_ignore_ascii_case("status") {
            let code = parse_status(header.value).ok_or(InvalidResponse::StatusNotThreeDigits)?;
            status_code = Some(code);
            continue;
        }
        if CONNECTION_HEADERS
            .iter()
            .any(|name| header.name.eq_ignore_ascii_case(name))
        {
            continue;
        }
        if header.name.eq_ignore_ascii_case("content-length") {
            let length = parse_content_length(header.value)
                .ok_or(InvalidResponse::ContentLengthNotANumber)?;
            match content_length.replace(length) {
                None => {}
                Some(previous) if previous == length => continue,
                Some(_different) => {
                    return Err(InvalidResponse::ContentLengthsDiffer.into());
                }
            }
        }
        is_redirect |= header.name.eq_ignore_ascii_case("location");
        response_builder = response_builder.header(header.name, header.value);
    }

    // `Location` without a `Status` is a redirect (RFC 3875 section 6.2.3). For a local path, section
    // 6.2.2 lets the server answer with that resource itself. This is not done on purpose: the
    // path could then skip the access rules that apply to a request of the client.
    let default_status_code = if is_redirect { 302 } else { 200 };
    let status_code = status_code.unwrap_or(default_status_code);
    if status_code < 200 {
        return Err(InvalidResponse::StatusNotFinal.into());
    }
    response_builder
        .status(status_code)
        .body(CgiIncoming::new(CgiResponseInner { received, stream }))
        .map_err(|error| InvalidResponse::NotRepresentable(error).into())
}

/// The value of a `Content-Length` header, which is only digits (RFC 9110 section 8.6).
fn parse_content_length(value: &[u8]) -> Option<u64> {
    if !value.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(value).ok()?.parse().ok()
}

/// The code of a `Status` header, which is three digits (RFC 3875 section 6.3.3). An HTTP version
/// can be before it, and the text after it can have any encoding.
fn parse_status(value: &[u8]) -> Option<u16> {
    let mut words = value
        .split(u8::is_ascii_whitespace)
        .filter(|word| !word.is_empty());
    let first = words.next()?;
    let code = if first.starts_with(b"HTTP/") {
        words.next()?
    } else {
        first
    };
    if code.len() != 3 || !code.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(code).ok()?.parse().ok()
}

/// Reads until `received` holds the whole head, and returns the length of the head with the
/// empty line that ends it.
///
/// # Errors
///
/// Returns an error when reading fails, and when the head is too long or does not end.
async fn read_head<R>(stream: &mut R, received: &mut BytesMut) -> Result<usize, Error>
where
    R: AsyncRead + Unpin,
{
    loop {
        // The last line can be cut off anywhere in the bytes that end the head.
        let searched = received.len().saturating_sub(2);
        received.reserve(READ_LENGTH);
        if stream.read_buf(received).await? == 0 {
            return Err(InvalidResponse::EndedInHead.into());
        }
        let unsearched = received.get(searched..).unwrap_or_default();
        match find_head_end(unsearched).map(|end| searched.saturating_add(end)) {
            Some(length) if length <= MAX_HEAD_LENGTH => return Ok(length),
            None if received.len() < MAX_HEAD_LENGTH => {}
            Some(_) | None => return Err(InvalidResponse::HeadTooLong.into()),
        }
    }
}

/// The index after the first empty line, where lines end with CRLF or just LF.
fn find_head_end(output: &[u8]) -> Option<usize> {
    memchr::memchr_iter(b'\n', output).find_map(|index| {
        let next_line = index.checked_add(1)?;
        match output.get(next_line..)? {
            [b'\n', ..] => next_line.checked_add(1),
            [b'\r', b'\n', ..] => next_line.checked_add(2),
            _ => None,
        }
    })
}

/// The body of a response: what was read after the head, then the rest of the stream.
pub struct CgiResponseInner<R> {
    received: BytesMut,
    stream: R,
}

impl<R> AsyncRead for CgiResponseInner<R>
where
    R: AsyncRead + Unpin,
{
    #[inline]
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.received.has_remaining() {
            let length = self.received.len().min(buf.remaining());
            buf.put_slice(&self.received.split_to(length));
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use http_body_util::BodyExt;

    use super::*;

    /// Converts output that arrives in the given parts, and returns the head and the body.
    async fn convert(parts: &[&[u8]]) -> Result<(http::response::Parts, Vec<u8>), Error> {
        let (mut program, output) = tokio::io::duplex(1);
        let parts: Vec<Vec<u8>> = parts.iter().map(|part| part.to_vec()).collect();
        let program = tokio::spawn(async move {
            for part in parts {
                if tokio::io::AsyncWriteExt::write_all(&mut program, &part)
                    .await
                    .is_err()
                {
                    return;
                }
            }
        });
        let response = convert_to_http_response(output).await;
        let (parts, body) = response?.into_parts();
        let body = body.collect().await?.to_bytes().to_vec();
        program.await.unwrap();
        Ok((parts, body))
    }

    /// Converts output that has to be refused, and returns the reason.
    async fn refusal(output: &str) -> InvalidResponse {
        let error = convert(&[output.as_bytes()]).await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidData, "{output:?}");
        error.downcast().unwrap()
    }

    // Requirement: the head ends at the first empty line, however lines end and wherever the
    // output is split, and all bytes after it are the body.
    #[tokio::test]
    async fn the_first_empty_line_ends_the_head() {
        for end in ["\n\n", "\r\n\r\n", "\n\r\n", "\r\n\n"] {
            let output = format!("Content-Type: text/plain{end}\n\nHello\r\n\r\n");
            let whole = convert_to_http_response(std::io::Cursor::new(output.clone())).await;
            let whole = whole.unwrap().into_body().collect().await.unwrap();
            assert_eq!(whole.to_bytes(), "\n\nHello\r\n\r\n", "{end:?}");

            let (head, body) = convert(&[output.as_bytes()]).await.unwrap();
            assert_eq!(head.headers["content-type"], "text/plain", "{end:?}");
            assert_eq!(body, b"\n\nHello\r\n\r\n", "{end:?}");
        }
    }

    #[tokio::test]
    async fn a_head_can_be_empty() {
        for output in ["\n\nbody", "\r\n\r\nbody"] {
            let (head, body) = convert(&[output.as_bytes()]).await.unwrap();
            assert_eq!(head.status, 200);
            assert!(head.headers.is_empty());
            assert_eq!(body, b"body");
        }
    }

    // Requirement: headers never become the body of a successful response.
    #[tokio::test]
    async fn an_incomplete_or_too_long_head_is_refused() {
        let head = |length: usize| {
            let name = "Set-Cookie: ";
            let end = "\r\n\r\n";
            format!("{name}{}{end}", "a".repeat(length - name.len() - end.len()))
        };
        let (longest, body) = convert(&[head(MAX_HEAD_LENGTH).as_bytes(), b"body"])
            .await
            .unwrap();
        assert!(longest.headers.contains_key("set-cookie"));
        assert_eq!(body, b"body");

        for output in [head(MAX_HEAD_LENGTH + 1), "a".repeat(MAX_HEAD_LENGTH * 2)] {
            assert_matches!(refusal(&output).await, InvalidResponse::HeadTooLong);
        }
        for output in ["Set-Cookie: secret\r\n", ""] {
            assert_matches!(refusal(output).await, InvalidResponse::EndedInHead);
        }
        assert_matches!(
            refusal("no header\n\nbody").await,
            InvalidResponse::HeadSyntax(httparse::Error::HeaderName)
        );
    }

    // Requirement: the log says what is wrong with the output, and says it once.
    #[test]
    fn a_refusal_names_its_reason() {
        let status_error = http::StatusCode::from_u16(1000).unwrap_err();
        for (reason, text) in [
            (
                InvalidResponse::EndedInHead,
                "it ended before the end of its head",
            ),
            (
                InvalidResponse::HeadTooLong,
                "its head is longer than 16 KiB",
            ),
            (InvalidResponse::HeadIncomplete, "the head is incomplete"),
            (
                InvalidResponse::HeadSyntax(httparse::Error::HeaderName),
                "invalid header name",
            ),
            (
                InvalidResponse::ContentLengthNotANumber,
                "its Content-Length is not a number",
            ),
            (
                InvalidResponse::ContentLengthsDiffer,
                "it has Content-Length headers that differ",
            ),
            (
                InvalidResponse::StatusNotThreeDigits,
                "its status is not a number of three digits",
            ),
            (
                InvalidResponse::StatusNotFinal,
                "its status is not a final one",
            ),
            (
                InvalidResponse::NotRepresentable(status_error.into()),
                "invalid status code",
            ),
        ] {
            let error = Error::from(reason);
            assert_eq!(
                error.to_string(),
                format!("invalid response of the application: {text}")
            );
            assert!(std::error::Error::source(&error).is_none(), "{text}");
            assert!(InvalidResponse::is_reason_of(&error), "{text}");
        }
        for other in [
            Error::from(ErrorKind::InvalidData),
            Error::new(ErrorKind::InvalidData, "invalid response"),
        ] {
            assert!(!InvalidResponse::is_reason_of(&other), "{other:?}");
        }
    }

    // Requirement: `Location` alone redirects, and a status that the program sets stays. A local
    // path redirects the client as well, unlike in RFC 3875 section 6.2.2.
    #[tokio::test]
    async fn a_location_redirects_only_without_a_status() {
        for (head, code) in [
            ("Location: /a", 302),
            ("Status: 201 Created\nLocation: /a", 201),
            ("Location: /a\nStatus: 201 Created", 201),
            ("Status: 200 OK\nLocation: /a", 200),
            ("Status: 307 Temporary Redirect\nLocation: /a", 307),
        ] {
            let (parts, _) = convert(&[head.as_bytes(), b"\n\n"]).await.unwrap();
            assert_eq!(parts.status, code, "{head}");
            assert_eq!(parts.headers["location"], "/a");
        }
    }

    // Requirement: a program cannot change how the client finds the end of the response.
    #[tokio::test]
    async fn a_program_does_not_control_the_connection() {
        let output = "Transfer-Encoding: gzip\nCONNECTION: close\nTrailer: x\nX-Foo: 1\n\nbody";
        let (head, body) = convert(&[output.as_bytes()]).await.unwrap();
        let names: Vec<_> = head.headers.keys().collect();
        assert_eq!(names, ["x-foo"]);
        assert_eq!(body, b"body");

        for status in ["100", "101", "199"] {
            let output = format!("Status: {status}\n\n");
            assert_matches!(
                refusal(&output).await,
                InvalidResponse::StatusNotFinal,
                "{status}"
            );
        }
        let (final_head, _) = convert(&[b"Status: 200\n\n"]).await.unwrap();
        assert_eq!(final_head.status, 200);
    }

    // Requirement: RFC 9110 section 8.6. `Content-Length` is only digits. A repeated header with
    // the same value counts as one, and different values are an error.
    #[tokio::test]
    async fn a_content_length_is_one_number() {
        for (head, expected) in [
            ("Content-Length: 4", "4"),
            ("Content-Length: 4\ncontent-length: 4", "4"),
            ("Content-Length: 0", "0"),
        ] {
            let (parts, _) = convert(&[head.as_bytes(), b"\n\nbody"]).await.unwrap();
            let lengths: Vec<_> = parts.headers.get_all("content-length").iter().collect();
            assert_eq!(lengths, [expected], "{head}");
        }
        for head in [
            "Content-Length: +4",
            "Content-Length: -4",
            "Content-Length: 4, 4",
            "Content-Length: 4 4",
            "Content-Length: 0x4",
            "Content-Length:",
            "Content-Length: 18446744073709551616",
        ] {
            assert_matches!(
                refusal(&format!("{head}\n\nbody")).await,
                InvalidResponse::ContentLengthNotANumber,
                "{head}"
            );
        }
        assert_matches!(
            refusal("Content-Length: 4\nContent-Length: 5\n\nbody").await,
            InvalidResponse::ContentLengthsDiffer
        );
    }

    // Requirement: RFC 3875 section 6.3.3, the status is three digits, which text can follow. The
    // failure of a program with another one is not a success: this test once expected a 200.
    #[tokio::test]
    async fn the_status_header_sets_the_status() {
        for (status, code) in [
            (&b"404 Not Found"[..], 404),
            (b"404", 404),
            (b"HTTP/1.1  404 Not Found", 404),
            (b"404 Non trouv\xe9", 404),
            (b"599 Unknown", 599),
        ] {
            let output = [b"Status: ", status, b"\n\n"].concat();
            let (head, _) = convert(&[&output]).await.unwrap();
            assert_eq!(head.status, code, "{}", status.escape_ascii());
            assert!(!head.headers.contains_key("status"));
        }
        for status in [
            "unknown",
            "",
            "HTTP/1.1",
            "Not Found 404",
            "40",
            "1000",
            "0404",
            "+404",
            "-40",
            "404x",
            "4 04",
        ] {
            for rest in ["", "Location: /a\n", "Status: 200\n"] {
                assert_matches!(
                    refusal(&format!("Status: {status}\n{rest}\n")).await,
                    InvalidResponse::StatusNotThreeDigits,
                    "{status:?} {rest:?}"
                );
            }
        }
    }
}
