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

/// Converts the output of a program into an HTTP response
///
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
    let httparse::Status::Complete((_, headers)) = httparse::parse_headers(&head, &mut headers)
        .map_err(|error| invalid_response(&error.to_string()))?
    else {
        return Err(invalid_response("the head is incomplete"));
    };

    let mut response_builder = http::Response::builder();
    let mut status_code = None;
    let mut content_length = None;
    let mut is_redirect = false;
    for header in headers {
        if header.name.eq_ignore_ascii_case("status") {
            status_code = parse_status(header.value).or(status_code);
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
                .ok_or_else(|| invalid_response("its Content-Length is not a number"))?;
            match content_length.replace(length) {
                None => {}
                Some(previous) if previous == length => continue,
                Some(_different) => {
                    return Err(invalid_response(
                        "it has Content-Length headers that differ",
                    ));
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
        // The client would wait for a final response.
        return Err(invalid_response("its status is not a final one"));
    }
    response_builder
        .status(status_code)
        .body(CgiIncoming::new(CgiResponseInner { received, stream }))
        .map_err(|error| invalid_response(&error.to_string()))
}

fn invalid_response(reason: &str) -> Error {
    Error::new(
        ErrorKind::InvalidData,
        format!("invalid response of the application: {reason}"),
    )
}

/// The value of a `Content-Length` header, which is only digits (RFC 9110 section 8.6).
fn parse_content_length(value: &[u8]) -> Option<u64> {
    if !value.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(value).ok()?.parse().ok()
}

/// The code of a `Status` header, which can start with an HTTP version.
fn parse_status(value: &[u8]) -> Option<u16> {
    let value = std::str::from_utf8(value).ok()?;
    let mut words = value.split_ascii_whitespace();
    let first = words.next()?;
    let code = if first.starts_with("HTTP/") {
        words.next()?
    } else {
        first
    };
    code.parse().ok()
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
            return Err(invalid_response("it ended before the end of its head"));
        }
        let unsearched = received.get(searched..).unwrap_or_default();
        match find_head_end(unsearched).map(|end| searched.saturating_add(end)) {
            Some(length) if length <= MAX_HEAD_LENGTH => return Ok(length),
            None if received.len() < MAX_HEAD_LENGTH => {}
            Some(_) | None => return Err(invalid_response("its head is longer than 16 KiB")),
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

        for output in [
            head(MAX_HEAD_LENGTH + 1),
            "a".repeat(MAX_HEAD_LENGTH * 2),
            "Set-Cookie: secret\r\n".to_string(),
            "no header\n\nbody".to_string(),
            String::new(),
        ] {
            let error = convert(&[output.as_bytes()]).await.unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidData, "{error}");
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

        for (status, is_final) in [
            ("100", false),
            ("101", false),
            ("199", false),
            ("200", true),
        ] {
            let output = format!("Status: {status}\n\n");
            let result = convert(&[output.as_bytes()]).await;
            assert_eq!(result.is_ok(), is_final, "{status}");
        }
    }

    // Requirement: RFC 9110 section 8.6. `Content-Length` is only digits. A repeated header with
    // the same value counts as one, and different values are an error.
    #[tokio::test]
    async fn a_content_length_is_one_number() {
        for (head, expected) in [
            ("Content-Length: 4", Some("4")),
            ("Content-Length: 4\ncontent-length: 4", Some("4")),
            ("Content-Length: 0", Some("0")),
            ("Content-Length: 4\nContent-Length: 5", None),
            ("Content-Length: +4", None),
            ("Content-Length: -4", None),
            ("Content-Length: 4, 4", None),
            ("Content-Length: 4 4", None),
            ("Content-Length: 0x4", None),
            ("Content-Length:", None),
            ("Content-Length: 18446744073709551616", None),
        ] {
            let result = convert(&[head.as_bytes(), b"\n\nbody"]).await;
            let lengths = result.map(|(parts, _)| {
                let lengths = parts.headers.get_all("content-length").iter();
                lengths
                    .map(|length| length.to_str().unwrap().to_owned())
                    .collect::<Vec<_>>()
            });
            match expected {
                Some(length) => assert_eq!(lengths.unwrap(), [length], "{head}"),
                None => assert_eq!(
                    lengths.unwrap_err().kind(),
                    ErrorKind::InvalidData,
                    "{head}"
                ),
            }
        }
    }

    #[tokio::test]
    async fn the_status_header_sets_the_status() {
        for (status, code) in [
            ("404 Not Found", 404),
            ("404", 404),
            ("HTTP/1.1  404 Not Found", 404),
            ("unknown", 200),
        ] {
            let output = format!("Status: {status}\n\n");
            let (head, _) = convert(&[output.as_bytes()]).await.unwrap();
            assert_eq!(head.status, code, "{status}");
            assert!(!head.headers.contains_key("status"));
        }
    }
}
