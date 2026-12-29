use std::{future::poll_fn, pin::Pin, time::Duration};

use futures_util::FutureExt;
use http::{HeaderMap, HeaderValue, Response, StatusCode, Version, header};
use http_body::Body;
use http_body_util::BodyExt;
use tokio::io::{AsyncWrite, AsyncWriteExt};

use crate::{
    FramingError,
    h1::{
        Http1Options, WRITE_BUF_BATCH_THRESHOLD, ZerocopyResponse, ZerocopySend,
        head::normalize_content_length, io::within, write_chunk_size, writebuf::WriteBuf,
    },
};

/// How much of a file is sent with one system call, at most.
const ZEROCOPY_PART: usize = 1 << 20;

/// Writes one response to a stream, in which the client may still be sending the request.
pub(super) struct ResponseWriter<'a, Io> {
    pub(super) io: Io,
    pub(super) write_buf: &'a mut WriteBuf,
    pub(super) options: &'a Http1Options,
    pub(super) version: Version,
    pub(super) framing: Framing,
    pub(super) write_trailers: bool,
    /// Whether the stream can send a body from a file itself.
    pub(super) has_zerocopy: bool,
}

/// What is left of a response after [`ResponseWriter::write`].
pub(super) struct WrittenResponse<B> {
    /// The header fields, for the next request.
    pub(super) headers: HeaderMap,
    /// The body, if the stream has to send it from a file.
    pub(super) zerocopy: Option<FileBody<B>>,
}

pub(super) struct FileBody<B> {
    file: ZerocopyResponse,
    length: u64,
    /// The body that the file stands for. It can own the file, so it lives until that is sent.
    _body: B,
}

#[expect(
    clippy::future_not_send,
    reason = "a connection stays on the thread that accepted it, so its stream and handler need not be `Send`"
)]
impl<Io: AsyncWrite + Unpin> ResponseWriter<'_, Io> {
    #[inline]
    pub(super) async fn write<B>(
        mut self,
        response: Response<B>,
    ) -> Result<WrittenResponse<B>, std::io::Error>
    where
        B: Body<Data = bytes::Bytes, Error: std::error::Error> + Unpin,
    {
        let (parts, mut body) = response.into_parts();

        self.write_head(&parts);

        let mut missing = match self.framing {
            Framing::HeadOnly => {
                self.flush().await?;
                return Ok(WrittenResponse {
                    headers: parts.headers,
                    zerocopy: None,
                });
            }
            Framing::Fixed(length) => Some(length),
            Framing::Chunked | Framing::UntilClose => None,
        };
        let is_chunked = self.framing == Framing::Chunked;

        if self.has_zerocopy
            && let Some(length) = missing
            && let Some(file) = parts.extensions.get::<ZerocopyResponse>()
        {
            self.flush().await?;
            return Ok(WrittenResponse {
                zerocopy: Some(FileBody {
                    file: file.clone(),
                    length,
                    _body: body,
                }),
                headers: parts.headers,
            });
        }

        let mut trailers_written = false;
        let mut first_chunk = true;
        loop {
            let chunk = futures_util::select_biased! {
                // Biased, to not flush the buffer before attempting to read the next chunk
                chunk = body.frame().fuse() => chunk,
                error = (async {
                    if !first_chunk && let Err(error) = self.flush().await {
                        return error;
                    }
                    std::future::pending().await
                }).fuse() => return Err(error),
            };
            let Some(chunk) = chunk else { break };
            first_chunk = false;
            let chunk = chunk.map_err(|e| std::io::Error::other(e.to_string()))?;
            match chunk.into_data() {
                Ok(data) => self.write_data(data, missing.as_mut()).await?,
                Err(chunk) => {
                    if let Ok(trailers) = chunk.into_trailers() {
                        if is_chunked && self.write_trailers {
                            self.write_trailer_section(&trailers);
                            trailers_written = true;
                        }
                        break;
                    }
                }
            }
        }
        if is_chunked && !trailers_written {
            // Terminating chunk
            self.write_buf.push_static(b"0\r\n\r\n");
        }
        if missing.is_some_and(|missing| missing > 0) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "the response body is shorter than its Content-Length",
            ));
        }
        self.flush().await?;
        Ok(WrittenResponse {
            headers: parts.headers,
            zerocopy: None,
        })
    }

    #[inline]
    fn write_head(&mut self, parts: &http::response::Parts) {
        let estimated_head_len = 30 + parts.headers.len() * 30; // Similar to Hyper's heuristic
        self.write_buf.push_written(estimated_head_len, |head| {
            if self.version == Version::HTTP_10 {
                head.extend_from_slice(b"HTTP/1.0 ");
            } else {
                head.extend_from_slice(b"HTTP/1.1 ");
            }
            let status = parts.status;
            head.extend_from_slice(status.as_str().as_bytes());
            if let Some(canonical_reason) = status.canonical_reason() {
                head.extend_from_slice(b" ");
                head.extend_from_slice(canonical_reason.as_bytes());
            }
            head.extend_from_slice(b"\r\n");
            for (name, value) in &parts.headers {
                head.extend_from_slice(name.as_str().as_bytes());
                head.extend_from_slice(b": ");
                head.extend_from_slice(value.as_bytes());
                head.extend_from_slice(b"\r\n");
            }
            head.extend_from_slice(b"\r\n");
        });
    }

    /// Writes a part of the body. `missing` is how much of a body with a known
    /// length is still to come. More than that is an error, once the client has
    /// what it was promised.
    #[inline]
    async fn write_data(
        &mut self,
        mut data: bytes::Bytes,
        missing: Option<&mut u64>,
    ) -> Result<(), std::io::Error> {
        let is_too_long = missing.is_some_and(|missing| {
            let length = data.len() as u64;
            if let Ok(missing) = usize::try_from(*missing) {
                data.truncate(missing);
            }
            let is_too_long = length > *missing;
            *missing = missing.saturating_sub(length);
            is_too_long
        });
        if data.is_empty() && !is_too_long {
            return Ok(());
        }
        if self.framing == Framing::Chunked {
            let mut chunk_size_buf = [0u8; 18];
            let chunk_size = write_chunk_size(&mut chunk_size_buf, data.len());
            self.write_buf.push_copy(chunk_size);
            self.write_buf.push_bytes(data);
            self.write_buf.push_static(b"\r\n");
        } else {
            self.write_buf.push_bytes(data);
        }
        if is_too_long {
            self.flush().await?;
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "the response body is longer than its Content-Length",
            ));
        }
        while self.write_buf.len() >= WRITE_BUF_BATCH_THRESHOLD {
            let bytes_written = self.write_buf.write(&mut self.io, self.options).await?;
            if bytes_written == 0 {
                return Err(std::io::ErrorKind::WriteZero.into());
            }
        }
        Ok(())
    }

    /// Ends a chunked body with trailers.
    fn write_trailer_section(&mut self, trailers: &HeaderMap) {
        self.write_buf.push_static(b"0\r\n");
        for (name, value) in trailers {
            self.write_buf.push_copy(name.as_str().as_bytes());
            self.write_buf.push_static(b": ");
            self.write_buf.push_copy(value.as_bytes());
            self.write_buf.push_static(b"\r\n");
        }
        self.write_buf.push_static(b"\r\n");
    }

    #[inline]
    async fn flush(&mut self) -> Result<(), std::io::Error> {
        self.write_buf.flush(&mut self.io, self.options).await?;
        within(self.options.write_timeout, self.io.flush()).await
    }
}

/// How the client finds the end of a response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Framing {
    /// The response ends with its header section.
    HeadOnly,
    /// The length of the body is in the `Content-Length`.
    Fixed(u64),
    Chunked,
    /// The body ends with the connection, for a client that does not know the chunked coding.
    UntilClose,
}

/// Decides how `response` ends, and sets the header fields that say so (RFC 9112 section 6).
///
/// Fails if the handler has set different or malformed lengths.
///
/// `starts_upgrade` tells that the stream belongs to another protocol after the header section.
#[inline]
pub(super) fn set_framing(
    response: &mut Response<impl Body>,
    version: Version,
    is_head: bool,
    starts_upgrade: bool,
) -> Result<Framing, FramingError> {
    let known_length = response.body().size_hint().exact();
    let status = response.status();
    let headers = response.headers_mut();
    // Only this library applies transfer codings. A length beside one does not count
    // (RFC 9112 section 6.3).
    if headers.remove(header::TRANSFER_ENCODING).is_some() {
        headers.remove(header::CONTENT_LENGTH);
    }
    if starts_upgrade || is_without_body(status) {
        // A 304 may tell the length of the body that the client already has.
        if status == StatusCode::NOT_MODIFIED {
            normalize_content_length(headers)?;
        } else {
            headers.remove(header::CONTENT_LENGTH);
        }
        return Ok(Framing::HeadOnly);
    }

    let set_length = normalize_content_length(headers)?;
    let framing = match set_length.or(known_length) {
        // The handler can leave the body out, so its length says nothing about the one for GET.
        Some(0) if is_head && set_length.is_none() => {
            headers.remove(header::CONTENT_LENGTH);
            Framing::HeadOnly
        }
        Some(length) => {
            if set_length.is_none() {
                headers.insert(header::CONTENT_LENGTH, length.into());
            }
            Framing::Fixed(length)
        }
        None if version == Version::HTTP_10 => {
            headers.remove(header::CONTENT_LENGTH);
            Framing::UntilClose
        }
        None => {
            headers.remove(header::CONTENT_LENGTH);
            headers.insert(
                header::TRANSFER_ENCODING,
                HeaderValue::from_static("chunked"),
            );
            Framing::Chunked
        }
    };
    Ok(if is_head { Framing::HeadOnly } else { framing })
}

/// Whether a response always ends with its header section, because of its status
/// (RFC 9112 section 6.3).
#[inline]
fn is_without_body(status: StatusCode) -> bool {
    status.is_informational() || matches!(status, StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED)
}

/// Sends a body from its file.
#[expect(
    clippy::future_not_send,
    reason = "a connection stays on the thread that accepted it, so its stream and handler need not be `Send`"
)]
pub(super) async fn send_file<Io: AsyncWrite + Unpin, B>(
    zerocopy: &impl ZerocopySend<Io>,
    body: FileBody<B>,
    io: &mut Io,
    limit: Option<Duration>,
) -> Result<(), std::io::Error> {
    let mut offset = 0;
    while offset < body.length {
        let part = usize::try_from(body.length - offset)
            .map_or(ZEROCOPY_PART, |left| left.min(ZEROCOPY_PART));
        let sent = within(
            limit,
            poll_fn(|cx| zerocopy.poll_send(Pin::new(&mut *io), cx, &body.file, offset, part)),
        )
        .await?;
        if sent == 0 {
            // The next response would count as the rest of this one.
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "the file is shorter than when the response began",
            ));
        }
        offset += sent as u64;
    }
    within(limit, io.flush()).await
}
