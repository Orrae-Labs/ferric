use std::time::Duration;

use futures_util::FutureExt;
use http::{HeaderMap, HeaderValue, Response, StatusCode, Version, header};
use http_body::Body;
use http_body_util::BodyExt;
use tokio::io::{AsyncWrite, AsyncWriteExt};

use crate::h1::{
    Http1Options, WRITE_BUF_BATCH_THRESHOLD, ZerocopyResponse, ZerocopySend, io::within,
    write_chunk_size, writebuf::WriteBuf,
};

/// How much of a file is sent before the write timeout starts again.
const ZEROCOPY_PART: u64 = 1 << 20;

/// Writes one response to a stream, in which the client may still be sending the request.
pub(super) struct ResponseWriter<'a, Io> {
    pub(super) io: Io,
    pub(super) write_buf: &'a mut WriteBuf,
    pub(super) options: &'a Http1Options,
    pub(super) version: Version,
    pub(super) write_trailers: bool,
    pub(super) is_head: bool,
    /// Whether the stream can send a body from a file itself.
    pub(super) has_zerocopy: bool,
}

/// What is left of a response after [`ResponseWriter::write`].
pub(super) struct WrittenResponse {
    /// The header fields, for the next request.
    pub(super) headers: HeaderMap,
    /// The body and its length, if the stream has to send it itself.
    pub(super) zerocopy: Option<(ZerocopyResponse, u64)>,
}

impl<Io: AsyncWrite + Unpin> ResponseWriter<'_, Io> {
    #[inline]
    pub(super) async fn write(
        mut self,
        mut response: Response<
            impl Body<Data = bytes::Bytes, Error = impl std::error::Error> + Unpin,
        >,
    ) -> Result<WrittenResponse, std::io::Error> {
        let has_no_body = is_without_body(response.status());
        if has_no_body {
            let is_not_modified = response.status() == StatusCode::NOT_MODIFIED;
            let headers = response.headers_mut();
            headers.remove(header::TRANSFER_ENCODING);
            // A 304 may tell the length of the body that the client already has.
            if !is_not_modified {
                headers.remove(header::CONTENT_LENGTH);
            }
        } else if let Some(length) = response.body().size_hint().exact()
            && !response.headers().contains_key(header::CONTENT_LENGTH)
        {
            response
                .headers_mut()
                .insert(header::CONTENT_LENGTH, length.into());
        }

        let chunked = !has_no_body
            && response
                .headers()
                .get(header::TRANSFER_ENCODING)
                .map(|v| {
                    v.to_str().ok().is_some_and(|s| {
                        s.split(',')
                            .any(|s| s.trim().eq_ignore_ascii_case("chunked"))
                    })
                })
                .unwrap_or_else(|| {
                    response
                        .headers()
                        .get(header::CONTENT_LENGTH)
                        .and_then(|v| v.to_str().ok())
                        .is_none_or(|s| s.parse::<u64>().is_err())
                });

        if chunked {
            response.headers_mut().insert(
                header::TRANSFER_ENCODING,
                HeaderValue::from_static("chunked"),
            );
            while response
                .headers_mut()
                .remove(header::CONTENT_LENGTH)
                .is_some()
            {}
        }

        let (parts, body, chunked) = if !self.is_head && !has_no_body {
            let (parts, body) = response.into_parts();
            (parts, Some(body), chunked)
        } else {
            let (parts, _) = response.into_parts();
            (parts, None, false)
        };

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

        if self.has_zerocopy
            && body.is_some()
            && !chunked
            && let Some(content_length) = parts
                .headers
                .get(header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<u64>().ok())
            && let Some(file) = parts.extensions.get::<ZerocopyResponse>()
        {
            self.flush().await?;
            return Ok(WrittenResponse {
                zerocopy: Some((file.clone(), content_length)),
                headers: parts.headers,
            });
        }

        if let Some(mut body) = body {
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
                let Some(chunk) = chunk else {
                    break;
                };
                first_chunk = false;
                let chunk = chunk.map_err(|e| std::io::Error::other(e.to_string()))?;
                match chunk.into_data() {
                    Ok(data) => {
                        if data.is_empty() {
                            continue;
                        }
                        if chunked {
                            let mut chunk_size_buf = [0u8; 18];
                            let chunk_size = write_chunk_size(&mut chunk_size_buf, data.len());
                            self.write_buf.push_copy(chunk_size);
                            self.write_buf.push_bytes(data);
                            self.write_buf.push_static(b"\r\n");
                        } else {
                            self.write_buf.push_bytes(data);
                        }
                        while self.write_buf.len() >= WRITE_BUF_BATCH_THRESHOLD {
                            let bytes_written =
                                self.write_buf.write(&mut self.io, self.options).await?;
                            if bytes_written == 0 {
                                return Err(std::io::ErrorKind::WriteZero.into());
                            }
                        }
                    }
                    Err(chunk) => {
                        if let Ok(trailers) = chunk.into_trailers() {
                            if self.write_trailers {
                                self.write_buf.push_static(b"0\r\n");
                                for (name, value) in &trailers {
                                    self.write_buf.push_copy(name.as_str().as_bytes());
                                    self.write_buf.push_static(b": ");
                                    self.write_buf.push_copy(value.as_bytes());
                                    self.write_buf.push_static(b"\r\n");
                                }
                                self.write_buf.push_static(b"\r\n");
                                trailers_written = true;
                            }
                            break;
                        }
                    }
                };
            }
            if chunked && !trailers_written {
                // Terminating chunk
                self.write_buf.push_static(b"0\r\n\r\n");
            }
        }
        self.flush().await?;
        Ok(WrittenResponse {
            headers: parts.headers,
            zerocopy: None,
        })
    }

    #[inline]
    async fn flush(&mut self) -> Result<(), std::io::Error> {
        self.write_buf.flush(&mut self.io, self.options).await?;
        within(self.options.write_timeout, self.io.flush()).await
    }
}

/// Whether a response always ends with its header section, because of its status
/// (RFC 9112 section 6.3).
#[inline]
fn is_without_body(status: StatusCode) -> bool {
    status.is_informational() || matches!(status, StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED)
}

/// Sends the first `length` bytes of `file`.
pub(super) async fn send_file<Io: AsyncWrite + Unpin>(
    zerocopy: &mut impl ZerocopySend<Io>,
    file: &ZerocopyResponse,
    length: u64,
    io: &mut Io,
    limit: Option<Duration>,
) -> Result<(), std::io::Error> {
    let mut left = length;
    while left > 0 {
        let part = left.min(ZEROCOPY_PART);
        within(limit, zerocopy.send(file, io, part)).await?;
        left -= part;
    }
    within(limit, io.flush()).await
}
