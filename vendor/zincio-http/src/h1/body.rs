use std::{
    cell::Cell,
    mem::MaybeUninit,
    pin::{Pin, pin},
    str::FromStr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
};

use bytes::{Buf, BytesMut};
use futures_util::future::{Either, select};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Uri, Version};
use http_body::Body;

use tokio::io::{AsyncRead, AsyncWrite};

use crate::{
    FramingError, Http1Options, Incoming, RequestRejection,
    channel::PollReceiver,
    field::has_list_member,
    h1::{
        Http1,
        head::{
            BodyLength, LineError, RequestError, body_length, check_host, find_end_of_fields,
            is_allowed_trailer, is_origin, is_target,
        },
        io::{fill_buf, write_100_continue},
    },
};

/// The longest request target that [`Uri`] can hold.
const MAX_TARGET_LENGTH: usize = u16::MAX as usize - 1;
/// How long the line before the data of a chunk may be.
const MAX_CHUNK_LINE_LENGTH: usize = 1024;
/// How many digits the size of a chunk may have, with zeros at its start.
const MAX_CHUNK_SIZE_DIGITS: usize = 48;
/// How many bytes of chunk extensions one body may have (RFC 9112 section 7.1.1).
pub(super) const MAX_CHUNK_EXTENSIONS: usize = 1 << 14;

/// Coordinates `100 Continue` between the request-body consumer and the
/// socket reader.
///
/// The handler signals interest by polling the body; the socket reader sends
/// `100 Continue` before blocking for body bytes. Both sides run as separate
/// tasks, so the flag alone is not enough: if the reader is already parked in
/// a socket read when the handler polls, nothing would wake it and a client
/// that strictly waits for `100` before sending the body would deadlock
/// (curl masks this with its 1s expect-timeout fallback; `OkHttp` does not).
/// The `Notify` closes that race: setting interest always wakes the reader,
/// and the reader always re-checks interest after waking.
#[derive(Default)]
pub(super) struct ContinueSignal {
    wanted: AtomicBool,
    notify: tokio::sync::Notify,
}

impl ContinueSignal {
    /// Records the handler's interest in the body and wakes the reader.
    #[inline]
    fn request(&self) {
        self.wanted.store(true, Ordering::Relaxed);
        self.notify.notify_one();
    }

    /// Whether the handler has asked for the body.
    #[inline]
    fn is_wanted(&self) -> bool {
        self.wanted.load(Ordering::Relaxed)
    }
}

/// A request, and what its body needs.
pub(super) struct ReadRequest {
    pub(super) request: Request<Incoming>,
    pub(super) body_tx: BodySender,
    pub(super) body_length: BodyLength,
    /// The signal that asks for the body, if the client waits for that.
    pub(super) send_continue_body: Option<Arc<ContinueSignal>>,
}

/// What the reader of a request body tells its consumer.
pub(super) enum BodyMessage {
    Frame(http_body::Frame<bytes::Bytes>),
    Failed(std::io::Error),
    /// The body is complete. Without this message, it broke off.
    End,
}

pub(super) type BodySender = kanal::AsyncSender<BodyMessage>;

/// How many messages wait for the consumer. A small body needs up to three.
const BODY_CHANNEL_CAPACITY: usize = 3;

/// Reads a request body from the stream and what has been read past the request head.
pub(super) struct BodyReader<'a, Io> {
    pub(super) io: Io,
    pub(super) read_buf: &'a mut BytesMut,
    pub(super) options: &'a Http1Options,
    pub(super) body_tx: BodySender,
    /// The signal that asks for the body, if the client waits for that.
    pub(super) send_continue_body: Option<Arc<ContinueSignal>>,
    pub(super) continue_sent: &'a Cell<bool>,
    /// Held while an interim response is written.
    pub(super) interim: &'a tokio::sync::Mutex<()>,
    /// Whether the body need not be read to its end if the handler has dropped it.
    pub(super) is_optional: &'a Cell<bool>,
    /// How much more may be dropped without waiting for it.
    pub(super) discard_budget: usize,
    /// How many bytes of chunk extensions may still come.
    pub(super) extension_budget: usize,
}

/// Why a body was not read to its end.
pub(super) enum BodyError {
    /// The handler does not want the rest, which has not arrived yet.
    Unwanted,
    Failed(RequestError),
}

impl<E: Into<RequestError>> From<E> for BodyError {
    #[inline]
    fn from(error: E) -> Self {
        Self::Failed(error.into())
    }
}

/// Watches the client while it waits for the response. Returns once it has left.
///
/// Keeps what the client sends meanwhile, which can be its next request.
#[expect(
    clippy::future_not_send,
    reason = "a connection stays on the thread that accepted it, so its stream and handler need not be `Send`"
)]
pub(super) async fn watch_client(
    io: &mut (impl AsyncRead + Unpin),
    read_buf: &mut BytesMut,
    options: &Http1Options,
    has_stopped_sending: bool,
) -> ClientEnd {
    if !has_stopped_sending {
        loop {
            if read_buf.len() >= options.max_header_size {
                std::future::pending::<()>().await;
            }
            match fill_buf(io, read_buf).await {
                Ok(0) => break,
                Ok(_) => {}
                // Without the closure alert of TLS
                Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(error) => return ClientEnd::Reset(error),
            }
        }
    }
    match options.client_end_timeout {
        Some(limit) => zincio::time::sleep(limit).await,
        None => std::future::pending().await,
    }
    ClientEnd::StoppedSending
}

/// How a client left that was waiting for a response.
pub(super) enum ClientEnd {
    /// It sent the end of the stream, and the time after that is over. It may still be there.
    StoppedSending,
    Reset(std::io::Error),
}

#[expect(
    clippy::future_not_send,
    reason = "a connection stays on the thread that accepted it, so its stream and handler need not be `Send`"
)]
impl<Io: AsyncRead + AsyncWrite + Unpin> BodyReader<'_, Io> {
    /// Passes the whole body on to the handler.
    #[inline]
    pub(super) async fn read_body(&mut self, length: BodyLength) -> Result<(), BodyError> {
        match length {
            BodyLength::Fixed(length) => {
                self.read_data(length).await?;
            }
            BodyLength::Chunked => {
                loop {
                    let size = self.read_chunk_size().await?;
                    if size == 0 {
                        break;
                    }
                    self.read_data(size).await?;
                    self.read_chunk_end().await?;
                }
                if let Some(trailers) = self.read_trailers().await? {
                    self.pass_on(http_body::Frame::trailers(trailers)).await;
                }
            }
        }
        Ok(())
    }

    async fn pass_on(&self, frame: http_body::Frame<bytes::Bytes>) {
        // A handler that does not want the body has dropped the receiver.
        let _unwanted = self.body_tx.send(BodyMessage::Frame(frame)).await;
    }

    /// Passes on the next `length` bytes.
    #[inline]
    async fn read_data(&mut self, length: u64) -> Result<(), BodyError> {
        let mut missing = length;
        while missing > 0 {
            if self.read_buf.is_empty() {
                self.fill().await?;
            }
            let available = self.read_buf.len();
            let wanted =
                usize::try_from(missing).map_or(available, |missing| missing.min(available));
            let data = self.read_buf.split_to(wanted).freeze();
            missing = missing.saturating_sub(wanted as u64);
            self.pass_on(http_body::Frame::data(data)).await;
        }
        Ok(())
    }

    /// Reads the line before the data of a chunk.
    #[inline]
    async fn read_chunk_size(&mut self) -> Result<u64, BodyError> {
        loop {
            if let Some(line) = parse_chunk_line(self.read_buf)? {
                self.extension_budget = self
                    .extension_budget
                    .checked_sub(line.extensions)
                    .ok_or(FramingError::InvalidChunk)?;
                self.read_buf.advance(line.length);
                return Ok(line.size);
            }
            self.fill().await?;
        }
    }

    /// Reads the CRLF after the data of a chunk.
    #[inline]
    async fn read_chunk_end(&mut self) -> Result<(), BodyError> {
        const CRLF: &[u8] = b"\r\n";
        while self.read_buf.len() < CRLF.len() {
            self.fill().await?;
        }
        if !self.read_buf.starts_with(CRLF) {
            return Err(FramingError::InvalidChunk.into());
        }
        self.read_buf.advance(CRLF.len());
        Ok(())
    }

    /// Reads the trailer section up to its empty line, which comes whether or not the client
    /// announced trailers (RFC 9112 section 7.1.2).
    #[inline]
    async fn read_trailers(&mut self) -> Result<Option<HeaderMap>, BodyError> {
        let mut searched = 0;
        let section = loop {
            let section = self
                .read_buf
                .get(..self.options.max_header_size)
                .unwrap_or(self.read_buf);
            if let Some(end) = find_end_of_fields(section, searched)
                .map_err(|_line_ending| FramingError::InvalidTrailers)?
            {
                break self.read_buf.split_to(end).freeze();
            }
            searched = section.len();
            if searched == self.options.max_header_size {
                return Err(FramingError::InvalidTrailers.into());
            }
            self.fill().await?;
        };
        if section.len() == 2 {
            return Ok(None);
        }

        let mut fields = vec![httparse::EMPTY_HEADER; self.options.max_header_count];
        let Ok(httparse::Status::Complete((_, fields))) =
            httparse::parse_headers(&section, &mut fields)
        else {
            return Err(FramingError::InvalidTrailers.into());
        };
        let mut trailers = HeaderMap::new();
        for field in fields {
            let name = HeaderName::from_bytes(field.name.as_bytes())
                .map_err(|_name| FramingError::InvalidTrailers)?;
            if is_allowed_trailer(&name) {
                let value = HeaderValue::from_maybe_shared(section.slice_ref(field.value))
                    .map_err(|_value| FramingError::InvalidTrailers)?;
                trailers.append(name, value);
            }
        }
        Ok((!trailers.is_empty()).then_some(trailers))
    }

    /// Reads more into the buffer.
    ///
    /// Sends `100 Continue` before, or while it waits, once the handler asks for the body.
    #[inline]
    async fn fill(&mut self) -> Result<(), BodyError> {
        loop {
            self.send_wanted_continue().await?;
            let is_unwanted = || self.is_optional.get() && self.body_tx.is_disconnected();
            let filled = pin!(async {
                let mut filled = pin!(fill_buf(&mut self.io, self.read_buf));
                std::future::poll_fn(|cx| {
                    let filled = filled.as_mut().poll(cx);
                    if filled.is_pending() && is_unwanted() {
                        return Poll::Ready(Err(BodyError::Unwanted));
                    }
                    filled.map_err(BodyError::from)
                })
                .await
            });
            let filled = match &self.send_continue_body {
                // The client may wait for the handler to ask.
                Some(signal) if !self.continue_sent.get() => {
                    match select(pin!(signal.notify.notified()), filled).await {
                        Either::Left(_) => continue,
                        Either::Right((filled, _)) => filled?,
                    }
                }
                _ => match self.options.body_read_timeout {
                    Some(limit) => zincio::time::timeout(limit, filled)
                        .await
                        .map_err(|_elapsed| RequestError::Rejected(RequestRejection::Timeout))??,
                    None => filled.await?,
                },
            };
            if filled == 0 {
                return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into());
            }
            if is_unwanted() {
                self.discard_budget = self
                    .discard_budget
                    .checked_sub(filled)
                    .ok_or(BodyError::Unwanted)?;
            }
            return Ok(());
        }
    }

    #[inline]
    async fn send_wanted_continue(&mut self) -> Result<(), std::io::Error> {
        if !self.continue_sent.get()
            && self
                .send_continue_body
                .as_ref()
                .is_some_and(|signal| signal.is_wanted())
        {
            let _written_alone = self.interim.lock().await;
            // The final response can have begun by now.
            if !self.continue_sent.replace(true) {
                write_100_continue(&mut self.io, self.options.write_timeout).await?;
            }
        }
        Ok(())
    }
}

/// The line before the data of a chunk.
#[derive(Debug, PartialEq, Eq)]
struct ChunkLine {
    /// The size of the data.
    size: u64,
    /// The length of the line with its CRLF.
    length: usize,
    /// The length of the extensions in the line, with the spaces before them.
    extensions: usize,
}

/// Reads the line at the start of a chunk, once it is complete (RFC 9112 section 7.1).
#[inline]
fn parse_chunk_line(bytes: &[u8]) -> Result<Option<ChunkLine>, FramingError> {
    let start = bytes.get(..MAX_CHUNK_LINE_LENGTH).unwrap_or(bytes);
    let Some(index) = memchr::memchr(b'\n', start) else {
        return if start.len() == MAX_CHUNK_LINE_LENGTH {
            Err(FramingError::InvalidChunk)
        } else {
            Ok(None)
        };
    };
    let line = start
        .get(..index)
        .and_then(|line| line.strip_suffix(b"\r"))
        .ok_or(FramingError::InvalidChunk)?;
    let (mut size, extensions) = line.split_at(memchr::memchr(b';', line).unwrap_or(line.len()));
    if !extensions.is_empty() {
        // A recipient has to accept spaces here (RFC 9112 section 7.1.1).
        while let [rest @ .., b' ' | b'\t'] = size {
            size = rest;
        }
    }
    if extensions
        .iter()
        .any(|byte| byte.is_ascii_control() && *byte != b'\t')
    {
        return Err(FramingError::InvalidChunk);
    }
    Ok(Some(ChunkLine {
        size: parse_chunk_size(size).ok_or(FramingError::InvalidChunk)?,
        length: index + 1,
        extensions: line.len() - size.len(),
    }))
}

fn parse_chunk_size(digits: &[u8]) -> Option<u64> {
    if digits.is_empty() || digits.len() > MAX_CHUNK_SIZE_DIGITS {
        return None;
    }
    let size = digits.iter().try_fold(0_u64, |size, &digit| {
        let digit = char::from(digit).to_digit(16)?;
        size.checked_mul(16)?.checked_add(u64::from(digit))
    })?;
    // No client can send more. Everyone who reads this body must be able to hold the number.
    i64::try_from(size).is_ok().then_some(size)
}

impl<Io> Http1<Io>
where
    Io: AsyncRead + AsyncWrite + Unpin + 'static,
{
    #[inline]
    pub(super) async fn read_request(&mut self) -> Result<Option<ReadRequest>, RequestError> {
        let read = {
            let Some(head) = self.get_head().await? else {
                return Ok(None);
            };
            let headers = &mut *self.parsed_headers;
            #[expect(
                unsafe_code,
                reason = "reuses one array for the headers of all requests, which safe code cannot express"
            )]
            // SAFETY: only the lifetime in the element type changes. `req.headers` borrows the array
            // for as long as `head` lives, and covers only what this call has written. Nobody
            // reads what stays in the array: for its type, that is not initialized.
            let headers = unsafe {
                std::mem::transmute::<
                    &mut [MaybeUninit<httparse::Header<'static>>],
                    &mut [MaybeUninit<httparse::Header<'_>>],
                >(headers)
            };
            let mut req = httparse::Request::new(&mut []);
            let status = req
                .parse_with_uninit_headers(&head, headers)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
            // Everything up to the empty line must be part of this request.
            if status != httparse::Status::Complete(head.len()) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "malformed request head",
                )
                .into());
            }

            // Convert httparse HTTP request to `http` one
            let (body_tx, body_rx) = kanal::bounded_async(BODY_CHANNEL_CAPACITY);

            // Detect 100-continue and create flag before building the body
            let is_100_continue = self.options.send_continue_response
                && req.version != Some(0)
                && req.headers.iter().any(|h| {
                    h.name.eq_ignore_ascii_case("expect")
                        && has_list_member(h.value, "100-continue")
                });
            let send_continue_body = is_100_continue.then(|| Arc::new(ContinueSignal::default()));

            let mut request = Request::new(());
            *request.version_mut() = match req.version {
                Some(0) => Version::HTTP_10,
                _ => Version::HTTP_11,
            };
            if let Some(method) = req.method {
                *request.method_mut() = Method::from_bytes(method.as_bytes())
                    .map_err(|e| std::io::Error::other(e.to_string()))?;
            }
            if let Some(path) = req.path {
                set_target(&mut request, path)?;
            }
            let mut header_map = self.cached_headers.take().unwrap_or_default();
            header_map.clear();
            let additional_capacity = req.headers.len().saturating_sub(header_map.capacity());
            if additional_capacity > 0 {
                header_map.reserve(additional_capacity);
            }
            for header in req.headers {
                if header == &httparse::EMPTY_HEADER {
                    // No more headers...
                    break;
                }
                let name = HeaderName::from_bytes(header.name.as_bytes())
                    .map_err(|e| std::io::Error::other(e.to_string()))?;
                let value_start = header.value.as_ptr() as usize - head.as_ptr() as usize;
                let value_len = header.value.len();
                #[expect(
                    unsafe_code,
                    reason = "`httparse` has checked the bytes, and checking them again for each header costs time"
                )]
                // SAFETY: `httparse` lets only tabs, spaces, visible ASCII and bytes from 0x80 on
                // into a value, and `HeaderValue` allows all of them.
                let value = unsafe {
                    HeaderValue::from_maybe_shared_unchecked(
                        head.slice(value_start..(value_start + value_len)),
                    )
                };
                header_map.append(name, value);
            }
            let body_length = body_length(request.version(), &header_map)
                .map_err(|error| RequestError::Rejected(RequestRejection::Framing(error)))?;
            check_host(request.version(), &header_map)
                .map_err(|error| RequestError::Rejected(RequestRejection::Host(error)))?;
            *request.headers_mut() = header_map;
            let request = request.map(|()| {
                Incoming::H1(Http1Body {
                    messages: PollReceiver::Idle(body_rx),
                    is_finished: matches!(body_length, BodyLength::Fixed(0)),
                    send_continue_body: send_continue_body.clone(),
                })
            });

            ReadRequest {
                request,
                body_tx,
                body_length,
                send_continue_body,
            }
        };
        Ok(Some(read))
    }
}

/// Gives `request`, which has its method, the target from the request line.
fn set_target(request: &mut Request<()>, target: &str) -> Result<(), RequestError> {
    if target.len() > MAX_TARGET_LENGTH {
        return Err(RequestError::Rejected(RequestRejection::TargetTooLong));
    }
    if !is_target(request.method(), target) {
        return Err(LineError::RequestLine.into());
    }
    *request.uri_mut() = Uri::from_str(target).map_err(|e| std::io::Error::other(e.to_string()))?;
    if *request.method() == Method::OPTIONS && is_origin(target) {
        request.extensions_mut().insert(crate::ServerWideOptions);
    }
    Ok(())
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct Http1Body {
    messages: PollReceiver<BodyMessage>,
    is_finished: bool,
    send_continue_body: Option<Arc<ContinueSignal>>,
}

impl Body for Http1Body {
    type Data = bytes::Bytes;
    type Error = std::io::Error;

    #[inline]
    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if this.is_finished {
            return Poll::Ready(None);
        }
        let Poll::Ready(message) = this.messages.poll_recv(cx) else {
            if let Some(signal) = &this.send_continue_body {
                signal.request();
            }
            return Poll::Pending;
        };
        let last = match message {
            Some(BodyMessage::Frame(frame)) => return Poll::Ready(Some(Ok(frame))),
            Some(BodyMessage::Failed(error)) => Some(Err(error)),
            Some(BodyMessage::End) => None,
            // The connection ended before the body did.
            None => Some(Err(std::io::ErrorKind::UnexpectedEof.into())),
        };
        this.is_finished = true;
        Poll::Ready(last)
    }

    #[inline]
    fn is_end_stream(&self) -> bool {
        self.is_finished
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Requirement: RFC 9112 section 7.1. A size is only hexadecimal digits, on a line that ends
    // with CRLF. After it, there can be extensions, which mean nothing here (section 7.1.1).
    #[test]
    fn a_chunk_line_is_a_hexadecimal_size() {
        for (line, size, extensions) in [
            (&b"0\r\n"[..], 0, 0),
            (b"1a\r\n", 26, 0),
            (b"00000000000000000000fF\r\n", 255, 0),
            (b"7fffffffffffffff\r\n", i64::MAX as u64, 0),
            (b"3;a\r\n", 3, 2),
            (b"3;a=1;b\r\n", 3, 6),
            (b"3 \t; a = \"1;\xe9\"\r\n", 3, 13),
        ] {
            let expected = ChunkLine {
                size,
                length: line.len(),
                extensions,
            };
            let with_data = [line, b"abc\r\n"].concat();
            assert_eq!(parse_chunk_line(&with_data), Ok(Some(expected)), "{line:?}");
        }
        for line in [&b""[..], b"1", b"1\r", b"1;a"] {
            assert_eq!(parse_chunk_line(line), Ok(None), "{line:?}");
        }
        for line in [
            &b"\r\n"[..],
            b"+3\r\n",
            b"-3\r\n",
            b"0x3\r\n",
            b" 3\r\n",
            b"3 \r\n",
            b"3_0\r\n",
            b"3\n",
            b"8000000000000000\r\n",
            b"10000000000000003\r\n",
            b";a\r\n",
            b" 3;a\r\n",
            b"3 0;a\r\n",
            b"3;a\n",
            b"3;a\rb\r\n",
            b"3;a\0\r\n",
            b"3;\x7f\r\n",
            b"0000000000000000000000000000000000000000000000001\r\n",
            &[b'0'; MAX_CHUNK_LINE_LENGTH],
        ] {
            assert_eq!(
                parse_chunk_line(line),
                Err(FramingError::InvalidChunk),
                "{line:?}"
            );
        }
    }
}
