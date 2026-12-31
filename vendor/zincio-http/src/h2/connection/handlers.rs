use std::time::Instant;

use super::{
    Arc, AtomicBool, Body, Bytes, CancellationToken, Candidate, ClosedStream, ConnBody, Connection,
    ConnectionOptions, DEFAULT_CONNECTION_WINDOW_SIZE, DEFAULT_MAX_FRAME_SIZE, EarlyHints,
    FIELD_BLOCK_ROOM, FieldBlock, Future, GracefulShutdown, H2Body, HpackError, HpackHeader,
    IGNORED_PER_REQUEST, Incoming, MAX_FRAME_SIZE_LIMIT, OUTPUT_LIMIT, OpenFieldBlock, Outgoing,
    ParsedRequest, Pin, Poll, Priority, Reason, Request, RequestLink, Response, SHUTDOWN_PING,
    SHUTDOWN_PING_TIMEOUT, STALL_CHECKS, SendQueue, StatusCode, StreamDriver, StreamEntry,
    StreamMsg, ToConnection, body_channel, e2io, octets, sanitize_response,
};
use crate::content::complete_content_length;
use crate::h2::stream::{
    Exchange, StreamKind, TunnelOffer, is_connection_specific, recv::BodyReader,
};
use smallvec::SmallVec;

/// Why a connection ends with `COMPRESSION_ERROR` although the block may be
/// valid: it is not kept, so it cannot be decoded (RFC 9113 Section 4.3).
const FIELD_BLOCK_TOO_LARGE: &[u8] = b"field block too large";

/// The highest stream id there can be (RFC 9113 Section 5.1.1).
const MAX_STREAM_ID: u32 = (1 << 31) - 1;

/// The largest table for the fields we send, whatever the peer allows: it takes
/// memory of this endpoint (RFC 7541 Section 4.2). Also the size that the peer
/// expects before its SETTINGS.
pub(super) const ENCODER_TABLE_SIZE: usize = 4096;

impl ConnectionOptions {
    /// The most octets of an encoded field block that are kept. A literal is
    /// never longer than what it counts in the header list, so any list within
    /// its limit fits. The room above that lets a larger list be decoded and
    /// refused on its own stream.
    const fn max_field_block_len(&self) -> usize {
        (self.max_header_list_size as usize).saturating_add(FIELD_BLOCK_ROOM)
    }
}

impl<Io> Connection<Io>
where
    Io: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    /// A HEADERS frame: the start of a field block, and all of it when
    /// `END_HEADERS` is set.
    #[inline]
    pub(super) fn handle_headers_frame(
        &mut self,
        stream_id: u32,
        end_stream: bool,
        end_headers: bool,
        block: Bytes,
    ) -> Option<FieldBlock> {
        if block.len() > self.opts.max_field_block_len() {
            self.goaway(Reason::CompressionError, FIELD_BLOCK_TOO_LARGE);
            return None;
        }
        if end_headers {
            return Some(FieldBlock {
                stream_id,
                end_stream,
                bytes: block,
            });
        }
        self.open_block = Some(OpenFieldBlock {
            stream_id,
            end_stream,
            bytes: block.into(),
            frames: 1,
            timeout: self.header_read_timeout.map(zincio::time::sleep),
        });
        None
    }

    /// A CONTINUATION fragment of the open field block. One that has too many
    /// frames or octets is given up, and the connection with it, since the
    /// decoder can't do without it (RFC 9113 Section 4.3).
    #[inline]
    pub(super) fn handle_continuation(
        &mut self,
        stream_id: u32,
        end_headers: bool,
        block: &[u8],
    ) -> Option<FieldBlock> {
        let Some(mut open) = self
            .open_block
            .take()
            .filter(|open| open.stream_id == stream_id)
        else {
            // The codec already rejects stray CONTINUATION frames;
            // this guard keeps the module safe on its own.
            self.goaway(Reason::ProtocolError, b"continuation on unknown stream");
            return None;
        };
        open.frames += 1;
        if open.bytes.len().saturating_add(block.len()) > self.opts.max_field_block_len() {
            self.goaway(Reason::CompressionError, FIELD_BLOCK_TOO_LARGE);
            return None;
        }
        open.bytes.extend_from_slice(block);
        if end_headers {
            return Some(FieldBlock {
                stream_id,
                end_stream: open.end_stream,
                bytes: open.bytes.into(),
            });
        }
        if open.frames > self.max_continuation_frames {
            self.goaway(
                Reason::CompressionError,
                b"too many frames in a field block",
            );
            return None;
        }
        self.open_block = Some(open);
        None
    }

    /// Decodes a complete field block and hands it to its stream: a request,
    /// or trailers. The decoder comes first, whatever becomes of the stream,
    /// because later blocks refer to the table it leaves (RFC 9113
    /// Section 4.3).
    #[inline]
    pub(super) fn finalize_field_block<F, Fut, ResB, ResBE, ResE>(
        &mut self,
        block: FieldBlock,
        request_fn: &Arc<F>,
    ) where
        F: Fn(Request<Incoming>) -> Fut + 'static,
        Fut: Future<Output = Result<Response<ResB>, ResE>> + 'static,
        ResB: Body<Data = Bytes, Error = ResBE> + Unpin + 'static,
        ResBE: std::error::Error + 'static,
        ResE: std::error::Error + 'static,
    {
        let FieldBlock {
            stream_id,
            end_stream,
            bytes,
        } = block;
        let fields = match self.request_decoder.decode(&bytes, &mut 0) {
            Ok(fields) => Some(fields),
            // The table is in order, so only the stream fails (RFC 9113
            // Section 10.5.1).
            Err(HpackError::HeaderListTooLarge) => None,
            Err(_) => {
                self.goaway(Reason::CompressionError, b"hpack decode error");
                return;
            }
        };
        if let Some(entry) = self.streams.get(&stream_id) {
            if entry.remote_ended {
                self.stream_error(stream_id, Reason::StreamClosed);
            } else {
                self.handle_trailers(stream_id, end_stream, fields);
            }
            return;
        }
        if stream_id.is_multiple_of(2) {
            self.goaway(Reason::ProtocolError, b"headers on invalid stream");
            return;
        }
        if stream_id <= self.highest_stream_id {
            match self.closed_streams.get_mut(&stream_id) {
                // Trailers have to end the stream (RFC 9113 Section 8.1).
                Some(closed @ ClosedStream::PeerMaySend) => *closed = ClosedStream::Finished,
                // Stream ids must increase (RFC 9113 Section 5.1.1).
                Some(ClosedStream::Finished) | None => {
                    self.goaway(Reason::ProtocolError, b"non-increasing stream id");
                }
            }
            return;
        }
        self.highest_stream_id = stream_id;
        // The client can't open those below it any more (RFC 9113 Section 5.1.1).
        self.client_priorities
            .early
            .retain(|id, _| *id >= stream_id);
        let closed = if end_stream {
            ClosedStream::Finished
        } else {
            ClosedStream::PeerMaySend
        };
        if matches!(self.graceful_shutdown, GracefulShutdown::Draining { .. }) {
            // Above the last stream of our GOAWAY, which tells the peer that
            // this one was not processed (RFC 9113 Section 6.8).
            self.mark_closed(stream_id, closed);
            return;
        }
        if self.streams.len() as u64 >= u64::from(self.opts.max_concurrent_streams) {
            self.report_stream_error(
                stream_id,
                format!(
                    "RefusedStream ({:#x}): max concurrent streams exceeded",
                    Reason::RefusedStream.code()
                ),
            );
            if !self.count_local_reset() {
                return;
            }
            self.writer
                .write_reset(&mut self.out, stream_id, Reason::RefusedStream.code());
            self.mark_closed(stream_id, closed);
            return;
        }
        let Some(fields) = fields else {
            self.refuse_large_headers(stream_id, closed);
            return;
        };
        match crate::h2::stream::parse_request(&fields, self.opts.enable_connect_protocol) {
            // A request that ends without the body it declares is malformed
            // (RFC 9113 Section 8.1.1).
            Ok(parsed) if !end_stream || parsed.content_length.unwrap_or(0) == 0 => {
                self.open_request_stream(stream_id, end_stream, parsed, request_fn);
            }
            Ok(_) | Err(_) => self.stream_error(stream_id, Reason::ProtocolError),
        }
    }

    /// Answers a request whose header list is over the limit with 431 (RFC 9113
    /// Section 10.5.1), and tells the peer not to send its body (Section 8.1).
    fn refuse_large_headers(&mut self, stream_id: u32, closed: ClosedStream) {
        self.report_stream_error(stream_id, "the header list is too large".to_owned());
        if !self.count_local_reset() {
            return;
        }
        let status = StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE;
        self.encode_field_block(stream_id, true, status, &http::HeaderMap::new());
        if closed == ClosedStream::PeerMaySend {
            self.writer
                .write_reset(&mut self.out, stream_id, Reason::NoError.code());
        }
        self.mark_closed(stream_id, closed);
    }

    /// The trailer section of a request body. `fields` is `None` when the list
    /// was too large. A tunnel has none (RFC 9113 Section 8.5).
    #[inline]
    fn handle_trailers(
        &mut self,
        stream_id: u32,
        end_stream: bool,
        fields: Option<Vec<HpackHeader>>,
    ) {
        let is_tunnel = self
            .streams
            .get(&stream_id)
            .is_some_and(|entry| entry.kind == StreamKind::Tunnel);
        if is_tunnel {
            self.stream_error(stream_id, Reason::ProtocolError);
            return;
        }
        let trailers = fields.and_then(|fields| crate::h2::stream::parse_trailers(&fields).ok());
        // Trailers must end the stream (RFC 9113 Section 8.1).
        let Some(trailers) = trailers.filter(|_| end_stream) else {
            self.stream_error(stream_id, Reason::ProtocolError);
            return;
        };
        self.end_request_body(stream_id, Some(trailers));
    }

    /// Opens a stream for a parsed request (RFC 9113 Section 8.1.1), and starts
    /// the [`StreamDriver`] that runs the request handler.
    #[inline]
    fn open_request_stream<F, Fut, ResB, ResBE, ResE>(
        &mut self,
        stream_id: u32,
        end_stream: bool,
        parsed: ParsedRequest,
        request_fn: &Arc<F>,
    ) where
        F: Fn(Request<Incoming>) -> Fut + 'static,
        Fut: Future<Output = Result<Response<ResB>, ResE>> + 'static,
        ResB: Body<Data = Bytes, Error = ResBE> + Unpin + 'static,
        ResBE: std::error::Error + 'static,
        ResE: std::error::Error + 'static,
    {
        // Bounded small: it preallocates memory for every stream, and every
        // send wakes the drive loop, which drains it. How much data the
        // messages may carry is up to the `SendQueue`.
        let (msg_tx, msg_rx) = kanal::bounded_async(8);
        self.ignored_frames.give(IGNORED_PER_REQUEST);
        let cancelled = CancellationToken::new();
        let queue = Arc::new(SendQueue::new(self.queued.clone()));
        let mut entry = StreamEntry::new(msg_rx, Arc::clone(&queue));
        entry.task = Some(cancelled.clone().drop_guard());
        entry.send_window = i64::from(self.peer.initial_window_size);
        entry.content_length = parsed.content_length;
        entry.remote_ended = end_stream;
        let priority = Priority::of_request(&parsed.headers, &mut self.client_priorities.are_used);
        entry.priority = self
            .client_priorities
            .early
            .remove(&stream_id)
            .unwrap_or(priority);
        entry.last_turn = self.schedule.turns.now();
        if parsed.is_connect {
            entry.kind = StreamKind::Connect;
        }
        // Until our SETTINGS are acknowledged, the peer goes by the default
        // (RFC 9113 Section 6.9.2).
        entry.recv_window = i64::from(if self.settings_acked {
            self.opts.initial_stream_window_size
        } else {
            DEFAULT_CONNECTION_WINDOW_SIZE
        });
        // The request body channel only exists while body frames may
        // still arrive. A request that ended with HEADERS (typical GET)
        // gets `Incoming::Empty`.
        let body_rx = (!end_stream).then(|| {
            let (body_tx, body_rx) = body_channel(
                stream_id,
                self.opts.initial_stream_window_size,
                Arc::clone(&self.credits),
            );
            entry.body = Some(body_tx);
            body_rx
        });
        self.streams.insert(stream_id, entry);

        let is_connect = parsed.is_connect;
        let (request, exchange) =
            prepare_request(parsed, body_rx, self.opts.send_continue_response);

        let date_cache = self.date_cache.clone();
        let send_date_header = self.opts.send_date_header;
        let request_fn = request_fn.clone();
        let response_fut = Box::pin(async move {
            let mut response = request_fn(request).await.map_err(e2io)?;
            sanitize_response(&mut response, send_date_header, &date_cache);
            complete_content_length(&mut response, is_connect);
            Ok::<Response<ConnBody>, std::io::Error>(response.map(ConnBody::new))
        });

        let driver = StreamDriver::new(
            response_fut,
            ToConnection {
                messages: msg_tx,
                wake: self.wake_tx.clone(),
                queue,
            },
            exchange,
        );
        zincio::spawn_detached(async move {
            // The cancellation goes first (unlike in `run_until_cancelled`), so
            // that the handler ends without an answer that nobody would get.
            let mut cancelled = std::pin::pin!(cancelled.cancelled_owned());
            let mut driver = std::pin::pin!(driver);
            std::future::poll_fn(|cx| {
                if cancelled.as_mut().poll(cx).is_ready() {
                    return std::task::Poll::Ready(());
                }
                driver.as_mut().poll(cx)
            })
            .await;
        });
    }

    /// Remembers how a stream ended, for the frames that may still come on it
    /// (RFC 9113 Section 5.1). Bounded to 4096 via LRU eviction to
    /// avoid bulk-clear tail spike at the boundary.
    #[inline]
    pub(super) fn mark_closed(&mut self, stream_id: u32, closed: ClosedStream) {
        if self.closed_streams.insert(stream_id, closed).is_none() {
            self.closed_order.push_back(stream_id);
            if self.closed_order.len() > 4096
                && let Some(old) = self.closed_order.pop_front()
            {
                self.closed_streams.remove(&old);
            }
        }
    }

    /// Ends a stream from this side and forgets it.
    #[inline]
    pub(super) fn close_stream(&mut self, stream_id: u32) {
        let closed = match self.streams.remove(&stream_id) {
            Some(entry) if entry.remote_ended => ClosedStream::Finished,
            Some(_) | None => ClosedStream::PeerMaySend,
        };
        self.mark_closed(stream_id, closed);
    }

    /// Forgets a stream whose response is complete. If the request is not, the
    /// peer is told to stop sending it (RFC 9113 Section 8.1). For a tunnel that
    /// is no success: what the peer still sends is lost.
    #[inline]
    fn retire_stream(&mut self, stream_id: u32) {
        if let Some(entry) = self.streams.get(&stream_id)
            && !entry.remote_ended
        {
            let reason = match entry.kind {
                StreamKind::Request | StreamKind::Connect => Reason::NoError,
                StreamKind::Tunnel => Reason::Cancel,
            };
            self.writer
                .write_reset(&mut self.out, stream_id, reason.code());
        }
        self.close_stream(stream_id);
    }

    /// Whether the peer never opened this stream (RFC 9113 Section 5.1.1).
    #[inline]
    const fn is_idle(&self, stream_id: u32) -> bool {
        stream_id.is_multiple_of(2) || stream_id > self.highest_stream_id
    }

    /// A DATA frame: checks it against the windows and hands it to the reader
    /// of the request body, without waiting for it. All of the payload counts
    /// for flow control, and so do frames that are not used (RFC 9113
    /// Sections 6.1 and 6.9.1).
    #[inline]
    pub(super) fn handle_data_frame(
        &mut self,
        stream_id: u32,
        end_stream: bool,
        data: Bytes,
        padding: u32,
    ) {
        if data.is_empty() && !end_stream && !self.empty_data.take(Instant::now()) {
            self.goaway(Reason::EnhanceYourCalm, b"too many empty DATA frames");
            return;
        }
        let length = octets(data.len()).saturating_add(padding);
        if !self.credits.receive(length) {
            self.goaway(Reason::FlowControlError, b"connection window exceeded");
            return;
        }
        // The peer may use our larger window before we see that it has it.
        let early = if self.settings_acked {
            0
        } else {
            i64::from(
                self.opts
                    .initial_stream_window_size
                    .saturating_sub(DEFAULT_CONNECTION_WINDOW_SIZE),
            )
        };
        let Some(entry) = self.streams.get_mut(&stream_id) else {
            self.credits.discard(length);
            self.handle_data_without_stream(stream_id, end_stream);
            return;
        };
        let received = entry.data_sum.saturating_add(data.len() as u64);
        let error = if entry.remote_ended {
            Some(Reason::StreamClosed)
        } else if i64::from(length) > entry.recv_window + early {
            Some(Reason::FlowControlError)
        } else if entry.content_length.is_some_and(|length| received > length) {
            // Malformed at once (RFC 9113 Section 8.1.1), before the
            // handler, which may stop reading at the declared length.
            Some(Reason::ProtocolError)
        } else {
            None
        };
        if let Some(reason) = error {
            self.credits.discard(length);
            self.stream_error(stream_id, reason);
            return;
        }
        entry.recv_window -= i64::from(length);
        entry.data_sum = received;
        if let Some(body) = &entry.body {
            body.push(data, padding);
        }
        if end_stream {
            self.end_request_body(stream_id, None);
        }
    }

    /// DATA on a stream that this connection doesn't have (RFC 9113
    /// Section 5.1).
    fn handle_data_without_stream(&mut self, stream_id: u32, end_stream: bool) {
        let idle = self.is_idle(stream_id);
        match self.closed_streams.get_mut(&stream_id) {
            Some(closed @ ClosedStream::PeerMaySend) => {
                if end_stream {
                    *closed = ClosedStream::Finished;
                }
            }
            None if idle => {
                self.goaway(Reason::ProtocolError, b"data on idle stream");
            }
            Some(ClosedStream::Finished) | None => {
                self.report_stream_error(
                    stream_id,
                    format!(
                        "StreamClosed ({:#x}): DATA on closed stream",
                        Reason::StreamClosed.code()
                    ),
                );
                if self.count_local_reset() {
                    self.writer
                        .write_reset(&mut self.out, stream_id, Reason::StreamClosed.code());
                }
            }
        }
    }

    /// Announces the credit that readers of request bodies gave back
    /// (RFC 9113 Section 6.9).
    #[inline]
    fn announce_credit(&mut self) {
        let Self {
            credits,
            streams,
            writer,
            out,
            ..
        } = self;
        credits.announce(|stream_id, octets| {
            if stream_id != 0 {
                match streams.get_mut(&stream_id) {
                    Some(entry) if !entry.remote_ended => entry.recv_window += i64::from(octets),
                    // Nothing more comes on it.
                    Some(_) | None => return,
                }
            }
            writer.write_window_update(out, stream_id, octets);
        });
    }

    /// The peer applied our SETTINGS, the only ones we send: its windows for
    /// open streams change by the difference to the default (RFC 9113
    /// Section 6.9.2).
    pub(super) fn handle_settings_ack(&mut self) {
        if self.settings_acked {
            return;
        }
        self.settings_acked = true;
        let change = i64::from(self.opts.initial_stream_window_size)
            - i64::from(DEFAULT_CONNECTION_WINDOW_SIZE);
        for entry in self.streams.values_mut() {
            entry.recv_window += change;
        }
    }

    /// The request body ended: close the request side and enforce the
    /// declared `content-length` (RFC 9113 Section 8.1.1).
    #[inline]
    fn end_request_body(&mut self, stream_id: u32, trailers: Option<http::HeaderMap>) {
        let Some(entry) = self.streams.get_mut(&stream_id) else {
            return;
        };
        entry.remote_ended = true;
        if entry.content_length.is_some_and(|cl| entry.data_sum != cl) {
            self.stream_error(stream_id, Reason::ProtocolError);
        } else if let Some(body) = &entry.body {
            body.end(trailers);
        }
    }

    /// A `RST_STREAM` frame from the peer.
    #[inline]
    pub(in crate::h2) fn handle_reset_frame(&mut self, stream_id: u32, error_code: u32) {
        // RFC 9113 Section 5.1: RST_STREAM on a stream that never
        // existed is a connection error.
        let Some(entry) = self.streams.remove(&stream_id) else {
            if self.is_idle(stream_id) {
                self.goaway(Reason::ProtocolError, b"rst on idle stream");
                return;
            }
            if let Some(closed) = self.closed_streams.get_mut(&stream_id) {
                *closed = ClosedStream::Finished;
            }
            // It can cross our own end of the stream, but not again and again.
            self.count_ignored_frame();
            return;
        };
        let reason_name = Reason::from_code(error_code)
            .map_or_else(|| "Unknown".to_string(), |reason| format!("{reason:?}"));
        self.report_stream_error(
            stream_id,
            format!("reset by peer with code {error_code:#x} ({reason_name})"),
        );
        if !entry.response_started && !self.count_unanswered_reset() {
            return;
        }
        self.mark_closed(stream_id, ClosedStream::Finished);
    }

    #[inline]
    pub(in crate::h2) fn apply_peer_settings(&mut self, settings: &[crate::h2::codec::Setting]) {
        for setting in settings {
            match setting.id {
                0x01 => {
                    self.peer.header_table_size = setting.value;
                    self.encoder
                        .queue_size_update((setting.value as usize).min(ENCODER_TABLE_SIZE));
                }
                0x02 => self.peer.enable_push = setting.value,
                0x04 => {
                    // Each setting applies to all open streams at the
                    // moment it is processed (RFC 9113 Section 6.9.2);
                    // a window beyond 2^31-1 is a connection error.
                    let delta = i64::from(setting.value) - i64::from(self.peer.initial_window_size);
                    self.peer.initial_window_size = setting.value;
                    let mut overflow = false;
                    for entry in self.streams.values_mut() {
                        entry.send_window += delta;
                        overflow |= entry.send_window > i64::from(i32::MAX);
                    }
                    if overflow {
                        self.goaway(Reason::FlowControlError, b"initial window overflow");
                    }
                }
                0x05 => {
                    // SETTINGS_MAX_FRAME_SIZE: bounds-checked, since the
                    // value MUST be in [2^14, 2^24-1] (RFC 9113 Section
                    // 6.5.2). Anything else is a connection error.
                    let max_frame_size = setting.value as usize;
                    if !(DEFAULT_MAX_FRAME_SIZE..=MAX_FRAME_SIZE_LIMIT).contains(&max_frame_size) {
                        self.goaway(Reason::ProtocolError, b"invalid SETTINGS_MAX_FRAME_SIZE");
                        return;
                    }
                    self.peer.max_frame_size = max_frame_size;
                    self.writer.max_frame_size = max_frame_size;
                }
                0x06 => self.peer.max_header_list_size = setting.value,
                _ => {}
            }
        }
    }

    /// Queues a GOAWAY frame; the connection closes after it flushes.
    ///
    /// Records a clear connection-level [`std::io::Error`] (the first one
    /// wins) so [`Connection::handle`](super::Connection::handle) returns
    /// `Err` instead of silently closing.
    #[inline]
    pub(in crate::h2) fn goaway(&mut self, reason: Reason, debug: &[u8]) {
        if self.first_error.is_none() {
            let detail = String::from_utf8_lossy(debug);
            self.first_error = Some(std::io::Error::other(format!(
                "HTTP/2 connection error: {reason:?} ({:#x}): {detail}",
                reason.code()
            )));
        }
        self.closing = true;
        // The id must not grow after a graceful GOAWAY (RFC 9113 Section 6.8).
        let last_stream = match self.graceful_shutdown {
            GracefulShutdown::Draining { last_stream } => last_stream,
            GracefulShutdown::NotStarted | GracefulShutdown::Announced { .. } => {
                self.highest_stream_id
            }
        };
        self.writer
            .write_goaway(&mut self.out, last_stream, reason.code(), debug);
    }

    /// Whether no more streams open on this connection, because of the GOAWAY
    /// of either end.
    #[inline]
    pub(super) const fn opens_no_streams(&self) -> bool {
        self.peer_goaway || matches!(self.graceful_shutdown, GracefulShutdown::Draining { .. })
    }

    /// Begins a graceful shutdown: tells the client to open no more streams, and
    /// sends a PING, whose answer comes after the streams that crossed it (RFC
    /// 9113 Section 6.8).
    #[inline]
    pub(in crate::h2) fn begin_graceful_shutdown(&mut self) {
        self.shutdown = None;
        if self.closing || !matches!(self.graceful_shutdown, GracefulShutdown::NotStarted) {
            return;
        }
        self.graceful_shutdown = GracefulShutdown::Announced {
            ping_timeout: zincio::time::sleep(SHUTDOWN_PING_TIMEOUT),
        };
        self.write_shutdown_goaway(MAX_STREAM_ID);
        self.writer.write_ping(&mut self.out, &SHUTDOWN_PING);
    }

    /// Ends the time in which an announced shutdown serves new streams, and
    /// tells the client the last one that is served.
    pub(super) fn drain_after_shutdown(&mut self) {
        if !matches!(self.graceful_shutdown, GracefulShutdown::Announced { .. }) {
            return;
        }
        let last_stream = self.highest_stream_id;
        self.graceful_shutdown = GracefulShutdown::Draining { last_stream };
        self.write_shutdown_goaway(last_stream);
    }

    fn write_shutdown_goaway(&mut self, last_stream: u32) {
        self.writer.write_goaway(
            &mut self.out,
            last_stream,
            Reason::NoError.code(),
            b"graceful shutdown",
        );
    }

    /// Counts a frame that costs the peer as little as it does (RFC 9113
    /// Section 10.5).
    #[inline]
    pub(super) fn count_ignored_frame(&mut self) {
        if !self.ignored_frames.take(Instant::now()) {
            self.goaway(
                Reason::EnhanceYourCalm,
                b"too many frames without an effect",
            );
        }
    }

    /// Counts a stream that ended before its response started, whose handler
    /// ran for nothing (CVE-2023-44487). Resets after that are ordinary
    /// cancellations. Returns `false` when there were too many, which ends the
    /// connection (RFC 9113 Section 10.5).
    fn count_unanswered_reset(&mut self) -> bool {
        let within = self
            .unanswered_resets
            .as_mut()
            .is_none_or(|budget| budget.take(Instant::now()));
        if !within {
            self.goaway(Reason::EnhanceYourCalm, b"too many resets before response");
        }
        within
    }

    /// Counts a `RST_STREAM` that we send because of what the peer did. Returns
    /// `false` when there were too many, which ends the connection.
    fn count_local_reset(&mut self) -> bool {
        let within = self
            .local_resets
            .as_mut()
            .is_none_or(|budget| budget.take(Instant::now()));
        if !within {
            self.goaway(
                Reason::EnhanceYourCalm,
                b"too many resets for peer protocol errors",
            );
        }
        within
    }

    /// Queues a `RST_STREAM` for a stream error and forgets the stream.
    /// Dropping the entry ends its task.
    #[inline]
    pub(in crate::h2) fn stream_error(&mut self, stream_id: u32, reason: Reason) {
        self.report_stream_error(stream_id, format!("{reason:?} ({:#x})", reason.code()));
        // InternalError is our own failure, not one of the peer.
        if reason != Reason::InternalError && !self.count_local_reset() {
            return;
        }
        // The peer can also make us reset a stream whose handler runs.
        let unanswered = self
            .streams
            .get(&stream_id)
            .is_some_and(|entry| !entry.response_started);
        if unanswered && !self.count_unanswered_reset() {
            return;
        }
        self.writer
            .write_reset(&mut self.out, stream_id, reason.code());
        self.close_stream(stream_id);
    }

    /// Resets the streams whose data has waited for the peer's flow-control
    /// window all the time since [`STALL_CHECKS`] checks. A tunnel may pause for
    /// as long as its ends like.
    pub(in crate::h2) fn reset_stalled_streams(&mut self) {
        let mut stalled = Vec::new();
        let turn = self.schedule.turns.now();
        let connection_goes_on = self.schedule.turn_of_stall_check.replace(turn) != Some(turn);
        for (id, entry) in &mut self.streams {
            match entry.kind {
                // It waits for its turn, not for the peer, which opens the window of the
                // connection again and again.
                _ if entry.can_send(self.conn_window)
                    || connection_goes_on && entry.send_window > 0 =>
                {
                    entry.stalled_checks = 0;
                }
                StreamKind::Request | StreamKind::Connect if !entry.pending.is_empty() => {
                    entry.stalled_checks += 1;
                    if entry.stalled_checks > STALL_CHECKS {
                        stalled.push(*id);
                    }
                }
                StreamKind::Request | StreamKind::Connect | StreamKind::Tunnel => {}
            }
        }
        for id in stalled {
            self.stream_error(id, Reason::Cancel);
            if self.closing {
                return;
            }
        }
    }

    /// A `WINDOW_UPDATE` frame: grow the sender window, checking for the
    /// 2^31-1 overflow (RFC 9113 Sections 6.9 and 6.9.1).
    #[inline]
    pub(in crate::h2) fn handle_window_update(&mut self, stream_id: u32, increment: u32) {
        if increment == 0 {
            return;
        }
        let inc = i64::from(increment);
        if stream_id == 0 {
            if self.conn_window > i64::from(i32::MAX) - inc {
                self.goaway(Reason::FlowControlError, b"connection window overflow");
                return;
            }
            self.conn_window += inc;
        } else {
            let Some(entry) = self.streams.get_mut(&stream_id) else {
                // WINDOW_UPDATE on an idle stream is a connection
                // error (RFC 9113 Section 5.1); closed streams may
                // legitimately receive it.
                if self.is_idle(stream_id) {
                    self.goaway(Reason::ProtocolError, b"window update on idle stream");
                }
                return;
            };
            if entry.send_window > i64::from(i32::MAX) - inc {
                self.stream_error(stream_id, Reason::FlowControlError);
                return;
            }
            entry.send_window += inc;
        }
    }

    /// Sends one frame of what is queued for a stream, as far as the windows
    /// and the frame size of the peer allow. Returns whether there may be more
    /// to send.
    fn send_queued_frame(&mut self, stream_id: u32) -> bool {
        let Some(entry) = self.streams.get_mut(&stream_id) else {
            return false;
        };
        if entry.local_ended {
            return false;
        }
        let (data, end_stream) = match entry.pending.front_mut() {
            Some(Outgoing::Data { data, end_stream }) => (data, end_stream),
            Some(Outgoing::Trailers(trailers)) => {
                let trailers = std::mem::take(trailers);
                entry.pending.pop_front();
                self.write_trailers(stream_id, &trailers);
                self.end_response(stream_id);
                return false;
            }
            None => return false,
        };
        // An empty frame is not flow controlled (RFC 9113 Section 6.9.1).
        let window = if data.is_empty() {
            0
        } else {
            let window = usize::try_from(self.conn_window.min(entry.send_window));
            let Ok(window @ 1..) = window else {
                return false;
            };
            window.min(self.peer.max_frame_size)
        };
        let chunk = data.split_to(window.min(data.len()));
        let sent_all = data.is_empty();
        let end = *end_stream && sent_all;
        self.writer
            .write_data(&mut self.out, stream_id, end, &chunk);
        let length = i64::from(octets(chunk.len()));
        self.conn_window -= length;
        entry.send_window -= length;
        entry.last_turn = self.schedule.turns.now();
        if length > 0 {
            entry.stalled_checks = 0;
            entry.queue.remove(chunk.len());
            // Clients open the windows again, at the latest for each KiB.
            self.ignored_frames
                .give(2 + u64::from(octets(chunk.len())) / 1024);
        }
        if sent_all {
            entry.pending.pop_front();
        }
        if end {
            self.end_response(stream_id);
        }
        !end
    }

    /// The last frame of a response was sent.
    fn end_response(&mut self, stream_id: u32) {
        let Some(entry) = self.streams.get_mut(&stream_id) else {
            return;
        };
        entry.local_ended = true;
        if entry.task_done {
            self.retire_stream(stream_id);
        }
    }

    /// Sends a trailer section, which ends the stream.
    fn write_trailers(&mut self, stream_id: u32, trailers: &http::HeaderMap) {
        let fields: SmallVec<[HpackHeader; 8]> = trailers
            .iter()
            .filter(|(name, value)| {
                !is_connection_specific(name.as_str().as_bytes(), value.as_bytes())
            })
            .map(|(name, value)| HpackHeader::from_field(name, value))
            .collect();
        self.frame_buffer.clear();
        self.encoder.encode(&fields, &mut self.frame_buffer);
        self.writer
            .write_field_block(&mut self.out, stream_id, true, &self.frame_buffer);
    }

    /// Sends what the streams have queued, in the order of their priorities, up to
    /// [`OUTPUT_LIMIT`]. More urgent data may come while that is written.
    pub(in crate::h2) fn send_queued(&mut self) {
        let mut candidates = std::mem::take(&mut self.schedule.candidates);
        candidates.clear();
        candidates.extend(
            self.streams
                .iter()
                .filter(|(_, entry)| entry.can_send(self.conn_window))
                .map(|(id, entry)| Candidate {
                    stream_id: *id,
                    priority: entry.priority,
                    last_turn: entry.last_turn,
                }),
        );
        while self.out.len() < OUTPUT_LIMIT {
            let next = self.schedule.turns.next(&candidates);
            let Some((index, candidate)) =
                next.and_then(|index| Some((index, candidates.get_mut(index)?)))
            else {
                break;
            };
            // Another one may have used up the window.
            let can_send = self
                .streams
                .get(&candidate.stream_id)
                .is_some_and(|entry| entry.can_send(self.conn_window));
            if !can_send {
                candidates.swap_remove(index);
                continue;
            }
            self.schedule.turns.advance();
            candidate.last_turn = self.schedule.turns.now();
            if !self.send_queued_frame(candidate.stream_id) {
                candidates.swap_remove(index);
            }
        }
        self.schedule.has_more = !candidates.is_empty();
        self.schedule.candidates = candidates;
    }

    /// A `PRIORITY_UPDATE` frame (RFC 9218 Section 7.1). It overrides the headers of
    /// the request, and those of a response that has begun. A malformed value has no
    /// effect.
    pub(super) fn handle_priority_update(&mut self, stream_id: u32, value: &[u8]) {
        if stream_id.is_multiple_of(2) {
            self.goaway(Reason::ProtocolError, b"priority of an idle push stream");
            return;
        }
        let Some(priority) = Priority::parse(value) else {
            return;
        };
        self.client_priorities.are_used = true;
        if let Some(entry) = self.streams.get_mut(&stream_id) {
            entry.priority = priority;
            return;
        }
        if !self.is_idle(stream_id) {
            return;
        }
        // Requests that have ended or were refused don't count any more.
        let is_open = |entry: &&StreamEntry| !(entry.local_ended && entry.remote_ended);
        let open = self.streams.values().filter(is_open).count();
        let early = self.client_priorities.early.keys();
        let early = early.filter(|id| **id > self.highest_stream_id).count();
        let requests = open.saturating_add(early);
        if requests as u64 >= u64::from(self.opts.max_concurrent_streams)
            && !self.client_priorities.early.contains_key(&stream_id)
        {
            // The client may not know our limit yet.
            if self.settings_acked {
                self.goaway(Reason::ProtocolError, b"priorities of too many streams");
            }
            return;
        }
        self.client_priorities.early.insert(stream_id, priority);
    }

    /// Drains every stream task's outbound channel, turning messages
    /// into frames. Called after each read and whenever a wake fires.
    /// Uses reused scratch buffers so the steady state allocates nothing.
    /// Each stream's FIFO order is preserved; heads of responses go at once, and
    /// their content in the order of [`Connection::send_queued`].
    ///
    /// Flow-control backpressure (RFC 9113 Section 6.9): when a stream
    /// still has queued DATA that the peer's window could not absorb
    /// (`pending` non-empty), its channel is left alone. The stream
    /// task then waits, for room in its `SendQueue` or in the bounded
    /// channel, instead of the connection buffering an unbounded response or
    /// resetting a slow consumer (notably hyper clients fetching large
    /// static files through a proxy, where `WINDOW_UPDATEs` arrive later
    /// than the file chunks). The queued DATA is flushed by a later
    /// `WINDOW_UPDATE` via `send_queued`; only then is the channel
    /// drained again.
    #[inline]
    pub(in crate::h2) fn drain_outbound(&mut self) {
        self.announce_credit();
        let mut ids = std::mem::take(&mut self.outbound_ids);
        ids.clear();
        for (id, entry) in &self.streams {
            if !entry.msg_rx.is_empty() {
                ids.push(*id);
            }
        }
        let mut msgs = std::mem::take(&mut self.outbound_msgs);
        let mut has_waiting_messages = false;
        for stream_id in &ids {
            // Leave flow-control-blocked streams in their channels so the
            // producer blocks (backpressure) instead of growing
            // `pending` without bound.
            if self
                .streams
                .get(stream_id)
                .is_some_and(|e| !e.pending.is_empty())
            {
                has_waiting_messages = true;
                continue;
            }
            let drained = match self.streams.get_mut(stream_id) {
                Some(entry) => {
                    msgs.clear();
                    while let Ok(Some(msg)) = entry.msg_rx.try_recv() {
                        msgs.push(msg);
                    }
                    !msgs.is_empty()
                }
                // Removed while draining (e.g. reset by an earlier
                // message in this same drain).
                None => false,
            };
            if !drained {
                continue;
            }
            #[expect(
                clippy::iter_with_drain,
                reason = "`msgs` is used again for the next stream, so it keeps its capacity"
            )]
            let mut msgs_iter = msgs.drain(..).peekable();
            while let Some(mut msg) = msgs_iter.next() {
                if let (
                    StreamMsg::Data { end_stream, .. },
                    Some(StreamMsg::Data {
                        data,
                        end_stream: true,
                    }),
                ) = (&mut msg, msgs_iter.peek())
                    && data.is_empty()
                {
                    *end_stream = true;
                    msgs_iter.next(); // Discard the blank end_stream message
                }
                self.handle_stream_msg(*stream_id, msg);
            }
        }
        self.outbound_ids = ids;
        // `msgs` was fully drained above: empty, capacity kept.
        self.outbound_msgs = msgs;
        self.send_queued();
        // Nothing else tells of the messages of a stream that has just sent all of
        // its data.
        self.schedule.has_more |= has_waiting_messages
            && self
                .streams
                .values()
                .any(|entry| entry.pending.is_empty() && !entry.msg_rx.is_empty());
    }

    /// One response-side message from a stream task.
    #[inline]
    pub(in crate::h2) fn handle_stream_msg(&mut self, stream_id: u32, msg: StreamMsg) {
        match msg {
            StreamMsg::Informational { parts, .. } => {
                self.encode_field_block(stream_id, false, parts.status, &parts.headers);
            }
            StreamMsg::Headers {
                parts, end_stream, ..
            } => {
                let entry = self.streams.get_mut(&stream_id);
                match entry {
                    None => {}
                    Some(entry) => {
                        if entry.local_ended {
                            // No double END_STREAM (the task's body
                            // continued after the trailer section).
                            return;
                        }
                        entry.local_ended = end_stream;
                        entry.response_started = true;
                        entry.priority = entry.priority.with_response(&parts.headers);
                        if matches!(entry.kind, StreamKind::Connect) && parts.status.is_success() {
                            entry.kind = StreamKind::Tunnel;
                        }
                    }
                }
                self.encode_field_block(stream_id, end_stream, parts.status, &parts.headers);
            }
            StreamMsg::Data {
                data, end_stream, ..
            } => {
                let Some(entry) = self.streams.get_mut(&stream_id) else {
                    return;
                };
                if entry.local_ended {
                    // No DATA after END_STREAM (the task's body
                    // continued after the trailer section).
                    return;
                }
                // No queue-depth reset here: when the peer's window is
                // exhausted the chunk stays in `pending` and the
                // channel is left undrained (see `drain_outbound`), so
                // the stream task parks on backpressure until a
                // WINDOW_UPDATE reopens the window. A slow consumer is no
                // error: the WINDOW_UPDATEs of hyper clients lag the chunks
                // of large files.
                entry.response_started = true;
                entry.pending.push_back(Outgoing::Data { data, end_stream });
            }
            StreamMsg::Trailers { trailers } => {
                let Some(entry) = self.streams.get_mut(&stream_id) else {
                    return;
                };
                // Nothing comes after END_STREAM.
                let has_end = matches!(
                    entry.pending.back(),
                    Some(Outgoing::Data {
                        end_stream: true,
                        ..
                    })
                );
                if entry.local_ended || has_end {
                    return;
                }
                entry.response_started = true;
                entry.pending.push_back(Outgoing::Trailers(trailers));
            }
            StreamMsg::Reset { error_code, .. } => {
                // The peer still gets what came before, as far as its windows allow.
                while self.send_queued_frame(stream_id) {}
                let reason_name = Reason::from_code(error_code)
                    .map_or_else(|| "Unknown".to_string(), |reason| format!("{reason:?}"));
                self.report_stream_error(
                    stream_id,
                    format!("reset with code {error_code:#x} ({reason_name})"),
                );
                self.writer
                    .write_reset(&mut self.out, stream_id, error_code);
                self.close_stream(stream_id);
            }
            StreamMsg::Closed => {
                // The task ended for good. If the whole response was
                // already sent (END_STREAM flushed), tear down now.
                // Otherwise flow control left DATA queued in
                // `pending`; keep the stream alive so a later
                // WINDOW_UPDATE (via `send_queued`) can flush it.
                let Some(entry) = self.streams.get_mut(&stream_id) else {
                    return;
                };
                entry.task_done = true;
                if entry.local_ended {
                    self.retire_stream(stream_id);
                }
            }
        }
    }

    /// Encodes a response (or interim) field block: a `:status` pseudo
    /// header followed by the response headers, skipping the
    /// connection-specific fields the codec would reject anyway.
    #[inline]
    pub(in crate::h2) fn encode_field_block(
        &mut self,
        stream_id: u32,
        end_stream: bool,
        status: StatusCode,
        headers: &http::HeaderMap,
    ) {
        // Well-known codes reuse static bytes, which saves a heap copy.
        let status_value = match status.as_str().as_bytes() {
            b"200" => Bytes::from_static(b"200"),
            b"201" => Bytes::from_static(b"201"),
            b"204" => Bytes::from_static(b"204"),
            b"301" => Bytes::from_static(b"301"),
            b"302" => Bytes::from_static(b"302"),
            b"304" => Bytes::from_static(b"304"),
            b"400" => Bytes::from_static(b"400"),
            b"401" => Bytes::from_static(b"401"),
            b"403" => Bytes::from_static(b"403"),
            b"404" => Bytes::from_static(b"404"),
            b"500" => Bytes::from_static(b"500"),
            b"502" => Bytes::from_static(b"502"),
            b"503" => Bytes::from_static(b"503"),
            digits => Bytes::copy_from_slice(digits),
        };
        let mut fields: SmallVec<[HpackHeader; 8]> = SmallVec::with_capacity(headers.len() + 1);
        fields.push(HpackHeader::new(
            Bytes::from_static(b":status"),
            status_value,
        ));
        for (name, value) in headers {
            if is_connection_specific(name.as_str().as_bytes(), value.as_bytes()) {
                continue;
            }
            fields.push(HpackHeader::from_field(name, value));
        }
        self.frame_buffer.clear();
        self.encoder.encode(&fields, &mut self.frame_buffer);
        // Ensure `out` can hold the field block without growing.
        if self.out.capacity() - self.out.len() < self.frame_buffer.len() + 9 {
            self.out.reserve(self.frame_buffer.len() + 9);
        }
        self.writer
            .write_field_block(&mut self.out, stream_id, end_stream, &self.frame_buffer);
    }

    /// Writes what is queued. Fails when the peer takes nothing of it for the
    /// write timeout: the connection does nothing else in the meantime.
    #[inline]
    #[expect(
        clippy::future_not_send,
        reason = "a connection stays on the thread that accepted it, so its stream and handler need not be `Send`"
    )]
    pub(in crate::h2) async fn flush(&mut self) -> std::io::Result<()> {
        if self.out.is_empty() {
            return Ok(());
        }
        let Self { io, out, opts, .. } = self;
        let mut written = 0;
        let mut stalled: Option<zincio::time::Sleep> = None;
        std::future::poll_fn(|cx| {
            loop {
                let rest = out.get(written..).unwrap_or_default();
                let waits = if rest.is_empty() {
                    // A failure shows with the next read or write.
                    Pin::new(&mut *io).poll_flush(cx).is_pending()
                } else {
                    match Pin::new(&mut *io).poll_write(cx, rest) {
                        Poll::Ready(Ok(0)) => {
                            return Poll::Ready(Err(std::io::ErrorKind::WriteZero.into()));
                        }
                        Poll::Ready(Ok(count)) => {
                            written += count;
                            stalled = None;
                            continue;
                        }
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Pending => true,
                    }
                };
                if !waits {
                    return Poll::Ready(Ok(()));
                }
                let Some(timeout) = opts.write_timeout else {
                    return Poll::Pending;
                };
                let timer = stalled.get_or_insert_with(|| zincio::time::sleep(timeout));
                return Pin::new(timer).poll(cx).map(|()| {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "the HTTP/2 client does not read",
                    ))
                });
            }
        })
        .await?;
        self.out.clear();
        Ok(())
    }
}

/// Builds the request for the handler, and what the stream task has to know
/// about it. `body` is `None` when the request ended with its headers.
fn prepare_request(
    parsed: ParsedRequest,
    body: Option<BodyReader>,
    answers_expect: bool,
) -> (Request<Incoming>, Exchange) {
    let is_head = parsed.method == http::Method::HEAD;
    let continue_wanted =
        (answers_expect && parsed.expect_continue).then(|| Arc::new(AtomicBool::new(false)));
    let link = Arc::new(RequestLink::default());

    let (incoming, tunnel_body) = match body {
        Some(body) if parsed.is_connect => (Incoming::Empty, Some(body)),
        Some(body) => (
            Incoming::H2(H2Body::new(body, continue_wanted.clone())),
            None,
        ),
        None => (Incoming::Empty, None),
    };
    let mut request = Request::new(incoming);
    *request.method_mut() = parsed.method;
    *request.uri_mut() = parsed.uri;
    *request.version_mut() = http::Version::HTTP_2;
    *request.headers_mut() = parsed.headers;
    request.extensions_mut().insert(EarlyHints(link.clone()));
    let abort_reason = match parsed.protocol {
        None => Reason::ConnectError,
        Some(_) => Reason::Cancel,
    };
    if let Some(protocol) = parsed.protocol {
        request.extensions_mut().insert(protocol);
    }
    let tunnel_offer = tunnel_body.map(|body| {
        let (sender, receiver) = oneshot::async_channel();
        let upgrade = crate::Upgrade::new(receiver, link.clone());
        request.extensions_mut().insert(upgrade);
        TunnelOffer {
            sender,
            link: link.clone(),
            body,
            abort_reason,
        }
    });

    let exchange = Exchange {
        continue_wanted,
        interim: link.receiver(),
        is_connect: parsed.is_connect,
        is_head,
        tunnel_offer,
    };
    (request, exchange)
}
