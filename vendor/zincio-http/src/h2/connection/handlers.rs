use std::time::Instant;

use super::*;
use crate::h2::stream::StreamKind;
use smallvec::SmallVec;

/// Why a connection ends with COMPRESSION_ERROR although the block may be
/// valid: it is not kept, so it cannot be decoded (RFC 9113 Section 4.3).
const FIELD_BLOCK_TOO_LARGE: &[u8] = b"field block too large";

/// The largest table for the fields we send, whatever the peer allows: it takes
/// memory of this endpoint (RFC 7541 Section 4.2). Also the size that the peer
/// expects before its SETTINGS.
pub(super) const ENCODER_TABLE_SIZE: usize = 4096;

impl ConnectionOptions {
    /// The most octets of an encoded field block that are kept. A literal is
    /// never longer than what it counts in the header list, so any list within
    /// its limit fits. The room above that lets a somewhat larger list be
    /// decoded and refused on its own stream.
    const fn max_field_block_len(&self) -> usize {
        (self.max_header_list_size as usize).saturating_add(DEFAULT_MAX_FRAME_SIZE)
    }
}

impl<Io> Connection<Io>
where
    Io: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    /// A HEADERS frame: the start of a field block, and all of it when
    /// END_HEADERS is set.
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
        let closed = if end_stream {
            ClosedStream::Finished
        } else {
            ClosedStream::PeerMaySend
        };
        if self.graceful {
            // Opened before our GOAWAY arrived, which tells the peer that the
            // stream was not processed (RFC 9113 Section 6.8).
            self.mark_closed(stream_id, closed);
            return;
        }
        if self.streams.len() as u32 >= self.opts.max_concurrent_streams {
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
        let parsed = fields.and_then(|fields| {
            crate::h2::stream::parse_request(&fields, self.opts.enable_connect_protocol).ok()
        });
        match parsed {
            // A request that ends without the body it declares is malformed
            // (RFC 9113 Section 8.1.1).
            Some(parsed) if !end_stream || parsed.content_length.unwrap_or(0) == 0 => {
                self.open_request_stream(stream_id, end_stream, parsed, request_fn);
            }
            Some(_) | None => self.stream_error(stream_id, Reason::ProtocolError),
        }
    }

    /// The trailer section of a request body. `fields` is `None` when the list
    /// was too large.
    #[inline]
    fn handle_trailers(
        &mut self,
        stream_id: u32,
        end_stream: bool,
        fields: Option<Vec<HpackHeader>>,
    ) {
        let trailers = fields.and_then(|fields| crate::h2::stream::parse_trailers(&fields).ok());
        // Trailers must end the stream (RFC 9113 Section 8.1).
        let Some(trailers) = trailers.filter(|_| end_stream) else {
            self.stream_error(stream_id, Reason::ProtocolError);
            return;
        };
        self.end_request_body(stream_id, Some(trailers));
    }

    /// Opens a stream for a parsed request (RFC 9113 Section 8.1.1): builds
    /// the `Request<Incoming>`, boxes the handler response, and hands the
    /// channels to a [`StreamDriver`].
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
        // Bounded small: the message channel only ever holds a few
        // messages (headers, a handful of body chunks, trailers, close)
        // because every send wakes the drive loop, which drains it.
        // Larger bounds only preallocate memory per stream (heap profiles
        // showed ~76 MiB across 38k streams for 32/16).
        let (msg_tx, msg_rx) = kanal::bounded_async(8);
        let cancelled = CancellationToken::new();
        let mut entry = StreamEntry::new(msg_rx);
        entry.task = Some(cancelled.clone().drop_guard());
        entry.send_window = i64::from(self.peer.initial_window_size);
        entry.content_length = parsed.content_length;
        entry.remote_ended = end_stream;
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

        let is_head = parsed.method == http::Method::HEAD;
        let send_continue = self.opts.send_continue_response && parsed.expect_continue;
        let send_continue_body = send_continue.then(|| Arc::new(AtomicBool::new(false)));
        let (early_hints, early_hints_rx) = EarlyHints::new_lazy();

        let (mut request, upgrade) = if let Some(body_rx) = body_rx {
            if parsed.is_connect {
                (Request::new(Incoming::Empty), Some(body_rx))
            } else {
                (
                    Request::new(Incoming::H2(H2Body::new(
                        body_rx,
                        send_continue_body.clone(),
                    ))),
                    None,
                )
            }
        } else {
            // The request ended with HEADERS, so no body frames can
            // arrive; expose an empty body without a channel for it.
            (Request::new(Incoming::Empty), None)
        };
        *request.method_mut() = parsed.method;
        *request.uri_mut() = parsed.uri;
        *request.version_mut() = http::Version::HTTP_2;
        *request.headers_mut() = parsed.headers;
        request.extensions_mut().insert(early_hints);
        if let Some(protocol) = parsed.protocol {
            request.extensions_mut().insert(protocol);
        }

        let upgrade = if let Some(recv_stream) = upgrade {
            let (upgrade_tx, upgrade_rx) = oneshot::async_channel();
            let upgrade = crate::Upgrade::new(upgrade_rx);
            let upgraded = upgrade.upgraded.clone();
            request.extensions_mut().insert(upgrade);
            Some((upgrade_tx, upgraded, recv_stream))
        } else {
            None
        };

        let date_cache = self.date_cache.clone();
        let send_date_header = self.opts.send_date_header;
        let request_fn = request_fn.clone();
        let response_fut = Box::pin(async move {
            let mut response = request_fn(request).await.map_err(e2io)?;
            sanitize_response(&mut response, send_date_header, &date_cache);
            if !response.body().is_end_stream()
                && let Some(content_length) = response.body().size_hint().exact()
                && !response
                    .headers()
                    .contains_key(http::header::CONTENT_LENGTH)
            {
                response
                    .headers_mut()
                    .insert(http::header::CONTENT_LENGTH, content_length.into());
            }
            Ok::<Response<ConnBody>, std::io::Error>(response.map(ConnBody::new))
        });

        let driver = StreamDriver::new(
            response_fut,
            msg_tx,
            self.wake_tx.clone(),
            early_hints_rx,
            send_continue,
            send_continue_body,
            parsed.is_connect,
            is_head,
            upgrade,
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
        if i64::from(length) > self.recv_window {
            self.goaway(Reason::FlowControlError, b"connection window exceeded");
            return;
        }
        self.recv_window -= i64::from(length);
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
            recv_window,
            ..
        } = self;
        credits.announce(|stream_id, octets| {
            if stream_id == 0 {
                *recv_window += i64::from(octets);
            } else {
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

    /// A RST_STREAM frame from the peer.
    #[inline]
    pub(crate) fn handle_reset_frame(&mut self, stream_id: u32, error_code: u32) {
        // RFC 9113 Section 5.1: RST_STREAM on a stream that never
        // existed is a connection error.
        let Some(entry) = self.streams.remove(&stream_id) else {
            if self.is_idle(stream_id) {
                self.goaway(Reason::ProtocolError, b"rst on idle stream");
            } else if let Some(closed) = self.closed_streams.get_mut(&stream_id) {
                *closed = ClosedStream::Finished;
            }
            return;
        };
        let reason_name = Reason::from_code(error_code)
            .map(|reason| format!("{reason:?}"))
            .unwrap_or_else(|| "Unknown".to_string());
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
    /// Returns whether the streams' send windows grew.
    pub(crate) fn apply_peer_settings(&mut self, settings: &[crate::h2::codec::Setting]) -> bool {
        let mut raised = false;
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
                    let delta = setting.value as i64 - self.peer.initial_window_size as i64;
                    self.peer.initial_window_size = setting.value;
                    let mut overflow = false;
                    for entry in self.streams.values_mut() {
                        entry.send_window += delta;
                        overflow |= entry.send_window > i32::MAX as i64;
                    }
                    if overflow {
                        self.goaway(Reason::FlowControlError, b"initial window overflow");
                    }
                    raised |= delta > 0;
                }
                0x05 => {
                    // SETTINGS_MAX_FRAME_SIZE: bounds-checked, since the
                    // value MUST be in [2^14, 2^24-1] (RFC 9113 Section
                    // 6.5.2). Anything else is a connection error.
                    if setting.value < DEFAULT_MAX_FRAME_SIZE as u32
                        || setting.value > MAX_FRAME_SIZE_LIMIT as u32
                    {
                        self.goaway(Reason::ProtocolError, b"invalid SETTINGS_MAX_FRAME_SIZE");
                        return false;
                    }
                    self.peer.max_frame_size = setting.value as usize;
                    self.writer.max_frame_size = setting.value as usize;
                }
                0x06 => self.peer.max_header_list_size = setting.value,
                _ => {}
            }
        }
        raised
    }

    /// Queues a GOAWAY frame; the connection closes after it flushes.
    ///
    /// Records a clear connection-level [`std::io::Error`] (the first one
    /// wins) so [`Connection::handle`](super::Connection::handle) returns
    /// `Err` instead of silently closing.
    #[inline]
    pub(crate) fn goaway(&mut self, reason: Reason, debug: &[u8]) {
        if self.connection_error.is_none() {
            let detail = String::from_utf8_lossy(debug);
            self.connection_error = Some(std::io::Error::other(format!(
                "HTTP/2 connection error: {reason:?} ({:#x}): {detail}",
                reason.code()
            )));
        }
        self.closing = true;
        // The id must not grow after a graceful GOAWAY (RFC 9113 Section 6.8).
        let last_stream = if self.graceful {
            self.graceful_last_stream
        } else {
            self.highest_stream_id
        };
        self.writer
            .write_goaway(&mut self.out, last_stream, reason.code(), debug);
    }

    /// Begins a graceful shutdown (RFC 9113 Section 6.8): advertises the
    /// last stream id we will process and stops accepting new streams.
    /// The drain phase (finish_graceful_shutdown) closes the connection
    /// once in-flight streams finish or the drain window elapses.
    #[inline]
    pub(crate) fn begin_graceful_shutdown(&mut self) {
        if self.graceful || self.closing {
            return;
        }
        self.shutdown = None;
        self.graceful = true;
        self.graceful_last_stream = self.highest_stream_id;
        self.writer.write_goaway(
            &mut self.out,
            self.graceful_last_stream,
            Reason::NoError.code(),
            b"graceful shutdown",
        );
    }

    /// Sends the final GOAWAY that closes the connection. Called when the
    /// graceful drain completes (all streams finished) or its window
    /// elapses; the caller flushes.
    #[inline]
    pub(crate) fn finish_graceful_shutdown(&mut self) {
        // An error already queued a GOAWAY; don't overwrite it.
        if self.closing {
            return;
        }
        self.writer.write_goaway(
            &mut self.out,
            self.graceful_last_stream,
            Reason::NoError.code(),
            b"graceful shutdown",
        );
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

    /// Counts a RST_STREAM that we send because of what the peer did. Returns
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

    /// Queues a RST_STREAM for a stream error and forgets the stream.
    /// Dropping the entry ends its task.
    #[inline]
    pub(crate) fn stream_error(&mut self, stream_id: u32, reason: Reason) {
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
    pub(crate) fn reset_stalled_streams(&mut self) {
        let mut stalled = Vec::new();
        for (id, entry) in &mut self.streams {
            match entry.kind {
                StreamKind::Request | StreamKind::Connect if !entry.pending_data.is_empty() => {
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

    /// A WINDOW_UPDATE frame: grow the sender window, checking for the
    /// 2^31-1 overflow (RFC 9113 Sections 6.9 and 6.9.1).
    #[inline]
    pub(crate) fn handle_window_update(&mut self, stream_id: u32, increment: u32) {
        if increment == 0 {
            return;
        }
        let inc = increment as i64;
        if stream_id == 0 {
            if self.conn_window > i32::MAX as i64 - inc {
                self.goaway(Reason::FlowControlError, b"connection window overflow");
                return;
            }
            self.conn_window += inc;
            self.drain_pending_data(None);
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
            if entry.send_window > i32::MAX as i64 - inc {
                self.stream_error(stream_id, Reason::FlowControlError);
                return;
            }
            entry.send_window += inc;
            self.drain_pending_data(Some(stream_id));
        }
    }

    /// Sends queued DATA chunks for one stream, respecting the flow
    /// control windows and the peer's max frame size. Returns when the
    /// window is exhausted or the queue is empty.
    #[inline]
    pub(crate) fn pump_stream_data(&mut self, stream_id: u32) {
        loop {
            // Decide how much (if any) of the front chunk to send.
            let (amount, limited) = match self.streams.get_mut(&stream_id) {
                None => return,
                Some(entry) => {
                    if entry.local_ended {
                        return;
                    }
                    let Some((data, end_stream)) = entry.pending_data.front() else {
                        return;
                    };
                    if data.is_empty() {
                        // Zero-length frames are not flow controlled.
                        let end = *end_stream;
                        self.writer.write_data(&mut self.out, stream_id, end, data);
                        let retire = {
                            let entry = self
                                .streams
                                .get_mut(&stream_id)
                                .expect("stream entry exists: lookup succeeded before pump");
                            entry.pending_data.pop_front();
                            if end {
                                entry.local_ended = true;
                                entry.task_done
                            } else {
                                false
                            }
                        };
                        if retire {
                            self.retire_stream(stream_id);
                            return;
                        }
                        continue;
                    }
                    let available = self.conn_window.min(entry.send_window);
                    if available <= 0 {
                        return;
                    }
                    let orig_amount = (data.len() as u64).min(available as u64);
                    let amount = orig_amount.min(self.peer.max_frame_size as u64);
                    (amount as usize, orig_amount != amount)
                }
            };
            // Send `amount` bytes from the front chunk; the entry borrow
            // ends before we may remove the stream below.
            let (frame_end, all, chunk) = {
                let entry = self
                    .streams
                    .get_mut(&stream_id)
                    .expect("stream entry exists: lookup succeeded before pump");
                let (data, end_stream) = entry
                    .pending_data
                    .front_mut()
                    .expect("pending chunk exists: front checked before pump");
                let all = amount == data.len();
                let frame_end = *end_stream && all;
                let chunk = data.split_to(amount);
                entry.send_window -= amount as i64;
                entry.stalled_checks = 0;
                (frame_end, all, chunk)
            };
            self.writer
                .write_data(&mut self.out, stream_id, frame_end, &chunk);
            self.conn_window -= amount as i64;
            if all {
                // The chunk is fully consumed; pop it and, if it carried
                // END_STREAM and the task is gone, retire the stream.
                let retire = {
                    let entry = self.streams.get_mut(&stream_id).unwrap();
                    entry.pending_data.pop_front();
                    if frame_end {
                        entry.local_ended = true;
                        entry.task_done
                    } else {
                        false
                    }
                };
                if retire {
                    self.retire_stream(stream_id);
                    return;
                }
            } else if !limited {
                // The tail waits for the window to open again.
                break;
            }
        }
    }

    /// Attempts to drain every stream's queued DATA after the flow
    /// control windows opened up. For per-stream `WINDOW_UPDATE` only
    /// that stream is pumped; for connection `WINDOW_UPDATE` we use
    /// deficit round-robin (quantum = max_frame_size) for fairness so a
    /// single 10 MiB response cannot hog `conn_window` and starve
    /// small responses.
    #[inline]
    pub(crate) fn drain_pending_data(&mut self, stream_id: Option<u32>) {
        if let Some(id) = stream_id {
            self.pump_stream_data(id);
            return;
        }
        let quantum = self.peer.max_frame_size;
        // Collect streams with pending data.
        let mut ids = std::mem::take(&mut self.drain_ids);
        ids.clear();
        for (id, entry) in self.streams.iter() {
            if !entry.pending_data.is_empty() && !entry.local_ended {
                ids.push(*id);
            }
        }
        if ids.is_empty() {
            self.drain_ids = ids;
            return;
        }
        let mut next_ids = Vec::new();
        let mut progress = true;
        while progress && self.conn_window > 0 && !ids.is_empty() {
            progress = false;
            next_ids.clear();
            for &id in &ids {
                let Some(entry) = self.streams.get_mut(&id) else {
                    continue;
                };
                if entry.pending_data.is_empty() || entry.local_ended || entry.send_window <= 0 {
                    continue;
                }
                entry.deficit = entry.deficit.saturating_add(quantum);
                let before_conn = self.conn_window;
                self.pump_stream_data_drr(id);
                if self.conn_window < before_conn {
                    progress = true;
                }
                if self
                    .streams
                    .get(&id)
                    .is_some_and(|e| !e.pending_data.is_empty() && !e.local_ended)
                {
                    next_ids.push(id);
                }
                if self.conn_window <= 0 {
                    break;
                }
            }
            std::mem::swap(&mut ids, &mut next_ids);
        }
        self.drain_ids = ids;
    }

    /// Like `pump_stream_data` but capped by `deficit` and sends at most
    /// one frame (quantum) per call for DRR fairness.
    #[inline]
    fn pump_stream_data_drr(&mut self, stream_id: u32) {
        loop {
            let (amount, limited) = match self.streams.get_mut(&stream_id) {
                None => return,
                Some(entry) => {
                    if entry.local_ended {
                        return;
                    }
                    let Some((data, end_stream)) = entry.pending_data.front() else {
                        return;
                    };
                    if data.is_empty() {
                        let end = *end_stream;
                        self.writer.write_data(&mut self.out, stream_id, end, data);
                        let retire = {
                            let entry = self
                                .streams
                                .get_mut(&stream_id)
                                .expect("stream entry exists");
                            entry.pending_data.pop_front();
                            if end {
                                entry.local_ended = true;
                                entry.task_done
                            } else {
                                false
                            }
                        };
                        if retire {
                            self.retire_stream(stream_id);
                            return;
                        }
                        continue;
                    }
                    if entry.deficit == 0 {
                        return;
                    }
                    let available = self.conn_window.min(entry.send_window);
                    if available <= 0 {
                        return;
                    }
                    let orig_amount = (data.len() as u64).min(available as u64);
                    let capped = orig_amount.min(entry.deficit as u64);
                    let amount = capped.min(self.peer.max_frame_size as u64);
                    if amount == 0 {
                        return;
                    }
                    (
                        amount as usize,
                        orig_amount != amount || capped != orig_amount,
                    )
                }
            };
            let (frame_end, all, chunk) = {
                let entry = self
                    .streams
                    .get_mut(&stream_id)
                    .expect("stream entry exists");
                let (data, end_stream) = entry
                    .pending_data
                    .front_mut()
                    .expect("pending chunk exists");
                let all = amount == data.len();
                let frame_end = *end_stream && all;
                let chunk = data.split_to(amount);
                entry.send_window -= amount as i64;
                entry.stalled_checks = 0;
                entry.deficit -= amount;
                (frame_end, all, chunk)
            };
            self.writer
                .write_data(&mut self.out, stream_id, frame_end, &chunk);
            self.conn_window -= amount as i64;
            if all {
                let retire = {
                    let entry = self
                        .streams
                        .get_mut(&stream_id)
                        .expect("stream entry exists");
                    entry.pending_data.pop_front();
                    if frame_end {
                        entry.local_ended = true;
                        entry.task_done
                    } else {
                        false
                    }
                };
                if retire {
                    self.retire_stream(stream_id);
                    return;
                }
            } else if !limited {
                break;
            }
            // DRR: one frame per quantum.
            break;
        }
    }

    /// Drains every stream task's outbound channel, turning messages
    /// into frames. Called after each read and whenever a wake fires.
    /// Uses reused scratch buffers so the steady state allocates nothing;
    /// cross-stream order was never defined (tasks run concurrently), but
    /// each stream's FIFO order is preserved.
    ///
    /// Flow-control backpressure (RFC 9113 Section 6.9): when a stream
    /// still has queued DATA that the peer's window could not absorb
    /// (`pending_data` non-empty), its channel is left alone. The stream
    /// task then parks on the bounded channel (capacity 8) instead of
    /// the connection buffering an unbounded response and eventually
    /// resetting a slow consumer (notably hyper clients fetching large
    /// static files through a proxy, where WINDOW_UPDATEs arrive later
    /// than the file chunks). The queued DATA is flushed by a later
    /// WINDOW_UPDATE via `drain_pending_data`; only then is the channel
    /// drained again.
    #[inline]
    pub(crate) fn drain_outbound(&mut self) {
        self.announce_credit();
        let mut ids = std::mem::take(&mut self.outbound_ids);
        ids.clear();
        for (id, entry) in self.streams.iter() {
            if !entry.msg_rx.is_empty() {
                ids.push(*id);
            }
        }
        let mut msgs = std::mem::take(&mut self.outbound_msgs);
        for stream_id in ids.iter() {
            // Leave flow-control-blocked streams in their channels so the
            // producer blocks (backpressure) instead of growing
            // `pending_data` without bound.
            if self
                .streams
                .get(stream_id)
                .is_some_and(|e| !e.pending_data.is_empty())
            {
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
    }

    /// One response-side message from a stream task.
    #[inline]
    pub(crate) fn handle_stream_msg(&mut self, stream_id: u32, msg: StreamMsg) {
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
                // exhausted the chunk stays in `pending_data` and the
                // channel is left undrained (see `drain_outbound`), so
                // the stream task parks on backpressure until a
                // WINDOW_UPDATE reopens the window. Resetting a slow
                // consumer with INTERNAL_ERROR broke large (>=10MB)
                // static files behind hyper clients, whose WINDOW_UPDATEs
                // legitimately lag the file chunks.
                entry.response_started = true;
                entry.pending_data.push_back((data, end_stream));
                self.pump_stream_data(stream_id);
            }
            StreamMsg::Trailers { trailers, .. } => {
                let entry = match self.streams.get_mut(&stream_id) {
                    Some(entry) => entry,
                    None => return,
                };
                if entry.local_ended {
                    return;
                }
                entry.local_ended = true;
                entry.response_started = true;
                self.frame_buffer.clear();
                let mut headers: SmallVec<[HpackHeader; 8]> =
                    SmallVec::with_capacity(trailers.len());
                for (name, value) in trailers.iter() {
                    headers.push(HpackHeader::new(
                        Bytes::copy_from_slice(name.as_str().as_bytes()),
                        Bytes::copy_from_slice(value.as_bytes()),
                    ));
                }
                self.encoder.encode(&headers, &mut self.frame_buffer);
                self.writer
                    .write_field_block(&mut self.out, stream_id, true, &self.frame_buffer);
            }
            StreamMsg::Reset { error_code, .. } => {
                let reason_name = Reason::from_code(error_code)
                    .map(|reason| format!("{reason:?}"))
                    .unwrap_or_else(|| "Unknown".to_string());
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
                // `pending_data`; keep the stream alive so a later
                // WINDOW_UPDATE (via `drain_pending_data`) can flush it.
                let entry = match self.streams.get_mut(&stream_id) {
                    Some(entry) => entry,
                    None => return,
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
    pub(crate) fn encode_field_block(
        &mut self,
        stream_id: u32,
        end_stream: bool,
        status: StatusCode,
        headers: &http::HeaderMap,
    ) {
        // Fast 3-digit status without per-response `to_string` allocation.
        // Well-known codes reuse static bytes, skipping the 3-byte heap
        // copy entirely (every response pays this otherwise).
        let code = status.as_u16();
        let mut status_buf = [b'0'; 3];
        status_buf[0] = b'0' + (code / 100) as u8;
        status_buf[1] = b'0' + ((code / 10) % 10) as u8;
        status_buf[2] = b'0' + (code % 10) as u8;
        let status_value = match &status_buf {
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
            _ => Bytes::copy_from_slice(&status_buf),
        };
        let mut fields: SmallVec<[HpackHeader; 8]> = SmallVec::with_capacity(headers.len() + 1);
        fields.push(HpackHeader::new(
            Bytes::from_static(b":status"),
            status_value,
        ));
        for (name, value) in headers.iter() {
            let name_bytes = name.as_str().as_bytes();
            if crate::h2::stream::is_connection_specific(name_bytes) {
                continue;
            }
            if name == http::header::TE && !crate::h2::stream::te_is_trailers(value.as_bytes()) {
                continue;
            }
            fields.push(HpackHeader::new(
                Bytes::copy_from_slice(name_bytes),
                Bytes::copy_from_slice(value.as_bytes()),
            ));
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
    pub(crate) async fn flush(&mut self) -> std::io::Result<()> {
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
                return Pin::new(timer).poll(cx).map(|_| {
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
