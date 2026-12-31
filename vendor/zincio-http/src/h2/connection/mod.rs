//! HTTP/2 connection (RFC 9113 Sections 3.4, 5.1, 6.5, 8.1).
//!
//! Drives one HTTP/2 connection over an async I/O stream: reads the
//! client's 24-octet preface (with a timeout), sends the server
//! SETTINGS, maintains the peer's SETTINGS state (applying
//! `SETTINGS_HEADER_TABLE_SIZE` to the HPACK encoder and
//! `SETTINGS_MAX_FRAME_SIZE` to the outgoing frame writer), answers
//! SETTINGS frames with ACK, echoes PING, and reports protocol
//! violations with GOAWAY before closing.
//!
//! Frame parsing and validation happen in [`super::codec`]; this module
//! adds the connection- and stream-level wiring: per-stream state,
//! request/response header parsing, request dispatch to the handler,
//! response framing, and the connection-level error handling that
//! h2spec's `http2/4.3`, `http2/5.1`, `http2/6.1`, `http2/6.2`,
//! `http2/6.4` and `http2/8.1` groups cover.

use std::{
    collections::VecDeque,
    future::Future,
    pin::{Pin, pin},
    sync::{Arc, atomic::AtomicBool},
    task::{Context, Poll},
    time::{Duration, Instant},
};

use bytes::Bytes;
use futures_util::FutureExt;
use http::{Request, Response, StatusCode};
use http_body::Body;
use rustc_hash::FxHashMap;
use tokio_util::sync::CancellationToken;

use super::codec::{
    CLIENT_PREFACE, DEFAULT_CONNECTION_WINDOW_SIZE, DEFAULT_INITIAL_WINDOW_SIZE,
    DEFAULT_MAX_FRAME_SIZE, DEFAULT_MAX_HEADER_LIST_SIZE, Frame, FrameDecoder, FrameWriter,
    INITIAL_MAX_FRAME_SIZE_SETTING, MAX_FRAME_SIZE_LIMIT, MIN_CONNECTION_RECEIVE_WINDOW,
    SETTINGS_NO_RFC7540_PRIORITIES, Setting,
};
use super::date::DateCache;
use super::error::Reason;
use super::hpack::{Decoder as HpackDecoder, Encoder, Header as HpackHeader, HpackError};
use super::sanitize_response;
use crate::budget::{DEFAULT_UNANSWERED_RESETS, IGNORED_PER_REQUEST, RateBudget};

/// How many DATA frames without data a peer may send in a burst, and then each
/// second.
const EMPTY_DATA_BURST: u64 = 1000;
const EMPTY_DATA_PER_SECOND: u64 = 100;
/// How many stream failures of a connection are reported in a burst, and then
/// each second.
const REPORT_BURST: u64 = 20;
const REPORTS_PER_SECOND: u64 = 1;
/// How long a connection stays open without a stream by default.
pub(super) const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// How long the peer may take none of our output by default.
pub(super) const DEFAULT_WRITE_TIMEOUT: Duration = Duration::from_secs(60);
/// How long a stream may have data that the peer doesn't accept by default.
pub(super) const DEFAULT_STREAM_WRITE_TIMEOUT: Duration = Duration::from_secs(300);
/// How often the streams are checked within that time. A stream may stay longer
/// by one such part.
const STALL_CHECKS: u32 = 10;

/// How much is written before the connection looks again at what comes in and what is
/// most urgent.
const OUTPUT_LIMIT: usize = 64 * 1024;

/// How long the client has to answer the PING of a graceful shutdown. A request
/// that takes longer to arrive is not served.
const SHUTDOWN_PING_TIMEOUT: Duration = Duration::from_secs(1);
/// The payload of that PING, which tells its answer from others.
const SHUTDOWN_PING: [u8; 8] = *b"shutdown";

/// How long a closing connection reads on for the peer's close ([`Connection::linger`]).
const LINGER: Duration = Duration::from_secs(2);
use super::stream::recv::{Credits, body_channel, octets};
use super::stream::send::{ConnectionQueue, SendQueue, ToConnection};
use super::stream::{H2Body, Outgoing, ParsedRequest, StreamDriver, StreamEntry, StreamMsg};
use crate::Incoming;
use crate::early_hints::{EarlyHints, RequestLink};
use crate::priority::Priority;
use schedule::{Candidate, ClientPriorities, Schedule};

/// Per-connection behavior options.
#[derive(Debug, Clone, Copy)]
pub struct ConnectionOptions {
    /// Answer requests with `100 Continue` when they carry
    /// `expect: 100-continue`.
    pub send_continue_response: bool,
    /// Add a `Date` header to responses.
    pub send_date_header: bool,
    /// `SETTINGS_MAX_CONCURRENT_STREAMS` announced to the peer.
    pub max_concurrent_streams: u32,
    /// `SETTINGS_INITIAL_WINDOW_SIZE`: per-stream DATA credit we start with.
    pub initial_stream_window_size: u32,
    /// Connection-level DATA credit of the peer. Announced with a
    /// `WINDOW_UPDATE` when it is above the initial 65,535 octets, which is the
    /// least it can be (RFC 9113 Section 6.9.2). What this endpoint may send
    /// is up to the peer.
    pub initial_connection_window_size: u32,
    /// Largest frame (payload) we send or receive (`SETTINGS_MAX_FRAME_SIZE`).
    pub max_frame_size: u32,
    /// Largest decoded header list we accept (`SETTINGS_MAX_HEADER_LIST_SIZE`).
    pub max_header_list_size: u32,
    /// Whether to enable Extended CONNECT
    pub enable_connect_protocol: bool,
    /// Close the connection after this long without an open stream
    /// (RFC 9113 Section 9.1). `None` disables the idle timeout.
    pub idle_timeout: Option<Duration>,
    /// Close the connection when the peer takes none of our output for this
    /// long. `None` disables the timeout.
    pub write_timeout: Option<Duration>,
    /// Reset a stream when its response can't go on for this long because the
    /// peer opens no flow-control window. `None` disables the timeout.
    pub stream_write_timeout: Option<Duration>,
    /// How many `RST_STREAM` frames we send in a burst because of what the peer
    /// did. The budget refills by up to 33 a second. `None` disables the
    /// limit; when it is exceeded the connection closes with GOAWAY
    /// `ENHANCE_YOUR_CALM` (RFC 9113 Section 10.5).
    pub max_local_error_reset_streams: Option<usize>,
    /// How many streams may end in a burst before we produced a final response
    /// for them, whether the peer reset them (CVE-2023-44487 rapid reset) or
    /// made us do it. The budget refills by up to 33 a second. `None` disables
    /// the limit; when it is exceeded the connection closes with GOAWAY
    /// `ENHANCE_YOUR_CALM` (RFC 9113 Section 10.5).
    pub max_pending_accept_reset_streams: Option<usize>,
    /// Maximum number of frames that may compose a single, not-yet-finalized
    /// header field block (HEADERS/CONTINUATION). Beyond this the connection
    /// is closed as a CONTINUATION flood (CVE-2024-27919).
    pub max_continuation_frames: usize,
}

impl Default for ConnectionOptions {
    #[inline]
    fn default() -> Self {
        Self {
            send_continue_response: false,
            send_date_header: true,
            max_concurrent_streams: 100,
            initial_stream_window_size: DEFAULT_INITIAL_WINDOW_SIZE,
            initial_connection_window_size: MIN_CONNECTION_RECEIVE_WINDOW,
            max_frame_size: INITIAL_MAX_FRAME_SIZE_SETTING,
            max_header_list_size: DEFAULT_MAX_HEADER_LIST_SIZE,
            enable_connect_protocol: false,
            idle_timeout: Some(DEFAULT_IDLE_TIMEOUT),
            write_timeout: Some(DEFAULT_WRITE_TIMEOUT),
            stream_write_timeout: Some(DEFAULT_STREAM_WRITE_TIMEOUT),
            max_local_error_reset_streams: Some(1024),
            max_pending_accept_reset_streams: Some(DEFAULT_UNANSWERED_RESETS),
            max_continuation_frames: 16,
        }
    }
}

/// The peer's current SETTINGS values. Defaults are the RFC 9113
/// Section 6.5.2 initial values; they change as non-ACK SETTINGS frames
/// arrive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerSettings {
    pub(super) header_table_size: u32,
    pub(super) enable_push: u32,
    pub(super) initial_window_size: u32,
    pub(super) max_frame_size: usize,
    /// Kept for the field block decoder's bomb protection.
    pub(super) max_header_list_size: u32,
}

impl Default for PeerSettings {
    #[inline]
    fn default() -> Self {
        Self {
            header_table_size: 4096,
            enable_push: 1,
            // RFC 9113 Section 6.5.2: 65535 until the peer's SETTINGS
            // says otherwise. Using 1MiB here would let us over-send
            // before the peer's SETTINGS arrives.
            initial_window_size: DEFAULT_CONNECTION_WINDOW_SIZE,
            max_frame_size: DEFAULT_MAX_FRAME_SIZE,
            max_header_list_size: u32::MAX,
        }
    }
}

/// A field block whose `END_HEADERS` has not arrived yet. Nothing else may come
/// before the rest of it (RFC 9113 Section 4.3), so a connection has at most
/// one.
struct OpenFieldBlock {
    stream_id: u32,
    end_stream: bool,
    bytes: Vec<u8>,
    /// The HEADERS frame and each CONTINUATION frame so far.
    frames: usize,
    timeout: Option<zincio::time::Sleep>,
}

/// A complete field block, which has to go through the HPACK decoder.
struct FieldBlock {
    stream_id: u32,
    end_stream: bool,
    bytes: Bytes,
}

/// By how many octets an encoded field block may exceed the header list limit
/// and still be decoded, to refuse only its request. A longer one ends the
/// connection.
pub(super) const FIELD_BLOCK_ROOM: usize = 256 * 1024;

/// What may still arrive on a stream that this endpoint is done with
/// (RFC 9113 Section 5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ClosedStream {
    /// The peer ended or reset it.
    Finished,
    /// This endpoint closed it first. What the peer sent before it learned
    /// that is ignored.
    PeerMaySend,
}

/// How much of the client's connection preface has arrived (RFC 9113 Section
/// 3.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ClientPreface {
    /// The SETTINGS frame that has to follow the 24 octets is missing.
    AwaitingSettings,
    Complete,
}

/// How far the graceful shutdown of a connection is (RFC 9113 Section 6.8).
enum GracefulShutdown {
    NotStarted,
    /// The client knows that it should open no more streams. Those that it had
    /// opened before it knew are still served, until its answer to our PING
    /// shows that all of them are here, or the time for that is over.
    Announced {
        ping_timeout: zincio::time::Sleep,
    },
    /// The client knows the last stream that is served. The connection closes
    /// once the open ones are done.
    Draining {
        last_stream: u32,
    },
}

/// An HTTP/2 server connection.
///
/// `Io` must be a raw transport: the preface is read byte-exact, so
/// any buffering layer between the socket and this type breaks the
/// initial read.
pub struct Connection<Io> {
    io: Io,
    decoder: FrameDecoder,
    writer: FrameWriter,
    out: Vec<u8>,
    /// Encoder for the field blocks this connection sends; its table
    /// size follows the peer's `SETTINGS_HEADER_TABLE_SIZE`.
    encoder: Encoder,
    /// Decoder for the peer's field blocks; sees every header block on
    /// this connection (RFC 9113 Section 4.3).
    request_decoder: HpackDecoder,
    /// The peer's settings, updated by non-ACK SETTINGS frames.
    peer: PeerSettings,
    /// Bounds the wait for the client's 24-octet preface. A peer that
    /// is too slow is disconnected without a GOAWAY.
    preface_timeout: Option<Duration>,
    client_preface: ClientPreface,
    /// Active streams, keyed by stream id (RFC 9113 Section 5.1).
    streams: FxHashMap<u32, StreamEntry>,
    /// Connection-level send window for DATA payloads (RFC 9113
    /// Section 6.9.1); initial 65,535 octets.
    conn_window: i64,
    /// The response data that waits on all streams together.
    queued: ConnectionQueue,
    /// What the peer may still send in DATA frames on all streams together (RFC
    /// 9113 Section 6.9.1), and what request bodies give back to its windows.
    credits: Arc<Credits>,
    /// The peer has acknowledged our SETTINGS, so our initial stream window
    /// applies to it.
    settings_acked: bool,
    /// Stream ids whose streams have ended (closed state per RFC 9113
    /// Section 5.1); used to tell closed-stream frames apart from
    /// idle-stream frames.
    closed_streams: FxHashMap<u32, ClosedStream>,
    /// LRU order for `closed_streams` to avoid bulk clear at 4096.
    closed_order: VecDeque<u32>,
    /// Behavior options for this connection (used by [`Connection::handle`]).
    opts: ConnectionOptions,
    /// Maximum time to wait for a stream's header block to complete
    /// (`END_HEADERS` seen) before the connection closes.
    /// `None` disables the timeout.
    header_read_timeout: Option<std::time::Duration>,
    /// `RST_STREAM` frames that we send because of what the peer did.
    local_resets: Option<RateBudget>,
    /// DATA frames without data that don't end their stream. No window limits
    /// them (RFC 9113 Section 10.5).
    empty_data: RateBudget,
    /// `WINDOW_UPDATE`, PRIORITY and unknown frames, and `RST_STREAM` on closed
    /// streams.
    ignored_frames: RateBudget,
    /// Streams that ended before their response started.
    unanswered_resets: Option<RateBudget>,
    /// Wakes the drive loop when a stream task fills its outbound
    /// channel; the loop drains channels between reads.
    wake_tx: kanal::AsyncSender<()>,
    wake_rx: kanal::AsyncReceiver<()>,
    /// The field block that CONTINUATION frames have to complete.
    open_block: Option<OpenFieldBlock>,
    /// Maximum number of frames a single header field block may span before
    /// it is treated as a CONTINUATION flood (CVE-2024-27919).
    max_continuation_frames: usize,
    /// Which stream sends next.
    schedule: Schedule,
    client_priorities: ClientPriorities,
    /// Scratch buffers reused by [`Connection::drain_outbound`]: the ids
    /// with pending messages and the drained messages themselves.
    /// Restored (empty, capacity kept) after each drain, so the steady
    /// state allocates nothing per read/wake.
    outbound_ids: Vec<u32>,
    outbound_msgs: Vec<StreamMsg>,
    /// Highest stream id opened by the peer (RFC 9113 Section 5.1.1).
    highest_stream_id: u32,
    /// A connection error is pending; the loop stops after flushing.
    closing: bool,
    graceful_shutdown: GracefulShutdown,
    /// The peer sent GOAWAY: it opens no more streams, and the connection
    /// closes once the ones it has are done (RFC 9113 Section 6.8).
    peer_goaway: bool,
    /// Optional token that triggers graceful shutdown when cancelled.
    shutdown: Option<CancellationToken>,
    /// Shared `Date` header value, refreshed periodically for the
    /// responses the stream tasks emit.
    date_cache: Arc<DateCache>,
    /// Buffer for HTTP/2 frame encoding reuse
    frame_buffer: Vec<u8>,
    /// Invoked with a [`std::io::Error`] whenever a stream fails.
    stream_error_callback: Option<crate::StreamErrorCallback>,
    /// Limits how many stream failures are reported.
    reports: RateBudget,
    /// The failures that were not reported.
    unreported: u64,
    /// First connection-level protocol error seen (set by [`Connection::goaway`]).
    first_error: Option<std::io::Error>,
}

#[expect(
    clippy::future_not_send,
    reason = "a connection stays on the thread that accepted it, so its stream and handler need not be `Send`"
)]
impl<Io> Connection<Io>
where
    Io: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    /// Creates a connection over `io`.
    #[inline]
    pub fn new(io: Io, preface_timeout: Option<Duration>) -> Self {
        Self::with_header_timeout(io, preface_timeout, None)
    }

    /// Creates a connection osver `io`, with header read timeout.
    #[inline]
    pub fn with_header_timeout(
        io: Io,
        preface_timeout: Option<Duration>,
        header_read_timeout: Option<Duration>,
    ) -> Self {
        let (wake_tx, wake_rx) = kanal::bounded_async(1);
        Self {
            io,
            decoder: FrameDecoder::new(DEFAULT_MAX_FRAME_SIZE),
            writer: FrameWriter::new(DEFAULT_MAX_FRAME_SIZE),
            out: Vec::new(),
            encoder: Encoder::new(handlers::ENCODER_TABLE_SIZE),
            request_decoder: HpackDecoder::new(4096),
            peer: PeerSettings::default(),
            preface_timeout,
            client_preface: ClientPreface::AwaitingSettings,
            header_read_timeout,
            streams: FxHashMap::default(),
            // RFC 9113 Section 6.9.1: connection send window starts at
            // 65535; the peer's WINDOW_UPDATEs raise it.
            conn_window: i64::from(DEFAULT_CONNECTION_WINDOW_SIZE),
            queued: ConnectionQueue::default(),
            credits: Arc::new(Credits::new(
                DEFAULT_CONNECTION_WINDOW_SIZE,
                wake_tx.clone(),
            )),
            settings_acked: false,
            closed_streams: FxHashMap::default(),
            // Grows on demand up to the 4096-entry LRU bound in
            // `mark_closed`; preallocating would cost ~16 KiB per
            // connection even when it only ever holds a few ids.
            closed_order: VecDeque::new(),
            opts: ConnectionOptions::default(),
            local_resets: None,
            empty_data: RateBudget::new(EMPTY_DATA_BURST, EMPTY_DATA_PER_SECOND, Instant::now()),
            ignored_frames: RateBudget::for_ignored_frames(Instant::now()),
            unanswered_resets: None,
            wake_tx,
            wake_rx,
            open_block: None,
            max_continuation_frames: 16,
            schedule: Schedule::default(),
            client_priorities: ClientPriorities::default(),
            outbound_ids: Vec::new(),
            outbound_msgs: Vec::new(),
            highest_stream_id: 0,
            closing: false,
            graceful_shutdown: GracefulShutdown::NotStarted,
            peer_goaway: false,
            shutdown: None,
            date_cache: Arc::new(DateCache::default()),
            frame_buffer: Vec::new(),
            stream_error_callback: None,
            reports: RateBudget::new(REPORT_BURST, REPORTS_PER_SECOND, Instant::now()),
            unreported: 0,
            first_error: None,
        }
    }

    /// Arms a [`CancellationToken`] that triggers a graceful shutdown
    /// when cancelled: the connection sends GOAWAY, serves the requests that
    /// were on their way for one round trip, one second at most, drains
    /// in-flight responses, then closes (RFC 9113 Section 6.8).
    #[inline]
    #[must_use]
    pub fn with_shutdown(mut self, token: CancellationToken) -> Self {
        self.shutdown = Some(token);
        self
    }

    /// Attaches a stream error callback invoked with a [`std::io::Error`]
    /// whenever a stream fails.
    #[inline]
    #[must_use]
    pub fn with_stream_error_callback(mut self, callback: crate::StreamErrorCallback) -> Self {
        self.stream_error_callback = Some(callback);
        self
    }

    /// Reports a stream failure to the configured callback, if any. A client
    /// can cause many, so most of a flood are only counted.
    #[inline]
    pub(super) fn report_stream_error(&mut self, stream_id: u32, message: impl Into<String>) {
        let Some(callback) = self.stream_error_callback.as_ref() else {
            return;
        };
        if !self.reports.take(Instant::now()) {
            self.unreported = self.unreported.saturating_add(1);
            return;
        }
        let message = message.into();
        let mut text = format!("HTTP/2 stream {stream_id} error: {message}");
        if self.unreported > 0 {
            let count = std::mem::take(&mut self.unreported);
            text = format!("{text} ({count} more before this one)");
        }
        callback(crate::stream_error_io_error(text));
    }

    /// Reports how many failures were only counted, when the connection ends.
    fn report_unreported(&mut self) {
        if self.unreported > 0
            && let Some(callback) = self.stream_error_callback.as_ref()
        {
            let count = std::mem::take(&mut self.unreported);
            callback(crate::stream_error_io_error(format!(
                "HTTP/2 connection ended with {count} more stream errors"
            )));
        }
    }

    /// Sets the limits of this connection, before anything is read.
    fn apply_options(&mut self, options: ConnectionOptions) {
        self.opts = options;
        self.request_decoder
            .set_max_header_list_size(self.opts.max_header_list_size as usize);
        self.decoder
            .set_max_frame_size(self.opts.max_frame_size as usize);
        // Resolved CONTINUATION-flood limit (CVE-2024-27919); `Http2Options`
        // already applies the safe default when none was configured.
        self.max_continuation_frames = options.max_continuation_frames;
        let now = Instant::now();
        self.local_resets = options
            .max_local_error_reset_streams
            .map(|burst| RateBudget::for_resets(burst, now));
        self.unanswered_resets = options
            .max_pending_accept_reset_streams
            .map(|burst| RateBudget::for_resets(burst, now));
    }

    /// Drives a connection that never serves requests: the preface
    /// handshake, SETTINGS/PING maintenance and error handling, but no
    /// request dispatch (any request stream is refused).
    ///
    /// Equivalent to [`Connection::handle`] with a handler that never
    /// completes; kept for tests and for callers that only want the
    /// connection-level behavior.
    ///
    /// # Errors
    ///
    /// As for [`Connection::handle`].
    #[inline]
    pub async fn drive(self) -> std::io::Result<()> {
        self.handle(
            Arc::new(|_| std::future::pending::<Result<Response<Incoming>, std::io::Error>>()),
            ConnectionOptions::default(),
        )
        .await
    }

    /// Serves requests to completion: peer EOF, GOAWAY received,
    /// preface timeout, or an unrecoverable protocol error.
    ///
    /// Each decoded request starts a stream task running `request_fn`
    /// (a clone-free sequential borrow: the loop owns the closure for
    /// the connection's lifetime). Responses are framed onto the wire
    /// by this task as the stream tasks emit them.
    ///
    /// # Errors
    ///
    /// Fails when reading or writing fails, and when either endpoint has broken
    /// the protocol.
    #[inline]
    pub async fn handle<F, Fut, ResB, ResBE, ResE>(
        mut self,
        request_fn: Arc<F>,
        options: ConnectionOptions,
    ) -> std::io::Result<()>
    where
        F: Fn(Request<Incoming>) -> Fut + 'static,
        Fut: Future<Output = Result<Response<ResB>, ResE>> + 'static,
        ResB: Body<Data = Bytes, Error = ResBE> + Unpin + 'static,
        ResBE: std::error::Error + 'static,
        ResE: std::error::Error + 'static,
    {
        let result = match self.serve(request_fn, options).await {
            Err(error) if self.is_shutdown_of_unused(&error) => Ok(()),
            result => result,
        };
        self.report_unreported();
        result
    }

    async fn serve<F, Fut, ResB, ResBE, ResE>(
        &mut self,
        request_fn: Arc<F>,
        options: ConnectionOptions,
    ) -> std::io::Result<()>
    where
        F: Fn(Request<Incoming>) -> Fut + 'static,
        Fut: Future<Output = Result<Response<ResB>, ResE>> + 'static,
        ResB: Body<Data = Bytes, Error = ResBE> + Unpin + 'static,
        ResBE: std::error::Error + 'static,
        ResE: std::error::Error + 'static,
    {
        self.apply_options(options);
        let shutdown = self.shutdown.clone();
        let preface = {
            let mut read_preface = pin!(self.read_preface().fuse());
            let mut shutdown = pin!(cancelled(shutdown).fuse());
            futures_util::select_biased! {
                preface = read_preface => preface?,
                () = shutdown => None,
            }
        };
        match preface {
            // Preface timeout, or a shutdown before the client has said anything: close quietly
            None => return Ok(()),
            Some(false) => {
                // Invalid preface: connection error PROTOCOL_ERROR
                // (RFC 9113 Section 3.4), then close.
                self.goaway(Reason::ProtocolError, b"invalid connection preface");
                self.flush().await?;
                return Err(self
                    .first_error
                    .take()
                    .unwrap_or_else(|| std::io::Error::other("invalid connection preface")));
            }
            Some(true) => {}
        }

        self.write_server_preface();
        self.flush().await?;
        self.exchange_frames(&request_fn).await
    }

    /// Whether `error` only says that the client has closed a connection without
    /// requests, as the GOAWAY of a graceful shutdown asks it to.
    fn is_shutdown_of_unused(&self, error: &std::io::Error) -> bool {
        self.streams.is_empty()
            && !self.closing
            && !matches!(self.graceful_shutdown, GracefulShutdown::NotStarted)
            && is_disconnect(error.kind())
    }

    /// Reads and writes frames until the connection has to end, and ends it.
    async fn exchange_frames<F, Fut, ResB, ResBE, ResE>(
        &mut self,
        request_fn: &Arc<F>,
    ) -> std::io::Result<()>
    where
        F: Fn(Request<Incoming>) -> Fut + 'static,
        Fut: Future<Output = Result<Response<ResB>, ResE>> + 'static,
        ResB: Body<Data = Bytes, Error = ResBE> + Unpin + 'static,
        ResBE: std::error::Error + 'static,
        ResE: std::error::Error + 'static,
    {
        let wake_rx = self.wake_rx.clone();
        // Seed the output buffers modestly instead of pre-reserving tens
        // of kilobytes: typical responses are far smaller than
        // `max_frame_size`, and both buffers grow geometrically on demand.
        // Pre-reserving 64 KiB + `max_frame_size` per connection showed up
        // as ~65 MiB at 1000 connections in heap profiles.
        self.out.reserve(8 * 1024);
        self.frame_buffer.reserve(1024);

        let mut buf = [0u8; 8192];
        let mut wake_rx_drain = Vec::new();
        let mut close = false;
        let mut idle_timer = None;
        let mut stall_timer = None;
        while !(close || (self.opens_no_streams() && self.streams.is_empty())) {
            let ping_timeout = match &mut self.graceful_shutdown {
                GracefulShutdown::Announced { ping_timeout } => Some(ping_timeout),
                GracefulShutdown::NotStarted | GracefulShutdown::Draining { .. } => None,
            };
            let mut wake_recv = pin!(wake_rx.recv().fuse());
            let mut read = pin!(tokio::io::AsyncReadExt::read(&mut self.io, &mut buf).fuse());
            // Stack-pinned on purpose: boxing this future heap-allocated
            // once per loop iteration in heap profiles.
            let mut shutdown_fut = pin!(cancelled(self.shutdown.clone()).fuse());
            // Runs while no stream is open. PING and other frames don't stop
            // it, so a client can't hold a connection that it doesn't use.
            if !self.streams.is_empty() || ping_timeout.is_some() {
                idle_timer = None;
            } else if idle_timer.is_none() {
                idle_timer = self.opts.idle_timeout.map(zincio::time::sleep);
            }
            let mut idle = Elapsed(idle_timer.as_mut()).fuse();
            let mut ping_timed_out = Elapsed(ping_timeout).fuse();
            // Stays armed between requests, which is cheaper than a new one for
            // each of them.
            if stall_timer.is_none() && !self.streams.is_empty() {
                stall_timer = self
                    .opts
                    .stream_write_timeout
                    .map(|timeout| zincio::time::sleep(timeout / STALL_CHECKS));
            }
            let mut stall_check_due = Elapsed(stall_timer.as_mut()).fuse();
            let block_timeout = self
                .open_block
                .as_mut()
                .and_then(|open| open.timeout.as_mut());
            let mut block_timed_out = Elapsed(block_timeout).fuse();
            let mut has_more = ReadyIf(self.schedule.has_more).fuse();

            futures_util::select! {
                () = block_timed_out => {
                    self.goaway(Reason::CompressionError, b"field block timeout");
                    close = true;
                    self.drain_outbound();
                    self.flush().await?;
                }
                n = read => {
                    let n = match n {
                        Ok(n) => n,
                        Err(e) if self.streams.is_empty() && is_disconnect(e.kind()) => {
                            // Connection abruptly closed while idle (no streams)...
                            return Ok(())
                        }
                        Err(e) => Err(e)?
                    };
                    if n == 0 {
                        break; // peer closed; nothing more to say
                    }
                    #[expect(
                        clippy::indexing_slicing,
                        reason = "`read` returns how much of `buf` it filled"
                    )]
                    self.decoder.extend(&buf[..n]);
                    close = self.process_frames(request_fn).await?;
                    self.drain_outbound();
                    self.flush().await?;
                }
                _ = wake_recv => {
                    // A stream task parked on a full channel; drain it.

                    // But first, drain the wake notifications to prevent busy looping
                    let _drained = wake_rx.drain_into(&mut wake_rx_drain);
                    wake_rx_drain.clear();
                    self.drain_outbound();
                    self.flush().await?;
                }
                // In between, a request or a priority may have come that goes first.
                () = has_more => {
                    self.drain_outbound();
                    self.flush().await?;
                }
                () = shutdown_fut => {
                    self.begin_graceful_shutdown();
                    // A wake may have arrived together with the signal. Its
                    // receiver is dropped with this iteration.
                    self.drain_outbound();
                    self.flush().await?;
                }
                () = stall_check_due => {
                    stall_timer = None;
                    self.reset_stalled_streams();
                    // As for the shutdown below: a wake may be lost with this
                    // iteration.
                    self.drain_outbound();
                    self.flush().await?;
                }
                () = idle => {
                    // A request may be on its way.
                    self.begin_graceful_shutdown();
                    self.flush().await?;
                }
                () = ping_timed_out => {
                    self.drain_after_shutdown();
                    // As for the shutdown above: a wake may be lost.
                    self.drain_outbound();
                    self.flush().await?;
                }
            }
        }
        self.finish().await
    }

    /// Writes what is left to say. Fails with the first protocol error of the
    /// connection, if there was one.
    async fn finish(&mut self) -> std::io::Result<()> {
        self.flush().await?;
        if let Some(error) = self.first_error.take() {
            return Err(error);
        }
        if self.opens_no_streams() {
            self.linger().await;
        }
        Ok(())
    }

    /// Writes our connection preface: SETTINGS announcing our flow-control
    /// windows, frame/header limits and concurrency (RFC 9113 Sections 3.4 and
    /// 6.5.2), and the credit of the connection.
    fn write_server_preface(&mut self) {
        self.writer.write_settings(
            &mut self.out,
            &[
                Setting {
                    id: 0x03,
                    value: self.opts.max_concurrent_streams,
                },
                Setting {
                    id: 0x04,
                    value: self.opts.initial_stream_window_size,
                },
                Setting {
                    id: 0x05,
                    value: self.opts.max_frame_size,
                },
                Setting {
                    id: 0x06,
                    value: self.opts.max_header_list_size,
                },
                Setting {
                    id: 0x08,
                    value: u32::from(self.opts.enable_connect_protocol),
                },
                Setting {
                    id: SETTINGS_NO_RFC7540_PRIORITIES,
                    value: 1,
                },
            ],
        );
        let window = self
            .opts
            .initial_connection_window_size
            .max(DEFAULT_CONNECTION_WINDOW_SIZE);
        if window > DEFAULT_CONNECTION_WINDOW_SIZE {
            self.writer.write_window_update(
                &mut self.out,
                0,
                window - DEFAULT_CONNECTION_WINDOW_SIZE,
            );
        }
        self.credits = Arc::new(Credits::new(window, self.wake_tx.clone()));
    }

    /// Ends a connection the peer may still be writing to (after a GOAWAY
    /// either way): our side closes, then what the peer still sends is read
    /// and dropped until it closes too, for [`LINGER`] at most. Closing with
    /// unread data makes the kernel reset the connection, and the peer may
    /// then lose our last frames (nginx's lingering close).
    async fn linger(&mut self) {
        let mut buf = [0u8; 4096];
        // Either way the connection is closed next, so no outcome matters.
        let _in_time = zincio::time::timeout(LINGER, async {
            let _shut_down = tokio::io::AsyncWriteExt::shutdown(&mut self.io).await;
            while let Ok(1..) = tokio::io::AsyncReadExt::read(&mut self.io, &mut buf).await {}
        })
        .await;
    }

    /// Reads the 24-octet client preface.
    ///
    /// Returns `Ok(None)` on timeout (the connection closes quietly, as
    /// answering a peer that never spoke is meaningless), `Ok(Some(
    /// true))` on a match, and `Ok(Some(false))` when the peer sent
    /// something else (the caller answers with GOAWAY).
    #[inline]
    async fn read_preface(&mut self) -> std::io::Result<Option<bool>> {
        let mut magic = [0u8; CLIENT_PREFACE.len()];
        match self.preface_timeout {
            Some(timeout) => {
                match zincio::time::timeout(
                    timeout,
                    tokio::io::AsyncReadExt::read_exact(&mut self.io, &mut magic),
                )
                .await
                {
                    Ok(result) => {
                        result?;
                    }
                    Err(_elapsed) => return Ok(None),
                }
            }
            None => {
                tokio::io::AsyncReadExt::read_exact(&mut self.io, &mut magic).await?;
            }
        }
        Ok(Some(magic == CLIENT_PREFACE))
    }

    /// Whether `frame` may come now: the first one has to be the SETTINGS frame
    /// of the client's preface, which is not an acknowledgement.
    #[inline]
    const fn check_client_preface(&mut self, frame: &Frame) -> bool {
        if matches!(frame, Frame::Settings { ack: false, .. }) {
            self.client_preface = ClientPreface::Complete;
        }
        matches!(self.client_preface, ClientPreface::Complete)
    }

    /// Decodes and handles every frame currently buffered. Returns
    /// `Ok(true)` when the connection should end at once (an error we
    /// answered with GOAWAY); a peer's GOAWAY only sets `peer_goaway`.
    #[inline]
    async fn process_frames<F, Fut, ResB, ResBE, ResE>(
        &mut self,
        request_fn: &Arc<F>,
    ) -> std::io::Result<bool>
    where
        F: Fn(Request<Incoming>) -> Fut + 'static,
        Fut: Future<Output = Result<Response<ResB>, ResE>> + 'static,
        ResB: Body<Data = Bytes, Error = ResBE> + Unpin + 'static,
        ResBE: std::error::Error + 'static,
        ResE: std::error::Error + 'static,
    {
        loop {
            let frame = match self.decoder.next_frame() {
                Ok(Some(frame)) => frame,
                Ok(None) => return Ok(false),
                Err(error) => {
                    // Frame-level violation: GOAWAY with the code the
                    // codec determined (RFC 9113 Sections 6.10, 6.5.2),
                    // then close.
                    self.goaway(error.reason, b"frame error");
                    self.flush().await?;
                    return Ok(true);
                }
            };
            if !self.check_client_preface(&frame) {
                self.goaway(Reason::ProtocolError, b"no SETTINGS after the preface");
                self.flush().await?;
                return Ok(true);
            }
            let mut completed = None;
            match frame {
                Frame::Settings {
                    ack: false,
                    settings,
                } => {
                    // DATA that a larger window lets go comes after the ACK, from
                    // which the peer counts the new window.
                    self.apply_peer_settings(&settings);
                    self.writer.write_settings_ack(&mut self.out);
                }
                Frame::Settings { ack: true, .. } => self.handle_settings_ack(),
                Frame::Ping {
                    ack: false,
                    payload,
                } => {
                    self.writer.write_ping_ack(&mut self.out, &payload);
                }
                Frame::Ping { ack: true, payload } => {
                    if payload == SHUTDOWN_PING {
                        self.drain_after_shutdown();
                    }
                }
                // Read on: what came with it is answered, and the streams it
                // leaves run to their end.
                Frame::GoAway { .. } => {
                    self.peer_goaway = true;
                    self.drain_after_shutdown();
                }
                Frame::Headers {
                    stream_id,
                    end_stream,
                    end_headers,
                    block,
                    ..
                } => {
                    completed =
                        self.handle_headers_frame(stream_id, end_stream, end_headers, block);
                }
                Frame::Continuation {
                    stream_id,
                    end_headers,
                    block,
                } => {
                    completed = self.handle_continuation(stream_id, end_headers, &block);
                }
                Frame::Data {
                    stream_id,
                    end_stream,
                    data,
                    padding,
                } => {
                    self.handle_data_frame(stream_id, end_stream, data, octets(padding));
                }
                Frame::Reset {
                    stream_id,
                    error_code,
                } => {
                    self.handle_reset_frame(stream_id, error_code);
                }
                Frame::PriorityUpdate {
                    prioritized_stream_id,
                    value,
                } => {
                    self.handle_priority_update(prioritized_stream_id, &value);
                    self.count_ignored_frame();
                }
                Frame::Priority { .. } | Frame::Unknown { .. } => self.count_ignored_frame(),
                Frame::WindowUpdate {
                    stream_id,
                    increment,
                } => {
                    self.handle_window_update(stream_id, increment);
                    self.count_ignored_frame();
                }
                Frame::PushPromise { .. } => {
                    self.goaway(Reason::ProtocolError, b"push promise to server");
                }
            }
            if let Some(block) = completed {
                self.finalize_field_block(block, request_fn);
            }
            if self.closing {
                self.flush().await?;
                return Ok(true);
            }
        }
    }
}

/// Whether reading failed because the peer went away.
const fn is_disconnect(error: std::io::ErrorKind) -> bool {
    matches!(
        error,
        std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::UnexpectedEof
    )
}

/// Is ready at once, or never.
struct ReadyIf(bool);

impl Future for ReadyIf {
    type Output = ();

    #[inline]
    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        if self.0 {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

/// Waits for a timer. Without one, this never ends.
struct Elapsed<'a>(Option<&'a mut zincio::time::Sleep>);

impl Future for Elapsed<'_> {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.0
            .as_mut()
            .map_or(Poll::Pending, |timer| Pin::new(&mut **timer).poll(cx))
    }
}

/// Waits for the cancellation of a token. Without one, this never ends.
async fn cancelled(token: Option<CancellationToken>) {
    match token {
        Some(token) => token.cancelled().await,
        None => std::future::pending().await,
    }
}

/// A boxed response body: the handler's body type is erased at the
/// stream boundary so `Connection` stays monomorphic.
struct ConnBody {
    inner: Pin<Box<dyn Body<Data = Bytes, Error = std::io::Error>>>,
}

impl ConnBody {
    #[inline]
    fn new<ResB, ResBE>(body: ResB) -> Self
    where
        ResB: Body<Data = Bytes, Error = ResBE> + Unpin + 'static,
        ResBE: std::error::Error + 'static,
    {
        Self {
            inner: Box::pin(BodyAdapter(Some(Box::pin(body)))),
        }
    }
}

impl Body for ConnBody {
    type Data = Bytes;
    type Error = std::io::Error;

    #[inline]
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        self.inner.as_mut().poll_frame(cx)
    }

    #[inline]
    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

/// Converts any displayable error into an [`io::Error`] without requiring
/// `Send + Sync` (the native connection layer only needs the message, not the
/// source; this keeps the public trait free of `Send`/`Sync` so it works on
/// runtimes such as `zincio` that do not demand them).
#[inline]
fn e2io<E: std::fmt::Display>(e: E) -> std::io::Error {
    #[derive(Debug)]
    struct Msg(String);
    impl std::fmt::Display for Msg {
        #[inline]
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(&self.0)
        }
    }
    impl std::error::Error for Msg {}
    std::io::Error::other(Msg(format!("{e}")))
}

/// Adapts an arbitrary body whose error is not `io::Error` into one
/// that is (the stream layer only deals in `io::Error`).
struct BodyAdapter<ResB>(Option<Pin<Box<ResB>>>);

impl<ResB, ResBE> Body for BodyAdapter<ResB>
where
    ResB: Body<Data = Bytes, Error = ResBE>,
    ResBE: std::error::Error + 'static,
{
    type Data = Bytes;
    type Error = std::io::Error;

    #[inline]
    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        let Some(inner) = this.0.as_mut() else {
            return Poll::Ready(None);
        };
        match inner.as_mut().poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => Poll::Ready(Some(Ok(frame))),
            Poll::Ready(Some(Err(error))) => Poll::Ready(Some(Err(e2io(error)))),
            Poll::Ready(None) => {
                this.0 = None;
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }

    #[inline]
    fn size_hint(&self) -> http_body::SizeHint {
        self.0
            .as_ref()
            .map_or_else(http_body::SizeHint::default, Body::size_hint)
    }
}

mod handlers;
mod schedule;

#[cfg(test)]
mod tests;
