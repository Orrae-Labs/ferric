use std::time::Duration;

use crate::budget::DEFAULT_UNANSWERED_RESETS;
use crate::h2::codec::{
    DEFAULT_INITIAL_WINDOW_SIZE, DEFAULT_MAX_HEADER_LIST_SIZE, INITIAL_MAX_FRAME_SIZE_SETTING,
};
use crate::h2::connection::{
    DEFAULT_IDLE_TIMEOUT, DEFAULT_STREAM_WRITE_TIMEOUT, DEFAULT_WRITE_TIMEOUT,
};

/// HTTP/2 server configuration.
///
/// Build one with [`Http2Options::default`] and override individual fields
/// with the builder methods, then hand it to [`Http2::new`](crate::Http2::new).
///
/// The window settings
/// ([`initial_stream_window_size`](Http2Options::initial_stream_window_size)
/// and [`initial_connection_window_size`](Http2Options::initial_connection_window_size))
/// bound the request body data that waits for its handler. How fast responses
/// go out is up to the windows of the client.
#[derive(Debug, Clone)]
pub struct Http2Options {
    /// Max time to wait for the client's preface before giving up.
    pub(super) handshake_timeout: Option<Duration>,
    pub(super) header_read_timeout: Option<std::time::Duration>,
    /// Send a `100 Continue` response as soon as a request's headers arrive,
    /// before its body has been fully read.
    pub(super) send_continue_response: bool,
    /// Insert a `Date` header into every response when absent.
    pub(super) send_date_header: bool,
    /// Maximum number of concurrent streams the server allows.
    pub(super) max_concurrent_streams: u32,
    /// Initial per-stream flow-control window the server advertises.
    pub(super) initial_stream_window_size: u32,
    /// Connection-level flow-control window the server advertises. `None`
    /// derives it from the window of a stream.
    pub(super) initial_connection_window_size: Option<u32>,
    /// Largest frame payload the server will send or receive.
    pub(super) max_frame_size: u32,
    /// Largest uncompressed header list the server will accept.
    pub(super) max_header_list_size: u32,
    /// Whether to enable Extended CONNECT
    pub(super) enable_connect_protocol: bool,
    /// Close a connection after this long without an open stream
    /// (RFC 9113 Section 9.1). `None` disables the idle timeout.
    pub(super) idle_timeout: Option<Duration>,
    /// Close a connection when the peer takes none of our output for this long.
    pub(super) write_timeout: Option<Duration>,
    pub(super) stream_write_timeout: Option<Duration>,
    /// How many `RST_STREAM` frames this endpoint sends in a burst because of what
    /// the peer did. `None` disables the limit.
    pub(super) max_local_error_reset_streams: Option<usize>,
    /// How many streams may end in a burst before this endpoint produced a final
    /// response for them (CVE-2023-44487 rapid reset). `None` disables the limit.
    pub(super) max_pending_accept_reset_streams: Option<usize>,
    /// Maximum number of frames that may make up a single, not-yet-finalized
    /// header field block (HEADERS or `PUSH_PROMISE` without `END_HEADERS`
    /// followed by CONTINUATION frames). A peer that keeps a field block
    /// open across more frames than this is running a CONTINUATION flood
    /// (CVE-2024-27919 et al.) and the offending stream is reset with
    /// `RST_STREAM` `PROTOCOL_ERROR`. `None` selects a safe default derived
    /// from `max_header_list_size` / `max_frame_size` plus a packing buffer.
    pub(super) max_continuation_frames: Option<usize>,
}

impl Default for Http2Options {
    #[inline]
    fn default() -> Self {
        Self {
            handshake_timeout: Some(Duration::from_secs(10)),
            header_read_timeout: Some(Duration::from_secs(30)),
            send_continue_response: true,
            send_date_header: true,
            max_concurrent_streams: 200,
            initial_stream_window_size: DEFAULT_INITIAL_WINDOW_SIZE,
            initial_connection_window_size: None,
            max_frame_size: INITIAL_MAX_FRAME_SIZE_SETTING,
            max_header_list_size: DEFAULT_MAX_HEADER_LIST_SIZE,
            enable_connect_protocol: false,
            idle_timeout: Some(DEFAULT_IDLE_TIMEOUT),
            write_timeout: Some(DEFAULT_WRITE_TIMEOUT),
            stream_write_timeout: Some(DEFAULT_STREAM_WRITE_TIMEOUT),
            max_local_error_reset_streams: Some(1024),
            max_pending_accept_reset_streams: Some(DEFAULT_UNANSWERED_RESETS),
            max_continuation_frames: None,
        }
    }
}

impl Http2Options {
    /// Sets the maximum time to wait for a client to send the HTTP/2
    /// preface before aborting the connection.
    #[inline]
    #[must_use]
    pub const fn handshake_timeout(mut self, handshake_timeout: Option<Duration>) -> Self {
        self.handshake_timeout = handshake_timeout;
        self
    }

    /// Sets the timeout for reading the complete request head.
    ///
    /// If the client does not send a full set of request headers within this
    /// duration the connection is closed, since it can't go on without them.
    /// Pass `None` to disable the timeout entirely. Defaults to **30 seconds**.
    #[inline]
    #[must_use]
    pub const fn header_read_timeout(mut self, header_read_timeout: Option<Duration>) -> Self {
        self.header_read_timeout = header_read_timeout;
        self
    }

    /// Sends `100 Continue` responses automatically when a request has a body.
    ///
    /// Defaults to `true`.
    #[inline]
    #[must_use]
    pub const fn send_continue_response(mut self, send_continue_response: bool) -> Self {
        self.send_continue_response = send_continue_response;
        self
    }

    /// Inserts a `Date` header into responses that lack one.
    ///
    /// Defaults to `true`.
    #[inline]
    #[must_use]
    pub const fn send_date_header(mut self, send_date_header: bool) -> Self {
        self.send_date_header = send_date_header;
        self
    }

    /// Sets the maximum number of concurrent streams allowed on a connection.
    ///
    /// Defaults to `200`.
    #[inline]
    #[must_use]
    pub const fn max_concurrent_streams(mut self, max_concurrent_streams: u32) -> Self {
        self.max_concurrent_streams = max_concurrent_streams;
        self
    }

    /// Sets the initial per-stream flow-control window size advertised to the
    /// client: how much of a request body may wait for its handler. With `0`,
    /// clients can't send request bodies. Defaults to `262_144`.
    #[inline]
    #[must_use]
    pub const fn initial_stream_window_size(mut self, initial_stream_window_size: u32) -> Self {
        self.initial_stream_window_size = initial_stream_window_size;
        self
    }

    /// Sets the connection-level flow-control window size: how much of all
    /// request bodies of a connection together may wait for their handlers. It
    /// is `65_535` at least (RFC 9113 Section 6.9.2). Defaults to four times
    /// the window of a stream, and to `4_194_304` at least.
    #[inline]
    #[must_use]
    pub const fn initial_connection_window_size(
        mut self,
        initial_connection_window_size: u32,
    ) -> Self {
        self.initial_connection_window_size = Some(initial_connection_window_size);
        self
    }

    /// Sets the maximum frame size the server will send or receive.
    /// Defaults to the RFC 9113 default (`16_384`); must not exceed
    /// `2^24 - 1`.
    #[inline]
    #[must_use]
    pub const fn max_frame_size(mut self, max_frame_size: u32) -> Self {
        self.max_frame_size = max_frame_size;
        self
    }

    /// Sets the maximum size of an uncompressed header list the server will
    /// accept, announced as `SETTINGS_MAX_HEADER_LIST_SIZE`. Each field counts
    /// its name, its value and 32 octets more (RFC 9113 Section 6.5.2). A
    /// request over the limit is reset. The connection is closed when the
    /// compressed form exceeds the limit by more than 16 KiB. A list has at
    /// most 1000 fields, whatever the limit. Defaults to `16_384`.
    #[inline]
    #[must_use]
    pub const fn max_header_list_size(mut self, max_header_list_size: u32) -> Self {
        self.max_header_list_size = max_header_list_size;
        self
    }

    /// Sets whether to enable the Extended CONNECT protocol, allowing for
    /// example for tunneling `WebSockets` over HTTP/2. Defaults to `false`.
    #[inline]
    #[must_use]
    pub const fn enable_connect_protocol(mut self, enable: bool) -> Self {
        self.enable_connect_protocol = enable;
        self
    }

    /// Sets how long a connection may stay without an open stream. After that it
    /// is closed with GOAWAY `NO_ERROR` (RFC 9113 Section 9.1). Frames that
    /// don't open a stream, such as PING, make no difference, and neither does
    /// how long a request takes. Pass `None` to disable the timeout. Defaults to
    /// **60 seconds**.
    #[inline]
    #[must_use]
    pub const fn idle_timeout(mut self, idle_timeout: Option<Duration>) -> Self {
        self.idle_timeout = idle_timeout;
        self
    }

    /// Sets how long the client may take none of the output that waits for it
    /// before the connection is closed. A download that is slow, or paused by
    /// its flow-control window, is not affected. Pass `None` to disable the
    /// timeout. Defaults to **60 seconds**.
    #[inline]
    #[must_use]
    pub const fn write_timeout(mut self, write_timeout: Option<Duration>) -> Self {
        self.write_timeout = write_timeout;
        self
    }

    /// Sets how long a response may wait for the client to open its flow-control
    /// window. After that, the stream is reset with `CANCEL`. Any progress starts
    /// the time again. Tunnels, and handlers that have nothing to send, are not
    /// affected. Pass `None` to disable the timeout. Defaults to **5 minutes**.
    #[inline]
    #[must_use]
    pub const fn stream_write_timeout(mut self, stream_write_timeout: Option<Duration>) -> Self {
        self.stream_write_timeout = stream_write_timeout;
        self
    }

    /// Sets how many `RST_STREAM` frames the server sends in a burst because of
    /// what the client did: malformed requests, streams above the limit, or
    /// frames on closed streams. The budget refills by up to 33 a second, so it
    /// doesn't limit how long a connection lives. A client that exceeds it is
    /// disconnected with GOAWAY `ENHANCE_YOUR_CALM`. `None` disables the limit.
    /// Defaults to `Some(1024)`.
    #[inline]
    #[must_use]
    pub const fn max_local_error_reset_streams(mut self, max: Option<usize>) -> Self {
        self.max_local_error_reset_streams = max;
        self
    }

    /// Sets how many requests may end in a burst before their response started,
    /// because the client cancelled them (rapid reset, CVE-2023-44487) or broke
    /// the protocol on them. The budget refills by up to 33 a second, so it
    /// doesn't limit how long a connection lives. A client that exceeds it is
    /// disconnected with GOAWAY `ENHANCE_YOUR_CALM`. `None` disables the limit.
    /// Defaults to `Some(1000)`.
    #[inline]
    #[must_use]
    pub const fn max_pending_accept_reset_streams(mut self, max: Option<usize>) -> Self {
        self.max_pending_accept_reset_streams = max;
        self
    }

    /// Sets the maximum number of frames that may compose a single header
    /// field block that has not yet been terminated by `END_HEADERS`. A field
    /// block is opened by a HEADERS (or `PUSH_PROMISE`) frame without
    /// `END_HEADERS` and continued by CONTINUATION frames. When a peer keeps
    /// one open past this many frames, it is a CONTINUATION flood and the
    /// connection is closed with `COMPRESSION_ERROR`.
    ///
    /// `None` (the default) computes a safe bound automatically: the
    /// longest field block that is decoded (`max_header_list_size` and 256 KiB)
    /// in frames of 16 KiB, plus a ~20% packing buffer and 10 frames. This is
    /// enough for any honestly-packed header block while catching floods
    /// that never close the block.
    ///
    /// Defaults to `None`.
    #[inline]
    #[must_use]
    pub const fn max_continuation_frames(mut self, max: Option<usize>) -> Self {
        self.max_continuation_frames = max;
        self
    }
}
