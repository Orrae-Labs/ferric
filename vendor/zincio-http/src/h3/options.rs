//! Configuration options for the native HTTP/3 connection driver.

use crate::budget::DEFAULT_UNANSWERED_RESETS;
use crate::h3::settings::LocalSettings;

/// Configuration options for the HTTP/3 connection handler.
///
/// Use the builder-style methods to customise behaviour, then pass the finished
/// value to [`Http3::new`](super::Http3::new).
///
/// # Examples
///
/// ```rust,ignore
/// let options = Http3Options::default()
///     .handshake_timeout(Some(std::time::Duration::from_secs(10)))
///     .accept_timeout(Some(std::time::Duration::from_secs(60)));
/// ```
pub struct Http3Options {
    pub(super) local_settings: LocalSettings,
    pub(super) accept_timeout: Option<std::time::Duration>,
    pub(super) handshake_timeout: Option<std::time::Duration>,
    pub(super) header_read_timeout: Option<std::time::Duration>,
    pub(super) write_timeout: Option<std::time::Duration>,
    pub(super) send_continue_response: bool,
    pub(super) send_date_header: bool,
    pub(super) max_local_error_reset_streams: Option<usize>,
    pub(super) max_pending_accept_reset_streams: Option<usize>,
}

impl Http3Options {
    /// Creates a new `Http3Options` with the following defaults:
    ///
    /// | Option | Default |
    /// |---|---|
    /// | `accept_timeout` | 30 seconds |
    /// | `handshake_timeout` | 30 seconds |
    /// | `header_read_timeout` | 30 seconds |
    /// | `write_timeout` | 5 minutes |
    /// | `send_continue_response` | `true` |
    /// | `send_date_header` | `true` |
    /// | `qpack_max_table_capacity` | `0` (RFC 9204 default) |
    /// | `qpack_blocked_streams` | `0` (RFC 9204 default) |
    /// | `max_field_section_size` | 65,536 |
    /// | `enable_connect_protocol` | `false` |
    /// | `max_local_error_reset_streams` | `1024` |
    /// | `max_pending_accept_reset_streams` | `1000` |
    ///
    /// The QPACK/limit settings are advertised to the peer in this
    /// endpoint's SETTINGS frame and bound its codecs: the decoder's
    /// dynamic-table capacity and blocked-stream budget come from
    /// `qpack_max_table_capacity` and `qpack_blocked_streams`; the peer's
    /// encoder is limited by them in turn. `max_field_section_size` bounds
    /// how large a field section this endpoint will accept.
    #[inline]
    #[must_use]
    pub fn new() -> Self {
        Self {
            local_settings: LocalSettings::default(),
            accept_timeout: Some(std::time::Duration::from_secs(30)),
            handshake_timeout: Some(std::time::Duration::from_secs(30)),
            header_read_timeout: Some(std::time::Duration::from_secs(30)),
            write_timeout: Some(std::time::Duration::from_secs(300)),
            send_continue_response: true,
            send_date_header: true,
            max_local_error_reset_streams: Some(1024),
            max_pending_accept_reset_streams: Some(DEFAULT_UNANSWERED_RESETS),
        }
    }

    /// Sets the maximum dynamic-table capacity this endpoint will grant the
    /// peer's QPACK encoder via `SETTINGS_QPACK_MAX_TABLE_CAPACITY` (RFC
    /// 9204 Section 5).
    ///
    /// This is also the capacity this endpoint's own QPACK decoder uses. It
    /// must not exceed 2^30 - 1. Defaults to **`0`** (no dynamic table).
    #[inline]
    #[must_use]
    pub const fn qpack_max_table_capacity(mut self, capacity: u64) -> Self {
        self.local_settings.qpack_max_table_capacity = capacity;
        self
    }

    /// Sets how many field sections this endpoint will keep blocked while
    /// waiting for dynamic-table entries via
    /// `SETTINGS_QPACK_BLOCKED_STREAMS` (RFC 9204 Section 5).
    ///
    /// Defaults to **`0`**.
    #[inline]
    #[must_use]
    pub const fn qpack_blocked_streams(mut self, max: u64) -> Self {
        self.local_settings.qpack_blocked_streams = max;
        self
    }

    /// Sets the maximum field-section size this endpoint will accept via
    /// `SETTINGS_MAX_FIELD_SECTION_SIZE` (RFC 9114 Section 7.2.4.1).
    ///
    /// The size of a field section is the sum of its fields' name and value
    /// lengths plus 32 bytes per field (RFC 9114 Section 4.2.2), and the
    /// budget applies to a stream's field sections as a whole (request
    /// headers and trailers).
    ///
    /// Pass `None` for unlimited (the RFC default). The number of fields a
    /// section may carry is capped either way, so a section always costs a
    /// bounded amount of memory.
    #[inline]
    #[must_use]
    pub const fn max_field_section_size(mut self, max: Option<u64>) -> Self {
        self.local_settings.max_field_section_size = max;
        self
    }

    /// Advertises support for the Extended CONNECT method via
    /// `SETTINGS_ENABLE_CONNECT_PROTOCOL` (RFC 9114 Section 7.2.4.1).
    ///
    /// Defaults to **`false`**.
    #[inline]
    #[must_use]
    pub const fn enable_connect_protocol(mut self, enable: bool) -> Self {
        self.local_settings.enable_connect_protocol = enable;
        self
    }

    /// Offers WebTransport (draft-ietf-webtrans-http3-17, and draft-ietf-webtrans-http3-02,
    /// which browsers use), which extended CONNECT is a part of. A `CONNECT` request that
    /// [`is_webtransport`] then has a [`WebTransportOffer`] in its extensions. A client can
    /// have one session at a time.
    ///
    /// Defaults to **`false`**.
    ///
    /// [`is_webtransport`]: crate::is_webtransport
    /// [`WebTransportOffer`]: crate::WebTransportOffer
    #[inline]
    #[must_use]
    pub const fn webtransport(mut self, enable: bool) -> Self {
        self.local_settings.webtransport = enable;
        if enable {
            self.local_settings.enable_connect_protocol = true;
        }
        self
    }

    /// Sets the timeout for waiting on the next accepted HTTP/3 request
    /// resolver.
    ///
    /// If no new request arrives before this duration, the connection is
    /// gracefully shut down and the handler returns a timeout error.
    /// Pass `None` to disable this timeout. Defaults to **30 seconds**.
    #[inline]
    #[must_use]
    pub const fn accept_timeout(mut self, timeout: Option<std::time::Duration>) -> Self {
        self.accept_timeout = timeout;
        self
    }

    /// Sets the timeout for the initial HTTP/3 connection setup (QUIC
    /// handshake and stream setup).
    ///
    /// If the setup does not complete within this duration, the handler
    /// returns an I/O timeout error. Pass `None` to disable this timeout.
    /// Defaults to **30 seconds**.
    #[inline]
    #[must_use]
    pub const fn handshake_timeout(mut self, timeout: Option<std::time::Duration>) -> Self {
        self.handshake_timeout = timeout;
        self
    }

    /// Sets the timeout for reading the complete request head.
    ///
    /// If the client does not send a full set of request headers within this
    /// duration the HTTP/2 stream is closed with `RST_STREAM`.
    /// Pass `None` to disable the timeout entirely. Defaults to **30 seconds**.
    #[inline]
    #[must_use]
    pub const fn header_read_timeout(mut self, timeout: Option<std::time::Duration>) -> Self {
        self.header_read_timeout = timeout;
        self
    }

    /// Sets how long a response may wait for the client to open its flow-control
    /// window. After that, the stream is reset with `H3_REQUEST_CANCELLED`. Any
    /// progress starts the time again. Tunnels, and handlers that have nothing to
    /// send, are not affected. Pass `None` to disable the timeout. Defaults to
    /// **5 minutes**.
    #[inline]
    #[must_use]
    pub const fn write_timeout(mut self, timeout: Option<std::time::Duration>) -> Self {
        self.write_timeout = timeout;
        self
    }

    /// Controls whether a `100 Continue` interim response is sent when a
    /// request contains an `Expect: 100-continue` header.
    ///
    /// Defaults to **`true`**.
    #[inline]
    #[must_use]
    pub const fn send_continue_response(mut self, send: bool) -> Self {
        self.send_continue_response = send;
        self
    }

    /// Controls whether a `Date` header is automatically added to every
    /// response.
    ///
    /// The value is cached and refreshed at most once per second.
    /// Defaults to **`true`**.
    #[inline]
    #[must_use]
    pub const fn send_date_header(mut self, send: bool) -> Self {
        self.send_date_header = send;
        self
    }

    /// Sets how many streams the server resets in a burst because the client
    /// sent a malformed request or no complete one in time (RFC 9114
    /// Section 10.5). The budget refills by up to 33 a second, so it doesn't
    /// limit how long a connection lives. A client that exceeds it is
    /// disconnected with `H3_EXCESSIVE_LOAD`. `None` disables the limit.
    /// Defaults to `Some(1024)`.
    #[inline]
    #[must_use]
    pub const fn max_local_error_reset_streams(mut self, max: Option<usize>) -> Self {
        self.max_local_error_reset_streams = max;
        self
    }

    /// Sets how many requests may end in a burst before their response started,
    /// because the client cancelled them (rapid reset) or their body was
    /// malformed (RFC 9114 Section 10.5). The budget refills by up to 33 a
    /// second, so it doesn't limit how long a connection lives. A client that
    /// exceeds it is disconnected with `H3_EXCESSIVE_LOAD`. `None` disables the
    /// limit. Defaults to `Some(1000)`.
    #[inline]
    #[must_use]
    pub const fn max_pending_accept_reset_streams(mut self, max: Option<usize>) -> Self {
        self.max_pending_accept_reset_streams = max;
        self
    }
}

impl Default for Http3Options {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}
