/// Configuration options for the HTTP/1.x connection handler.
///
/// Use the builder-style methods to customise behaviour, then pass the finished
/// value to [`Http1::new`](super::Http1::new).
///
/// # Examples
///
/// ```rust,ignore
/// let options = Http1Options::new()
///     .max_header_size(8192)
///     .send_date_header(false)
///     .header_read_timeout(Some(std::time::Duration::from_secs(10)));
/// ```
#[derive(Debug, Clone)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each one switches a separate feature on or off"
)]
pub struct Http1Options {
    pub(crate) max_header_size: usize,
    pub(crate) max_header_count: usize,
    pub(crate) send_date_header: bool,
    pub(crate) header_read_timeout: Option<std::time::Duration>,
    pub(crate) body_read_timeout: Option<std::time::Duration>,
    pub(crate) write_timeout: Option<std::time::Duration>,
    pub(crate) client_end_timeout: Option<std::time::Duration>,
    pub(crate) close_timeout: Option<std::time::Duration>,
    pub(crate) send_continue_response: bool,
    pub(crate) enable_early_hints: bool,
    pub(crate) enable_vectored_write: bool,
}

impl Http1Options {
    /// Creates a new `Http1Options` with the following defaults:
    ///
    /// | Option | Default |
    /// |---|---|
    /// | `max_header_size` | 16 384 bytes |
    /// | `max_header_count` | 128 |
    /// | `send_date_header` | `true` |
    /// | `header_read_timeout` | 30 seconds |
    /// | `body_read_timeout` | 60 seconds |
    /// | `write_timeout` | 5 minutes |
    /// | `client_end_timeout` | 10 seconds |
    /// | `close_timeout` | 10 seconds |
    /// | `send_continue_response` | `true` |
    /// | `enable_early_hints` | `false` |
    /// | `enable_vectored_write` | `true` |
    #[must_use]
    pub const fn new() -> Self {
        Self {
            max_header_size: 16384,
            max_header_count: 128,
            send_date_header: true,
            header_read_timeout: Some(std::time::Duration::from_secs(30)),
            body_read_timeout: Some(std::time::Duration::from_secs(60)),
            write_timeout: Some(std::time::Duration::from_secs(300)),
            client_end_timeout: Some(std::time::Duration::from_secs(10)),
            close_timeout: Some(std::time::Duration::from_secs(10)),
            send_continue_response: true,
            enable_early_hints: false,
            enable_vectored_write: true,
        }
    }

    /// Sets the maximum number of bytes that may be read while parsing the
    /// request head (status line + headers).
    ///
    /// Requests whose head exceeds this limit are rejected with an
    /// `InvalidData` I/O error. Defaults to **16 384** bytes.
    #[must_use]
    pub const fn max_header_size(mut self, size: usize) -> Self {
        self.max_header_size = size;
        self
    }

    /// Sets the maximum number of headers that will be parsed per request.
    ///
    /// Headers beyond this count are silently ignored by the underlying
    /// `httparse` parser. Defaults to **128**.
    #[must_use]
    pub const fn max_header_count(mut self, count: usize) -> Self {
        self.max_header_count = count;
        self
    }

    /// Controls whether a `Date` header is automatically added to every
    /// response.
    ///
    /// The value is cached and refreshed at most once per second.
    /// Defaults to **`true`**.
    #[must_use]
    pub const fn send_date_header(mut self, send: bool) -> Self {
        self.send_date_header = send;
        self
    }

    /// Controls whether vectored I/O (`write_vectored`) is used when writing
    /// responses.
    ///
    /// When the underlying stream does not support vectored writes the
    /// implementation falls back to a flattened `write` regardless of this
    /// setting. Defaults to **`true`**.
    #[must_use]
    pub const fn enable_vectored_write(mut self, enable: bool) -> Self {
        self.enable_vectored_write = enable;
        self
    }

    /// Sets the timeout for reading the complete request head.
    ///
    /// If the client does not send a full set of request headers within this
    /// duration the connection is closed with a `408 Request Timeout` response,
    /// or without a response if the client has not sent anything.
    /// Pass `None` to disable the timeout entirely. Defaults to **30 seconds**.
    #[must_use]
    pub const fn header_read_timeout(mut self, timeout: Option<std::time::Duration>) -> Self {
        self.header_read_timeout = timeout;
        self
    }

    /// Sets how long the client may pause while it sends a request body.
    ///
    /// The time starts again whenever something arrives, so it does not limit how long an upload
    /// takes. It does not run while the request handler has not taken what arrived before, nor
    /// while the client waits for `100 Continue`. After it, the request is refused with
    /// `408 Request Timeout`, or the connection ends if the response has begun. Pass `None` to
    /// disable the timeout. Defaults to **60 seconds**.
    #[must_use]
    pub const fn body_read_timeout(mut self, timeout: Option<std::time::Duration>) -> Self {
        self.body_read_timeout = timeout;
        self
    }

    /// Sets how long the client may take no byte of a response that is ready to be sent,
    /// `100 Continue` and early hints included.
    ///
    /// The time starts again whenever the stream takes something, so it limits neither how long
    /// a download takes nor how long the request handler takes. After it, the connection ends.
    /// Pass `None` to disable the timeout. Defaults to **5 minutes**: the operating system
    /// may take nothing for a while although the client reads slowly.
    #[must_use]
    pub const fn write_timeout(mut self, timeout: Option<std::time::Duration>) -> Self {
        self.write_timeout = timeout;
        self
    }

    /// Sets how long the request handler may still take for its response after the client has
    /// stopped sending.
    ///
    /// Such a client may have left, or may only have closed its sending side and wait. Nothing
    /// tells the two apart before a response is sent. After this time, the connection handler
    /// drops the request handler and ends the connection. It does so at once if the client resets
    /// the connection. A response that has begun is not limited. Pass `None` to disable the
    /// timeout. Defaults to **10 seconds**.
    #[must_use]
    pub const fn client_end_timeout(mut self, timeout: Option<std::time::Duration>) -> Self {
        self.client_end_timeout = timeout;
        self
    }

    /// Sets how long the end of a connection may take.
    ///
    /// If the client is still sending, the connection handler reads and drops that until the client
    /// stops, because the client could lose the response otherwise (RFC 9112 section 9.6). With
    /// `None`, it does not read that, and waits for the stream without a limit. Defaults to
    /// **10 seconds**.
    ///
    /// This also limits how long a task can go on reading the body of a request after the response.
    /// Then the body breaks off, and the connection ends.
    #[must_use]
    pub const fn close_timeout(mut self, timeout: Option<std::time::Duration>) -> Self {
        self.close_timeout = timeout;
        self
    }

    /// Disables all timeouts. Without them, a connection does not need the timer of a `zincio`
    /// runtime.
    #[must_use]
    pub const fn without_timeouts(self) -> Self {
        self.header_read_timeout(None)
            .body_read_timeout(None)
            .write_timeout(None)
            .client_end_timeout(None)
            .close_timeout(None)
    }

    /// Controls whether a `100 Continue` interim response is sent when the
    /// request contains an `Expect: 100-continue` header.
    ///
    /// Defaults to **`true`**.
    #[must_use]
    pub const fn send_continue_response(mut self, send: bool) -> Self {
        self.send_continue_response = send;
        self
    }

    /// Controls whether `103 Early Hints` responses can be sent before the
    /// final response.
    ///
    /// When enabled, an `EarlyHints` handle is inserted into each request's
    /// extensions so that the handler can push early hint headers to the client.
    /// Defaults to **`false`**.
    #[must_use]
    pub const fn enable_early_hints(mut self, enable: bool) -> Self {
        self.enable_early_hints = enable;
        self
    }
}

impl Default for Http1Options {
    fn default() -> Self {
        Self::new()
    }
}
