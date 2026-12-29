use bytes::Bytes;
use ferric_core::config::layer::LayeredConfiguration;
use ferric_core::pipeline::Pipeline;
use ferric_http::client_ip::split_unquoted;
use ferric_http::trace_context::TraceId;
use ferric_http::{HttpErrorContext, HttpRequest};
use ferric_observability::{
    CompositeEventSink, Event, EventTraceContext, LogAttributeValue, LogEvent, LogLevel,
    MetricAttributeValue, Parent, SpanLink, TraceAttributeValue, TraceEvent,
};
use http::header::{InvalidHeaderValue, ToStrError};
use http::uri::{InvalidUri, InvalidUriParts};
use http::{HeaderMap, HeaderValue, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use rustc_hash::FxHashMap;
use std::borrow::Cow;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::util::error_pages::generate_default_error_page;

use super::{LOG_TARGET, ResponseBody};

static ERROR_PIPELINE_SPAN_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Removes the header fields that `Connection` names, and those that the version
/// of the request gives no meaning.
///
/// A server must ignore `Upgrade` in an HTTP/1.0 request (RFC 9110 section 7.8),
/// so no module sees it. Its client cannot take a `101`, either.
pub(super) fn remove_connection_fields(request: &mut HttpRequest) {
    ferric_http::connection::remove_connection_fields(request.headers_mut());
    if request.version() <= http::Version::HTTP_10 {
        request.headers_mut().remove(http::header::UPGRADE);
    }
}

#[inline]
pub(super) fn normalize_http2_http3_request(request: &mut HttpRequest) {
    if let Some(authority) = request.uri().authority() {
        let authority_str = authority.as_str();
        // Defense-in-depth: reject empty authority and authority containing control characters
        // to prevent CRLF injection if a non-conformant HTTP/2 parser passes through bad data.
        if !authority_str.is_empty()
            && authority_str
                .bytes()
                .all(|b| b >= 0x20 && b != 0x7F && b != b'\r' && b != b'\n')
        {
            let authority = authority.to_owned();
            let headers = request.headers_mut();
            if let Ok(authority_value) = HeaderValue::from_bytes(authority.as_str().as_bytes()) {
                headers.insert(http::header::HOST, authority_value);
            }
        }
    }

    join_cookies(request.headers_mut());

    // HTTP/2 and HTTP/3 extended CONNECT would be converted to HTTP/1.x Upgrade as well
    let ext_connect_protocol = request.extensions().get::<zincio_http::Protocol>().cloned();
    if let Some(proto) = ext_connect_protocol.and_then(|p| HeaderValue::from_str(p.as_str()).ok())
        && request.method() == http::Method::CONNECT
    {
        request.headers_mut().insert(
            http::header::CONNECTION,
            HeaderValue::from_static("upgrade"),
        );
        request.headers_mut().insert(http::header::UPGRADE, proto);
        *request.method_mut() = http::Method::GET; // HTTP/1.x upgrades would be GET...
    }
}

/// Joins the lines of `Cookie`, which HTTP/2 and HTTP/3 allow a client to split,
/// into the one that everything else expects (RFC 9113 section 8.2.3, RFC 9114
/// section 4.2.1). Cookies can have bytes that are not ASCII.
fn join_cookies(headers: &mut HeaderMap) {
    let lines = headers.get_all(http::header::COOKIE);
    if lines.iter().nth(1).is_none() {
        return;
    }
    let mut is_sensitive = false;
    let mut joined = Vec::new();
    for line in lines {
        if !joined.is_empty() {
            joined.extend_from_slice(b"; ");
        }
        joined.extend_from_slice(line.as_bytes());
        is_sensitive |= line.is_sensitive();
    }
    if let Ok(mut cookies) = HeaderValue::from_maybe_shared(Bytes::from(joined)) {
        cookies.set_sensitive(is_sensitive);
        headers.insert(http::header::COOKIE, cookies);
    }
}

/// Whether a request is an extended CONNECT (RFC 8441), also after it was
/// turned into an upgrade.
pub(super) fn is_extended_connect(request: &HttpRequest) -> bool {
    request
        .extensions()
        .get::<zincio_http::Protocol>()
        .is_some()
}

/// Whether a request asks for a tunnel over HTTP/3, with CONNECT or extended
/// CONNECT.
///
/// FIXME: `zincio-http` 0.4.17 does not end tunnels over HTTP/3 correctly, so
/// Ferric refuses them.
pub(super) fn is_http3_tunnel(request: &HttpRequest) -> bool {
    request.version() == http::Version::HTTP_3
        && (request.method() == http::Method::CONNECT || is_extended_connect(request))
}

/// Why the `Host` header of a request is refused.
#[derive(Debug)]
pub(super) enum HostHeaderError {
    /// An HTTP/2 or HTTP/3 request names no host, neither in `:authority` nor in
    /// `Host`.
    Missing,
    Multiple,
    NotVisibleAscii(ToStrError),
    /// The header, or the authority of the request target, is not
    /// `host[:port]`.
    InvalidAuthority,
    InvalidNormalized(InvalidHeaderValue),
}

impl std::fmt::Display for HostHeaderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Missing => f.write_str("the request has no host"),
            Self::Multiple => f.write_str("Multiple Host headers found"),
            Self::NotVisibleAscii(e) => e.fmt(f),
            Self::InvalidAuthority => f.write_str("the host is not a valid `host[:port]`"),
            Self::InvalidNormalized(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for HostHeaderError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Missing | Self::Multiple | Self::InvalidAuthority => None,
            Self::NotVisibleAscii(e) => e.source(),
            Self::InvalidNormalized(e) => e.source(),
        }
    }
}

/// Whether `authority` is the `uri-host [ ":" port ]` of RFC 9112, section 3.2.
/// Anything else, such as `a.test/admin`, could be taken for a part of the path
/// where the host and the path are put together.
fn is_valid_authority(authority: &str) -> bool {
    let (host_is_valid, port) = if let Some(rest) = authority.strip_prefix('[') {
        let Some((address, port)) = rest.split_once(']') else {
            return false;
        };
        let port = match port.strip_prefix(':') {
            Some(port) => Some(port),
            None if port.is_empty() => None,
            None => return false,
        };
        (address.parse::<std::net::Ipv6Addr>().is_ok(), port)
    } else {
        match authority.split_once(':') {
            Some((host, port)) => (is_valid_reg_name(host), Some(port)),
            None => (is_valid_reg_name(authority), None),
        }
    };
    let port_is_valid = port.is_none_or(|port| {
        port.is_empty() || (port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok())
    });
    host_is_valid && port_is_valid
}

/// A non-empty `reg-name` of RFC 3986, which includes IPv4 addresses.
fn is_valid_reg_name(name: &str) -> bool {
    let mut parts = name.split('%');
    let is_valid_text = |text: &str| {
        text.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=".contains(&b))
    };
    !name.is_empty()
        && parts.next().is_some_and(is_valid_text)
        && parts.all(|part| {
            part.split_at_checked(2).is_some_and(|(escape, text)| {
                escape.bytes().all(|b| b.is_ascii_hexdigit()) && is_valid_text(text)
            })
        })
}

/// Checks the host of the request and brings the `Host` header into one
/// spelling. If the request target has an authority, the header is replaced
/// with it (RFC 9112, section 3.2.2), so that nothing reads another host than
/// the one that the request was routed by.
///
/// # Errors
///
/// Returns an error when there are several `Host` headers, or when the header or
/// the authority of the request target is not a host with an optional port. The
/// header can be empty, which is how a client says that there is no host.
#[inline]
pub(super) fn normalize_host_header(request: &mut HttpRequest) -> Result<(), HostHeaderError> {
    let mut host_headers = request.headers().get_all(http::header::HOST).iter();
    let host_header = host_headers
        .next()
        .map(HeaderValue::to_str)
        .transpose()
        .map_err(HostHeaderError::NotVisibleAscii)?;
    if host_headers.next().is_some() {
        return Err(HostHeaderError::Multiple);
    }
    if host_header.is_some_and(|host| !host.is_empty() && !is_valid_authority(host)) {
        return Err(HostHeaderError::InvalidAuthority);
    }
    let authority = request.uri().authority().map(http::uri::Authority::as_str);
    if authority.is_some_and(|authority| !is_valid_authority(authority)) {
        return Err(HostHeaderError::InvalidAuthority);
    }

    let Some(host) = authority.or(host_header) else {
        // The HTTP/1 server refuses such a request itself, except for HTTP/1.0,
        // which has no `Host`.
        return match request.version() {
            http::Version::HTTP_2 | http::Version::HTTP_3 => Err(HostHeaderError::Missing),
            _ => Ok(()),
        };
    };
    let without_dot = host.strip_suffix('.').unwrap_or(host);
    // Most requests have the header in the right form already.
    let is_normalized = without_dot.len() == host.len()
        && !host.bytes().any(|b| b.is_ascii_uppercase())
        && host_header == Some(host);
    if is_normalized {
        return Ok(());
    }
    let normalized = HeaderValue::from_str(&without_dot.to_ascii_lowercase())
        .map_err(HostHeaderError::InvalidNormalized)?;
    request.headers_mut().insert(http::header::HOST, normalized);
    Ok(())
}

#[inline]
pub(super) fn get_http_nested_boolean(
    block: &ferric_core::config::ServerConfigurationBlock,
    directive: &str,
) -> Option<bool> {
    block
        .directives
        .get("http")
        .and_then(|entries| entries.last())
        .and_then(|http_entry| http_entry.children.as_ref())
        .and_then(|http_block| {
            http_block
                .directives
                .get(directive)
                .and_then(|entries| entries.last())
                .map(ferric_core::config::ServerConfigurationDirectiveEntry::get_flag)
        })
}

/// The form of a backslash that is refused in a request path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum BackslashError {
    Literal,
    PercentEncoded,
}

impl std::fmt::Display for BackslashError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Literal => "backslash not allowed in URL path",
            Self::PercentEncoded => "percent-encoded backslash not allowed in URL path",
        })
    }
}

impl std::error::Error for BackslashError {}

#[inline]
pub(super) fn check_backslash_in_path(raw_path: &str, reject: bool) -> Result<(), BackslashError> {
    if !reject {
        return Ok(());
    }

    let bytes = raw_path.as_bytes();

    if bytes.contains(&b'\\') {
        return Err(BackslashError::Literal);
    }

    // A hex digit is never `%`, so a window that starts with `%` is never in
    // the middle of another escape.
    if bytes
        .windows(3)
        .any(|window| matches!(window, [b'%', b'5', b'c' | b'C']))
    {
        return Err(BackslashError::PercentEncoded);
    }

    Ok(())
}

/// Why a sanitized path cannot replace the request's path.
#[derive(Debug)]
pub(super) enum UrlSanitizeError {
    InvalidPathAndQuery(InvalidUri),
    InvalidUriParts(InvalidUriParts),
}

impl std::fmt::Display for UrlSanitizeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidPathAndQuery(e) => e.fmt(f),
            Self::InvalidUriParts(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for UrlSanitizeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidPathAndQuery(e) => e.source(),
            Self::InvalidUriParts(e) => e.source(),
        }
    }
}

#[inline]
pub(super) fn sanitize_request_url(
    request: &mut HttpRequest,
    decoded_path: &str,
) -> Result<(), UrlSanitizeError> {
    if decoded_path == request.uri().path() {
        return Ok(());
    }
    let mut uri_parts = request.uri().clone().into_parts();

    let new_path_and_query = format!(
        "{}{}",
        decoded_path,
        uri_parts
            .path_and_query
            .as_ref()
            .and_then(|pq| pq.query())
            .map_or_else(String::new, |q| format!("?{q}"))
    );

    uri_parts.path_and_query = Some(
        new_path_and_query
            .parse()
            .map_err(UrlSanitizeError::InvalidPathAndQuery)?,
    );
    *request.uri_mut() =
        http::Uri::from_parts(uri_parts).map_err(UrlSanitizeError::InvalidUriParts)?;
    Ok(())
}

#[inline]
pub(super) fn is_options_star_request(request: &HttpRequest) -> bool {
    request.method() == http::Method::OPTIONS && request.uri().path() == "*"
}

#[inline]
pub(super) fn builtin_error_response(
    status: u16,
    headers: Option<&HeaderMap>,
    admin_email: Option<String>,
    trace_id: Option<TraceId>,
) -> Response<ResponseBody> {
    let status = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let body = generate_default_error_page(
        status,
        admin_email.as_deref(),
        trace_id.map(|id| id.to_string()).as_deref(),
    );
    let mut builder = Response::builder().status(status);
    if let Some(headers) = headers {
        for (name, value) in headers {
            builder = builder.header(name, value);
        }
    }

    builder
        .header(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("text/html"),
        )
        .body(
            Full::new(Bytes::copy_from_slice(body.as_bytes()))
                .map_err(|e| match e {})
                .boxed_unsync(),
        )
        .unwrap_or_else(|_| builtin_error_response(500, None, admin_email, trace_id))
}

#[inline]
pub(super) fn emit_error(
    events: &CompositeEventSink,
    message: impl Into<String>,
    attributes: Vec<(&'static str, LogAttributeValue)>,
) {
    emit_error_with_trace(events, message, None, attributes);
}

#[inline]
pub(super) fn emit_error_with_trace(
    events: &CompositeEventSink,
    message: impl Into<String>,
    trace_context: Option<EventTraceContext>,
    attributes: Vec<(&'static str, LogAttributeValue)>,
) {
    events.emit(Event::Log(LogEvent {
        level: LogLevel::Error,
        message: message.into(),
        summary: "Request error".into(),
        target: LOG_TARGET,
        attributes,
        trace_context,
    }));
}

/// The error a request is answered with, and the state the error pipeline
/// runs with.
pub(super) struct ErrorPipelineInput<'a> {
    pub(super) error_code: u16,
    pub(super) headers: Option<HeaderMap>,
    pub(super) configuration: LayeredConfiguration,
    pub(super) trace_context: Option<ferric_http::trace_context::TraceContext>,
    pub(super) parent_span_key: Option<&'a str>,
    pub(super) control_plane_metadata: Option<Arc<std::collections::BTreeMap<String, String>>>,
    pub(super) variables: FxHashMap<String, String>,
}

/// Runs the error pipeline for `input` and returns the response it built, if
/// any. A pipeline error is logged, and a response set before the error is
/// still returned.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
pub(super) async fn execute_error_pipeline(
    error_pipeline: &Pipeline<HttpErrorContext>,
    events: &CompositeEventSink,
    input: ErrorPipelineInput<'_>,
) -> Option<Response<ResponseBody>> {
    let ErrorPipelineInput {
        error_code,
        headers,
        configuration,
        trace_context,
        parent_span_key,
        control_plane_metadata,
        variables,
    } = input;
    let has_traces = events.has_trace_sinks();
    let span_key = has_traces.then(|| {
        format!(
            "error-pipeline:{}",
            ERROR_PIPELINE_SPAN_COUNTER.fetch_add(1, Ordering::Relaxed)
        )
    });

    if let Some(span_key) = span_key.as_ref() {
        events.emit(Event::Trace(TraceEvent::StartSpan {
            key: Cow::Owned(span_key.clone()),
            name: Cow::Borrowed("ferric.pipeline.execute_error"),
            parent: parent_span_key.map(|key| Parent::ByKey(key.to_string())),
            trace_context: None,
            builder_attributes: vec![],
            attributes: vec![(
                "http.response.status_code",
                TraceAttributeValue::I64(i64::from(error_code)),
            )],
            links: vec![],
            control_plane_metadata: control_plane_metadata.clone(),
        }));
    }

    let mut error_ctx = HttpErrorContext::default();
    error_ctx.error_code = error_code;
    error_ctx.headers = headers;
    error_ctx.configuration = configuration;
    error_ctx.trace_context = trace_context;
    error_ctx.variables = variables;

    if let Err(error) = error_pipeline.execute_without_inverse(&mut error_ctx).await {
        emit_error(
            events,
            format!("Error pipeline execution error: {error}"),
            vec![(
                "error.type",
                LogAttributeValue::String("error_pipeline_error".into()),
            )],
        );
    }

    if let Some(span_key) = span_key {
        events.emit(Event::Trace(TraceEvent::EndSpan {
            key: Cow::Owned(span_key),
            name: Cow::Borrowed("ferric.pipeline.execute_error"),
            error: None,
            attributes: vec![],
            control_plane_metadata: control_plane_metadata.clone(),
        }));
    }

    error_ctx.res
}

/// Advertises HTTP/3 on `port`, in place of what `headers` say about HTTP/3. The
/// other alternatives of all `Alt-Svc` lines stay (RFC 7838, section 3).
pub(super) fn add_http3_alt_svc_header(headers: &mut HeaderMap, port: u16) {
    let mut alternatives = Vec::new();
    for line in headers.get_all(http::header::ALT_SVC) {
        for alternative in split_unquoted(line.as_bytes(), b',') {
            let protocol = alternative.split(|&byte| byte == b'=').next();
            // `clear` cannot stand next to alternatives. A client forgets the
            // earlier alternatives without it, too.
            if !matches!(protocol, None | Some(b"" | b"clear" | b"h3" | b"h3-29")) {
                alternatives.extend_from_slice(alternative);
                alternatives.extend_from_slice(b", ");
            }
        }
    }
    alternatives.extend_from_slice(format!("h3=\":{port}\", h3-29=\":{port}\"").as_bytes());
    if let Ok(value) = HeaderValue::from_maybe_shared(Bytes::from(alternatives)) {
        headers.insert(http::header::ALT_SVC, value);
    }
}

pub(super) fn convert_control_plane_span_links(
    span_links: Option<&Arc<Vec<ferric_observability::control_plane::SpanLinkConfig>>>,
) -> Vec<SpanLink> {
    let Some(links) = span_links else {
        return Vec::new();
    };
    links
        .iter()
        .map(|link| SpanLink {
            trace_id: link.trace_id,
            span_id: link.span_id,
            sampled: Some(link.sampled),
            attributes: link
                .attributes
                .iter()
                .map(|(k, v)| -> (String, TraceAttributeValue) {
                    (k.clone(), TraceAttributeValue::String(v.clone()))
                })
                .collect(),
        })
        .collect()
}

pub(super) struct ActiveRequestGuard<'a> {
    attrs: Vec<(&'static str, MetricAttributeValue)>,
    trace_ctx: Option<EventTraceContext>,
    events: &'a CompositeEventSink,
}

impl<'a> ActiveRequestGuard<'a> {
    #[inline]
    #[must_use]
    pub(super) fn new(
        attrs: Vec<(&'static str, MetricAttributeValue)>,
        trace_ctx: Option<EventTraceContext>,
        events: &'a CompositeEventSink,
    ) -> Self {
        events.emit(Event::Metric(ferric_observability::MetricEvent {
            name: "http.server.active_requests",
            attributes: attrs.clone(),
            measurement: ferric_observability::Measurement::UpDownCounter(
                ferric_observability::SignedOrFloat::I64(1),
            ),
            unit: Some("{request}"),
            description: Some("Number of active HTTP server requests."),
            trace_context: trace_ctx.clone(),
        }));
        Self {
            attrs,
            trace_ctx,
            events,
        }
    }
}

impl Drop for ActiveRequestGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        self.events
            .emit(Event::Metric(ferric_observability::MetricEvent {
                name: "http.server.active_requests",
                attributes: std::mem::take(&mut self.attrs),
                measurement: ferric_observability::Measurement::UpDownCounter(
                    ferric_observability::SignedOrFloat::I64(-1),
                ),
                unit: Some("{request}"),
                description: Some("Number of active HTTP server requests."),
                trace_context: self.trace_ctx.take(),
            }));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Requirement: only what the response says about HTTP/3 is replaced. A
    // field may have several lines, and a quoted string may hold a comma (RFC
    // 9110, sections 5.3 and 5.6.4).
    #[test]
    fn other_alternative_services_stay() {
        const HTTP3: &str = "h3=\":443\", h3-29=\":443\"";
        for (lines, kept) in [
            (&[][..], ""),
            (&["h3=\":8443\"; ma=60, h3-29=\":8443\""], ""),
            (
                &["h2=\"a.example:443\"; ma=60"],
                "h2=\"a.example:443\"; ma=60, ",
            ),
            (
                &["h2=\":1\"", "h3=\":2\", h2=\":3\""],
                "h2=\":1\", h2=\":3\", ",
            ),
            (&["h2=\":1\"; x=\"a, h3=b\""], "h2=\":1\"; x=\"a, h3=b\", "),
            (&["clear"], ""),
        ] {
            let mut headers = HeaderMap::new();
            for line in lines {
                headers.append(http::header::ALT_SVC, HeaderValue::from_static(line));
            }
            add_http3_alt_svc_header(&mut headers, 443);
            let values: Vec<_> = headers.get_all(http::header::ALT_SVC).iter().collect();
            assert_eq!(values, [&format!("{kept}{HTTP3}")], "{lines:?}");
        }
    }

    #[test]
    fn check_backslash_in_path_rejects_literal_backslash() {
        assert_eq!(
            check_backslash_in_path("/path\\to\\resource", true),
            Err(BackslashError::Literal)
        );
        assert_eq!(
            check_backslash_in_path("/foo\\bar", true),
            Err(BackslashError::Literal)
        );
        assert_eq!(
            check_backslash_in_path("\\leading", true),
            Err(BackslashError::Literal)
        );
        assert_eq!(
            check_backslash_in_path("/trailing\\", true),
            Err(BackslashError::Literal)
        );
    }

    #[test]
    fn check_backslash_in_path_rejects_percent_encoded_backslash() {
        assert_eq!(
            check_backslash_in_path("/path%5Cto%5Cresource", true),
            Err(BackslashError::PercentEncoded)
        );
        assert_eq!(
            check_backslash_in_path("/path%5cto%5cresource", true),
            Err(BackslashError::PercentEncoded)
        );
        assert_eq!(
            check_backslash_in_path("/path%5Cto", true),
            Err(BackslashError::PercentEncoded)
        );
        assert_eq!(
            check_backslash_in_path("/path%5cto", true),
            Err(BackslashError::PercentEncoded)
        );
    }

    #[test]
    fn check_backslash_in_path_allows_normal_paths() {
        assert!(check_backslash_in_path("/", true).is_ok());
        assert!(check_backslash_in_path("/api/v2", true).is_ok());
        assert!(check_backslash_in_path("/users/123", true).is_ok());
        assert!(check_backslash_in_path("/path?query=1", true).is_ok());
    }

    // The text reaches the error log.
    #[test]
    fn backslash_errors_keep_their_log_text() {
        assert_eq!(
            BackslashError::Literal.to_string(),
            "backslash not allowed in URL path"
        );
        assert_eq!(
            BackslashError::PercentEncoded.to_string(),
            "percent-encoded backslash not allowed in URL path"
        );
    }

    fn request_with_hosts(hosts: &[&[u8]]) -> HttpRequest {
        let mut request = http::Request::new(
            http_body_util::Empty::<Bytes>::new()
                .map_err(|e| match e {})
                .boxed_unsync(),
        );
        for host in hosts {
            request.headers_mut().append(
                http::header::HOST,
                HeaderValue::from_bytes(host).expect("valid header bytes"),
            );
        }
        request
    }

    // Requirement: a request with more than one Host header, or with one that
    // is not text, is refused. The text reaches the error log.
    #[test]
    fn normalize_host_header_rejects_ambiguous_and_non_text_hosts() {
        let multiple = normalize_host_header(&mut request_with_hosts(&[b"a.test", b"b.test"]))
            .expect_err("two Host headers should be rejected");
        std::assert_matches!(multiple, HostHeaderError::Multiple);
        assert_eq!(multiple.to_string(), "Multiple Host headers found");

        let not_text = normalize_host_header(&mut request_with_hosts(&[b"a\xff.test"]))
            .expect_err("a non-ASCII Host header should be rejected");
        std::assert_matches!(not_text, HostHeaderError::NotVisibleAscii(_));
        assert_eq!(not_text.to_string(), "failed to convert header to a str");

        assert!(normalize_host_header(&mut request_with_hosts(&[b"a.test"])).is_ok());
    }

    // Requirement: the host is a name or an address with an optional port. The
    // cache key, redirects and backends put it next to the path.
    #[test]
    fn a_host_that_is_no_authority_is_rejected() {
        for host in [
            "a.test/admin",
            "a.test?q",
            "a.test#f",
            "user@a.test",
            "a.test\\admin",
            "a b.test",
            "a\tb.test",
            "a.test%",
            "a.test%2",
            "a.test%zz",
            "a.test:80:80",
            "a.test:http",
            "a.test:+80",
            "a.test:65536",
            ":80",
            "::1",
            "[::1",
            "[::1]80",
            "[a.test]",
            "[fe80::1%25eth0]",
            "a.test, b.test",
            "<a.test>",
        ] {
            let result = normalize_host_header(&mut request_with_hosts(&[host.as_bytes()]));
            std::assert_matches!(result, Err(HostHeaderError::InvalidAuthority), "{host}");
        }
        for host in [
            "",
            "localhost",
            "my_app.test",
            "xn--bcher-kva.test:8443",
            "a.test:",
            "a%20b.test",
            "127.0.0.1:80",
            "[::1]",
            "[2001:db8::1]:8443",
        ] {
            let result = normalize_host_header(&mut request_with_hosts(&[host.as_bytes()]));
            assert!(result.is_ok(), "{host}");
        }

        // The `http` crate accepts user information in an authority.
        let mut request = request_with_hosts(&[b"a.test"]);
        *request.uri_mut() = "http://user@a.test/".parse().expect("valid URI");
        std::assert_matches!(
            normalize_host_header(&mut request),
            Err(HostHeaderError::InvalidAuthority)
        );
    }

    // Requirement: host names compare without letter case, and the
    // trailing dot of a fully qualified name is dropped.
    #[test]
    fn normalize_host_header_lowercases_and_drops_the_trailing_dot() {
        for (host, normalized) in [
            ("example.com", "example.com"),
            ("Example.COM", "example.com"),
            ("example.com.", "example.com"),
            ("Example.com.", "example.com"),
            ("Example.com:8080", "example.com:8080"),
        ] {
            let mut request = request_with_hosts(&[host.as_bytes()]);
            normalize_host_header(&mut request).expect("a text host should be accepted");
            assert_eq!(request.headers()[http::header::HOST], normalized, "{host}");
        }
    }

    // Requirement: the host in an absolute-form request target replaces the
    // `Host` header, which still has to be valid.
    #[test]
    fn the_host_of_the_request_target_replaces_the_header() {
        for (target, hosts, expected) in [
            ("http://a.test/", &[&b"b.test"[..]][..], Some("a.test")),
            ("http://A.test:8080/", &[b"b.test"], Some("a.test:8080")),
            ("http://a.test/", &[b"a.test:80"], Some("a.test")),
            ("http://a.test/", &[b""], Some("a.test")),
            ("http://a.test/", &[], Some("a.test")),
            ("/", &[b"b.test"], Some("b.test")),
            ("/", &[], None),
            ("http://a.test/", &[b"a.test", b"b.test"], Some("Multiple")),
            (
                "http://a.test/",
                &[b"b.test/admin"],
                Some("InvalidAuthority"),
            ),
        ] {
            let mut request = request_with_hosts(hosts);
            *request.uri_mut() = target.parse().expect("valid URI");
            let host = match normalize_host_header(&mut request) {
                Ok(()) => request
                    .headers()
                    .get(http::header::HOST)
                    .map(|host| host.to_str().expect("text").to_owned()),
                Err(error) => Some(format!("{error:?}")),
            };
            assert_eq!(host.as_deref(), expected, "{target} {hosts:?}");
        }
    }

    #[test]
    fn sanitize_request_url_replaces_the_path_and_keeps_the_query() {
        let mut request = request_with_hosts(&[]);
        *request.uri_mut() = "/a/../b?q=1".parse().expect("valid URI");

        sanitize_request_url(&mut request, "/b").expect("a valid path should be accepted");
        assert_eq!(request.uri(), "/b?q=1");

        let error = sanitize_request_url(&mut request, "/a b")
            .expect_err("a path with a space should be rejected");
        std::assert_matches!(error, UrlSanitizeError::InvalidPathAndQuery(_));
        assert_eq!(request.uri(), "/b?q=1");
    }

    #[test]
    fn normalize_h2_request_adds_host_from_authority() {
        use http_body_util::Empty;

        let mut request = http::Request::builder()
            .version(http::Version::HTTP_2)
            .uri("https://example.com/path")
            .body(Empty::<Bytes>::new().map_err(|e| match e {}).boxed_unsync())
            .unwrap();

        normalize_http2_http3_request(&mut request);

        let host = request.headers().get(http::header::HOST);
        assert!(host.is_some());
        assert_eq!(host.unwrap().to_str().unwrap(), "example.com");
    }

    // Requirement: `Upgrade` in an HTTP/1.0 request is ignored (RFC 9110 section 7.8).
    #[test]
    fn an_http10_request_is_no_upgrade() {
        for (version, is_upgrade) in [
            (http::Version::HTTP_10, false),
            (http::Version::HTTP_11, true),
        ] {
            let body = http_body_util::Empty::<Bytes>::new();
            let mut request = http::Request::builder()
                .version(version)
                .header("connection", "upgrade, x-one")
                .header("upgrade", "websocket")
                .header("x-one", "1")
                .body(body.map_err(|never| match never {}).boxed_unsync())
                .unwrap();
            remove_connection_fields(&mut request);
            let headers = request.headers();
            assert_eq!(headers.contains_key("upgrade"), is_upgrade, "{version:?}");
            assert!(!headers.contains_key("x-one"), "{version:?}");
        }
    }

    // Requirement: all lines of `Cookie` become one, byte for byte (RFC 9113 section 8.2.3, RFC
    // 9114 section 4.2.1).
    #[test]
    fn cookies_that_are_not_ascii_are_joined_too() {
        for (lines, joined) in [
            (&[&b"a=1"[..], b"b=\xc3\xa9"][..], &b"a=1; b=\xc3\xa9"[..]),
            (&[b"b=\xff", b"a=1", b"c=2"], b"b=\xff; a=1; c=2"),
            (&[b"a=\xc3\xa9", b"b=\xc3\xa9"], b"a=\xc3\xa9; b=\xc3\xa9"),
            (&[b"a=1; b=\xc3\xa9"], b"a=1; b=\xc3\xa9"),
        ] {
            let mut headers = HeaderMap::new();
            for line in lines {
                headers.append("cookie", HeaderValue::from_bytes(line).unwrap());
            }
            join_cookies(&mut headers);
            let cookies: Vec<_> = headers.get_all("cookie").iter().collect();
            assert_eq!(cookies, [joined]);
        }
    }

    // Requirement: a cookie line that must never be indexed (RFC 7541 Section
    // 7.1.3) does not lose that when the lines are joined (RFC 9113 Section
    // 8.2.3), and lines without the mark do not get it.
    #[test]
    fn joined_cookies_stay_sensitive() {
        use http_body_util::Empty;

        for sensitive in [[false, false], [true, false], [false, true]] {
            let mut request = http::Request::builder()
                .version(http::Version::HTTP_2)
                .uri("https://example.com/")
                .body(Empty::<Bytes>::new().map_err(|e| match e {}).boxed_unsync())
                .unwrap();
            for (cookie, sensitive) in ["a=1", "b=2"].into_iter().zip(sensitive) {
                let mut value = HeaderValue::from_static(cookie);
                value.set_sensitive(sensitive);
                request.headers_mut().append(http::header::COOKIE, value);
            }

            normalize_http2_http3_request(&mut request);

            let cookies: Vec<_> = request
                .headers()
                .get_all(http::header::COOKIE)
                .iter()
                .map(|value| (value.as_bytes(), value.is_sensitive()))
                .collect();
            assert_eq!(cookies, [(&b"a=1; b=2"[..], sensitive.contains(&true))]);
        }
    }

    #[test]
    fn normalize_h2_request_skips_empty_authority() {
        use http_body_util::Empty;

        // Authority-less URI (shouldn't happen in practice, but tests defense-in-depth)
        let mut request = http::Request::builder()
            .version(http::Version::HTTP_2)
            .uri("/path-only")
            .body(Empty::<Bytes>::new().map_err(|e| match e {}).boxed_unsync())
            .unwrap();

        normalize_http2_http3_request(&mut request);

        // No Host header should be added from authority when authority is absent
        assert!(!request.headers().contains_key(http::header::HOST));
    }
}
