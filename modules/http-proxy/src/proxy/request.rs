use std::borrow::Cow;
use std::fmt::Write;

use arrayvec::ArrayString;
use ferric_http::HttpContext;
use ferric_http::client_ip::ClientIpFromHeaderConfig;
use ferric_http::connection::has_connection_option;
use ferric_http::field_list::{append_list_element, elements_of_lines, token_list_of_lines};
use http::header::{HeaderName, HeaderValue};
use http::{Request, Uri, Version};

use super::ext_connect::{Handshake, tunnel_protocol};
use crate::config::ProxyConfig;
use crate::send_request::{ProxyBody, empty_body};
use crate::types::error::ProxyError;

/// Build the upstream request target: the upstream base path (without trailing slashes)
/// joined with the request path, plus the request query string.
fn build_request_uri(
    request_path: &str,
    request_query: Option<&str>,
    proxy_request_url: &Uri,
) -> String {
    let path: Cow<str> = if request_path.as_bytes().first() == Some(&b'/') {
        let proxy_request_path = proxy_request_url.path().trim_end_matches('/');
        if proxy_request_path.is_empty() {
            Cow::Borrowed(request_path)
        } else {
            let mut s = String::with_capacity(proxy_request_path.len() + request_path.len());
            s.push_str(proxy_request_path);
            s.push_str(request_path);
            Cow::Owned(s)
        }
    } else {
        Cow::Borrowed(request_path)
    };

    if let Some(query) = request_query {
        let mut u = String::with_capacity(path.len() + 1 + query.len());
        u.push_str(&path);
        u.push('?');
        u.push_str(query);
        u
    } else {
        path.into_owned()
    }
}

/// Headers that Ferric sets on every request to a backend.
const CLIENT_INFO_HEADERS: [HeaderName; 3] = [
    HeaderName::from_static("x-forwarded-for"),
    HeaderName::from_static("x-forwarded-proto"),
    HeaderName::from_static("x-real-ip"),
];

/// Whether two different header names become the same CGI variable, such as
/// `x-user`, `x_user` and `x.user`. Common backends replace every byte that is
/// not a letter or a digit with an underscore.
fn is_alias(a: &HeaderName, b: &HeaderName) -> bool {
    let (a, b) = (a.as_str().as_bytes(), b.as_str().as_bytes());
    let byte = |b: u8| if b.is_ascii_alphanumeric() { b } else { b'_' };
    a.len() == b.len() && a != b && a.iter().zip(b).all(|(&a, &b)| byte(a) == byte(b))
}

/// Whether a header has the usual form of a name, such as `x-user`.
///
/// Removing `x_user` is the usual way to keep clients from forging `x-user`, so
/// it must not remove `x-user` as well.
fn is_usual_spelling(name: &HeaderName) -> bool {
    name.as_str()
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Removes client headers that a backend could take for one that Ferric sets
/// or removes. CGI, WSGI and similar interfaces read `X_User` as `X-User`.
fn strip_aliases(headers: &mut http::HeaderMap, config: &ProxyConfig) {
    let aliases: Vec<HeaderName> = headers
        .keys()
        .filter(|&name| {
            CLIENT_INFO_HEADERS
                .iter()
                .chain(config.headers_to_replace.iter().map(|(name, _)| name))
                .chain(
                    config
                        .headers_to_remove
                        .iter()
                        .filter(|name| is_usual_spelling(name)),
                )
                .any(|controlled| is_alias(name, controlled))
        })
        .cloned()
        .collect();
    for name in aliases {
        headers.remove(name);
    }
}

/// The protocols that an upgrade may switch to: all that the client offers
/// except other versions of HTTP. `None` if there are none.
///
/// Requests on a connection that a backend switched to HTTP/2 would pass
/// through a tunnel, where Ferric applies no rules to them.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn upgrade_protocols(headers: &http::HeaderMap) -> Option<HeaderValue> {
    let is_token = |name: &[u8]| HeaderName::from_bytes(name).is_ok();
    let protocols = elements_of_lines(headers.get_all(http::header::UPGRADE))
        .into_iter()
        .filter(|protocol| {
            let mut parts = protocol.splitn(2, |&byte| byte == b'/');
            let name = parts.next().unwrap_or_default();
            // Drafts of HTTP/2 used names such as `h2c-14`.
            let is_http = name.eq_ignore_ascii_case(b"http")
                || name.eq_ignore_ascii_case(b"h2")
                || name
                    .get(..3)
                    .is_some_and(|start| start.eq_ignore_ascii_case(b"h2c"));
            !is_http && is_token(name) && parts.next().is_none_or(is_token)
        })
        .collect::<Vec<_>>()
        .join(&b", "[..]);
    HeaderValue::from_bytes(&protocols)
        .ok()
        .filter(|protocols| !protocols.is_empty())
}

/// Removes the header fields that are only for the connection of the client
/// (RFC 9110 section 7.6.1), except those of an upgrade.
///
/// The HTTP server has already removed the ones that `Connection` names.
/// `extended_connect` is set for HTTP/2 and HTTP/3.
fn strip_hop_by_hop_headers(headers: &mut http::HeaderMap, extended_connect: bool) {
    // gRPC servers can require it. It is the only `TE` that HTTP/2 allows (RFC
    // 9113 section 8.2.2).
    let takes_trailers = extended_connect
        && token_list_of_lines(headers.get_all(http::header::TE))
            .into_iter()
            .any(|coding| coding.eq_ignore_ascii_case(b"trailers"));
    let upgrade = has_connection_option(headers, "upgrade")
        .then(|| upgrade_protocols(headers))
        .flatten();
    headers.remove(http::header::CONNECTION);
    headers.remove(http::header::UPGRADE);
    if let Some(protocols) = upgrade {
        headers.insert(http::header::UPGRADE, protocols);
        if !extended_connect {
            headers.insert(
                http::header::CONNECTION,
                HeaderValue::from_static("upgrade"),
            );
        }
    }
    headers.remove(HeaderName::from_static("http2-settings"));
    headers.remove(HeaderName::from_static("keep-alive"));
    headers.remove(HeaderName::from_static("proxy-connection"));
    headers.remove(http::header::TE);
    if takes_trailers {
        headers.insert(http::header::TE, HeaderValue::from_static("trailers"));
    }
    headers.remove(http::header::TRAILER);
    headers.remove("proxy-authorization");
    headers.remove("proxy-authenticate");
}

/// Whether the header fields say that the request has no body (RFC 9112,
/// section 6.3). In HTTP/2 and HTTP/3 only the end of the stream says so.
pub(super) fn declares_no_body(version: Version, headers: &http::HeaderMap) -> bool {
    match version {
        Version::HTTP_09 | Version::HTTP_10 | Version::HTTP_11 => {
            !headers.contains_key(http::header::TRANSFER_ENCODING)
                && headers
                    .get_all(http::header::CONTENT_LENGTH)
                    .iter()
                    .all(|length| length == "0")
        }
        _ => false,
    }
}

/// Construct proxy request with header transformations. The [`Handshake`]
/// completes the response, if the request is an upgrade.
pub(super) fn construct_proxy_request(
    ctx: &mut HttpContext,
    config: &ProxyConfig,
    proxy_request_url: &Uri,
    extended_connect: bool,
) -> Result<(Request<ProxyBody>, Handshake), ProxyError> {
    let req_ref = ctx.req.as_ref().ok_or(ProxyError::NoRequest)?;

    let final_uri = build_request_uri(
        req_ref.uri().path(),
        req_ref.uri().query(),
        proxy_request_url,
    );

    let mut replace_values: Vec<(HeaderName, HeaderValue)> =
        Vec::with_capacity(config.headers_to_replace.len());
    for (name, value) in &config.headers_to_replace {
        let hv = HeaderValue::from_str(value)?;
        replace_values.push((name.clone(), hv));
    }

    let mut add_values: Vec<(HeaderName, HeaderValue)> =
        Vec::with_capacity(config.headers_to_add.len());
    for action in &config.headers_to_add {
        let (name, v) = action;
        let hv = HeaderValue::from_str(v)?;
        add_values.push((name.clone(), hv));
    }

    let req = ctx.req.take().ok_or(ProxyError::NoRequest)?;
    let (mut parts, mut body) = req.into_parts();
    // The body of the server only shows that it is empty when it is read. The
    // backend would have to wait for the end of the request until then.
    if declares_no_body(parts.version, &parts.headers) {
        body = empty_body();
    }

    let final_uri_buf = bytes::Bytes::from_owner(final_uri);
    parts.uri = Uri::from_maybe_shared(final_uri_buf)?;

    // Before Ferric sets its own, which can have either spelling.
    strip_aliases(&mut parts.headers, config);

    // Before the configured changes, so that they can remove it.
    ferric_http::forwarding::add_via(parts.version, &mut parts.headers);

    for name in &config.headers_to_remove {
        parts.headers.remove(name);
    }

    for (name, hv) in replace_values {
        parts.headers.insert(name, hv);
    }

    for (name, hv) in add_values {
        parts.headers.append(name, hv);
    }

    // HTTP/1.1 requires it (RFC 9112 section 3.2), but an HTTP/1.0 client need
    // not send it.
    if !parts.headers.contains_key(http::header::HOST) {
        let host = HeaderValue::from_str(upstream_host(proxy_request_url)?)?;
        parts.headers.insert(http::header::HOST, host);
    }

    let tunnel_protocol = tunnel_protocol(&parts.method, parts.version, &parts.headers);
    strip_hop_by_hop_headers(&mut parts.headers, extended_connect);

    let handshake = match tunnel_protocol {
        Some(protocol) if extended_connect => {
            parts
                .extensions
                .insert(hyper::ext::Protocol::from(protocol.to_str()?));
            parts.method = http::Method::CONNECT;
            Handshake::to_extended_connect(protocol, parts.version, &mut parts.headers)?
        }
        // Also if the protocol was not forwarded, because the client would take
        // an ordinary response for an open tunnel.
        Some(_) | None if parts.extensions.get::<zincio_http::Protocol>().is_some() => {
            Handshake::to_http1_upgrade(&mut parts.headers)?
        }
        Some(_) | None => Handshake::PassedOn {
            offered: parts.headers.get(http::header::UPGRADE).cloned(),
        },
    };
    if extended_connect {
        parts.headers.remove(http::header::UPGRADE);
        name_target(proxy_request_url, &mut parts)?;
    }

    let client_ip = ctx.remote_address.map(|a| a.ip());
    let local_ip = ctx.local_address.map(|a| a.ip());
    let proto = if ctx.encrypted { "https" } else { "http" };

    let client_ip_from_header_enabled = ClientIpFromHeaderConfig::resolve_from_context(ctx)
        .is_some_and(|s| {
            ctx.remote_address
                .is_some_and(|a| s.is_trusted_proxy(a.ip()))
        });

    // Only inject client/forwarded headers when both local and remote addresses
    // are known (not the case for Unix socket listeners).
    if let (Some(client_ip), Some(local_ip)) = (client_ip, local_ip) {
        // Format IP addresses into stack-allocated buffers to avoid heap allocation
        // 45 bytes fits the longest textual IP address
        // ("ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255"), so the writes cannot fail.
        let mut client_ip_buf = ArrayString::<45>::new();
        let _always_fits = write!(client_ip_buf, "{}", client_ip.to_canonical());
        let mut local_ip_buf = ArrayString::<45>::new();
        let _always_fits = write!(local_ip_buf, "{}", local_ip.to_canonical());

        if client_ip_from_header_enabled {
            append_x_forwarded_for(&mut parts.headers, &client_ip_buf);
            append_forwarded(&mut parts.headers, &client_ip_buf, proto, &local_ip_buf);
        } else {
            set_x_forwarded_for(&mut parts.headers, &client_ip_buf);
            set_forwarded(&mut parts.headers, &client_ip_buf, proto, &local_ip_buf);
        }

        parts.headers.insert(
            HeaderName::from_static("x-real-ip"),
            HeaderValue::from_str(&client_ip_buf)?,
        );
    }

    parts.headers.insert(
        HeaderName::from_static("x-forwarded-proto"),
        HeaderValue::from_static(proto),
    );

    parts.version = Version::default();

    if let Some(tc) = ctx.get::<ferric_http::trace_context::TraceContextKey>() {
        ferric_http::trace_context::inject_trace_headers(&mut parts.headers, tc);
    }

    let length = declared_length(&mut parts.headers)?;
    let request = Request::from_parts(parts, ProxyBody::with_length(body, length));
    Ok((request, handshake))
}

/// The host and port of the URL of a backend, without a user and password.
fn upstream_host(upstream: &Uri) -> Result<&str, ProxyError> {
    let authority = upstream
        .authority()
        .ok_or(ProxyError::UpstreamUrlWithoutHost)?
        .as_str();
    Ok(authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host))
}

/// Gives a request for an HTTP/2 or HTTP/3 backend the scheme and the authority that its
/// `:scheme` and `:authority` are made of (RFC 9113 section 8.3.1).
///
/// The authority replaces the `Host`, which can come from the client or from
/// `request_header`. nginx before 1.28 refuses requests with both, also if they
/// are the same. `Host` stays, without an authority, where a request must not
/// have one (`OPTIONS *`) and where [`Uri`] cannot hold it (`a%20b`). A [`Uri`]
/// has no scheme without an authority, so `h2` then sends the `:scheme` `http`,
/// also over TLS.
///
/// The scheme is that of the connection to the backend, not that of the client.
/// To the backend, Ferric is the client, and the request is for the resource
/// below the URL of the upstream. An origin server must refuse a request for an
/// `https` resource that comes over a connection without TLS, unless it trusts
/// the gateway (RFC 9110 section 7.4), and some servers refuse each scheme that
/// does not match the connection. `X-Forwarded-Proto` has the scheme of the
/// client.
fn name_target(upstream: &Uri, request: &mut http::request::Parts) -> Result<(), ProxyError> {
    let host = request
        .headers
        .get(http::header::HOST)
        .filter(|host| !host.is_empty())
        .cloned();
    let host = match host {
        Some(host) => host,
        None => HeaderValue::from_str(upstream_host(upstream)?)?,
    };
    let authority = http::uri::Authority::try_from(host.as_bytes());
    let is_tunnel = request.method == http::Method::CONNECT;
    if !is_tunnel && (request.uri.path() == "*" || authority.is_err()) {
        request.headers.insert(http::header::HOST, host);
        return Ok(());
    }
    let mut target = std::mem::take(&mut request.uri).into_parts();
    target.scheme = upstream.scheme().cloned();
    target.authority = Some(authority?);
    request.uri = Uri::from_parts(target).map_err(ProxyError::InvalidTarget)?;
    request.headers.remove(http::header::HOST);
    Ok(())
}

#[inline]
pub(super) fn set_x_forwarded_for(headers: &mut http::HeaderMap, client_ip_str: &str) {
    if let Ok(hv) = HeaderValue::from_str(client_ip_str) {
        headers.insert("x-forwarded-for", hv);
    }
}

#[inline]
fn append_x_forwarded_for(headers: &mut http::HeaderMap, client_ip_str: &str) {
    append_list_element(
        headers,
        HeaderName::from_static("x-forwarded-for"),
        client_ip_str,
    );
}

#[inline]
pub(super) fn set_forwarded(
    headers: &mut http::HeaderMap,
    client_ip_str: &str,
    proto: &'static str,
    local_ip_str: &str,
) {
    let buf = build_forwarded_element(client_ip_str, proto, local_ip_str);
    // Convert to Bytes to avoid additional heap allocations in HeaderValue::from_str
    let buf = bytes::Bytes::from_owner(buf);
    if let Ok(hv) = HeaderValue::from_maybe_shared(buf) {
        headers.insert("forwarded", hv);
    }
}

/// The declared length of the body. The backend gets this number, however the
/// client or a directive wrote it, so that both count the same.
fn declared_length(headers: &mut http::HeaderMap) -> Result<Option<u64>, ProxyError> {
    let mut lengths = headers.get_all(http::header::CONTENT_LENGTH).iter();
    let Some(length) = lengths.next() else {
        return Ok(None);
    };
    let length = length
        .to_str()
        .ok()
        .filter(|length| lengths.next().is_none() && length.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|length| length.parse::<u64>().ok())
        .ok_or(ProxyError::InvalidContentLength)?;
    headers.insert(http::header::CONTENT_LENGTH, HeaderValue::from(length));
    Ok(Some(length))
}

#[inline]
fn append_forwarded(
    headers: &mut http::HeaderMap,
    client_ip_str: &str,
    proto: &'static str,
    local_ip_str: &str,
) {
    let element = build_forwarded_element(client_ip_str, proto, local_ip_str);
    append_list_element(headers, HeaderName::from_static("forwarded"), &element);
}

/// Build a Forwarded header element into a `String`.
#[inline]
fn build_forwarded_element(client_ip_str: &str, proto: &str, local_ip_str: &str) -> String {
    // for="[<client_ip_str>];proto=<proto>;by="[<local_ip_str>]"
    // 012345               67890123       456789              01
    //
    // 21 additional characters in the worst case, so reserve 21 for safety
    let mut buf =
        String::with_capacity(client_ip_str.len() + proto.len() + local_ip_str.len() + 21);
    buf.push_str("for=");
    if client_ip_str.contains(':') {
        buf.push('\"');
        buf.push('[');
        buf.push_str(client_ip_str);
        buf.push(']');
        buf.push('\"');
    } else {
        buf.push_str(client_ip_str);
    }
    buf.push_str(";proto=");
    buf.push_str(proto);
    buf.push_str(";by=");
    if local_ip_str.contains(':') {
        buf.push('\"');
        buf.push('[');
        buf.push_str(local_ip_str);
        buf.push(']');
        buf.push('\"');
    } else {
        buf.push_str(local_ip_str);
    }
    buf
}

#[cfg(test)]
mod tests {
    use super::*;

    // Requirement: the request path goes below the base path of the upstream,
    // with one slash between them.
    #[test]
    fn the_request_path_is_joined_to_the_upstream_path() {
        for (upstream, path, query, joined) in [
            ("http://backend", "/a/b", None, "/a/b"),
            ("http://backend/", "/a/b", Some("c=d"), "/a/b?c=d"),
            ("http://backend/base", "/a", None, "/base/a"),
            ("http://backend/base/", "/", Some(""), "/base/?"),
            ("http://backend/base", "*", None, "*"),
        ] {
            let upstream = Uri::from_static(upstream);
            assert_eq!(build_request_uri(path, query, &upstream), joined);
        }
    }

    // Requirement: HTTP/1 says in the header fields whether a request has a
    // body, and a body that they announce in any way is never left out.
    #[test]
    fn only_an_http1_request_without_length_and_coding_has_no_body() {
        for (version, fields, has_none) in [
            (Version::HTTP_11, &[][..], true),
            (Version::HTTP_10, &[], true),
            (Version::HTTP_11, &[("content-length", "0")], true),
            (Version::HTTP_11, &[("content-length", "5")], false),
            (Version::HTTP_11, &[("content-length", "0, 5")], false),
            (Version::HTTP_11, &[("transfer-encoding", "chunked")], false),
            (
                Version::HTTP_11,
                &[("content-length", "0"), ("transfer-encoding", "chunked")],
                false,
            ),
            (Version::HTTP_2, &[], false),
            (Version::HTTP_3, &[("content-length", "0")], false),
        ] {
            let mut headers = http::HeaderMap::new();
            for &(name, value) in fields {
                headers.append(name, HeaderValue::from_static(value));
            }
            assert_eq!(
                declares_no_body(version, &headers),
                has_none,
                "{version:?} {fields:?}"
            );
        }
    }

    // Requirement: the backend never gets a length that Ferric read as another
    // one or not at all.
    #[test]
    fn the_backend_gets_the_length_that_ferric_counts() {
        for (lines, forwarded) in [
            (&[][..], Some(None)),
            (&["0"], Some(Some(0))),
            (&["0040"], Some(Some(40))),
            (&["40, 40"], None),
            (&["0", "40"], None),
            (&["40", "40"], None),
            (&["+0"], None),
            (&["40x"], None),
            (&["18446744073709551616"], None),
        ] {
            let mut headers = http::HeaderMap::new();
            for line in lines {
                headers.append("content-length", HeaderValue::from_static(line));
            }
            let length = declared_length(&mut headers);
            assert_eq!(length.as_ref().ok(), forwarded.as_ref(), "{lines:?}");
            if let Ok(length) = length {
                let sent = headers.get("content-length").cloned();
                assert_eq!(sent, length.map(HeaderValue::from), "{lines:?}");
            }
        }
    }

    // Requirement: an upgrade works whichever line names it, and a token that
    // only contains the word is not an upgrade.
    #[test]
    fn an_upgrade_is_forwarded_only_when_connection_names_it() {
        for (lines, extended_connect, connection, upgrade) in [
            (&["keep-alive, Upgrade"][..], false, Some("upgrade"), true),
            (&["keep-alive", "UPGRADE"], false, Some("upgrade"), true),
            (&["keep-alive", "upgrade"], true, None, true),
            (&["x-upgrade"], false, None, false),
            (&[], false, None, false),
            (&[], true, None, false),
        ] {
            let mut headers = http::HeaderMap::new();
            headers.insert("upgrade", HeaderValue::from_static("websocket"));
            headers.insert("keep-alive", HeaderValue::from_static("timeout=5"));
            for line in lines {
                headers.append("connection", HeaderValue::from_static(line));
            }
            strip_hop_by_hop_headers(&mut headers, extended_connect);
            let kept = headers.get("connection").map(|line| line.to_str().unwrap());
            assert_eq!(kept, connection, "{lines:?}");
            assert_eq!(headers.contains_key("upgrade"), upgrade, "{lines:?}");
            assert!(!headers.contains_key("keep-alive"));
        }
    }

    // Requirement: a gRPC server learns that the client takes trailers, and
    // nothing else of `TE` leaves the connection of the client.
    #[test]
    fn te_trailers_is_forwarded_over_http2_only() {
        for (lines, is_http2, forwarded) in [
            (&["trailers"][..], true, Some("trailers")),
            (&["gzip;q=0.5, Trailers", "deflate"], true, Some("trailers")),
            (&["gzip", "trailers"], true, Some("trailers")),
            (&["trailers"], false, None),
            (&["gzip"], true, None),
            (&["x-trailers"], true, None),
            (&[], true, None),
        ] {
            let mut headers = http::HeaderMap::new();
            for line in lines {
                headers.append("te", HeaderValue::from_static(line));
            }
            strip_hop_by_hop_headers(&mut headers, is_http2);
            let te: Vec<_> = headers.get_all("te").iter().collect();
            assert_eq!(te, Vec::from_iter(forwarded), "{lines:?}");
        }
    }

    // Requirement: a client cannot switch the connection to a backend to
    // another version of HTTP, whatever else it offers.
    #[test]
    fn an_upgrade_to_http_is_never_forwarded() {
        for (lines, forwarded) in [
            (&["h2c"][..], None),
            (&["H2C"], None),
            (&["h2c-14, h2, HTTP/2.0"], None),
            (&["h2c", "h2c"], None),
            (&["\"h2c", "h2c h2c", "h2c/", ","], None),
            (&[], None),
            (&["websocket"], Some("websocket")),
            (&["WebSocket, h2c"], Some("WebSocket")),
            (
                &["h2c,websocket", "H2c ,IRC/6.9"],
                Some("websocket, IRC/6.9"),
            ),
            (&["tls-exporter"], Some("tls-exporter")),
        ] {
            for extended_connect in [false, true] {
                let mut headers = http::HeaderMap::new();
                headers.insert(
                    "connection",
                    HeaderValue::from_static("Upgrade, HTTP2-Settings"),
                );
                headers.insert("http2-settings", HeaderValue::from_static("AAMAAABk"));
                for line in lines {
                    headers.append("upgrade", HeaderValue::from_static(line));
                }
                strip_hop_by_hop_headers(&mut headers, extended_connect);
                let value = |name: &str| headers.get(name).map(|line| line.to_str().unwrap());
                assert_eq!(value("upgrade"), forwarded, "{lines:?}");
                assert_eq!(
                    value("connection"),
                    forwarded.filter(|_| !extended_connect).map(|_| "upgrade"),
                    "{lines:?}"
                );
                assert_eq!(value("http2-settings"), None);
            }
        }
    }

    // Requirement: a field on several lines means the same as one line that joins them (RFC 9110
    // section 5.3), so a trusted chain is extended as a whole.
    #[test]
    fn a_chain_on_several_lines_is_kept_in_full() {
        let mut headers = http::HeaderMap::new();
        for (name, value) in [
            ("x-forwarded-for", &b"192.0.2.1"[..]),
            ("x-forwarded-for", b"192.0.2.2, unknown\xff"),
            ("forwarded", b"for=192.0.2.1"),
            ("forwarded", b"for=192.0.2.2"),
        ] {
            headers.append(name, HeaderValue::from_bytes(value).unwrap());
        }
        append_x_forwarded_for(&mut headers, "192.0.2.3");
        append_forwarded(&mut headers, "192.0.2.3", "https", "192.0.2.4");
        let lines = |name: &str| headers.get_all(name).iter().cloned().collect::<Vec<_>>();
        assert_eq!(
            lines("x-forwarded-for"),
            [HeaderValue::from_bytes(b"192.0.2.1, 192.0.2.2, unknown\xff, 192.0.2.3").unwrap()]
        );
        assert_eq!(
            lines("forwarded"),
            ["for=192.0.2.1, for=192.0.2.2, for=192.0.2.3;proto=https;by=192.0.2.4"]
        );
    }

    /// The request that a backend at `upstream` gets for `request`.
    fn forwarded(
        request: http::request::Builder,
        upstream: &'static str,
        config: &ProxyConfig,
        is_http2: bool,
    ) -> http::request::Parts {
        let mut ctx = HttpContext::default();
        ctx.req = Some(request.body(empty_body()).unwrap());
        let upstream = Uri::from_static(upstream);
        let (request, _) = construct_proxy_request(&mut ctx, config, &upstream, is_http2).unwrap();
        request.into_parts().0
    }

    fn lines<'a>(headers: &'a http::HeaderMap, name: &str) -> Vec<&'a str> {
        let values = headers.get_all(name).iter();
        values.map(|value| value.to_str().unwrap()).collect()
    }

    // Requirement: every HTTP/1.1 request has a `Host` (RFC 9112 section 3.2), also if the client
    // had to send none.
    #[test]
    fn a_request_without_host_gets_that_of_the_backend() {
        let without_host = || Request::get("/").version(Version::HTTP_10);
        for (request, upstream, host) in [
            (without_host(), "http://backend/base", "backend"),
            (without_host(), "http://backend:8080", "backend:8080"),
            (
                without_host(),
                "http://user:secret@backend:8080",
                "backend:8080",
            ),
            (
                without_host(),
                "http://[2001:db8::1]:8080",
                "[2001:db8::1]:8080",
            ),
            (
                without_host().header("host", "app.example"),
                "http://backend",
                "app.example",
            ),
            // An empty one is valid (RFC 9110 section 7.2).
            (without_host().header("host", ""), "http://backend", ""),
        ] {
            let request = forwarded(request, upstream, &ProxyConfig::default(), false);
            assert_eq!(lines(&request.headers, "host"), [host], "{upstream}");
        }
    }

    // Requirement: a request over HTTP/2 names the authority of the original request, and a `Host`
    // never differs from it (RFC 9113 section 8.3.1). The scheme is that of the connection to the
    // backend.
    #[test]
    fn an_http2_request_names_its_scheme_and_authority() {
        let set_host = |host: &str| ProxyConfig {
            headers_to_replace: vec![(http::header::HOST, host.to_owned())],
            ..ProxyConfig::default()
        };
        let default = ProxyConfig::default;
        let client = "app.example:8443";
        for (host, upstream, config, scheme, authority) in [
            (
                Some(client),
                "https://backend/base",
                default(),
                "https",
                client,
            ),
            (
                Some(client),
                "http://backend/base",
                default(),
                "http",
                client,
            ),
            (
                Some("[2001:db8::1]:80"),
                "http://backend/base",
                default(),
                "http",
                "[2001:db8::1]:80",
            ),
            (
                Some(client),
                "https://backend/base",
                set_host("other"),
                "https",
                "other",
            ),
            (
                None,
                "https://u:p@[::1]:1/base",
                default(),
                "https",
                "[::1]:1",
            ),
            (
                Some(""),
                "http://backend:1/base",
                default(),
                "http",
                "backend:1",
            ),
        ] {
            let request = Request::get("/a?b").version(Version::HTTP_10);
            let request = match host {
                Some(host) => request.header("host", host),
                None => request,
            };
            let request = forwarded(request, upstream, &config, true);
            assert_eq!(request.uri, *format!("{scheme}://{authority}/base/a?b"));
            assert!(!request.headers.contains_key("host"));
        }
    }

    // Requirement: nothing is left of two `Host` lines beside `:authority`.
    #[test]
    fn an_http2_request_has_one_authority() {
        let config = ProxyConfig {
            headers_to_add: vec![(http::header::HOST, "other".to_owned())],
            ..ProxyConfig::default()
        };
        let request = Request::get("/").header("host", "app.example");
        let request = forwarded(request, "http://backend", &config, true);
        assert_eq!(request.uri, "http://app.example/");
        assert!(!request.headers.contains_key("host"));
    }

    // Requirement: HTTP/1.1 has the authority in `Host` only, and the target in origin-form (RFC
    // 9112 section 3.2.1).
    #[test]
    fn an_http1_request_has_an_origin_form_target() {
        let request = Request::get("/a?b").header("host", "app.example");
        let request = forwarded(
            request,
            "https://backend/base",
            &ProxyConfig::default(),
            false,
        );
        assert_eq!(request.uri, "/base/a?b");
        assert_eq!(lines(&request.headers, "host"), ["app.example"]);
    }

    // Requirement: a request for the whole server stays one (RFC 9113 section 8.3.1).
    #[test]
    fn an_asterisk_target_is_kept() {
        for is_http2 in [false, true] {
            let request = Request::options("*").header("host", "app.example");
            let request = forwarded(
                request,
                "http://backend/base",
                &ProxyConfig::default(),
                is_http2,
            );
            assert_eq!(request.uri.path(), "*", "{is_http2}");
        }
    }

    // Requirement: a gateway adds itself to `Via` in every request that it sends on (RFC 9110
    // section 7.6.3). `request_header` has the last word.
    #[test]
    fn a_request_has_via_unless_it_is_removed() {
        let without = ProxyConfig {
            headers_to_remove: vec![http::header::VIA],
            ..ProxyConfig::default()
        };
        let other = ProxyConfig {
            headers_to_replace: vec![(http::header::VIA, "1.1 edge".to_owned())],
            ..ProxyConfig::default()
        };
        for (config, via) in [
            (&ProxyConfig::default(), &["1.0 a, 2.0 ferric"][..]),
            (&without, &[]),
            (&other, &["1.1 edge"]),
        ] {
            for is_http2 in [false, true] {
                let request = Request::get("/")
                    .version(Version::HTTP_2)
                    .header("host", "app.example")
                    .header("via", "1.0 a");
                let request = forwarded(request, "http://backend", config, is_http2);
                assert_eq!(lines(&request.headers, "via"), via);
            }
        }
    }
}
