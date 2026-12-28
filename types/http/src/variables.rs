//! HTTP variable resolution for templates and access logs.
//!
//! This module provides the [`resolve_variable`] function and the
//! [`var`] constants module. Variables are resolved from the HTTP
//! request, configuration, and per-request state stored in
//! [`HttpContext`].

use std::borrow::Cow;

use crate::HttpContext;

/// Variable name constants for use in templates and access logs.
///
/// These constants avoid magic strings throughout the codebase and
/// serve as the canonical reference for supported variable names.
pub mod var {
    /// The HTTP request method (e.g. `"GET"`, `"POST"`).
    pub const REQUEST_METHOD: &str = "request.method";
    /// The URI path component (e.g. `"/index.html"`).
    pub const REQUEST_URI_PATH: &str = "request.uri.path";
    /// The URI query string component (without leading `?`).
    pub const REQUEST_URI_QUERY: &str = "request.uri.query";
    /// The full URI path and query (e.g. `"/index.html?q=1"`).
    pub const REQUEST_URI: &str = "request.uri";
    /// The HTTP version string (e.g. `"HTTP/1.1"`, `"HTTP/2.0"`).
    pub const REQUEST_VERSION: &str = "request.version";
    /// The `Host` header value.
    pub const REQUEST_HOST: &str = "request.host";
    /// The request scheme: `"http"` or `"https"`.
    pub const REQUEST_SCHEME: &str = "request.scheme";
    /// Path info appended after a script filename (e.g. `"/test"` in `"/index.php/test"`).
    pub const REQUEST_PATH_INFO: &str = "request.path_info";
    /// Prefix for header variables: `request.header.<name>`. The name is
    /// case-insensitive, and `_` in it stands for `-`.
    pub const REQUEST_HEADER_PREFIX: &str = "request.header.";
    /// Prefix for query parameter variables: `request.uri.query.<name>`.
    pub const REQUEST_URI_QUERY_PREFIX: &str = "request.uri.query.";
    /// Prefix for cookie variables: `request.cookie.<name>`.
    pub const REQUEST_COOKIE_PREFIX: &str = "request.cookie.";
    /// The server's local IP address.
    pub const SERVER_IP: &str = "server.ip";
    /// The server's local port number.
    pub const SERVER_PORT: &str = "server.port";
    /// The remote client's IP address.
    pub const REMOTE_IP: &str = "remote.ip";
    /// The remote client's port number.
    pub const REMOTE_PORT: &str = "remote.port";
    /// The authenticated username (if authentication is enabled).
    pub const AUTH_USER: &str = "auth.user";
    /// The current W3C trace ID (32 hex chars).
    pub const TRACE_ID: &str = "trace.id";
    /// The current W3C span ID (16 hex chars).
    pub const TRACE_SPANID: &str = "trace.spanid";
    /// The client certificate Common Name (mTLS only).
    #[cfg(feature = "mtls")]
    pub const MTLS_CN: &str = "mtls.cn";
}

/// Canonicalize an IP address: convert IPv4-mapped IPv6 (`::ffff:x.x.x.x`) to IPv4.
#[inline]
#[must_use]
pub fn canonicalize_ip(ip: std::net::IpAddr) -> String {
    match ip {
        std::net::IpAddr::V4(_) => ip.to_string(),
        std::net::IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map_or_else(|| ip.to_string(), |v4| v4.to_string()),
    }
}

/// The decoded path that conditions compare with.
///
/// It comes from the routing path, so that a condition covers the same requests
/// as a `location`, whatever the client wrote and `url_sanitize` leaves as is.
///
/// Decoding `%2F` can put two slashes next to each other, as in `/%2Fadmin`.
/// Routing and files treat them as one, so a condition has to see one as well.
/// Bytes that are not UTF-8 become U+FFFD instead of leaving the whole path
/// encoded.
fn decode_path(path: &str) -> String {
    let bytes = urlencoding::decode_binary(path.as_bytes());
    let mut decoded = String::with_capacity(bytes.len());
    for character in String::from_utf8_lossy(&bytes).chars() {
        if character != '/' || !decoded.ends_with('/') {
            decoded.push(character);
        }
    }
    decoded
}

/// Resolves `request.uri.query.<name>`: the last value of that query
/// parameter, URL-decoded.
fn resolve_query_param(n: &str, ctx: &HttpContext) -> Option<String> {
    let query_param = n
        .trim_start_matches(var::REQUEST_URI_QUERY_PREFIX)
        .to_string();
    let query_string = ctx
        .original_uri
        .as_ref()
        .map(|u| u.query().unwrap_or("").to_string())
        .or_else(|| {
            ctx.req
                .as_ref()
                .map(|r| r.uri().query().unwrap_or("").to_string())
        });
    query_string.and_then(|query_string| {
        query_string
            .split('&')
            // Use last value, not first (this is standard when
            // multiple values are present, but only one is supported)
            .rev()
            .find_map(|p| {
                // W3 URI spec and RFC 3986 state that query parameter names are
                // case-sensitive.
                //
                // BUT, query parameter names can be URL-encoded, so handle that too.
                let (name, value) = p.split_once('=')?;
                urlencoding::decode(name)
                    .is_ok_and(|name| name == query_param)
                    .then_some(value)
            })
            .and_then(|value| urlencoding::decode(value).ok())
            .map(Cow::into_owned)
    })
}

/// Resolves `request.cookie.<name>`: the last value of that cookie,
/// URL-decoded.
fn resolve_cookie(n: &str, ctx: &HttpContext) -> Option<String> {
    let cookie_name = n.trim_start_matches(var::REQUEST_COOKIE_PREFIX).to_string();
    let cookie_header = ctx
        .req
        .as_ref()
        .and_then(|r| r.headers().get(http::header::COOKIE))
        .and_then(|v| v.to_str().ok());
    cookie_header.and_then(|cookie_header| {
        cookie_header
            .split(';')
            // Use last value, not first (this is RFC 6265-standard when
            // multiple values are present, but only one is supported)
            .rev()
            .map(str::trim)
            .find_map(|p| {
                let (name, value) = p.split_once('=')?;
                urlencoding::decode(name)
                    .is_ok_and(|name| name == cookie_name)
                    .then_some(value)
            })
            // Server-side frameworks typically decode URL-encoded cookie values,
            // so do the same here.
            .and_then(|value| urlencoding::decode(value).ok())
            .map(Cow::into_owned)
    })
}

/// Whether [`resolve_variable`] has a built-in variable of this name.
#[must_use]
pub fn is_variable_name(name: &str) -> bool {
    #[cfg(feature = "mtls")]
    if name == var::MTLS_CN {
        return true;
    }
    matches!(
        name,
        var::REQUEST_METHOD
            | var::REQUEST_URI_PATH
            | var::REQUEST_URI_QUERY
            | var::REQUEST_URI
            | var::REQUEST_VERSION
            | var::REQUEST_HOST
            | var::REQUEST_SCHEME
            | var::REQUEST_PATH_INFO
            | var::SERVER_IP
            | var::SERVER_PORT
            | var::REMOTE_IP
            | var::REMOTE_PORT
            | var::AUTH_USER
            | var::TRACE_ID
            | var::TRACE_SPANID
    ) || [
        var::REQUEST_HEADER_PREFIX,
        var::REQUEST_URI_QUERY_PREFIX,
        var::REQUEST_COOKIE_PREFIX,
    ]
    .iter()
    .any(|prefix| {
        name.strip_prefix(prefix)
            .is_some_and(|rest| !rest.is_empty())
    })
}

/// Resolve a variable by name from the HTTP context.
///
/// `request.path_info` and every name that is not in [`var`] come from
/// `ctx.variables`.
pub fn resolve_variable(name: &str, ctx: &HttpContext) -> Option<String> {
    match name {
        var::REQUEST_METHOD => ctx.req.as_ref().map(|r| r.method().to_string()),
        var::REQUEST_URI_PATH => ctx
            .routing_uri
            .as_ref()
            .or(ctx.original_uri.as_ref())
            .map(http::Uri::path)
            .or_else(|| ctx.req.as_ref().map(|r| r.uri().path()))
            .map(decode_path),
        var::REQUEST_URI_QUERY => ctx
            .original_uri
            .as_ref()
            .map(|u| u.query().unwrap_or("").to_string())
            .or_else(|| {
                ctx.req
                    .as_ref()
                    .map(|r| r.uri().query().unwrap_or("").to_string())
            }),
        var::REQUEST_URI => ctx
            .original_uri
            .as_ref()
            .map(|u| {
                u.path_and_query()
                    .map_or_else(|| u.path().to_string(), std::string::ToString::to_string)
            })
            .or_else(|| ctx.req.as_ref().map(|r| r.uri().to_string())),
        var::REQUEST_VERSION => ctx.req.as_ref().map(|r| match r.version() {
            http::Version::HTTP_09 => "HTTP/0.9".to_string(),
            http::Version::HTTP_10 => "HTTP/1.0".to_string(),
            http::Version::HTTP_11 => "HTTP/1.1".to_string(),
            http::Version::HTTP_2 => "HTTP/2.0".to_string(),
            http::Version::HTTP_3 => "HTTP/3.0".to_string(),
            _ => "unknown".to_string(),
        }),
        var::REQUEST_HOST => Some(ctx.hostname.clone().unwrap_or_default()),
        var::REQUEST_SCHEME => Some(if ctx.encrypted { "https" } else { "http" }.to_string()),
        var::SERVER_IP => Some(
            ctx.local_address
                .map_or_default(|addr| canonicalize_ip(addr.ip())),
        ),
        var::SERVER_PORT => Some(
            ctx.local_address
                .map_or_default(|addr| addr.port().to_string()),
        ),
        var::REMOTE_IP => Some(
            ctx.remote_address
                .map_or_default(|addr| canonicalize_ip(addr.ip())),
        ),
        var::REMOTE_PORT => Some(
            ctx.remote_address
                .map_or_default(|addr| addr.port().to_string()),
        ),
        var::AUTH_USER => Some(ctx.auth_user.clone().unwrap_or_default()),
        var::TRACE_ID => Some(
            crate::trace_context::current_event_trace_context(ctx)
                .map_or_else(Default::default, |ctx| {
                    String::from_utf8_lossy(&ctx.trace_id).into_owned()
                }),
        ),
        var::TRACE_SPANID => Some(
            crate::trace_context::current_event_trace_context(ctx)
                .map_or_else(Default::default, |ctx| {
                    String::from_utf8_lossy(&ctx.span_id).into_owned()
                }),
        ),
        #[cfg(feature = "mtls")]
        var::MTLS_CN => Some(
            ctx.get::<crate::mtls::MtlsCertificates>()
                .and_then(crate::mtls::MtlsCertificates::common_name)
                .unwrap_or_default(),
        ),
        n if n.starts_with(var::REQUEST_URI_QUERY_PREFIX) => resolve_query_param(n, ctx),
        n if n.starts_with(var::REQUEST_COOKIE_PREFIX) => resolve_cookie(n, ctx),
        n if n.starts_with(var::REQUEST_HEADER_PREFIX) => {
            let header_name = n
                .trim_start_matches(var::REQUEST_HEADER_PREFIX)
                .to_ascii_lowercase()
                .replace('_', "-");
            ctx.req
                .as_ref()
                .and_then(|r| r.headers().get(&header_name))
                .and_then(|v| v.to_str().ok())
                .map(std::string::ToString::to_string)
        }
        n => ctx.variables.get(n).cloned(),
    }
}

#[cfg(test)]
mod tests {
    use http_body_util::{BodyExt, Empty};

    use super::*;

    fn context(uri: &str, cookie: &str) -> HttpContext {
        let mut request = http::Request::new(
            Empty::<bytes::Bytes>::new()
                .map_err(|never| match never {})
                .boxed_unsync(),
        );
        *request.uri_mut() = uri.parse().unwrap();
        request
            .headers_mut()
            .insert(http::header::COOKIE, cookie.parse().unwrap());
        HttpContext {
            req: Some(request),
            ..HttpContext::default()
        }
    }

    // Requirement: names and values are URL-decoded, the last value counts, and
    // an entry without `=` has no value.
    #[test]
    fn query_parameters_and_cookies_resolve_to_their_last_decoded_value() {
        for (pairs, expected) in [
            (&["a=1", "a=2"][..], Some("2")),
            (&["%61=x%20y"], Some("x y")),
            (&["a=1", "a"], Some("1")),
            (&["a"], None),
            (&["a="], Some("")),
            (&["A=1"], None),
            (&["a=1=2", "b=3"], Some("1=2")),
            (&["a=%ff"], None),
        ] {
            let ctx = context(&format!("/?{}", pairs.join("&")), &pairs.join("; "));
            for name in ["request.uri.query.a", "request.cookie.a"] {
                assert_eq!(
                    resolve_variable(name, &ctx).as_deref(),
                    expected,
                    "{name} {pairs:?}"
                );
            }
        }
    }
}
