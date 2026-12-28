//! Key extraction strategies for rate limiting.
//!
//! Supported key types:
//! - `remote_address`: the client's IP address
//! - `uri`: the request URI path
//! - `request.header.<name>`: value of a specific request header

use ferron_http::HttpContext;
use http::HeaderName;

/// Strategy for extracting a rate limit key from an HTTP request.
#[derive(Debug, Clone)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum KeyExtractor {
    RemoteAddress,
    Uri,
    Header(HeaderName),
}

/// Most values of a header that have their own keys in one request.
const MAX_HEADER_KEYS: usize = 3;

/// The key of all requests with more different values. It is no escaped value.
const TOO_MANY_VALUES_KEY: &str = r"\* (too many values)";

impl KeyExtractor {
    /// Supported formats:
    /// - `"remote_address"` -> `RemoteAddress`
    /// - `"uri"` -> `Uri`
    /// - `"request.header.X-Api-Key"` -> `Header("x-api-key")`
    #[must_use]
    pub(crate) fn parse(s: &str) -> Option<Self> {
        match s {
            "remote_address" => Some(Self::RemoteAddress),
            "uri" => Some(Self::Uri),
            _ => s
                .strip_prefix("request.header.")
                .and_then(|name| HeaderName::from_bytes(name.as_bytes()).ok())
                .map(Self::Header),
        }
    }

    /// Extract the rate limit keys from the given HTTP context, sorted. The request
    /// needs a token for each of them.
    ///
    /// Returns nothing if the request has no key, because the header is absent or the
    /// client address is unknown.
    pub(crate) fn extract(&self, ctx: &HttpContext) -> Vec<String> {
        match self {
            Self::RemoteAddress => ctx
                .remote_address
                .iter()
                .map(|a| a.ip().to_string())
                .collect(),
            Self::Uri => ctx
                .routing_uri
                .as_ref()
                .or_else(|| ctx.req.as_ref().map(http::Request::uri))
                .iter()
                .map(|uri| uri.path().to_string())
                .collect(),
            Self::Header(name) => ctx
                .req
                .as_ref()
                .map_or_else(Vec::new, |request| header_keys(request.headers(), name)),
        }
    }
}

/// A key for each value of the header, because the backend can use any of them.
/// With one key for all values together, a client could get a new bucket for each
/// request with a random value next to the one that counts.
fn header_keys(headers: &http::HeaderMap, name: &HeaderName) -> Vec<String> {
    let mut keys: Vec<String> = Vec::new();
    for value in headers.get_all(name) {
        // Escaped, because a value that is not text would otherwise have no key,
        // and any client can send one.
        let key = value.as_bytes().escape_ascii().to_string();
        if keys.contains(&key) {
            continue;
        }
        if keys.len() >= MAX_HEADER_KEYS {
            return vec![TOO_MANY_VALUES_KEY.to_string()];
        }
        keys.push(key);
    }
    keys.sort_unstable();
    keys
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use http::HeaderValue;
    use http_body_util::{BodyExt, Empty};

    use super::*;

    fn header_keys(value: Option<&[u8]>) -> Vec<String> {
        let mut request = http::Request::new(
            Empty::<Bytes>::new()
                .map_err(|never| match never {})
                .boxed_unsync(),
        );
        if let Some(value) = value {
            let value = HeaderValue::from_bytes(value).unwrap();
            request.headers_mut().insert("x-api-key", value);
        }
        let mut ctx = HttpContext::default();
        ctx.req = Some(request);
        KeyExtractor::parse("request.header.X-Api-Key")
            .unwrap()
            .extract(&ctx)
    }

    // Requirement: only a request without the header has no key, and different
    // values never have the same one.
    #[test]
    fn every_header_value_has_its_own_key() {
        let values: [&[u8]; 6] = [b"", b"a", b"\xff", b"\xfe", b"\\xff", "\u{fc}".as_bytes()];
        let keys: std::collections::HashSet<_> = values
            .iter()
            .map(|value| header_keys(Some(value)))
            .collect();
        assert_eq!(keys.len(), values.len(), "{keys:?}");
        assert!(keys.iter().all(|keys| keys.len() == 1), "{keys:?}");
        assert_eq!(header_keys(None), Vec::<String>::new());
    }

    #[test]
    fn a_header_name_that_no_request_can_have_is_refused() {
        for key in [
            "request.header.",
            "request.header.X Api Key",
            "request.header.x:y",
        ] {
            assert!(KeyExtractor::parse(key).is_none(), "{key}");
        }
    }
}
