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

    /// Extract a rate limit key from the given HTTP context.
    ///
    /// Returns `None` if the request has no key, because the header is absent or the
    /// client address is unknown.
    pub(crate) fn extract(&self, ctx: &HttpContext) -> Option<String> {
        match self {
            Self::RemoteAddress => ctx.remote_address.map(|a| a.ip().to_string()),
            Self::Uri => ctx.routing_uri.as_ref().map_or_else(
                || ctx.req.as_ref().map(|r| r.uri().path().to_string()),
                |uri| Some(uri.path().to_string()),
            ),
            // Escaped, because a value that is not text would otherwise have no key,
            // and any client can send one.
            Self::Header(name) => {
                let value = ctx.req.as_ref()?.headers().get(name)?;
                Some(value.as_bytes().escape_ascii().to_string())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use http::HeaderValue;
    use http_body_util::{BodyExt, Empty};

    use super::*;

    fn header_key(value: Option<&[u8]>) -> Option<String> {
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
            .map(|value| header_key(Some(value)).unwrap())
            .collect();
        assert_eq!(keys.len(), values.len(), "{keys:?}");
        assert_eq!(header_key(None), None);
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
