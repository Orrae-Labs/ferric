//! CORS preflight handling and response header injection.

use http::header::{
    ACCESS_CONTROL_ALLOW_CREDENTIALS, ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS,
    ACCESS_CONTROL_ALLOW_ORIGIN, ACCESS_CONTROL_EXPOSE_HEADERS, ACCESS_CONTROL_MAX_AGE,
    ACCESS_CONTROL_REQUEST_METHOD, ORIGIN, VARY,
};
use http::{HeaderMap, HeaderValue, Method};

use crate::config::{AllowedOrigins, CorsConfig};

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn is_preflight(method: &Method, headers: &HeaderMap) -> bool {
    *method == Method::OPTIONS
        && headers.contains_key(ORIGIN)
        && headers.contains_key(ACCESS_CONTROL_REQUEST_METHOD)
}

/// Whether the policy allows a request with this `Origin`, which is `None` if the request
/// has none.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn allows(cors: &CorsConfig, origin: Option<&HeaderValue>) -> bool {
    match &cors.origins {
        AllowedOrigins::Any => true,
        AllowedOrigins::Listed(listed) => {
            origin.is_some_and(|origin| listed.iter().any(|listed| listed.as_str() == origin))
        }
    }
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn apply_cors_headers(
    headers: &mut HeaderMap,
    cors: &CorsConfig,
    origin: Option<&HeaderValue>,
) {
    let varies_by_origin = match &cors.origins {
        AllowedOrigins::Any => false,
        AllowedOrigins::Listed(listed) => !listed.is_empty(),
    };
    if varies_by_origin && !varies_by(headers, "Origin") {
        headers.append(VARY, HeaderValue::from_static("Origin"));
    }

    if !allows(cors, origin) {
        return;
    }
    let (allow_origin, may_allow_credentials) = match (&cors.origins, origin) {
        (AllowedOrigins::Listed(_), Some(origin)) => (origin.clone(), true),
        (AllowedOrigins::Listed(_), None) | (AllowedOrigins::Any, _) => {
            (HeaderValue::from_static("*"), false)
        }
    };
    headers.insert(ACCESS_CONTROL_ALLOW_ORIGIN, allow_origin);
    if cors.credentials && may_allow_credentials {
        headers.insert(
            ACCESS_CONTROL_ALLOW_CREDENTIALS,
            HeaderValue::from_static("true"),
        );
    }
    if !cors.methods.is_empty() {
        let methods = cors.methods.join(", ");
        if let Ok(header_value) = HeaderValue::from_str(&methods) {
            headers.insert(ACCESS_CONTROL_ALLOW_METHODS, header_value);
        }
    }
    if !cors.headers.is_empty() {
        let allowed = cors.headers.join(", ");
        if let Ok(header_value) = HeaderValue::from_str(&allowed) {
            headers.insert(ACCESS_CONTROL_ALLOW_HEADERS, header_value);
        }
    }
    if let Some(max_age) = cors.max_age {
        headers.insert(ACCESS_CONTROL_MAX_AGE, HeaderValue::from(max_age));
    }
    if !cors.expose_headers.is_empty() {
        let exposed = cors.expose_headers.join(", ");
        if let Ok(header_value) = HeaderValue::from_str(&exposed) {
            headers.insert(ACCESS_CONTROL_EXPOSE_HEADERS, header_value);
        }
    }
}

/// Whether the response already names the request header `name` in `Vary`.
fn varies_by(headers: &HeaderMap, name: &str) -> bool {
    headers.get_all(VARY).iter().any(|value| {
        value.as_bytes().split(|&byte| byte == b',').any(|listed| {
            let listed = listed.trim_ascii();
            listed == b"*" || listed.eq_ignore_ascii_case(name.as_bytes())
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE: HeaderValue = HeaderValue::from_static("https://example.com");
    const OTHER: HeaderValue = HeaderValue::from_static("https://other.example");

    #[test]
    fn max_age_is_written_in_decimal_seconds() {
        let cors = CorsConfig {
            origins: AllowedOrigins::from(vec!["https://example.com".to_string()]),
            max_age: Some(600),
            ..CorsConfig::default()
        };
        let mut headers = HeaderMap::new();
        apply_cors_headers(&mut headers, &cors, Some(&EXAMPLE));
        assert_eq!(headers.get(ACCESS_CONTROL_MAX_AGE).unwrap(), "600");
    }

    fn cors_with_origins(origins: &[&str]) -> CorsConfig {
        CorsConfig {
            origins: AllowedOrigins::from(
                origins.iter().map(ToString::to_string).collect::<Vec<_>>(),
            ),
            credentials: true,
            ..CorsConfig::default()
        }
    }

    #[test]
    fn wildcard_origin_allows_any_without_credentials_or_vary() {
        let cors = cors_with_origins(&["https://example.com", "*"]);
        let mut headers = HeaderMap::new();
        apply_cors_headers(&mut headers, &cors, Some(&OTHER));
        assert_eq!(headers.get(ACCESS_CONTROL_ALLOW_ORIGIN).unwrap(), "*");
        assert!(!headers.contains_key(ACCESS_CONTROL_ALLOW_CREDENTIALS));
        assert!(!headers.contains_key(VARY));
    }

    #[test]
    fn listed_origin_is_echoed_with_credentials_and_vary() {
        let cors = cors_with_origins(&["https://example.com"]);
        let mut headers = HeaderMap::new();
        headers.insert(VARY, HeaderValue::from_static("Accept-Encoding"));
        apply_cors_headers(&mut headers, &cors, Some(&EXAMPLE));
        assert_eq!(
            headers.get(ACCESS_CONTROL_ALLOW_ORIGIN).unwrap(),
            "https://example.com"
        );
        assert_eq!(
            headers.get(ACCESS_CONTROL_ALLOW_CREDENTIALS).unwrap(),
            "true"
        );
        let varies: Vec<_> = headers.get_all(VARY).iter().collect();
        assert_eq!(varies, ["Accept-Encoding", "Origin"]);
    }

    // Requirement: the fields of `Vary` that the response already has stay as they are,
    // also with bytes that are not ASCII (RFC 9110 sections 5.3 and 12.5.5).
    #[test]
    fn vary_keeps_what_the_response_has() {
        let cors = cors_with_origins(&["https://example.com"]);
        for (existing, is_added) in [
            (&b"Accept-Encoding"[..], true),
            (b"X-\xff, Accept", true),
            (b"X-Origin", true),
            (b"accept , origin", false),
            (b"*", false),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(VARY, HeaderValue::from_bytes(existing).unwrap());
            apply_cors_headers(&mut headers, &cors, Some(&EXAMPLE));
            let varies: Vec<_> = headers
                .get_all(VARY)
                .iter()
                .map(HeaderValue::as_bytes)
                .collect();
            let mut expected = vec![existing];
            if is_added {
                expected.push(b"Origin");
            }
            assert_eq!(varies, expected);
        }
    }

    #[test]
    fn unlisted_origin_gets_no_cors_headers() {
        let cors = cors_with_origins(&["https://example.com"]);
        let mut headers = HeaderMap::new();
        apply_cors_headers(&mut headers, &cors, Some(&OTHER));
        assert!(!headers.contains_key(ACCESS_CONTROL_ALLOW_ORIGIN));
        assert!(!headers.contains_key(ACCESS_CONTROL_ALLOW_CREDENTIALS));
    }

    #[test]
    fn empty_origins_add_no_headers() {
        let cors = cors_with_origins(&[]);
        let mut headers = HeaderMap::new();
        apply_cors_headers(&mut headers, &cors, None);
        assert!(headers.is_empty());
    }
}
