//! Session affinity (sticky session) implementation for the proxy.

use std::fmt::Write as _;

use ferric_http::variables::resolve_variable;

use crate::types::affinity::AffinityType;

/// Extract the affinity key + cookie status from the request.
pub(super) fn extract_affinity_key(
    affinity: Option<&crate::config::AffinityConfig>,
    ctx: &ferric_http::HttpContext,
) -> Option<(Vec<u8>, bool)> {
    let affinity = affinity?;

    let (key, cookie_set) = match &affinity.affinity_type {
        AffinityType::Cookie(cfg) => {
            let req = ctx.req.as_ref()?;
            let cookie = req
                .headers()
                .get(http::header::COOKIE)
                .and_then(|h| h.to_str().ok())
                .and_then(|v| parse_cookie_value(v, &cfg.name));
            let cookie_set = cookie.is_some();
            (
                cookie
                    .unwrap_or_else(|| {
                        // Randomly generate a string...
                        let random_bytes: [u8; 8] = rand::random();
                        random_bytes.iter().fold(
                            String::with_capacity(random_bytes.len() * 2),
                            |mut result, byte| {
                                let _infallible = write!(result, "{byte:02x}");
                                result
                            },
                        )
                    })
                    .as_bytes()
                    .to_vec(),
                cookie_set,
            )
        }
        AffinityType::Header(header_name) => {
            let req = ctx.req.as_ref()?;
            let header_value = req.headers().get(header_name)?;
            (header_value.as_bytes().to_vec(), false)
        }
        AffinityType::Ip => (ctx.remote_address?.ip().to_string().into_bytes(), false),
        AffinityType::Hash { variable, .. } => {
            // For hash affinity, use the variable value as the key
            // Variables are resolved from the request context
            (resolve_variable(variable, ctx)?.into_bytes(), false)
        }
    };

    if key.is_empty() {
        return None;
    }

    Some((key, cookie_set))
}

/// Parse a specific cookie value from a Cookie header string.
#[inline]
fn parse_cookie_value(cookie_header: &str, name: &str) -> Option<String> {
    cookie_header
        .split(';')
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(cookie_name, value)| *cookie_name == name && !value.is_empty())
        .map(|(_, value)| value.to_owned())
}

/// Set the affinity cookie on the response if using cookie affinity
/// and no valid cookie was present in the request.
pub(super) fn maybe_set_affinity_cookie(
    resp: ferric_http::HttpResponse,
    affinity: Option<&crate::config::AffinityConfig>,
    backend_id: Option<String>,
) -> ferric_http::HttpResponse {
    let Some(affinity) = affinity else {
        return resp;
    };

    let AffinityType::Cookie(cookie_cfg) = &affinity.affinity_type else {
        return resp;
    };

    // Only set cookie if we have a valid affinity key
    let Some(backend_id) = backend_id else {
        return resp;
    };

    let mut cookie_value = format!(
        "{}={}; Path={}",
        cookie_cfg.name, backend_id, cookie_cfg.path
    );

    if let Some(ttl) = cookie_cfg.ttl {
        // Format as Max-Age in seconds
        let _infallible = write!(cookie_value, "; Max-Age={}", ttl.as_secs());
    }

    if let Some(ref domain) = cookie_cfg.domain {
        let _infallible = write!(cookie_value, "; Domain={domain}");
    }

    if cookie_cfg.secure {
        cookie_value.push_str("; Secure");
    }

    if cookie_cfg.httponly {
        cookie_value.push_str("; HttpOnly");
    }

    let _infallible = write!(cookie_value, "; SameSite={}", cookie_cfg.samesite.as_str());

    match resp {
        ferric_http::HttpResponse::Custom(mut resp) => {
            if let Ok(header_value) = http::HeaderValue::from_str(&cookie_value) {
                // The backend can set cookies of its own.
                resp.headers_mut()
                    .append(http::header::SET_COOKIE, header_value);
            }
            ferric_http::HttpResponse::Custom(resp)
        }
        other
        @ (ferric_http::HttpResponse::BuiltinError(..) | ferric_http::HttpResponse::Abort) => other,
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use ferric_http::HttpResponse;
    use http::header::SET_COOKIE;
    use http_body_util::{BodyExt as _, Empty};

    use super::*;
    use crate::types::affinity::CookieAffinityConfig;

    // Requirement: the affinity key is the first value that the client sent for
    // the cookie. A cookie without a value is as good as none.
    #[test]
    fn the_cookie_value_is_found_by_its_exact_name() {
        for (header, value) in [
            ("sticky=1", Some("1")),
            ("a=b; sticky=1=2 ; sticky=3", Some("1=2")),
            ("sticky=; sticky=1", Some("1")),
            ("sticky=", None),
            ("sticky", None),
            ("not_sticky=1; Sticky=2", None),
            ("", None),
        ] {
            assert_eq!(
                parse_cookie_value(header, "sticky").as_deref(),
                value,
                "{header:?}"
            );
        }
    }

    // Requirement: the affinity cookie does not replace cookies of the backend,
    // such as the session cookie of a login.
    #[test]
    fn affinity_cookie_keeps_the_cookies_of_the_backend() {
        let affinity = crate::config::AffinityConfig {
            affinity_type: AffinityType::Cookie(CookieAffinityConfig::default()),
        };
        let body = Empty::<Bytes>::new()
            .map_err(|never| match never {})
            .boxed_unsync();
        let response = http::Response::builder()
            .header(SET_COOKIE, "session=1")
            .header(SET_COOKIE, "language=en")
            .body(body)
            .unwrap();

        let response = maybe_set_affinity_cookie(
            HttpResponse::Custom(response),
            Some(&affinity),
            Some("key".to_owned()),
        );

        let HttpResponse::Custom(response) = response else {
            panic!("the response must stay a custom one");
        };
        let cookies: Vec<_> = response.headers().get_all(SET_COOKIE).iter().collect();
        assert_eq!(
            cookies,
            [
                "session=1",
                "language=en",
                "ferric_sticky=key; Path=/; HttpOnly; SameSite=Lax"
            ]
        );
    }
}
