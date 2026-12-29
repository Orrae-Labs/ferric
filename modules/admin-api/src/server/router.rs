use std::convert::Infallible;
use std::sync::Arc;

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::digest::{SHA256, digest};
use http_body_util::Full;
use hyper::body::Bytes;
use hyper::body::Incoming;
use hyper::{Request, Response};

use crate::config::AdminConfig;
use crate::handlers::{
    AdminState, admin_metrics_middleware, config_handler, health_handler, plain_response,
    reload_get_handler, reload_handler, runtime_handler, status_handler,
};

/// Returns the 401 response for a request without the configured bearer
/// token, or `None` when the request may proceed. `/health` is always exempt.
fn bearer_auth_middleware(
    request: &Request<Incoming>,
    auth_token: Option<&str>,
) -> Option<Response<Full<Bytes>>> {
    let required_token = auth_token?;

    // Exempt /health from authentication (needed for load balancer / orchestrator probes)
    if request.uri().path() == "/health" {
        return None;
    }

    let challenge = bearer_challenge(request.headers(), required_token)?;
    let mut response = plain_response(http::StatusCode::UNAUTHORIZED, b"Unauthorized");
    response
        .headers_mut()
        .insert(http::header::WWW_AUTHENTICATE, challenge);
    Some(response)
}

/// The challenge for a request without the required token, or `None` when the request has it. It
/// has a parameter, and an error only when the request had a token (RFC 6750 section 3).
fn bearer_challenge(headers: &http::HeaderMap, required_token: &str) -> Option<http::HeaderValue> {
    let token = headers
        .get(http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("Bearer"))
        .map(|(_, token)| token.trim_start_matches(' '));
    let challenge = match token {
        Some(token) if tokens_match(token, required_token) => return None,
        Some(_wrong) => r#"Bearer realm="admin", error="invalid_token""#,
        None => r#"Bearer realm="admin""#,
    };
    Some(http::HeaderValue::from_static(challenge))
}

/// Compares digests, which have one length, so that the time tells a client neither how much of
/// its token is right nor how long the required one is.
fn tokens_match(token: &str, required_token: &str) -> bool {
    let [token, required_token] =
        [token, required_token].map(|text| digest(&SHA256, text.as_bytes()));
    verify_slices_are_equal(token.as_ref(), required_token.as_ref()).is_ok()
}

pub(super) async fn request_fn(
    request: Request<Incoming>,
    state: AdminState,
    config: Arc<AdminConfig>,
) -> Result<hyper::Response<Full<Bytes>>, Infallible> {
    let state = &state;
    Ok(
        admin_metrics_middleware(request, &state.events, |request| async move {
            if let Some(unauthorized) =
                bearer_auth_middleware(&request, config.auth_token.as_deref())
            {
                return unauthorized;
            }

            // FIXME: each endpoint is kept by hand in five places that nothing
            // checks against each other: an AdminConfig flag, its parse in
            // config.rs, its validate_nested! line in validator.rs, its entry
            // in loader.rs, and the path and method pair here. A closed endpoint
            // enum would cover all but the validator, whose macro takes the
            // directive name as an identifier.
            if config.health
                && request.uri().path() == "/health"
                && request.method() == hyper::Method::GET
            {
                return health_handler().await;
            }
            if config.status
                && request.uri().path() == "/status"
                && request.method() == hyper::Method::GET
            {
                return status_handler().await;
            }
            if config.config
                && request.uri().path() == "/config"
                && request.method() == hyper::Method::GET
            {
                return config_handler(state).await;
            }
            if config.reload_post
                && request.uri().path() == "/reload"
                && request.method() == hyper::Method::POST
            {
                return reload_handler(state).await;
            }
            if config.reload_get
                && request.uri().path() == "/reload"
                && request.method() == hyper::Method::GET
            {
                return reload_get_handler().await;
            }
            if config.runtime
                && request.uri().path() == "/runtime"
                && request.method() == hyper::Method::GET
            {
                return runtime_handler().await;
            }

            plain_response(http::StatusCode::NOT_FOUND, b"Not found")
        })
        .await,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    // Requirement: RFC 6750 section 3, the challenge has a parameter after `Bearer`, and
    // `invalid_token` only if the request had a token.
    #[test]
    fn a_refusal_says_what_is_wrong_with_the_token() {
        const NO_TOKEN: Option<&str> = Some(r#"Bearer realm="admin""#);
        const WRONG_TOKEN: Option<&str> = Some(r#"Bearer realm="admin", error="invalid_token""#);
        for (authorization, challenge) in [
            (None, NO_TOKEN),
            (Some("Basic dXNlcjpwYXNz"), NO_TOKEN),
            (Some("Bearer wrong"), WRONG_TOKEN),
            (Some("Bearer "), WRONG_TOKEN),
            (Some("Bearer secret"), None),
            // The name of a scheme has no case (RFC 9110 section 11.1).
            (Some("bearer secret"), None),
            (Some("BEARER  secret"), None),
            (Some("bearer SECRET"), WRONG_TOKEN),
            (Some("Bearersecret"), NO_TOKEN),
        ] {
            let headers = authorization
                .map(|value| {
                    let value = http::HeaderValue::from_static(value);
                    (http::header::AUTHORIZATION, value)
                })
                .into_iter()
                .collect();
            let received = bearer_challenge(&headers, "secret");
            let received = received.as_ref().map(|value| value.to_str().unwrap());
            assert_eq!(received, challenge, "{authorization:?}");
        }
    }
}
