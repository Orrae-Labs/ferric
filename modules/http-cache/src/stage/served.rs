use std::io;
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use ferric_http::HttpResponse;
use http::header::{self, HeaderValue};
use http::{HeaderMap, Method, Response, StatusCode};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Empty, Full};

use crate::lscache::LS_CACHE;
use crate::store::{LookupEntry, remove_hop_by_hop_headers};

use super::helpers::client_conditionals_indicate_not_modified;
use super::response_helpers::{
    CacheHeaderState, ForwardReason, annotate_response_headers, append_lsc_cookies_as_set_cookie,
};

/// The state in which a cached entry is served to the client.
#[derive(Clone, Copy)]
pub(super) enum ServedState {
    Hit,
    StaleWhileRevalidate,
    Revalidated {
        /// The age of the 304, if a cache between Ferric and the origin sent it.
        age: Option<Duration>,
        forward: ForwardReason,
    },
    /// Instead of the error `status` of the upstream.
    StaleIfError {
        forward: ForwardReason,
        status: StatusCode,
    },
}

/// What the client asked for, as it sent it.
#[derive(Clone, Copy)]
pub(super) struct ClientRequest<'a> {
    pub(super) method: &'a Method,
    pub(super) headers: &'a HeaderMap,
}

/// Answers the client from a cached entry.
///
/// This is the single seam through which every served response passes: fresh
/// hits, singleflight-coalesced hits, stale-while-revalidate serves,
/// stale-if-error serves, and 304 revalidation rebuilds. The answer is a 304
/// when the entry satisfies the client's own preconditions (RFC 9111 section
/// 4.3.2), and the builtin error page for an entry stored without a body.
pub(super) fn answer(
    entry: LookupEntry,
    state: ServedState,
    client: ClientRequest<'_>,
    emit_ls_headers: bool,
) -> HttpResponse {
    if is_not_modified_for(client, &entry) {
        HttpResponse::Custom(serve_not_modified(&entry, state, emit_ls_headers))
    } else if entry.body.is_none() {
        let headers = served_headers(&entry, state, emit_ls_headers);
        HttpResponse::BuiltinError(entry.status.as_u16(), Some(headers))
    } else {
        let head_only = client.method == Method::HEAD;
        HttpResponse::Custom(serve(entry, state, head_only, emit_ls_headers))
    }
}

/// Whether the client's preconditions make the answer a 304. They count only
/// for an entry whose own answer is a success (RFC 9110 section 13.2.1).
///
/// Without `Last-Modified`, `If-Modified-Since` is compared with the time that
/// the response was made (RFC 9111 section 4.3.2).
fn is_not_modified_for(client: ClientRequest<'_>, entry: &LookupEntry) -> bool {
    if !entry.status.is_success() {
        return false;
    }
    let made_at = || {
        entry.headers.get(header::DATE).cloned().or_else(|| {
            let made_at = SystemTime::now().checked_sub(entry.age)?;
            HeaderValue::from_str(&httpdate::fmt_http_date(made_at)).ok()
        })
    };
    let modified = entry.last_modified.clone().or_else(made_at);
    client_conditionals_indicate_not_modified(
        client.method,
        client.headers,
        entry.etag.as_ref(),
        modified.as_ref(),
    )
}

/// The header fields of an entry for the client, without those that belong to
/// one connection or one client, and with the cache state.
fn served_headers(entry: &LookupEntry, state: ServedState, emit_ls_headers: bool) -> HeaderMap {
    // Storing a response already strips hop-by-hop fields and Set-Cookie.
    // They are stripped per hit as well, for persisted entries and entries
    // that tests build.
    let mut headers = (*entry.headers).clone();
    remove_hop_by_hop_headers(&mut headers);
    headers.remove(&LS_CACHE);
    headers.remove(header::AGE);
    headers.remove(header::SET_COOKIE);
    let annotation = match state {
        ServedState::Hit => CacheHeaderState::Hit {
            scope: entry.scope,
            age: entry.age,
        },
        ServedState::StaleWhileRevalidate => CacheHeaderState::StaleWhileRevalidate {
            scope: entry.scope,
            age: entry.age,
        },
        ServedState::StaleIfError { forward, status } => CacheHeaderState::StaleIfError {
            scope: entry.scope,
            age: entry.age,
            forward,
            status,
        },
        ServedState::Revalidated { age, forward } => {
            if let Some(age) = age {
                headers.insert(header::AGE, HeaderValue::from(age.as_secs()));
            }
            CacheHeaderState::Revalidated { forward }
        }
    };
    annotate_response_headers(&mut headers, annotation, emit_ls_headers);
    headers
}

/// Builds the full response for a cached entry, with the stored cookies and the
/// `Content-Length` of a `HEAD` answer.
fn serve(
    entry: LookupEntry,
    state: ServedState,
    head_only: bool,
    emit_ls_headers: bool,
) -> Response<UnsyncBoxBody<Bytes, io::Error>> {
    let mut headers = served_headers(&entry, state, emit_ls_headers);
    if !matches!(state, ServedState::Revalidated { .. }) {
        append_lsc_cookies_as_set_cookie(&mut headers, &entry.lsc_cookies);
    }
    if head_only
        && !headers.contains_key(header::CONTENT_LENGTH)
        && let Some(body) = &entry.body
    {
        headers.insert(header::CONTENT_LENGTH, HeaderValue::from(body.len()));
    }

    let mut response = Response::new(match entry.body {
        Some(body) if !head_only => Full::new(body)
            .map_err(|error: std::convert::Infallible| match error {})
            .boxed_unsync(),
        Some(_) | None => empty_body(),
    });
    *response.status_mut() = entry.status;
    *response.headers_mut() = headers;
    response
}

/// Assemble a local `304 Not Modified` response for a cached entry when the
/// client's conditional headers match the stored validators. RFC 9110
/// section 15.4.5: the 304 must carry the same validators (and other metadata) that
/// a 200 response would, so the response reuses the stored headers without a
/// body or content length.
fn serve_not_modified(
    entry: &LookupEntry,
    state: ServedState,
    emit_ls_headers: bool,
) -> Response<UnsyncBoxBody<Bytes, io::Error>> {
    let mut headers = served_headers(entry, state, emit_ls_headers);
    headers.remove(header::CONTENT_LENGTH);
    let mut response = Response::new(empty_body());
    *response.status_mut() = StatusCode::NOT_MODIFIED;
    *response.headers_mut() = headers;
    response
}

fn empty_body() -> UnsyncBoxBody<Bytes, io::Error> {
    Empty::<Bytes>::new()
        .map_err(|error| match error {})
        .boxed_unsync()
}

#[cfg(test)]
mod tests {
    use http::HeaderName;

    use crate::policy::CacheScope;

    use super::super::response_helpers::CACHE_STATUS_HEADER;
    use super::*;

    fn test_entry() -> LookupEntry {
        LookupEntry {
            scope: CacheScope::Public,
            status: StatusCode::OK,
            headers: std::sync::Arc::new(HeaderMap::new()),
            body: Some(Bytes::from_static(b"hello")),
            lsc_cookies: std::sync::Arc::new(Vec::new()),
            created_at: std::time::Instant::now(),
            age: Duration::from_secs(5),
            etag: None,
            last_modified: None,
            stale_if_error: None,
            must_revalidate: false,
            ttl: Duration::from_secs(60),
        }
    }

    #[tokio::test]
    async fn hit_response_uses_empty_body_for_head() {
        let response = serve(test_entry(), ServedState::Hit, true, false);
        let collected = response.into_body().collect().await.unwrap().to_bytes();
        assert!(collected.is_empty());
    }

    #[tokio::test]
    async fn hit_response_annotates_cache_status() {
        let response = serve(test_entry(), ServedState::Hit, false, false);
        assert_eq!(response.status(), StatusCode::OK);
        let status = response
            .headers()
            .get(CACHE_STATUS_HEADER)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(status.contains("hit"));
        let collected = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(collected, Bytes::from_static(b"hello"));
    }

    #[tokio::test]
    async fn stale_while_revalidate_response_annotates_stale() {
        let response = serve(
            test_entry(),
            ServedState::StaleWhileRevalidate,
            false,
            false,
        );
        let status = response
            .headers()
            .get(CACHE_STATUS_HEADER)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(status.contains("stale-while-revalidate"));
    }

    #[tokio::test]
    async fn stale_if_error_response_annotates_stale() {
        let response = serve(
            test_entry(),
            ServedState::StaleIfError {
                forward: ForwardReason::Stale,
                status: StatusCode::BAD_GATEWAY,
            },
            false,
            false,
        );
        let status = response
            .headers()
            .get(CACHE_STATUS_HEADER)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(status.contains("stale-if-error"));
        assert!(!status.contains("stale-while-revalidate"));
    }

    #[tokio::test]
    async fn revalidated_response_annotates_revalidated() {
        let response = serve(
            test_entry(),
            ServedState::Revalidated {
                age: None,
                forward: ForwardReason::Stale,
            },
            false,
            false,
        );
        let status = response
            .headers()
            .get(CACHE_STATUS_HEADER)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(status.contains("revalidated"));
    }

    #[test]
    fn head_response_gets_content_length_from_stored_body() {
        let response = serve(test_entry(), ServedState::Hit, true, false);
        assert_eq!(response.headers().get(header::CONTENT_LENGTH).unwrap(), "5");
    }

    // Requirement: RFC 9211 section 2: "caches SHOULD preserve the existing field
    // value". This test once required that the stored value was dropped.
    #[test]
    fn serve_strips_internal_headers_and_keeps_the_cache_status_of_others() {
        let mut entry = test_entry();
        std::sync::Arc::make_mut(&mut entry.headers)
            .insert(&LS_CACHE, HeaderValue::from_static("hit"));
        std::sync::Arc::make_mut(&mut entry.headers)
            .insert(header::AGE, HeaderValue::from_static("999"));
        std::sync::Arc::make_mut(&mut entry.headers).insert(
            CACHE_STATUS_HEADER,
            HeaderValue::from_static("OriginCache; hit"),
        );
        let response = serve(entry, ServedState::Hit, false, false);
        assert!(response.headers().get(&LS_CACHE).is_none());
        assert_eq!(response.headers().get(header::AGE).unwrap(), "5");
        assert_eq!(
            response.headers().get(CACHE_STATUS_HEADER).unwrap(),
            "OriginCache; hit, FerricCache; hit; detail=public; age=5"
        );
    }

    #[test]
    fn serve_strips_hop_by_hop_headers_and_connection_named_fields() {
        let mut entry = test_entry();
        std::sync::Arc::make_mut(&mut entry.headers)
            .insert(header::CONNECTION, HeaderValue::from_static("X-Custom"));
        std::sync::Arc::make_mut(&mut entry.headers).insert(
            "X-Custom".parse::<HeaderName>().unwrap(),
            HeaderValue::from_static("1"),
        );
        std::sync::Arc::make_mut(&mut entry.headers).insert(
            header::TRANSFER_ENCODING,
            HeaderValue::from_static("chunked"),
        );
        std::sync::Arc::make_mut(&mut entry.headers)
            .insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        let response = serve(entry, ServedState::Hit, false, false);
        assert!(response.headers().get(header::CONNECTION).is_none());
        assert!(response.headers().get("X-Custom").is_none());
        assert!(response.headers().get(header::TRANSFER_ENCODING).is_none());
        assert!(response.headers().get(header::UPGRADE).is_none());
    }

    #[test]
    fn serve_never_replays_set_cookie_but_rehydrates_lsc_cookies() {
        let mut entry = test_entry();
        std::sync::Arc::make_mut(&mut entry.headers).insert(
            header::SET_COOKIE,
            HeaderValue::from_static("origin_session=stale"),
        );
        entry.lsc_cookies =
            std::sync::Arc::new(vec![HeaderValue::from_static("ferric_session=abc")]);
        let response = serve(entry, ServedState::Hit, false, false);
        let set_cookies: Vec<_> = response
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|value| value.to_str().unwrap().to_string())
            .collect();
        assert_eq!(set_cookies, vec!["ferric_session=abc"]);
    }

    #[test]
    fn litespeed_header_emission_on_hit() {
        let response = serve(test_entry(), ServedState::Hit, false, true);
        assert_eq!(response.headers().get(&LS_CACHE).unwrap(), "hit");
    }
}
