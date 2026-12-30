use std::convert::TryFrom;
use std::io;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use ferric_core::pipeline::PipelineError;
use ferric_http::field_list::append_list_element;
use futures_util::stream::{self, StreamExt};
use http::header::{self, HeaderName, HeaderValue};
use http::{HeaderMap, Response, StatusCode};
use http_body::{Body as _, Frame};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, BodyStream, Empty, Full, StreamBody};

use crate::lscache::{LS_CACHE, LS_CACHE_CONTROL, LS_COOKIE, LS_PURGE, LS_TAG, LS_VARY};
use crate::policy::{CacheScope, RequestReason};

pub(super) const CACHE_STATUS_HEADER: HeaderName = HeaderName::from_static("cache-status");

/// Why a request went on to the upstream: the `fwd` parameter of `Cache-Status`
/// (RFC 9211 section 2.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ForwardReason {
    /// The cache does not handle the request.
    Bypass,
    /// The method does not use the cache.
    Method,
    UriMiss,
    VaryMiss,
    /// It is not known whether the URI or `Vary` made the difference.
    Miss,
    /// A fresh response is stored, but the request does not allow its use.
    Request,
    Stale,
}

impl ForwardReason {
    /// The one for a request that does not use the cache because of `reason`.
    pub(super) const fn of_bypass(reason: RequestReason) -> Self {
        match reason {
            RequestReason::Method => Self::Method,
            RequestReason::Eligible
            | RequestReason::NoStore
            | RequestReason::ErrorHandling
            | RequestReason::AmbiguousHost
            | RequestReason::Range
            | RequestReason::Upgrade => Self::Bypass,
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Bypass => "bypass",
            Self::Method => "method",
            Self::UriMiss => "uri-miss",
            Self::VaryMiss => "vary-miss",
            Self::Miss => "miss",
            Self::Request => "request",
            Self::Stale => "stale",
        }
    }

    /// The value of `X-LiteSpeed-Cache`, which knows only two reasons.
    const fn litespeed_value(self) -> &'static str {
        match self {
            Self::Bypass | Self::Method => "bypass",
            Self::UriMiss | Self::VaryMiss | Self::Miss | Self::Request | Self::Stale => "miss",
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum CacheHeaderState<'a> {
    Hit {
        scope: CacheScope,
        age: Duration,
        /// The seconds until the response expires.
        ttl: i64,
    },
    StaleWhileRevalidate {
        scope: CacheScope,
        age: Duration,
        ttl: i64,
    },
    /// The upstream answered with the error `status`.
    StaleIfError {
        scope: CacheScope,
        age: Duration,
        ttl: i64,
        forward: ForwardReason,
        status: StatusCode,
    },
    /// The upstream confirmed the entry with a 304.
    Revalidated { forward: ForwardReason },
    /// The response of the upstream is sent on.
    Forwarded {
        forward: ForwardReason,
        stored: bool,
        detail: &'a str,
    },
}

/// A body that was read to its end.
#[derive(Clone)]
pub(super) struct BufferedBody {
    pub(super) bytes: Bytes,
    /// Only for the client that caused the fetch: they are not stored.
    pub(super) trailers: Option<HeaderMap>,
}

pub(super) enum CollectBodyOutcome {
    Complete(Option<BufferedBody>),
    Overflow {
        prefix: Bytes,
        remainder: UnsyncBoxBody<Bytes, io::Error>,
    },
}

/// Writes the cache state to the response. `Cache-Status` keeps the members of
/// the caches between Ferric and the origin.
///
/// `Age` is replaced only in a response served without asking the upstream. In
/// any other one the value is the upstream's own (RFC 9111 section 5.1).
pub(super) fn annotate_response_headers(
    headers: &mut HeaderMap,
    state: CacheHeaderState<'_>,
    emit_ls_cache: bool,
) {
    if emit_ls_cache {
        let value = match state {
            CacheHeaderState::Hit { scope, .. }
            | CacheHeaderState::StaleWhileRevalidate { scope, .. }
            | CacheHeaderState::StaleIfError { scope, .. } => match scope {
                CacheScope::Public => "hit",
                CacheScope::Private => "hit,private",
            },
            CacheHeaderState::Revalidated { .. } => "hit",
            CacheHeaderState::Forwarded { forward, .. } => forward.litespeed_value(),
        };
        headers.insert(&LS_CACHE, HeaderValue::from_static(value));
    }
    match state {
        CacheHeaderState::Hit { age, .. }
        | CacheHeaderState::StaleWhileRevalidate { age, .. }
        | CacheHeaderState::StaleIfError { age, .. } => {
            headers.insert(header::AGE, HeaderValue::from(age.as_secs()));
        }
        CacheHeaderState::Revalidated { .. } | CacheHeaderState::Forwarded { .. } => {}
    }
    append_list_element(headers, CACHE_STATUS_HEADER, &cache_status_member(state));
}

/// The list member of this cache in `Cache-Status` (RFC 9211 section 2).
///
/// `ttl` is negative for a stale response.
///
/// A `detail` that is more than a token is a quoted string, because a bare comma
/// starts the member of another cache.
fn cache_status_member(state: CacheHeaderState<'_>) -> String {
    match state {
        CacheHeaderState::Hit { scope, ttl, .. } => {
            format!("FerricCache; hit; ttl={ttl}; detail={}", scope.as_str())
        }
        CacheHeaderState::StaleWhileRevalidate { scope, ttl, .. } => format!(
            "FerricCache; hit; ttl={ttl}; detail=\"stale-while-revalidate, {}\"",
            scope.as_str()
        ),
        CacheHeaderState::StaleIfError {
            scope,
            ttl,
            forward,
            status,
            ..
        } => format!(
            "FerricCache; fwd={}; fwd-status={}; ttl={ttl}; detail=\"stale-if-error, {}\"",
            forward.as_str(),
            status.as_u16(),
            scope.as_str()
        ),
        CacheHeaderState::Revalidated { forward } => format!(
            "FerricCache; fwd={}; fwd-status=304; detail=revalidated",
            forward.as_str()
        ),
        CacheHeaderState::Forwarded {
            forward,
            stored,
            detail,
        } => format!(
            "FerricCache; fwd={}; stored{}; detail={detail}",
            forward.as_str(),
            if stored { "" } else { "=?0" }
        ),
    }
}

#[inline]
pub(super) fn strip_internal_headers(headers: &mut HeaderMap) {
    headers.remove(&LS_CACHE_CONTROL);
    headers.remove(&LS_TAG);
    headers.remove(&LS_PURGE);
    headers.remove(&LS_VARY);
    headers.remove(&LS_COOKIE);
    headers.remove(&LS_CACHE);
}

#[inline]
pub(super) fn append_lsc_cookies_as_set_cookie(
    headers: &mut HeaderMap,
    lsc_cookies: &[HeaderValue],
) {
    headers.remove(&LS_COOKIE);
    for cookie in lsc_cookies {
        headers.append(header::SET_COOKIE, cookie.clone());
    }
}

pub(super) async fn collect_body_with_limit(
    body: Option<&mut UnsyncBoxBody<Bytes, io::Error>>,
    max_size: usize,
) -> Result<CollectBodyOutcome, PipelineError> {
    let Some(body) = body else {
        return Ok(CollectBodyOutcome::Complete(None));
    };
    let initial_capacity = body
        .size_hint()
        .upper()
        .and_then(|upper| usize::try_from(upper).ok())
        .map_or(0, |cap| cap.min(max_size));
    let mut trailers: Option<HeaderMap> = None;
    let mut buffer = BytesMut::with_capacity(initial_capacity);
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|error| PipelineError::custom(error.to_string()))?;
        let data = match frame.into_data() {
            Ok(data) => data,
            Err(frame) => {
                if let Ok(received) = frame.into_trailers() {
                    trailers.get_or_insert_default().extend(received);
                }
                continue;
            }
        };
        buffer.extend_from_slice(&data);
        if buffer.len() > max_size {
            let remainder = std::mem::replace(
                body,
                Empty::<Bytes>::new()
                    .map_err(|error| match error {})
                    .boxed_unsync(),
            );
            return Ok(CollectBodyOutcome::Overflow {
                prefix: buffer.freeze(),
                remainder,
            });
        }
    }

    Ok(CollectBodyOutcome::Complete(Some(BufferedBody {
        bytes: buffer.freeze(),
        trailers,
    })))
}

pub(super) fn response_from_parts(
    parts: http::response::Parts,
    body: BufferedBody,
    head_only: bool,
) -> Response<UnsyncBoxBody<Bytes, io::Error>> {
    let body = if head_only {
        Empty::<Bytes>::new()
            .map_err(|error| match error {})
            .boxed_unsync()
    } else if let Some(trailers) = body.trailers {
        // Without a size hint: HTTP/1.1 sends trailers only after a chunked body
        // (RFC 9112 section 7.1.2), and a known size would give `Content-Length`.
        let frames = [Frame::data(body.bytes), Frame::trailers(trailers)];
        StreamBody::new(stream::iter(frames.map(Ok))).boxed_unsync()
    } else {
        Full::new(body.bytes)
            .map_err(|error: std::convert::Infallible| match error {})
            .boxed_unsync()
    };
    Response::from_parts(parts, body)
}

#[inline]
pub(super) fn response_from_streaming_parts(
    parts: http::response::Parts,
    prefix: Bytes,
    remainder: UnsyncBoxBody<Bytes, io::Error>,
) -> Response<UnsyncBoxBody<Bytes, io::Error>> {
    let prefix_stream = stream::once(async move { Ok(Frame::data(prefix)) });
    let chained = prefix_stream.chain(BodyStream::new(remainder));
    let body = StreamBody::new(chained).boxed_unsync();
    Response::from_parts(parts, body)
}
