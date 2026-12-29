//! HTTP/2 stream layer (RFC 9113 Sections 5 and 8): one task per
//! stream, message-passing with the connection task over bounded
//! channels.
//!
//! Division of labour:
//!
//! - The connection task ([`super::connection::Connection`]) owns the
//!   socket, the HPACK encoder/decoder and the frame writer. It
//!   validates HEADERS field blocks, runs the stream-state machine
//!   (idle/open/half-closed/closed), and turns messages from the
//!   stream tasks into frames.
//! - Each stream task runs the user's `request_fn` and pipes the
//!   response body back over a [`mpsc`] channel ([`StreamMsg`]). It
//!   never touches the wire or the HPACK tables.
//! - The request body handed to the user is [`H2Body`], fed by the
//!   connection task, which never waits for it ([`recv`]).
//! - The connection task ends a stream task by dropping its
//!   [`StreamEntry`]: on `RST_STREAM`, and when the connection ends.
//!
//! Flow control lives on the connection side (C2): this module queues
//! DATA via `StreamEntry::pending` and the connection drains it
//! under the flow-control windows. The stream task waits when much is
//! queued ([`send`]).

use std::{
    collections::VecDeque,
    future::Future,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
};

use bytes::Bytes;
use http::{HeaderMap, Method, Response, StatusCode, Uri};
use http_body::{Body, Frame};
use pin_project_lite::pin_project;
use tokio_util::sync::DropGuard;

use super::hpack::Header;
use crate::Protocol;
use crate::channel::SendSlot;
use crate::early_hints::EarlyHintsReceiver;
use recv::{BodyEvent, BodyReader, BodySender};
use send::{SendQueue, ToConnection};

/// What an upgraded stream reads: the request body, passed on by its
/// [`StreamDriver`].
#[derive(Debug)]
pub(super) enum BodyMsg {
    Data(Bytes),
    /// Not part of a tunnel, so what they say does not matter.
    Trailers,
    /// The end of what there is to read. A channel that closes without it
    /// belongs to a stream that was reset or lost.
    EndStream,
}

/// Messages a stream task sends to the connection task. The connection
/// turns them into frames; order is preserved (FIFO), so the response
/// header always precedes its body.
#[derive(Debug)]
pub(super) enum StreamMsg {
    /// Final response headers. `end_stream` sets `END_STREAM` on the
    /// HEADERS frame (only used when the response has no body).
    Headers {
        parts: http::response::Parts,
        end_stream: bool,
    },
    /// Interim response (100 Continue, 103 Early Hints); never carries
    /// `END_STREAM`.
    Informational {
        parts: http::response::Parts,
    },
    Data {
        data: Bytes,
        end_stream: bool,
    },
    Trailers {
        trailers: HeaderMap,
    },
    /// Stream error initiated by the stream task (e.g. a body error).
    Reset {
        error_code: u32,
    },
    /// The stream task has finished; the connection may drop its state.
    Closed,
}

/// Response content that waits for its turn, or for the windows of the peer.
#[derive(Debug)]
pub(super) enum Outgoing {
    Data {
        data: Bytes,
        end_stream: bool,
    },
    /// End the stream. They are not flow controlled, but wait for the data
    /// before them (RFC 9113 Section 8.1).
    Trailers(HeaderMap),
}

/// What a stream is used for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum StreamKind {
    /// A request and its response.
    Request,
    /// A CONNECT request, plain or extended, that is not accepted (yet).
    Connect,
    /// A tunnel, after the CONNECT request got a 2xx response.
    Tunnel,
}

/// Per-stream state kept by the connection task (RFC 9113 Section 5.1).
pub(super) struct StreamEntry {
    /// Request body delivery (receiver lives in the task's [`H2Body`]).
    /// `None` when the request ended with HEADERS (typical GET): no body
    /// frames can arrive, so no channel is allocated at all.
    pub(super) body: Option<BodySender>,
    /// Ends the stream task when the entry is dropped, and with it the
    /// handler or the response body: the peer reset the stream, or the
    /// connection is gone, so nobody waits for the response.
    pub(super) task: Option<DropGuard>,
    /// Outbound response messages (sender lives in the task).
    pub(super) msg_rx: kanal::AsyncReceiver<StreamMsg>,
    /// The stream task produced a final response (HEADERS, DATA, or
    /// trailers). Interim (1xx) messages do not set this. Used for
    /// rapid-reset accounting (CVE-2023-44487): a peer reset before any
    /// final response counts toward the reset budget even when the
    /// request was already dispatched.
    pub(super) response_started: bool,
    /// The peer sent `END_STREAM` on this stream (request side done).
    pub(super) remote_ended: bool,
    /// We sent `END_STREAM` on this stream (response side done).
    pub(super) local_ended: bool,
    /// Parsed `content-length`, when present; enforced at end-of-body.
    pub(super) content_length: Option<u64>,
    /// Sum of DATA payload lengths received so far.
    pub(super) data_sum: u64,
    /// The stream task has finished and signalled `StreamMsg::Closed`
    /// (its message channel is now empty). The stream itself lives on
    /// until `local_ended` so any flow-controlled `pending` can
    /// still be drained by `WINDOW_UPDATE`.
    pub(super) task_done: bool,
    /// Server-side flow-control window for this stream (RFC 9113
    /// Section 6.9): DATA payloads we may still send.
    pub(super) send_window: i64,
    /// DATA octets that the peer may still send on this stream (RFC 9113
    /// Section 6.9). Negative after a SETTINGS that made it smaller.
    pub(super) recv_window: i64,
    /// Content of the response that is not sent yet, mostly because the
    /// flow-control window of the peer ran out. Sent as the window opens up
    /// (`WINDOW_UPDATE` or `SETTINGS_INITIAL_WINDOW_SIZE`).
    pub(super) pending: VecDeque<Outgoing>,
    /// Counts the data in `msg_rx` and `pending`.
    pub(super) queue: Arc<SendQueue>,
    pub(super) kind: StreamKind,
    /// At how many checks in a row `pending` waited, with nothing sent in
    /// the meantime.
    pub(super) stalled_checks: u32,
}

impl StreamEntry {
    #[inline]
    pub(super) const fn new(
        msg_rx: kanal::AsyncReceiver<StreamMsg>,
        queue: Arc<SendQueue>,
    ) -> Self {
        Self {
            body: None,
            task: None,
            msg_rx,
            response_started: false,
            remote_ended: false,
            local_ended: false,
            content_length: None,
            data_sum: 0,
            task_done: false,
            send_window: 65535,
            recv_window: 65535,
            pending: VecDeque::new(),
            queue,
            kind: StreamKind::Request,
            stalled_checks: 0,
        }
    }
}

/// The request body type exposed as `Incoming::H2`.
///
/// Fed by the connection task ([`recv`]) with DATA frames and trailers. A
/// stream that ends before its body does is an error here. Polling marks the `send_continue_body` flag so
/// the driver can emit `100 Continue` on first demand (RFC 9113
/// Section 8.1.1).
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct H2Body {
    reader: BodyReader,
    send_continue_body: Option<Arc<AtomicBool>>,
    ended: bool,
}

impl H2Body {
    #[inline]
    pub(super) const fn new(
        reader: BodyReader,
        send_continue_body: Option<Arc<AtomicBool>>,
    ) -> Self {
        Self {
            reader,
            send_continue_body,
            ended: false,
        }
    }
}

impl Body for H2Body {
    type Data = Bytes;
    type Error = std::io::Error;

    #[inline]
    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if this.ended {
            return Poll::Ready(None);
        }
        match this.reader.poll_next(cx) {
            Poll::Ready(BodyEvent::Data(data)) => Poll::Ready(Some(Ok(Frame::data(data)))),
            Poll::Ready(BodyEvent::Trailers(trailers)) => {
                Poll::Ready(Some(Ok(Frame::trailers(trailers))))
            }
            Poll::Ready(BodyEvent::End) => {
                this.ended = true;
                Poll::Ready(None)
            }
            Poll::Ready(BodyEvent::Broken) => {
                this.ended = true;
                Poll::Ready(Some(Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionReset,
                    "the request stream ended before its body",
                ))))
            }
            Poll::Pending => {
                if let Some(scb) = this.send_continue_body.as_ref() {
                    scb.store(true, Ordering::Relaxed);
                }
                Poll::Pending
            }
        }
    }
}

/// A decoded and validated request, ready for the stream task.
pub(super) struct ParsedRequest {
    pub(super) method: Method,
    pub(super) uri: Uri,
    pub(super) headers: HeaderMap,
    /// Parsed `content-length`, or `None` when absent.
    pub(super) content_length: Option<u64>,
    /// The request carries `expect: 100-continue`.
    pub(super) expect_continue: bool,
    /// A tunnel: CONNECT, plain or extended. The stream after the response
    /// head carries its bytes both ways (Section 8.5).
    pub(super) is_connect: bool,
    /// An extended CONNECT's `:protocol` (RFC 8441).
    pub(super) protocol: Option<Protocol>,
}

/// The HEADERS block was rejected as malformed (RFC 9113
/// Section 8.1.2.6): the connection answers with a stream error
/// `PROTOCOL_ERROR`.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct MalformedRequest;

/// Names of fields that no message may carry (RFC 9113 Section 8.2.2).
const CONNECTION_SPECIFIC: &[&[u8]] = &[
    b"connection",
    b"keep-alive",
    b"proxy-connection",
    b"transfer-encoding",
    b"upgrade",
];

/// Whether a field makes a message malformed, in its headers or its trailers.
/// `TE` may only say that trailers are welcome.
#[inline]
pub(super) fn is_connection_specific(name: &[u8], value: &[u8]) -> bool {
    CONNECTION_SPECIFIC.contains(&name) || (name == b"te" && !te_is_trailers(value))
}

/// Validates a decoded request field block and builds an
/// `http::Request`-ready representation.
///
/// Every violation is a *stream* error (malformed request, RFC 9113
/// Section 8.1.2.6): pseudo-header rules (Section 8.1.2.1), required
/// and unique request pseudo-headers (Section 8.1.2.3),
/// connection-specific header fields (Section 8.1.2.2) and
/// `content-length` syntax (Section 8.1.2.6). `connect_protocol`: the
/// server sent `SETTINGS_ENABLE_CONNECT_PROTOCOL`, so an extended CONNECT
/// is allowed (RFC 8441).
#[inline]
pub(super) fn parse_request(
    headers: &[Header],
    connect_protocol: bool,
) -> Result<ParsedRequest, MalformedRequest> {
    let mut method: Option<&[u8]> = None;
    let mut scheme: Option<&[u8]> = None;
    let mut authority: Option<&[u8]> = None;
    let mut path: Option<&[u8]> = None;
    let mut protocol: Option<&[u8]> = None;
    let mut regular = HeaderMap::new();
    let mut content_length: Option<u64> = None;
    let mut content_length_conflict = false;

    let mut pseudo_phase = true;
    for header in headers {
        let name = header.name();
        let value = header.value_bytes();
        if name.first() == Some(&b':') {
            if !pseudo_phase {
                // A pseudo-header after a regular header (Section
                // 8.1.2.1).
                return Err(MalformedRequest);
            }
            match name {
                b":method" => {
                    if method.is_some() {
                        return Err(MalformedRequest);
                    }
                    method = Some(value);
                }
                b":scheme" => {
                    if scheme.is_some() {
                        return Err(MalformedRequest);
                    }
                    scheme = Some(value);
                }
                b":authority" => {
                    if authority.is_some() {
                        return Err(MalformedRequest);
                    }
                    authority = Some(value);
                }
                b":path" => {
                    if path.is_some() {
                        return Err(MalformedRequest);
                    }
                    path = Some(value);
                }
                b":protocol" => {
                    if protocol.is_some() {
                        return Err(MalformedRequest);
                    }
                    protocol = Some(value);
                }
                // Unknown or response-defined pseudo-header (Sections
                // 8.1.2.1).
                _ => return Err(MalformedRequest),
            }
        } else {
            pseudo_phase = false;
            if is_connection_specific(name, value) {
                return Err(MalformedRequest);
            }
            if name == b"content-length" {
                let value = parse_content_length(value)?;
                if let Some(previous) = content_length {
                    if previous != value {
                        content_length_conflict = true;
                    }
                } else {
                    content_length = Some(value);
                }
            }
            if name.iter().any(u8::is_ascii_uppercase) {
                // Field names must be lowercase (Section 8.1.2.1);
                // `HeaderName::from_bytes` would quietly normalize.
                return Err(MalformedRequest);
            }
            let name = http::header::HeaderName::from_bytes(name).map_err(|_| MalformedRequest)?;
            let value = http::header::HeaderValue::from_maybe_shared(value.clone())
                .map_err(|_| MalformedRequest)?;
            regular
                .try_append(name, value)
                .map_err(|_| MalformedRequest)?;
        }
    }

    let is_connect = method == Some(&b"CONNECT"[..]);
    let Some(method) = method else {
        return Err(MalformedRequest);
    };
    if is_connect && protocol.is_none() {
        // CONNECT (Sections 8.3, 8.5): only :authority.
        let Some(authority) = authority else {
            return Err(MalformedRequest);
        };
        if scheme.is_some() || path.is_some() {
            return Err(MalformedRequest);
        }
        if content_length_conflict {
            return Err(MalformedRequest);
        }
        // The host and the port to connect to (Section 8.5).
        let authority = parse_authority(authority)?;
        if authority.port().is_none() {
            return Err(MalformedRequest);
        }
        let uri = Uri::from(authority);
        return Ok(ParsedRequest {
            method: Method::from_bytes(method).map_err(|_| MalformedRequest)?,
            uri,
            headers: regular,
            content_length,
            expect_continue: false,
            is_connect: true,
            protocol: None,
        });
    }
    // An extended CONNECT (RFC 8441 Sections 4 and 5): :protocol only on
    // CONNECT, once the server has allowed it, with :scheme, :path and
    // :authority as on any other request.
    let protocol = match protocol {
        None => None,
        Some(_) if !is_connect || !connect_protocol || authority.is_none() => {
            return Err(MalformedRequest);
        }
        Some(value) => Some(Protocol::from_bytes(value).ok_or(MalformedRequest)?),
    };
    let Some(scheme) = scheme else {
        return Err(MalformedRequest);
    };
    let Some(path) = path else {
        return Err(MalformedRequest);
    };
    let uri = parse_target(scheme, authority, path, method == b"OPTIONS")?;

    let expect_continue = regular
        .get(http::header::EXPECT)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.eq_ignore_ascii_case("100-continue"));

    if content_length_conflict {
        return Err(MalformedRequest);
    }

    Ok(ParsedRequest {
        method: Method::from_bytes(method).map_err(|_| MalformedRequest)?,
        uri,
        headers: regular,
        content_length,
        expect_continue,
        is_connect: protocol.is_some(),
        protocol,
    })
}

/// Builds the URI of a request that is not a plain CONNECT (RFC 9113
/// Section 8.3.1). It has the origin form without `:authority`.
fn parse_target(
    scheme: &[u8],
    authority: Option<&[u8]>,
    path: &[u8],
    is_options: bool,
) -> Result<Uri, MalformedRequest> {
    let scheme = http::uri::Scheme::try_from(scheme).map_err(|_| MalformedRequest)?;
    // An absolute path and an optional query. OPTIONS may ask for "*", the
    // server as a whole. A fragment is not part of a request.
    let valid = path.starts_with(b"/") || (is_options && path == b"*");
    if !valid || path.contains(&b'#') {
        return Err(MalformedRequest);
    }
    let path = http::uri::PathAndQuery::try_from(path).map_err(|_| MalformedRequest)?;
    let mut parts = http::uri::Parts::default();
    parts.path_and_query = Some(path);
    if let Some(authority) = authority {
        parts.scheme = Some(scheme);
        parts.authority = Some(parse_authority(authority)?);
    }
    Uri::from_parts(parts).map_err(|_| MalformedRequest)
}

/// Parses `:authority`: a host, with an optional port. The deprecated user
/// information is not allowed (RFC 9113 Section 8.3.1).
fn parse_authority(value: &[u8]) -> Result<http::uri::Authority, MalformedRequest> {
    if value.contains(&b'@') {
        return Err(MalformedRequest);
    }
    let authority = http::uri::Authority::try_from(value).map_err(|_| MalformedRequest)?;
    if authority.host().is_empty() {
        return Err(MalformedRequest);
    }
    Ok(authority)
}

/// The TE field is only legal with the single value "trailers"
/// (RFC 9113 Section 8.2.2).
#[inline]
fn te_is_trailers(value: &[u8]) -> bool {
    std::str::from_utf8(value)
        .is_ok_and(|value| value.split(',').all(|part| part.trim() == "trailers"))
}

/// Parses a content-length header value into a `u64`; anything but
/// bare digits (optionally framed by OWS) is malformed.
#[inline]
pub(super) fn parse_content_length(value: &[u8]) -> Result<u64, MalformedRequest> {
    let start = match value
        .iter()
        .position(|byte| *byte != b' ' && *byte != b'\t')
    {
        // Empty or all-whitespace.
        None => return Err(MalformedRequest),
        Some(start) => start,
    };
    let end = value
        .iter()
        .rposition(|byte| *byte != b' ' && *byte != b'\t')
        .unwrap_or(start);
    let value = &value[start..=end];
    if value.is_empty() || value.iter().any(|byte| !byte.is_ascii_digit()) {
        return Err(MalformedRequest);
    }
    let mut result: u64 = 0;
    for &byte in value {
        result = result
            .checked_mul(10)
            .and_then(|n| n.checked_add(u64::from(byte - b'0')))
            .ok_or(MalformedRequest)?;
    }
    Ok(result)
}

/// Validates a trailer field block, which must not have pseudo-header fields
/// (RFC 9113 Section 8.1) or connection-specific ones (Section 8.2.2).
#[inline]
pub(super) fn parse_trailers(headers: &[Header]) -> Result<HeaderMap, MalformedRequest> {
    let mut trailers = HeaderMap::new();
    for header in headers {
        let name = header.name();
        if name.first() == Some(&b':') || is_connection_specific(name, header.value_bytes()) {
            return Err(MalformedRequest);
        }
        if name.iter().any(u8::is_ascii_uppercase) {
            return Err(MalformedRequest);
        }
        let name = http::header::HeaderName::from_bytes(name).map_err(|_| MalformedRequest)?;
        let value = http::header::HeaderValue::from_maybe_shared(header.value_bytes().clone())
            .map_err(|_| MalformedRequest)?;
        trailers
            .try_append(name, value)
            .map_err(|_| MalformedRequest)?;
    }
    Ok(trailers)
}

pub(super) use service::StreamDriver;

pub(super) mod recv;
pub(super) mod send;
mod service;

#[cfg(test)]
mod tests;
