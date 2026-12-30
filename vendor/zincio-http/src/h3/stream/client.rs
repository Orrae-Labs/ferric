//! The client's side of a request stream: writing the request, and reading the
//! heads of the responses (RFC 9114 Sections 4.1 and 4.3).

use std::sync::Arc;
use std::task::{Context, Poll, ready};

use bytes::Bytes;
use http::header::{CONTENT_LENGTH, HOST};
use http::uri::PathAndQuery;
use http::{HeaderMap, Method, Response, StatusCode, Version, request};

use super::{
    RequestStream, SharedCodecs, StreamError, connection_specific, header_map,
    parse_content_length, take_pseudo,
};
use crate::budget::IGNORED_PER_REQUEST;
use crate::content::is_without_content;
use crate::h3::Role;
use crate::h3::transport::BidiStream;
use crate::hpack::Header;

impl RequestStream {
    /// Wraps a stream that this client has opened.
    pub(in crate::h3) fn for_client(
        stream: Box<dyn BidiStream>,
        shared: Arc<SharedCodecs>,
    ) -> Self {
        shared.ignored_frames.lock().give(IGNORED_PER_REQUEST);
        let mut stream = Self::new(stream, shared, false);
        stream.role = Role::Client;
        stream
    }

    /// Writes the HEADERS frame of the request.
    pub(in crate::h3) fn poll_send_request(
        &mut self,
        cx: &mut Context<'_>,
        head: &request::Parts,
    ) -> Poll<Result<(), StreamError>> {
        ready!(self.poll_send_head(cx, || request_fields(head)))?;
        self.sent_headers = true;
        Poll::Ready(Ok(()))
    }

    /// Polls for the head of the next response to a request with `method`. An
    /// interim response is followed by another one.
    pub(in crate::h3) fn poll_response(
        &mut self,
        cx: &mut Context<'_>,
        method: &Method,
    ) -> Poll<Result<Response<()>, StreamError>> {
        // RFC 9114 Section 4.1: a response without its final head is malformed.
        let fields = ready!(self.poll_head(cx))?.ok_or(StreamError::Message)?;
        let (response, content_length) = build_response(fields)?;
        let status = response.status();
        if status.is_informational() {
            self.awaiting_headers = true;
            // The limit for fields is for each response, not for all of them.
            self.shared.decoder.lock().stream_finished(self.stream_id);
        } else if *method == Method::CONNECT && status.is_success() {
            self.tunnel = true;
        } else if *method == Method::HEAD || is_without_content(status) {
            // It can tell the length that another response would have (RFC 9114
            // Section 4.1.2).
            self.content_left = Some(0);
        } else {
            self.content_left = content_length;
        }
        Poll::Ready(Ok(response))
    }

    /// How much content is still to come, if that is declared.
    pub(in crate::h3) const fn content_left(&self) -> Option<u64> {
        self.content_left
    }

    /// Whether everything that the peer sends has been read.
    pub(in crate::h3) const fn is_recv_finished(&self) -> bool {
        self.recv_finished
    }

    /// Whether the sending side was finished or reset.
    pub(in crate::h3) const fn is_send_ended(&self) -> bool {
        self.send_ended
    }

    /// Whether nothing at all was sent, so that the peer cannot know of the
    /// request.
    pub(in crate::h3) fn is_unsent(&self) -> bool {
        self.stream.bytes_sent() == 0
    }

    pub(in crate::h3) const fn stream_id(&self) -> u64 {
        self.stream_id
    }
}

/// The fields of a request, with its pseudo-headers first (RFC 9114 Section
/// 4.3.1).
fn request_fields(head: &request::Parts) -> Result<Vec<Header>, StreamError> {
    let pseudo = |name: &'static [u8], value: &[u8]| {
        Header::new(Bytes::from_static(name), Bytes::copy_from_slice(value))
    };
    let is_connect = head.method == Method::CONNECT;
    // Only a CONNECT request can have it (RFC 9220 Section 3, RFC 8441 Section 4).
    let protocol = head
        .extensions
        .get::<crate::Protocol>()
        .filter(|_| is_connect);
    let mut fields = Vec::with_capacity(head.headers.len() + 5);
    fields.push(pseudo(b":method", head.method.as_str().as_bytes()));
    if !is_connect || protocol.is_some() {
        let scheme = head.uri.scheme_str().unwrap_or("https");
        fields.push(pseudo(b":scheme", scheme.as_bytes()));
        let path = match head.uri.path_and_query().map(PathAndQuery::as_str) {
            Some(path) if !path.is_empty() => path,
            Some(_) | None if head.method == Method::OPTIONS => "*",
            Some(_) | None => "/",
        };
        fields.push(pseudo(b":path", path.as_bytes()));
    }
    // Without it, the `Host` field tells the authority.
    let authority = head.uri.authority();
    if let Some(authority) = authority {
        fields.push(pseudo(b":authority", authority.as_str().as_bytes()));
    } else if is_connect {
        return Err(StreamError::Message);
    }
    if let Some(protocol) = protocol {
        fields.push(pseudo(b":protocol", protocol.as_str().as_bytes()));
    }
    let regular = head.headers.iter().filter(|(name, value)| {
        !(connection_specific(name.as_str().as_bytes(), value.as_bytes())
            || (authority.is_some() && *name == HOST)
            // The stream is a tunnel (RFC 9110 Section 9.3.6).
            || (is_connect && *name == CONTENT_LENGTH))
    });
    fields.extend(regular.map(|(name, value)| Header::from_field(name, value)));
    Ok(fields)
}

/// The length that `headers` declare. Several lines have to agree.
fn declared_content_length(headers: &HeaderMap) -> Result<Option<u64>, StreamError> {
    let mut lengths = headers
        .get_all(CONTENT_LENGTH)
        .iter()
        .map(|value| parse_content_length(value.as_bytes()));
    let Some(first) = lengths.next().transpose()? else {
        return Ok(None);
    };
    for length in lengths {
        if length? != first {
            return Err(StreamError::Message);
        }
    }
    Ok(Some(first))
}

/// Builds a response from its fields (RFC 9114 Section 4.3.2). Also returns the
/// declared `content-length`.
fn build_response(fields: Vec<Header>) -> Result<(Response<()>, Option<u64>), StreamError> {
    let mut status = None;
    let first_regular = fields
        .iter()
        .position(|field| field.name().first() != Some(&b':'))
        .unwrap_or(fields.len());
    let mut fields = fields.into_iter();
    for field in fields.by_ref().take(first_regular) {
        if field.name() != b":status" {
            return Err(StreamError::Message);
        }
        take_pseudo(&mut status, field.value_bytes().clone())?;
    }
    let status = status
        .and_then(|status| StatusCode::from_bytes(&status).ok())
        // HTTP/3 has no such response (RFC 9114 Section 4.5).
        .filter(|status| *status != StatusCode::SWITCHING_PROTOCOLS)
        .ok_or(StreamError::Message)?;
    let headers = header_map(fields.collect())?;
    let content_length = declared_content_length(&headers)?;
    let mut response = Response::new(());
    *response.status_mut() = status;
    *response.version_mut() = Version::HTTP_3;
    *response.headers_mut() = headers;
    Ok((response, content_length))
}
