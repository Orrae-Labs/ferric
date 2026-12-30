//! The response a static stage stores, with the metric and the span
//! attribute that record it.

use std::fmt::Display;
use std::io;
use std::path::Path;

use bytes::Bytes;
use ferric_core::pipeline::PipelineError;
use ferric_http::file_descriptor::ReusedFile;
use ferric_http::span::HttpContextSpanExt;
use ferric_http::trace_context::current_event_trace_context;
use ferric_http::{HttpFileContext, HttpResponse};
use ferric_observability::{
    CompositeEventSink, Event, EventTraceContext, LogAttributeValue, LogEvent, LogLevel,
    Measurement, MetricAttributeValue, MetricEvent, TraceAttributeValue, UnsignedOrFloat,
};
use http::header::{self, HeaderValue};
use http::response::Builder;
use http::{HeaderMap, Method, Response, StatusCode};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Empty, StreamBody};

pub(super) type ResponseBody = UnsyncBoxBody<Bytes, io::Error>;

/// The methods a static file or a directory listing answers.
const ALLOWED_METHODS: &str = "GET, HEAD, POST, OPTIONS";

/// The `ferric.static.outcome` metric attribute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Outcome {
    Options,
    MethodNotAllowed,
    NotImplemented,
    Head,
    Full,
    NotModified,
    PreconditionFailed,
    PartialContent,
    RangeNotSatisfiable,
    InternalError,
    Listing,
    ListingDisabled,
}

impl Outcome {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Options => "options",
            Self::MethodNotAllowed => "method_not_allowed",
            Self::NotImplemented => "not_implemented",
            Self::Head => "head",
            Self::Full => "full",
            Self::NotModified => "not_modified",
            Self::PreconditionFailed => "precondition_failed",
            Self::PartialContent => "partial_content",
            Self::RangeNotSatisfiable => "range_not_satisfiable",
            Self::InternalError => "internal_error",
            Self::Listing => "listing",
            Self::ListingDisabled => "listing_disabled",
        }
    }
}

/// A finished response, with the status and outcome that the metric and
/// the span record. The status is taken from the response itself.
pub(super) struct Reply {
    response: HttpResponse,
    status: u16,
    outcome: Outcome,
    /// Why this is a [`Self::build_failure`].
    build_error: Option<http::Error>,
}

impl Reply {
    pub(super) const fn builtin(status: u16, headers: Option<HeaderMap>, outcome: Outcome) -> Self {
        Self {
            response: HttpResponse::BuiltinError(status, headers),
            status,
            outcome,
            build_error: None,
        }
    }

    /// The answer for a response whose builder rejected a header.
    pub(super) const fn build_failure(error: http::Error) -> Self {
        Self {
            response: HttpResponse::BuiltinError(500, None),
            status: 500,
            outcome: Outcome::InternalError,
            build_error: Some(error),
        }
    }

    pub(super) fn custom(builder: Builder, body: ResponseBody, outcome: Outcome) -> Self {
        builder
            .body(body)
            .map_or_else(Self::build_failure, |response| {
                Self::from_response(response, outcome)
            })
    }

    pub(super) fn from_response(response: Response<ResponseBody>, outcome: Outcome) -> Self {
        Self {
            status: response.status().as_u16(),
            response: HttpResponse::Custom(response),
            outcome,
            build_error: None,
        }
    }
}

/// Whether `method` is in the IANA HTTP Method Registry, or is `PURGE`, which
/// `http-cache` handles. Method names are case-sensitive (RFC 9110 section
/// 9.1).
fn is_known(method: &Method) -> bool {
    matches!(
        method.as_str(),
        "ACL"
            | "BASELINE-CONTROL"
            | "BIND"
            | "CHECKIN"
            | "CHECKOUT"
            | "CONNECT"
            | "COPY"
            | "DELETE"
            | "GET"
            | "HEAD"
            | "LABEL"
            | "LINK"
            | "LOCK"
            | "MERGE"
            | "MKACTIVITY"
            | "MKCALENDAR"
            | "MKCOL"
            | "MKREDIRECTREF"
            | "MKWORKSPACE"
            | "MOVE"
            | "OPTIONS"
            | "ORDERPATCH"
            | "PATCH"
            | "POST"
            | "PRI"
            | "PROPFIND"
            | "PROPPATCH"
            | "PURGE"
            | "PUT"
            | "QUERY"
            | "REBIND"
            | "REPORT"
            | "SEARCH"
            | "TRACE"
            | "UNBIND"
            | "UNCHECKOUT"
            | "UNLINK"
            | "UNLOCK"
            | "UPDATE"
            | "UPDATEREDIRECTREF"
            | "VERSION-CONTROL"
    )
}

/// The reply to a method other than GET, HEAD and POST: 204 with `Allow`
/// for OPTIONS, 501 for a method that Ferric does not know, and 405 for the
/// rest. `None` for GET, HEAD and POST.
pub(super) fn method_reply(method: &Method) -> Option<Reply> {
    if method == Method::OPTIONS {
        let builder = Response::builder()
            .status(StatusCode::NO_CONTENT)
            .header(header::ALLOW, ALLOWED_METHODS);
        return Some(Reply::custom(builder, empty_body(), Outcome::Options));
    }

    if !is_known(method) {
        return Some(Reply::builtin(501, None, Outcome::NotImplemented));
    }

    if method != Method::GET && method != Method::HEAD && method != Method::POST {
        let mut allow_headers = HeaderMap::new();
        allow_headers.insert(header::ALLOW, HeaderValue::from_static(ALLOWED_METHODS));
        return Some(Reply::builtin(
            405,
            Some(allow_headers),
            Outcome::MethodNotAllowed,
        ));
    }

    None
}

/// The metadata of the file or directory that a static stage may answer the
/// request with, `None` when there is none.
///
/// # Errors
///
/// Returns the error from reading the metadata when the file was opened.
pub(super) fn requested_metadata(
    ctx: &HttpFileContext,
) -> Result<Option<zincio::fs::Metadata>, PipelineError> {
    if ctx.http.configuration.get_value("root", false).is_none()
        || ctx.http.req.is_none()
        || ctx.path_info.is_some()
    {
        return Ok(None);
    }
    ctx.file
        .as_ref()
        .map(ReusedFile::metadata)
        .transpose()
        .map_err(|error| PipelineError::custom(format!("failed to get file metadata: {error}")))
}

/// Stores the reply in the context, emits the metric, sets the status span
/// attribute, and logs why a response could not be built.
#[inline]
pub(super) fn respond(ctx: &mut HttpFileContext, reply: Reply) {
    ctx.http.res = Some(reply.response);
    if let Some(error) = &reply.build_error {
        FileProblem {
            level: LogLevel::Error,
            summary: "Failed to build a static response",
            action: "Failed to build the response for",
            path: &ctx.file_path,
            error,
        }
        .log_for(ctx);
    }
    emit_static_response_metric(ctx, reply.status, reply.outcome);
    ctx.get_span_attributes().insert(
        "http.response.status_code",
        TraceAttributeValue::I64(i64::from(reply.status)),
    );
}

/// A problem with one file, as the application log gets it.
pub(super) struct FileProblem<'a> {
    pub(super) level: LogLevel,
    pub(super) summary: &'static str,
    /// What failed, as the start of the message, which goes on with the path.
    pub(super) action: &'static str,
    pub(super) path: &'a Path,
    pub(super) error: &'a dyn Display,
}

impl FileProblem<'_> {
    pub(super) fn log_for(&self, ctx: &HttpFileContext) {
        self.log(&ctx.http.events, current_event_trace_context(&ctx.http));
    }

    pub(super) fn log(
        &self,
        events: &CompositeEventSink,
        trace_context: Option<EventTraceContext>,
    ) {
        let path = self.path.display();
        events.emit(Event::Log(LogEvent {
            level: self.level,
            message: format!("{} {path}: {}", self.action, self.error),
            summary: self.summary.into(),
            target: "ferric-http-static",
            attributes: vec![
                (
                    "error.message",
                    LogAttributeValue::String(self.error.to_string()),
                ),
                (
                    "ferric.static.file_path",
                    LogAttributeValue::String(path.to_string()),
                ),
            ],
            trace_context,
        }));
    }
}

pub(super) fn empty_body() -> ResponseBody {
    Empty::new().map_err(|never| match never {}).boxed_unsync()
}

/// The body of a response to HEAD, which is not sent. Its length is unknown: a known length of
/// zero would become the `Content-Length` of a response whose GET has no known length.
pub(super) fn head_body() -> ResponseBody {
    StreamBody::new(futures_util::stream::empty()).boxed_unsync()
}

fn emit_static_response_metric(ctx: &HttpFileContext, status_code: u16, outcome: Outcome) {
    ctx.http.events.emit(Event::Metric(MetricEvent {
        name: "ferric.static.responses",
        attributes: vec![
            (
                "http.response.status_code",
                MetricAttributeValue::I64(i64::from(status_code)),
            ),
            (
                "ferric.static.outcome",
                MetricAttributeValue::StaticStr(outcome.as_str()),
            ),
        ],
        measurement: Measurement::Counter(UnsignedOrFloat::U64(1)),
        unit: Some("{response}"),
        description: Some("Number of static file responses by outcome."),
        trace_context: current_event_trace_context(&ctx.http),
    }));
}

#[cfg(test)]
mod tests {
    use super::{Outcome, Reply, empty_body, head_body, method_reply, respond};
    use crate::stages::test_support::recorded_logs;
    use ferric_http::{HttpFileContext, HttpResponse};
    use ferric_observability::LogLevel;
    use http::{Method, Response, StatusCode, header};
    use http_body::Body;

    /// The status the stored response sends, and whether it is the
    /// built-in error page.
    fn sent_status(reply: &Reply) -> Option<(u16, bool)> {
        match &reply.response {
            HttpResponse::Custom(response) => Some((response.status().as_u16(), false)),
            HttpResponse::BuiltinError(status, _) => Some((*status, true)),
            HttpResponse::Abort => None,
        }
    }

    fn allow_header(reply: &Reply) -> Option<&str> {
        let headers = match &reply.response {
            HttpResponse::Custom(response) => Some(response.headers()),
            HttpResponse::BuiltinError(_, headers) => headers.as_ref(),
            HttpResponse::Abort => None,
        };
        headers?.get(header::ALLOW)?.to_str().ok()
    }

    // Requirement: the server derives no `Content-Length: 0` for a HEAD response.
    #[test]
    fn a_head_body_has_no_known_length() {
        assert_eq!(empty_body().size_hint().exact(), Some(0));
        assert_eq!(head_body().size_hint().exact(), None);
    }

    // Requirement: a method that the server does not recognize gets 501 (RFC
    // 9110 sections 9.1 and 15.6.2). Names are case-sensitive.
    #[test]
    fn unknown_methods_are_not_implemented() {
        for name in ["FOO", "get", "PURGEALL"] {
            let reply = method_reply(&Method::from_bytes(name.as_bytes()).unwrap()).unwrap();
            assert_eq!(
                (reply.status, reply.outcome),
                (501, Outcome::NotImplemented),
                "{name}"
            );
            assert_eq!(sent_status(&reply), Some((501, true)), "{name}");
            assert_eq!(allow_header(&reply), None, "{name}");
        }
    }

    // Requirement: OPTIONS gets 204 and any other known method than GET,
    // HEAD and POST gets 405 (RFC 9110 section 15.5.6), both with `Allow: GET, HEAD, POST,
    // OPTIONS`; GET, HEAD and POST go on to be served.
    #[test]
    fn methods_other_than_get_head_post_are_answered() {
        let allow = Some("GET, HEAD, POST, OPTIONS");

        let options = method_reply(&Method::OPTIONS).unwrap();
        assert_eq!((options.status, options.outcome), (204, Outcome::Options));
        assert_eq!(sent_status(&options), Some((204, false)));
        assert_eq!(allow_header(&options), allow);

        let known = ["PUT", "DELETE", "PATCH", "PROPFIND", "PURGE"];
        for method in known.map(|name| Method::from_bytes(name.as_bytes()).unwrap()) {
            let reply = method_reply(&method).unwrap();
            assert_eq!(
                (reply.status, reply.outcome),
                (405, Outcome::MethodNotAllowed)
            );
            assert_eq!(sent_status(&reply), Some((405, true)), "{method}");
            assert_eq!(allow_header(&reply), allow, "{method}");
        }

        for method in [Method::GET, Method::HEAD, Method::POST] {
            assert!(method_reply(&method).is_none(), "{method}");
        }
    }

    // Requirement: these attribute values are what dashboards query.
    #[test]
    fn outcomes_have_their_metric_values() {
        for (outcome, value) in [
            (Outcome::Options, "options"),
            (Outcome::MethodNotAllowed, "method_not_allowed"),
            (Outcome::NotImplemented, "not_implemented"),
            (Outcome::Head, "head"),
            (Outcome::Full, "full"),
            (Outcome::NotModified, "not_modified"),
            (Outcome::PreconditionFailed, "precondition_failed"),
            (Outcome::PartialContent, "partial_content"),
            (Outcome::RangeNotSatisfiable, "range_not_satisfiable"),
            (Outcome::InternalError, "internal_error"),
            (Outcome::Listing, "listing"),
            (Outcome::ListingDisabled, "listing_disabled"),
        ] {
            assert_eq!(outcome.as_str(), value);
        }
    }

    // Requirement: the log has the reason of a 500, at error level, and
    // nothing for a response that could be built.
    #[test]
    fn a_response_that_cannot_be_built_is_logged() {
        for (value, status, reason) in [
            ("text/plain", 200, None),
            ("bad\nvalue", 500, Some("failed to parse header value")),
        ] {
            let mut ctx = HttpFileContext::default();
            let (events, log) = recorded_logs();
            ctx.http.events = events;
            ctx.file_path = "/srv/page.html".into();
            let builder = Response::builder().header(header::CONTENT_TYPE, value);
            let reply = Reply::custom(builder, empty_body(), Outcome::Full);
            assert_eq!(reply.status, status);

            respond(&mut ctx, reply);

            let entries: Vec<_> = log
                .try_iter()
                .map(|entry| {
                    assert!(matches!(entry.level, LogLevel::Error));
                    entry.message
                })
                .collect();
            let expected: Vec<_> = reason
                .map(|reason| format!("Failed to build the response for /srv/page.html: {reason}"))
                .into_iter()
                .collect();
            assert_eq!(entries, expected);
        }
    }

    // Requirement: the recorded status is the one the response carries.
    #[test]
    fn custom_reply_records_the_built_status() {
        let builder = Response::builder().status(StatusCode::PARTIAL_CONTENT);
        let reply = Reply::custom(builder, empty_body(), Outcome::PartialContent);
        assert_eq!(reply.status, 206);
        assert_eq!(sent_status(&reply), Some((206, false)));

        let invalid = Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "bad\nvalue");
        let reply = Reply::custom(invalid, empty_body(), Outcome::Full);
        assert_eq!((reply.status, reply.outcome), (500, Outcome::InternalError));
        assert_eq!(sent_status(&reply), Some((500, true)));
    }
}
