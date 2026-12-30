//! Static file serving stage with streaming I/O and optional zerocopy.

use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use async_trait::async_trait;
use ferric_core::config::ServerConfigurationValue;
use ferric_core::pipeline::{PipelineError, Stage, StageOutcome};
use ferric_core::registry::StageConstraint;
use ferric_http::access_log::{CustomAccessLogField, custom_access_log_fields};
use ferric_http::file_descriptor::{ReusedFile, SymlinkMode};
use ferric_http::span::HttpContextSpanExt;
use ferric_http::util::accept_encoding::accepted_codings;
use ferric_http::{HttpFileContext, HttpRequest};
use ferric_observability::{LogLevel, TraceAttributeValue};
use futures_util::TryStreamExt;
use http::header::{self, HeaderName, HeaderValue};
use http::response::Builder;
use http::{HeaderMap, Method, Response, StatusCode};
use http_body::Frame;
use http_body_util::{BodyExt, StreamBody};

use crate::util::compression::{
    Compression, ContentCoding, NON_COMPRESSIBLE_FILE_EXTENSIONS, compress_streaming_brotli,
    compress_streaming_deflate, compress_streaming_gzip, compress_streaming_zstd,
};
mod dictionary;

use ferric_compression_dictionary::{MatchPattern, USE_AS_DICTIONARY};

use self::dictionary::{SelectedDelta, delta_request, open_delta};
use super::reply::{
    FileProblem, Outcome, Reply, ResponseBody, empty_body, head_body, method_reply,
    requested_metadata, respond,
};
use crate::util::etag::{if_match_passes, if_none_match_lists, weak_etag};
use crate::util::file_stream::FileStream;
use crate::util::last_modified::LastModified;
use crate::util::mime::get_content_type;
use crate::util::multipart_byterange::MultipartByterangeBody;
use crate::util::range::{RangeParseError, parse_range_header};
use crate::util::zerocopy::{ZerocopyFd, install_zerocopy, zerocopy_fd};

pub struct StaticFileStage;

impl Default for StaticFileStage {
    #[inline]
    fn default() -> Self {
        Self
    }
}

/// Adds the configured `Cache-Control` value, if there is one.
fn with_cache_control(builder: Builder, cache_control: Option<&HeaderValue>) -> Builder {
    match cache_control {
        Some(value) => builder.header(header::CACHE_CONTROL, value),
        None => builder,
    }
}

/// The `file_cache_control` value for this request. One that a header cannot
/// have, because of a variable in it, is logged and not sent.
fn cache_control(ctx: &HttpFileContext) -> Option<HeaderValue> {
    let value = ctx
        .http
        .configuration
        .get_value("file_cache_control", false)?
        .as_string_with_interpolations(&ctx.http)?;
    HeaderValue::from_str(&value)
        .inspect_err(|error| {
            FileProblem {
                level: LogLevel::Warn,
                summary: "`file_cache_control` is not a valid header value",
                action: "`file_cache_control` is not a valid header value for",
                path: &ctx.file_path,
                error,
            }
            .log_for(ctx);
        })
        .ok()
}

/// Adds the weak `ETag` with this opaque tag, if there is one.
fn with_etag(builder: Builder, opaque: Option<&str>) -> Builder {
    match opaque {
        Some(opaque) => builder.header(header::ETAG, weak_etag(opaque)),
        None => builder,
    }
}

/// Adds `Last-Modified` when the modification time is known.
fn with_last_modified(builder: Builder, modified: Option<LastModified>) -> Builder {
    match modified {
        Some(modified) => builder.header(
            header::LAST_MODIFIED,
            httpdate::fmt_http_date(modified.date()),
        ),
        None => builder,
    }
}

/// Configuration and file facts that every response branch reads.
struct Representation {
    content_type: Option<String>,
    cache_control: Option<HeaderValue>,
    /// The file's opaque `ETag`, when `ETags` are enabled.
    etag: Option<String>,
    vary: HeaderValue,
    modified: Option<LastModified>,
    /// The file's length on disk.
    length: u64,
    /// `None` when the file is never compressed: `compressed` is off, the
    /// file is too small, or its extension is not compressible.
    compression: Option<CompressionOptions>,
}

/// What a compressible file may be served as, besides on-the-fly
/// compression.
#[derive(Clone, Copy)]
struct CompressionOptions {
    precompressed: bool,
    dictionaries: bool,
}

impl Representation {
    fn read(ctx: &HttpFileContext, length: u64, modified: Option<LastModified>) -> Self {
        let config = &ctx.http.configuration;

        let compressed = config
            .get_value("compressed", false)
            .and_then(ServerConfigurationValue::as_boolean)
            .unwrap_or(true);
        let precompressed = config.get_flag("precompressed", false);
        let dictionaries = config.get_flag("precompressed_dictionaries", false);
        let etag_enabled = config
            .get_value("etag", false)
            .and_then(ServerConfigurationValue::as_boolean)
            .unwrap_or(true);
        let content_type = get_content_type(&ctx.file_path, config);

        let compression_possible = compressed && {
            let ext = ctx
                .file_path
                .extension()
                .map_or_default(|e| e.to_string_lossy().to_string());
            length > 256 && !NON_COMPRESSIBLE_FILE_EXTENSIONS.contains(ext.as_str())
        };

        let compression = compression_possible.then_some(CompressionOptions {
            precompressed,
            dictionaries,
        });

        Self {
            content_type,
            cache_control: cache_control(ctx),
            etag: etag_enabled.then(|| ctx.etag.clone()),
            vary: HeaderValue::from_static(vary_value(
                etag_enabled,
                compression.is_some(),
                compression.is_some_and(|options| options.dictionaries),
            )),
            modified,
            length,
            compression,
        }
    }
}

#[async_trait(?Send)]
impl Stage<HttpFileContext> for StaticFileStage {
    #[inline]
    fn name(&self) -> &'static str {
        "static_file"
    }

    #[inline]
    fn constraints(&self) -> Vec<StageConstraint> {
        vec![StageConstraint::After("directory_listing".to_string())]
    }

    #[inline]
    async fn run(&self, ctx: &mut HttpFileContext) -> Result<StageOutcome, PipelineError> {
        let Some(metadata) = requested_metadata(ctx)?.filter(zincio::fs::Metadata::is_file) else {
            return Ok(StageOutcome::Continue);
        };

        record_file_path(ctx);

        let mut record = SelectionRecord::default();
        let selected =
            select_response(ctx, &mut record, metadata.len(), metadata.modified().ok()).await?;
        record.write_to(ctx);

        let reply = match (selected, ctx.file.take()) {
            (Selected::Reply(reply), _) => *reply,
            (Selected::Range { plan, rep, etag }, Some(file)) => {
                range_reply(plan, file, *rep, etag.as_deref())
            }
            (
                Selected::Full {
                    builder,
                    variant,
                    length,
                },
                Some(file),
            ) => full_body_reply(*builder, file, variant, length),
            (Selected::Range { .. } | Selected::Full { .. }, None) => {
                return Err(PipelineError::custom("the request has no file"));
            }
        };
        respond(ctx, reply);
        Ok(StageOutcome::Stop)
    }
}

/// What the choice of the response records in the span and the access log. It
/// is written once the choice is made, so that the context keeps the request
/// and the file until then, for the stages after a timeout.
#[derive(Default)]
struct SelectionRecord {
    fields: Vec<(&'static str, String)>,
    is_precompressed: Option<bool>,
}

impl SelectionRecord {
    fn add(&mut self, name: &'static str, value: String) {
        self.fields.push((name, value));
    }

    fn write_to(self, ctx: &mut HttpFileContext) {
        if let Some(is_precompressed) = self.is_precompressed {
            ctx.get_span_attributes().insert(
                "ferric.static.precompressed",
                TraceAttributeValue::Bool(is_precompressed),
            );
        }
        for (name, value) in self.fields {
            ctx.get_span_attributes()
                .insert(name, TraceAttributeValue::String(value.clone()));
            custom_access_log_fields(&mut ctx.http)
                .insert(name.into(), CustomAccessLogField::String(value));
        }
    }
}

/// The chosen response, which the file itself is still missing from.
enum Selected {
    /// A response without the file.
    Reply(Box<Reply>),
    Range {
        plan: RangePlan,
        rep: Box<Representation>,
        etag: Option<String>,
    },
    /// The whole file, or a variant of it, with the length of the file itself.
    Full {
        builder: Box<Builder>,
        variant: Variant,
        length: u64,
    },
}

/// Records the served file's path in the span and the access log.
fn record_file_path(ctx: &mut HttpFileContext) {
    let file_path_str = ctx.file_path.to_string_lossy().to_string();
    ctx.get_span_attributes().insert(
        "ferric.static.file_path",
        TraceAttributeValue::String(file_path_str.clone()),
    );
    custom_access_log_fields(&mut ctx.http).insert(
        "ferric.static.file_path".into(),
        CustomAccessLogField::String(file_path_str),
    );
}

/// Chooses the response to a request for a regular file.
///
/// # Errors
///
/// Returns an error when the context has no request or no file.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn select_response(
    ctx: &HttpFileContext,
    record: &mut SelectionRecord,
    length: u64,
    modified: Option<SystemTime>,
) -> Result<Selected, PipelineError> {
    let (Some(request), Some(file)) = (&ctx.http.req, &ctx.file) else {
        return Err(PipelineError::custom("the request has no file"));
    };
    let method = request.method();
    if let Some(reply) = method_reply(method) {
        return Ok(Selected::Reply(Box::new(reply)));
    }

    let last_modified = modified.map(|modified| LastModified::new(modified, SystemTime::now()));
    let rep = Representation::read(ctx, length, last_modified);

    // The preconditions are evaluated against the selected representation
    // (RFC 9110 section 13.1), so it is chosen before them. A range counts
    // bytes of the file itself, so a range request selects that.
    let plan = plan_range(request, &rep);
    let variant = if plan.is_some() {
        Variant::Original(Compression::Identity)
    } else {
        select_variant(
            ctx,
            record,
            request.headers(),
            file.symlink_mode(),
            modified,
            &rep,
        )
        .await
    };
    let etag = rep.etag.as_deref().map(|etag| variant.opaque_etag(etag));

    if let Some(reply) = precondition_reply(request, &rep, etag.as_deref()) {
        return Ok(Selected::Reply(Box::new(reply)));
    }

    if let Some(plan) = plan {
        return Ok(Selected::Range {
            plan,
            rep: Box::new(rep),
            etag,
        });
    }

    record.is_precompressed = Some(variant.is_precompressed());

    let builder = full_response_builder(ctx, request, &rep, &variant, etag.as_deref());

    if method == Method::HEAD {
        return Ok(Selected::Reply(Box::new(Reply::custom(
            builder,
            head_body(),
            Outcome::Head,
        ))));
    }

    Ok(Selected::Full {
        builder: Box::new(builder),
        variant,
        length: rep.length,
    })
}

/// Chooses the representation that a 200 response sends.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn select_variant(
    ctx: &HttpFileContext,
    record: &mut SelectionRecord,
    headers: &HeaderMap,
    symlink_mode: SymlinkMode,
    modified: Option<SystemTime>,
    rep: &Representation,
) -> Variant {
    let negotiated = negotiate_compression(headers, rep);
    let Some(options) = rep.compression else {
        return Variant::Original(negotiated.compression);
    };
    if options.dictionaries
        && negotiated.allowed
        && let Some(delta) = select_delta(ctx, record, headers, symlink_mode, modified).await
    {
        return Variant::Delta(Box::new(delta));
    }
    if options.precompressed
        && let Some(variant) = find_precompressed(
            ctx,
            record,
            symlink_mode,
            &negotiated.precompressed_candidates,
        )
        .await
    {
        return variant;
    }
    Variant::Original(negotiated.compression)
}

/// The result of `Accept-Encoding` negotiation.
struct Negotiated {
    /// The coding used when the file is compressed on the fly.
    compression: Compression,
    /// Codings acceptable to the client, in preference order, for which a
    /// precompressed variant may exist. Collected only when precompressed
    /// variants are enabled.
    precompressed_candidates: Vec<Compression>,
    /// Whether the client may get any compressed response.
    allowed: bool,
}

/// Picks the response coding from `Accept-Encoding`, skipping clients known
/// to mishandle compressed responses.
fn negotiate_compression(headers: &HeaderMap, rep: &Representation) -> Negotiated {
    let mut negotiated = Negotiated {
        compression: Compression::Identity,
        precompressed_candidates: Vec::new(),
        allowed: false,
    };
    let Some(options) = rep.compression else {
        return negotiated;
    };

    let user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("");
    let is_text_html = rep.content_type.as_deref() == Some("text/html");
    if user_agent_breaks_compression(user_agent, is_text_html) {
        return negotiated;
    }
    negotiated.allowed = true;

    let accepted = accepted_codings(headers, Compression::in_preference_order(), |compression| {
        compression.accept_token()
    });
    negotiated.compression = accepted.first().copied().unwrap_or(Compression::Identity);
    if options.precompressed {
        negotiated.precompressed_candidates = accepted;
    }
    negotiated
}

/// Whether the `User-Agent` names a client that mishandles compressed
/// responses: Netscape 4 with HTML, Netscape 4.06 to 4.08 with anything,
/// and w3m with HTML. MSIE also sends `Mozilla/4.` and is not affected.
fn user_agent_breaks_compression(user_agent: &str, is_text_html: bool) -> bool {
    let netscape_4 = user_agent
        .strip_prefix("Mozilla/4.")
        .filter(|_| !user_agent.contains(" MSIE "));
    let broken_html = netscape_4.is_some();
    let broken_compression = netscape_4.is_some_and(|minor| {
        minor.starts_with("06") || minor.starts_with("07") || minor.starts_with("08")
    });
    (is_text_html && (broken_html || user_agent.starts_with("w3m/"))) || broken_compression
}

/// Looks for a dictionary delta the request offered, logging the choice or
/// why none was used.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn select_delta(
    ctx: &HttpFileContext,
    record: &mut SelectionRecord,
    headers: &HeaderMap,
    symlink_mode: SymlinkMode,
    modified: Option<SystemTime>,
) -> Option<SelectedDelta> {
    let offer = delta_request(headers, ctx.http.encrypted)?;
    let selected = match offer {
        Ok(offer) => {
            record.add("ferric.static.dictionary_hash", offer.hash().to_string());
            open_delta(
                &ctx.file_path,
                &ctx.file_root,
                symlink_mode,
                modified,
                &offer,
            )
            .await
        }
        Err(reason) => Err(reason),
    };
    match selected {
        Ok(selected) => {
            record.add(
                "ferric.static.dictionary_encoding",
                selected.coding.token().to_owned(),
            );
            record.add(
                "ferric.static.file_path_precompressed",
                selected.path.to_string_lossy().to_string(),
            );
            Some(selected)
        }
        Err(reason) => {
            record.add("ferric.static.dictionary_skip", reason.as_str().to_owned());
            None
        }
    }
}

/// Evaluates the conditional headers in RFC 9110 section 13.2.2 order:
/// If-Match, If-Unmodified-Since, If-None-Match, If-Modified-Since.
///
/// `etag` is the opaque tag of the selected representation, `None` when
/// `ETags` are disabled. A date condition does not count next to the tag
/// condition before it, with or without a tag to compare (sections 13.1.3
/// and 13.1.4).
fn precondition_reply(
    request: &HttpRequest,
    rep: &Representation,
    etag: Option<&str>,
) -> Option<Reply> {
    let headers = request.headers();
    let is_get_or_head = matches!(request.method(), &Method::GET | &Method::HEAD);

    if headers.contains_key(header::IF_MATCH) {
        if !if_match_passes(headers.get_all(header::IF_MATCH)) {
            return Some(precondition_failed(rep, etag_header(etag)));
        }
    } else if let Some(reply) = if_unmodified_since_reply(headers, rep) {
        return Some(reply);
    }

    if headers.contains_key(header::IF_NONE_MATCH) {
        if_none_match_reply(headers, etag, is_get_or_head, rep)
    } else if is_get_or_head {
        if_modified_since_reply(headers, etag, rep)
    } else {
        None
    }
}

/// The 412 response, with the validator that the failed condition is about.
fn precondition_failed(
    rep: &Representation,
    validator: Option<(HeaderName, HeaderValue)>,
) -> Reply {
    let mut headers: HeaderMap = validator.into_iter().collect();
    headers.insert(header::VARY, rep.vary.clone());
    if let Some(cache_control) = &rep.cache_control {
        headers.insert(header::CACHE_CONTROL, cache_control.clone());
    }
    Reply::builtin(412, Some(headers), Outcome::PreconditionFailed)
}

/// The `ETag` header with this opaque tag.
fn etag_header(opaque: Option<&str>) -> Option<(HeaderName, HeaderValue)> {
    // The tag is made of hex digits and names of codings, so `ok()` drops nothing.
    let value = HeaderValue::from_str(&weak_etag(opaque?)).ok()?;
    Some((header::ETAG, value))
}

/// Evaluates If-Unmodified-Since. A date that does not parse is ignored
/// (RFC 9110 section 13.1.4).
fn if_unmodified_since_reply(headers: &HeaderMap, rep: &Representation) -> Option<Reply> {
    let if_unmodified_since = headers
        .get(header::IF_UNMODIFIED_SINCE)?
        .to_str()
        .ok()
        .and_then(|text| httpdate::parse_http_date(text).ok())?;
    let modified = rep.modified?;
    if modified.date() <= if_unmodified_since {
        return None;
    }
    // An HTTP date is always a valid header value, so `ok()` drops nothing.
    let last_modified = HeaderValue::from_str(&httpdate::fmt_http_date(modified.date()))
        .ok()
        .map(|date| (header::LAST_MODIFIED, date));
    Some(precondition_failed(rep, last_modified))
}

/// Evaluates If-None-Match against the opaque tag of the selected
/// representation only: a tag of another coding or dictionary names content
/// that the client may not be able to use for this request.
fn if_none_match_reply(
    headers: &HeaderMap,
    etag: Option<&str>,
    is_get_or_head: bool,
    rep: &Representation,
) -> Option<Reply> {
    if !if_none_match_lists(headers.get_all(header::IF_NONE_MATCH), etag) {
        return None;
    }
    if !is_get_or_head {
        return Some(precondition_failed(rep, etag_header(etag)));
    }
    let builder = Response::builder()
        .status(StatusCode::NOT_MODIFIED)
        .header(header::VARY, rep.vary.clone());
    let builder = match etag {
        Some(etag) => builder.header(header::ETAG, weak_etag(etag)),
        None => with_last_modified(builder, rep.modified),
    };
    let builder = with_cache_control(builder, rep.cache_control.as_ref());
    Some(Reply::custom(builder, empty_body(), Outcome::NotModified))
}

/// Evaluates If-Modified-Since for a GET or HEAD request. A date that does
/// not parse is ignored (RFC 9110 section 13.1.3).
fn if_modified_since_reply(
    headers: &HeaderMap,
    etag: Option<&str>,
    rep: &Representation,
) -> Option<Reply> {
    let if_modified_since = headers
        .get(header::IF_MODIFIED_SINCE)?
        .to_str()
        .ok()
        .and_then(|text| httpdate::parse_http_date(text).ok())?;
    if rep
        .modified
        .is_none_or(|modified| modified.date() > if_modified_since)
    {
        return None;
    }
    let builder = Response::builder()
        .status(StatusCode::NOT_MODIFIED)
        .header(header::VARY, rep.vary.clone());
    let builder = with_etag(with_last_modified(builder, rep.modified), etag);
    let builder = with_cache_control(builder, rep.cache_control.as_ref());
    Some(Reply::custom(builder, empty_body(), Outcome::NotModified))
}

/// What a `Range` request gets.
#[derive(Debug, PartialEq, Eq)]
enum RangePlan {
    /// A 416 response.
    Unsatisfiable,
    /// One part, with inclusive bounds inside the file.
    Single { start: u64, end: u64 },
    /// A `multipart/byteranges` response.
    Multiple(Vec<crate::util::range::InFileRange>),
}

/// Plans the response to a `Range` header, or `None` to serve the whole
/// file: a method other than GET, for which no range handling is defined
/// (RFC 9110 section 14.2), no header, a header that is not text or not
/// valid syntax, or an If-Range that does not match.
fn plan_range<B>(request: &http::Request<B>, rep: &Representation) -> Option<RangePlan> {
    if request.method() != Method::GET {
        return None;
    }
    let headers = request.headers();
    let range = headers.get(header::RANGE)?.to_str().ok()?;
    if !if_range_matches(headers, rep.modified) {
        return None;
    }
    let file_length = rep.length;
    match parse_range_header(range, file_length.saturating_sub(1)) {
        Ok(ranges) => {
            let Some(ranges) = ranges
                .into_iter()
                .map(|(start, end)| {
                    crate::util::range::InFileRange::clamped(start, end, file_length)
                })
                .collect::<Option<Vec<_>>>()
            else {
                return Some(RangePlan::Unsatisfiable);
            };
            match ranges.as_slice() {
                [range] => Some(RangePlan::Single {
                    start: range.start(),
                    end: range.end(),
                }),
                _ => Some(RangePlan::Multiple(ranges)),
            }
        }
        Err(RangeParseError::Unsatisfiable) => Some(RangePlan::Unsatisfiable),
        // Syntactically invalid: treat as absent, fall through to 200
        Err(RangeParseError::InvalidSyntax) => None,
    }
}

/// Whether a `Range` request may be served as a range under If-Range
/// (RFC 9110 section 13.1.5). The validator has to be strong, and the entity
/// tags of static files are weak, so only the exact `Last-Modified` date
/// matches.
fn if_range_matches(headers: &HeaderMap, modified: Option<LastModified>) -> bool {
    let Some(if_range) = headers.get(header::IF_RANGE) else {
        return true;
    };
    let date = if_range
        .to_str()
        .ok()
        .and_then(|text| httpdate::parse_http_date(text).ok());
    date.zip(modified)
        .is_some_and(|(date, modified)| modified.is_strong() && modified.date() == date)
}

/// Builds the response for a planned range request. A 206 has the `ETag`,
/// opaque tag `etag`, that a 200 would have (RFC 9110 section 15.3.7).
fn range_reply(
    plan: RangePlan,
    file: ReusedFile,
    rep: Representation,
    etag: Option<&str>,
) -> Reply {
    let file_length = rep.length;
    match plan {
        RangePlan::Unsatisfiable => {
            let mut header_map = HeaderMap::new();
            if let Ok(content_range) = HeaderValue::from_str(&format!("bytes */{file_length}")) {
                header_map.insert(header::CONTENT_RANGE, content_range);
            }
            header_map.insert(header::VARY, rep.vary);
            Reply::builtin(416, Some(header_map), Outcome::RangeNotSatisfiable)
        }
        RangePlan::Multiple(ranges) => {
            let multipart_boundary = hex::encode(rand::random::<[u8; 12]>());
            let builder = Response::builder()
                .status(StatusCode::PARTIAL_CONTENT)
                .header(
                    header::CONTENT_TYPE,
                    format!("multipart/byteranges; boundary={multipart_boundary}"),
                );
            let builder = with_etag(with_last_modified(builder, rep.modified), etag);
            let builder = with_cache_control(builder, rep.cache_control.as_ref())
                .header(header::VARY, rep.vary);
            let body = MultipartByterangeBody::new(
                multipart_boundary,
                file_length,
                rep.content_type,
                ranges,
                FileStream::new(file, 0, Some(file_length)),
            )
            .boxed_unsync();
            Reply::custom(builder, body, Outcome::PartialContent)
        }
        RangePlan::Single { start, end } => {
            let content_len = end - start + 1;
            let builder = Response::builder()
                .status(StatusCode::PARTIAL_CONTENT)
                .header(header::CONTENT_LENGTH, content_len)
                .header(
                    header::CONTENT_RANGE,
                    format!("bytes {start}-{end}/{file_length}"),
                );
            let mut builder = with_etag(with_last_modified(builder, rep.modified), etag);
            if let Some(content_type) = &rep.content_type {
                builder = builder.header(header::CONTENT_TYPE, content_type);
            }
            let builder = with_cache_control(builder, rep.cache_control.as_ref())
                .header(header::VARY, rep.vary);
            let body =
                StreamBody::new(FileStream::new(file, start, Some(end + 1)).map_ok(Frame::data))
                    .boxed_unsync();
            Reply::custom(builder, body, Outcome::PartialContent)
        }
    }
}

/// Which file a full response is sent from.
enum Variant {
    /// The requested file, compressed on the fly with this coding.
    Original(Compression),
    /// A precompressed file next to the requested one.
    Precompressed {
        file: Box<ReusedFile>,
        length: u64,
        coding: ContentCoding,
    },
    /// A dictionary delta.
    Delta(Box<SelectedDelta>),
}

impl Variant {
    const fn is_precompressed(&self) -> bool {
        match self {
            Self::Original(_) => false,
            Self::Precompressed { .. } | Self::Delta(_) => true,
        }
    }

    /// The opaque tag of this variant of the file with the tag `file_etag`.
    /// It is distinct per coding and dictionary, so a client holding another
    /// representation does not get a 304 for this one.
    fn opaque_etag(&self, file_etag: &str) -> String {
        match self {
            Self::Original(compression) => compression.coding().map_or_else(
                || file_etag.to_owned(),
                |coding| format!("{file_etag}-{}", coding.token()),
            ),
            Self::Precompressed { coding, .. } => {
                format!("{file_etag}-precompress-{}", coding.token())
            }
            Self::Delta(delta) => format!(
                "{file_etag}-precompress-{}-{}",
                delta.coding.token(),
                delta.hash
            ),
        }
    }
}

/// Looks for a precompressed variant for the client's acceptable codings,
/// in order. Returns `None` when no candidate file exists; identity among
/// the candidates stops the search with an uncompressed response.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn find_precompressed(
    ctx: &HttpFileContext,
    record: &mut SelectionRecord,
    symlink_mode: SymlinkMode,
    candidates: &[Compression],
) -> Option<Variant> {
    for &compression in candidates {
        let Some(coding) = compression.coding() else {
            return Some(Variant::Original(Compression::Identity));
        };
        let path = with_appended_extension(&ctx.file_path, coding.precompressed_ext());
        let (file, length) = match open_regular(&path, &ctx.file_root, symlink_mode).await {
            Ok(Some(opened)) => opened,
            Ok(None) => continue,
            Err(error) => {
                FileProblem {
                    level: LogLevel::Warn,
                    summary: "Failed to open a precompressed file",
                    action: "Failed to open the precompressed file",
                    path: &path,
                    error: &error,
                }
                .log_for(ctx);
                continue;
            }
        };
        record.add(
            "ferric.static.file_path_precompressed",
            path.to_string_lossy().into_owned(),
        );
        return Some(Variant::Precompressed {
            file: Box::new(file),
            length,
            coding,
        });
    }
    None
}

/// `path` with `.` and `extension` after its file name.
fn with_appended_extension(path: &Path, extension: &str) -> PathBuf {
    let mut name = OsString::from(path);
    name.push(".");
    name.push(extension);
    PathBuf::from(name)
}

/// Opens a regular file and reads its length. `None` when there is no such
/// file.
///
/// # Errors
///
/// Returns the error that keeps an existing file from being opened.
#[expect(
    clippy::future_not_send,
    reason = "zincio files belong to one thread-per-core runtime and never move between threads"
)]
async fn open_regular(
    path: &Path,
    root: &Path,
    symlink_mode: SymlinkMode,
) -> io::Result<Option<(ReusedFile, u64)>> {
    let file = match ReusedFile::open_with_symlink_mode(path, root, symlink_mode).await {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    Ok(metadata.is_file().then(|| (file, metadata.len())))
}

/// Builds the head of a 200 response for `variant`, whose opaque tag is
/// `etag`.
fn full_response_builder(
    ctx: &HttpFileContext,
    request: &HttpRequest,
    rep: &Representation,
    variant: &Variant,
    etag: Option<&str>,
) -> Builder {
    let builder = Response::builder()
        .status(StatusCode::OK)
        .header(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    let mut builder = with_last_modified(builder, rep.modified);

    builder = with_etag(builder, etag);
    builder = builder.header(header::VARY, rep.vary.clone());
    if let Some(content_type) = &rep.content_type {
        builder = builder.header(header::CONTENT_TYPE, content_type);
    }
    builder = with_cache_control(builder, rep.cache_control.as_ref());

    if rep.compression.is_some_and(|options| options.dictionaries) && ctx.http.encrypted {
        let request_path = ctx
            .http
            .original_uri
            .as_ref()
            .unwrap_or_else(|| request.uri())
            .path();
        if let Some(pattern) = MatchPattern::for_request_path(request_path) {
            builder = builder.header(USE_AS_DICTIONARY, pattern.use_as_dictionary_value());
        }
    }

    match variant {
        Variant::Delta(delta) => builder.header(header::CONTENT_LENGTH, delta.len).header(
            header::CONTENT_ENCODING,
            HeaderValue::from_static(delta.coding.token()),
        ),
        Variant::Original(compression) => match compression.coding() {
            // Compressed on the fly: the length is not known in advance.
            Some(coding) => builder.header(
                header::CONTENT_ENCODING,
                HeaderValue::from_static(coding.token()),
            ),
            None => builder.header(header::CONTENT_LENGTH, rep.length),
        },
        Variant::Precompressed { length, coding, .. } => {
            builder.header(header::CONTENT_LENGTH, *length).header(
                header::CONTENT_ENCODING,
                HeaderValue::from_static(coding.token()),
            )
        }
    }
}

/// Builds the 200 response with the body for `variant`. An uncompressed
/// original file is also offered to the connection for zero-copy sending.
fn full_body_reply(
    builder: Builder,
    mut file: ReusedFile,
    variant: Variant,
    original_length: u64,
) -> Reply {
    let (body, send_fd): (ResponseBody, Option<ZerocopyFd>) = match variant {
        Variant::Original(compression) => match compression {
            Compression::Coded(ContentCoding::Brotli) => {
                (compress_streaming_brotli(file, Some(original_length)), None)
            }
            Compression::Coded(ContentCoding::Zstd) => {
                (compress_streaming_zstd(file, Some(original_length)), None)
            }
            Compression::Coded(ContentCoding::Deflate) => (
                compress_streaming_deflate(file, Some(original_length)),
                None,
            ),
            Compression::Coded(ContentCoding::Gzip) => {
                (compress_streaming_gzip(file, Some(original_length)), None)
            }
            Compression::Identity => {
                let send_fd = zerocopy_fd(&file);
                (file_body(file, original_length), send_fd)
            }
        },
        Variant::Delta(delta) => {
            // The handle served the preconditions only; nothing read from it
            // moved its cursor.
            file.dont_rewind();
            (file_body(delta.file, delta.len), None)
        }
        Variant::Precompressed {
            file: precompressed,
            length,
            ..
        } => {
            // The handle served the preconditions only; nothing read from it
            // moved its cursor.
            file.dont_rewind();
            (file_body(*precompressed, length), None)
        }
    };

    let mut response = match builder.body(body) {
        Ok(response) => response,
        Err(error) => return Reply::build_failure(error),
    };
    // zincio-http's zerocopy bypasses the body entirely, using sendfile.
    install_zerocopy(&mut response, send_fd);
    Reply::from_response(response, Outcome::Full)
}

/// A streaming body over the first `length` bytes of `file`.
fn file_body(file: ReusedFile, length: u64) -> ResponseBody {
    StreamBody::new(FileStream::new(file, 0, Some(length)).map_ok(Frame::data)).boxed_unsync()
}

/// The `Vary` value for a static file response.
///
/// `available_dictionary` adds `Available-Dictionary` (RFC 9842 section
/// 6.2), and `Sec-Fetch-Mode` and `Sec-Fetch-Site`, since the section 9.3.3
/// check also decides on them. `Origin` is not added: without the
/// response's `Access-Control-Allow-Origin`, the check refuses every
/// cross-origin `cors` request whatever its `Origin`.
const fn vary_value(etag: bool, accept_encoding: bool, available_dictionary: bool) -> &'static str {
    match (etag, accept_encoding, available_dictionary) {
        (true, true, true) => {
            "Accept-Encoding, Available-Dictionary, If-Match, If-Modified-Since, If-None-Match, If-Range, If-Unmodified-Since, Range, Sec-Fetch-Mode, Sec-Fetch-Site"
        }
        (true, true, false) => {
            "Accept-Encoding, If-Match, If-Modified-Since, If-None-Match, If-Range, If-Unmodified-Since, Range"
        }
        (true, false, _) => {
            "If-Match, If-Modified-Since, If-None-Match, If-Range, If-Unmodified-Since, Range"
        }
        (false, true, true) => {
            "Accept-Encoding, Available-Dictionary, If-Modified-Since, If-Range, If-Unmodified-Since, Range, Sec-Fetch-Mode, Sec-Fetch-Site"
        }
        (false, true, false) => {
            "Accept-Encoding, If-Modified-Since, If-Range, If-Unmodified-Since, Range"
        }
        (false, false, _) => "If-Modified-Since, If-Range, If-Unmodified-Since, Range",
    }
}

#[cfg(test)]
mod response_tests;

#[cfg(test)]
mod tests {
    use super::{
        CompressionOptions, RangePlan, Representation, if_range_matches, negotiate_compression,
        plan_range, user_agent_breaks_compression, vary_value,
    };
    use crate::util::compression::{Compression, ContentCoding};
    use crate::util::last_modified::LastModified;
    use crate::util::range::InFileRange;
    use http::HeaderMap;
    use http::header::{self, HeaderValue};
    use std::time::{Duration, SystemTime};

    // Requirement: every planned range lies inside the file, whether the
    // response has one part or several.
    #[test]
    fn planned_ranges_end_inside_the_file() {
        let rep = Representation {
            content_type: None,
            cache_control: None,
            etag: None,
            vary: HeaderValue::from_static(""),
            modified: None,
            length: 10,
            compression: None,
        };
        for (range, expected) in [
            ("bytes=5-100", RangePlan::Single { start: 5, end: 9 }),
            ("bytes=2-4", RangePlan::Single { start: 2, end: 4 }),
            (
                "bytes=0-1,5-100",
                RangePlan::Multiple(
                    [(0, 1), (5, 9)]
                        .into_iter()
                        .map(|(start, end)| InFileRange::clamped(start, end, 10).unwrap())
                        .collect(),
                ),
            ),
            ("bytes=10-20", RangePlan::Unsatisfiable),
        ] {
            let request = http::Request::builder()
                .header(header::RANGE, range)
                .body(())
                .unwrap();
            assert_eq!(plan_range(&request, &rep), Some(expected), "{range}");
        }
    }

    // Requirement: among codings the client weighs equally, zstd is
    // preferred, then br, gzip, deflate and identity; `*` accepts them all; a
    // coding with a higher weight comes first.
    #[test]
    fn codings_are_negotiated_in_preference_order() {
        let zstd = Compression::Coded(ContentCoding::Zstd);
        let brotli = Compression::Coded(ContentCoding::Brotli);
        let gzip = Compression::Coded(ContentCoding::Gzip);
        let deflate = Compression::Coded(ContentCoding::Deflate);
        let all = [zstd, brotli, gzip, deflate, Compression::Identity];
        for (accept_encoding, expected) in [
            ("identity, deflate, gzip, br, zstd", &all[..]),
            ("*", &all[..]),
            ("br;q=0.5, deflate", &[deflate, brotli][..]),
            ("snappy", &[][..]),
            ("gzip;q=0", &[][..]),
            ("zstd;q=0, br;q=0.0, gzip;q=0.1", &[gzip][..]),
            ("*;q=0", &[][..]),
            ("identity;q=0, *", &all[..4]),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(
                header::ACCEPT_ENCODING,
                HeaderValue::from_static(accept_encoding),
            );
            let mut rep = Representation {
                content_type: None,
                cache_control: None,
                etag: None,
                vary: HeaderValue::from_static(""),
                modified: None,
                length: 10,
                compression: Some(CompressionOptions {
                    precompressed: true,
                    dictionaries: false,
                }),
            };
            let negotiated = negotiate_compression(&headers, &rep);
            assert_eq!(
                negotiated.precompressed_candidates, expected,
                "{accept_encoding}"
            );
            // Used when no precompressed file exists.
            let first = expected.first().copied().unwrap_or(Compression::Identity);
            assert_eq!(negotiated.compression, first, "{accept_encoding}");

            rep.compression = Some(CompressionOptions {
                precompressed: false,
                dictionaries: false,
            });
            let negotiated = negotiate_compression(&headers, &rep);
            assert_eq!(negotiated.compression, first, "{accept_encoding}");
            assert_eq!(negotiated.precompressed_candidates, [], "{accept_encoding}");
        }
    }

    // Requirement: Netscape 4.06 to 4.08 get no compression at all, other
    // Netscape 4 versions and w3m get none for HTML only, and MSIE (which
    // also sends `Mozilla/4.`) is not affected.
    #[test]
    fn user_agents_that_mishandle_compression_are_skipped() {
        for (user_agent, html, other) in [
            ("Mozilla/4.06 [en] (Win98; I)", true, true),
            ("Mozilla/4.08 [en] (WinNT; U)", true, true),
            ("Mozilla/4.05 [en] (Win98; I)", true, false),
            (
                "Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)",
                false,
                false,
            ),
            ("w3m/0.5.3", true, false),
            ("Mozilla/5.0 (X11; Linux x86_64)", false, false),
            ("", false, false),
        ] {
            assert_eq!(
                user_agent_breaks_compression(user_agent, true),
                html,
                "{user_agent} html"
            );
            assert_eq!(
                user_agent_breaks_compression(user_agent, false),
                other,
                "{user_agent} other"
            );
        }
    }

    // Requirement (RFC 9110 section 13.1.5): a date matches only the exact
    // modification time. An entity tag never matches, because static files
    // have weak ones, and neither does a value that is no tag and no date,
    // such as `*`. The other preconditions change nothing (section 13.2.2):
    // this test once expected a match next to `If-Match` and for `*`.
    #[test]
    fn if_range_matches_dates_exactly_and_never_entity_tags() {
        let modified = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let date = httpdate::fmt_http_date(modified);
        let later = httpdate::fmt_http_date(modified + Duration::from_secs(1));
        let last_modified = Some(LastModified::new(
            modified,
            modified + Duration::from_secs(60),
        ));
        let check = |if_range: &[u8], extra: Option<header::HeaderName>, modified| {
            let mut headers = HeaderMap::new();
            headers.insert(header::IF_RANGE, HeaderValue::from_bytes(if_range).unwrap());
            if let Some(name) = extra {
                headers.insert(name, HeaderValue::from_static("*"));
            }
            if_range_matches(&headers, modified)
        };
        assert!(if_range_matches(&HeaderMap::new(), last_modified));
        for extra in [
            None,
            Some(header::IF_MATCH),
            Some(header::IF_UNMODIFIED_SINCE),
        ] {
            assert!(check(date.as_bytes(), extra.clone(), last_modified));
            for if_range in [later.as_bytes(), b"*", b"\"abc\"", b"W/\"abc\"", b"\xe9"] {
                assert!(
                    !check(if_range, extra.clone(), last_modified),
                    "{if_range:?} {extra:?}"
                );
            }
        }
        // The file can change again in the second that the date names.
        let just_modified = Some(LastModified::new(modified, modified));
        assert!(!check(date.as_bytes(), None, just_modified));
        // Without a known modification time no date was sent to the client.
        assert!(!check(date.as_bytes(), None, None));
        assert!(!check(b"*", None, None));
    }

    #[test]
    fn available_dictionary_is_in_vary_only_with_accept_encoding() {
        for etag in [false, true] {
            for accept_encoding in [false, true] {
                for available_dictionary in [false, true] {
                    let vary = vary_value(etag, accept_encoding, available_dictionary);
                    let names: Vec<&str> = vary.split(", ").collect();
                    let case = format!("{etag} {accept_encoding} {available_dictionary}: {vary}");
                    assert_eq!(
                        names.contains(&"Accept-Encoding"),
                        accept_encoding,
                        "{case}"
                    );
                    let dictionaries = accept_encoding && available_dictionary;
                    for name in ["Available-Dictionary", "Sec-Fetch-Mode", "Sec-Fetch-Site"] {
                        assert_eq!(names.contains(&name), dictionaries, "{case} {name}");
                    }
                    assert!(!names.contains(&"Origin"), "{case}");
                    assert_eq!(names.contains(&"If-None-Match"), etag, "{case}");
                    assert_eq!(names.contains(&"If-Match"), etag, "{case}");
                    for always in [
                        "If-Modified-Since",
                        "If-Range",
                        "If-Unmodified-Since",
                        "Range",
                    ] {
                        assert!(names.contains(&always), "{case}");
                    }
                    let expected_len = 4
                        + 2 * usize::from(etag)
                        + usize::from(accept_encoding)
                        + 3 * usize::from(accept_encoding && available_dictionary);
                    assert_eq!(names.len(), expected_len, "{case}");
                }
            }
        }
    }
}
