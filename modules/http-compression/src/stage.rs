//! Dynamic content compression stage

mod delta;
mod negotiation;
#[expect(
    clippy::redundant_pub_crate,
    reason = "the crate root builds the serving stage; rustc's unreachable_pub rejects `pub` here"
)]
mod serve;

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use async_compression::Level;
use async_compression::brotli::EncoderParams;
use async_compression::tokio::bufread::{BrotliEncoder, GzipEncoder, ZlibEncoder, ZstdEncoder};
use async_compression::zstd::CParameter;
use bytes::Bytes;
use ferric_core::config::layer::LayeredConfiguration;
use ferric_core::pipeline::{PipelineError, Stage, StageOutcome};
use ferric_core::registry::StageConstraint as CoreStageConstraint;
use ferric_http::access_log::{CustomAccessLogField, custom_access_log_fields};
use ferric_http::cache_control::CacheControl;
use ferric_http::digest::remove_digests;
use ferric_http::entity_tag::{self, EntityTag, EntityTagCondition};
use ferric_http::field_list;
use ferric_http::span::HttpContextSpanExt;
use ferric_http::util::accept_encoding::accepted_codings;
use ferric_http::{HttpContext, HttpResponse};
use ferric_observability::TraceAttributeValue;
use futures_channel::oneshot;
use futures_util::stream::{self, Stream, StreamExt};
use http::header;
use http_body::{Body as _, Frame};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, StreamBody};
use tokio::io::AsyncRead;
use tokio_util::io::{ReaderStream, StreamReader};

#[expect(
    clippy::redundant_pub_crate,
    reason = "re-exported for the crate root; rustc's unreachable_pub rejects `pub` here"
)]
pub(super) use self::serve::DictionaryServingStage;

use self::negotiation::{
    Delta, DeltaDecision, DeltaSkip, DictionaryRequest, find_by_url, request_path,
};
use crate::dictionary::SharedDictionaries;

const COMPRESSED_STREAM_READER_BUFFER_SIZE: usize = 16384;
const ZSTD_LEVEL: i32 = 4;
const BROTLI_QUALITY: u8 = 4;

/// MIME types that should not be compressed (already compressed formats).
const NON_COMPRESSIBLE_MIME_TYPES: &[&str] = &[
    "application/bdoc",
    "application/brotli",
    "application/epub+zip",
    "application/gzip",
    "application/java-archive",
    "application/java-serialized-object",
    "application/msword",
    "application/ogg",
    "application/pdf",
    "application/pgp-encrypted",
    "application/ubjson",
    "application/vnd.adobe.air-application-installer-package+zip",
    "application/vnd.adobe.flash.movie",
    "application/vnd.android.package-archive",
    "application/vnd.apple.pkpass",
    "application/vnd.google-apps.document",
    "application/vnd.google-apps.presentation",
    "application/vnd.google-apps.spreadsheet",
    "application/vnd.google-earth.kmz",
    "application/vnd.ms-excel",
    "application/vnd.ms-outlook",
    "application/vnd.ms-powerpoint",
    "application/vnd.ms-xpsdocument",
    "application/vnd.oasis.opendocument.graphics",
    "application/vnd.oasis.opendocument.presentation",
    "application/vnd.oasis.opendocument.spreadsheet",
    "application/vnd.oasis.opendocument.text",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "application/x-7z-compressed",
    "application/x-arj",
    "application/x-bzip",
    "application/x-bzip2",
    "application/x-dvi",
    "application/x-java",
    "application/x-java-jnlp-file",
    "application/x-latex",
    "application/x-pkcs12",
    "application/x-stuffit",
    "application/x-virtualbox-vbox-extpack",
    "application/x-xpinstall",
    "application/zip",
    "application/zstd",
    "audio/basic",
    "audio/mp4",
    "audio/mpeg",
    "audio/ogg",
    "audio/wav",
    "audio/webm",
    "audio/x-caf",
    "image/apng",
    "image/avif",
    "image/gif",
    "image/jp2",
    "image/jpeg",
    "image/jpm",
    "image/jpx",
    "image/png",
    "image/tiff",
    "model/iges",
    "model/mesh",
    "model/vnd.usdz+zip",
    "model/vrml",
    "model/x3d+binary",
    "model/x3d+vrml",
    "video/jpm",
    "video/mp4",
    "video/mpeg",
    "video/ogg",
    "video/quicktime",
    "video/webm",
    "video/x-flv",
    "video/x-matroska",
    "video/x-ms-wmv",
];

/// Declares the enum and its `ALL` list from one variant list, so a variant
/// cannot be missing from `ALL`.
macro_rules! content_codings {
    ($(#[$attr:meta])* $($variant:ident),+ $(,)?) => {
        $(#[$attr])*
        enum ContentCoding {
            $($variant,)+
        }

        impl ContentCoding {
            const ALL: &[Self] = &[$(Self::$variant,)+];
        }
    };
}

content_codings! {
    /// A content coding other than identity. The variants are in the server's
    /// preference order.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    Zstd,
    Brotli,
    Gzip,
    Deflate,
}

impl ContentCoding {
    #[inline]
    const fn token(self) -> &'static str {
        match self {
            Self::Gzip => "gzip",
            Self::Brotli => "br",
            Self::Deflate => "deflate",
            Self::Zstd => "zstd",
        }
    }

    #[inline]
    const fn etag_suffix(self) -> &'static str {
        match self {
            Self::Gzip => "-dynamic-gzip",
            Self::Brotli => "-dynamic-br",
            Self::Deflate => "-dynamic-deflate",
            Self::Zstd => "-dynamic-zstd",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Compression {
    Coded(ContentCoding),
    Identity,
}

impl Compression {
    fn in_preference_order() -> impl Iterator<Item = Self> {
        ContentCoding::ALL
            .iter()
            .copied()
            .map(Self::Coded)
            .chain(std::iter::once(Self::Identity))
    }

    /// The token that names this choice in `Accept-Encoding` and in logs.
    #[inline]
    const fn accept_token(self) -> &'static str {
        match self {
            Self::Coded(coding) => coding.token(),
            Self::Identity => "identity",
        }
    }
}

/// A tag from `If-None-Match` that Ferric gave an encoded response, split
/// into the backend tag it was made from and the suffix Ferric added.
struct RevalidatedTag {
    backend_opaque: Vec<u8>,
    suffix: Vec<u8>,
}

/// State captured during `run()` and used in `run_inverse()`.
struct CapturedState {
    /// The coding for a response that is not a dictionary delta.
    compression: Compression,
    user_agent: Option<String>,
    /// The tags `run()` mapped back in `If-None-Match`, so a 304 can carry
    /// the compressed tag again.
    revalidated: Vec<RevalidatedTag>,
    /// Present when a configured dictionary applies to the request.
    dictionaries: Option<DictionaryRequest>,
}

impl CapturedState {
    const fn negotiated_on(&self) -> NegotiatedOn {
        if self.dictionaries.is_some() {
            NegotiatedOn::Dictionary
        } else {
            NegotiatedOn::AcceptEncoding
        }
    }
}

struct CapturedStateKey;
impl typemap_rev::TypeMapKey for CapturedStateKey {
    type Value = CapturedState;
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct DynamicCompressionStage {
    /// Dictionaries from the current configuration (`compression_dictionary`).
    dictionaries: SharedDictionaries,
}

impl DynamicCompressionStage {
    pub(super) const fn new(dictionaries: SharedDictionaries) -> Self {
        Self { dictionaries }
    }
}

fn compression_enabled(configuration: &LayeredConfiguration) -> bool {
    configuration.get_flag("dynamic_compressed", true)
}

/// Restores the compressed entity tag on a 304, so the client keeps the
/// representation it cached, and adds the `Vary` that the 200 would have
/// (RFC 9110 section 15.4.5).
///
/// A 304 rarely has a `Content-Type`. Only a restored tag then shows that the 200
/// was negotiated. Without either, `Vary` stays as the backend sent it: a name that
/// the 200 does not have makes a cache drop its stored response.
fn not_modified_response<B>(
    mut response: http::Response<B>,
    state: CapturedState,
) -> http::Response<B> {
    let negotiated_on = state.negotiated_on();
    // The suffix a 200 would have had. A 304 without
    // `Access-Control-Allow-Origin` fails the RFC 9842 section
    // 9.3.3 check of a cross-origin cors request, as a 200 would.
    let delta_suffix = state.dictionaries.and_then(|dictionaries| {
        match dictionaries.delta(response.headers().get(header::ACCESS_CONTROL_ALLOW_ORIGIN)) {
            DeltaDecision::Delta(delta) => Some(delta_etag_suffix(&delta)),
            DeltaDecision::NoOffer | DeltaDecision::Skip(_) => None,
        }
    });
    let preferred = delta_suffix.as_deref().or_else(|| match state.compression {
        Compression::Coded(coding) => Some(coding.etag_suffix()),
        Compression::Identity => None,
    });
    let is_encoded = preferred.is_some();
    let is_restored =
        restore_revalidated_tag(response.headers_mut(), &state.revalidated, preferred);
    if is_restored || !headers_leave_unencoded(response.headers(), state.user_agent.as_deref()) {
        if is_restored || response.headers().contains_key(header::CONTENT_TYPE) {
            add_negotiation_vary(response.headers_mut(), negotiated_on);
        }
        if is_encoded {
            remove_digests(response.headers_mut());
        }
    }
    response
}

/// Whether a response with this status must go out without a content coding.
fn status_leaves_unencoded(status: http::StatusCode) -> bool {
    matches!(
        status,
        // These have no content (RFC 9110 sections 15.3.5 and 15.3.6), and an
        // encoder makes some even from an empty body.
        http::StatusCode::NO_CONTENT
            | http::StatusCode::RESET_CONTENT
            // The body is a byte range of the unencoded representation, and
            // `Content-Range` counts those bytes. Encoding it would leave
            // offsets that match no representation the client can combine.
            | http::StatusCode::PARTIAL_CONTENT
    )
}

/// Whether these headers, or a known bug of the client, rule out a content
/// coding whatever `Accept-Encoding` says.
fn headers_leave_unencoded(headers: &http::HeaderMap, user_agent: Option<&str>) -> bool {
    // RFC 9111 section 5.2.2.6: an intermediary must not transform the
    // content of a response marked `no-transform`, and adding a content
    // coding is such a transformation (RFC 9110 section 7.7). That covers
    // both the dictionary delta and the plain codings.
    if has_no_transform(headers) {
        return true;
    }

    let media_type = media_type(headers);
    let is_compressible = !NON_COMPRESSIBLE_MIME_TYPES
        .iter()
        .any(|name| is_media_type(media_type, name));

    !is_compressible || has_broken_compression(user_agent.unwrap_or(""), media_type)
}

/// The type and subtype in `Content-Type`, without the parameters, which may hold
/// `obs-text`.
fn media_type(headers: &http::HeaderMap) -> Option<&[u8]> {
    headers
        .get(header::CONTENT_TYPE)?
        .as_bytes()
        .split(|byte| *byte == b';')
        .next()
        .map(<[u8]>::trim_ascii)
}

/// Whether `media_type` is `name`. Both parts are case-insensitive (RFC 9110
/// section 8.3.1).
fn is_media_type(media_type: Option<&[u8]>, name: &str) -> bool {
    media_type.is_some_and(|value| value.eq_ignore_ascii_case(name.as_bytes()))
}

#[async_trait::async_trait(?Send)]
impl Stage<HttpContext> for DynamicCompressionStage {
    fn name(&self) -> &'static str {
        "dynamic_compression"
    }

    fn constraints(&self) -> Vec<CoreStageConstraint> {
        vec![
            CoreStageConstraint::Before("reverse_proxy".to_string()),
            CoreStageConstraint::After("headers".to_string()),
            CoreStageConstraint::After("acme_http01".to_string()),
            CoreStageConstraint::After("rewrite".to_string()),
        ]
    }

    fn is_applicable(
        &self,
        config: Option<&ferric_core::config::ServerConfigurationBlock>,
    ) -> bool {
        config.is_some_and(|c| c.has_directive("dynamic_compressed"))
    }

    #[inline]
    async fn run(&self, ctx: &mut HttpContext) -> Result<StageOutcome, PipelineError> {
        let user_agent = ctx
            .req
            .as_ref()
            .and_then(|r| r.headers().get(header::USER_AGENT))
            .and_then(|v| v.to_str().ok())
            .map(String::from);

        if !compression_enabled(&ctx.configuration) {
            return Ok(StageOutcome::Continue);
        }

        let compression = ctx.req.as_ref().map_or(Compression::Identity, |request| {
            determine_compression(request.headers())
        });

        let configured = self.dictionaries.load().for_request(&ctx.configuration);
        let dictionaries = if configured.is_empty() {
            None
        } else {
            ctx.req.as_ref().and_then(|request| {
                let path = request_path(ctx, request);
                // The dictionary itself, served by `DictionaryServingStage`,
                // gets only ordinary compression.
                if find_by_url(&configured, path).is_some() {
                    None
                } else {
                    DictionaryRequest::new(&configured, path, request.headers(), ctx.encrypted)
                }
            })
        };

        let suffixes = expected_etag_suffixes(compression, dictionaries.as_ref());
        let revalidated = ctx.req.as_mut().map_or_else(Vec::new, |request| {
            map_if_none_match(request.headers_mut(), &suffixes)
        });

        ctx.extensions.insert::<CapturedStateKey>(CapturedState {
            compression,
            user_agent,
            revalidated,
            dictionaries,
        });

        Ok(StageOutcome::Continue)
    }

    #[inline]
    async fn run_inverse(&self, ctx: &mut HttpContext) -> Result<(), PipelineError> {
        let Some(state) = ctx.extensions.remove::<CapturedStateKey>() else {
            return Ok(());
        };

        let response = match ctx.res.take() {
            Some(HttpResponse::Custom(response)) => response,
            other @ (None | Some(HttpResponse::BuiltinError(..) | HttpResponse::Abort)) => {
                ctx.res = other;
                return Ok(());
            }
        };

        if response.headers().contains_key(header::CONTENT_ENCODING)
            || response.status() == http::StatusCode::SWITCHING_PROTOCOLS
        {
            ctx.res = Some(HttpResponse::Custom(response));
            return Ok(());
        }

        if response.status() == http::StatusCode::NOT_MODIFIED {
            ctx.res = Some(HttpResponse::Custom(not_modified_response(response, state)));
            return Ok(());
        }

        if headers_leave_unencoded(response.headers(), state.user_agent.as_deref()) {
            ctx.res = Some(HttpResponse::Custom(response));
            return Ok(());
        }

        let (mut parts, body) = response.into_parts();

        if status_leaves_unencoded(parts.status) {
            // RFC 9110 section 15.3.7: a 206 has the `Vary` of the 200.
            if parts.status == http::StatusCode::PARTIAL_CONTENT {
                add_negotiation_vary(&mut parts.headers, state.negotiated_on());
            }
            ctx.res = Some(HttpResponse::Custom(http::Response::from_parts(
                parts, body,
            )));
            return Ok(());
        }

        let negotiated_on = if let Some(dictionaries) = state.dictionaries {
            // RFC 9842 section 2.1: tell the browser where to fetch the
            // dictionaries for this URL.
            for link in dictionaries.links() {
                parts.headers.append(header::LINK, link.clone());
            }
            if let Some(hash) = dictionaries.unchecked_offer_hash() {
                log_field(ctx, "ferric.compression.dictionary_hash", hash);
            }
            match dictionaries.delta(parts.headers.get(header::ACCESS_CONTROL_ALLOW_ORIGIN)) {
                DeltaDecision::Delta(delta) => {
                    // Unknown length: size the window for content as long
                    // as the dictionary, as for a page built from the same
                    // template.
                    let expected_content_len = content_length(&parts.headers)
                        .unwrap_or_else(|| delta.dictionary.dictionary().content_len());
                    let token = delta.coding.token();
                    let etag_suffix = delta_etag_suffix(&delta);
                    prepare_encoded_parts(
                        &mut parts,
                        &etag_suffix,
                        token,
                        NegotiatedOn::Dictionary,
                    );
                    let body = delta::compress_with_dictionary(
                        body,
                        Arc::clone(delta.dictionary.dictionary()),
                        delta.coding,
                        expected_content_len,
                    );
                    ctx.res = Some(HttpResponse::Custom(http::Response::from_parts(
                        parts, body,
                    )));
                    log_algorithm(ctx, token);
                    return Ok(());
                }
                DeltaDecision::Skip(skip) => log_dictionary_skip(ctx, skip),
                DeltaDecision::NoOffer => {}
            }
            NegotiatedOn::Dictionary
        } else {
            NegotiatedOn::AcceptEncoding
        };

        let body = match state.compression {
            Compression::Identity => {
                // The request headers chose the identity body as much as
                // any other, so a cache must key on them here too.
                add_negotiation_vary(&mut parts.headers, negotiated_on);
                body
            }
            Compression::Coded(coding) => {
                prepare_encoded_parts(
                    &mut parts,
                    coding.etag_suffix(),
                    coding.token(),
                    negotiated_on,
                );
                compress_body(body, coding)
            }
        };
        ctx.res = Some(HttpResponse::Custom(http::Response::from_parts(
            parts, body,
        )));
        log_algorithm(ctx, state.compression.accept_token());

        Ok(())
    }
}

/// The suffixes that the entity tag of a 200 response to this request can
/// get. There are two when the response decides whether it can be a delta
/// (RFC 9842 section 9.3.3), and none when it stays unencoded.
fn expected_etag_suffixes(
    compression: Compression,
    dictionaries: Option<&DictionaryRequest>,
) -> Vec<String> {
    let plain = match compression {
        Compression::Coded(coding) => Some(coding.etag_suffix().to_owned()),
        Compression::Identity => None,
    };
    let offered = dictionaries.and_then(DictionaryRequest::offered_delta);
    let is_certain = dictionaries
        .is_some_and(|dictionaries| matches!(dictionaries.delta(None), DeltaDecision::Delta(_)));
    offered
        .as_ref()
        .map(delta_etag_suffix)
        .into_iter()
        .chain(plain.filter(|_| !is_certain))
        .collect()
}

/// Maps each tag in `If-None-Match` that Ferric gave a compressed response
/// with one of `suffixes`, such as `W/"v1-dynamic-gzip"`, back to the
/// backend's tag, `W/"v1"`, and returns what it mapped.
///
/// A tag with another suffix names content in a coding that this request
/// would not get, and which the client may not be able to decode any more.
/// It stays as sent, so the backend does not answer 304 for it.
///
/// The backend only knows its own tag, so without this it never answers a
/// revalidation of a compressed response with 304. `If-None-Match` uses
/// weak comparison (RFC 9110 section 13.1.2), so `W/"v1"` matches the
/// backend's `"v1"`. Ferric's tags are always weak, so a strong tag is not
/// one of them and is left alone, as is a value that is not a tag list.
fn map_if_none_match(headers: &mut http::HeaderMap, suffixes: &[String]) -> Vec<RevalidatedTag> {
    let mut revalidated = Vec::new();
    let mapped = {
        let Ok(Some(EntityTagCondition::Tags(tags))) =
            EntityTagCondition::parse_lines(headers.get_all(header::IF_NONE_MATCH))
        else {
            return revalidated;
        };
        let mut elements = Vec::with_capacity(tags.len());
        for tag in &tags {
            let found = backend_tag(tag, suffixes);
            elements.push(found.as_ref().map_or_else(
                || {
                    let weak: &[u8] = if tag.is_weak() { b"W/" } else { b"" };
                    [weak, b"\"", tag.opaque(), b"\""].concat()
                },
                |found| [b"W/\"", found.backend_opaque.as_slice(), b"\""].concat(),
            ));
            revalidated.extend(found);
        }
        elements.join(&b", "[..])
    };
    if revalidated.is_empty() {
        return revalidated;
    }
    // Every byte is `etagc` or one of `W/", `, all valid in a header value,
    // so this succeeds. If it did not, the field would stay as sent.
    http::HeaderValue::from_bytes(&mapped).map_or_else(
        |_invalid| Vec::new(),
        |value| {
            headers.insert(header::IF_NONE_MATCH, value);
            revalidated
        },
    )
}

/// The backend tag and suffix of `tag`, when `tag` is a weak tag Ferric
/// made by adding one of `suffixes`.
fn backend_tag(tag: &EntityTag<'_>, suffixes: &[String]) -> Option<RevalidatedTag> {
    if !tag.is_weak() {
        return None;
    }
    suffixes.iter().find_map(|suffix| {
        let backend_opaque = tag.opaque().strip_suffix(suffix.as_bytes())?;
        Some(RevalidatedTag {
            backend_opaque: backend_opaque.to_vec(),
            suffix: suffix.as_bytes().to_vec(),
        })
    })
}

/// The tag suffix of a delta. Deltas against different dictionaries are
/// different bodies, so the hash is part of the validator.
fn delta_etag_suffix(delta: &Delta) -> String {
    format!(
        "-dynamic-{}-{}",
        delta.coding.token(),
        delta.dictionary.dictionary().hash()
    )
}

/// Gives a backend 304 for a mapped tag the encoded tag that a 200 would
/// have had (RFC 9110 section 15.4.5), and returns whether it did. When the client sent the tag of
/// a delta and the one of a plain coding, the one with the `preferred`
/// suffix, the one Ferric would choose now, wins.
fn restore_revalidated_tag(
    headers: &mut http::HeaderMap,
    revalidated: &[RevalidatedTag],
    preferred: Option<&str>,
) -> bool {
    let restored = {
        let Some(current) = headers
            .get(header::ETAG)
            .and_then(|value| EntityTag::parse(value.as_bytes()))
        else {
            return false;
        };
        let mut matching = revalidated
            .iter()
            .filter(|tag| tag.backend_opaque == current.opaque());
        let Some(first) = matching.next() else {
            return false;
        };
        let chosen = std::iter::once(first)
            .chain(matching)
            .find(|tag| preferred.is_some_and(|suffix| tag.suffix == suffix.as_bytes()))
            .unwrap_or(first);
        let opaque = [current.opaque(), chosen.suffix.as_slice()].concat();
        http::HeaderValue::from_bytes(&[b"W/\"", opaque.as_slice(), b"\""].concat()).ok()
    };
    let Some(restored) = restored else {
        return false;
    };
    headers.insert(header::ETAG, restored);
    true
}

/// Whether any `Cache-Control` field line of `headers` holds the
/// `no-transform` directive (RFC 9111 section 5.2.2.6), read with the RFC
/// 9111 section 5.2 grammar so a `no-transform` inside a quoted string does
/// not count and `obs-text` elsewhere on the line does not hide one.
///
/// The directive takes no argument. One sent with an argument anyway is
/// still honored: skipping compression is always allowed, while
/// compressing a response that forbids it is not. For the same reason a
/// field with a malformed element counts as forbidding it: the element
/// that could not be read may have been `no-transform`.
fn has_no_transform(headers: &http::HeaderMap) -> bool {
    let field = CacheControl::parse_lines(headers.get_all(header::CACHE_CONTROL));
    field.has_malformed_element()
        || field
            .directives()
            .iter()
            .any(|directive| directive.is("no-transform"))
}

/// Request headers a response on a dictionary's path depends on, besides
/// `Accept-Encoding` (RFC 9842 sections 6.2 and 9.3.3). The section 9.3.3
/// check compares `Origin` with the response's
/// `Access-Control-Allow-Origin`.
const DICTIONARY_VARY: [&str; 4] = [
    "Available-Dictionary",
    "Sec-Fetch-Mode",
    "Sec-Fetch-Site",
    "Origin",
];

/// The request headers that chose a response's coding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NegotiatedOn {
    /// `Accept-Encoding` alone.
    AcceptEncoding,
    /// `Accept-Encoding` and, because a configured dictionary applies to
    /// the request, [`DICTIONARY_VARY`].
    Dictionary,
}

/// Sets the headers of a response whose body is about to be encoded with
/// `encoding`.
fn prepare_encoded_parts(
    parts: &mut http::response::Parts,
    etag_suffix: &str,
    encoding: &'static str,
    negotiated_on: NegotiatedOn,
) {
    // Prevent zerocopy from interfering with the module
    parts.extensions.clear();

    add_negotiation_vary(&mut parts.headers, negotiated_on);

    parts.headers.remove(header::CONTENT_LENGTH);
    // They are of the bytes before the coding (RFC 9530 sections 2 and 3).
    remove_digests(&mut parts.headers);

    // Each coding needs its own validator. A value that cannot take the
    // suffix would give the encoded body the validator of another body, so
    // it is dropped.
    if let Some(etag) = parts.headers.get(header::ETAG) {
        // Bytes, not `to_str`: an entity tag may hold `obs-text`.
        let suffixed = suffixed_etag(etag.as_bytes(), etag_suffix)
            .and_then(|suffixed_bytes| http::HeaderValue::from_bytes(&suffixed_bytes).ok());
        match suffixed {
            Some(suffixed) => {
                parts.headers.insert(header::ETAG, suffixed);
            }
            None => {
                parts.headers.remove(header::ETAG);
            }
        }
    }

    parts.headers.insert(
        header::CONTENT_ENCODING,
        http::HeaderValue::from_static(encoding),
    );
}

/// `etag` as a weak tag with `suffix` added inside its quotes, or `None` when
/// `etag` is not an entity-tag (RFC 9110 section 8.8.3).
///
/// A strong tag promises identical bytes (RFC 9110 section 8.8.1). Compression
/// on the fly cannot keep that promise across encoder versions, levels and
/// dictionary windows, so the result is always weak.
fn suffixed_etag(etag: &[u8], suffix: &str) -> Option<Vec<u8>> {
    let tag = EntityTag::parse(etag)?;
    if !suffix.bytes().all(entity_tag::is_etagc) {
        return None;
    }
    Some([b"W/\"", tag.opaque(), suffix.as_bytes(), b"\""].concat())
}

fn add_negotiation_vary(headers: &mut http::HeaderMap, negotiated_on: NegotiatedOn) {
    update_vary_header(headers, "Accept-Encoding");
    match negotiated_on {
        NegotiatedOn::AcceptEncoding => {}
        NegotiatedOn::Dictionary => {
            for name in DICTIONARY_VARY {
                update_vary_header(headers, name);
            }
        }
    }
}

/// The response's `Content-Length`, when it has one valid value.
fn content_length(headers: &http::HeaderMap) -> Option<u64> {
    headers
        .get(header::CONTENT_LENGTH)?
        .to_str()
        .ok()?
        .parse()
        .ok()
}

fn log_algorithm(ctx: &mut HttpContext, algorithm: &str) {
    ctx.get_span_attributes().insert(
        "ferric.compression.algorithm",
        TraceAttributeValue::String(algorithm.to_string()),
    );
    ctx.get_span_attributes().insert(
        "ferric.compression.precompressed",
        TraceAttributeValue::Bool(false),
    );
    custom_access_log_fields(ctx).insert(
        "ferric.compression.algorithm".into(),
        CustomAccessLogField::String(algorithm.to_string()),
    );
}

fn log_field(ctx: &mut HttpContext, name: &'static str, value: String) {
    ctx.get_span_attributes()
        .insert(name, TraceAttributeValue::String(value.clone()));
    custom_access_log_fields(ctx).insert(name.into(), CustomAccessLogField::String(value));
}

fn log_dictionary_skip(ctx: &mut HttpContext, skip: DeltaSkip) {
    log_field(
        ctx,
        "ferric.compression.dictionary_skip",
        skip.as_str().to_owned(),
    );
}

fn has_broken_compression(user_agent: &str, media_type: Option<&[u8]>) -> bool {
    let is_html = is_media_type(media_type, "text/html");
    // Netscape 4.x (non-IE) has broken compression for certain content types
    if let Some(stripped) = user_agent.strip_prefix("Mozilla/4.") {
        // Internet Explorer masquerading as Netscape 4.x is fine
        if user_agent.contains(" MSIE ") {
            return false;
        }
        if ["06", "07", "08"]
            .iter()
            .any(|version| stripped.starts_with(version))
        {
            return true;
        }
        // HTML compression is broken for all Netscape 4.x
        if is_html {
            return true;
        }
    }

    // w3m browser has broken HTML compression
    user_agent.starts_with("w3m/") && is_html
}

/// The coding with the highest weight in `Accept-Encoding`.
fn determine_compression(headers: &http::HeaderMap) -> Compression {
    accepted_codings(headers, Compression::in_preference_order(), |compression| {
        compression.accept_token()
    })
    .into_iter()
    .next()
    .unwrap_or(Compression::Identity)
}

/// Adds `name` to `Vary` unless the field already names it or is `*`.
/// `Vary` is a token list (RFC 9110 section 12.5.5) read from every line as
/// bytes, so a second line or a non-UTF-8 element doesn't hide an existing
/// name or stop Ferric from adding one.
///
/// The name is joined to the last line with a comma, as Ferric has always
/// joined `Accept-Encoding` to the existing field, so a one-line `Vary` stays
/// one line. A line of its own would mean the same (RFC 9110 section 5.3).
fn update_vary_header(headers: &mut http::HeaderMap, name: &'static str) {
    let already_varies = field_list::token_list_of_lines(headers.get_all(header::VARY))
        .iter()
        .any(|element| *element == b"*" || element.eq_ignore_ascii_case(name.as_bytes()));
    if already_varies {
        return;
    }
    match headers.entry(header::VARY) {
        http::header::Entry::Vacant(entry) => {
            entry.insert(http::HeaderValue::from_static(name));
        }
        http::header::Entry::Occupied(mut entry) => {
            if let Some(last) = entry.iter_mut().last() {
                // Joining two valid values with ", " gives a valid value, so
                // this holds; a line of its own below means the same.
                if let Ok(joined) = http::HeaderValue::from_bytes(
                    &[last.as_bytes(), b", ", name.as_bytes()].concat(),
                ) {
                    *last = joined;
                    return;
                }
            }
            entry.append(http::HeaderValue::from_static(name));
        }
    }
}

fn compress_body(
    body: UnsyncBoxBody<Bytes, std::io::Error>,
    coding: ContentCoding,
) -> UnsyncBoxBody<Bytes, std::io::Error> {
    match coding {
        ContentCoding::Brotli => encoded_body(body, |reader| {
            BrotliEncoder::with_params(
                reader,
                EncoderParams::default()
                    .quality(Level::Precise(i32::from(BROTLI_QUALITY)))
                    .window_size(17)
                    .block_size(18),
            )
        }),
        ContentCoding::Zstd => encoded_body(body, |reader| {
            ZstdEncoder::with_quality_and_params(
                reader,
                Level::Precise(ZSTD_LEVEL),
                &[CParameter::window_log(17), CParameter::hash_log(10)],
            )
        }),
        // RFC 9110 section 8.4.1.2: the `deflate` coding is the zlib format.
        ContentCoding::Deflate => encoded_body(body, |reader| {
            ZlibEncoder::with_quality(reader, Level::Precise(4))
        }),
        ContentCoding::Gzip => encoded_body(body, |reader| {
            GzipEncoder::with_quality(reader, Level::Precise(4))
        }),
    }
}

type BodyReader = StreamReader<DataChunks, Bytes>;

/// The data of a body, for an encoder. The trailers go around it.
struct DataChunks {
    body: UnsyncBoxBody<Bytes, std::io::Error>,
    /// Taken when the trailers arrive.
    trailers: Option<oneshot::Sender<http::HeaderMap>>,
}

impl Stream for DataChunks {
    type Item = std::io::Result<Bytes>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        loop {
            let frame = match ready!(Pin::new(&mut self.body).poll_frame(cx)) {
                Some(Ok(frame)) => frame,
                Some(Err(error)) => return Poll::Ready(Some(Err(error))),
                None => return Poll::Ready(None),
            };
            match frame.into_data() {
                Ok(data) => return Poll::Ready(Some(Ok(data))),
                Err(frame) => {
                    if let (Some(trailers), Some(sender)) =
                        (encoded_trailers(frame), self.trailers.take())
                    {
                        // The receiver goes with the response.
                        let _response_dropped = sender.send(trailers);
                    }
                }
            }
        }
    }
}

/// The trailers in `frame`, as they apply to the encoded content.
fn encoded_trailers(frame: Frame<Bytes>) -> Option<http::HeaderMap> {
    let mut trailers = frame.into_trailers().ok()?;
    // They are of the bytes before the coding (RFC 9530 sections 2 and 3).
    remove_digests(&mut trailers);
    (!trailers.is_empty()).then_some(trailers)
}

fn encoded_body<E>(
    body: UnsyncBoxBody<Bytes, std::io::Error>,
    make_encoder: impl FnOnce(BodyReader) -> E,
) -> UnsyncBoxBody<Bytes, std::io::Error>
where
    E: AsyncRead + Send + 'static,
{
    let (sender, mut receiver) = oneshot::channel();
    let encoder = make_encoder(StreamReader::new(DataChunks {
        body,
        trailers: Some(sender),
    }));
    let chunks = ReaderStream::with_capacity(encoder, COMPRESSED_STREAM_READER_BUFFER_SIZE);
    // The encoder ends after it has read the body to its end, so the trailers are
    // there by then.
    let trailers = stream::iter(std::iter::from_fn(move || {
        receiver
            .try_recv()
            .ok()
            .flatten()
            .map(Frame::trailers)
            .map(Ok)
    }));
    StreamBody::new(chunks.map(|chunk| chunk.map(Frame::data)).chain(trailers)).boxed_unsync()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_suffix_goes_inside_the_quotes_and_the_tag_is_weak() {
        // RFC 9110 section 8.8.1: a strong tag promises identical bytes, which
        // compression on the fly cannot, so a strong tag becomes weak.
        assert_eq!(
            suffixed_etag(b"\"v1\"", "-dynamic-gzip").as_deref(),
            Some(&b"W/\"v1-dynamic-gzip\""[..])
        );
        assert_eq!(
            suffixed_etag(b"W/\"v1\"", "-dynamic-zstd").as_deref(),
            Some(&b"W/\"v1-dynamic-zstd\""[..])
        );
        assert_eq!(
            suffixed_etag(b"\"\"", "-dynamic-br").as_deref(),
            Some(&b"W/\"-dynamic-br\""[..])
        );
        // `obs-text`: bytes from 0x80, here the UTF-8 of "é".
        assert_eq!(
            suffixed_etag("\"v\u{e9}1\"".as_bytes(), "-dynamic-gzip").as_deref(),
            Some("W/\"v\u{e9}1-dynamic-gzip\"".as_bytes())
        );
        // The ends of the `etagc` ranges.
        assert_eq!(
            suffixed_etag(b"\"!#~\"", "-dynamic-gzip").as_deref(),
            Some(&b"W/\"!#~-dynamic-gzip\""[..])
        );
    }

    #[test]
    fn a_value_that_is_not_an_entity_tag_gets_no_suffix() {
        for etag in [
            "v1",
            "\"",
            "W/v1",
            "W/\"v1",
            "v1\"",
            "\"v\"1\"",
            "w/\"v1\"",
            "",
            // RFC 9110 `etagc` excludes spaces and control characters.
            "\"release 1\"",
            "W/\"release 1\"",
            "\"v\t1\"",
            "\"v\u{7f}1\"",
        ] {
            assert_eq!(
                suffixed_etag(etag.as_bytes(), "-dynamic-gzip"),
                None,
                "{etag}"
            );
        }
    }

    #[test]
    fn the_highest_weight_wins_and_the_server_order_breaks_ties() {
        let zstd = Compression::Coded(ContentCoding::Zstd);
        let brotli = Compression::Coded(ContentCoding::Brotli);
        let gzip = Compression::Coded(ContentCoding::Gzip);
        let deflate = Compression::Coded(ContentCoding::Deflate);
        for (accept_encoding, expected) in [
            (None, Compression::Identity),
            (Some("*"), zstd),
            (Some("identity, deflate, gzip, br, zstd"), zstd),
            (Some("identity, deflate, gzip, br"), brotli),
            (Some("identity, deflate, gzip"), gzip),
            (Some("identity, deflate"), deflate),
            (Some("zstd;q=0.5, gzip;q=0.8"), gzip),
            (Some("identity;q=1.0, gzip;q=0.5"), Compression::Identity),
            (Some("compress;q=1.0, gzip;q=0.5"), gzip),
            (Some("compress"), Compression::Identity),
            (Some("gzip;q=0"), Compression::Identity),
            (Some("zstd;q=0, br;q=0.0, gzip;q=0.1"), gzip),
            (Some("*;q=0"), Compression::Identity),
            (Some("identity;q=0, *"), zstd),
        ] {
            let mut headers = http::HeaderMap::new();
            if let Some(accept_encoding) = accept_encoding {
                headers.insert(
                    header::ACCEPT_ENCODING,
                    http::HeaderValue::from_static(accept_encoding),
                );
            }
            assert_eq!(
                determine_compression(&headers),
                expected,
                "{accept_encoding:?}"
            );
        }
    }

    #[test]
    fn no_transform_is_found_in_any_cache_control_line() {
        let mut headers = http::HeaderMap::new();
        assert!(!has_no_transform(&headers));
        headers.append(header::CACHE_CONTROL, "max-age=60".parse().unwrap());
        assert!(!has_no_transform(&headers));
        headers.append(
            header::CACHE_CONTROL,
            "no-transformed, private=\"x\"".parse().unwrap(),
        );
        assert!(!has_no_transform(&headers));
        headers.append(
            header::CACHE_CONTROL,
            "public,  NO-TRANSFORM ".parse().unwrap(),
        );
        assert!(has_no_transform(&headers));
    }

    #[test]
    fn no_transform_is_found_next_to_obs_text() {
        let mut headers = http::HeaderMap::new();
        headers.append(
            header::CACHE_CONTROL,
            http::HeaderValue::from_bytes(b"private=\"caf\xe9\", no-transform").unwrap(),
        );
        assert!(has_no_transform(&headers));
    }

    #[test]
    fn no_transform_inside_a_quoted_string_is_not_a_directive() {
        for value in [
            r#"private="no-transform""#,
            r#"private="x, no-transform""#,
            r#"no-cache="a, \"b, no-transform""#,
        ] {
            let mut headers = http::HeaderMap::new();
            headers.append(header::CACHE_CONTROL, value.parse().unwrap());
            assert!(!has_no_transform(&headers), "{value}");
        }
        let mut headers = http::HeaderMap::new();
        headers.append(
            header::CACHE_CONTROL,
            r#"private="x, y", no-transform"#.parse().unwrap(),
        );
        assert!(has_no_transform(&headers));
    }

    #[test]
    fn no_transform_with_an_argument_is_still_honored() {
        let mut headers = http::HeaderMap::new();
        headers.append(header::CACHE_CONTROL, "no-transform=1".parse().unwrap());
        assert!(has_no_transform(&headers));
    }

    #[test]
    fn a_name_on_any_vary_line_is_not_added_again() {
        let mut headers = http::HeaderMap::new();
        headers.append(header::VARY, "Origin".parse().unwrap());
        headers.append(header::VARY, " ACCEPT-ENCODING ".parse().unwrap());
        update_vary_header(&mut headers, "Accept-Encoding");
        let lines: Vec<_> = headers.get_all(header::VARY).iter().collect();
        assert_eq!(lines, ["Origin", " ACCEPT-ENCODING "]);

        update_vary_header(&mut headers, "Available-Dictionary");
        let lines: Vec<_> = headers.get_all(header::VARY).iter().collect();
        assert_eq!(lines, ["Origin", " ACCEPT-ENCODING , Available-Dictionary"]);

        let mut headers = http::HeaderMap::new();
        update_vary_header(&mut headers, "Accept-Encoding");
        assert_eq!(headers[header::VARY], "Accept-Encoding");
    }

    #[test]
    fn test_has_broken_compression_netscape4_html() {
        assert!(has_broken_compression("Mozilla/4.08", Some(b"text/html")));
    }

    #[test]
    fn netscape_4_06_to_4_08_break_compression_of_every_content_type() {
        for user_agent in [
            "Mozilla/4.06",
            "Mozilla/4.07 [en]",
            "Mozilla/4.08 [en] (X11; I; Linux)",
        ] {
            for content_type in [Some(&b"text/css"[..]), None] {
                assert!(
                    has_broken_compression(user_agent, content_type),
                    "{user_agent} {content_type:?}"
                );
            }
        }
        for user_agent in [
            "Mozilla/4.",
            "Mozilla/4.0",
            "Mozilla/4.05",
            "Mozilla/4.09",
            "Mozilla/4.6",
        ] {
            assert!(
                !has_broken_compression(user_agent, Some(b"text/css")),
                "{user_agent}"
            );
        }
    }

    #[test]
    fn test_has_broken_compression_ie_masquerading() {
        assert!(!has_broken_compression(
            "Mozilla/4.0 (compatible; MSIE 6.0)",
            Some(b"text/html")
        ));
    }

    #[test]
    fn test_has_broken_compression_w3m_html() {
        assert!(has_broken_compression("w3m/0.5.3", Some(b"text/html")));
    }

    #[test]
    fn test_has_broken_compression_modern_browser() {
        assert!(!has_broken_compression(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
            Some(b"text/html")
        ));
    }
}

#[cfg(test)]
mod dictionary_tests;

#[cfg(test)]
mod response_tests;
