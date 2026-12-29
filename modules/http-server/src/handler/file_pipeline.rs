use std::borrow::Cow;
use std::hash::{Hash, Hasher};
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use ferric_core::config::ServerConfigurationValue;
use ferric_core::pipeline::{Pipeline, PipelineError};
use ferric_http::access_log::{CustomAccessLogField, custom_access_log_fields};
use ferric_http::file_descriptor::{InvalidSymlinkMode, ReusedFile, SymlinkMode};
use ferric_http::{HttpContext, HttpFileContext, HttpResponse};
use ferric_observability::{
    Event, Measurement, MetricAttributeValue, MetricEvent, Parent, TraceAttributeValue, TraceEvent,
    UnsignedOrFloat,
};
use http_body_util::BodyExt;

use super::observability::PerStageSpanHooks;
use crate::util::canonicalize_url::canonicalize_path;

struct ResolvedHttpFile {
    metadata: zincio::fs::Metadata,
    file_path: PathBuf,
    path_info: Option<String>,
    etag: String,
    file: ReusedFile,
    is_index_file: bool,
}

impl std::fmt::Debug for ResolvedHttpFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedHttpFile")
            .field("metadata", &self.metadata)
            .field("file_path", &self.file_path)
            .field("path_info", &self.path_info)
            .field("etag", &self.etag)
            .finish_non_exhaustive()
    }
}

impl ResolvedHttpFile {
    #[inline]
    fn compute_etag(&self) -> String {
        let mtime_secs = self
            .metadata
            .modified()
            .ok()
            .and_then(|m| m.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_secs());
        let mut hasher = xxhash_rust::xxh3::Xxh3::new();
        self.file_path.hash(&mut hasher);
        self.metadata.len().hash(&mut hasher);
        mtime_secs.hash(&mut hasher);
        let hash = hasher.finish();
        hex::encode(hash.to_be_bytes())
    }
}

/// Why a request path does not resolve to a file that may be served.
#[derive(Debug)]
pub(super) enum ResolutionError {
    Forbidden {
        request_path: String,
        last_candidate_path: Option<String>,
    },
    BadRequest {
        request_path: String,
    },
    Io(io::Error),
}

impl ResolutionError {
    /// The `ferric.file_resolve.outcome` value for the span and the access log.
    const fn outcome(&self) -> &'static str {
        match self {
            Self::Forbidden { .. } => "forbidden",
            Self::BadRequest { .. } => "bad_request",
            Self::Io(_) => "error",
        }
    }

    fn last_candidate_path(&self) -> Option<&str> {
        match self {
            Self::Forbidden {
                last_candidate_path,
                ..
            } => last_candidate_path.as_deref(),
            Self::BadRequest { .. } | Self::Io(_) => None,
        }
    }
}

impl std::fmt::Display for ResolutionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Forbidden {
                request_path,
                last_candidate_path,
            } => {
                write!(f, "forbidden: {request_path}")?;
                if let Some(candidate) = last_candidate_path {
                    write!(f, " (last candidate: {candidate})")?;
                }
                Ok(())
            }
            Self::BadRequest { request_path } => {
                write!(f, "bad request: {request_path}")
            }
            Self::Io(e) => write!(f, "file resolution I/O error: {e}"),
        }
    }
}

impl std::error::Error for ResolutionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Forbidden { .. } | Self::BadRequest { .. } => None,
            Self::Io(e) => e.source(),
        }
    }
}

/// A configured value the file pipeline cannot use.
#[derive(Debug)]
pub(super) enum FileConfigError {
    RootNotString,
    InvalidSymlinkMode(InvalidSymlinkMode),
}

impl std::fmt::Display for FileConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RootNotString => f.write_str("HTTP root must be a string"),
            Self::InvalidSymlinkMode(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for FileConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::RootNotString => None,
            Self::InvalidSymlinkMode(error) => error.source(),
        }
    }
}

#[derive(Debug)]
pub(super) enum FilePipelineExecutionError {
    Config(FileConfigError),
    Resolution(ResolutionError),
    Timeout,
    Pipeline(PipelineError),
}

impl std::fmt::Display for FilePipelineExecutionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Config(e) => write!(f, "file resolution configuration error: {e}"),
            Self::Resolution(e) => e.fmt(f),
            Self::Timeout => write!(f, "file resolution timeout"),
            Self::Pipeline(e) => write!(f, "file pipeline error: {e}"),
        }
    }
}

impl std::error::Error for FilePipelineExecutionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Config(e) => e.source(),
            Self::Resolution(e) => e.source(),
            Self::Timeout => None,
            Self::Pipeline(e) => e.source(),
        }
    }
}

impl From<FileConfigError> for FilePipelineExecutionError {
    fn from(error: FileConfigError) -> Self {
        Self::Config(error)
    }
}

impl From<ResolutionError> for FilePipelineExecutionError {
    fn from(error: ResolutionError) -> Self {
        Self::Resolution(error)
    }
}

/// Resolves the request path against the webroot and, when a file matches,
/// runs the file pipeline on it. A directory or index file reached without a
/// trailing slash gets a 301 redirect instead, when that is enabled.
/// `matched_segments` is how many path segments of the original URL belong to
/// the matched `location`.
///
/// # Errors
///
/// Returns the resolution error (forbidden path, bad request path, I/O error)
/// or the file pipeline's error or timeout.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
pub(super) async fn execute_http_file_pipeline(
    ctx: &mut HttpContext,
    file_pipeline: &Pipeline<HttpFileContext>,
    matched_segments: usize,
    timeout: Option<std::time::Duration>,
    parent_span_key: Option<&str>,
    control_plane_metadata: Option<Arc<std::collections::BTreeMap<String, String>>>,
) -> Result<(), FilePipelineExecutionError> {
    let request_path = {
        let Some(request) = ctx.req.as_ref() else {
            return Ok(());
        };
        let request_path_encoded = request.uri().path();
        let cow =
            urlencoding::decode(request_path_encoded).map_err(|_| ResolutionError::BadRequest {
                request_path: request_path_encoded.to_string(),
            })?;
        cow.into_owned()
    };
    let Some(root_path) = resolve_webroot(ctx)? else {
        return Ok(());
    };

    let index_files = resolve_index_files(ctx);
    let disable_symlinks = resolve_disable_symlinks(ctx)?;

    let has_traces = parent_span_key.is_some() && ctx.events.has_trace_sinks();
    let file_resolve_span = has_traces.then(|| {
        FileResolveSpan::start(
            ctx,
            parent_span_key,
            &request_path,
            &root_path,
            control_plane_metadata.clone(),
        )
    });

    let resolution_result = resolve_http_file_target(
        &root_path,
        &request_path,
        Some(&index_files),
        disable_symlinks,
    )
    .await;

    match resolution_result {
        Ok(Some(resolved_file)) => {
            if let Some(span) = file_resolve_span {
                span.end(
                    ctx,
                    None,
                    vec![
                        (
                            "ferric.file_resolve.outcome",
                            TraceAttributeValue::StaticStr("resolved"),
                        ),
                        (
                            "ferric.file_resolve.resolved_path",
                            TraceAttributeValue::String(
                                resolved_file.file_path.to_string_lossy().into_owned(),
                            ),
                        ),
                    ],
                );
            }

            // Check trailing slash redirection if resolved file is a directory,
            // or if it's an index file (which would be in a directory, just not in the URL)
            if (resolved_file.metadata.is_dir() || resolved_file.is_index_file)
                && redirect_to_trailing_slash(ctx, &request_path, matched_segments)
            {
                return Ok(());
            }

            apply_resolved_file_to_context(
                ctx,
                resolved_file,
                file_pipeline,
                timeout,
                root_path,
                parent_span_key,
                control_plane_metadata,
            )
            .await
        }
        Ok(None) => {
            if let Some(span) = file_resolve_span {
                span.end(
                    ctx,
                    None,
                    vec![(
                        "ferric.file_resolve.outcome",
                        TraceAttributeValue::StaticStr("not_found"),
                    )],
                );
            }
            Ok(())
        }
        Err(error) => {
            if let Some(span) = file_resolve_span {
                span.end(
                    ctx,
                    Some(error.to_string()),
                    resolution_error_span_attributes(&error),
                );
            }

            inject_resolution_error_fields(ctx, &error, &request_path, &root_path);

            Err(error.into())
        }
    }
}

/// End attributes of the `ferric.pipeline.file_resolve` span for a failed
/// resolution.
fn resolution_error_span_attributes(
    error: &ResolutionError,
) -> Vec<(&'static str, TraceAttributeValue)> {
    let mut attrs = vec![(
        "ferric.file_resolve.outcome",
        TraceAttributeValue::StaticStr(error.outcome()),
    )];
    if let Some(candidate) = error.last_candidate_path() {
        attrs.push((
            "ferric.file_resolve.last_candidate_path",
            TraceAttributeValue::String(candidate.to_string()),
        ));
    }
    attrs
}

/// An open `ferric.pipeline.file_resolve` span.
struct FileResolveSpan {
    key: String,
    control_plane_metadata: Option<Arc<std::collections::BTreeMap<String, String>>>,
}

impl FileResolveSpan {
    fn start(
        ctx: &HttpContext,
        parent_span_key: Option<&str>,
        request_path: &str,
        root_path: &Path,
        control_plane_metadata: Option<Arc<std::collections::BTreeMap<String, String>>>,
    ) -> Self {
        let key = super::observability::next_span_key("file_resolve");
        ctx.events.emit(Event::Trace(TraceEvent::StartSpan {
            key: Cow::Owned(key.clone()),
            name: Cow::Borrowed("ferric.pipeline.file_resolve"),
            parent: parent_span_key.map(|k| Parent::ByKey(k.to_string())),
            trace_context: None,
            builder_attributes: vec![],
            attributes: vec![
                (
                    "ferric.file_resolve.request_path",
                    TraceAttributeValue::String(request_path.to_string()),
                ),
                (
                    "ferric.file_resolve.root_path",
                    TraceAttributeValue::String(root_path.to_string_lossy().into_owned()),
                ),
            ],
            links: vec![],
            control_plane_metadata: control_plane_metadata.clone(),
        }));
        Self {
            key,
            control_plane_metadata,
        }
    }

    fn end(
        self,
        ctx: &HttpContext,
        error: Option<String>,
        attributes: Vec<(&'static str, TraceAttributeValue)>,
    ) {
        ctx.events.emit(Event::Trace(TraceEvent::EndSpan {
            key: Cow::Owned(self.key),
            name: Cow::Borrowed("ferric.pipeline.file_resolve"),
            error,
            attributes,
            control_plane_metadata: self.control_plane_metadata,
        }));
    }
}

/// The path for the client that names the directory `current` with a slash at the
/// end. `current` is the encoded path that was looked up: `original` without the
/// segments of the matched `location`, or what a rewrite made of that.
fn trailing_slash_path(
    current: &str,
    original: Option<&http::uri::PathAndQuery>,
    matched_segments: usize,
) -> String {
    let path = original.map_or_else(
        || current.to_owned(),
        |original| {
            let below_location = strip_matched_path_prefix(original, matched_segments);
            let below_location = below_location.as_ref().map(http::uri::PathAndQuery::path);
            if below_location == Some(current) {
                return original.path().to_owned();
            }
            // A rewrite works on the path below the location.
            let location = below_location
                .and_then(|path| original.path().strip_suffix(path.trim_start_matches('/')))
                .map_or("", |location| location.trim_end_matches('/'));
            format!("{location}{current}")
        },
    );
    // A browser takes the name after two slashes for a host.
    format!("/{}/", path.trim_start_matches(['/', '\\']))
}

/// Sets a 301 redirect to the same URL with a trailing slash, keeping the
/// query, when `trailing_slash_redirect` is enabled (the default) and
/// `request_path`, the decoded path, has no trailing slash. Returns whether the
/// redirect was set.
fn redirect_to_trailing_slash(
    ctx: &mut HttpContext,
    request_path: &str,
    matched_segments: usize,
) -> bool {
    let trailing_slash_redirect_enabled = ctx
        .configuration
        .get_value("trailing_slash_redirect", false)
        .map_or(
            Some(true),
            ferric_core::config::ServerConfigurationValue::as_boolean,
        )
        .unwrap_or(true);

    if !trailing_slash_redirect_enabled || request_path.ends_with('/') {
        return false;
    }
    let original = ctx
        .original_uri
        .as_ref()
        .and_then(http::Uri::path_and_query);
    let uri = ctx.req.as_ref().and_then(|req| {
        let mut uri_parts = req.uri().clone().into_parts();
        if let Some(path_and_query) = &uri_parts.path_and_query {
            let new_path_and_query = format!(
                "{}{}",
                trailing_slash_path(path_and_query.path(), original, matched_segments),
                path_and_query
                    .query()
                    .map_or_else(String::new, |q| format!("?{q}"))
            );
            uri_parts.path_and_query = new_path_and_query.try_into().ok();
        }
        if uri_parts.path_and_query.is_some() {
            http::Uri::from_parts(uri_parts).ok()
        } else {
            None
        }
    });

    let Some(redirect_uri) = uri else {
        return false;
    };
    let Ok(response) = http::Response::builder()
        .status(http::StatusCode::MOVED_PERMANENTLY)
        .header(http::header::LOCATION, redirect_uri.to_string())
        .body(
            http_body_util::Empty::<bytes::Bytes>::new()
                .map_err(|e| match e {})
                .boxed_unsync(),
        )
    else {
        // The status and a `Uri` rendered as `Location` are always valid, so
        // this is not reached; without a response the request is served as is.
        return false;
    };
    ctx.res = Some(HttpResponse::Custom(response));
    ctx.events.emit(Event::Metric(MetricEvent {
        name: "ferric.http.server.redirects",
        attributes: vec![
            ("http.response.status_code", MetricAttributeValue::I64(301)),
            (
                "ferric.http.redirect.reason",
                MetricAttributeValue::StaticStr("trailing_slash"),
            ),
        ],
        measurement: Measurement::Counter(UnsignedOrFloat::U64(1)),
        unit: Some("{redirect}"),
        description: Some("Number of HTTP redirects emitted by the server."),
        trace_context: ferric_http::trace_context::current_event_trace_context(ctx),
    }));
    true
}

fn inject_resolution_error_fields(
    ctx: &mut HttpContext,
    error: &ResolutionError,
    request_path: &str,
    root_path: &Path,
) {
    let fields = custom_access_log_fields(ctx);
    fields.insert(
        "ferric.file_resolve.request_path".into(),
        CustomAccessLogField::String(request_path.to_string()),
    );
    fields.insert(
        "ferric.file_resolve.root_path".into(),
        CustomAccessLogField::String(root_path.to_string_lossy().into_owned()),
    );
    fields.insert(
        "ferric.file_resolve.outcome".into(),
        CustomAccessLogField::String(error.outcome().into()),
    );
    if let Some(candidate) = error.last_candidate_path() {
        fields.insert(
            "ferric.file_resolve.last_candidate_path".into(),
            CustomAccessLogField::String(candidate.to_string()),
        );
    }
}

#[expect(
    clippy::future_not_send,
    reason = "zincio files belong to one thread-per-core runtime and never move between threads"
)]
async fn apply_resolved_file_to_context(
    ctx: &mut HttpContext,
    resolved_file: ResolvedHttpFile,
    file_pipeline: &Pipeline<HttpFileContext>,
    timeout: Option<std::time::Duration>,
    root_path: PathBuf,
    parent_span_key: Option<&str>,
    control_plane_metadata: Option<Arc<std::collections::BTreeMap<String, String>>>,
) -> Result<(), FilePipelineExecutionError> {
    let ResolvedHttpFile {
        metadata: _,
        file_path,
        path_info,
        etag,
        file,
        is_index_file: _,
    } = resolved_file;
    ctx.variables.insert(
        ferric_http::variables::var::REQUEST_PATH_INFO.into(),
        path_info.clone().unwrap_or_default(),
    );

    let stage_parent_span_key = parent_span_key.filter(|_| ctx.events.has_trace_sinks());
    let has_traces = stage_parent_span_key.is_some();
    let mut placeholder = HttpContext::default();
    placeholder.events = ctx.events.clone();
    let http_ctx = std::mem::replace(ctx, placeholder);
    let mut file_ctx = HttpFileContext::default();
    file_ctx.http = http_ctx;
    file_ctx.file_path = file_path;
    file_ctx.path_info = path_info;
    file_ctx.file_root = root_path;
    file_ctx.etag = etag;
    file_ctx.file = Some(file);

    let mut stage_hooks = PerStageSpanHooks::new(
        &ctx.events,
        stage_parent_span_key,
        "file",
        control_plane_metadata,
    );
    let pipeline_result = if let Some(timeout) = timeout {
        if has_traces {
            zincio::time::timeout(timeout, async {
                let executed_stages = file_pipeline
                    .execute_without_inverse_with_hooks(&mut file_ctx, &mut stage_hooks)
                    .await?;
                file_pipeline
                    .execute_inverse_with_hooks(&mut file_ctx, executed_stages, &mut stage_hooks)
                    .await
            })
            .await
        } else {
            zincio::time::timeout(timeout, file_pipeline.execute(&mut file_ctx)).await
        }
    } else if has_traces {
        Ok(async {
            let executed_stages = file_pipeline
                .execute_without_inverse_with_hooks(&mut file_ctx, &mut stage_hooks)
                .await?;
            file_pipeline
                .execute_inverse_with_hooks(&mut file_ctx, executed_stages, &mut stage_hooks)
                .await
        }
        .await)
    } else {
        Ok(file_pipeline.execute(&mut file_ctx).await)
    };

    drop(stage_hooks);

    *ctx = file_ctx.http;

    match pipeline_result {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(FilePipelineExecutionError::Pipeline(e)),
        Err(_) => Err(FilePipelineExecutionError::Timeout),
    }
}

#[inline]
fn resolve_webroot(ctx: &HttpContext) -> Result<Option<PathBuf>, FileConfigError> {
    let Some(root_entry) = ctx.configuration.get_entry("root", false) else {
        return Ok(None);
    };
    let Some(root_path) = root_entry
        .get_value()
        .and_then(|value| value.as_string_with_interpolations(ctx))
    else {
        return Err(FileConfigError::RootNotString);
    };

    Ok(Some(PathBuf::from(root_path)))
}

#[inline]
fn resolve_index_files(ctx: &HttpContext) -> Vec<String> {
    let entries = ctx.configuration.get_entries("index", false);
    if entries.is_empty() {
        vec![
            "index.html".into(),
            "index.htm".into(),
            "index.xhtml".into(),
        ]
    } else {
        entries
            .iter()
            .flat_map(|entry| &entry.args)
            .filter_map(|name| name.as_string_with_interpolations(ctx))
            .collect()
    }
}

/// Whether a value of `index` names a file below the directory it is used in.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn is_index_name(name: &str) -> bool {
    Path::new(name)
        .components()
        .all(|component| matches!(component, Component::Normal(_) | Component::CurDir))
}

#[inline]
fn resolve_disable_symlinks(ctx: &HttpContext) -> Result<SymlinkMode, FileConfigError> {
    let value = ctx.configuration.get_entry("disable_symlinks", false);

    value
        .map(|v| {
            v.args
                .first()
                .unwrap_or(&ServerConfigurationValue::Boolean(true, None))
        })
        .map_or(Ok(SymlinkMode::On), |s| {
            SymlinkMode::from_config_value(s).map_err(FileConfigError::InvalidSymlinkMode)
        })
}

/// Maps an error from opening or inspecting `candidate_path` to the
/// resolution result: not found is no file, permission denied is forbidden,
/// an invalid file name is a bad request, anything else is an I/O error.
fn candidate_error(
    error: io::Error,
    request_path: &str,
    candidate_path: &Path,
) -> Result<Option<ResolvedHttpFile>, ResolutionError> {
    let kind = error.kind();
    if kind == io::ErrorKind::NotFound {
        Ok(None)
    } else if kind == io::ErrorKind::PermissionDenied {
        Err(ResolutionError::Forbidden {
            request_path: request_path.to_string(),
            last_candidate_path: Some(candidate_path.to_string_lossy().into_owned()),
        })
    } else if kind == io::ErrorKind::InvalidFilename {
        Err(ResolutionError::BadRequest {
            request_path: request_path.to_string(),
        })
    } else {
        Err(ResolutionError::Io(error))
    }
}

/// Resolves `request_path` under `root_path` to a file, trying shorter
/// prefixes of the path while a component is not a directory (the rest
/// becomes `PATH_INFO`), and the index files for a directory.
///
/// # Errors
///
/// Returns [`ResolutionError::Forbidden`] for a path that escapes
/// the root or is not readable, [`ResolutionError::BadRequest`]
/// for an invalid file name, and [`ResolutionError::Io`] for other
/// I/O errors.
#[expect(
    clippy::future_not_send,
    reason = "zincio files belong to one thread-per-core runtime and never move between threads"
)]
async fn resolve_http_file_target(
    root_path: &Path,
    request_path: &str,
    index_files: Option<&[String]>,
    disable_symlinks: SymlinkMode,
) -> Result<Option<ResolvedHttpFile>, ResolutionError> {
    if !request_path.starts_with('/') {
        return Ok(None);
    }

    let request_segments = request_path_segments(request_path)?;
    let mut candidate_segments = request_segments.as_slice();
    let trailing_slash = request_path.ends_with('/') && request_path != "/";

    loop {
        let candidate_path =
            build_candidate_path(root_path, candidate_segments).ok_or_else(|| {
                ResolutionError::Forbidden {
                    request_path: request_path.to_string(),
                    last_candidate_path: None,
                }
            })?;

        // Optimization inspired by NGINX (kernel caching data)
        if let Some(idx) = index_files.and_then(|idf| idf.first())
            && let Some(index_file) = try_resolve_index_files(
                &candidate_path,
                std::slice::from_ref(idx),
                root_path,
                disable_symlinks,
                request_path,
            )
            .await?
        {
            let mut resolved_file = index_file;
            resolved_file.etag = resolved_file.compute_etag();
            return Ok(Some(resolved_file));
        }

        let opened =
            ReusedFile::open_with_symlink_mode(&candidate_path, root_path, disable_symlinks)
                .await
                .and_then(|file| file.metadata().map(|metadata| (file, metadata)));
        let (reused_file, metadata) = match opened {
            Ok(opened) => opened,
            Err(error)
                if error.kind() == io::ErrorKind::NotADirectory
                    && let Some((_, parent_segments)) = candidate_segments.split_last() =>
            {
                candidate_segments = parent_segments;
                continue;
            }
            Err(error) => return candidate_error(error, request_path, &candidate_path),
        };

        if metadata.is_dir()
            && let Some(index_files) = index_files
            && let Some(index_file) = try_resolve_index_files(
                &candidate_path,
                index_files.get(1..).unwrap_or_default(),
                root_path,
                disable_symlinks,
                request_path,
            )
            .await?
        {
            let mut resolved_file = index_file;
            resolved_file.etag = resolved_file.compute_etag();
            return Ok(Some(resolved_file));
        }

        let mut resolved = ResolvedHttpFile {
            metadata,
            file_path: candidate_path,
            path_info: build_path_info(
                request_segments.iter().skip(candidate_segments.len()),
                trailing_slash,
            ),
            etag: String::new(),
            file: reused_file,
            is_index_file: false,
        };
        resolved.etag = resolved.compute_etag();
        return Ok(Some(resolved));
    }
}

#[expect(
    clippy::future_not_send,
    reason = "zincio files belong to one thread-per-core runtime and never move between threads"
)]
async fn try_resolve_index_files(
    directory: &Path,
    index_files: &[String],
    root: &Path,
    disable_symlinks: SymlinkMode,
    request_path: &str,
) -> Result<Option<ResolvedHttpFile>, ResolutionError> {
    // Validation refuses the other names. They are skipped, not forbidden, as
    // every path below the root is tried as a directory first.
    for index in index_files.iter().filter(|name| is_index_name(name)) {
        let index_path = directory.join(index);

        let reused_file =
            match ReusedFile::open_with_symlink_mode(&index_path, root, disable_symlinks).await {
                Ok(file) => file,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) if error.kind() == io::ErrorKind::NotADirectory => continue,
                Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                    return Err(ResolutionError::Forbidden {
                        request_path: request_path.to_string(),
                        last_candidate_path: Some(index_path.to_string_lossy().into_owned()),
                    });
                }
                Err(error) if error.kind() == io::ErrorKind::InvalidFilename => {
                    return Err(ResolutionError::BadRequest {
                        request_path: request_path.to_string(),
                    });
                }
                Err(error) => {
                    return Err(ResolutionError::Io(error));
                }
            };
        let metadata = match reused_file.metadata() {
            Ok(metadata) => metadata,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                continue;
            }
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                return Err(ResolutionError::Forbidden {
                    request_path: request_path.to_string(),
                    last_candidate_path: Some(index_path.to_string_lossy().into_owned()),
                });
            }
            Err(error) => {
                return Err(ResolutionError::Io(error));
            }
        };
        if metadata.is_file() {
            return Ok(Some(ResolvedHttpFile {
                metadata,
                file_path: index_path,
                path_info: None,
                etag: String::new(),
                file: reused_file,
                is_index_file: true,
            }));
        }
    }

    Ok(None)
}

fn request_path_segments(request_path: &str) -> Result<Vec<String>, ResolutionError> {
    let mut segments = Vec::new();

    for component in Path::new(request_path).components() {
        match component {
            Component::RootDir => {}
            Component::Normal(segment) => {
                let segment_str = segment.to_string_lossy().into_owned();
                // Reject segments containing ':' to prevent Windows Alternate Data Stream
                // (ADS) access (e.g., /file.txt::$DATA) and scheme injection.
                if segment_str.contains(':') {
                    return Err(ResolutionError::Forbidden {
                        request_path: request_path.to_string(),
                        last_candidate_path: None,
                    });
                }
                segments.push(segment_str);
            }
            Component::CurDir | Component::ParentDir | Component::Prefix(_) => {
                return Err(ResolutionError::Forbidden {
                    request_path: request_path.to_string(),
                    last_candidate_path: None,
                });
            }
        }
    }

    Ok(segments)
}

#[inline]
fn build_candidate_path(root_path: &Path, request_segments: &[String]) -> Option<PathBuf> {
    let mut candidate_path = root_path.to_path_buf();
    for segment in request_segments {
        let segment_path: &Path = segment.as_ref();
        if segment_path.is_absolute() {
            // Prevent absolute path component path traversal, just in case
            return None;
        }
        candidate_path.push(segment_path);
    }
    Some(candidate_path)
}

#[inline]
fn build_path_info<'a>(
    segments: impl Iterator<Item = &'a String>,
    trailing_slash: bool,
) -> Option<String> {
    let mut path_info = String::new();
    for segment in segments {
        path_info.push('/');
        path_info.push_str(segment);
    }
    if path_info.is_empty() {
        return None;
    }
    if trailing_slash {
        path_info.push('/');
    }

    Some(path_info)
}

/// Removes the separator `path` starts with. Encoded slashes and backslashes
/// separate segments as in the routing view of [`canonicalize_path`].
fn strip_path_separator(path: &str) -> Option<&str> {
    path.strip_prefix(['/', '\\']).or_else(|| {
        matches!(
            path.as_bytes(),
            [b'%', b'2', b'f' | b'F', ..] | [b'%', b'5', b'c' | b'C', ..]
        )
        .then(|| path.get(3..))
        .flatten()
    })
}

fn is_dot_segment(segment: &str) -> bool {
    // `%2e%2e` is the longest spelling.
    segment.len() <= 6
        && matches!(
            segment.to_ascii_lowercase().replace("%2e", ".").as_str(),
            "." | ".."
        )
}

/// Removes the first `matched_segments` segments, as routing counts them, from
/// the path. Returns `None` if the path has fewer segments or what is left is
/// not a valid path.
pub(super) fn strip_matched_path_prefix(
    path_and_query: &http::uri::PathAndQuery,
    matched_segments: usize,
) -> Option<http::uri::PathAndQuery> {
    if matched_segments == 0 {
        return Some(path_and_query.clone());
    }

    let mut path = Cow::Borrowed(path_and_query.path());
    // Without `url_sanitize`, the path can still hold dot segments. The
    // matched segments are only at its start once those are resolved.
    if path.split('/').any(is_dot_segment) {
        path = Cow::Owned(canonicalize_path(&path).ok()?.forwarding.into_owned());
    }

    // `rest` is the path after the segments stripped so far; it is empty or
    // starts with a separator.
    let mut rest = path.as_ref();
    for _ in 0..matched_segments {
        while let Some(after_separator) = strip_path_separator(rest) {
            rest = after_separator;
        }
        if rest.is_empty() {
            return None;
        }
        rest = rest
            .char_indices()
            .filter_map(|(index, _)| rest.get(index..))
            .find(|tail| strip_path_separator(tail).is_some())
            .unwrap_or("");
    }
    // What is left has to start with a literal slash.
    let rest = if rest.starts_with('/') {
        Cow::Borrowed(rest)
    } else {
        Cow::Owned(strip_path_separator(rest).map_or_else(String::new, |tail| format!("/{tail}")))
    };

    let stripped_path = if rest.is_empty() { "/" } else { &rest };
    let stripped_path_and_query = path_and_query.query().map_or_else(
        || stripped_path.to_string(),
        |query| format!("{stripped_path}?{query}"),
    );

    stripped_path_and_query.try_into().ok()
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    fn test_dir() -> TempDir {
        TempDir::new().expect("failed to create test directory")
    }

    // Requirement: the redirect leads to the URL that the client asked for, with
    // a slash at the end, and never to another host.
    #[test]
    fn a_trailing_slash_goes_to_the_original_url() {
        for (original, matched_segments, current, expected) in [
            ("/sub", 0, "/sub", "/sub/"),
            ("/docs/sub", 1, "/sub", "/docs/sub/"),
            ("/docs%2Fsub", 1, "/sub", "/docs%2Fsub/"),
            ("/my%20dir", 0, "/my%20dir", "/my%20dir/"),
            ("/a%3Fb%23c", 0, "/a%3Fb%23c", "/a%3Fb%23c/"),
            ("/%2F%2Fname", 0, "/%2F%2Fname", "/%2F%2Fname/"),
            ("//name", 0, "//name", "/name/"),
            ("/\\name", 0, "/\\name", "/name/"),
            ("/docs//name", 1, "//name", "/docs//name/"),
            // Rewritten:
            ("/old", 0, "/new", "/new/"),
            ("/old", 0, "//name", "/name/"),
            ("/docs/old", 1, "/new", "/docs/new/"),
            ("/docs", 1, "/new", "/docs/new/"),
            ("/docs/", 1, "/new", "/docs/new/"),
        ] {
            let original = original.parse().unwrap();
            let path = trailing_slash_path(current, Some(&original), matched_segments);
            assert_eq!(path, expected, "{original} {current}");
        }
        assert_eq!(trailing_slash_path("/sub", None, 1), "/sub/");
    }

    // Requirement: an index name can have variables.
    #[test]
    fn variables_in_index_names_are_filled_in() {
        let mut ctx = HttpContext::default();
        ctx.variables.insert("page".to_string(), "home".to_string());
        ctx.configuration.add_layer(
            crate::config::testing::parse("{\nindex \"{{page}}.html\" index.html\n}").global_config,
        );
        assert_eq!(resolve_index_files(&ctx), ["home.html", "index.html"]);
    }

    // Requirement: an index name that leaves the directory is never opened and
    // does not get in the way of other files and names.
    #[tokio::test(flavor = "current_thread")]
    async fn index_names_outside_the_directory_are_skipped() {
        let parent = test_dir();
        let root = parent.path().join("root");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        let outside = parent.path().join("outside.html");
        for file in [&outside, &root.join("page.html"), &root.join("sub/b.html")] {
            std::fs::write(file, b"hello").unwrap();
        }
        let absolute = outside.to_string_lossy().into_owned();
        let indexes = [
            absolute.as_str(),
            "../outside.html",
            "../page.html",
            "b.html",
        ]
        .map(String::from);

        for mode in [SymlinkMode::On, SymlinkMode::IfNotOwner, SymlinkMode::Off] {
            for (request, expected) in [
                ("/page.html", Some("page.html")),
                ("/sub/", Some("sub/b.html")),
                ("/", Some("")),
                ("/missing", None),
            ] {
                let resolved = resolve_http_file_target(&root, request, Some(&indexes), mode)
                    .await
                    .unwrap();
                assert_eq!(
                    resolved.map(|file| file.file_path),
                    expected.map(|path| root.join(path)),
                    "{request}, {mode:?}"
                );
            }
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn resolves_path_info_when_request_descends_below_a_file() {
        let root = test_dir();
        std::fs::write(root.path().join("index.html"), b"hello").expect("failed to write file");

        let resolved =
            resolve_http_file_target(root.path(), "/index.html/test", None, SymlinkMode::Off)
                .await
                .expect("resolution should succeed")
                .expect("file should resolve");

        assert!(resolved.metadata.is_file());
        assert_eq!(
            resolved.file_path,
            root.path()
                .join("index.html")
                .canonicalize()
                .expect("failed to canonicalize file"),
        );
        assert_eq!(resolved.path_info.as_deref(), Some("/test"));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn path_info_keeps_every_segment_below_the_file_and_the_trailing_slash() {
        let root = test_dir();
        std::fs::write(root.path().join("app.php"), b"hello").expect("failed to write file");

        for (request_path, path_info) in [
            ("/app.php", None),
            ("/app.php/a/b", Some("/a/b")),
            ("/app.php/a/b/", Some("/a/b/")),
        ] {
            let resolved =
                resolve_http_file_target(root.path(), request_path, None, SymlinkMode::Off)
                    .await
                    .expect("resolution should succeed")
                    .expect("file should resolve");
            assert_eq!(resolved.path_info.as_deref(), path_info, "{request_path}");
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn returns_none_for_missing_files() {
        let root = test_dir();

        let resolved =
            resolve_http_file_target(root.path(), "/missing.txt", None, SymlinkMode::Off)
                .await
                .expect("resolution should succeed");

        assert!(resolved.is_none());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn rejects_parent_directory_traversal() {
        let root = test_dir();

        let error = resolve_http_file_target(root.path(), "/../secret.txt", None, SymlinkMode::Off)
            .await
            .expect_err("traversal should be rejected");

        std::assert_matches!(error, ResolutionError::Forbidden { .. });
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "current_thread")]
    async fn rejects_symlink_targets_outside_the_webroot() {
        let base = test_dir();
        let root = base.path().join("root");
        std::fs::create_dir_all(&root).expect("failed to create webroot");

        let outside = base.path().join("outside.txt");
        std::fs::write(&outside, b"secret").expect("failed to write outside file");
        std::os::unix::fs::symlink(&outside, root.join("escape.txt"))
            .expect("failed to create symlink");

        // With symlink protection enabled, it should reject
        let error = resolve_http_file_target(&root, "/escape.txt", None, SymlinkMode::On)
            .await
            .expect_err("symlink escape should be rejected");

        std::assert_matches!(error, ResolutionError::Forbidden { .. });
    }

    #[tokio::test(flavor = "current_thread")]
    async fn rejects_alternate_data_stream_access() {
        let root = test_dir();
        std::fs::write(root.path().join("file.txt"), b"content").expect("failed to write file");

        // Windows ADS-style path: /file.txt::$DATA
        let error =
            resolve_http_file_target(root.path(), "/file.txt::$DATA", None, SymlinkMode::Off)
                .await
                .expect_err("ADS access should be rejected");

        std::assert_matches!(error, ResolutionError::Forbidden { .. });
    }

    // Requirement: the span and the access log report the same outcome, and
    // only a forbidden path names the candidate that was refused.
    #[test]
    fn resolution_errors_report_outcome_and_candidate() {
        let forbidden = ResolutionError::Forbidden {
            request_path: "/a".to_string(),
            last_candidate_path: Some("/srv/a".to_string()),
        };
        let bad_request = ResolutionError::BadRequest {
            request_path: "/a".to_string(),
        };
        let io_error = ResolutionError::Io(io::Error::other("disk"));

        assert_eq!(forbidden.outcome(), "forbidden");
        assert_eq!(forbidden.last_candidate_path(), Some("/srv/a"));
        assert_eq!(bad_request.outcome(), "bad_request");
        assert_eq!(bad_request.last_candidate_path(), None);
        assert_eq!(io_error.outcome(), "error");
        assert_eq!(io_error.last_candidate_path(), None);
    }

    // The text reaches the error log.
    #[test]
    fn configuration_errors_keep_their_log_text() {
        assert_eq!(
            FileConfigError::RootNotString.to_string(),
            "HTTP root must be a string"
        );
        assert_eq!(
            SymlinkMode::from_config_value(&ServerConfigurationValue::String(
                "sometimes".to_string(),
                None
            ))
            .map_err(FileConfigError::InvalidSymlinkMode)
            .unwrap_err()
            .to_string(),
            "invalid disable_symlinks value: 'sometimes'. \
             Expected 'false', 'true', or 'if_not_owner'"
        );
    }

    #[test]
    fn strip_matched_path_prefix_preserves_root_when_location_matches_entire_path() {
        let path_and_query = "/api/users?expand=true"
            .parse()
            .expect("valid path and query");

        let stripped = strip_matched_path_prefix(&path_and_query, 2)
            .expect("matched prefix should strip cleanly");

        assert_eq!(stripped.as_str(), "/?expand=true");
    }

    // Requirement: stripping counts the segments that routing counted, so what
    // is left is the path below the matched location.
    #[test]
    fn strip_matched_path_prefix_splits_at_every_separator_routing_knows() {
        for (path, matched_segments, stripped) in [
            ("/a%2Fx/c", 1, "/x/c"),
            ("/a%2fx/c", 1, "/x/c"),
            ("/a%2Fx/c", 2, "/c"),
            ("/a%5Cx/c", 1, "/x/c"),
            ("/a\\x/c", 1, "/x/c"),
            ("/%2Fa/c", 1, "/c"),
            ("/a%2F%2Fx%2Fy", 1, "/%2Fx%2Fy"),
            ("/a%2F", 1, "/"),
            // Only without `url_sanitize`:
            ("//a//b", 1, "//b"),
            ("/z/../a/b", 1, "/b"),
            ("/z/%2e%2e/a/b?q=1", 1, "/b?q=1"),
            ("/./a/./b", 1, "/b"),
        ] {
            let path_and_query = path.parse().expect("valid path and query");
            let result = strip_matched_path_prefix(&path_and_query, matched_segments)
                .expect("matched prefix should strip cleanly");
            assert_eq!(result.as_str(), stripped, "{path} {matched_segments}");
        }

        let path_and_query = "/a".parse().expect("valid path and query");
        assert_eq!(strip_matched_path_prefix(&path_and_query, 2), None);
    }

    #[test]
    fn strip_matched_path_prefix_preserves_remaining_suffix() {
        let path_and_query = "/api/users/profile/avatar"
            .parse()
            .expect("valid path and query");

        let stripped = strip_matched_path_prefix(&path_and_query, 2)
            .expect("matched prefix should strip cleanly");

        assert_eq!(stripped.as_str(), "/profile/avatar");
    }
}
