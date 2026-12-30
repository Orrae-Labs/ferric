//! Error page stage: serves static HTML files for HTTP error responses.

use std::io;
use std::path::Path;

use async_trait::async_trait;
use bytes::Bytes;
use ferric_core::config::ServerConfigurationValue;
use ferric_core::pipeline::{PipelineError, Stage, StageOutcome};
use ferric_core::registry::StageConstraint;
use ferric_http::HttpErrorContext;
use ferric_http::file_descriptor::ReusedFile;
use ferric_http::trace_context::{TraceContext, to_event_trace_context};
use ferric_observability::LogLevel;
use futures_util::TryStreamExt;
use http::Response;
use http::header::{self, HeaderValue};
use http::response::Builder;
use http_body::Frame;
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Empty, Full, StreamBody};

use super::reply::FileProblem;
use crate::util::file_stream::{FileStream, read_whole};
use crate::util::zerocopy::{install_zerocopy, zerocopy_fd};

pub struct ErrorPageStage;

impl Default for ErrorPageStage {
    #[inline]
    fn default() -> Self {
        Self
    }
}

#[async_trait(?Send)]
impl Stage<HttpErrorContext> for ErrorPageStage {
    #[inline]
    fn name(&self) -> &'static str {
        "error_page"
    }

    #[inline]
    fn constraints(&self) -> Vec<StageConstraint> {
        vec![]
    }

    #[inline]
    async fn run(&self, ctx: &mut HttpErrorContext) -> Result<StageOutcome, PipelineError> {
        if ctx.res.is_some() {
            return Ok(StageOutcome::Continue);
        }

        let error_code = ctx.error_code;
        let config = &ctx.configuration;

        let placeholders_enabled = config.get_flag("error_page_placeholders", true);

        // The last entry of a block counts, and those of inner blocks before the outer ones.
        let entries = config.get_entries_in_application_order("error_page", true);

        for entry in entries.into_iter().rev() {
            let Some((path_arg, code_args)) = entry.args.split_last() else {
                continue;
            };
            if !code_args.iter().any(|arg| names_code(arg, error_code)) {
                continue;
            }

            let Some(file_path) = path_arg.as_string_with_interpolations(ctx) else {
                continue;
            };
            let path = Path::new(&file_path);

            match page_response(ctx, path, placeholders_enabled).await {
                Ok(response) => {
                    ctx.res = Some(response?);
                    return Ok(StageOutcome::Stop);
                }
                // An earlier entry or the built-in page answers instead.
                Err(error) => FileProblem {
                    level: LogLevel::Error,
                    summary: "Failed to read an error page",
                    action: "Failed to read the error page",
                    path,
                    error: &error,
                }
                .log(
                    &ctx.events,
                    ctx.trace_context.as_ref().map(to_event_trace_context),
                ),
            }
        }

        Ok(StageOutcome::Continue)
    }
}

type PageResponse = Response<UnsyncBoxBody<Bytes, io::Error>>;

/// The response with the page at `path`, or the error that keeps the page from
/// being read.
///
/// # Errors
///
/// The inner result is an error when a configured header is invalid.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn page_response(
    ctx: &HttpErrorContext,
    path: &Path,
    placeholders_enabled: bool,
) -> io::Result<Result<PageResponse, PipelineError>> {
    let file = ReusedFile::open(path).await?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    if placeholders_enabled && let Some(trace_context) = &ctx.trace_context {
        let page = read_whole(&file).await?;
        return Ok(placeholder_response(ctx, trace_context, &page));
    }
    Ok(file_response(ctx, file, metadata.len()))
}

/// Whether an `error_page` status argument names `error_code`.
fn names_code(arg: &ServerConfigurationValue, error_code: u16) -> bool {
    arg.as_number() == Some(i64::from(error_code))
}

/// Starts an error response with the configured extra headers.
fn error_response_builder(
    ctx: &HttpErrorContext,
    content_length: impl Into<HeaderValue>,
) -> Builder {
    let mut builder = Response::builder()
        .status(ctx.error_code)
        .header(header::CONTENT_TYPE, HeaderValue::from_static("text/html"))
        .header(header::CONTENT_LENGTH, content_length);

    if let Some(ref headers) = ctx.headers {
        for (name, value) in headers {
            builder = builder.header(name.clone(), value.clone());
        }
    }
    builder
}

/// `page` with the trace placeholders filled in.
///
/// # Errors
///
/// Returns an error when a configured header is invalid.
fn placeholder_response(
    ctx: &HttpErrorContext,
    trace_context: &TraceContext,
    page: &[u8],
) -> Result<PageResponse, PipelineError> {
    let page = with_replaced(
        page,
        b"{{trace.id}}",
        trace_context.trace_id.to_string().as_bytes(),
    );
    let page = with_replaced(
        &page,
        b"{{trace.spanid}}",
        trace_context.span_id.to_string().as_bytes(),
    );

    error_response_builder(ctx, page.len())
        .body(
            Full::new(Bytes::from(page))
                .map_err(|never| match never {})
                .boxed_unsync(),
        )
        .map_err(|e| PipelineError::custom(e.to_string()))
}

/// `text` with `placeholder` replaced. It works on bytes, because the page can
/// be in any encoding that has ASCII in it.
fn with_replaced(text: &[u8], placeholder: &[u8], replacement: &[u8]) -> Vec<u8> {
    let mut replaced = Vec::with_capacity(text.len());
    let mut rest = text;
    while let Some((&first, after)) = rest.split_first() {
        if let Some(after_placeholder) = rest.strip_prefix(placeholder) {
            replaced.extend_from_slice(replacement);
            rest = after_placeholder;
        } else {
            replaced.push(first);
            rest = after;
        }
    }
    replaced
}

/// The error page streamed from `file`, offered for zero-copy sending.
///
/// # Errors
///
/// Returns an error when a configured header is invalid.
fn file_response(
    ctx: &HttpErrorContext,
    file: ReusedFile,
    file_length: u64,
) -> Result<PageResponse, PipelineError> {
    let builder = error_response_builder(ctx, file_length);

    if file_length == 0 {
        return builder
            .body(Empty::new().map_err(|never| match never {}).boxed_unsync())
            .map_err(|e| PipelineError::custom(e.to_string()));
    }

    let send_fd = zerocopy_fd(&file);
    let body: UnsyncBoxBody<Bytes, io::Error> =
        StreamBody::new(FileStream::new(file, 0, Some(file_length)).map_ok(Frame::data))
            .boxed_unsync();

    let mut response = builder
        .body(body)
        .map_err(|e| PipelineError::custom(e.to_string()))?;
    install_zerocopy(&mut response, send_fd);
    Ok(response)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Arc;

    use ferric_core::config::layer::LayeredConfiguration;
    use ferric_core::config::{ServerConfigurationBlock, ServerConfigurationDirectiveEntry};
    use ferric_http::trace_context::parse_traceparent;

    use super::*;
    use crate::stages::test_support::recorded_logs;

    /// The page that a 404 gets, and the messages in the log, for `pages` in
    /// the order of the configuration. The thread keeps the file handles of
    /// `runtime` for the next call.
    fn answer(
        runtime: &zincio::Runtime,
        pages: &[PathBuf],
        has_placeholders: bool,
    ) -> (Option<Vec<u8>>, Vec<String>) {
        let entries = pages
            .iter()
            .map(|page| ServerConfigurationDirectiveEntry {
                args: vec![
                    ServerConfigurationValue::Number(404, None),
                    ServerConfigurationValue::String(page.to_str().unwrap().to_owned(), None),
                ],
                children: None,
                span: None,
            })
            .collect();
        let flag = ServerConfigurationDirectiveEntry {
            args: vec![ServerConfigurationValue::Boolean(has_placeholders, None)],
            children: None,
            span: None,
        };
        let mut ctx = HttpErrorContext::default();
        ctx.error_code = 404;
        ctx.configuration = LayeredConfiguration::new();
        ctx.configuration
            .add_layer(Arc::new(ServerConfigurationBlock {
                directives: Arc::new(
                    [
                        ("error_page".to_owned(), entries),
                        ("error_page_placeholders".to_owned(), vec![flag]),
                    ]
                    .into_iter()
                    .collect(),
                ),
                ..ServerConfigurationBlock::default()
            }));
        ctx.trace_context =
            parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01");
        let (events, log) = recorded_logs();
        ctx.events = events;

        let page = runtime.block_on(async move {
            ErrorPageStage.run(&mut ctx).await.unwrap();
            match ctx.res.take() {
                Some(response) => {
                    assert_eq!(response.status(), 404);
                    Some(
                        response
                            .into_body()
                            .collect()
                            .await
                            .unwrap()
                            .to_bytes()
                            .to_vec(),
                    )
                }
                None => None,
            }
        });
        (page, log.try_iter().map(|entry| entry.message).collect())
    }

    // Requirement: a page that cannot be used is in the log, and the entry
    // before it answers.
    #[test]
    fn an_unreadable_error_page_is_logged() {
        let runtime = zincio::RuntimeBuilder::new().build().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let page = dir.path().join("404.html");
        std::fs::write(&page, "gone").unwrap();
        let missing = dir.path().join("missing.html");

        assert_eq!(
            answer(&runtime, std::slice::from_ref(&page), false),
            (Some(b"gone".to_vec()), vec![])
        );
        for (unusable, has_placeholders) in [(&missing, false), (&dir.path().to_owned(), true)] {
            let (body, log) = answer(
                &runtime,
                &[page.clone(), unusable.clone()],
                has_placeholders,
            );
            assert_eq!(body.as_deref(), Some(&b"gone"[..]));
            let [message] = log.as_slice() else {
                panic!("one message: {log:?}");
            };
            assert!(
                message.starts_with(&format!(
                    "Failed to read the error page {}: ",
                    unusable.display()
                )),
                "{message}"
            );
        }
        assert_eq!(answer(&runtime, &[missing], false).0, None);
    }

    // Requirement: placeholders are replaced in a page of any encoding; its
    // other bytes stay as they are.
    #[test]
    fn placeholders_are_replaced_in_a_page_that_is_not_utf8() {
        let runtime = zincio::RuntimeBuilder::new().build().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let page = dir.path().join("404.html");
        std::fs::write(&page, b"\xe9 {{trace.id}} {{trace.spanid}}{{trace.id").unwrap();
        assert_eq!(
            answer(&runtime, &[page], true),
            (
                Some(b"\xe9 4bf92f3577b34da6a3ce929d0e0e4736 00f067aa0ba902b7{{trace.id".to_vec()),
                vec![]
            )
        );
    }
}
