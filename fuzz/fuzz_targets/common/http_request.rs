use bytes::Bytes;
use http_body_util::BodyExt;

/// Builds a request from a mode byte followed by an HTTP/1 request head,
/// which httparse must parse as complete.
///
/// The version is always HTTP/1.1 and the body is empty. When the mode byte
/// is 0x01 and the request target is absolute-form (`http://` or `https://`),
/// its authority is added as a Host header ahead of the parsed headers, so the
/// request can carry two Host headers. Any other mode byte adds nothing.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its caller in the crate root; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn parse_http_request(
    input: &[u8],
) -> Option<http::Request<http_body_util::combinators::UnsyncBoxBody<Bytes, std::io::Error>>> {
    let (&mode, data) = input.split_first()?;

    if data.is_empty() {
        return None;
    }

    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut headers);

    let Ok(httparse::Status::Complete(_)) = req.parse(data) else {
        return None;
    };

    let method = req.method?;
    let path = req.path?;

    let mut builder = http::Request::builder()
        .method(method)
        .uri(path)
        .version(http::Version::HTTP_11);

    if mode == 0x01
        && let Some(authority) = req.path.and_then(|p| {
            if p.starts_with("http://") || p.starts_with("https://") {
                p.split("://").nth(1)?.split('/').next()
            } else {
                None
            }
        })
        && let Ok(host_value) = http::HeaderValue::from_str(authority)
    {
        builder = builder.header(http::header::HOST, host_value);
    }

    for header in req.headers.iter() {
        if let (Ok(name), Ok(value)) = (
            http::HeaderName::from_bytes(header.name.as_bytes()),
            http::HeaderValue::from_bytes(header.value),
        ) {
            builder = builder.header(name, value);
        }
    }

    let body = http_body_util::Empty::<Bytes>::new()
        .map_err(|e| -> std::io::Error { match e {} })
        .boxed_unsync();
    builder.body(body).ok()
}
