//! What a request passes to CGI, `FastCGI` and SCGI programs.

mod backend;
mod environment;
mod script_index;

pub use backend::{BackendAddress, BackendFailure, InvalidBackendUrl, validate_backend};
pub use environment::{environment, validate_environment};
pub use script_index::add_script_index_files;

use std::net::IpAddr;

use bytes::BytesMut;
use ferric_core::config::validator::{ConfigurationValidationError, entry_span};
use ferric_core::config::{ServerConfigurationBlock, ServerConfigurationValue};
use http::header::{
    AUTHORIZATION, CONTENT_LENGTH, HeaderMap, HeaderName, HeaderValue, PROXY_AUTHORIZATION,
    TRANSFER_ENCODING,
};
use http::uri::Authority;
use http_body_util::{BodyExt, Full};

use crate::credentials::AcceptedCredentials;
use crate::variables::decode_path;
use crate::{HttpContext, HttpRequest, HttpResponse};

/// The directive for the largest request body whose length Ferric finds out itself.
const REQUEST_BUFFER: &str = "request_buffer";

/// The value of `request_buffer` without one in the configuration.
const DEFAULT_REQUEST_BUFFER: usize = 1024 * 1024;

fn parse_request_buffer(value: &ServerConfigurationValue) -> Option<usize> {
    value
        .as_number()
        .and_then(|number| usize::try_from(number).ok())
}

/// The `request_buffer` in the block of a CGI-like directive.
#[must_use]
pub fn request_buffer(block: Option<&ServerConfigurationBlock>) -> usize {
    block
        .and_then(|block| block.get_value(REQUEST_BUFFER))
        .and_then(parse_request_buffer)
        .unwrap_or(DEFAULT_REQUEST_BUFFER)
}

/// Checks each `request_buffer` in the block of a CGI-like directive.
///
/// # Errors
///
/// Returns an error for anything but one number of bytes.
pub fn validate_request_buffer(
    block: &ServerConfigurationBlock,
) -> Result<(), ConfigurationValidationError> {
    for entry in block.directives.get(REQUEST_BUFFER).into_iter().flatten() {
        let is_usable =
            matches!(entry.args.as_slice(), [value] if parse_request_buffer(value).is_some());
        if !is_usable {
            return Err(ConfigurationValidationError::from(
                "Invalid `request_buffer`: expected a number of bytes, which can be 0",
            )
            .with_span(entry_span(entry)));
        }
    }
    Ok(())
}

/// The directive that passes on the credentials that Ferric has accepted.
const PASS_AUTHORIZATION: &str = "pass_authorization";

/// The `pass_authorization` in the block of a CGI-like directive.
#[must_use]
pub fn passes_authorization(block: Option<&ServerConfigurationBlock>) -> bool {
    block.is_some_and(|block| block.get_flag(PASS_AUTHORIZATION))
}

/// Checks each `pass_authorization` in the block of a CGI-like directive.
///
/// # Errors
///
/// Returns an error for anything but one boolean or no argument.
pub fn validate_pass_authorization(
    block: &ServerConfigurationBlock,
) -> Result<(), ConfigurationValidationError> {
    for entry in block
        .directives
        .get(PASS_AUTHORIZATION)
        .into_iter()
        .flatten()
    {
        let is_usable = matches!(
            entry.args.as_slice(),
            [] | [ServerConfigurationValue::Boolean(_, _)]
        );
        if !is_usable {
            return Err(ConfigurationValidationError::from(
                "Invalid `pass_authorization`: expected `true`, `false` or no argument",
            )
            .with_span(entry_span(entry)));
        }
    }
    Ok(())
}

/// Whether `text` is an extension with its dot, as in `.php`, that a file name can end with.
#[must_use]
pub fn is_extension(text: &str) -> bool {
    text.strip_prefix('.')
        .is_some_and(|name| !name.is_empty() && !name.contains(['.', '/']))
}

/// Checks each `extension` in the block of a CGI-like directive.
///
/// # Errors
///
/// Returns an error for one without an argument, and for an argument that no file matches.
pub fn validate_extensions(
    block: &ServerConfigurationBlock,
) -> Result<(), ConfigurationValidationError> {
    for entry in block.directives.get("extension").into_iter().flatten() {
        let is_usable = !entry.args.is_empty()
            && entry
                .args
                .iter()
                .all(|value| value.as_str().is_some_and(is_extension));
        if !is_usable {
            return Err(ConfigurationValidationError::from(
                "Invalid `extension`: expected one or more extensions with a dot at the start and no other one, such as \".php\"",
            )
            .with_span(entry_span(entry)));
        }
    }
    Ok(())
}

/// Removes the credentials that are not for the program (RFC 3875 sections 4.1.18 and 9.2).
///
/// These are the ones for a proxy, and the `Authorization` with which Ferric authenticated the
/// request. Without such a login, `Authorization` stays, because many applications check it
/// themselves.
pub fn remove_credentials(ctx: &HttpContext, headers: &mut HeaderMap, passes_authorization: bool) {
    headers.remove(PROXY_AUTHORIZATION);
    if !passes_authorization && ctx.get::<AcceptedCredentials>() == Some(&AUTHORIZATION) {
        headers.remove(AUTHORIZATION);
    }
}

/// Makes sure that a request with a body has a `Content-Length`, which a CGI-like program needs
/// as its `CONTENT_LENGTH` (RFC 3875 section 4.1.2).
///
/// If the client did not send one, this reads a body of up to `limit` bytes into the memory.
/// Returns `None` after answering with a 411 when the body is longer, or with a 400 when it
/// breaks off.
pub async fn with_content_length(
    ctx: &mut HttpContext,
    request: HttpRequest,
    limit: usize,
) -> Option<HttpRequest> {
    // What follows CONNECT is a tunnel and not a body.
    if request.headers().contains_key(CONTENT_LENGTH) || request.method() == http::Method::CONNECT {
        return Some(request);
    }
    let (mut parts, mut body) = request.into_parts();
    let mut content = BytesMut::new();
    while let Some(frame) = body.frame().await {
        let Ok(frame) = frame else {
            ctx.res = Some(HttpResponse::BuiltinError(400, None));
            return None;
        };
        let Ok(data) = frame.into_data() else {
            continue;
        };
        if data.len() > limit.saturating_sub(content.len()) {
            ctx.res = Some(HttpResponse::BuiltinError(411, None));
            return None;
        }
        content.extend_from_slice(&data);
    }
    parts.headers.remove(TRANSFER_ENCODING);
    if !content.is_empty() {
        parts
            .headers
            .insert(CONTENT_LENGTH, HeaderValue::from(content.len()));
    }
    let body = Full::new(content.freeze())
        .map_err(|never| match never {})
        .boxed_unsync();
    Some(HttpRequest::from_parts(parts, body))
}

/// Removes the request headers that a CGI-like program cannot tell apart from others.
///
/// A CGI variable name keeps the letters and digits of a header name and turns every
/// other character into `_` (RFC 3875 section 4.1.18), so `Remote_User` and `Remote.User`
/// would reach the program as the `HTTP_REMOTE_USER` of a trusted `Remote-User`. `Proxy`
/// would become `HTTP_PROXY`, which HTTP clients read as their proxy (httpoxy).
pub fn remove_ambiguous_headers(headers: &mut HeaderMap) {
    let ambiguous: Vec<HeaderName> = headers
        .keys()
        .filter(|name| {
            *name == "proxy"
                || !name
                    .as_str()
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
        .cloned()
        .collect();
    for name in ambiguous {
        headers.remove(name);
    }
}

/// Removes the request headers whose variable is in `variables`, the names of the variables that
/// the configuration sets.
///
/// Otherwise the client's value would be appended to the configured one, or replace it.
pub fn remove_overridden_headers<'a>(
    headers: &mut HeaderMap,
    variables: impl IntoIterator<Item = &'a String>,
) {
    for variable in variables {
        let name = variable.to_ascii_lowercase().replace('_', "-");
        // Only these two variables have no `HTTP_` prefix (RFC 3875 section 4.1).
        let header = match name.as_str() {
            "content-length" | "content-type" => name.as_str(),
            _ => match name.strip_prefix("http-") {
                Some("content-length" | "content-type") | None => continue,
                Some(header) => header,
            },
        };
        headers.remove(header);
    }
}

/// Whether a program that reads headers as CGI variables takes `name` for the header `other`,
/// such as `X_Auth_User` for `x-auth-user`.
///
/// Application servers behind an HTTP proxy often use these names too (WSGI, Rack, PHP).
#[must_use]
pub fn reads_as(name: &HeaderName, other: &str) -> bool {
    let normalize = |byte: u8| {
        if byte.is_ascii_alphanumeric() {
            byte.to_ascii_lowercase()
        } else {
            b'_'
        }
    };
    let name = name.as_str().bytes().map(normalize);
    name.eq(other.bytes().map(normalize))
}

/// `PATH_INFO` for an application that answers every path itself: the whole path, decoded (RFC 3875
/// section 4.1.5).
///
/// Bytes that are not UTF-8 become U+FFFD. Empty for a request target without a path.
#[must_use]
pub fn whole_path_info(uri: &http::Uri) -> String {
    let path = uri.path();
    if path.starts_with('/') {
        decode_path(path)
    } else {
        String::new()
    }
}

/// `SERVER_NAME` (RFC 3875 section 4.1.14): the host that the client asked for, without the
/// port, or the address it connected to when the request has no usable `Host` header.
#[must_use]
pub fn server_name(ctx: &HttpContext, headers: &HeaderMap) -> Option<String> {
    headers
        .get(http::header::HOST)
        .and_then(|host| Authority::try_from(host.as_bytes()).ok())
        .map(|authority| authority.host().to_owned())
        .filter(|host| !host.is_empty())
        .or_else(|| {
            ctx.local_address
                .map(|address| match address.ip().to_canonical() {
                    IpAddr::V4(ip) => ip.to_string(),
                    IpAddr::V6(ip) => format!("[{ip}]"),
                })
        })
}

#[cfg(test)]
mod tests {
    use http::HeaderValue;

    use super::*;

    // Requirement: a limit that cannot be applied is refused, and never replaced silently.
    #[test]
    fn unusable_request_buffers_are_refused() {
        use ServerConfigurationValue::{Boolean, Number, String as Text};
        use ferric_core::config::ServerConfigurationDirectiveEntry;

        for (args, expected) in [
            (vec![Number(0, None)], Some(0)),
            (vec![Number(5000, None)], Some(5000)),
            (vec![Number(-1, None)], None),
            (vec![Boolean(false, None)], None),
            (vec![Text("1M".to_string(), None)], None),
            (vec![Number(1, None), Number(2, None)], None),
            (vec![], None),
        ] {
            let case = format!("{args:?}");
            let entry = ServerConfigurationDirectiveEntry {
                args,
                children: None,
                span: None,
            };
            let block = ServerConfigurationBlock {
                directives: std::sync::Arc::new(
                    std::iter::once((REQUEST_BUFFER.to_string(), vec![entry])).collect(),
                ),
                ..Default::default()
            };
            assert_eq!(
                validate_request_buffer(&block).is_ok(),
                expected.is_some(),
                "{case}"
            );
            if let Some(expected) = expected {
                assert_eq!(request_buffer(Some(&block)), expected, "{case}");
            }
        }
        assert_eq!(request_buffer(None), DEFAULT_REQUEST_BUFFER);
    }

    // Requirement: an extension that would match no file is refused.
    #[test]
    fn extensions_start_with_their_only_dot() {
        for (text, expected) in [
            (".php", true),
            (".PHP5", true),
            ("php", false),
            (".", false),
            (".tar.gz", false),
            ("", false),
        ] {
            assert_eq!(is_extension(text), expected, "{text:?}");
        }
    }

    // Requirement: a value that is no boolean is refused, because it would turn the directive on.
    #[test]
    fn pass_authorization_is_a_boolean() {
        use ServerConfigurationValue::{Boolean, String as Text};
        use ferric_core::config::ServerConfigurationDirectiveEntry;

        for (args, expected) in [
            (vec![], Some(true)),
            (vec![Boolean(true, None)], Some(true)),
            (vec![Boolean(false, None)], Some(false)),
            (vec![Text("no".to_string(), None)], None),
            (vec![Boolean(false, None), Boolean(false, None)], None),
        ] {
            let case = format!("{args:?}");
            let entry = ServerConfigurationDirectiveEntry {
                args,
                children: None,
                span: None,
            };
            let block = ServerConfigurationBlock {
                directives: std::sync::Arc::new(
                    std::iter::once((PASS_AUTHORIZATION.to_string(), vec![entry])).collect(),
                ),
                ..Default::default()
            };
            assert_eq!(
                validate_pass_authorization(&block).is_ok(),
                expected.is_some(),
                "{case}"
            );
            if let Some(expected) = expected {
                assert_eq!(passes_authorization(Some(&block)), expected, "{case}");
            }
        }
        assert!(!passes_authorization(None));
    }

    // Requirement: RFC 3875 section 4.1.18, a program does not get the credentials that Ferric
    // checked itself. It gets those that only it can check.
    #[test]
    fn credentials_for_ferric_do_not_reach_the_program() {
        for (accepted, passes_authorization, stays) in [
            (None, false, true),
            (Some(PROXY_AUTHORIZATION), false, true),
            (Some(AUTHORIZATION), false, false),
            (Some(AUTHORIZATION), true, true),
        ] {
            let mut ctx = HttpContext::default();
            if let Some(header) = accepted.clone() {
                ctx.insert::<AcceptedCredentials>(header);
            }
            let mut headers = HeaderMap::new();
            for name in [AUTHORIZATION, PROXY_AUTHORIZATION] {
                headers.append(name.clone(), HeaderValue::from_static("Basic YTpi"));
                headers.append(name, HeaderValue::from_static("Basic YTpj"));
            }
            remove_credentials(&ctx, &mut headers, passes_authorization);
            assert_eq!(headers.contains_key(AUTHORIZATION), stays, "{accepted:?}");
            assert!(!headers.contains_key(PROXY_AUTHORIZATION), "{accepted:?}");
        }
    }

    #[test]
    fn only_names_of_letters_digits_and_hyphens_stay() {
        let mut headers = HeaderMap::new();
        for name in [
            "remote-user",
            "remote_user",
            "remote.user",
            "remote~user",
            "_x",
            "proxy",
            "proxy-authorization",
            "x-2",
        ] {
            headers.append(name, HeaderValue::from_static("a"));
            headers.append(name, HeaderValue::from_static("b"));
        }
        remove_ambiguous_headers(&mut headers);
        let mut names: Vec<_> = headers.keys().map(HeaderName::as_str).collect();
        names.sort_unstable();
        assert_eq!(names, ["proxy-authorization", "remote-user", "x-2"]);
        assert_eq!(headers.get_all("remote-user").iter().count(), 2);
    }

    #[test]
    fn configured_variables_replace_request_headers() {
        let mut headers = HeaderMap::new();
        for name in ["x-foo", "x-bar", "foo", "content-type", "content-length"] {
            headers.append(name, HeaderValue::from_static("a"));
            headers.append(name, HeaderValue::from_static("b"));
        }
        let variables = [
            "HTTP_X_FOO",
            "FOO",
            "content_type",
            "HTTP_CONTENT_LENGTH",
            "HTTP_NOT A HEADER",
        ]
        .map(str::to_string);
        remove_overridden_headers(&mut headers, &variables);
        let mut names: Vec<_> = headers.keys().map(HeaderName::as_str).collect();
        names.sort_unstable();
        assert_eq!(names, ["content-length", "foo", "x-bar"]);
    }

    #[test]
    fn only_names_with_the_same_letters_and_digits_read_alike() {
        for (name, is_same) in [
            ("x-auth-user", true),
            ("x_auth.user", true),
            ("x~auth-user", true),
            ("xauth-user", false),
            ("x-auth-user-", false),
            ("x-auth-users", false),
        ] {
            let name = HeaderName::from_static(name);
            assert_eq!(reads_as(&name, "X-Auth-User"), is_same, "{name}");
        }
    }

    // Requirement: RFC 3875 section 4.1.5, `PATH_INFO` is not URL-encoded and starts with a slash
    // unless it is empty.
    #[test]
    fn the_whole_path_is_decoded() {
        for (uri, path_info) in [
            ("/", "/"),
            ("/app/users?a=%20", "/app/users"),
            ("/caf%C3%A9/a%20b%2Fc%3F", "/caf\u{e9}/a b/c?"),
            ("/%2Fadmin", "/admin"),
            ("/%FF", "/\u{fffd}"),
            ("http://a.example/b", "/b"),
            ("*", ""),
            ("a.example:443", ""),
        ] {
            assert_eq!(whole_path_info(&uri.parse().unwrap()), path_info, "{uri}");
        }
    }

    #[test]
    fn server_name_is_the_requested_host_without_the_port() {
        let mut ctx = HttpContext {
            hostname: Some("*.example.com".to_string()),
            local_address: Some("[::ffff:192.0.2.1]:8080".parse().unwrap()),
            ..Default::default()
        };
        for (host, name) in [
            (Some("a.example.com"), "a.example.com"),
            (Some("a.example.com:8080"), "a.example.com"),
            (Some("[2001:db8::1]:8080"), "[2001:db8::1]"),
            (Some(""), "192.0.2.1"),
            (Some("a b"), "192.0.2.1"),
            (Some(":80"), "192.0.2.1"),
            (None, "192.0.2.1"),
        ] {
            let mut headers = HeaderMap::new();
            if let Some(host) = host {
                headers.insert(http::header::HOST, HeaderValue::from_static(host));
            }
            assert_eq!(
                server_name(&ctx, &headers).as_deref(),
                Some(name),
                "{host:?}"
            );
        }
        ctx.local_address = Some("[2001:db8::2]:80".parse().unwrap());
        assert_eq!(
            server_name(&ctx, &HeaderMap::new()).as_deref(),
            Some("[2001:db8::2]")
        );
        ctx.local_address = None;
        assert_eq!(server_name(&ctx, &HeaderMap::new()), None);
    }
}
