//! HTTP variable resolution for templates and access logs.
//!
//! This module provides the [`resolve_variable`] function and the
//! [`var`] constants module. Variables are resolved from the HTTP
//! request, configuration, and per-request state stored in
//! [`HttpContext`].

use std::borrow::Cow;
use std::fmt;

use ferric_core::config::{
    ServerConfigurationInterpolatedStringPart, ServerConfigurationValue, Variables,
};

use crate::HttpContext;
use crate::trace_context::TraceContextKey;

/// Variable name constants for use in templates and access logs.
///
/// These constants avoid magic strings throughout the codebase and
/// serve as the canonical reference for supported variable names.
pub mod var {
    /// The HTTP request method (e.g. `"GET"`, `"POST"`).
    pub const REQUEST_METHOD: &str = "request.method";
    /// The URI path component (e.g. `"/index.html"`).
    pub const REQUEST_URI_PATH: &str = "request.uri.path";
    /// The URI query string component (without leading `?`).
    pub const REQUEST_URI_QUERY: &str = "request.uri.query";
    /// The full URI path and query (e.g. `"/index.html?q=1"`).
    pub const REQUEST_URI: &str = "request.uri";
    /// The HTTP version string (e.g. `"HTTP/1.1"`, `"HTTP/2.0"`).
    pub const REQUEST_VERSION: &str = "request.version";
    /// The `Host` header value.
    pub const REQUEST_HOST: &str = "request.host";
    /// The request scheme: `"http"` or `"https"`.
    pub const REQUEST_SCHEME: &str = "request.scheme";
    /// Path info appended after a script filename (e.g. `"/test"` in `"/index.php/test"`).
    pub const REQUEST_PATH_INFO: &str = "request.path_info";
    /// Prefix for header variables: `request.header.<name>`. The name is
    /// case-insensitive, and `_` in it stands for `-`.
    pub const REQUEST_HEADER_PREFIX: &str = "request.header.";
    /// Prefix for query parameter variables: `request.uri.query.<name>`.
    pub const REQUEST_URI_QUERY_PREFIX: &str = "request.uri.query.";
    /// Prefix for cookie variables: `request.cookie.<name>`.
    pub const REQUEST_COOKIE_PREFIX: &str = "request.cookie.";
    /// The server's local IP address.
    pub const SERVER_IP: &str = "server.ip";
    /// The server's local port number.
    pub const SERVER_PORT: &str = "server.port";
    /// The remote client's IP address.
    pub const REMOTE_IP: &str = "remote.ip";
    /// The remote client's port number.
    pub const REMOTE_PORT: &str = "remote.port";
    /// The authenticated username (if authentication is enabled).
    pub const AUTH_USER: &str = "auth.user";
    /// The current W3C trace ID (32 hex chars).
    pub const TRACE_ID: &str = "trace.id";
    /// The current W3C span ID (16 hex chars).
    pub const TRACE_SPANID: &str = "trace.spanid";
    /// The client certificate Common Name (mTLS only).
    #[cfg(feature = "mtls")]
    pub const MTLS_CN: &str = "mtls.cn";
}

/// Canonicalize an IP address: convert IPv4-mapped IPv6 (`::ffff:x.x.x.x`) to IPv4.
#[inline]
#[must_use]
pub fn canonicalize_ip(ip: std::net::IpAddr) -> String {
    ip.to_canonical().to_string()
}

/// Decodes a path for conditions and applications.
///
/// Decoding `%2F` can put two slashes next to each other, as in `/%2Fadmin`.
/// Routing and files treat them as one, so a condition has to see one as well.
/// Bytes that are not UTF-8 become U+FFFD instead of leaving the whole path
/// encoded.
pub(crate) fn decode_path(path: &str) -> String {
    let bytes = urlencoding::decode_binary(path.as_bytes());
    let mut decoded = String::with_capacity(bytes.len());
    for character in String::from_utf8_lossy(&bytes).chars() {
        if character != '/' || !decoded.ends_with('/') {
            decoded.push(character);
        }
    }
    decoded
}

/// The query of the URI before any rewriting, empty when the URI has none.
fn original_query(ctx: &HttpContext) -> Option<&str> {
    ctx.original_uri
        .as_ref()
        .or_else(|| ctx.req.as_ref().map(http::Request::uri))
        .map(|uri| uri.query().unwrap_or(""))
}

/// Resolves `request.uri.query.<name>`: the last value of that query
/// parameter, URL-decoded.
fn resolve_query_param(query_param: &str, ctx: &HttpContext) -> Option<String> {
    original_query(ctx).and_then(|query_string| {
        query_string
            .split('&')
            // Use last value, not first (this is standard when
            // multiple values are present, but only one is supported)
            .rev()
            .find_map(|p| {
                // W3 URI spec and RFC 3986 state that query parameter names are
                // case-sensitive.
                //
                // BUT, query parameter names can be URL-encoded, so handle that too.
                let (name, value) = p.split_once('=')?;
                urlencoding::decode(name)
                    .is_ok_and(|name| name == query_param)
                    .then_some(value)
            })
            .and_then(|value| urlencoding::decode(value).ok())
            .map(Cow::into_owned)
    })
}

/// Resolves `request.cookie.<name>`: the last value of that cookie,
/// URL-decoded.
fn resolve_cookie(cookie_name: &str, ctx: &HttpContext) -> Option<String> {
    let cookie_header = ctx
        .req
        .as_ref()
        .and_then(|r| r.headers().get(http::header::COOKIE))
        .and_then(|v| v.to_str().ok());
    cookie_header.and_then(|cookie_header| {
        cookie_header
            .split(';')
            // Use last value, not first (this is RFC 6265-standard when
            // multiple values are present, but only one is supported)
            .rev()
            .map(str::trim)
            .find_map(|p| {
                let (name, value) = p.split_once('=')?;
                urlencoding::decode(name)
                    .is_ok_and(|name| name == cookie_name)
                    .then_some(value)
            })
            // Server-side frameworks typically decode URL-encoded cookie values,
            // so do the same here.
            .and_then(|value| urlencoding::decode(value).ok())
            .map(Cow::into_owned)
    })
}

/// A built-in variable, parsed from its name.
#[derive(Clone, Copy)]
enum BuiltinVariable<'a> {
    RequestMethod,
    RequestUriPath,
    RequestUriQuery,
    RequestUri,
    RequestVersion,
    RequestHost,
    RequestScheme,
    RequestPathInfo,
    ServerIp,
    ServerPort,
    RemoteIp,
    RemotePort,
    AuthUser,
    TraceId,
    TraceSpanId,
    #[cfg(feature = "mtls")]
    MtlsCn,
    /// The part of the name after [`var::REQUEST_URI_QUERY_PREFIX`].
    QueryParameter(&'a str),
    /// The part of the name after [`var::REQUEST_COOKIE_PREFIX`].
    Cookie(&'a str),
    /// The part of the name after [`var::REQUEST_HEADER_PREFIX`].
    Header(&'a str),
}

impl<'a> BuiltinVariable<'a> {
    fn parse(name: &'a str) -> Option<Self> {
        Some(match name {
            var::REQUEST_METHOD => Self::RequestMethod,
            var::REQUEST_URI_PATH => Self::RequestUriPath,
            var::REQUEST_URI_QUERY => Self::RequestUriQuery,
            var::REQUEST_URI => Self::RequestUri,
            var::REQUEST_VERSION => Self::RequestVersion,
            var::REQUEST_HOST => Self::RequestHost,
            var::REQUEST_SCHEME => Self::RequestScheme,
            var::REQUEST_PATH_INFO => Self::RequestPathInfo,
            var::SERVER_IP => Self::ServerIp,
            var::SERVER_PORT => Self::ServerPort,
            var::REMOTE_IP => Self::RemoteIp,
            var::REMOTE_PORT => Self::RemotePort,
            var::AUTH_USER => Self::AuthUser,
            var::TRACE_ID => Self::TraceId,
            var::TRACE_SPANID => Self::TraceSpanId,
            #[cfg(feature = "mtls")]
            var::MTLS_CN => Self::MtlsCn,
            _ => {
                return name
                    .strip_prefix(var::REQUEST_URI_QUERY_PREFIX)
                    .map(Self::QueryParameter)
                    .or_else(|| {
                        name.strip_prefix(var::REQUEST_COOKIE_PREFIX)
                            .map(Self::Cookie)
                    })
                    .or_else(|| {
                        name.strip_prefix(var::REQUEST_HEADER_PREFIX)
                            .map(Self::Header)
                    });
            }
        })
    }
}

/// Whether [`resolve_variable`] has a built-in variable of this name.
#[must_use]
pub fn is_variable_name(name: &str) -> bool {
    match BuiltinVariable::parse(name) {
        None => false,
        Some(
            BuiltinVariable::QueryParameter(name)
            | BuiltinVariable::Cookie(name)
            | BuiltinVariable::Header(name),
        ) => !name.is_empty(),
        Some(
            BuiltinVariable::RequestMethod
            | BuiltinVariable::RequestUriPath
            | BuiltinVariable::RequestUriQuery
            | BuiltinVariable::RequestUri
            | BuiltinVariable::RequestVersion
            | BuiltinVariable::RequestHost
            | BuiltinVariable::RequestScheme
            | BuiltinVariable::RequestPathInfo
            | BuiltinVariable::ServerIp
            | BuiltinVariable::ServerPort
            | BuiltinVariable::RemoteIp
            | BuiltinVariable::RemotePort
            | BuiltinVariable::AuthUser
            | BuiltinVariable::TraceId
            | BuiltinVariable::TraceSpanId,
        ) => true,
        #[cfg(feature = "mtls")]
        Some(BuiltinVariable::MtlsCn) => true,
    }
}

/// The first parts of the names that are kept for built-in variables.
const BUILT_IN_NAMESPACES: [&str; 7] = [
    "request", "server", "remote", "auth", "trace", "mtls", "env",
];

/// Why a directive cannot use a variable name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InvalidVariableName {
    /// The name looks like a built-in one, such as `request.path`, but no variable has it.
    Unknown(String),
    /// Only Ferric gives variables with such names a value.
    BuiltIn(String),
    /// `{{...}}` cannot have this name.
    Malformed(String),
    /// The name has variables, or is not text.
    NotConstant,
    /// A source that is not text.
    NotText,
}

impl fmt::Display for InvalidVariableName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unknown(name) => write!(f, "there is no variable `{name}`"),
            Self::BuiltIn(name) => write!(
                f,
                "`{name}` cannot be set, because names that start with `{}.` are built in",
                BUILT_IN_NAMESPACES.join(".`, `")
            ),
            Self::Malformed(name) => write!(
                f,
                "`{}` is not a variable name, which starts with a letter and has letters, digits, `_`, `-` and single dots",
                name.escape_debug()
            ),
            Self::NotConstant => f.write_str("the name must be a string without variables"),
            Self::NotText => f.write_str("it must be a string"),
        }
    }
}

impl std::error::Error for InvalidVariableName {}

fn is_in_built_in_namespace(name: &str) -> bool {
    let namespace = name.split('.').next().unwrap_or(name);
    BUILT_IN_NAMESPACES.contains(&namespace)
}

/// Checks the name of a variable that a directive sets.
///
/// # Errors
///
/// Returns an error for a name that nothing could read.
pub fn check_custom_name(name: &ServerConfigurationValue) -> Result<(), InvalidVariableName> {
    let name = name.as_str().ok_or(InvalidVariableName::NotConstant)?;
    let is_well_formed = name.starts_with(char::is_alphabetic)
        && name.split('.').all(|part| {
            !part.is_empty()
                && part
                    .chars()
                    .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-'))
        });
    if !is_well_formed {
        return Err(InvalidVariableName::Malformed(name.to_string()));
    }
    if is_in_built_in_namespace(name) {
        return Err(InvalidVariableName::BuiltIn(name.to_string()));
    }
    Ok(())
}

/// Checks a value that [`resolve_source`] reads.
///
/// # Errors
///
/// Returns an error if it is not a string, or names a variable that cannot exist.
pub fn check_source(source: &ServerConfigurationValue) -> Result<(), InvalidVariableName> {
    let check_name = |name: &str| {
        if is_in_built_in_namespace(name) && !is_variable_name(name) {
            Err(InvalidVariableName::Unknown(name.to_string()))
        } else {
            Ok(())
        }
    };
    match source {
        ServerConfigurationValue::String(name, _) => check_name(name),
        ServerConfigurationValue::InterpolatedString(parts, _) => {
            parts.iter().try_for_each(|part| match part {
                ServerConfigurationInterpolatedStringPart::Variable(name)
                    if !name.starts_with("env.") =>
                {
                    check_name(name)
                }
                ServerConfigurationInterpolatedStringPart::Variable(_)
                | ServerConfigurationInterpolatedStringPart::String(_) => Ok(()),
            })
        }
        ServerConfigurationValue::Number(..)
        | ServerConfigurationValue::Float(..)
        | ServerConfigurationValue::Boolean(..) => Err(InvalidVariableName::NotText),
    }
}

/// The text of a source argument: the value of the variable that a plain string names, or an
/// interpolated string. `None` if the variable has no value.
pub fn resolve_source(
    source: &ServerConfigurationValue,
    variables: &impl Variables,
) -> Option<String> {
    source.as_str().map_or_else(
        || source.as_string_with_interpolations(variables),
        |name| variables.resolve(name),
    )
}

/// Resolve a variable by name from the HTTP context.
///
/// `request.path_info` and every name that is not in [`var`] come from
/// `ctx.variables`.
pub fn resolve_variable(name: &str, ctx: &HttpContext) -> Option<String> {
    let Some(variable) = BuiltinVariable::parse(name) else {
        return ctx.variables.get(name).cloned();
    };
    match variable {
        BuiltinVariable::RequestMethod => ctx.req.as_ref().map(|r| r.method().to_string()),
        BuiltinVariable::RequestUriPath => ctx
            .routing_uri
            .as_ref()
            .or(ctx.original_uri.as_ref())
            .map(http::Uri::path)
            .or_else(|| ctx.req.as_ref().map(|r| r.uri().path()))
            .map(decode_path),
        BuiltinVariable::RequestUriQuery => original_query(ctx).map(str::to_string),
        BuiltinVariable::RequestUri => ctx
            .original_uri
            .as_ref()
            .map(|u| {
                u.path_and_query()
                    .map_or_else(|| u.path().to_string(), std::string::ToString::to_string)
            })
            .or_else(|| ctx.req.as_ref().map(|r| r.uri().to_string())),
        BuiltinVariable::RequestVersion => ctx.req.as_ref().map(|r| match r.version() {
            http::Version::HTTP_09 => "HTTP/0.9".to_string(),
            http::Version::HTTP_10 => "HTTP/1.0".to_string(),
            http::Version::HTTP_11 => "HTTP/1.1".to_string(),
            http::Version::HTTP_2 => "HTTP/2.0".to_string(),
            http::Version::HTTP_3 => "HTTP/3.0".to_string(),
            _ => "unknown".to_string(),
        }),
        BuiltinVariable::RequestHost => Some(ctx.hostname.clone().unwrap_or_default()),
        BuiltinVariable::RequestScheme => {
            Some(if ctx.encrypted { "https" } else { "http" }.to_string())
        }
        BuiltinVariable::ServerIp => Some(
            ctx.local_address
                .map_or_default(|addr| canonicalize_ip(addr.ip())),
        ),
        BuiltinVariable::ServerPort => Some(
            ctx.local_address
                .map_or_default(|addr| addr.port().to_string()),
        ),
        BuiltinVariable::RemoteIp => Some(
            ctx.remote_address
                .map_or_default(|addr| canonicalize_ip(addr.ip())),
        ),
        BuiltinVariable::RemotePort => Some(
            ctx.remote_address
                .map_or_default(|addr| addr.port().to_string()),
        ),
        BuiltinVariable::AuthUser => Some(ctx.auth_user.clone().unwrap_or_default()),
        BuiltinVariable::TraceId => Some(
            ctx.get::<TraceContextKey>()
                .map_or_default(|trace_context| trace_context.trace_id.to_string()),
        ),
        BuiltinVariable::TraceSpanId => Some(
            ctx.get::<TraceContextKey>()
                .map_or_default(|trace_context| trace_context.span_id.to_string()),
        ),
        #[cfg(feature = "mtls")]
        BuiltinVariable::MtlsCn => Some(
            ctx.get::<crate::mtls::MtlsCertificates>()
                .and_then(crate::mtls::MtlsCertificates::common_name)
                .unwrap_or_default(),
        ),
        BuiltinVariable::RequestPathInfo => ctx.variables.get(var::REQUEST_PATH_INFO).cloned(),
        BuiltinVariable::QueryParameter(name) => resolve_query_param(name, ctx),
        BuiltinVariable::Cookie(name) => resolve_cookie(name, ctx),
        BuiltinVariable::Header(name) => {
            let header_name = name.to_ascii_lowercase().replace('_', "-");
            ctx.req
                .as_ref()
                .and_then(|r| r.headers().get(&header_name))
                .and_then(|v| v.to_str().ok())
                .map(std::string::ToString::to_string)
        }
    }
}

#[cfg(test)]
mod tests {
    use http_body_util::{BodyExt, Empty};

    use super::*;

    fn context(uri: &str, cookie: &str) -> HttpContext {
        let mut request = http::Request::new(
            Empty::<bytes::Bytes>::new()
                .map_err(|never| match never {})
                .boxed_unsync(),
        );
        *request.uri_mut() = uri.parse().unwrap();
        request
            .headers_mut()
            .insert(http::header::COOKIE, cookie.parse().unwrap());
        HttpContext {
            req: Some(request),
            ..HttpContext::default()
        }
    }

    // Requirement: a condition that compares with the text of a built-in name
    // is probably a mistake, so each built-in name is recognised, and the ones
    // with a name part only when that part is there.
    #[test]
    fn built_in_names_are_recognised() {
        for name in [
            var::REQUEST_METHOD,
            var::REQUEST_URI_PATH,
            var::REQUEST_URI_QUERY,
            var::REQUEST_URI,
            var::REQUEST_VERSION,
            var::REQUEST_HOST,
            var::REQUEST_SCHEME,
            var::REQUEST_PATH_INFO,
            var::SERVER_IP,
            var::SERVER_PORT,
            var::REMOTE_IP,
            var::REMOTE_PORT,
            var::AUTH_USER,
            var::TRACE_ID,
            var::TRACE_SPANID,
            "request.header.host",
            "request.uri.query.a",
            "request.cookie.a",
        ] {
            assert!(is_variable_name(name), "{name}");
        }
        for name in [
            "",
            "request",
            "request.header.",
            "request.uri.query.",
            "request.cookie.",
            "custom",
        ] {
            assert!(!is_variable_name(name), "{name}");
        }
        assert_eq!(is_variable_name("mtls.cn"), cfg!(feature = "mtls"));
    }

    // Requirement: a directive that sets a variable cannot name one that Ferric sets, or one
    // that `{{...}}` cannot read, as the value would be lost.
    #[test]
    fn only_free_names_can_be_set() {
        let check = |name: &str| {
            check_custom_name(&ServerConfigurationValue::String(name.to_string(), None))
        };
        for name in [
            "category",
            "canary.variant",
            "is-new_1",
            "größe",
            "requests",
        ] {
            assert_eq!(check(name), Ok(()));
        }
        for name in ["request.host", "request.path", "remote", "env.HOME"] {
            assert_eq!(
                check(name),
                Err(InvalidVariableName::BuiltIn(name.to_string()))
            );
        }
        for name in ["", "1a", "a b", "a..b", ".a", "a.", "*", "a}"] {
            assert_eq!(
                check(name),
                Err(InvalidVariableName::Malformed(name.to_string()))
            );
        }
    }

    // Requirement: a name that is probably a typing error is reported when the configuration
    // loads. Other names can come from `set_var`, `map` or `canary`.
    #[test]
    fn unknown_built_in_names_are_not_a_source() {
        let plain = |name: &str| ServerConfigurationValue::String(name.to_string(), None);
        let interpolated = |name: &str| {
            let part = ServerConfigurationInterpolatedStringPart::Variable(name.to_string());
            ServerConfigurationValue::InterpolatedString(vec![part], None)
        };
        for name in ["request.uri.path", "request.header.x_any", "category"] {
            assert_eq!(check_source(&plain(name)), Ok(()));
            assert_eq!(check_source(&interpolated(name)), Ok(()));
        }
        for name in ["request.path", "remote.address", "request.header."] {
            let error = Err(InvalidVariableName::Unknown(name.to_string()));
            assert_eq!(check_source(&plain(name)), error);
            assert_eq!(check_source(&interpolated(name)), error);
        }
        assert_eq!(check_source(&interpolated("env.HOME")), Ok(()));
        assert!(check_source(&plain("env.HOME")).is_err());
        let number = ServerConfigurationValue::Number(1, None);
        assert_eq!(check_source(&number), Err(InvalidVariableName::NotText));
    }

    #[test]
    fn names_that_are_not_built_in_and_path_info_come_from_the_context() {
        let mut ctx = context("/", "");
        for name in ["custom", var::REQUEST_PATH_INFO] {
            assert_eq!(resolve_variable(name, &ctx), None);
            ctx.variables.insert(name.to_string(), "/x".to_string());
            assert_eq!(resolve_variable(name, &ctx).as_deref(), Some("/x"));
        }
    }

    #[test]
    fn trace_variables_are_the_hex_ids_or_empty() {
        let mut ctx = context("/", "");
        assert_eq!(resolve_variable("trace.id", &ctx).as_deref(), Some(""));
        assert_eq!(resolve_variable("trace.spanid", &ctx).as_deref(), Some(""));

        ctx.insert::<TraceContextKey>(
            crate::trace_context::parse_traceparent(
                "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            )
            .unwrap(),
        );
        assert_eq!(
            resolve_variable("trace.id", &ctx).as_deref(),
            Some("4bf92f3577b34da6a3ce929d0e0e4736")
        );
        assert_eq!(
            resolve_variable("trace.spanid", &ctx).as_deref(),
            Some("00f067aa0ba902b7")
        );
    }

    // Requirement: the prefix of a variable name counts once, so a parameter,
    // cookie or header whose own name starts with it is found by that name.
    #[test]
    fn a_name_that_repeats_the_prefix_is_looked_up_whole() {
        let mut ctx = context("/?request.uri.query.a=1&a=2", "request.cookie.a=1; a=2");
        ctx.req.as_mut().unwrap().headers_mut().extend([
            (
                http::HeaderName::from_static("request.header.a"),
                http::HeaderValue::from_static("1"),
            ),
            (
                http::HeaderName::from_static("a"),
                http::HeaderValue::from_static("2"),
            ),
        ]);
        for prefix in ["request.uri.query.", "request.cookie.", "request.header."] {
            for (name, expected) in [(format!("{prefix}a"), "1"), ("a".to_string(), "2")] {
                assert_eq!(
                    resolve_variable(&format!("{prefix}{name}"), &ctx).as_deref(),
                    Some(expected),
                    "{prefix}{name}"
                );
            }
        }
    }

    // Requirement: names and values are URL-decoded, the last value counts, and
    // an entry without `=` has no value.
    #[test]
    fn query_parameters_and_cookies_resolve_to_their_last_decoded_value() {
        for (pairs, expected) in [
            (&["a=1", "a=2"][..], Some("2")),
            (&["%61=x%20y"], Some("x y")),
            (&["a=1", "a"], Some("1")),
            (&["a"], None),
            (&["a="], Some("")),
            (&["A=1"], None),
            (&["a=1=2", "b=3"], Some("1=2")),
            (&["a=%ff"], None),
        ] {
            let ctx = context(&format!("/?{}", pairs.join("&")), &pairs.join("; "));
            for name in ["request.uri.query.a", "request.cookie.a"] {
                assert_eq!(
                    resolve_variable(name, &ctx).as_deref(),
                    expected,
                    "{name} {pairs:?}"
                );
            }
        }
    }
}
