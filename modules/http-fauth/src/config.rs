//! Configuration parsing for the forwarded authentication module.

use std::str::FromStr;
use std::time::Duration;

use ferric_core::config::{
    ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationValue,
};
use http::Method;
use http::header::HeaderName;

use crate::DEFAULT_IDLE_TIMEOUT;

#[derive(Clone, Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ForwardedAuthConfig {
    pub backend_url: String,
    pub unix_socket: Option<String>,
    pub connection_limit: Option<usize>,
    /// How long a connection can be idle and still take the request
    pub idle_timeout: Duration,
    pub no_verification: bool,
    /// Headers to copy from auth response to original request
    pub copy_headers: Vec<HeaderName>,
    pub intercept_errors: bool,
    /// Headers to add to the auth request (`request_header +Name`)
    pub headers_to_add: Vec<(HeaderName, String)>,
    /// Headers to replace on the auth request (`request_header Name`)
    pub headers_to_replace: Vec<(HeaderName, String)>,
    /// Headers to remove from the auth request (`request_header -Name`)
    pub headers_to_remove: Vec<HeaderName>,
    pub append_uri: bool,
    pub method: Method,
}

enum RequestHeaderEdit {
    Add(HeaderName, String),
    Replace(HeaderName, String),
    Remove(HeaderName),
}

/// The name argument of a `request_header` entry: `+Name` appends, `-Name` removes, and a bare
/// `Name` replaces.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum RequestHeaderSpec<'spec> {
    Add(&'spec str),
    Replace(&'spec str),
    Remove(&'spec str),
}

/// A `request_header` or `copy` name that is not a valid HTTP header name.
#[derive(Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct InvalidHeaderName {
    name: String,
    source: http::header::InvalidHeaderName,
}

impl std::fmt::Display for InvalidHeaderName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Invalid header name '{}': {}", self.name, self.source)
    }
}

impl std::error::Error for InvalidHeaderName {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

impl<'spec> RequestHeaderSpec<'spec> {
    pub(crate) fn parse(spec: &'spec str) -> Self {
        match (spec.strip_prefix('+'), spec.strip_prefix('-')) {
            (Some(name), _) => Self::Add(name),
            (None, Some(name)) => Self::Remove(name),
            (None, None) => Self::Replace(spec),
        }
    }

    pub(crate) const fn name(self) -> &'spec str {
        match self {
            Self::Add(name) | Self::Replace(name) | Self::Remove(name) => name,
        }
    }

    pub(crate) const fn needs_value(self) -> bool {
        match self {
            Self::Add(_) | Self::Replace(_) => true,
            Self::Remove(_) => false,
        }
    }

    /// # Errors
    ///
    /// Returns [`InvalidHeaderName`] when the name is not a valid header name.
    pub(crate) fn header_name(self) -> Result<HeaderName, InvalidHeaderName> {
        parse_header_name(self.name())
    }
}

/// # Errors
///
/// Returns [`InvalidHeaderName`] when the name is not a valid header name.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn parse_header_name(name: &str) -> Result<HeaderName, InvalidHeaderName> {
    HeaderName::from_str(name).map_err(|source| InvalidHeaderName {
        name: name.to_owned(),
        source,
    })
}

/// A `method` that the auth request cannot have.
#[derive(Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct UnusableMethod(String);

impl std::fmt::Display for UnusableMethod {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Invalid `method` - '{}' is not an HTTP method that can ask an auth backend",
            self.0
        )
    }
}

impl std::error::Error for UnusableMethod {}

/// The method of the auth request, in any case. `CONNECT` asks for a tunnel, not about a URL (RFC
/// 9110 section 9.3.6).
///
/// # Errors
///
/// Returns [`UnusableMethod`] for `CONNECT` and for what is no HTTP method.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn parse_method(name: &str) -> Result<Method, UnusableMethod> {
    Method::from_str(&name.to_ascii_uppercase())
        .ok()
        .filter(|method| *method != Method::CONNECT)
        .ok_or_else(|| UnusableMethod(name.to_owned()))
}

fn parse_request_header_entry(
    entry: &ferric_core::config::ServerConfigurationDirectiveEntry,
    ctx: &ferric_http::HttpContext,
) -> Result<RequestHeaderEdit, Box<dyn std::error::Error>> {
    let Some(first_arg) = entry.args.first() else {
        return Err("request_header requires at least one argument".into());
    };

    let first_arg = first_arg
        .as_str()
        .ok_or("request_header name must be a string")?;

    let spec = RequestHeaderSpec::parse(first_arg);
    match spec {
        RequestHeaderSpec::Add(_) => {
            let value = entry
                .args
                .get(1)
                .and_then(|v| v.as_string_with_interpolations(ctx))
                .ok_or("request_header +Name requires a value")?;
            Ok(RequestHeaderEdit::Add(spec.header_name()?, value))
        }
        RequestHeaderSpec::Remove(_) => Ok(RequestHeaderEdit::Remove(spec.header_name()?)),
        RequestHeaderSpec::Replace(_) => {
            let value = entry
                .args
                .get(1)
                .and_then(|v| v.as_string_with_interpolations(ctx))
                .ok_or("request_header Name requires a value")?;
            Ok(RequestHeaderEdit::Replace(spec.header_name()?, value))
        }
    }
}

/// The backends to ask about a request, those of the innermost scope first. Only `auth_to false`
/// turns off the backends of outer scopes. `last` ends the list of its own scope.
///
/// # Errors
///
/// Returns an error when an `auth_to` entry is invalid.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn parse_forwarded_auth_from_context(
    ctx: &ferric_http::HttpContext,
) -> Result<Vec<ForwardedAuthConfig>, Box<dyn std::error::Error>> {
    let block = &ctx.configuration;

    let auth_to_entries = block.get_entries("auth_to", false);
    let mut parsed_auth_to_entries = Vec::with_capacity(auth_to_entries.len());
    let scope_of = |entry: &ServerConfigurationDirectiveEntry| {
        block.layers.iter().position(|layer| {
            layer
                .directives
                .get("auth_to")
                .is_some_and(|entries| entries.iter().any(|own| std::ptr::eq(own, entry)))
        })
    };
    let mut outermost_scope = None;
    let mut ended_scope = None;

    // Entries come innermost scope first.
    for auth_to_entry in auth_to_entries {
        let scope = scope_of(auth_to_entry);
        if outermost_scope.is_some_and(|outermost| outermost != scope) {
            break;
        }
        if let Some(ServerConfigurationValue::Boolean(false, _)) = auth_to_entry.args.first() {
            outermost_scope = Some(scope);
            continue;
        }
        if ended_scope == Some(scope) {
            continue;
        }

        let directive_url = match &auth_to_entry.args.first() {
            Some(ServerConfigurationValue::String(url, _)) => Some(url.clone()),
            Some(url @ ServerConfigurationValue::InterpolatedString(_, _)) => {
                url.as_string_with_interpolations(ctx)
            }
            Some(ServerConfigurationValue::Boolean(..)) | None => None,
            Some(ServerConfigurationValue::Number(..) | ServerConfigurationValue::Float(..)) => {
                return Err("auth_to backend URL must be a string".into());
            }
        };

        let children = auth_to_entry.children.as_ref();
        parsed_auth_to_entries.push(parse_auth_to_block(directive_url, children, ctx)?);

        if children.is_some_and(|block| block.get_flag("last")) {
            ended_scope = Some(scope);
        }
    }

    Ok(parsed_auth_to_entries)
}

fn last_entry_args<'block>(
    block: Option<&'block ServerConfigurationBlock>,
    name: &str,
) -> Option<&'block [ServerConfigurationValue]> {
    block
        .and_then(|block| block.directives.get(name))
        .and_then(|entries| entries.last())
        .map(|entry| entry.args.as_slice())
}

fn first_string_arg(
    block: Option<&ServerConfigurationBlock>,
    name: &str,
    ctx: &ferric_http::HttpContext,
) -> Option<String> {
    last_entry_args(block, name)
        .and_then(<[ServerConfigurationValue]>::first)
        .and_then(|arg| arg.as_string_with_interpolations(ctx))
}

/// The headers that every `auth_to` block in scope lists in `copy`, also of the blocks that
/// `auth_to false` or `last` turns off.
///
/// # Errors
///
/// Returns an error when a `copy` entry is invalid.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn copy_headers_in_scope(
    ctx: &ferric_http::HttpContext,
) -> Result<Vec<HeaderName>, Box<dyn std::error::Error>> {
    let mut names = Vec::new();
    for entry in ctx.configuration.get_entries("auth_to", false) {
        names.extend(parse_copy_headers(entry.children.as_ref())?);
    }
    Ok(names)
}

/// # Errors
///
/// Returns an error when a `copy` entry is not a valid header name.
fn parse_copy_headers(
    children: Option<&ServerConfigurationBlock>,
) -> Result<Vec<HeaderName>, Box<dyn std::error::Error>> {
    let mut copy_headers = Vec::new();
    for entry in children
        .and_then(|block| block.directives.get("copy"))
        .into_iter()
        .flatten()
    {
        for arg in &entry.args {
            match arg {
                ServerConfigurationValue::String(header_name, _) => {
                    copy_headers.push(parse_header_name(header_name)?);
                }
                ServerConfigurationValue::Number(..)
                | ServerConfigurationValue::Float(..)
                | ServerConfigurationValue::Boolean(..)
                | ServerConfigurationValue::InterpolatedString(..) => {
                    return Err("copy header names must be strings".into());
                }
            }
        }
    }
    Ok(copy_headers)
}

/// Builds the configuration of one `auth_to` entry from the URL its directive gave (if any) and
/// its `auth_to { ... }` block (if any). The block's `url` applies only when the directive gave
/// none.
///
/// # Errors
///
/// Returns an error when a `copy`, `request_header` or `method` entry is invalid, or when neither
/// the directive nor the block gives a backend URL.
fn parse_auth_to_block(
    directive_url: Option<String>,
    children: Option<&ServerConfigurationBlock>,
    ctx: &ferric_http::HttpContext,
) -> Result<ForwardedAuthConfig, Box<dyn std::error::Error>> {
    let backend_url = directive_url.or_else(|| first_string_arg(children, "url", ctx));

    let connection_limit = match last_entry_args(children, "limit") {
        Some([limit_arg]) => match limit_arg {
            ServerConfigurationValue::Number(limit, _) => {
                // Validation refuses a limit below 1.
                Some(usize::try_from(*limit).unwrap_or(usize::MAX))
            }
            ServerConfigurationValue::Boolean(..)
            | ServerConfigurationValue::String(..)
            | ServerConfigurationValue::Float(..)
            | ServerConfigurationValue::InterpolatedString(..) => None,
        },
        Some([] | [_, _, ..]) | None => None,
    };

    let idle_timeout = children
        .and_then(|block| block.get_value("idle_timeout"))
        .and_then(ServerConfigurationValue::as_duration)
        .unwrap_or(DEFAULT_IDLE_TIMEOUT);
    let method = first_string_arg(children, "method", ctx)
        .map_or(Ok(Method::GET), |method| parse_method(&method))?;

    let copy_headers = parse_copy_headers(children)?;

    let mut headers_to_add = Vec::new();
    let mut headers_to_replace = Vec::new();
    let mut headers_to_remove = Vec::new();
    for entry in children
        .and_then(|block| block.directives.get("request_header"))
        .into_iter()
        .flatten()
    {
        match parse_request_header_entry(entry, ctx)? {
            RequestHeaderEdit::Add(name, value) => headers_to_add.push((name, value)),
            RequestHeaderEdit::Replace(name, value) => headers_to_replace.push((name, value)),
            RequestHeaderEdit::Remove(name) => headers_to_remove.push(name),
        }
    }

    let Some(backend_url) = backend_url else {
        return Err("auth_to directive requires a backend URL".into());
    };

    Ok(ForwardedAuthConfig {
        backend_url,
        unix_socket: first_string_arg(children, "unix", ctx),
        connection_limit,
        idle_timeout,
        no_verification: children.is_some_and(|block| block.get_flag("no_verification")),
        copy_headers,
        intercept_errors: children.is_some_and(|block| block.get_flag("intercept_errors")),
        headers_to_add,
        headers_to_replace,
        headers_to_remove,
        append_uri: children.is_some_and(|block| block.get_flag("append_uri")),
        method,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_method_must_be_usable() {
        assert_eq!(parse_method("head"), Ok(Method::HEAD));
        assert!(parse_method("PROPFIND").is_ok());
        for invalid in ["", "GET /", "{{NAME}}", "connect"] {
            assert_eq!(
                parse_method(invalid),
                Err(UnusableMethod(invalid.to_owned()))
            );
        }
    }

    #[test]
    fn request_header_spec_reads_the_leading_sign() {
        assert_eq!(
            RequestHeaderSpec::parse("+X-A"),
            RequestHeaderSpec::Add("X-A")
        );
        assert_eq!(
            RequestHeaderSpec::parse("-X-A"),
            RequestHeaderSpec::Remove("X-A")
        );
        assert_eq!(
            RequestHeaderSpec::parse("X-A"),
            RequestHeaderSpec::Replace("X-A")
        );
        assert_eq!(RequestHeaderSpec::parse("+"), RequestHeaderSpec::Add(""));
        assert_eq!(RequestHeaderSpec::parse(""), RequestHeaderSpec::Replace(""));
    }

    #[test]
    fn request_header_spec_only_remove_takes_no_value() {
        assert!(RequestHeaderSpec::Add("X-A").needs_value());
        assert!(RequestHeaderSpec::Replace("X-A").needs_value());
        assert!(!RequestHeaderSpec::Remove("X-A").needs_value());
    }

    #[test]
    fn request_header_spec_reports_an_invalid_name() {
        assert_eq!(
            RequestHeaderSpec::parse("+X-A").header_name().unwrap(),
            HeaderName::from_static("x-a")
        );
        let error = RequestHeaderSpec::parse("-bad name")
            .header_name()
            .unwrap_err();
        assert_eq!(error.name, "bad name");
        let message = error.to_string();
        assert!(
            message.starts_with("Invalid header name 'bad name': "),
            "{message}"
        );
    }

    /// The backend URLs that apply to a location with the `auth_to` value
    /// `inner`, in a host with the value `outer`.
    fn backends(outer: ServerConfigurationValue, inner: ServerConfigurationValue) -> Vec<String> {
        let mut ctx = ferric_http::HttpContext::default();
        for (value, is_host) in [(outer, true), (inner, false)] {
            let entry = ferric_core::config::ServerConfigurationDirectiveEntry {
                args: vec![value],
                children: None,
                span: None,
            };
            ctx.configuration
                .add_layer(std::sync::Arc::new(ServerConfigurationBlock {
                    directives: std::sync::Arc::new(
                        std::iter::once(("auth_to".to_string(), vec![entry])).collect(),
                    ),
                    ..Default::default()
                }));
            if is_host {
                ctx.configuration.mark_current_skip_noinherit();
            }
        }
        parse_forwarded_auth_from_context(&ctx)
            .unwrap()
            .into_iter()
            .map(|config| config.backend_url)
            .collect()
    }

    // Requirement: a nested `auth_to` turns off the outer ones only with `false`.
    #[test]
    fn last_ends_only_its_own_scope() {
        let string = |value: &str| ServerConfigurationValue::String(value.to_string(), None);
        let entry = |args, children| ServerConfigurationDirectiveEntry {
            args,
            children,
            span: None,
        };
        let backend = |url| entry(vec![string(url)], None);
        let last = |url| {
            let flag = (
                "last".to_string(),
                vec![entry(
                    vec![ServerConfigurationValue::Boolean(true, None)],
                    None,
                )],
            );
            let block = ServerConfigurationBlock {
                directives: std::sync::Arc::new(std::iter::once(flag).collect()),
                ..Default::default()
            };
            entry(vec![string(url)], Some(block))
        };
        let off = || entry(vec![ServerConfigurationValue::Boolean(false, None)], None);
        let backends = |inner: Vec<_>| {
            let mut ctx = ferric_http::HttpContext::default();
            for (entries, is_host) in [(vec![backend("outer")], true), (inner, false)] {
                ctx.configuration
                    .add_layer(std::sync::Arc::new(ServerConfigurationBlock {
                        directives: std::sync::Arc::new(
                            std::iter::once(("auth_to".to_string(), entries)).collect(),
                        ),
                        ..Default::default()
                    }));
                if is_host {
                    ctx.configuration.mark_current_skip_noinherit();
                }
            }
            parse_forwarded_auth_from_context(&ctx)
                .unwrap()
                .into_iter()
                .map(|config| config.backend_url)
                .collect::<Vec<_>>()
        };

        assert_eq!(
            backends(vec![backend("a"), backend("b")]),
            ["a", "b", "outer"]
        );
        assert_eq!(backends(vec![last("a"), backend("b")]), ["a", "outer"]);
        assert_eq!(backends(vec![last("a"), off()]), ["a"]);
        assert_eq!(backends(vec![off(), backend("a")]), ["a"]);
        assert_eq!(backends(vec![backend("a"), off()]), ["a"]);
        assert_eq!(backends(vec![off()]), Vec::<String>::new());
    }

    #[test]
    fn an_outer_false_does_not_disable_an_inner_backend() {
        let url = || ServerConfigurationValue::String("http://auth/".to_string(), None);
        let disabled = || ServerConfigurationValue::Boolean(false, None);
        assert_eq!(backends(disabled(), url()), ["http://auth/"]);
        assert_eq!(backends(url(), disabled()), Vec::<String>::new());
    }
}
