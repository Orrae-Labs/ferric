use std::borrow::Cow;
use std::collections::hash_map::Entry;
use std::fmt::Write as _;

use ahash::{AHashMap, AHashSet};
use ferric_http::HttpContext;
use ferric_http::configuration_id::ConfigurationId;
use ferric_http::mtls::MtlsCertificates;
use http::header::{HeaderMap, HeaderName};
use xxhash_rust::xxh3::xxh3_64;

use crate::config::CacheConfig;
use crate::lscache::is_default_vary_cookie_name;
use crate::policy::RejectReason;
use crate::store::{PART_END, VaryRule, key_text};

pub(super) const PRIVATE_COOKIE_NAMES: &[&str] =
    &["frontend", "phpsessid", "xf_session", "lsc_private"];

/// Maximum number of session cookies in a private cache key.
const MAX_PRIVATE_KEY_COOKIES: usize = 8;

/// Maximum length of a session cookie value in a private cache key.
const MAX_PRIVATE_KEY_COOKIE_VALUE_LEN: usize = 256;

/// The host that a request is for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum RequestHost {
    /// The hostname in the form that selects the host block, without a port.
    Named(String),
    /// There is no usable `Host`. Another name, such as the one of the TLS
    /// handshake, selected the host block, and the key would not hold it.
    Missing,
    /// `Host` differs from the authority of the request target, which RFC 9112
    /// section 3.2.2 forbids. Stages differ in which of them they follow.
    Conflicting,
}

impl RequestHost {
    pub(super) fn of(headers: &HeaderMap, target: &http::Uri) -> Self {
        let Some((name, port)) = headers
            .get(http::header::HOST)
            .and_then(|value| value.to_str().ok())
            .and_then(host_name_and_port)
        else {
            return Self::Missing;
        };
        if let Some(authority) = target.authority() {
            let default_port = match target.scheme_str() {
                Some("http") => Some("80"),
                Some("https") => Some("443"),
                Some(_) | None => None,
            };
            let is_same = authority.as_str().split_once('@').is_none()
                && host_name_and_port(authority.as_str()).is_some_and(
                    |(target_name, target_port)| {
                        target_name == name && target_port.or(default_port) == port.or(default_port)
                    },
                );
            if !is_same {
                return Self::Conflicting;
            }
        }
        Self::Named(name)
    }

    pub(super) fn name(&self) -> Option<&str> {
        match self {
            Self::Named(name) => Some(name),
            Self::Missing | Self::Conflicting => None,
        }
    }
}

/// Splits `host[:port]` like the HTTP server does to find the host block, and
/// brings the name into the same form. An empty port counts as none.
fn host_name_and_port(host: &str) -> Option<(String, Option<&str>)> {
    let host = host.trim();
    let (name, port) = if let Some(rest) = host.strip_prefix('[') {
        let (address, rest) = rest.split_once(']')?;
        (address, rest.strip_prefix(':'))
    } else {
        match host.rsplit_once(':') {
            Some((name, port))
                if !name.contains(':') && port.bytes().all(|byte| byte.is_ascii_digit()) =>
            {
                (name.trim().trim_end_matches('.'), Some(port))
            }
            _ => (host.trim_end_matches('.'), None),
        }
    };
    (!name.is_empty()).then(|| {
        (
            name.to_ascii_lowercase(),
            port.filter(|port| !port.is_empty()),
        )
    })
}

/// What a request adds to a base key besides its headers and its target.
#[derive(Clone, Copy)]
pub(super) struct KeyContext {
    pub(super) encrypted: bool,
    /// The port that accepted the connection. All Unix sockets have none, and
    /// share one set of host blocks.
    pub(super) listener_port: Option<u16>,
    /// The host blocks, for a hostname or a local IP address, and the `if` and
    /// `if_not` branches that matched. It is made once per request, before any
    /// stage runs, so a stage that changes what a condition tests does not
    /// change the key between lookup and store.
    pub(super) configuration: ConfigurationId,
    pub(super) version: http::Version,
    /// Whether a forward proxy can answer requests with an absolute target.
    pub(super) forward_proxy: bool,
    pub(super) client_certificate: Option<CertificateDigest>,
}

/// SHA-256 of the certificate that the client presented to a host with
/// `client_auth`.
///
/// Any stage can use the identity of the client, also in a way that `Vary` does
/// not show: `proxy` can send it to the backend in a header that the client did
/// not send. The digest covers the whole certificate, not only its name, as a
/// CA can issue several for one name.
#[derive(Clone, Copy)]
pub(super) struct CertificateDigest([u8; aws_lc_rs::digest::SHA256_OUTPUT_LEN]);

impl CertificateDigest {
    /// `None` if the host did not ask for a certificate or got none.
    pub(super) fn of_client(ctx: &HttpContext) -> Option<Self> {
        let certificate = ctx.get::<MtlsCertificates>()?.0.first()?;
        let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, certificate);
        let mut bytes = [0; aws_lc_rs::digest::SHA256_OUTPUT_LEN];
        for (byte, value) in bytes.iter_mut().zip(digest.as_ref()) {
            *byte = *value;
        }
        Some(Self(bytes))
    }
}

/// Builds the part of the key that all variants of a response share: scheme,
/// `Host`, listener, configuration, client certificate, absolute target, and
/// path with query.
///
/// It needs no method, because only `GET` and `HEAD` use the cache and only
/// responses to `GET` are stored.
pub(super) fn build_base_key(
    context: KeyContext,
    headers: &HeaderMap,
    original_uri: Option<&http::Uri>,
    fallback_uri: &http::Uri,
) -> String {
    let uri = original_uri.unwrap_or(fallback_uri);
    let scheme = if context.encrypted { "https" } else { "http" };
    let host = headers
        .get(http::header::HOST)
        .map_or(Cow::Borrowed(""), |value| key_text(value.as_bytes()))
        .to_ascii_lowercase();
    let path_and_query = uri
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str);
    let target = absolute_target(context, scheme, uri);
    let mut key = String::with_capacity(
        scheme.len() + host.len() + target.len() + path_and_query.len() + 110,
    );
    key.push_str(scheme);
    key.push_str("://");
    key.push_str(&host);
    key.push(PART_END);
    // Writing to a `String` cannot fail.
    let _infallible = match context.listener_port {
        Some(port) => write!(key, "{port}"),
        None => write!(key, "unix"),
    };
    key.push(PART_END);
    let configuration = u128::from_be_bytes(*context.configuration.as_bytes());
    let _infallible = write!(key, "{configuration:032x}");
    key.push(PART_END);
    if let Some(CertificateDigest(bytes)) = context.client_certificate {
        for byte in bytes {
            let _infallible = write!(key, "{byte:02x}");
        }
    }
    key.push(PART_END);
    key.push_str(&target);
    key.push(PART_END);
    key.push_str(path_and_query);
    key
}

/// The scheme and authority of an absolute request target, or nothing for a
/// target that is only a path.
///
/// A forward proxy fetches from an absolute target, while the same block can
/// answer a path itself. In HTTP/2 and HTTP/3 every target is absolute, so
/// without a forward proxy it counts as a path there. That lets HTTP/1.1, HTTP/2
/// and HTTP/3 share entries.
fn absolute_target(context: KeyContext, scheme: &str, uri: &http::Uri) -> String {
    let Some(authority) = uri.authority() else {
        return String::new();
    };
    let is_ordinary = matches!(
        context.version,
        http::Version::HTTP_2 | http::Version::HTTP_3
    ) && uri.scheme_str().is_none_or(|target| target == scheme)
        && !context.forward_proxy;
    if is_ordinary {
        return String::new();
    }
    let authority = key_text(authority.as_str().as_bytes()).to_ascii_lowercase();
    format!("{}://{authority}", uri.scheme_str().unwrap_or_default())
}

/// The request cookies, with names and values in the form of [`key_text`].
///
/// The values of a repeated name are joined with `;`, which no value contains, in
/// the order of the request: applications differ in which one they read. A name
/// without `=` counts as an empty value, as in PHP.
pub(super) fn parse_cookies(headers: &HeaderMap) -> AHashMap<String, String> {
    let mut cookies: AHashMap<String, String> = AHashMap::default();
    for line in headers.get_all(http::header::COOKIE) {
        for cookie in line.as_bytes().split(|&byte| byte == b';') {
            let mut parts = cookie.splitn(2, |&byte| byte == b'=');
            let name = parts.next().unwrap_or_default().trim_ascii();
            if name.is_empty() {
                continue;
            }
            let value = key_text(parts.next().unwrap_or_default().trim_ascii());
            match cookies.entry(key_text(name).into_owned()) {
                Entry::Occupied(mut values) => {
                    let values = values.get_mut();
                    values.push(';');
                    values.push_str(&value);
                }
                Entry::Vacant(entry) => {
                    entry.insert(value.into_owned());
                }
            }
        }
    }
    cookies
}

/// Build the private-scope key component for a request, or `None` when the
/// request carries no client identity.
///
/// An identity is an authenticated user or a recognized session cookie. When
/// there is none, the caller must not store in private scope
/// (`private-no-identity`). A vary cookie is not an identity: many users can
/// have the same `logged_in=1` or `_lscache_vary` value, just as they can
/// share an IP address behind CGNAT. A request over the limits for the key has
/// no identity either: a shortened key could match the one of another user.
pub(super) fn build_private_cache_key(
    cookies: &AHashMap<String, String>,
    auth_user: Option<&str>,
) -> Option<String> {
    let session_cookies: Vec<_> = cookies
        .iter()
        .filter(|(name, values)| {
            is_private_cookie_name(name) && values.split(';').any(|value| value.len() >= 16)
        })
        .collect();
    if session_cookies.len() > MAX_PRIVATE_KEY_COOKIES
        || session_cookies
            .iter()
            .any(|(_, value)| value.len() > MAX_PRIVATE_KEY_COOKIE_VALUE_LEN)
    {
        return None;
    }

    let mut components: Vec<_> = session_cookies
        .into_iter()
        .map(|(name, value)| {
            let value = crate::store::normalize_key_value(value);
            format!("cookie:{name}={value}")
        })
        .collect();
    if let Some(auth_user) = auth_user {
        components.push(format!("auth={auth_user}"));
    }
    if components.is_empty() {
        return None;
    }
    components.sort_unstable();
    Some(components.join("\0"))
}

pub(super) fn build_vary_rule(
    headers: &HeaderMap,
    config: &CacheConfig,
    ls_vary: &crate::lscache::LiteSpeedVary,
    no_vary: bool,
) -> Result<VaryRule, RejectReason> {
    let mut header_names: AHashSet<HeaderName> = config.vary_headers.iter().cloned().collect();
    // `Vary = #( "*" / field-name )` (RFC 9110 section 12.5.5), read from
    // every line. `*` means the response varies on more than request
    // fields, so it is not stored. An element that is neither `*` nor a
    // field name leaves the cache unable to tell what the response varies
    // on, so the response is not stored either, rather than being keyed on
    // too few fields.
    for element in ferric_http::field_list::elements_of_lines(headers.get_all(http::header::VARY)) {
        // `*` is a token, so a token-only list would hide it among names.
        // An element that is not a field name is kept by `elements_of_lines`
        // and rejected here, which refuses to store the response.
        if element == b"*" {
            return Err(RejectReason::VaryAny);
        }
        let name = HeaderName::from_bytes(element).map_err(|_error| RejectReason::VaryInvalid)?;
        header_names.insert(name);
    }
    let mut header_names: Vec<_> = header_names.into_iter().collect();
    header_names.sort_by(|left, right| left.as_str().cmp(right.as_str()));

    // In the form `parse_cookies` gives, so a non-ASCII name still matches.
    let cookie_names: AHashSet<String> = ls_vary
        .cookies
        .iter()
        .chain(&config.vary_cookies)
        .map(|name| key_text(name.as_bytes()).into_owned())
        .collect();
    let mut cookie_names: Vec<_> = cookie_names.into_iter().collect();
    cookie_names.sort_unstable();

    Ok(VaryRule {
        header_names,
        cookie_names,
        // `X-LiteSpeed-Vary: value=<name>` names a request variable (populated
        // e.g. via `set_var`) resolved per request in `build_entry_key`.
        value: ls_vary.value.clone(),
        no_vary,
    })
}

/// Whether PHP would read a request cookie under the name of a cookie that the
/// rule puts into the key, although the key counts that cookie as absent or
/// takes its value from another one.
///
/// A client could otherwise store the response to `logged.in=1` as the one for
/// clients without `logged_in`.
pub(super) fn has_vary_cookie_alias(cookies: &AHashMap<String, String>, rule: &VaryRule) -> bool {
    let vary_names: Vec<_> = rule
        .cookie_names
        .iter()
        .map(|name| (name, php_cookie_name(name)))
        .collect();
    cookies.keys().any(|name| {
        let whole = php_cookie_name(name);
        // `name[key]=value` sets a key of the array `name`.
        let array = php_cookie_name(name.split_once('[').map_or(name, |(array, _)| array));
        [whole, array].iter().any(|read_as| {
            let is_listed = vary_names
                .iter()
                .any(|(vary_name, vary_read_as)| *vary_name != name && vary_read_as == read_as);
            let is_automatic = !rule.no_vary
                && !is_default_vary_cookie_name(name)
                && is_default_vary_cookie_name(read_as);
            is_listed || is_automatic
        })
    })
}

/// The key of a cookie in PHP's `$_COOKIE`, which has `_` for `.`, space and `[`.
fn php_cookie_name(name: &str) -> String {
    name.replace(['.', ' ', '['], "_")
}

#[inline]
pub(super) fn is_private_cookie_name(name: &str) -> bool {
    PRIVATE_COOKIE_NAMES
        .iter()
        .any(|candidate| name.eq_ignore_ascii_case(candidate))
        || starts_with_ignore_ascii_case(name, "wp_woocommerce_session_")
}

#[inline]
fn starts_with_ignore_ascii_case(value: &str, prefix: &str) -> bool {
    value
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

/// Return a truncated representation of a cache key for use in access logs.
///
/// The query string is dropped before truncating: URLs like
/// `/search?token=<secret>` would otherwise leak up to the truncation limit
/// into the logs. The scope and `Vary` components after the base URL are
/// kept, so the fingerprint still distinguishes variants.
///
/// Dropping the query and truncating the base can otherwise make two
/// different requests collapse into the same fingerprint (for example two
/// long, only-differing-by-query URLs, or two long paths that diverge only
/// past the truncation point), which is exactly the case someone debugging a
/// specific miss cares about. To keep that differentiator without leaking
/// the raw values, a short non-cryptographic xxh3 tag of the stripped query
/// string and, when truncated, of the untruncated base are appended: two
/// requests that would otherwise share a fingerprint differ in their
/// `q=`/`h=` tag. The listener is appended as `l=`, the start of the
/// configuration identity as `c=`, the start of the digest of a client
/// certificate as `i=`, and the target of a request with an absolute one as `t=`.
pub(super) fn cache_key_fingerprint(key: &str) -> String {
    const MAX_LEN: usize = 48;
    const DIGEST_LEN: usize = 16;
    let parts: Vec<_> = key.splitn(6, PART_END).collect();
    let (host, rest, listener_tags) = match *parts {
        [host, listener, configuration, certificate, target, rest] => {
            let start = |digest: &'_ str| digest.get(..DIGEST_LEN).unwrap_or(digest).to_owned();
            let mut tags = format!(" l={listener} c={}", start(configuration));
            if !certificate.is_empty() {
                // Writing to a `String` cannot fail.
                let _infallible = write!(tags, " i={}", start(certificate));
            }
            if !target.is_empty() {
                // Writing to a `String` cannot fail.
                let _infallible = write!(tags, " t={target}");
            }
            (host, rest, tags)
        }
        _ => ("", key, String::new()),
    };
    let key = format!("{host}{rest}");
    let base_end = key[host.len()..]
        .find('\n')
        .map_or(key.len(), |end| host.len() + end);
    let query_start = key[..base_end].find('?');
    let (cleaned, query_tag) = query_start.map_or_else(
        || (key.clone(), None),
        |query_start| {
            let mut cleaned = String::with_capacity(key.len());
            cleaned.push_str(&key[..query_start]);
            cleaned.push_str(&key[base_end..]);
            let query = &key[query_start + 1..base_end];
            let tag = format!("{:016x}", xxh3_64(query.as_bytes()));
            (cleaned, Some(tag))
        },
    );
    if cleaned.len() <= MAX_LEN {
        match query_tag {
            Some(tag) => format!("{cleaned} q={tag}{listener_tags}"),
            None => cleaned + &listener_tags,
        }
    } else {
        // Truncation past MAX_LEN can itself hide the differentiator between
        // two keys (e.g. two long paths sharing the same 48-char prefix), so
        // tag the full untruncated `cleaned` string as well.
        let head_tag = format!("{:016x}", xxh3_64(cleaned.as_bytes()));
        let mut out = format!(
            "{}... h={head_tag}",
            &cleaned[..cleaned.floor_char_boundary(MAX_LEN)]
        );
        if let Some(tag) = query_tag {
            // Writing to a `String` cannot fail.
            let _infallible = write!(out, " q={tag}");
        }
        out.push_str(&listener_tags);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vary_names(lines: &[&[u8]]) -> Result<Vec<String>, RejectReason> {
        let mut headers = HeaderMap::new();
        for line in lines {
            headers.append(
                http::header::VARY,
                http::HeaderValue::from_bytes(line).unwrap(),
            );
        }
        let config = CacheConfig::default();
        let vary = crate::lscache::LiteSpeedVary::default();
        build_vary_rule(&headers, &config, &vary, false).map(|rule| {
            rule.header_names
                .iter()
                .map(|name| name.as_str().to_owned())
                .collect()
        })
    }

    #[test]
    fn vary_follows_rfc_9110() {
        // Every line, case-insensitive names, OWS and empty elements.
        assert_eq!(
            vary_names(&[b" Accept-Encoding ,, ", b"\tx-device"]),
            Ok(vec!["accept-encoding".to_owned(), "x-device".to_owned()])
        );
        // `*` anywhere, on any line, means not stored.
        assert_eq!(
            vary_names(&[b"accept-encoding", b" * "]),
            Err(RejectReason::VaryAny)
        );
        // A line with obs-text is not skipped: the response cannot be
        // keyed correctly, so it is not stored.
        assert_eq!(
            vary_names(&[b"accept-encoding, caf\xe9"]),
            Err(RejectReason::VaryInvalid)
        );
        // A quote does not hide what follows it: the response is not stored
        // because `"x` is not a field name, not because the parser lost track.
        assert_eq!(
            vary_names(&[b"\"x, accept-encoding"]),
            Err(RejectReason::VaryInvalid)
        );
        // An element that is not a field name: not stored, and no error.
        for invalid in [&b"accept encoding"[..], b"\"accept-encoding\"", b"a/b"] {
            assert_eq!(
                vary_names(&[invalid]),
                Err(RejectReason::VaryInvalid),
                "{invalid:?}"
            );
        }
        assert_eq!(vary_names(&[]), Ok(Vec::new()));
    }

    #[test]
    fn vary_rule_records_no_vary_opt_out() {
        let config = CacheConfig::default();
        let vary = crate::lscache::LiteSpeedVary::default();
        let rule = build_vary_rule(&HeaderMap::new(), &config, &vary, true).expect("rule present");
        assert!(rule.no_vary);

        let rule = build_vary_rule(&HeaderMap::new(), &config, &vary, false).expect("rule present");
        assert!(!rule.no_vary);
    }

    // RFC 9842 section 6.2: a dictionary-compressed response varies on
    // `Available-Dictionary`, so the rule built from its `Vary` must include it.
    #[test]
    fn vary_rule_includes_available_dictionary_from_response_vary() {
        let config = CacheConfig::default();
        let ls_vary = crate::lscache::LiteSpeedVary::default();
        let mut response_headers = HeaderMap::new();
        response_headers.insert(
            http::header::VARY,
            http::HeaderValue::from_static("Accept-Encoding, Available-Dictionary"),
        );
        let rule =
            build_vary_rule(&response_headers, &config, &ls_vary, false).expect("rule present");
        let names: Vec<&str> = rule.header_names.iter().map(HeaderName::as_str).collect();
        assert_eq!(names, vec!["accept-encoding", "available-dictionary"]);
    }

    #[test]
    fn vary_rule_records_value_variable_name() {
        let config = CacheConfig::default();
        let vary = crate::lscache::LiteSpeedVary {
            cookies: Vec::new(),
            value: Some("device_class".to_string()),
        };
        let rule = build_vary_rule(&HeaderMap::new(), &config, &vary, false).expect("rule present");
        assert_eq!(rule.value.as_deref(), Some("device_class"));
    }
}
