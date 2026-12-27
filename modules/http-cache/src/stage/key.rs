use std::borrow::Cow;
use std::collections::hash_map::Entry;
use std::fmt::Write as _;

use ahash::{AHashMap, AHashSet};
use http::header::{HeaderMap, HeaderName};
use xxhash_rust::xxh3::xxh3_64;

use crate::config::CacheConfig;
use crate::lscache::is_default_vary_cookie_name;
use crate::store::{VaryRule, key_text};

pub(super) const PRIVATE_COOKIE_NAMES: &[&str] =
    &["frontend", "phpsessid", "xf_session", "lsc_private"];

/// Maximum number of session cookies in a private cache key.
const MAX_PRIVATE_KEY_COOKIES: usize = 8;

/// Maximum length of a session cookie value in a private cache key.
const MAX_PRIVATE_KEY_COOKIE_VALUE_LEN: usize = 256;

/// Ends the host in a base key. [`key_text`] never leaves this character in the
/// host, so no `Host` can stand for a part of the path.
const HOST_END: char = '\0';

pub(super) fn build_base_key(
    encrypted: bool,
    headers: &HeaderMap,
    original_uri: Option<&http::Uri>,
    fallback_uri: &http::Uri,
) -> String {
    let uri = original_uri.unwrap_or(fallback_uri);
    let scheme = if encrypted { "https" } else { "http" };
    let host = headers
        .get(http::header::HOST)
        .map_or(Cow::Borrowed(""), |value| key_text(value.as_bytes()))
        .to_ascii_lowercase();
    let path_and_query = uri
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str);
    let mut key = String::with_capacity(scheme.len() + host.len() + path_and_query.len() + 4);
    key.push_str(scheme);
    key.push_str("://");
    key.push_str(&host);
    key.push(HOST_END);
    key.push_str(path_and_query);
    key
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
) -> Option<VaryRule> {
    let mut header_names: AHashSet<HeaderName> = config.vary_headers.iter().cloned().collect();
    // `Vary = #( "*" / field-name )` (RFC 9110 section 12.5.5), read from
    // every line. `*` means the response varies on more than request
    // fields, so it is not stored. An element that is neither `*` nor a
    // field name leaves the cache unable to tell what the response varies
    // on, so the response is not stored either, rather than being keyed on
    // too few fields.
    for element in ferron_http::field_list::elements_of_lines(headers.get_all(http::header::VARY)) {
        // `*` is a token, so a token-only list would hide it among names.
        // An element that is not a field name is kept by `elements_of_lines`
        // and rejected here, which refuses to store the response.
        if element == b"*" {
            return None;
        }
        let Ok(name) = HeaderName::from_bytes(element) else {
            return None;
        };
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

    Some(VaryRule {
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
/// `q=`/`h=` tag.
pub(super) fn cache_key_fingerprint(key: &str) -> String {
    const MAX_LEN: usize = 48;
    let (host, rest) = key.split_once(HOST_END).unwrap_or(("", key));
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
            Some(tag) => format!("{cleaned} q={tag}"),
            None => cleaned,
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
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vary_names(lines: &[&[u8]]) -> Option<Vec<String>> {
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
            Some(vec!["accept-encoding".to_owned(), "x-device".to_owned()])
        );
        // `*` anywhere, on any line, means not stored.
        assert_eq!(vary_names(&[b"accept-encoding", b" * "]), None);
        // A line with obs-text is not skipped: the response cannot be
        // keyed correctly, so it is not stored.
        assert_eq!(vary_names(&[b"accept-encoding, caf\xe9"]), None);
        // A quote does not hide what follows it: the response is not stored
        // because `"x` is not a field name, not because the parser lost track.
        assert_eq!(vary_names(&[b"\"x, accept-encoding"]), None);
        // An element that is not a field name: not stored, and no error.
        for invalid in [&b"accept encoding"[..], b"\"accept-encoding\"", b"a/b"] {
            assert_eq!(vary_names(&[invalid]), None, "{invalid:?}");
        }
        assert_eq!(vary_names(&[]), Some(Vec::new()));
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
