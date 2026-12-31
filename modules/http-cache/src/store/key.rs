use ahash::AHashMap;
use http::header::{self, HeaderMap, HeaderName};
use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt::Write as _;
use std::hash::BuildHasher;

use crate::policy::CacheScope;
use crate::search::SearchVariation;

use super::types::VaryRule;

/// Ends each part of a base key but the last, the path with the query as the
/// client requested it. No part can hold it, so a client can't move text from
/// one part to another.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) const PART_END: char = '\0';

/// The path and query that the client requested.
pub(super) fn requested_url(base_key: &str) -> &str {
    base_key
        .rsplit_once(PART_END)
        .map_or(base_key, |(_, url)| url)
}

/// The origin of a base key with its port, or `None` for a key of another form.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn origin_of(base_key: &str) -> Option<String> {
    let mut parts = base_key.split(PART_END);
    let connection = parts.next()?;
    // The target of a request to a forward proxy, if it is absolute.
    let origin = parts
        .nth(3)
        .filter(|target| !target.is_empty())
        .unwrap_or(connection);
    let (scheme, authority) = origin.split_once("://")?;
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) if port.bytes().all(|byte| byte.is_ascii_digit()) => (host, port),
        _ => (authority, ""),
    };
    let port = match (port, scheme) {
        ("", "https") => "443",
        ("", _) => "80",
        (port, _) => port,
    };
    Some(format!("{scheme}://{}:{port}", host.trim_end_matches('.')))
}

/// The base key that the responses for a URL share when their query counts as
/// `variation` says.
pub(super) fn simplified_base_key(base_key: &str, variation: &SearchVariation) -> String {
    let url = requested_url(base_key);
    let start = base_key.strip_suffix(url).unwrap_or_default();
    format!("{start}{}", variation.simplify(url))
}

/// Maximum length of a resolved vary value admitted into a cache key.
///
/// Values are operator-controlled `set_var` outputs and must stay
/// low-entropy labels (device class, country); truncation bounds key growth
/// the same way private-key cookie values are bounded.
const MAX_VARY_VALUE_LEN: usize = 256;

/// Resolve an `X-LiteSpeed-Vary: value=<name>` dimension for a request.
///
/// Returns `None` when the stored variant declares no value dimension, and
/// `Some(normalized)` otherwise — empty when the variable is unset, so the
/// default variant still keys distinctly from labeled ones.
fn resolve_vary_value<S: BuildHasher>(
    vary: &VaryRule,
    variables: &HashMap<String, String, S>,
) -> Option<String> {
    let name = vary.value.as_ref()?;
    let raw = variables.get(name).map_or("", String::as_str);
    let mut normalized = normalize_key_value(raw);
    if normalized.len() > MAX_VARY_VALUE_LEN {
        normalized.truncate(normalized.floor_char_boundary(MAX_VARY_VALUE_LEN));
    }
    Some(normalized)
}

#[must_use]
pub(super) fn build_entry_key<S: BuildHasher>(
    base_key: &str,
    scope: CacheScope,
    private_key: Option<&str>,
    vary: &VaryRule,
    headers: &HeaderMap,
    cookies: &AHashMap<String, String>,
    variables: &HashMap<String, String, S>,
) -> String {
    let mut key = String::with_capacity(base_key.len() + 128);
    key.push_str(base_key);
    key.push('\n');
    key.push_str("scope=");
    key.push_str(scope.as_str());

    if scope == CacheScope::Private
        && let Some(private_key) = private_key
    {
        key.push('\n');
        key.push_str("private=");
        key.push_str(private_key);
    }

    for name in &vary.header_names {
        key.push('\n');
        key.push_str("h:");
        key.push_str(name.as_str());
        // An absent field has no `=`, so it differs from an empty one.
        if headers.contains_key(name) {
            key.push('=');
            key.push_str(&header_values(headers, name));
        }
    }

    for cookie_name in &vary.cookie_names {
        key.push('\n');
        key.push_str("c:");
        key.push_str(cookie_name);
        if let Some(value) = cookies.get(cookie_name) {
            key.push('=');
            key.push_str(&normalize_key_value(value));
        }
    }

    // Automatic vary cookies (`_lscache_vary*`): always part of the key unless
    // the stored response opted out with `no-vary`. They are appended after
    // the explicit vary cookies in sorted order so the key stays stable.
    // Names already listed explicitly are skipped here to avoid duplication.
    if !vary.no_vary {
        let mut default_names: Vec<&String> = cookies
            .keys()
            .filter(|name| {
                crate::lscache::is_default_vary_cookie_name(name)
                    && !vary.cookie_names.iter().any(|listed| listed == *name)
            })
            .collect();
        default_names.sort_unstable();
        for cookie_name in default_names {
            key.push('\n');
            key.push_str("c:");
            key.push_str(cookie_name);
            key.push('=');
            if let Some(value) = cookies.get(cookie_name) {
                key.push_str(&normalize_key_value(value));
            }
        }
    }

    if let Some(resolved) = resolve_vary_value(vary, variables) {
        key.push('\n');
        key.push_str("v:");
        key.push_str(&resolved);
    }

    key
}

/// Normalize a cookie value, a `set_var` value or a header value whose syntax
/// allows it for cache-key embedding.
///
/// Trims the edges and collapses internal runs of whitespace into a single
/// space, so equivalent representations that differ only in formatting
/// share a key.
#[must_use]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn normalize_key_value(value: &str) -> String {
    let bytes = value.as_bytes();
    let (Some(first), Some(last)) = (bytes.first(), bytes.last()) else {
        return String::new();
    };
    // Fast path: already normalized -> avoid Vec allocation.
    // A normalized value has no leading/trailing whitespace, no TAB/CR/LF,
    // and no consecutive spaces.
    let needs_normalize = first.is_ascii_whitespace()
        || last.is_ascii_whitespace()
        || has_irregular_whitespace(bytes);
    if !needs_normalize {
        return value.to_string();
    }
    value.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Whether `bytes` has whitespace other than single spaces.
fn has_irregular_whitespace(bytes: &[u8]) -> bool {
    let mut prev_was_space = false;
    for &b in bytes {
        if b == b' ' {
            if prev_was_space {
                return true;
            }
            prev_was_space = true;
        } else if b.is_ascii_whitespace() {
            return true;
        } else {
            prev_was_space = false;
        }
    }
    false
}

/// The text form of a field value, cookie or `Host` for a cache key.
///
/// Different bytes always give different text: bytes that are not printable
/// ASCII become `\xNN` and a backslash is doubled. Tabs are kept for
/// [`normalize_key_value`].
#[must_use]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn key_text(value: &[u8]) -> Cow<'_, str> {
    let is_plain = |byte: u8| matches!(byte, b'\t' | b' '..=b'~') && byte != b'\\';
    if value.iter().all(|&byte| is_plain(byte))
        && let Ok(text) = std::str::from_utf8(value)
    {
        return Cow::Borrowed(text);
    }
    let mut text = String::with_capacity(value.len() * 2);
    for &byte in value {
        if is_plain(byte) {
            text.push(char::from(byte));
        } else if byte == b'\\' {
            text.push_str("\\\\");
        } else {
            // Writing to a `String` cannot fail.
            let _infallible = write!(text, "\\x{byte:02x}");
        }
    }
    Cow::Owned(text)
}

/// The lines of a field in received order, joined as RFC 9110 section 5.3
/// allows. The order can have a meaning to the upstream, and so can whitespace
/// inside a value, such as in a quoted string (RFC 9111 section 4.1).
fn header_values(headers: &HeaderMap, name: &HeaderName) -> String {
    let ignores_inner_whitespace =
        [header::ACCEPT_ENCODING, header::ACCEPT_LANGUAGE].contains(name);
    let mut joined = String::new();
    for (index, value) in headers.get_all(name).iter().enumerate() {
        if index > 0 {
            joined.push_str(", ");
        }
        let text = key_text(value.as_bytes());
        if ignores_inner_whitespace {
            joined.push_str(&normalize_key_value(&text));
        } else {
            joined.push_str(text.trim_matches([' ', '\t']));
        }
    }
    joined
}

#[cfg(test)]
mod tests {
    use http::HeaderMap;
    use http::header::{ACCEPT_LANGUAGE, HeaderName};

    use crate::policy::CacheScope;

    use super::{VaryRule, build_entry_key, normalize_key_value, resolve_vary_value};

    fn vary_on(headers: &[HeaderName]) -> VaryRule {
        VaryRule {
            header_names: headers.to_vec(),
            cookie_names: Vec::new(),
            value: None,
            no_vary: false,
        }
    }

    fn header_key(name: &HeaderName, lines: &[&str]) -> String {
        let mut headers = HeaderMap::new();
        for line in lines {
            headers.append(name, line.parse().unwrap());
        }
        build_entry_key(
            "base",
            CacheScope::Public,
            None,
            &vary_on(std::slice::from_ref(name)),
            &headers,
            &ahash::AHashMap::default(),
            &rustc_hash::FxHashMap::default(),
        )
    }

    // Requirement: RFC 9111 section 4.1: requests match only when their fields
    // differ in whitespace where the syntax allows it, in how lines are
    // combined, or in a way with identical semantics. The order of the lines is
    // none of these. This test once required sorted lines.
    #[test]
    fn header_values_keep_the_received_order() {
        let variant = HeaderName::from_static("x-variant");
        assert_ne!(
            header_key(&variant, &["a", "b"]),
            header_key(&variant, &["b", "a"])
        );
        assert_eq!(
            header_key(&variant, &["a", "b"]),
            header_key(&variant, &["a, b"])
        );
        let key = header_key(&ACCEPT_LANGUAGE, &["en  fr", " de\tde"]);
        assert!(key.contains("h:accept-language=en fr, de de"), "{key}");
    }

    #[test]
    fn inner_whitespace_counts_unless_the_syntax_ignores_it() {
        let variant = HeaderName::from_static("x-variant");
        assert_ne!(
            header_key(&variant, &["\"a  b\""]),
            header_key(&variant, &["\"a b\""])
        );
        assert_eq!(
            header_key(&variant, &[" a\t"]),
            header_key(&variant, &["a"])
        );
        assert_eq!(
            header_key(&ACCEPT_LANGUAGE, &["en,  de"]),
            header_key(&ACCEPT_LANGUAGE, &["en, de"])
        );
    }

    #[test]
    fn an_absent_vary_cookie_is_not_an_empty_one() {
        let mut rule = vary_on(&[]);
        rule.cookie_names.push("currency".to_string());
        let key = |cookies: &ahash::AHashMap<String, String>| {
            build_entry_key(
                "base",
                CacheScope::Public,
                None,
                &rule,
                &HeaderMap::new(),
                cookies,
                &rustc_hash::FxHashMap::default(),
            )
        };
        let empty = ahash::AHashMap::from_iter([("currency".to_string(), String::new())]);
        assert_ne!(key(&ahash::AHashMap::default()), key(&empty));
    }

    #[test]
    fn header_value_trim_and_collapse() {
        assert_eq!(normalize_key_value("  gzip\tbr  "), "gzip br");
    }

    #[test]
    fn default_vary_cookies_join_key_without_configuration() {
        let mut cookies: ahash::AHashMap<String, String> = ahash::AHashMap::default();
        cookies.insert("_lscache_vary".to_string(), "logged-in".to_string());
        cookies.insert("tracking".to_string(), "uuid".to_string());

        let key = build_entry_key(
            "base",
            CacheScope::Public,
            None,
            &vary_on(&[]),
            &HeaderMap::new(),
            &cookies,
            &rustc_hash::FxHashMap::default(),
        );

        assert!(key.contains("c:_lscache_vary=logged-in"), "{key}");
        assert!(!key.contains("tracking"), "{key}");
    }

    #[test]
    fn default_vary_cookies_distinguish_values_and_absence() {
        let mut cookies_a: ahash::AHashMap<String, String> = ahash::AHashMap::default();
        cookies_a.insert("_lscache_vary".to_string(), "Alabama".to_string());
        let mut cookies_b: ahash::AHashMap<String, String> = ahash::AHashMap::default();
        cookies_b.insert("_lscache_vary".to_string(), "California".to_string());

        let key_a = build_entry_key(
            "base",
            CacheScope::Public,
            None,
            &vary_on(&[]),
            &HeaderMap::new(),
            &cookies_a,
            &rustc_hash::FxHashMap::default(),
        );
        let key_b = build_entry_key(
            "base",
            CacheScope::Public,
            None,
            &vary_on(&[]),
            &HeaderMap::new(),
            &cookies_b,
            &rustc_hash::FxHashMap::default(),
        );
        let key_none = build_entry_key(
            "base",
            CacheScope::Public,
            None,
            &vary_on(&[]),
            &HeaderMap::new(),
            &ahash::AHashMap::default(),
            &rustc_hash::FxHashMap::default(),
        );

        assert_ne!(key_a, key_b);
        assert_ne!(key_a, key_none);
        assert_ne!(key_b, key_none);
        // Same value as request A hits the same key.
        let key_a_repeat = build_entry_key(
            "base",
            CacheScope::Public,
            None,
            &vary_on(&[]),
            &HeaderMap::new(),
            &cookies_a,
            &rustc_hash::FxHashMap::default(),
        );
        assert_eq!(key_a, key_a_repeat);
    }

    #[test]
    fn default_vary_cookies_sorted_and_not_duplicated() {
        let mut cookies: ahash::AHashMap<String, String> = ahash::AHashMap::default();
        cookies.insert("_lscache_vary_z".to_string(), "1".to_string());
        cookies.insert("_lscache_vary_a".to_string(), "2".to_string());

        let mut rule = vary_on(&[]);
        rule.cookie_names.push("_lscache_vary_a".to_string());

        let key = build_entry_key(
            "base",
            CacheScope::Public,
            None,
            &rule,
            &HeaderMap::new(),
            &cookies,
            &rustc_hash::FxHashMap::default(),
        );

        // The explicitly listed cookie appears once, and the other default
        // cookie follows in sorted order.
        assert_eq!(key.matches("_lscache_vary_a=2").count(), 1, "{key}");
        let pos_a = key.find("_lscache_vary_a=2").unwrap();
        let pos_z = key.find("c:_lscache_vary_z=1").unwrap();
        assert!(pos_a < pos_z, "{key}");
    }

    #[test]
    fn default_vary_cookies_suppressed_by_no_vary() {
        let mut cookies: ahash::AHashMap<String, String> = ahash::AHashMap::default();
        cookies.insert("_lscache_vary".to_string(), "logged-in".to_string());

        let mut rule = vary_on(&[]);
        rule.no_vary = true;

        let key = build_entry_key(
            "base",
            CacheScope::Public,
            None,
            &rule,
            &HeaderMap::new(),
            &cookies,
            &rustc_hash::FxHashMap::default(),
        );

        assert!(!key.contains("_lscache_vary"), "{key}");
    }

    #[test]
    fn cookie_value_is_normalized_in_entry_key() {
        let mut cookies: ahash::AHashMap<String, String> = ahash::AHashMap::default();
        cookies.insert("session".to_string(), "  abc\tdef  ".to_string());

        let mut rule = vary_on(&[]);
        rule.cookie_names.push("session".to_string());

        let key = build_entry_key(
            "base",
            CacheScope::Public,
            None,
            &rule,
            &HeaderMap::new(),
            &cookies,
            &rustc_hash::FxHashMap::default(),
        );

        assert!(key.contains("c:session=abc def"), "{key}");
    }

    fn vars(pairs: &[(&str, &str)]) -> rustc_hash::FxHashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }

    fn vary_value_on(name: &str) -> VaryRule {
        VaryRule {
            header_names: Vec::new(),
            cookie_names: Vec::new(),
            value: Some(name.to_string()),
            no_vary: false,
        }
    }

    #[test]
    fn vary_value_resolves_request_variable() {
        let rule = vary_value_on("device_class");
        assert_eq!(
            resolve_vary_value(&rule, &vars(&[("device_class", "mobile")])),
            Some("mobile".to_string())
        );
        // Unset variable resolves to the default (empty) variant.
        assert_eq!(resolve_vary_value(&rule, &vars(&[])), Some(String::new()));
        // No declared dimension means no key component at all.
        assert_eq!(resolve_vary_value(&vary_on(&[]), &vars(&[])), None);
    }

    #[test]
    fn vary_value_is_normalized_and_bounded() {
        let rule = vary_value_on("device_class");
        assert_eq!(
            resolve_vary_value(&rule, &vars(&[("device_class", "  a\tb  ")])),
            Some("a b".to_string())
        );
        let long = "x".repeat(super::MAX_VARY_VALUE_LEN + 100);
        let resolved = resolve_vary_value(&rule, &vars(&[("device_class", &long)])).unwrap();
        assert_eq!(resolved.len(), super::MAX_VARY_VALUE_LEN);
    }

    #[test]
    fn vary_value_partitions_entry_key() {
        let rule = vary_value_on("device_class");
        let headers = HeaderMap::new();
        let cookies: ahash::AHashMap<String, String> = ahash::AHashMap::default();
        let mobile = build_entry_key(
            "base",
            CacheScope::Public,
            None,
            &rule,
            &headers,
            &cookies,
            &vars(&[("device_class", "mobile")]),
        );
        let desktop = build_entry_key(
            "base",
            CacheScope::Public,
            None,
            &rule,
            &headers,
            &cookies,
            &vars(&[]),
        );
        assert!(mobile.contains("\nv:mobile"), "{mobile}");
        assert!(desktop.contains("\nv:"), "{desktop}");
        assert_ne!(mobile, desktop);
        // Repeating the same variable value hits the same key.
        let mobile_repeat = build_entry_key(
            "base",
            CacheScope::Public,
            None,
            &rule,
            &headers,
            &cookies,
            &vars(&[("device_class", "mobile")]),
        );
        assert_eq!(mobile, mobile_repeat);
    }
}
