//! `ETag` construction, parsing, and validation utilities.

use ferric_http::entity_tag::{EntityTagCondition, InvalidEntityTagList};
use http::header::{self, HeaderValue};

use crate::util::last_modified::LastModified;

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn build_etag_header_map(
    etag: Option<&str>,
    vary: Option<HeaderValue>,
    content_type: Option<&str>,
    cache_control: Option<&str>,
) -> http::HeaderMap {
    let mut header_map = http::HeaderMap::new();
    if let Some(etag) = etag.and_then(|e| HeaderValue::from_str(&weak_etag(e)).ok()) {
        header_map.insert(header::ETAG, etag);
    }
    if let Some(v) = vary {
        header_map.insert(header::VARY, v);
    }
    if let Some(content_type) = content_type.and_then(|ct| HeaderValue::from_str(ct).ok()) {
        header_map.insert(header::CONTENT_TYPE, content_type);
    }
    if let Some(cache_control) = cache_control.and_then(|cc| HeaderValue::from_str(cc).ok()) {
        header_map.insert(header::CACHE_CONTROL, cache_control);
    }
    header_map
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn build_last_modified_header_map(
    last_modified: Option<LastModified>,
    vary: Option<HeaderValue>,
    content_type: Option<&str>,
    cache_control: Option<&str>,
) -> http::HeaderMap {
    let mut header_map = http::HeaderMap::new();
    // An HTTP date is always a valid header value, so `ok()` drops nothing.
    if let Some(mdate) = last_modified
        .and_then(|modified| HeaderValue::from_str(&httpdate::fmt_http_date(modified.date())).ok())
    {
        header_map.insert(header::LAST_MODIFIED, mdate);
    }
    if let Some(v) = vary {
        header_map.insert(header::VARY, v);
    }
    if let Some(content_type) = content_type.and_then(|ct| HeaderValue::from_str(ct).ok()) {
        header_map.insert(header::CONTENT_TYPE, content_type);
    }
    if let Some(cache_control) = cache_control.and_then(|cc| HeaderValue::from_str(cc).ok()) {
        header_map.insert(header::CACHE_CONTROL, cache_control);
    }
    header_map
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn split_etag_request(etag: &str) -> Vec<String> {
    let mut is_quote = false;
    let mut result = Vec::new();
    let mut current = String::new();
    let mut chars = etag.chars();

    while let Some(c) = chars.next() {
        if c == '"' {
            is_quote = !is_quote;
        } else if c == ',' && !is_quote {
            let trimmed = current.trim().to_owned();
            if !trimmed.is_empty() {
                result.push(trimmed);
            }
            current.clear();
        } else if c == '\\' && is_quote {
            if let Some(next) = chars.next() {
                current.push(next);
            }
        } else {
            current.push(c);
        }
    }
    let trimmed = current.trim().to_owned();
    if !trimmed.is_empty() {
        result.push(trimmed);
    }
    result
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn weak_etag(opaque: &str) -> String {
    format!("W/\"{opaque}\"")
}

/// Whether the `If-None-Match` field lines name the representation whose
/// opaque tag is `opaque`, `None` when it has no tag: a listed entity tag matches by weak comparison
/// (RFC 9110 sections 8.8.3.2 and 13.1.2), and `*` matches any current
/// representation. The lines are parsed as one `#entity-tag` list with
/// [`ferric_http::entity_tag`]; a field that is not a valid list matches
/// nothing.
#[expect(
    clippy::redundant_pub_crate,
    reason = "used by the static file stage, a sibling module; `pub` would trip unreachable_pub"
)]
pub(crate) fn if_none_match_lists<'a>(
    lines: impl IntoIterator<Item = &'a HeaderValue>,
    opaque: Option<&str>,
) -> bool {
    match EntityTagCondition::parse_lines(lines) {
        Ok(Some(condition)) => condition.matches_weak(opaque.map(str::as_bytes)),
        Ok(None) | Err(InvalidEntityTagList) => false,
    }
}

#[cfg(test)]
mod tests {
    use std::time::SystemTime;

    use super::*;

    fn lines(values: &[&'static [u8]]) -> Vec<HeaderValue> {
        values
            .iter()
            .map(|value| HeaderValue::from_bytes(value).unwrap())
            .collect()
    }

    #[test]
    fn if_none_match_lists_uses_weak_comparison_across_lines() {
        let tag = Some("abc-precompress-dcb-00ff");
        assert!(if_none_match_lists(
            &lines(&[b"W/\"abc-precompress-dcb-00ff\""]),
            tag
        ));
        assert!(if_none_match_lists(
            &lines(&[b"\"abc-precompress-dcb-00ff\""]),
            tag
        ));
        assert!(if_none_match_lists(
            &lines(&[b"\"x\"", b" , W/\"y,z\",  W/\"abc-precompress-dcb-00ff\" ,"]),
            tag
        ));
        assert!(!if_none_match_lists(
            &lines(&[b"W/\"abc-precompress-dcz-00ff\""]),
            tag
        ));
        assert!(!if_none_match_lists(&lines(&[b"W/\"abc\""]), tag));
        assert!(!if_none_match_lists(&lines(&[]), tag));
        assert!(if_none_match_lists(&lines(&[b"*"]), tag));
        // Without a tag, only `*` names the representation.
        assert!(if_none_match_lists(&lines(&[b"*"]), None));
        assert!(!if_none_match_lists(&lines(&[b"\"\""]), None));
    }

    #[test]
    fn if_none_match_lists_ignores_an_invalid_field() {
        let tag = Some("abc");
        // Control: the valid line alone matches.
        assert!(if_none_match_lists(&lines(&[b"W/\"abc\""]), tag));
        for bad in [
            &b"W/\"abc\", *"[..],
            b"W/\"abc\" W/\"def\"",
            b"abc",
            b"W/\"abc",
            b"w/\"abc\"",
            b"W/\"a\\\"bc\"",
        ] {
            assert!(!if_none_match_lists(&lines(&[bad]), tag), "{bad:?}");
            assert!(
                !if_none_match_lists(&lines(&[b"W/\"abc\"", bad]), tag),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn split_etag_multiple() {
        let tags = split_etag_request("\"abc\", \"def\", \"ghi\"");
        assert_eq!(tags, vec!["abc", "def", "ghi"]);
    }

    #[test]
    fn split_etag_weak() {
        // Note: split_etag_request strips quotes from individual tokens
        let tags = split_etag_request("W/\"abc\", \"def\"");
        assert_eq!(tags, vec!["W/abc", "def"]);
    }

    #[test]
    fn split_etag_with_escaped_quotes() {
        let tags = split_etag_request("\"ab\\\"c\"");
        assert_eq!(tags, vec!["ab\"c"]);
    }

    #[test]
    fn split_etag_empty() {
        let tags = split_etag_request("");
        assert_eq!(tags, [] as [String; 0]);
    }

    #[test]
    fn split_etag_trailing_comma() {
        let tags = split_etag_request("\"abc\",");
        assert_eq!(tags, vec!["abc"]);
    }

    #[test]
    fn configured_values_that_cannot_be_headers_are_skipped() {
        let map = build_etag_header_map(
            Some("etag"),
            Some(HeaderValue::from_static("Accept-Encoding")),
            Some("text/plain\r\nX-Injected: yes"),
            Some("public\u{1}"),
        );
        assert!(!map.contains_key(header::CONTENT_TYPE));
        assert!(!map.contains_key(header::CACHE_CONTROL));
        assert!(map.contains_key(header::ETAG));
        assert!(map.contains_key(header::VARY));
    }

    #[test]
    fn configured_values_that_are_valid_headers_are_kept() {
        let map = build_etag_header_map(
            Some("etag"),
            None,
            Some("text/plain"),
            Some("public, max-age=60"),
        );
        assert_eq!(map.get(header::CONTENT_TYPE).unwrap(), "text/plain");
        assert_eq!(
            map.get(header::CACHE_CONTROL).unwrap(),
            "public, max-age=60"
        );
    }

    #[test]
    fn last_modified_map_skips_unusable_values() {
        let map = build_last_modified_header_map(
            Some(LastModified::new(
                SystemTime::UNIX_EPOCH,
                SystemTime::UNIX_EPOCH,
            )),
            None,
            Some("text/plain\nX-Injected: yes"),
            Some("no-cache\n"),
        );
        assert!(!map.contains_key(header::CONTENT_TYPE));
        assert!(!map.contains_key(header::CACHE_CONTROL));
        assert!(map.contains_key(header::LAST_MODIFIED));
    }
}
