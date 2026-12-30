//! `ETag` construction, parsing, and validation utilities.

use ferric_http::entity_tag::{EntityTagCondition, InvalidEntityTagList};
use http::header::HeaderValue;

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

/// Whether the `If-Match` field lines let the request through. Ferric only
/// sends weak entity tags and the comparison is strong, so no tag matches and
/// only `*` does (RFC 9110 section 13.1.1). A field that is not a valid list
/// matches nothing.
#[expect(
    clippy::redundant_pub_crate,
    reason = "used by the static file stage, a sibling module; `pub` would trip unreachable_pub"
)]
pub(crate) fn if_match_passes<'a>(lines: impl IntoIterator<Item = &'a HeaderValue>) -> bool {
    matches!(
        EntityTagCondition::parse_lines(lines),
        Ok(Some(EntityTagCondition::Any))
    )
}

#[cfg(test)]
mod tests {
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

    // Requirement: only the wildcard passes, not a tag that is spelled `*`
    // (RFC 9110 sections 8.8.3 and 13.1.1).
    #[test]
    fn if_match_passes_only_the_wildcard() {
        assert!(if_match_passes(&lines(&[b"*"])));
        for refused in [
            &[&b"\"*\""[..]][..],
            &[b"W/\"abc\""],
            &[b"\"a\", *"],
            &[b"*", b"\"a\""],
            &[b"abc"],
            &[b"\"\xe9\""],
            &[b""],
        ] {
            assert!(!if_match_passes(&lines(refused)), "{refused:?}");
        }
    }
}
