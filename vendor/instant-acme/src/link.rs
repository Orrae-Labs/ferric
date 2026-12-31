//! `Link` header fields (RFC 8288).

use http::header::LINK;
use http::HeaderMap;
use url::Url;

/// The target of the first link in `headers` with the relation type `relation`. A relative target
/// is resolved with `base`, the URL of the response.
pub(crate) fn find(headers: &HeaderMap, relation: &str, base: &str) -> Option<String> {
    headers
        .get_all(LINK)
        .into_iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| split_unquoted(value, ','))
        .find_map(|link| {
            let (target, parameters) = link.trim().strip_prefix('<')?.split_once('>')?;
            // Only the first `rel` parameter counts (section 3.3).
            let relations = split_unquoted(parameters, ';').find_map(|parameter| {
                let (name, value) = parameter.split_once('=')?;
                name.trim()
                    .eq_ignore_ascii_case("rel")
                    .then(|| value.trim().trim_matches('"'))
            })?;
            relations
                .split_ascii_whitespace()
                .any(|found| found.eq_ignore_ascii_case(relation))
                .then_some(target)
        })
        .and_then(|target| Url::parse(base).ok()?.join(target.trim()).ok())
        .map(String::from)
}

/// Splits `value` at each `separator` that is not in a quoted string or a target in `<>`.
fn split_unquoted(value: &str, separator: char) -> impl Iterator<Item = &str> {
    let mut end = None;
    let mut is_escaped = false;
    value.split(move |character| {
        if is_escaped {
            is_escaped = false;
            return false;
        }
        match (end, character) {
            (Some('"'), '\\') => is_escaped = true,
            (Some(expected), _) if expected == character => end = None,
            (Some(_), _) => {}
            (None, '"') => end = Some('"'),
            (None, '<') => end = Some('>'),
            (None, _) => return character == separator,
        }
        false
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // Requirement (RFC 8288 section 3): a field has any number of links, targets can be relative,
    // and `rel` is a list of types that are compared without case.
    #[test]
    fn finds_the_link_with_the_relation() {
        const BASE: &str = "https://ca.test/acme/cert/1";
        for (fields, expected) in [
            (
                vec!["<https://ca.test/a>;rel=\"wanted\""],
                Some("https://ca.test/a"),
            ),
            (
                vec!["<https://ca.test/a>; REL = Wanted"],
                Some("https://ca.test/a"),
            ),
            (
                vec!["</a?x=1,2;3>; rel=\"up wanted\""],
                Some("https://ca.test/a?x=1,2;3"),
            ),
            (
                vec![
                    "</dir>;rel=\"index\"",
                    "</up>;rel=up, <2>;rel=wanted, <3>;rel=wanted",
                ],
                Some("https://ca.test/acme/cert/2"),
            ),
            (vec![r#"</a>; title="x\", </b>; rel=wanted"; rel=up"#], None),
            (vec!["</a>; rel=up; rel=wanted"], None),
            (
                vec![
                    "</a>; rel=unwanted",
                    "/a; rel=wanted",
                    "</a; rel=wanted",
                    "",
                ],
                None,
            ),
        ] {
            let mut headers = HeaderMap::new();
            for field in &fields {
                headers.append(LINK, field.parse().unwrap());
            }
            assert_eq!(
                find(&headers, "wanted", BASE).as_deref(),
                expected,
                "{fields:?}"
            );
        }
    }
}
