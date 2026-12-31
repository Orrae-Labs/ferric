//! Cache groups (RFC 9875): responses that become outdated together.

use http::HeaderMap;
use http::header::HeaderName;
use sfv::{BareItemFromInput, visitor};

const CACHE_GROUPS: HeaderName = HeaderName::from_static("cache-groups");
const CACHE_GROUP_INVALIDATION: HeaderName = HeaderName::from_static("cache-group-invalidation");

/// The groups that a stored response belongs to.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(super) fn groups_of(headers: &HeaderMap) -> Vec<String> {
    parse(headers, &CACHE_GROUPS)
}

/// The groups that the answer to a request with an unsafe method makes outdated.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(super) fn invalidated_groups(headers: &HeaderMap) -> Vec<String> {
    parse(headers, &CACHE_GROUP_INVALIDATION)
}

/// Reads a List of Strings. Another member makes the whole field invalid, which then has no
/// effect (RFC 9651 section 1.1).
fn parse(headers: &HeaderMap, name: &HeaderName) -> Vec<String> {
    crate::structured::joined_lines(headers, name)
        .and_then(|value| {
            sfv::Parser::new(&*value)
                .parse_list_with_visitor(Strings(Some(Vec::new())))
                .ok()?
        })
        .unwrap_or_default()
}

/// The members so far, `None` after one that is no String.
struct Strings(Option<Vec<String>>);

impl<'de> visitor::ListVisitor<'de> for Strings {
    type Out = Option<Vec<String>>;

    fn entry(&mut self) -> impl visitor::EntryVisitor<'de> {
        StringVisitor(&mut self.0)
    }

    fn finish(self) -> Self::Out {
        self.0
    }
}

struct StringVisitor<'a>(&'a mut Option<Vec<String>>);

impl<'de> visitor::EntryVisitor<'de> for StringVisitor<'_> {
    fn item(self) -> impl visitor::ItemVisitor<'de> {
        |value: BareItemFromInput<'de>| {
            match (&mut *self.0, value) {
                (Some(strings), BareItemFromInput::String(string)) => {
                    strings.push(string.as_str().to_owned());
                }
                (strings, _) => *strings = None,
            }
            visitor::Ignored
        }
    }

    fn inner_list(self) -> impl visitor::InnerListVisitor<'de> {
        *self.0 = None;
        visitor::Ignored
    }
}

#[cfg(test)]
mod tests {
    use http::HeaderValue;

    use super::*;

    fn groups(lines: &[&str]) -> Vec<String> {
        let mut headers = HeaderMap::new();
        for line in lines {
            headers.append(CACHE_GROUPS, HeaderValue::from_str(line).unwrap());
        }
        groups_of(&headers)
    }

    #[test]
    fn groups_are_a_list_of_strings() {
        assert_eq!(groups(&["\"a\", \"B c\";x=1"]), ["a", "B c"]);
        assert_eq!(groups(&["\"a\"", "\"b\""]), ["a", "b"]);
        for invalid in ["a", "\"a\", b", "\"a\", (\"b\")", "\"a", "1", ""] {
            assert!(groups(&[invalid]).is_empty(), "{invalid}");
        }
        assert_eq!(groups(&[]), Vec::<String>::new());
    }

    // Requirement: RFC 9875 section 2: at least 32 groups with 32 characters.
    #[test]
    fn many_long_groups_are_read() {
        let names: Vec<_> = (0..100).map(|index| format!("{index:0>100}")).collect();
        let field = names
            .iter()
            .map(|name| format!("\"{name}\""))
            .collect::<Vec<_>>()
            .join(", ");
        assert_eq!(groups(&[&field]), names);
    }
}
