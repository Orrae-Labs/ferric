//! `No-Vary-Search` (draft-ietf-httpbis-no-vary-search-05): which URLs one response
//! answers although their queries differ.

use std::borrow::Cow;

use form_urlencoded::Serializer;
use http::HeaderMap;
use http::header::HeaderName;
use sfv::{BareItemFromInput, KeyRef, visitor};

const NO_VARY_SEARCH: HeaderName = HeaderName::from_static("no-vary-search");
const KEY_ORDER: &KeyRef = sfv::key_ref("key-order");
const PARAMS: &KeyRef = sfv::key_ref("params");
const EXCEPT: &KeyRef = sfv::key_ref("except");

/// How the response depends on the query, other than on every byte of it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(super) struct SearchVariation {
    significant: Significant,
    ignores_key_order: bool,
}

/// The parameters that make a difference. The names are sorted.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Significant {
    AllBut(Vec<String>),
    Only(Vec<String>),
}

impl SearchVariation {
    /// `None` when any difference of the query counts, which is the default and also
    /// what an invalid field means.
    pub(super) fn of(headers: &HeaderMap) -> Option<Self> {
        let value = crate::structured::joined_lines(headers, &NO_VARY_SEARCH)?;
        let fields = sfv::Parser::new(&*value)
            .parse_dictionary_with_visitor(Fields::default())
            .ok()?;
        let ignores_key_order = match fields.key_order {
            None => false,
            Some(Member::Boolean(value)) => value,
            Some(Member::Strings(_) | Member::Other) => return None,
        };
        // Step 5 of section 5.1 makes a value with neither `params` nor `except` the
        // default, but the examples in sections 5.2.1 and 6.1 have `key-order` alone.
        let significant = match (fields.params, fields.except) {
            (None, None) => Significant::AllBut(Vec::new()),
            (Some(Member::Strings(names)), None) => Significant::AllBut(sorted(names)),
            (None, Some(Member::Strings(names))) => Significant::Only(sorted(names)),
            (Some(_), _) | (_, Some(_)) => return None,
        };
        let is_default = !ignores_key_order
            && matches!(&significant, Significant::AllBut(names) if names.is_empty());
        (!is_default).then_some(Self {
            significant,
            ignores_key_order,
        })
    }

    /// The same path and query for all those that the response answers.
    ///
    /// The result stands for itself: its own simplified form is the same.
    pub(super) fn simplify(&self, path_and_query: &str) -> String {
        let (path, query) = split_query(path_and_query);
        let mut pairs: Vec<_> = form_urlencoded::parse(query.unwrap_or_default().as_bytes())
            .filter(|(name, _)| self.is_significant(name))
            .collect();
        if self.ignores_key_order {
            pairs.sort_by(|(left, _), (right, _)| left.encode_utf16().cmp(right.encode_utf16()));
        }
        if pairs.is_empty() {
            return path.to_owned();
        }
        let start = path.len() + 1;
        Serializer::for_suffix(format!("{path}?"), start)
            .extend_pairs(pairs)
            .finish()
    }

    fn is_significant(&self, name: &str) -> bool {
        let is_in = |names: &[String]| {
            names
                .binary_search_by(|other| other.as_str().cmp(name))
                .is_ok()
        };
        match &self.significant {
            Significant::AllBut(names) => !is_in(names),
            Significant::Only(names) => is_in(names),
        }
    }
}

/// Splits a target into its path and what follows the `?`.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(super) fn split_query(path_and_query: &str) -> (&str, Option<&str>) {
    path_and_query
        .split_once('?')
        .map_or((path_and_query, None), |(path, query)| (path, Some(query)))
}

fn sorted(mut names: Vec<String>) -> Vec<String> {
    names.sort_unstable();
    names.dedup();
    names
}

/// The name of a parameter in the encoding of forms.
fn parse_key(key: &str) -> String {
    let key: Cow<'_, str> = if key.contains('+') {
        Cow::Owned(key.replace('+', " "))
    } else {
        Cow::Borrowed(key)
    };
    percent_encoding::percent_decode_str(&key)
        .decode_utf8_lossy()
        .into_owned()
}

/// The members of the field that count. The last one of a name does.
#[derive(Default)]
struct Fields {
    key_order: Option<Member>,
    params: Option<Member>,
    except: Option<Member>,
}

enum Member {
    Boolean(bool),
    Strings(Vec<String>),
    Other,
}

impl<'de> visitor::DictionaryVisitor<'de> for Fields {
    type Out = Self;

    fn entry(&mut self, key: &'de KeyRef) -> impl visitor::EntryVisitor<'de> {
        let member = if key == KEY_ORDER {
            &mut self.key_order
        } else if key == PARAMS {
            &mut self.params
        } else if key == EXCEPT {
            &mut self.except
        } else {
            // Extensions of the field are ignored.
            return None;
        };
        Some(MemberVisitor(member))
    }

    fn finish(self) -> Self::Out {
        self
    }
}

struct MemberVisitor<'a>(&'a mut Option<Member>);

impl<'de> visitor::EntryVisitor<'de> for MemberVisitor<'_> {
    fn item(self) -> impl visitor::ItemVisitor<'de> {
        |value: BareItemFromInput<'de>| {
            *self.0 = Some(match value {
                BareItemFromInput::Boolean(value) => Member::Boolean(value),
                BareItemFromInput::Decimal(_)
                | BareItemFromInput::Integer(_)
                | BareItemFromInput::String(_)
                | BareItemFromInput::ByteSequence(_)
                | BareItemFromInput::Token(_)
                | BareItemFromInput::Date(_)
                | BareItemFromInput::DisplayString(_) => Member::Other,
            });
            visitor::Ignored
        }
    }

    fn inner_list(self) -> impl visitor::InnerListVisitor<'de> {
        StringsVisitor(self.0.insert(Member::Strings(Vec::new())))
    }
}

struct StringsVisitor<'a>(&'a mut Member);

impl<'de> visitor::InnerListVisitor<'de> for StringsVisitor<'_> {
    fn item(&mut self) -> impl visitor::ItemVisitor<'de> {
        |value: BareItemFromInput<'de>| {
            match (&mut *self.0, value) {
                (Member::Strings(names), BareItemFromInput::String(name)) => {
                    names.push(parse_key(name.as_str()));
                }
                (member, _) => *member = Member::Other,
            }
            visitor::Ignored
        }
    }

    fn finish(self) -> impl visitor::ParameterVisitor<'de> {
        visitor::Ignored
    }
}

#[cfg(test)]
mod tests {
    use http::HeaderValue;

    use super::*;

    fn variation(value: &str) -> Option<SearchVariation> {
        let mut headers = HeaderMap::new();
        headers.insert(NO_VARY_SEARCH, HeaderValue::from_str(value).unwrap());
        SearchVariation::of(&headers)
    }

    fn are_equivalent(field: &str, left: &str, right: &str) -> bool {
        let variation = variation(field).unwrap();
        let simplified = variation.simplify(left);
        assert_eq!(variation.simplify(&simplified), simplified, "{left}");
        simplified == variation.simplify(right)
    }

    // Requirement: draft section 5.2.1, the invalid examples and those that mean the default.
    #[test]
    fn invalid_and_default_fields_have_no_effect() {
        for value in [
            "key-order=\"not a boolean\"",
            "params=\"not an inner list\"",
            "params=(not-a-string)",
            "params=(\"a\" not-a-string)",
            "params=?0",
            "params=?1",
            "params=?1, except=(\"x\")",
            "params=(\"a\"), except=(\"x\")",
            "params=(), except=()",
            "except=\"not an inner list\"",
            "except=(not-a-string)",
            "except=?1",
            "params=(\"a\"), key-order=1",
            "params=(\"a\"",
            "params=()",
            "key-order=?0",
            "",
            "extension=1",
        ] {
            assert_eq!(variation(value), None, "{value}");
        }
        assert_eq!(SearchVariation::of(&HeaderMap::new()), None);
    }

    #[test]
    fn the_same_rule_is_equal_however_it_is_written() {
        for (left, right) in [
            ("key-order", "key-order=?1"),
            ("except=(\"x\"), key-order", "key-order, except=(\"x\")"),
            ("params=(\"a\" \"b\")", "params=(\"b\" \"a\";q=1 \"%61\")"),
            ("params=(\"a\")", "params=?1, params=(\"a\"), new=(1)"),
        ] {
            assert!(variation(left).is_some(), "{left}");
            assert_eq!(variation(left), variation(right), "{left} {right}");
        }
    }

    // Requirement: draft sections 5.3.1, 6 and 6.1.
    #[test]
    fn urls_are_compared_as_forms() {
        for (field, left, right, is_equivalent) in [
            ("key-order", "/", "/?", true),
            ("key-order", "/?a=x", "/?%61=%78", true),
            ("key-order", "/?a=%f6", "/?a=%ef%bf%bd", true),
            ("key-order", "/?a=x&&&&", "/?a=x", true),
            ("key-order", "/?a=", "/?a", true),
            ("key-order", "/?a=%20", "/?a=+&", true),
            ("key-order", "/?b=1&a=2", "/?a=2&b=1", true),
            ("key-order", "/?a=1&a=2", "/?a=2&a=1", false),
            ("key-order", "/?a=1", "/?a=2", false),
            ("key-order", "/x", "/y", false),
            ("params=(\"utm\")", "/?a=1&utm=2", "/?utm=3&a=1", true),
            ("params=(\"utm\")", "/?a=1&b=1", "/?b=1&a=1", false),
            ("params=(\"utm\")", "/?UTM=1", "/", false),
            ("except=(\"id\")", "/?id=1&x=2", "/?y&id=1", true),
            ("except=(\"id\")", "/?id=1", "/?id=2", false),
            ("except=()", "/?a=1", "/", true),
            ("params=(\"a%26b\")", "/?a%26b=1", "/", true),
            (
                "params=(\"%C3%A9+%E6%B0%97\")",
                "/?%C3%A9%20%E6%B0%97=3",
                "/?%C3%A9+%E6%B0%97=4",
                true,
            ),
        ] {
            assert_eq!(
                are_equivalent(field, left, right),
                is_equivalent,
                "{field}: {left} {right}"
            );
        }
    }

    // Requirement: parameters are sorted by UTF-16 code units, where U+10000 is less than
    // U+FFFD.
    #[test]
    fn parameters_are_sorted_by_code_units() {
        let sorted = variation("key-order").unwrap();
        assert_eq!(
            sorted.simplify("/?%EF%BF%BD&%F0%90%80%80&b=2&b=1&a"),
            "/?a=&b=2&b=1&%F0%90%80%80=&%EF%BF%BD="
        );
    }
}
