//! Evaluation of the `map` directive.

use std::cmp::Reverse;

use ferric_core::config::layer::LayeredConfiguration;
use ferric_core::config::{
    ServerConfiguration, ServerConfigurationBlock, ServerConfigurationDirectiveEntry,
    ServerConfigurationValue, Variables,
};
use ferric_http::regexes::RegexTable;
use ferric_http::variables::resolve_source;

#[derive(Clone, Copy)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum MapBlockDirective {
    Default,
    Exact,
    Regex,
}

impl MapBlockDirective {
    pub(crate) const ALL: [Self; 3] = [Self::Default, Self::Exact, Self::Regex];

    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Exact => "exact",
            Self::Regex => "regex",
        }
    }
}

#[derive(Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct UnknownMapBlockDirective;

impl TryFrom<&str> for MapBlockDirective {
    type Error = UnknownMapBlockDirective;

    fn try_from(name: &str) -> Result<Self, Self::Error> {
        Self::ALL
            .into_iter()
            .find(|directive| directive.name() == name)
            .ok_or(UnknownMapBlockDirective)
    }
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) const CASE_INSENSITIVE: &str = "case_insensitive";

/// The destination variables and their values. Of maps with one destination, the last counts.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn evaluate_map_directives(
    config: &LayeredConfiguration,
    variables: &impl Variables,
    regexes: &RegexTable,
) -> Vec<(String, String)> {
    config
        .get_entries_in_application_order("map", true)
        .into_iter()
        .filter_map(|entry| evaluate_map(entry, variables, regexes))
        .collect()
}

/// Returns `None` for an entry that the validator refuses.
fn evaluate_map(
    entry: &ServerConfigurationDirectiveEntry,
    variables: &impl Variables,
    regexes: &RegexTable,
) -> Option<(String, String)> {
    let [source, destination] = entry.args.as_slice() else {
        return None;
    };
    let block = entry.children.as_ref()?;
    // As in nginx, a header that the request does not have is like an empty one.
    let source = resolve_source(source, variables).unwrap_or_default();
    let value = exact_match(block, &source, variables)
        .or_else(|| wildcard_match(block, &source, variables))
        .or_else(|| regex_match(block, &source, variables, regexes))
        .or_else(|| {
            block
                .get_value(MapBlockDirective::Default.name())
                .and_then(|value| value.as_string_with_interpolations(variables))
        })
        .unwrap_or_default();
    Some((destination.as_str()?.to_string(), value))
}

/// The patterns and results of the `exact` or `regex` entries.
fn pattern_entries(
    block: &ServerConfigurationBlock,
    directive: MapBlockDirective,
) -> impl Iterator<
    Item = (
        &str,
        &ServerConfigurationValue,
        &ServerConfigurationDirectiveEntry,
    ),
> {
    block
        .directives
        .get(directive.name())
        .into_iter()
        .flatten()
        .filter_map(|entry| match entry.args.as_slice() {
            [pattern, result] => Some((pattern.as_str()?, result, entry)),
            _ => None,
        })
}

fn exact_match(
    block: &ServerConfigurationBlock,
    source: &str,
    variables: &impl Variables,
) -> Option<String> {
    pattern_entries(block, MapBlockDirective::Exact)
        .find(|(pattern, ..)| !pattern.contains('*') && *pattern == source)
        .and_then(|(_, result, _)| result.as_string_with_interpolations(variables))
}

/// The result of the matching pattern with the most characters other than `*`, and of
/// equal ones, of the first.
fn wildcard_match(
    block: &ServerConfigurationBlock,
    source: &str,
    variables: &impl Variables,
) -> Option<String> {
    pattern_entries(block, MapBlockDirective::Exact)
        .filter(|(pattern, ..)| pattern.contains('*') && matches_wildcard(pattern, source))
        // `min_by_key` keeps the first of equal ones.
        .min_by_key(|(pattern, ..)| Reverse(pattern.chars().filter(|&c| c != '*').count()))
        .and_then(|(_, result, _)| result.as_string_with_interpolations(variables))
}

/// Whether the whole text matches the pattern, in which `*` stands for any characters.
fn matches_wildcard(pattern: &str, text: &str) -> bool {
    let Some((start, rest)) = pattern.split_once('*') else {
        return pattern == text;
    };
    let (middle, end) = rest.rsplit_once('*').unwrap_or(("", rest));
    text.strip_prefix(start)
        .and_then(|text| text.strip_suffix(end))
        .is_some_and(|text| {
            middle
                .split('*')
                .try_fold(text, |text, part| {
                    text.split_once(part).map(|(_, after)| after)
                })
                .is_some()
        })
}

fn regex_match(
    block: &ServerConfigurationBlock,
    source: &str,
    variables: &impl Variables,
    regexes: &RegexTable,
) -> Option<String> {
    pattern_entries(block, MapBlockDirective::Regex).find_map(|(pattern, result, entry)| {
        let regex = regexes.get(pattern, is_case_insensitive(entry))?;
        let captures = regex.captures(source)?;
        let mut text = String::new();
        captures.expand(&result.as_regex_replacement(variables)?, &mut text);
        Some(text)
    })
}

/// Whether a `regex` entry matches without regard to case.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn is_case_insensitive(entry: &ServerConfigurationDirectiveEntry) -> bool {
    let options = entry.children.as_ref();
    options.is_some_and(|options| options.get_flag(CASE_INSENSITIVE))
}

/// The regular expressions of all `map` blocks, and whether each matches without regard to case.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn configured_patterns(
    configuration: &ServerConfiguration,
) -> impl Iterator<Item = (&str, bool)> {
    configuration
        .entries_in_all_blocks("map")
        .into_iter()
        .filter_map(|entry| entry.children.as_ref())
        .flat_map(|block| pattern_entries(block, MapBlockDirective::Regex))
        .map(|(pattern, _, entry)| (pattern, is_case_insensitive(entry)))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Requirement (map.md): `*` matches any characters, and the rest of the pattern matches
    // itself. The pattern stands for the whole source.
    #[test]
    fn wildcard_matches_whole_input_with_literal_metacharacters() {
        for (pattern, matching, other) in [
            (
                "/a.b/*",
                &["/a.b/c/d", "/a.b/", "/a.b/c\nd"][..],
                &["/axb/c", "x/a.b/c"][..],
            ),
            ("*.php", &[".php", "/a.php"], &["/a.php5", "php"]),
            ("a*b*c", &["abc", "a1b2c", "abbc"], &["acb", "ab", "ac"]),
            ("a*a", &["aa", "aba"], &["a"]),
            ("*ab*ab*", &["abab", "xab-abx"], &["ab", "aab"]),
            ("a**b", &["ab", "a*b"], &["a"]),
            ("*", &["", "x"], &[]),
        ] {
            for text in matching {
                assert!(matches_wildcard(pattern, text), "{pattern} {text}");
            }
            for text in other {
                assert!(!matches_wildcard(pattern, text), "{pattern} {text}");
            }
        }
    }

    #[test]
    fn map_block_directive_names_round_trip() {
        assert_eq!(
            MapBlockDirective::ALL
                .map(MapBlockDirective::name)
                .join(", "),
            "default, exact, regex"
        );
        for directive in MapBlockDirective::ALL {
            assert_eq!(
                MapBlockDirective::try_from(directive.name())
                    .map(MapBlockDirective::name)
                    .ok(),
                Some(directive.name())
            );
        }
        std::assert_matches!(
            MapBlockDirective::try_from("prefix").map(MapBlockDirective::name),
            Err(UnknownMapBlockDirective)
        );
    }
}
