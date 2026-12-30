//! Evaluation of the `map` directive.

use std::cmp::Reverse;

use ferric_core::config::layer::LayeredConfiguration;
use ferric_core::config::{
    ServerConfigurationBlock, ServerConfigurationDirectiveEntry,
    ServerConfigurationInterpolatedStringPart, ServerConfigurationValue, Variables,
};
use ferric_http::variables::resolve_source;
use regex::RegexBuilder;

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
) -> Vec<(String, String)> {
    config
        .get_entries_in_application_order("map", true)
        .into_iter()
        .filter_map(|entry| evaluate_map(entry, variables))
        .collect()
}

/// Returns `None` for an entry that the validator refuses.
fn evaluate_map(
    entry: &ServerConfigurationDirectiveEntry,
    variables: &impl Variables,
) -> Option<(String, String)> {
    let [source, destination] = entry.args.as_slice() else {
        return None;
    };
    let block = entry.children.as_ref()?;
    // As in nginx, a header that the request does not have is like an empty one.
    let source = resolve_source(source, variables).unwrap_or_default();
    let value = exact_match(block, &source, variables)
        .or_else(|| wildcard_match(block, &source, variables))
        .or_else(|| regex_match(block, &source, variables))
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
) -> Option<String> {
    pattern_entries(block, MapBlockDirective::Regex).find_map(|(pattern, result, entry)| {
        let is_case_insensitive = entry
            .children
            .as_ref()
            .is_some_and(|options| options.get_flag(CASE_INSENSITIVE));
        let regex = RegexBuilder::new(pattern)
            .case_insensitive(is_case_insensitive)
            .build()
            .ok()?;
        let captures = regex.captures(source)?;
        match result {
            ServerConfigurationValue::String(text, _) => Some(resolve_captures(text, &captures)),
            ServerConfigurationValue::InterpolatedString(parts, _) => Some(
                parts
                    .iter()
                    .map(|part| match part {
                        ServerConfigurationInterpolatedStringPart::String(text) => {
                            resolve_captures(text, &captures)
                        }
                        // The value can come from the client, so `$1` in it is text.
                        ServerConfigurationInterpolatedStringPart::Variable(_) => {
                            part.resolve(variables).into_owned()
                        }
                    })
                    .collect(),
            ),
            ServerConfigurationValue::Number(..)
            | ServerConfigurationValue::Float(..)
            | ServerConfigurationValue::Boolean(..) => None,
        }
    })
}

/// Resolve capture group references ($1, $2, etc.) in the result value.
fn resolve_captures(value: &str, captures: &regex::Captures) -> String {
    let mut result = String::new();
    let mut chars = value.chars().peekable();

    while let Some(c) = chars.next() {
        if c == '$' {
            let mut num_str = String::new();
            while let Some(&d) = chars.peek() {
                if d.is_ascii_digit() {
                    num_str.push(d);
                    chars.next();
                } else {
                    break;
                }
            }
            if let Ok(idx) = num_str.parse::<usize>() {
                if let Some(m) = captures.get(idx) {
                    result.push_str(m.as_str());
                } else {
                    // Capture group doesn't exist, keep reference literally
                    result.push('$');
                    result.push_str(&num_str);
                }
            } else {
                result.push('$');
                result.push_str(&num_str);
            }
        } else {
            result.push(c);
        }
    }

    result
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
