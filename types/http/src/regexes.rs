//! Regular expressions of directives, compiled while the configuration loads.

use std::borrow::Cow;
use std::sync::Arc;

use ferric_core::shutdown::PerConfiguration;
use regex::Regex;
use rustc_hash::FxHashMap;

/// Compiles `pattern`. Validators call this too, so that they refuse every pattern that a request
/// could not use.
///
/// # Errors
///
/// Returns an error if the pattern is not valid or the compiled expression is too large.
pub fn compile(pattern: &str, is_case_insensitive: bool) -> Result<Regex, regex::Error> {
    regex::RegexBuilder::new(pattern)
        .case_insensitive(is_case_insensitive)
        .build()
}

/// The compiled regular expressions of one configuration.
#[derive(Default)]
pub struct RegexTable {
    case_sensitive: FxHashMap<String, Regex>,
    case_insensitive: FxHashMap<String, Regex>,
}

impl RegexTable {
    /// The compiled `pattern`. A request that began before a reload can ask for one that the
    /// new configuration does not have, which is compiled for this request. `None` if the pattern
    /// is one that the validator refuses.
    #[must_use]
    pub fn get(&self, pattern: &str, is_case_insensitive: bool) -> Option<Cow<'_, Regex>> {
        let table = if is_case_insensitive {
            &self.case_insensitive
        } else {
            &self.case_sensitive
        };
        table
            .get(pattern)
            .map(Cow::Borrowed)
            .or_else(|| compile(pattern, is_case_insensitive).ok().map(Cow::Owned))
    }
}

/// The table of the configuration in use, for a stage that outlives it.
#[derive(Default)]
pub struct ConfiguredRegexes {
    table: PerConfiguration<Arc<RegexTable>>,
}

impl ConfiguredRegexes {
    /// Compiles the patterns of the configuration that is being loaded. The second item of each
    /// says whether the pattern matches without regard to case. Call this in
    /// [`ModuleLoader::register_modules`](ferric_core::loader::ModuleLoader::register_modules).
    ///
    /// # Errors
    ///
    /// Returns the error of [`compile`].
    pub fn load<'a>(
        &self,
        patterns: impl IntoIterator<Item = (&'a str, bool)>,
    ) -> Result<(), regex::Error> {
        let mut table = RegexTable::default();
        for (pattern, is_case_insensitive) in patterns {
            let compiled = if is_case_insensitive {
                &mut table.case_insensitive
            } else {
                &mut table.case_sensitive
            };
            if !compiled.contains_key(pattern) {
                compiled.insert(pattern.to_owned(), compile(pattern, is_case_insensitive)?);
            }
        }
        self.table.set(Arc::new(table));
        Ok(())
    }

    /// The table of the configuration in use.
    #[must_use]
    pub fn current(&self) -> Arc<RegexTable> {
        self.table.get().map_or_default(|(_, table)| table)
    }
}

/// The first reference in `replacement` to a group that `regex` does not have, such as `$3` or
/// `$1a`, which refers to a group named `1a`. [`regex::Captures::expand`] would leave it out.
#[must_use]
pub fn unknown_group<'a>(regex: &Regex, replacement: &'a str) -> Option<&'a str> {
    let mut rest = replacement;
    while let Some((_, after)) = rest.split_once('$') {
        if let Some(after) = after.strip_prefix('$') {
            rest = after;
            continue;
        }
        let braced = after
            .strip_prefix('{')
            .and_then(|inner| inner.split_once('}'));
        let (name, after_name) = braced.unwrap_or_else(|| {
            let end = after
                .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .unwrap_or(after.len());
            after.split_at(end)
        });
        let is_known = if braced.is_none() && name.is_empty() {
            // Not a reference, but the character itself.
            true
        } else if let Ok(index) = name.parse::<usize>() {
            index < regex.captures_len()
        } else {
            regex.capture_names().flatten().any(|group| group == name)
        };
        if !is_known {
            return Some(name);
        }
        rest = after_name;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    // Requirement: a pattern of the configuration is compiled once, while the configuration
    // loads, and one of the configuration before still works.
    #[test]
    fn a_configured_pattern_is_compiled_once() {
        let regexes = ConfiguredRegexes::default();
        regexes.load([("^a$", false), ("^a$", true)]).unwrap();
        let table = regexes.current();
        for (is_case_insensitive, matches) in [(false, false), (true, true)] {
            let regex = table.get("^a$", is_case_insensitive).unwrap();
            std::assert_matches!(regex, Cow::Borrowed(_));
            assert_eq!(regex.is_match("A"), matches);
        }
        std::assert_matches!(table.get("^b$", false), Some(Cow::Owned(_)));
        assert!(table.get("(", false).is_none());
        assert!(regexes.load([("(", false)]).is_err());
    }

    // Requirement: a reference is unknown exactly if the `regex` crate expands it to nothing
    // for groups that all have a match.
    #[test]
    fn an_unknown_group_is_one_that_expands_to_nothing() {
        let regex = Regex::new("(a)(?P<name>b)").unwrap();
        let captures = regex.captures("ab").unwrap();
        for (replacement, unknown, expanded) in [
            ("$0-$1-$2-$name", None, "ab-a-b-b"),
            ("${1}a${name}", None, "aab"),
            ("$$1 $ 5 $$$1 $", None, "$1 $ 5 $a $"),
            ("${1", None, "${1"),
            ("$3", Some("3"), ""),
            ("$1a", Some("1a"), ""),
            ("$1 ${other}", Some("other"), "a "),
            ("${}", Some(""), ""),
        ] {
            assert_eq!(unknown_group(&regex, replacement), unknown, "{replacement}");
            let mut text = String::new();
            captures.expand(replacement, &mut text);
            assert_eq!(text, expanded, "{replacement}");
        }
    }
}
