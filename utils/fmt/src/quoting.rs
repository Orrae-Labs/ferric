use std::str::FromStr;

use ferricconf::{Config, Statement, Value};

use crate::config::QuoteStyle;

const fn is_bare_char(c: char) -> bool {
    !c.is_whitespace() && !matches!(c, '{' | '}' | '"' | '#' | ',' | ';')
}

fn is_valid_bare_string(s: &str) -> bool {
    // Values holding '[' or ']' are always quoted. ferricconf rebuilds some
    // bare bracketed values ("[::1]:80"), but no rule here relies on that.
    !s.is_empty() && !s.contains(['[', ']']) && s.chars().all(is_bare_char)
}

/// Whether ferricconf reads `s` without quotes as the same text. It reads "12.3" as a number and
/// "~/www" as an operator, and refuses "10s".
fn reads_back_as_text(s: &str) -> bool {
    let Ok(config) = Config::from_str(&format!("name {s}\n")) else {
        return false;
    };
    let [listed] = config.statements.as_slice() else {
        return false;
    };
    let directive = match &listed.statement {
        Statement::Directive(directive) => directive,
        Statement::HostBlock(_)
        | Statement::MatchBlock(_)
        | Statement::GlobalBlock(_)
        | Statement::SnippetBlock(_)
        | Statement::Comment(..) => return false,
    };
    matches!(directive.args.as_slice(), [Value::String(text, _)] if text == s)
}

/// Bare words the ferricconf lexer reads as a boolean, an operator or a keyword.
const RESERVED_WORDS: [&str; 9] = [
    "true", "false", "in", "==", "!=", "~", "~=", "snippet", "match",
];

fn should_quote(s: &str, style: QuoteStyle) -> bool {
    match style {
        QuoteStyle::AlwaysDouble => true,
        QuoteStyle::Auto => {
            s.contains("{{")
                || !is_valid_bare_string(s)
                || RESERVED_WORDS.contains(&s)
                || !reads_back_as_text(s)
        }
    }
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn escape_quoted_string(s: &str) -> String {
    let mut result = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\n' => result.push_str("\\n"),
            '\r' => result.push_str("\\r"),
            '\t' => result.push_str("\\t"),
            '\\' => result.push_str("\\\\"),
            '"' => result.push_str("\\\""),
            _ => result.push(c),
        }
    }
    result
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn format_string_value(s: &str, style: QuoteStyle) -> String {
    if should_quote(s, style) {
        format!("\"{}\"", escape_quoted_string(s))
    } else {
        s.to_string()
    }
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn format_raw_string(s: &str) -> String {
    format!("r\"{s}\"")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_valid_bare_string() {
        assert!(is_valid_bare_string("hello"));
        assert!(is_valid_bare_string("example.com"));
        assert!(is_valid_bare_string("/var/www/html"));
        assert!(is_valid_bare_string("localhost:8080"));
        assert!(is_valid_bare_string("path/to/file.txt"));
        assert!(is_valid_bare_string("key-value_name"));
        assert!(is_valid_bare_string("key=value"));

        assert!(!is_valid_bare_string(""));
        assert!(!is_valid_bare_string("hello world"));
        assert!(!is_valid_bare_string("hello\"world"));
    }

    // Requirement: formatting a file doesn't change the values in it.
    #[test]
    fn text_that_reads_as_something_else_is_quoted() {
        for text in [
            "123", "-123", "+123", "12.3", "-12.3", "1s", "10s", "12ab", "1-2", "~/www", "==a",
            "!=a", "!~a", "\\",
        ] {
            assert!(should_quote(text, QuoteStyle::Auto), "{text}");
        }
        for text in [
            "abc", ".5", ".abc", "-.5", "1.2.3.4", "a1", "-", "=a", "!a", "a~", "a\\",
        ] {
            assert!(!should_quote(text, QuoteStyle::Auto), "{text}");
        }
    }

    #[test]
    fn a_value_with_a_bracket_is_not_bare() {
        for bracketed in ["[::1]", "[::1]:80", "]x[", "[[a]]", "a[", "a]"] {
            assert!(!is_valid_bare_string(bracketed), "{bracketed}");
            assert!(should_quote(bracketed, QuoteStyle::Auto), "{bracketed}");
        }
    }

    #[test]
    fn test_should_quote_auto() {
        // Valid bare strings should not be quoted
        assert!(!should_quote("hello", QuoteStyle::Auto));
        assert!(!should_quote("example.com", QuoteStyle::Auto));
        assert!(!should_quote("/var/www", QuoteStyle::Auto));

        // Invalid bare strings should be quoted
        assert!(should_quote("", QuoteStyle::Auto));
        assert!(should_quote("hello world", QuoteStyle::Auto));

        // Keywords should be quoted
        assert!(should_quote("true", QuoteStyle::Auto));
        assert!(should_quote("false", QuoteStyle::Auto));
        assert!(should_quote("in", QuoteStyle::Auto));

        // Numbers should be quoted (to distinguish from Number tokens)
        assert!(should_quote("42", QuoteStyle::Auto));

        // Interpolation should be quoted
        assert!(should_quote("{{var}}", QuoteStyle::Auto));
        assert!(should_quote("prefix {{var}} suffix", QuoteStyle::Auto));

        // Jammed numbers should be quoted
        assert!(should_quote("12ab", QuoteStyle::Auto));
        assert!(should_quote("10s", QuoteStyle::Auto));
        assert!(should_quote("1s", QuoteStyle::Auto));
    }

    #[test]
    fn reserved_words_are_quoted() {
        for word in RESERVED_WORDS {
            assert!(should_quote(word, QuoteStyle::Auto), "{word}");
        }
        assert!(!should_quote("matcher", QuoteStyle::Auto));
    }

    #[test]
    fn test_should_quote_always_double() {
        assert!(should_quote("hello", QuoteStyle::AlwaysDouble));
        assert!(should_quote("example.com", QuoteStyle::AlwaysDouble));
    }

    #[test]
    fn test_escape_unescape_roundtrip() {
        let cases = vec![
            "hello world",
            "line1\nline2",
            "tab\there",
            "back\\slash",
            "quote\"inside",
            "",
            "multi\n\r\t\\\"escape",
        ];
        // Requirement: ferricconf reads the escaped string back as the original value.
        for case in cases {
            let escaped = escape_quoted_string(case);
            let config = ferricconf::Config::from_str(&format!("x \"{escaped}\"")).unwrap();
            assert_eq!(config.statements.len(), 1);
            let ferricconf::Statement::Directive(directive) = &config.statements[0].statement
            else {
                panic!("expected one directive for {case:?}");
            };
            let [ferricconf::Value::String(parsed, _)] = directive.args.as_slice() else {
                panic!("expected one string argument for {case:?}");
            };
            assert_eq!(parsed, case, "Roundtrip failed for: {case:?}");
        }
    }

    #[test]
    fn test_format_string_value() {
        assert_eq!(format_string_value("hello", QuoteStyle::Auto), "hello");
        assert_eq!(
            format_string_value("hello world", QuoteStyle::Auto),
            "\"hello world\""
        );
        assert_eq!(format_string_value("true", QuoteStyle::Auto), "\"true\"");
        assert_eq!(format_string_value("42", QuoteStyle::Auto), "\"42\"");
        assert_eq!(
            format_string_value("hello", QuoteStyle::AlwaysDouble),
            "\"hello\""
        );
    }
}
