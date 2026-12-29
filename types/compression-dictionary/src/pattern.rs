//! `Use-As-Dictionary` `match` patterns (RFC 9842 section 2.1.1).

use std::fmt;

use http::HeaderValue;

use crate::VersionedName;

/// A `Use-As-Dictionary` `match` value (RFC 9842 section 2.1.1): an
/// absolute path of literal characters and `*` wildcards.
///
/// This is the subset of URL Pattern syntax that needs no escaping and
/// has no groups, so the server can match it exactly as a browser does:
/// each `*` matches any run of characters, `/` included, and everything
/// else matches itself, case-sensitively, on the percent-encoded path.
///
/// The `Use-As-Dictionary` header value for the pattern (RFC 9842 section
/// 2.1) is built and checked once, when the pattern is.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct MatchPattern {
    pattern: String,
    use_as_dictionary: HeaderValue,
}

/// Why a configured pattern was refused.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PatternError {
    /// The pattern does not start with `/`.
    NotAbsolute,
    /// The pattern starts with `//`. A URL built from its literal prefix,
    /// such as the dictionary's `Link` URL, would be a network-path
    /// reference (RFC 3986 section 4.2) that resolves to another host.
    NetworkPath,
    /// The byte at `offset` is outside printable ASCII, or is special in a
    /// URL pattern (`: ( ) ? + { } \ #`) or a quote.
    UnsupportedByte { offset: usize },
    /// The byte at `offset` is one that browsers percent-encode in a path: the
    /// path percent-encode set of the WHATWG URL Standard, without the bytes
    /// of [`UnsupportedByte`](Self::UnsupportedByte).
    UnencodedByte { offset: usize },
    /// A segment is `.` or `..`, which browsers remove from a path.
    DotSegment,
}

impl fmt::Display for PatternError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAbsolute => formatter.write_str("the pattern must start with `/`"),
            Self::NetworkPath => formatter.write_str(
                "the pattern must not start with `//`, which a browser reads as another host",
            ),
            Self::UnsupportedByte { offset } => write!(
                formatter,
                "the character at byte {offset} is not allowed; use literal path characters and `*`"
            ),
            Self::UnencodedByte { offset } => write!(
                formatter,
                "browsers percent-encode the character at byte {offset}, so the pattern would match no request; write it percent-encoded"
            ),
            Self::DotSegment => formatter.write_str(
                "browsers remove `.` and `..` segments from a path, so the pattern would match no request",
            ),
        }
    }
}

impl std::error::Error for PatternError {}

/// Pattern text in which every byte is `*` or passes
/// [`is_plain_pattern_byte`], and which can match the path of a browser.
struct PatternText(String);

impl PatternText {
    fn new(text: String) -> Result<Self, PatternError> {
        let offset_of = |is_refused: fn(u8) -> bool| text.bytes().position(is_refused);
        if let Some(offset) = offset_of(|byte| byte != b'*' && !is_plain_pattern_byte(byte)) {
            return Err(PatternError::UnsupportedByte { offset });
        }
        if let Some(offset) = offset_of(is_percent_encoded_by_browsers) {
            return Err(PatternError::UnencodedByte { offset });
        }
        if text.split('/').any(is_dot_segment) {
            return Err(PatternError::DotSegment);
        }
        Ok(Self(text))
    }

    #[expect(
        clippy::expect_used,
        reason = "every byte the constructor accepts is a valid header byte, and `http` has no infallible conversion from checked text"
    )]
    fn use_as_dictionary(&self) -> HeaderValue {
        // The text holds no `"` or `\`, so it needs no escaping inside a
        // structured-field String.
        HeaderValue::from_str(&format!("match=\"{}\"", self.0))
            .expect("pattern text is visible ASCII")
    }
}

impl MatchPattern {
    /// Builds the pattern for a request path such as `/js/app.3f9a1c2b.js`,
    /// giving `/js/app.*.js`.
    ///
    /// Returns `None` when the last path segment has no version token, when
    /// the path starts with `//` (see [`PatternError::NetworkPath`]), or
    /// when the path has a character that is special in a URL pattern
    /// (`* : ( ) ? + { } \ #`), a quote, or a byte outside printable ASCII, and
    /// when no browser sends such a path (see [`PatternError::UnencodedByte`]
    /// and [`PatternError::DotSegment`]).
    /// Escaping those would be possible; refusing them keeps the pattern a
    /// plain literal plus one wildcard, at the cost of never offering such
    /// a path as a dictionary.
    #[must_use]
    pub fn for_request_path(path: &str) -> Option<Self> {
        let last_slash = path.rfind('/')?;
        if !path.starts_with('/') || path.starts_with("//") {
            return None;
        }
        let (directory, file_name) = path.split_at_checked(last_slash + 1)?;
        let versioned = VersionedName::parse(file_name)?;
        let pattern = format!("{directory}{}*{}", versioned.prefix(), versioned.suffix());
        let version_is_the_only_wildcard = pattern.matches('*').count() == 1;
        if !version_is_the_only_wildcard {
            return None;
        }
        PatternText::new(pattern).ok().map(Self::from_text)
    }

    fn from_text(text: PatternText) -> Self {
        Self {
            use_as_dictionary: text.use_as_dictionary(),
            pattern: text.0,
        }
    }

    /// Parses a configured pattern such as `/articles/*`.
    ///
    /// # Errors
    ///
    /// Returns a [`PatternError`] when the pattern is not an absolute path
    /// of literal characters and `*`.
    pub fn parse(text: &str) -> Result<Self, PatternError> {
        if !text.starts_with('/') {
            return Err(PatternError::NotAbsolute);
        }
        if text.starts_with("//") {
            return Err(PatternError::NetworkPath);
        }
        PatternText::new(text.to_owned()).map(Self::from_text)
    }

    /// True when `path`, the percent-encoded path of a request URL,
    /// matches the pattern.
    #[must_use]
    pub fn matches(&self, path: &str) -> bool {
        let mut literals = self.pattern.split('*');
        let Some(first) = literals.next() else {
            return false;
        };
        let Some(mut rest) = path.strip_prefix(first) else {
            return false;
        };
        let Some(last) = literals.next_back() else {
            // No `*`: the whole pattern is one literal.
            return rest.is_empty();
        };
        for middle in literals {
            let Some((_before, after)) = rest.split_once(middle) else {
                return false;
            };
            rest = after;
        }
        rest.ends_with(last)
    }

    /// The text before the first `*`, for example `/articles/` for
    /// `/articles/*`. Every path the pattern matches starts with it.
    #[must_use]
    pub fn literal_prefix(&self) -> &str {
        self.pattern
            .split_once('*')
            .map_or(&self.pattern, |(prefix, _rest)| prefix)
    }

    /// The directory part of [`literal_prefix`](Self::literal_prefix):
    /// everything up to and including its last `/`, for example
    /// `/articles/` for `/articles/*` and `/a/` for `/a/b*`. Every pattern
    /// starts with `/`, so this is never empty.
    #[must_use]
    pub fn literal_directory(&self) -> &str {
        self.literal_prefix()
            .trim_end_matches(|character| character != '/')
    }

    /// The pattern text, for example `/js/app.*.js`.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.pattern
    }

    /// The full `Use-As-Dictionary` header value, for example
    /// `match="/js/app.*.js"`.
    #[must_use]
    pub const fn use_as_dictionary_value(&self) -> &HeaderValue {
        &self.use_as_dictionary
    }
}

const fn is_percent_encoded_by_browsers(byte: u8) -> bool {
    matches!(byte, b'<' | b'>' | b'^' | b'`')
}

/// Whether `segment` is a single-dot or double-dot segment of the WHATWG URL
/// Standard, where a dot can also be written as `%2e`.
fn is_dot_segment(segment: &str) -> bool {
    matches!(
        segment.to_ascii_lowercase().replace("%2e", ".").as_str(),
        "." | ".."
    )
}

const fn is_plain_pattern_byte(byte: u8) -> bool {
    byte.is_ascii_graphic()
        && !matches!(
            byte,
            b'*' | b':' | b'(' | b')' | b'?' | b'+' | b'{' | b'}' | b'\\' | b'"' | b'#'
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn match_pattern_replaces_the_version_with_a_wildcard() {
        let pattern = MatchPattern::for_request_path("/js/app.3f9a1c2b.js").expect("versioned");
        assert_eq!(pattern.as_str(), "/js/app.*.js");
        assert_eq!(
            pattern.use_as_dictionary_value().as_bytes(),
            br#"match="/js/app.*.js""#
        );
        assert_eq!(
            MatchPattern::for_request_path("/assets/index-BqR4n2Jd.js")
                .map(|pattern| pattern.as_str().to_owned()),
            Some("/assets/index-*.js".to_owned())
        );
        // A percent-encoded path stays percent-encoded (RFC 9842 section
        // 2.1.1 matches on the encoded path).
        assert_eq!(
            MatchPattern::for_request_path("/d%C3%BCsseldorf/app.3f9a1c2b.js")
                .map(|pattern| pattern.as_str().to_owned()),
            Some("/d%C3%BCsseldorf/app.*.js".to_owned())
        );
    }

    #[test]
    fn match_pattern_refuses_special_characters_and_plain_names() {
        for path in [
            "/js/app.js",
            "js/app.3f9a1c2b.js",
            "//js/app.3f9a1c2b.js",
            "//app.3f9a1c2b.js",
            "/js:x/app.3f9a1c2b.js",
            "/js(1)/app.3f9a1c2b.js",
            "/js*/app.3f9a1c2b.js",
            "/js/app*.3f9a1c2b.js",
            "/js/app.3f9a1c2b.min*.js",
            "/js\"/app.3f9a1c2b.js",
            "/js\\/app.3f9a1c2b.js",
            "/j s/app.3f9a1c2b.js",
            "/düsseldorf/app.3f9a1c2b.js",
            "",
        ] {
            assert_eq!(MatchPattern::for_request_path(path), None, "{path:?}");
        }
    }

    #[test]
    fn match_pattern_accepts_a_file_at_the_root() {
        assert_eq!(
            MatchPattern::for_request_path("/app.3f9a1c2b.js")
                .map(|pattern| pattern.as_str().to_owned()),
            Some("/app.*.js".to_owned())
        );
    }

    // URL Pattern (WHATWG) pathname rules for the subset accepted here: `*`
    // is a full wildcard, `(.*)`, so it matches any run of characters
    // including `/` and the empty string; other characters match
    // themselves, case-sensitively. RFC 9842 section 2.1.1 matches on the
    // percent-encoded path.
    fn matches(pattern: &str, path: &str) -> bool {
        MatchPattern::parse(pattern)
            .expect("valid pattern")
            .matches(path)
    }

    #[test]
    fn a_trailing_wildcard_matches_the_directory_and_below() {
        for path in ["/articles/", "/articles/a", "/articles/a/b.html"] {
            assert!(matches("/articles/*", path), "{path}");
        }
        for path in [
            "/articles",
            "/article/a",
            "/blog/articles/a",
            "/Articles/a",
            "",
        ] {
            assert!(!matches("/articles/*", path), "{path}");
        }
    }

    #[test]
    fn a_wildcard_crosses_slashes() {
        assert!(matches("/*.html", "/a.html"));
        assert!(matches("/*.html", "/a/b/c.html"));
        assert!(!matches("/*.html", "/a.htm"));
        assert!(!matches("/*.html", "/a.html/x"));
    }

    #[test]
    fn several_wildcards_match_in_order() {
        assert!(matches("/a*b*c", "/abc"));
        assert!(matches("/a*b*c", "/axxbyyc"));
        assert!(matches("/a*b*c", "/abbc"));
        assert!(!matches("/a*b*c", "/acb"));
        // The suffix may not reuse characters the prefix consumed.
        assert!(!matches("/ab*b", "/ab"));
        assert!(matches("/ab*b", "/abb"));
        // Nor may it reuse characters a middle literal consumed.
        assert!(!matches("/*ab*b", "/ab"));
        assert!(matches("/*ab*b", "/abb"));
    }

    #[test]
    fn a_pattern_without_a_wildcard_matches_only_itself() {
        assert!(matches("/page", "/page"));
        assert!(!matches("/page", "/page/"));
        assert!(!matches("/page", "/pages"));
    }

    #[test]
    fn matching_uses_the_percent_encoded_path() {
        // RFC 9842 section 2.1.1 example.
        assert!(matches("/d%C3%BCsseldorf", "/d%C3%BCsseldorf"));
        assert!(!matches("/d%C3%BCsseldorf", "/düsseldorf"));
    }

    #[test]
    fn literal_prefix_stops_at_the_first_wildcard() {
        let prefix = |pattern: &str| {
            MatchPattern::parse(pattern)
                .expect("valid pattern")
                .literal_prefix()
                .to_owned()
        };
        assert_eq!(prefix("/articles/*"), "/articles/");
        assert_eq!(prefix("/a/*/b/*"), "/a/");
        assert_eq!(prefix("/*"), "/");
        assert_eq!(prefix("/page"), "/page");
    }

    #[test]
    fn literal_directory_ends_at_the_last_slash_before_the_first_wildcard() {
        let directory = |pattern: &str| {
            MatchPattern::parse(pattern)
                .expect("valid pattern")
                .literal_directory()
                .to_owned()
        };
        for (pattern, expected) in [
            ("/articles/*", "/articles/"),
            ("/a/b*", "/a/"),
            ("/a/*/b/*", "/a/"),
            ("/articles/2026/*.html", "/articles/2026/"),
            ("/*.html", "/"),
            ("/*", "/"),
            ("/page", "/"),
            ("/", "/"),
            ("/a//b/*", "/a//b/"),
        ] {
            assert_eq!(directory(pattern), expected, "{pattern}");
        }
    }

    #[test]
    fn parse_refuses_relative_and_special_patterns() {
        assert_eq!(MatchPattern::parse(""), Err(PatternError::NotAbsolute));
        assert_eq!(
            MatchPattern::parse("articles/*"),
            Err(PatternError::NotAbsolute)
        );
        for (pattern, offset) in [
            ("/a:id", 2),
            ("/(x)", 1),
            ("/a?b", 2),
            ("/a+", 2),
            ("/{a}", 1),
            ("/a\\b", 2),
            ("/a\"b", 2),
            ("/a#b", 2),
            ("/a b", 2),
            ("/ü", 1),
        ] {
            assert_eq!(
                MatchPattern::parse(pattern),
                Err(PatternError::UnsupportedByte { offset }),
                "{pattern:?}"
            );
        }
        for pattern in ["//*", "//evil.example/js/*", "///x/*", "//"] {
            assert_eq!(
                MatchPattern::parse(pattern),
                Err(PatternError::NetworkPath),
                "{pattern:?}"
            );
        }
        for pattern in [
            "/",
            "/*",
            "/a/*",
            "/*.html",
            "/a-b_c~.%20/*",
            "/*//x",
            "/a//b/*",
        ] {
            assert_eq!(
                MatchPattern::parse(pattern).map(|parsed| parsed.as_str().to_owned()),
                Ok(pattern.to_owned()),
                "{pattern:?}"
            );
        }
    }

    // Requirement: a pattern is matched against the path that a browser sends. The
    // WHATWG URL Standard has these bytes in the path percent-encode set, and removes
    // the single-dot and double-dot segments.
    #[test]
    fn parse_refuses_what_no_browser_sends() {
        for (pattern, offset) in [("/a<b", 2), ("/a>*", 2), ("/^*", 1), ("/*`", 2)] {
            assert_eq!(
                MatchPattern::parse(pattern),
                Err(PatternError::UnencodedByte { offset }),
                "{pattern:?}"
            );
        }
        for pattern in ["/./*", "/a/../*", "/a/..", "/%2e/*", "/a/.%2E/b*"] {
            assert_eq!(
                MatchPattern::parse(pattern),
                Err(PatternError::DotSegment),
                "{pattern:?}"
            );
        }
        for pattern in ["/a%3Cb", "/.well-known/*", "/a/..b/*", "/...", "/a/.*"] {
            assert!(MatchPattern::parse(pattern).is_ok(), "{pattern:?}");
        }
        for path in ["/a^b/app.3f9a1c2b.js", "/a/../app.3f9a1c2b.js"] {
            assert_eq!(MatchPattern::for_request_path(path), None, "{path:?}");
        }
    }

    #[test]
    fn a_configured_pattern_is_sent_as_written() {
        assert_eq!(
            MatchPattern::parse("/articles/*")
                .expect("valid pattern")
                .use_as_dictionary_value(),
            r#"match="/articles/*""#
        );
    }

    #[test]
    fn every_pattern_byte_is_a_header_byte() {
        // `PatternText::use_as_dictionary` relies on this: no byte a pattern
        // may hold makes the header value invalid.
        for byte in 0..=u8::MAX {
            if byte == b'*' || is_plain_pattern_byte(byte) {
                assert!(HeaderValue::from_bytes(&[byte]).is_ok(), "{byte:#04x}");
            }
        }
    }

    #[test]
    fn a_parsed_pattern_has_its_header_value() {
        let pattern = MatchPattern::parse("/articles/*").expect("valid pattern");
        assert_eq!(
            pattern.use_as_dictionary_value().as_bytes(),
            br#"match="/articles/*""#
        );
    }
}
