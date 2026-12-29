use std::borrow::Cow;
use std::fmt;

use ferric_http::path::{escape_path, is_path_char};
use smallvec::SmallVec;

#[derive(Debug, PartialEq, Eq)]
#[cfg_attr(
    not(feature = "fuzz"),
    expect(
        unreachable_pub,
        reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
    )
)]
pub struct CanonicalizedPath<'a> {
    /// Authoritative semantic path for routing, ACLs, cache keys, and scope checks.
    ///
    /// For `"*"` input: exactly `"*"`
    /// For `"/"` paths:
    /// - Characters that may stand in a path as they are, such as `a`, `+` or
    ///   `@`, decoded
    /// - `%2F`, `%5C` and `\` written as `/`
    /// - Every other character escaped, with uppercase hex digits, also if the
    ///   client sent it as it is, such as `ż` or `{`
    /// - Dot-segments and duplicate slashes resolved
    /// - Trailing slash preserved
    pub routing: Cow<'a, str>,

    /// Wire-safe serialization for upstream HTTP request line or `:path`.
    ///
    /// For `"*"` input: exactly `"*"`
    /// For `"/"` paths:
    /// - Every escape kept, with its hex digits uppercased for determinism
    /// - Dot-segments, also those written with `%2E`, and duplicate `/`s
    ///   resolved
    /// - Trailing slash preserved
    ///
    /// Do not parse this value for security decisions.
    pub forwarding: Cow<'a, str>,

    /// Untouched client input for audit logging, HMAC verification, and debugging.
    /// Never use for routing, ACLs, or cache keys.
    pub original: Cow<'a, str>,
}

/// Errors that can occur during path canonicalization.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    not(feature = "fuzz"),
    expect(
        unreachable_pub,
        reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
    )
)]
pub enum CanonicalizationError {
    /// Input does not start with `/` or contains invalid characters.
    MalformedPath,
    /// Malformed percent-encoding such as `%`, `%G`, `%2`, or incomplete triplets.
    MalformedPercent,
    /// Dot-segment resolution would escape above root (e.g., `/../admin`).
    RootEscape,
    /// Input contains a null byte (`\0`) in some form that cannot be handled.
    NullByte,
    /// A `.` or `..` next to a `%2F`, `%5C` or `\` (e.g., `/x/..%2Fadmin`). The
    /// recipient of the forwarded path may resolve it to another path than
    /// the one used for routing.
    EncodedDotSegment,
    /// Excessive nested encoding such as `%25xx` that would create a second decoding layer.
    ExcessiveEncoding,
}

impl fmt::Display for CanonicalizationError {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedPath => write!(f, "malformed request path"),
            Self::MalformedPercent => write!(f, "malformed percent-encoding"),
            Self::RootEscape => write!(f, "path escapes above root"),
            Self::NullByte => write!(f, "null byte in input"),
            Self::EncodedDotSegment => {
                write!(f, "dot segment next to an encoded slash or a backslash")
            }
            Self::ExcessiveEncoding => write!(f, "excessive nested encoding"),
        }
    }
}

impl std::error::Error for CanonicalizationError {}

/// Hex digit value of an ASCII byte, or `None` if the byte is not a hex digit.
#[inline]
const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Pops the last segment from a `/`-joined buffer built by pushing
/// `'/' + segment` per kept segment. An empty buffer means `..` escapes
/// above root.
#[inline]
fn pop_segment(buf: &mut String) -> Result<(), CanonicalizationError> {
    let start = buf.rfind('/').ok_or(CanonicalizationError::RootEscape)?;
    buf.truncate(start);
    Ok(())
}

/// One validated `%XX` escape.
struct Escape<'a> {
    /// The decoded byte.
    value: u8,
    /// The hex digits, as written by the client.
    digits: &'a str,
}

/// Validates and decodes the escape whose `%` was just consumed: `after` is
/// the input that follows the `%`. Returns the escape and the rest of the
/// input after its two hex digits.
///
/// # Errors
///
/// - [`CanonicalizationError::MalformedPercent`] if fewer than two bytes
///   follow or either is not a hex digit.
/// - [`CanonicalizationError::ExcessiveEncoding`] for `%25` followed by two
///   hex digits, which would decode to `%xx` on a second pass.
/// - [`CanonicalizationError::NullByte`] for `%00`.
#[inline]
fn decode_escape(after: &str) -> Result<(Escape<'_>, &str), CanonicalizationError> {
    // This also fails if the first two bytes are not whole characters.
    let (digits, tail) = after
        .split_at_checked(2)
        .ok_or(CanonicalizationError::MalformedPercent)?;
    let &[high, low] = digits.as_bytes() else {
        return Err(CanonicalizationError::MalformedPercent);
    };
    let (Some(high_val), Some(low_val)) = (hex_val(high), hex_val(low)) else {
        return Err(CanonicalizationError::MalformedPercent);
    };
    // Excessive encoding: `%25` followed by two hex digits would
    // decode to `%xx` on a second pass, which is dangerous.
    if digits == "25"
        && matches!(tail.as_bytes(), [n1, n2, ..] if hex_val(*n1).is_some() && hex_val(*n2).is_some())
    {
        return Err(CanonicalizationError::ExcessiveEncoding);
    }
    // Null byte encoding (`%00`).
    if digits == "00" {
        return Err(CanonicalizationError::NullByte);
    }
    Ok((
        Escape {
            value: (high_val << 4) | low_val,
            digits,
        },
        tail,
    ))
}

/// Canonicalizes a raw HTTP request target path.
///
/// Supports:
/// - Absolute paths beginning with `/`
/// - The special asterisk form `*` used for server-wide OPTIONS requests
///
/// # Errors
///
/// - [`CanonicalizationError::MalformedPath`] if the path is not `*`, does
///   not start with `/`, or contains a control byte or DEL.
/// - [`CanonicalizationError::MalformedPercent`],
///   [`CanonicalizationError::ExcessiveEncoding`] or
///   [`CanonicalizationError::NullByte`] for a bad `%` escape.
/// - [`CanonicalizationError::RootEscape`] if a `..` segment would climb
///   above the root.
/// - [`CanonicalizationError::EncodedDotSegment`] if `%2F`, `%5C` or `\`
///   separates a `.` or `..` from its neighbour.
#[cfg_attr(
    not(feature = "fuzz"),
    expect(
        unreachable_pub,
        reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
    )
)]
pub fn canonicalize_path(raw_path: &str) -> Result<CanonicalizedPath<'_>, CanonicalizationError> {
    if raw_path == "*" {
        return Ok(CanonicalizedPath {
            routing: Cow::Borrowed("*"),
            forwarding: Cow::Borrowed("*"),
            original: Cow::Borrowed(raw_path),
        });
    }

    let bytes = raw_path.as_bytes();
    if !raw_path.starts_with('/') {
        return Err(CanonicalizationError::MalformedPath);
    }

    // First scan: reject control bytes and detect whether the resolving
    // paths are needed at all. Static file traffic is dominated by clean
    // ASCII paths, so this one pass decides between a borrowing fast path
    // and the resolving/decoding paths below. Control rejection comes
    // first so it beats any percent-encoding error later in the path.
    // `needs_resolve` is a conservative proxy: `//` means empty segments,
    // `/.` means a possible `.`/`..` segment (also matches dotfiles such as
    // `/.well-known`, which the resolving path still handles correctly).
    let mut needs_decode = false;
    let mut needs_resolve = false;
    let mut needs_escape = false;
    let mut prev = 0u8;
    for &b in bytes {
        if b < 0x20 || b == 0x7F {
            return Err(CanonicalizationError::MalformedPath);
        }
        if b == b'%' || b == b'\\' {
            needs_decode = true;
        } else if prev == b'/' && (b == b'/' || b == b'.') {
            needs_resolve = true;
        }
        needs_escape |= !is_path_char(b) && !matches!(b, b'/' | b'%' | b'\\');
        prev = b;
    }

    let mut canonicalized = if needs_decode {
        validate_escapes(raw_path)?;
        decode_and_resolve(raw_path)?
    } else if needs_resolve {
        resolve_unencoded(raw_path)?
    } else {
        // Fast path: no encoding, no backslashes, no dot-segments, no duplicate slashes.
        CanonicalizedPath {
            routing: Cow::Borrowed(raw_path),
            forwarding: Cow::Borrowed(raw_path),
            original: Cow::Borrowed(raw_path),
        }
    };
    // Rules compare text, so routing must not see two spellings of one path.
    if needs_escape {
        canonicalized.routing = Cow::Owned(escape_path(&canonicalized.routing).into_owned());
    }
    Ok(canonicalized)
}

/// Medium path: no percent-encoding or backslashes, only dot-segment / duplicate slash
/// resolution. Routing and forwarding stay identical here, so build once and
/// clone. No per-segment allocations: segments are appended straight into
/// the output buffer, `..` pops via `memrchr`.
///
/// # Errors
///
/// [`CanonicalizationError::RootEscape`] if a `..` segment would climb
/// above the root.
fn resolve_unencoded(raw_path: &str) -> Result<CanonicalizedPath<'_>, CanonicalizationError> {
    let mut routing = String::with_capacity(raw_path.len());
    for seg in raw_path.split('/').skip(1) {
        match seg {
            "" | "." => {}
            ".." => pop_segment(&mut routing)?,
            _ => {
                routing.push('/');
                routing.push_str(seg);
            }
        }
    }
    let trailing_slash = raw_path.ends_with('/') && raw_path != "/";
    if routing.is_empty() || trailing_slash {
        routing.push('/');
    }
    let forwarding = routing.clone();
    Ok(CanonicalizedPath {
        routing: Cow::Owned(routing),
        forwarding: Cow::Owned(forwarding),
        original: Cow::Borrowed(raw_path),
    })
}

/// Validates every `%` escape in the whole path before any segment is
/// resolved, so a bad escape is reported ahead of a `RootEscape` earlier in
/// the path.
///
/// # Errors
///
/// The errors of [`decode_escape`] for the first bad escape.
fn validate_escapes(raw_path: &str) -> Result<(), CanonicalizationError> {
    let mut rest = raw_path;
    while let Some((_, after)) = rest.split_once('%') {
        let (_, tail) = decode_escape(after)?;
        rest = tail;
    }
    Ok(())
}

/// Slow path: percent-encoding, already validated by [`validate_escapes`], or
/// backslashes present.
///
/// Both views resolve the same segments, so that the forwarded path means the
/// path that was routed: a dot-segment counts for both however it is written,
/// and `..` removes a whole segment even if that holds an encoded slash.
///
/// # Errors
///
/// The errors of [`decode_segment`], and [`CanonicalizationError::RootEscape`]
/// if a `..` segment would climb above the root.
fn decode_and_resolve(raw_path: &str) -> Result<CanonicalizedPath<'_>, CanonicalizationError> {
    let mut routing = String::with_capacity(raw_path.len());
    let mut forwarding = String::with_capacity(raw_path.len());
    let mut decoded = String::with_capacity(raw_path.len());
    // Where each kept segment starts in `routing` and `forwarding`.
    let mut starts: SmallVec<[(usize, usize); 16]> = SmallVec::new();
    let mut routing_ends_with_separator = false;
    for seg in raw_path.split('/').skip(1) {
        let start = (routing.len(), forwarding.len());
        let segment = decode_segment(seg, &mut decoded, &mut routing, &mut forwarding)?;
        routing_ends_with_separator = false;
        match segment {
            Segment::Name {
                ends_with_separator,
            } => {
                starts.push(start);
                routing_ends_with_separator = ends_with_separator;
            }
            Segment::Empty => {}
            Segment::Parent => {
                let (routing_start, forwarding_start) =
                    starts.pop().ok_or(CanonicalizationError::RootEscape)?;
                routing.truncate(routing_start);
                forwarding.truncate(forwarding_start);
            }
        }
    }

    // Track trailing slash: present if path ends with `/` and is not just `"/"`.
    let trailing_slash = raw_path.ends_with('/') && raw_path != "/";
    if routing.is_empty() || trailing_slash || routing_ends_with_separator {
        routing.push('/');
    }
    if forwarding.is_empty() || trailing_slash {
        forwarding.push('/');
    }

    Ok(CanonicalizedPath {
        routing: Cow::Owned(routing),
        forwarding: Cow::Owned(forwarding),
        original: Cow::Borrowed(raw_path),
    })
}

/// What a segment between two literal `/`s means for the path.
enum Segment {
    /// Appended to both views.
    Name {
        /// Whether it ends with an encoded slash or a backslash.
        ends_with_separator: bool,
    },
    /// Empty or `.`; nothing was appended.
    Empty,
    /// `..`; nothing was appended.
    Parent,
}

/// Decodes one segment and appends it to both views, if it is a name. `decoded`
/// is a buffer that the segments share.
///
/// # Errors
///
/// The errors of [`decode_escape`], and
/// [`CanonicalizationError::EncodedDotSegment`] if an encoded slash or a
/// backslash splits the segment and one of the parts is `.` or `..`.
fn decode_segment(
    segment: &str,
    decoded: &mut String,
    routing: &mut String,
    forwarding: &mut String,
) -> Result<Segment, CanonicalizationError> {
    // The segment as routing sees it, with `/` for every separator in it.
    decoded.clear();
    let forwarding_start = forwarding.len();
    forwarding.push('/');
    let mut rest = segment;
    while let Some((run, after)) = rest.split_once('%') {
        push_raw_run(run, decoded);
        forwarding.push_str(run);
        let (escape, tail) = decode_escape(after)?;
        match escape.value {
            b'/' | b'\\' => decoded.push('/'),
            value if is_path_char(value) => decoded.push(char::from(value)),
            // Everything else stays encoded, so that routing is a valid path.
            _ => push_escape(escape.digits, decoded),
        }
        push_escape(escape.digits, forwarding);
        rest = tail;
    }
    push_raw_run(rest, decoded);
    forwarding.push_str(rest);

    let dot_segment = match decoded.as_str() {
        "" | "." => Some(Segment::Empty),
        ".." => Some(Segment::Parent),
        _ => None,
    };
    if let Some(dot_segment) = dot_segment {
        forwarding.truncate(forwarding_start);
        return Ok(dot_segment);
    }
    for part in decoded.split('/') {
        match part {
            "" => {}
            "." | ".." => return Err(CanonicalizationError::EncodedDotSegment),
            _ => {
                routing.push('/');
                routing.push_str(part);
            }
        }
    }
    Ok(Segment::Name {
        ends_with_separator: decoded.ends_with('/'),
    })
}

/// Appends text that holds no escape, with `/` for each backslash. Servers on
/// Windows treat both as separators.
fn push_raw_run(run: &str, decoded: &mut String) {
    decoded.extend(run.chars().map(|c| if c == '\\' { '/' } else { c }));
}

/// Appends an escape with uppercase hex digits.
fn push_escape(digits: &str, path: &mut String) {
    path.push('%');
    path.extend(digits.chars().map(|digit| digit.to_ascii_uppercase()));
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use super::*;

    #[test]
    fn test_asterisk_form() {
        let result = canonicalize_path("*").unwrap();
        assert_eq!(result.routing, "*");
        assert_eq!(result.forwarding, "*");
        assert_eq!(result.original, "*");
    }

    #[test]
    fn test_double_asterisk_rejected() {
        assert_matches!(
            canonicalize_path("**"),
            Err(CanonicalizationError::MalformedPath)
        );
    }

    #[test]
    fn test_asterisk_with_space_rejected() {
        assert_matches!(
            canonicalize_path("* "),
            Err(CanonicalizationError::MalformedPath)
        );
        assert_matches!(
            canonicalize_path(" *"),
            Err(CanonicalizationError::MalformedPath)
        );
    }

    #[test]
    fn test_root_path() {
        let result = canonicalize_path("/").unwrap();
        assert_eq!(result.routing, "/");
        assert_eq!(result.forwarding, "/");
        assert_eq!(result.original, "/");
    }

    #[test]
    fn test_simple_path() {
        let result = canonicalize_path("/api/v2").unwrap();
        assert_eq!(result.routing, "/api/v2");
        assert_eq!(result.forwarding, "/api/v2");
        assert_eq!(result.original, "/api/v2");
    }

    #[test]
    fn test_trailing_slash_preserved() {
        let result = canonicalize_path("/users/").unwrap();
        assert_eq!(result.routing, "/users/");
        assert_eq!(result.forwarding, "/users/");
        assert_eq!(result.original, "/users/");
    }

    #[test]
    fn test_percent_encoded_reserved() {
        let result = canonicalize_path("/api%2Fv2").unwrap();
        assert_eq!(result.routing, "/api/v2");
        assert_eq!(result.forwarding, "/api%2Fv2");
    }

    #[test]
    fn test_percent_encoded_unreserved_decoded() {
        let result = canonicalize_path("/%41pi").unwrap();
        assert_eq!(result.routing, "/Api");
        assert_eq!(result.forwarding, "/%41pi");
    }

    // Requirement: routing sees one spelling of a character that needs no
    // escape. The backend still gets what the client wrote.
    #[test]
    fn escapes_of_path_characters_are_decoded_for_routing() {
        let result = canonicalize_path("/a%2Bb%40%3a%3B%3D").unwrap();
        assert_eq!(result.routing, "/a+b@:;=");
        assert_eq!(result.forwarding, "/a%2Bb%40%3A%3B%3D");
        // These would change the meaning of the path or make it invalid.
        let result = canonicalize_path("/a%20%3F%23%25%22").unwrap();
        assert_eq!(result.routing, "/a%20%3F%23%25%22");
    }

    // Requirement: routing sees one spelling of a character that needs an
    // escape, on every way through the function.
    #[test]
    fn raw_and_escaped_spellings_route_the_same() {
        for (raw, escaped) in [
            ("ż", "%c5%bc"),
            ("{1}", "%7b1%7D"),
            ("\"|^[]", "%22%7C%5E%5B%5D"),
        ] {
            for (before, after) in [("/", ""), ("/a/../", "/b/"), ("/%41", "%2Fb"), ("//", "")] {
                let raw_path = format!("{before}{raw}{after}");
                let result = canonicalize_path(&raw_path).unwrap();
                assert_eq!(
                    result.routing,
                    canonicalize_path(&format!("{before}{escaped}{after}"))
                        .unwrap()
                        .routing
                );
                assert!(result.routing.contains(&escaped.to_ascii_uppercase()));
                // The backend still gets what the client wrote.
                assert!(result.forwarding.contains(raw), "{}", result.forwarding);
            }
        }
    }

    #[test]
    fn test_hex_uppercased() {
        let result = canonicalize_path("/%2f").unwrap();
        assert_eq!(result.routing, "/");
        assert_eq!(result.forwarding, "/%2F");
    }

    #[test]
    fn test_malformed_percent_incomplete() {
        assert_matches!(
            canonicalize_path("/%2"),
            Err(CanonicalizationError::MalformedPercent)
        );
    }

    #[test]
    fn test_malformed_percent_no_hex() {
        assert_matches!(
            canonicalize_path("/%GH"),
            Err(CanonicalizationError::MalformedPercent)
        );
    }

    #[test]
    fn test_null_byte_rejected() {
        assert_matches!(
            canonicalize_path("/path\u{0000}to"),
            Err(CanonicalizationError::MalformedPath)
        );
    }

    #[test]
    fn test_control_char_rejected() {
        assert_matches!(
            canonicalize_path("/path\u{0001}to"),
            Err(CanonicalizationError::MalformedPath)
        );
    }

    #[test]
    fn test_del_rejected() {
        assert_matches!(
            canonicalize_path("/path\u{007F}to"),
            Err(CanonicalizationError::MalformedPath)
        );
    }

    #[test]
    fn test_relative_path_rejected() {
        assert_matches!(
            canonicalize_path("relative/path"),
            Err(CanonicalizationError::MalformedPath)
        );
    }

    #[test]
    fn test_path_with_query_still_processed() {
        let result = canonicalize_path("/path?query=1").unwrap();
        assert_eq!(result.routing, "/path%3Fquery=1");
        assert_eq!(result.original, "/path?query=1");
    }

    #[test]
    fn test_original_preserved() {
        let result = canonicalize_path("/a/../b/").unwrap();
        assert_eq!(result.routing, "/b/");
        assert_eq!(result.forwarding, "/b/");
        assert_eq!(result.original, "/a/../b/");
    }

    #[test]
    fn test_trailing_slash_with_dot_segments() {
        let result = canonicalize_path("/a/b/../c/").unwrap();
        assert_eq!(result.routing, "/a/c/");
        assert_eq!(result.forwarding, "/a/c/");
    }

    #[test]
    fn test_utf8() {
        let result = canonicalize_path("/wziąść").unwrap();
        assert_eq!(result.routing, "/wzi%C4%85%C5%9B%C4%87");
        assert_eq!(result.forwarding, "/wziąść");
        assert_eq!(result.original, "/wziąść");
    }

    #[test]
    fn test_utf8_encoded() {
        // Bytes outside ASCII are not unreserved, so their escapes stay.
        let result = canonicalize_path("/wzi%C4%85%C5%9B%C4%87").unwrap();
        assert_eq!(result.routing, "/wzi%C4%85%C5%9B%C4%87");
        assert_eq!(result.forwarding, "/wzi%C4%85%C5%9B%C4%87");
        assert_eq!(result.original, "/wzi%C4%85%C5%9B%C4%87");
    }

    // Requirement: a dot segment next to an encoded separator is refused. A
    // backend that decodes the path would resolve it to a path that was not
    // routed.
    #[test]
    fn dot_segments_next_to_encoded_separators_are_refused() {
        for path in [
            "/public/..%2Fadmin",
            "/public/..%2fadmin",
            "/%2e%2e%2fadmin",
            "/x/%2E%2E%2Fadmin",
            "/a%2F..%2F..%2Fetc",
            "/a%2F..",
            "/a%2F../b",
            "/a%2F.",
            "/a/.%2Fb",
            "/a/..%5Cadmin",
            "/a/..\\admin",
            "/a\\..\\admin",
            "/a\\%2E%2E/b",
        ] {
            assert_eq!(
                canonicalize_path(path),
                Err(CanonicalizationError::EncodedDotSegment),
                "{path}"
            );
        }
    }

    // Requirement: both views resolve the same segments, so the forwarded path
    // decodes to the path that was routed.
    #[test]
    fn views_agree_on_the_segments_of_a_path() {
        for (path, routing, forwarding) in [
            // `..` removes the whole segment, not only its last decoded part.
            ("/a%2Fb/../admin", "/admin", "/admin"),
            ("/a%2Fb%2Fc/x/../../d", "/d", "/d"),
            ("/%2F/../admin", "/admin", "/admin"),
            // An encoded dot segment is a dot segment.
            ("/x/%2e%2e/admin", "/admin", "/admin"),
            ("/x/.%2E/admin", "/admin", "/admin"),
            ("/x/%2E/admin", "/x/admin", "/x/admin"),
            ("/a/admin/%2e%2e/../b", "/b", "/b"),
            // Encoded separators make no empty segments.
            ("/x/%2F/y", "/x/y", "/x/%2F/y"),
            ("/x%2F%2Fy", "/x/y", "/x%2F%2Fy"),
            ("/%2Fadmin", "/admin", "/%2Fadmin"),
            ("/x%2F", "/x/", "/x%2F"),
            ("/x%5Cy", "/x/y", "/x%5Cy"),
            ("/x\\y", "/x/y", "/x\\y"),
            // Dots in names are not dot segments.
            ("/a%2F...", "/a/...", "/a%2F..."),
            ("/a%2F..b", "/a/..b", "/a%2F..b"),
            ("/%2Ewell-known/", "/.well-known/", "/%2Ewell-known/"),
        ] {
            let result = canonicalize_path(path).unwrap();
            assert_eq!(result.routing, routing, "{path}");
            assert_eq!(result.forwarding, forwarding, "{path}");
        }
        for path in ["/%2e%2e", "/a/%2e%2e/%2E%2E/b", "/a%2Fb/../../c"] {
            assert_eq!(
                canonicalize_path(path),
                Err(CanonicalizationError::RootEscape),
                "{path}"
            );
        }
    }

    // Requirement: for every accepted path, a backend that decodes the
    // forwarded path before it splits it, and one that splits it first, both
    // find the segments that were routed.
    #[test]
    fn forwarded_path_never_decodes_to_another_path_than_the_routed_one() {
        const TOKENS: [&str; 8] = ["/", "a", "b", ".", "%2F", "%2e", "\\", "%5c"];
        const LENGTH: u32 = 5;

        let segments = |path: &str| -> Vec<String> {
            path.split('/')
                .filter(|segment| !segment.is_empty())
                .map(str::to_string)
                .collect()
        };
        let mut accepted = 0;
        for mut number in 0..TOKENS.len().pow(LENGTH) {
            let mut path = String::from("/");
            for _ in 0..LENGTH {
                path.push_str(TOKENS[number % TOKENS.len()]);
                number /= TOKENS.len();
            }
            let Ok(result) = canonicalize_path(&path) else {
                continue;
            };
            accepted += 1;
            let decoded = result
                .forwarding
                .replace("%2F", "/")
                .replace("%5C", "/")
                .replace('\\', "/")
                .replace("%2E", ".");
            let decoded = segments(&decoded);
            assert_eq!(decoded, segments(&result.routing), "{path}");
            assert!(
                decoded
                    .iter()
                    .all(|segment| segment != "." && segment != ".."),
                "{path}"
            );
        }
        assert!(accepted > 0);
    }
}
