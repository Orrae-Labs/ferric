//! HTTP Range header parsing utilities.

use std::fmt;

/// Errors that can occur when parsing the HTTP `Range` header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum RangeParseError {
    /// The syntax is invalid (e.g. missing `bytes=` prefix, non-numeric values).
    /// Per RFC 7233 section 3.1, the server SHOULD treat this as if the header were absent.
    InvalidSyntax,
    /// No range is inside the file (e.g. `bytes=5000-` for a shorter file),
    /// or one ends before it starts (e.g. `bytes=100-50`).
    Unsatisfiable,
}

impl fmt::Display for RangeParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSyntax => write!(f, "invalid range syntax"),
            Self::Unsatisfiable => write!(f, "unsatisfiable range"),
        }
    }
}

impl std::error::Error for RangeParseError {}

/// Parse the HTTP Range header value.
///
/// Returns `Ok(ranges)` for valid range requests, `Err(InvalidSyntax)` for
/// syntactically invalid headers, and `Err(Unsatisfiable)` when no range is
/// inside the file. A range outside it is left out when another one is inside
/// (RFC 9110 section 14.1.2). A range that ends before it starts, such as
/// `100-50`, is invalid and rejects the whole field, which section 14.2 allows.
///
/// The `default_end` parameter is the last byte index (file length - 1).
///
/// Supports:
/// - Explicit ranges: `bytes=100-200`
/// - Open-ended ranges: `bytes=100-`
/// - Suffix ranges: `bytes=-500` (last 500 bytes)
/// - Multiple ranges: `bytes=100-200,300-400`
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn parse_range_header(
    range_str: &str,
    default_end: u64,
) -> Result<Vec<(u64, u64)>, RangeParseError> {
    const UNIT: &str = "bytes=";
    let (unit, after) = range_str
        .trim()
        .split_at_checked(UNIT.len())
        .ok_or(RangeParseError::InvalidSyntax)?;
    if !unit.eq_ignore_ascii_case(UNIT) {
        return Err(RangeParseError::InvalidSyntax);
    }
    let after = after.trim();

    if after.is_empty() {
        return Err(RangeParseError::InvalidSyntax);
    }

    let mut ranges = Vec::new();
    for part in after.split(',') {
        let Some((a, b)) = part.trim().split_once('-') else {
            return Err(RangeParseError::InvalidSyntax);
        };
        let a = a.trim();
        let b = b.trim();

        if a.is_empty() {
            let n = b
                .parse::<u64>()
                .map_err(|_| RangeParseError::InvalidSyntax)?;
            if n == 0 {
                continue;
            }
            let file_len = default_end.saturating_add(1);
            if n >= file_len {
                ranges.push((0, default_end));
            } else {
                ranges.push((file_len - n, default_end));
            }
        } else if b.is_empty() {
            let start = a
                .parse::<u64>()
                .map_err(|_| RangeParseError::InvalidSyntax)?;
            if start > default_end {
                continue;
            }
            ranges.push((start, default_end));
        } else {
            let start = a
                .parse::<u64>()
                .map_err(|_| RangeParseError::InvalidSyntax)?;
            let end = b
                .parse::<u64>()
                .map_err(|_| RangeParseError::InvalidSyntax)?;
            if start > end {
                return Err(RangeParseError::Unsatisfiable);
            }
            if start > default_end {
                continue;
            }
            ranges.push((start, end));
        }
    }

    if ranges.is_empty() {
        return Err(RangeParseError::Unsatisfiable);
    }

    Ok(coalesced(ranges))
}

/// Joins ranges that overlap, which RFC 9110 section 15.3.7.2 allows. The
/// result is in the order of the request, which a client can use to get the
/// part that it needs first; a joined range takes the place of its earliest
/// member.
fn coalesced(ranges: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    struct Placed {
        position: usize,
        start: u64,
        end: u64,
    }

    let mut by_start: Vec<Placed> = ranges
        .into_iter()
        .enumerate()
        .map(|(position, (start, end))| Placed {
            position,
            start,
            end,
        })
        .collect();
    by_start.sort_unstable_by_key(|range| range.start);
    let mut joined: Vec<Placed> = Vec::with_capacity(by_start.len());
    for range in by_start {
        match joined.last_mut() {
            Some(last) if last.end >= range.start => {
                last.end = last.end.max(range.end);
                last.position = last.position.min(range.position);
            }
            Some(_) | None => joined.push(range),
        }
    }
    joined.sort_unstable_by_key(|range| range.position);
    joined
        .into_iter()
        .map(|range| (range.start, range.end))
        .collect()
}

/// An inclusive byte range inside a file, built only by [`InFileRange::clamped`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct InFileRange {
    start: u64,
    end: u64,
}

impl InFileRange {
    /// Clamps `end` to the last byte of a file of `file_length` bytes, or
    /// returns `None` when the file is empty, `start` is past its last byte,
    /// or `start` is after `end`.
    #[inline]
    pub(crate) fn clamped(start: u64, end: u64, file_length: u64) -> Option<Self> {
        let last_byte = file_length.checked_sub(1)?;
        if start > last_byte || start > end {
            return None;
        }
        Some(Self {
            start,
            end: end.min(last_byte),
        })
    }

    #[inline]
    pub(crate) const fn start(self) -> u64 {
        self.start
    }

    #[inline]
    pub(crate) const fn end(self) -> u64 {
        self.end
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Requirement: a planned range lies inside the file; a range that cannot
    // be put there has no `InFileRange`.
    #[test]
    fn in_file_range_clamps_the_end_and_refuses_the_rest() {
        let range = InFileRange::clamped(9, 100, 10).unwrap();
        assert_eq!((range.start(), range.end()), (9, 9));
        let range = InFileRange::clamped(2, 4, 10).unwrap();
        assert_eq!((range.start(), range.end()), (2, 4));
        assert_eq!(InFileRange::clamped(10, 10, 10), None);
        assert_eq!(InFileRange::clamped(5, 4, 10), None);
        assert_eq!(InFileRange::clamped(0, 0, 0), None);
    }

    #[test]
    fn parse_explicit_range() {
        assert_eq!(
            parse_range_header("bytes=100-200", 999),
            Ok(vec![(100, 200)])
        );
    }

    #[test]
    fn parse_open_ended_range() {
        assert_eq!(parse_range_header("bytes=100-", 999), Ok(vec![(100, 999)]));
    }

    #[test]
    fn parse_suffix_range() {
        assert_eq!(parse_range_header("bytes=-500", 999), Ok(vec![(500, 999)]));
    }

    #[test]
    fn parse_suffix_range_exceeds_file() {
        assert_eq!(parse_range_header("bytes=-2000", 999), Ok(vec![(0, 999)]));
    }

    #[test]
    fn parse_suffix_range_zero() {
        // A zero-length suffix range is unsatisfiable, not a syntax error.
        assert_eq!(
            parse_range_header("bytes=-0", 999),
            Err(RangeParseError::Unsatisfiable)
        );
    }

    // Requirement: a set of ranges is satisfiable when one of them is, and
    // the others are left out (RFC 9110 sections 14.1.2 and 15.5.17).
    #[test]
    fn ranges_outside_the_file_are_left_out() {
        for header in [
            "bytes=0-9,5000-",
            "bytes=5000-6000,0-9",
            "bytes=-0,0-9",
            "bytes=1000-,0-9,-0",
        ] {
            assert_eq!(
                parse_range_header(header, 999),
                Ok(vec![(0, 9)]),
                "{header}"
            );
        }
        for header in ["bytes=1000-,-0", "bytes=1000-1001", "bytes=0-9,100-50"] {
            assert_eq!(
                parse_range_header(header, 999),
                Err(RangeParseError::Unsatisfiable),
                "{header}"
            );
        }
        // An invalid range is not hidden by one that is left out.
        assert_eq!(
            parse_range_header("bytes=5000-,x-9", 999),
            Err(RangeParseError::InvalidSyntax)
        );
    }

    #[test]
    fn parse_missing_bytes_prefix() {
        assert_eq!(
            parse_range_header("100-200", 999),
            Err(RangeParseError::InvalidSyntax)
        );
    }

    #[test]
    fn parse_invalid_format() {
        assert_eq!(
            parse_range_header("bytes=100-200-300", 999),
            Err(RangeParseError::InvalidSyntax)
        );
    }

    #[test]
    fn parse_empty_range() {
        assert_eq!(
            parse_range_header("bytes=", 999),
            Err(RangeParseError::InvalidSyntax)
        );
    }

    #[test]
    fn parse_invalid_number() {
        assert_eq!(
            parse_range_header("bytes=abc-def", 999),
            Err(RangeParseError::InvalidSyntax)
        );
    }

    #[test]
    fn parse_single_dash_no_numbers() {
        assert_eq!(
            parse_range_header("bytes=-", 999),
            Err(RangeParseError::InvalidSyntax)
        );
    }

    #[test]
    fn parse_start_greater_than_end() {
        assert_eq!(
            parse_range_header("bytes=100-50", 999),
            Err(RangeParseError::Unsatisfiable)
        );
    }

    #[test]
    fn parse_start_greater_than_length() {
        assert_eq!(
            parse_range_header("bytes=9999-", 999),
            Err(RangeParseError::Unsatisfiable)
        );
    }

    #[test]
    fn parse_multiple_ranges() {
        assert_eq!(
            parse_range_header("bytes=100-200,300-400", 500),
            Ok(vec![(100, 200), (300, 400)])
        );
    }

    // Requirement: the parts are in the order of the request, apart from
    // ranges that are joined (RFC 9110 section 15.3.7.2).
    #[test]
    fn ranges_keep_the_order_of_the_request() {
        for (header, expected) in [
            ("bytes=300-400,100-200", vec![(300, 400), (100, 200)]),
            ("bytes=-10,0-9,50-59", vec![(490, 499), (0, 9), (50, 59)]),
            // Joined through a range that comes last, in the first one's place.
            (
                "bytes=300-400,0-9,100-200,150-350",
                vec![(100, 400), (0, 9)],
            ),
        ] {
            assert_eq!(parse_range_header(header, 499), Ok(expected), "{header}");
        }
    }

    #[test]
    fn parse_multiple_overlapping_ranges() {
        assert_eq!(
            parse_range_header("bytes=100-200,150-300", 500),
            Ok(vec![(100, 300)])
        );
    }
}
