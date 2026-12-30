use std::time::Duration;

/// The longest duration that a configuration can hold: 100 years. A deadline is
/// `Instant::now()` plus a duration, which panics when it overflows.
pub const MAX_DURATION: Duration = Duration::from_hours(100 * 365 * 24);

struct DurationUnit {
    suffixes: [char; 2],
    seconds_per_unit: f64,
    /// Unit name in error messages.
    name: &'static str,
}

const UNITS: [DurationUnit; 4] = [
    DurationUnit {
        suffixes: ['h', 'H'],
        seconds_per_unit: 3600.0,
        name: "hours",
    },
    DurationUnit {
        suffixes: ['m', 'M'],
        seconds_per_unit: 60.0,
        name: "minutes",
    },
    DurationUnit {
        suffixes: ['s', 'S'],
        seconds_per_unit: 1.0,
        name: "seconds",
    },
    DurationUnit {
        suffixes: ['d', 'D'],
        seconds_per_unit: 86400.0,
        name: "days",
    },
];

#[inline]
fn checked_secs(
    value: f64,
    seconds_per_unit: f64,
    unit: &str,
    input: &str,
) -> Result<Duration, String> {
    if !value.is_finite() {
        return Err(format!("Invalid {unit} '{input}': value is not finite"));
    }
    if value < 0.0 {
        return Err(format!("Invalid {unit} '{input}': value is negative"));
    }
    let total = value * seconds_per_unit;
    if total > MAX_DURATION.as_secs_f64() {
        return Err(format!("Invalid {unit} '{input}': value is too large"));
    }
    Ok(Duration::from_secs_f64(total))
}

/// Parse a duration string (e.g., "12h", "30m", "90s", "1d") into a `Duration`.
///
/// Supported suffixes (case-insensitive):
/// - `h` or `H`: hours
/// - `m` or `M`: minutes
/// - `s` or `S`: seconds
/// - `d` or `D`: days
///
/// Plain numbers (without suffix) are treated as seconds.
///
/// # Examples
///
/// ```
/// use ferric_core::config::parse_duration;
/// use std::time::Duration;
///
/// assert_eq!(parse_duration("12h").unwrap(), Duration::from_secs(12 * 3600));
/// assert_eq!(parse_duration("30m").unwrap(), Duration::from_secs(1800));
/// assert_eq!(parse_duration("90s").unwrap(), Duration::from_secs(90));
/// assert_eq!(parse_duration("1d").unwrap(), Duration::from_secs(86400));
/// assert_eq!(parse_duration("12").unwrap(), Duration::from_secs(12));
/// ```
///
/// # Errors
///
/// Returns a message when the number does not parse, or when it is negative,
/// not finite, or longer than [`MAX_DURATION`].
pub fn parse_duration(s: &str) -> Result<Duration, String> {
    let s = s.trim();
    let (number, seconds_per_unit, unit) = UNITS
        .iter()
        .find_map(|unit| {
            s.strip_suffix(unit.suffixes)
                .map(|number| (number.trim(), unit.seconds_per_unit, unit.name))
        })
        .unwrap_or((s, 1.0, "duration"));
    let value: f64 = number.parse().map_err(|_error| {
        format!(
            "Invalid duration '{s}': expected a number, alone for seconds or with one of the \
             units 's', 'm', 'h' and 'd'"
        )
    })?;
    checked_secs(value, seconds_per_unit, unit, s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_duration_hours() {
        assert_eq!(parse_duration("12h").unwrap(), Duration::from_hours(12));
        assert_eq!(parse_duration("1h").unwrap(), Duration::from_secs(3600));
        assert_eq!(parse_duration("24H").unwrap(), Duration::from_hours(24));
    }

    #[test]
    fn test_parse_duration_minutes() {
        assert_eq!(parse_duration("30m").unwrap(), Duration::from_mins(30));
        assert_eq!(parse_duration("60M").unwrap(), Duration::from_secs(3600));
    }

    #[test]
    fn test_parse_duration_seconds() {
        assert_eq!(parse_duration("90s").unwrap(), Duration::from_secs(90));
    }

    #[test]
    fn an_unknown_unit_is_named_as_such() {
        // Requirement: docs/configuration/fundamentals/syntax.md: the units are `s`, `m`, `h`
        // and `d`.
        for text in ["10ms", "5w", "1h30m", "abc", "s", ""] {
            let error = parse_duration(text).unwrap_err();
            assert!(error.contains("units 's', 'm', 'h' and 'd'"), "{error}");
        }
    }

    #[test]
    fn test_parse_duration_days() {
        assert_eq!(parse_duration("1d").unwrap(), Duration::from_hours(24));
        assert_eq!(parse_duration("2D").unwrap(), Duration::from_hours(48));
    }

    #[test]
    fn test_parse_duration_plain_number() {
        // Plain numbers are treated as seconds
        assert_eq!(parse_duration("12").unwrap(), Duration::from_secs(12));
    }

    #[test]
    fn test_parse_duration_whitespace() {
        assert_eq!(parse_duration(" 12h ").unwrap(), Duration::from_hours(12));
        assert_eq!(parse_duration(" 30m ").unwrap(), Duration::from_mins(30));
    }

    #[test]
    fn test_parse_duration_rejects_negative() {
        assert_eq!(
            parse_duration("-1h"),
            Err("Invalid hours '-1h': value is negative".to_string())
        );
        assert_eq!(
            parse_duration("-30m"),
            Err("Invalid minutes '-30m': value is negative".to_string())
        );
        assert_eq!(
            parse_duration("-10"),
            Err("Invalid duration '-10': value is negative".to_string())
        );
    }

    #[test]
    fn test_parse_duration_rejects_overflow() {
        // Requirement: a value above 100 years once scaled is too large.
        assert_eq!(
            parse_duration("999999999999999999h"),
            Err("Invalid hours '999999999999999999h': value is too large".to_string())
        );
        assert_eq!(
            parse_duration("999999999d"),
            Err("Invalid days '999999999d': value is too large".to_string())
        );
        assert_eq!(
            parse_duration("99999999999999999999"),
            Err("Invalid duration '99999999999999999999': value is too large".to_string())
        );
        // The paired control: the same digits scale to an accepted value.
        assert_eq!(
            parse_duration("999999999s"),
            Ok(Duration::from_secs(999_999_999))
        );
    }

    #[test]
    fn test_parse_duration_accepts_100_years() {
        assert_eq!(parse_duration("36500d"), Ok(MAX_DURATION));
        assert!(parse_duration("36501d").is_err());
    }

    #[test]
    fn test_parse_duration_rejects_nan_and_infinity() {
        assert_eq!(
            parse_duration("NaNh"),
            Err("Invalid hours 'NaNh': value is not finite".to_string())
        );
        assert_eq!(
            parse_duration("infinitys"),
            Err("Invalid seconds 'infinitys': value is not finite".to_string())
        );
        assert_eq!(
            parse_duration("-infinitym"),
            Err("Invalid minutes '-infinitym': value is not finite".to_string())
        );
    }
}
