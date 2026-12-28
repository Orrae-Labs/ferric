//! Lists of client addresses in conditions. Ferron 3 can only compare the text of
//! an address there, so the list becomes a regular expression.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The addresses that a list is for.
#[derive(Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum Addresses {
    None,
    /// A regular expression for the shortest form of these addresses, without
    /// anchors. An address with `::ffff:` before an IPv4 one matches, too.
    Pattern(String),
}

/// An entry that Ferron 3 cannot have in a condition.
#[derive(Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct UnsupportedEntry;

impl Addresses {
    /// Reads a list as Ferron 2 did, which ignored entries that are no address.
    ///
    /// # Errors
    ///
    /// Returns an error for a list with an entry that has no pattern here.
    pub(crate) fn parse<'list>(
        entries: impl Iterator<Item = &'list str>,
    ) -> Result<Self, UnsupportedEntry> {
        let mut patterns = Vec::new();
        for entry in entries {
            // The value of a variable is not known here.
            if entry.contains('{') {
                return Err(UnsupportedEntry);
            }
            if entry == "localhost" {
                // Ferron 2 took only the IPv6 address for this name.
                patterns.push(address_pattern(IpAddr::V6(Ipv6Addr::LOCALHOST)));
            } else if let Ok(address) = entry.parse::<IpAddr>() {
                patterns.push(address_pattern(address.to_canonical()));
            } else if let Some((address, length)) = range(entry) {
                patterns.push(match address {
                    IpAddr::V4(address) => ipv4_pattern(address, length),
                    IpAddr::V6(address) => ipv6_pattern(address, length).ok_or(UnsupportedEntry)?,
                });
            }
        }
        Ok(if patterns.is_empty() {
            Self::None
        } else {
            Self::Pattern(format!("(?:{})", patterns.join("|")))
        })
    }
}

/// What to know about a range from [`canonical_address`].
#[derive(Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum RangeNote {
    None,
    /// Ferron 2 compared IPv4 clients with an IPv6 range.
    UnusedInFerron2,
}

/// The form of an address or range that clients have: an IPv4 one without
/// `::ffff:`. Ferron 3 refuses text that is neither, so it stays as it is.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn canonical_address(text: &str) -> (String, RangeNote) {
    if let Ok(address) = text.parse::<IpAddr>() {
        return (address.to_canonical().to_string(), RangeNote::None);
    }
    if let Some((IpAddr::V6(address), length)) = range(text)
        && let (Some(address), Some(length)) = (address.to_ipv4_mapped(), length.checked_sub(96))
    {
        return (format!("{address}/{length}"), RangeNote::UnusedInFerron2);
    }
    (text.to_owned(), RangeNote::None)
}

/// The first address of a CIDR range and the length of its prefix.
fn range(text: &str) -> Option<(IpAddr, u8)> {
    let (address, length) = text.split_once('/')?;
    let address = address.parse().ok()?;
    let length = length.parse::<u8>().ok()?;
    // Ferron 2 ignored a range with other bits after the prefix.
    let is_range = match address {
        IpAddr::V4(address) => {
            let rest = u32::MAX.checked_shr(length.into()).unwrap_or(0);
            length <= 32 && address.to_bits() & rest == 0
        }
        IpAddr::V6(address) => {
            let rest = u128::MAX.checked_shr(length.into()).unwrap_or(0);
            length <= 128 && address.to_bits() & rest == 0
        }
    };
    is_range.then_some((address, length))
}

fn address_pattern(address: IpAddr) -> String {
    let text = regex_syntax::escape(&address.to_string());
    match address {
        IpAddr::V4(_) => format!("(?:::ffff:)?{text}"),
        IpAddr::V6(_) => text,
    }
}

fn ipv4_pattern(address: Ipv4Addr, length: u8) -> String {
    let mut rest = u32::from(length);
    let octets = address.octets().map(|octet| {
        let fixed = rest.min(8);
        rest -= fixed;
        match fixed {
            0 => "(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])".to_owned(),
            8 => octet.to_string(),
            _ => {
                let last = octet | (u8::MAX >> fixed);
                let values: Vec<_> = (octet..=last).map(|value| value.to_string()).collect();
                format!("(?:{})", values.join("|"))
            }
        }
    });
    format!("(?:::ffff:)?{}", octets.join(r"\."))
}

/// The pattern for an IPv6 range, or `None` if `::` could be in too many places in
/// the prefix.
fn ipv6_pattern(address: Ipv6Addr, length: u8) -> Option<String> {
    const ANYTHING: &str = "[0-9a-f:.]*";
    if length == 128 {
        return Some(address_pattern(IpAddr::V6(address)));
    }
    if length == 0 {
        return Some(format!("{ANYTHING}:{ANYTHING}"));
    }
    let segments = address.segments();
    let (whole, partial) = segments.split_at_checked(usize::from(length / 16))?;
    let partial = Some(length % 16)
        .filter(|&bits| bits > 0)
        .zip(partial.first());
    // The zeros that end the prefix. `::` can start with the first one.
    let open_zeros = match partial {
        Some(_) => 0,
        None => whole
            .iter()
            .rev()
            .take_while(|&&segment| segment == 0)
            .count(),
    };
    let (inner, _) = whole.split_at_checked(whole.len() - open_zeros)?;
    // `::` stands for at least two segments, so it cannot be for a single zero.
    let has_two_zeros = inner.windows(2).any(|pair| pair == [0, 0]);
    let starts_with_zero = segments.first() == Some(&0);
    let ends_with_zero = partial.is_some() && inner.last() == Some(&0);
    if has_two_zeros || starts_with_zero || ends_with_zero || open_zeros > 2 {
        return None;
    }

    let whole_segments: Vec<_> = inner
        .iter()
        .map(|segment| format!("{segment:x}:"))
        .collect();
    let mut pattern = whole_segments.concat();
    match open_zeros {
        0 => {}
        1 => pattern.push_str("(?:0:|:)"),
        _ => pattern.push_str("(?:0:0:|:)"),
    }
    if let Some((bits, &segment)) = partial {
        pattern.push_str(&segment_pattern(segment, bits)?);
        let is_last = whole.len() == segments.len() - 1;
        pattern.push_str(if is_last { "" } else { ":" });
        if is_last {
            return Some(pattern);
        }
    }
    Some(pattern + ANYTHING)
}

/// The pattern for the segments that have the first `bits` of `segment`, or `None`
/// if they can have fewer than four digits.
fn segment_pattern(segment: u16, bits: u8) -> Option<String> {
    if segment >> 12 == 0 {
        return None;
    }
    let mut rest = bits;
    let digits = [12, 8, 4, 0].map(|shift| {
        let fixed = rest.min(4);
        rest -= fixed;
        let digit = (segment >> shift) & 0xf;
        let last = digit | (0xf_u16 >> fixed);
        let digits: Vec<_> = (digit..=last).map(|digit| format!("{digit:x}")).collect();
        format!("[{}]", digits.concat())
    });
    Some(digits.concat())
}

#[cfg(test)]
mod tests {
    use regex::Regex;

    use super::*;

    fn regex(entry: &str) -> Option<Regex> {
        match Addresses::parse([entry].into_iter()) {
            Ok(Addresses::Pattern(pattern)) => Some(Regex::new(&format!("^{pattern}$")).unwrap()),
            Ok(Addresses::None) | Err(UnsupportedEntry) => None,
        }
    }

    // Requirement: the pattern of an IPv4 range matches its addresses and no others,
    // whatever the length of the prefix.
    #[test]
    fn ipv4_ranges_match_exactly() {
        for length in 0..=32 {
            let mask = u32::MAX.checked_shl(32 - length).unwrap_or(0);
            let base = u32::from(Ipv4Addr::new(172, 25, 137, 203)) & mask;
            let range = regex(&format!("{}/{length}", Ipv4Addr::from(base))).unwrap();
            for bit in 0..32 {
                for address in [base ^ (1 << bit), base | (!mask & (u32::MAX >> bit))] {
                    let is_inside = address & mask == base;
                    let text = Ipv4Addr::from(address).to_string();
                    assert_eq!(range.is_match(&text), is_inside, "{text} {base} {length}");
                }
            }
        }
    }

    // Requirement: the pattern of an IPv6 range matches its addresses and no others.
    #[test]
    fn ipv6_ranges_match_exactly() {
        for entry in [
            "2001:db8::/32",
            "2001:db8:0:1::/64",
            "2001:db8:1::/48",
            "2001:db8::/48",
            "2001:db8::/64",
            "2001:db8:1:2:3:4:5:8000/113",
            "2001:db8:1:2:3:4:5::/112",
            "fe80::/10",
            "fc00::/7",
            "2000::/3",
            "::/0",
        ] {
            let (IpAddr::V6(base), length) = range(entry).unwrap() else {
                panic!("{entry}");
            };
            let regex = regex(entry).unwrap();
            let base = base.to_bits();
            let mask = u128::MAX.checked_shl(128 - u32::from(length)).unwrap_or(0);
            let mut addresses = vec![1, u128::from(u16::MAX), u128::MAX];
            for bit in 0..128 {
                addresses.extend([
                    base,
                    base ^ (1 << bit),
                    base | (!mask & (u128::MAX >> bit)),
                    base | (!mask & 0x1_0000_0000_0000_0001),
                    (base ^ (1 << bit)) | (!mask & 0x1_0000_0001_0000),
                    // One segment less in front.
                    base << 16,
                    base >> 16,
                ]);
            }
            for address in addresses {
                let address = Ipv6Addr::from_bits(address);
                if address.to_ipv4_mapped().is_some() {
                    continue;
                }
                let is_inside = address.to_bits() & mask == base;
                assert_eq!(
                    regex.is_match(&address.to_string()),
                    is_inside,
                    "{address} {entry}"
                );
            }
        }
    }

    #[test]
    fn single_addresses_match_in_their_shortest_form() {
        for (entry, address) in [
            ("::1", "::1"),
            ("0:0:0:0:0:0:0:1", "::1"),
            ("::1/128", "::1"),
            ("localhost", "::1"),
            ("::ffff:192.0.2.1", "192.0.2.1"),
            ("2001:DB8::A", "2001:db8::a"),
        ] {
            let regex = regex(entry).unwrap();
            assert!(regex.is_match(address), "{entry}");
            assert!(!regex.is_match(&format!("{address}1")), "{entry}");
            assert!(!regex.is_match(&format!("1{address}")), "{entry}");
        }
    }

    #[test]
    fn other_entries_have_no_pattern() {
        let parse = |entry: &str| Addresses::parse([entry].into_iter());
        for entry in ["", "name", "192.0.2.1/8", "192.0.2.0/33", "2001:db8::1/32"] {
            assert_eq!(parse(entry), Ok(Addresses::None), "{entry}");
        }
        for entry in [
            "{env:ADDRESS}",
            "::/16",
            "64:ff9b::/96",
            "100::/64",
            "db8::/20",
        ] {
            assert_eq!(parse(entry), Err(UnsupportedEntry), "{entry}");
        }
    }
}
