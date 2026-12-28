//! The dictionary codings a client accepts, from `Accept-Encoding`.

use crate::coding::DictionaryCoding;

/// The dictionary codings a client accepts, best first.
///
/// Only explicit `dcb` and `dcz` entries count. RFC 9842 section 6.1 has a
/// client list them exactly when it also sends `Available-Dictionary`, so a
/// bare `*` is not taken as consent. An entry with `q=0`, or with a weight
/// that is not valid under RFC 9110 section 12.4.2, is not accepted. Ties
/// go to the coding the server prefers: Zstandard, then Brotli.
#[must_use]
pub fn accepted_dictionary_codings(accept_encoding: &str) -> Vec<DictionaryCoding> {
    let mut accepted: Vec<(u16, DictionaryCoding)> = accept_encoding
        .split(',')
        .filter_map(|member| {
            let mut parts = member.split(';');
            let coding = DictionaryCoding::from_token(parts.next()?.trim())?;
            let weight = parts.try_fold(1000_u16, |weight, parameter| {
                let (name, value) = parameter.split_once('=')?;
                if name.trim().eq_ignore_ascii_case("q") {
                    parse_weight(value.trim())
                } else {
                    Some(weight)
                }
            })?;
            (weight > 0).then_some((weight, coding))
        })
        .collect();
    // A coding listed twice keeps its best weight.
    accepted.sort_by(|(left_weight, left), (right_weight, right)| {
        right_weight
            .cmp(left_weight)
            .then_with(|| preference_rank(*left).cmp(&preference_rank(*right)))
    });
    let mut codings: Vec<DictionaryCoding> = Vec::new();
    for (_weight, coding) in accepted {
        if !codings.contains(&coding) {
            codings.push(coding);
        }
    }
    codings
}

/// The server's preference when a client gives two codings the same
/// weight, lowest first. Zstandard comes first, as `zstd` does for
/// ordinary precompressed files.
const fn preference_rank(coding: DictionaryCoding) -> u8 {
    match coding {
        DictionaryCoding::Zstandard => 0,
        DictionaryCoding::Brotli => 1,
    }
}

/// Parses an RFC 9110 section 12.4.2 `weight` value into thousandths:
/// `0`, `0.`, up to three decimals, or `1` with optional zero decimals.
fn parse_weight(text: &str) -> Option<u16> {
    let (whole, fraction) = text.split_once('.').unwrap_or((text, ""));
    if fraction.len() > 3 || !fraction.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let thousandths = fraction
        .bytes()
        .chain(std::iter::repeat(b'0'))
        .take(3)
        .fold(0_u16, |total, digit| total * 10 + u16::from(digit - b'0'));
    match whole {
        "0" => Some(thousandths),
        "1" if thousandths == 0 => Some(1000),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use DictionaryCoding::{Brotli, Zstandard};

    #[test]
    fn rfc_example_accepts_both_preferring_zstandard() {
        // RFC 9842 section 6.1 example.
        assert_eq!(
            accepted_dictionary_codings("gzip, deflate, br, zstd, dcb, dcz"),
            [Zstandard, Brotli]
        );
    }

    #[test]
    fn client_weights_win_over_server_preference() {
        assert_eq!(
            accepted_dictionary_codings("dcz;q=0.5, dcb"),
            [Brotli, Zstandard]
        );
        assert_eq!(
            accepted_dictionary_codings("dcz;q=0.501, dcb;q=0.5"),
            [Zstandard, Brotli]
        );
    }

    #[test]
    fn q_zero_and_invalid_weights_refuse() {
        assert_eq!(accepted_dictionary_codings("dcz;q=0, dcb"), [Brotli]);
        assert_eq!(accepted_dictionary_codings("dcz;q=0.000"), []);
        assert_eq!(accepted_dictionary_codings("dcz;q=1.5"), []);
        assert_eq!(accepted_dictionary_codings("dcz;q=0.1234"), []);
        assert_eq!(accepted_dictionary_codings("dcz;q=abc"), []);
        assert_eq!(accepted_dictionary_codings("dcz;q="), []);
        assert_eq!(accepted_dictionary_codings("dcz;q"), []);
    }

    #[test]
    fn valid_weight_forms_are_accepted() {
        for weight in ["1", "1.", "1.0", "1.000", "0.001", "0.5", "0."] {
            let header = format!("dcz;q={weight}");
            let expected: &[DictionaryCoding] = if weight == "0." { &[] } else { &[Zstandard] };
            assert_eq!(accepted_dictionary_codings(&header), expected, "{header}");
        }
    }

    #[test]
    fn tokens_are_case_insensitive_and_spaces_are_ignored() {
        assert_eq!(
            accepted_dictionary_codings("  DCZ ; Q=0.9 ,Dcb"),
            [Brotli, Zstandard]
        );
    }

    #[test]
    fn wildcard_and_other_codings_do_not_count() {
        assert_eq!(accepted_dictionary_codings("*"), []);
        assert_eq!(accepted_dictionary_codings("gzip, br, zstd"), []);
        assert_eq!(accepted_dictionary_codings(""), []);
    }

    #[test]
    fn a_repeated_coding_appears_once() {
        assert_eq!(
            accepted_dictionary_codings("dcz;q=0.1, dcz;q=0.9, dcb;q=0.5"),
            [Zstandard, Brotli]
        );
    }
}
