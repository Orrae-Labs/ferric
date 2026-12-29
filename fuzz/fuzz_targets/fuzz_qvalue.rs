#![no_main]

use ferric_http::util::accept_encoding::accepted_codings;
use http::header::{ACCEPT_ENCODING, HeaderMap, HeaderValue};
use libfuzzer_sys::fuzz_target;

const SUPPORTED: [&str; 4] = ["zstd", "br", "gzip", "identity"];

fn accepted<'a>(lines: impl IntoIterator<Item = &'a [u8]>) -> Option<Vec<&'static str>> {
    let mut headers = HeaderMap::new();
    for line in lines {
        headers.append(ACCEPT_ENCODING, HeaderValue::from_bytes(line).ok()?);
    }
    Some(accepted_codings(&headers, SUPPORTED, |name| name))
}

fn contains(field: &[u8], name: &str) -> bool {
    field
        .windows(name.len())
        .any(|part| part.eq_ignore_ascii_case(name.as_bytes()))
}

fuzz_target!(|field: &[u8]| {
    let Some(codings) = accepted([field]) else {
        return;
    };

    for coding in &codings {
        assert!(
            contains(field, coding) || field.contains(&b'*'),
            "{coding} is neither named nor covered by `*`"
        );
        assert_eq!(
            codings.iter().filter(|other| *other == coding).count(),
            1,
            "{coding} is accepted twice"
        );
    }

    // All lines of the field count as one list (RFC 9110 section 5.3).
    assert_eq!(
        accepted(field.split(|byte| *byte == b',')),
        Some(codings),
        "one line and several lines disagree"
    );
});
