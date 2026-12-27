/// The segments by which `location` blocks and request paths are compared.
///
/// Two paths with the same segments are the same location, so everything that
/// asks whether paths are equal or nested has to go through this. Each segment
/// is fully decoded, because a file or a backend is found by the decoded name.
/// `%2F`, `%5C` and `\` separate segments, as in the routing view of a request
/// path. An escape that is not UTF-8 stays an escape, and a `%` that starts no
/// escape stands for itself.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn path_segments(path: &str) -> Vec<String> {
    percent_decode(path.as_bytes())
        .split(|&byte| matches!(byte, b'/' | b'\\'))
        .filter(|segment| !segment.is_empty())
        .map(|segment| {
            let mut name = String::with_capacity(segment.len());
            for chunk in segment.utf8_chunks() {
                name.push_str(chunk.valid());
                for byte in chunk.invalid() {
                    name.push('%');
                    name.push_str(&hex::encode_upper([*byte]));
                }
            }
            name
        })
        .collect()
}

/// Decodes every `%XX` once, from left to right.
fn percent_decode(mut rest: &[u8]) -> Vec<u8> {
    let mut decoded = Vec::with_capacity(rest.len());
    while let Some((&byte, tail)) = rest.split_first() {
        rest = tail;
        if byte == b'%'
            && let Some((&digits, after)) = tail.split_first_chunk::<2>()
            && let Some(value) = decode_hex(digits)
        {
            decoded.push(value);
            rest = after;
        } else {
            decoded.push(byte);
        }
    }
    decoded
}

fn decode_hex(digits: [u8; 2]) -> Option<u8> {
    let mut value = [0];
    hex::decode_to_slice(digits, &mut value).ok()?;
    let [value] = value;
    Some(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Requirement: every spelling of a path has the same segments.
    #[test]
    fn segments_are_decoded_once() {
        for (path, segments) in [
            ("/a+b", vec!["a+b"]),
            ("/a%2Bb", vec!["a+b"]),
            ("/a%2bb/", vec!["a+b"]),
            ("/%61%40%20", vec!["a@ "]),
            ("/ż", vec!["ż"]),
            ("/%C5%BC", vec!["ż"]),
            ("/a%2Fb%5Cc\\d", vec!["a", "b", "c", "d"]),
            ("//%2F/", vec![]),
            ("*", vec!["*"]),
            // `%25` is a percent sign, not the start of another escape.
            ("/%2541", vec!["%41"]),
            ("/100%25", vec!["100%"]),
            ("/100%", vec!["100%"]),
            ("/%4", vec!["%4"]),
            ("/%zz", vec!["%zz"]),
            ("/x%ff%C5", vec!["x%FF%C5"]),
        ] {
            assert_eq!(path_segments(path), segments, "{path}");
        }
    }
}
