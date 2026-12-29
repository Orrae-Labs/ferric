//! Comparison of the secrets that clients send.

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::digest::{SHA256, digest};

/// Whether a client knows a secret.
///
/// This compares digests, which have one length, so that the time tells the client neither how
/// much of `received` is right nor how long `expected` is.
#[must_use]
pub fn secrets_match(received: &[u8], expected: &[u8]) -> bool {
    let [received, expected] = [received, expected].map(|secret| digest(&SHA256, secret));
    verify_slices_are_equal(received.as_ref(), expected.as_ref()).is_ok()
}

#[cfg(test)]
mod tests {
    use super::secrets_match;

    #[test]
    fn only_the_whole_secret_matches() {
        assert!(secrets_match(b"hunter2", b"hunter2"));
        for received in [&b""[..], b"hunter", b"hunter22", b"Hunter2", b"wrong"] {
            assert!(!secrets_match(received, b"hunter2"), "{received:?}");
        }
    }
}
