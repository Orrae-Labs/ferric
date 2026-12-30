//! Conversions between numbers, in one place with what makes each of them right

/// A length that a peer or a buffer gave. One that `usize` cannot hold is longer than any buffer,
/// and so is `usize::MAX`.
pub(crate) fn to_usize(length: u64) -> usize {
    usize::try_from(length).unwrap_or(usize::MAX)
}
