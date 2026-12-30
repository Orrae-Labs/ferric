//! Conversions between numbers, in one place with what makes each of them right

use std::time::Duration;

/// A length that a peer or a buffer gave. One that `usize` cannot hold is longer than any buffer,
/// and so is `usize::MAX`.
pub(crate) fn to_usize(length: u64) -> usize {
    usize::try_from(length).unwrap_or(usize::MAX)
}

/// A length for the 64-bit numbers of the protocol. No supported platform has a wider `usize`.
pub(crate) fn from_usize(length: usize) -> u64 {
    u64::try_from(length).unwrap_or(u64::MAX)
}

/// A length for the size of a datagram, which 65535 bytes limit
pub(crate) fn to_u16(length: usize) -> u16 {
    u16::try_from(length).unwrap_or(u16::MAX)
}

/// A number of bytes or packets for an estimate
#[expect(
    clippy::cast_precision_loss,
    reason = "above 2^53 the estimate is off by less than one part in 2^53"
)]
pub(crate) const fn to_f64(count: u64) -> f64 {
    count as f64
}

/// The whole part of an estimate. Below 0 it is 0, and above the range of `u64` its maximum.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "a cast from a float saturates, and an estimate needs no fraction"
)]
pub(crate) const fn from_f64(estimate: f64) -> u64 {
    estimate as u64
}

/// The whole microseconds of a duration. `u64` holds 584,000 years.
pub(crate) fn as_micros(duration: Duration) -> u64 {
    from_u128(duration.as_micros())
}

/// A number of bytes that was calculated with more bits so that it does not overflow on the way
pub(crate) fn from_u128(count: u128) -> u64 {
    u64::try_from(count).unwrap_or(u64::MAX)
}
