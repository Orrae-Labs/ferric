//! Conversions between `usize` and the many types that system calls have for lengths.

#[cfg(any(target_os = "linux", windows))]
use std::io;

/// Converts a length to the type that a system call takes.
///
/// For the lengths of structures, options and buffers to receive in, which are small. A length
/// without room in the type becomes 0, with which every call here fails or reads nothing.
#[inline]
pub(crate) fn from_usize<T: TryFrom<usize> + Default>(length: usize) -> T {
    T::try_from(length).unwrap_or_default()
}

/// Converts a length or count that the system returned. One that `usize` cannot hold becomes 0.
#[inline]
pub(crate) fn to_usize<T>(length: T) -> usize
where
    usize: TryFrom<T>,
{
    usize::try_from(length).unwrap_or_default()
}

/// Converts a length that a caller of this crate chose.
///
/// # Errors
///
/// Returns an error if the type has no room for it.
#[cfg(any(target_os = "linux", windows))]
pub(crate) fn checked_from_usize<T>(length: usize) -> io::Result<T>
where
    T: TryFrom<usize, Error: Into<Box<dyn std::error::Error + Send + Sync>>>,
{
    T::try_from(length).map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))
}

#[cfg(all(test, any(target_os = "linux", windows)))]
mod tests {
    use super::*;

    // Requirement: a length that the system cannot take is an error, not another length.
    #[test]
    fn a_length_without_room_is_refused() {
        let longest = usize::from(u16::MAX);
        assert_eq!(checked_from_usize::<u16>(longest).unwrap(), u16::MAX);
        let error = checked_from_usize::<u16>(longest + 1).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }
}
