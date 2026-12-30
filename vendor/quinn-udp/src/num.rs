//! Conversions between `usize` and the many types that system calls have for lengths.

/// Converts a length to the type that a system call takes.
///
/// The lengths here are small: those of structures, options and control buffers. A length without
/// room in the type becomes 0, with which every call here fails or reads nothing.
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
