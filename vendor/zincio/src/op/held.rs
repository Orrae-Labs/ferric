//! What an operation holds for the system.

/// A value that an operation holds until it is consumed, by `take_bufs` or by its drop.
///
/// Every other method of the operation borrows it, so it runs before that.
pub(super) struct Held<T>(Option<T>);

impl<T> Held<T> {
    #[inline]
    pub(super) const fn new(value: T) -> Self {
        Self(Some(value))
    }

    #[inline]
    #[expect(
        clippy::expect_used,
        reason = "a missing value means that a consumed operation is still in use"
    )]
    pub(super) const fn get(&self) -> &T {
        self.0
            .as_ref()
            .expect("only the end of the operation takes the value")
    }

    #[inline]
    #[expect(
        clippy::expect_used,
        reason = "a missing value means that a consumed operation is still in use"
    )]
    pub(super) const fn get_mut(&mut self) -> &mut T {
        self.0
            .as_mut()
            .expect("only the end of the operation takes the value")
    }

    /// Takes the value for the caller of the operation.
    #[inline]
    #[expect(
        clippy::expect_used,
        reason = "a missing value means that a consumed operation is still in use"
    )]
    pub(super) const fn take(&mut self) -> T {
        self.0
            .take()
            .expect("only the end of the operation takes the value")
    }

    /// Takes the value when the operation is dropped, if `take` has not.
    #[inline]
    pub(super) const fn release(&mut self) -> Option<T> {
        self.0.take()
    }
}
