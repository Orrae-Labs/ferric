use std::{
    mem::ManuallyDrop,
    thread::{self, ThreadId},
};

/// A value that only the thread that made it can use and drop.
///
/// The I/O handles of `zincio` share the driver of their thread without atomics, so they are not
/// `Send`. `quinn` wants its sockets and timers to be `Send`, since a connection can be used from
/// any thread. This type can go to any thread, and gives out the value on the right one only.
#[derive(Debug)]
pub(crate) struct ThreadBound<T> {
    owner: ThreadId,
    value: ManuallyDrop<T>,
}

// SAFETY: `get`, `get_mut` and `drop` are the only ways to the value, and touch it on the thread
// that made it alone. Every other thread sees only the `ThreadId`.
#[expect(
    unsafe_code,
    clippy::non_send_fields_in_send_ty,
    reason = "the compiler cannot see the check of the thread"
)]
unsafe impl<T> Send for ThreadBound<T> {}
// SAFETY: as above.
#[expect(
    unsafe_code,
    reason = "the compiler cannot see the check of the thread"
)]
unsafe impl<T> Sync for ThreadBound<T> {}

impl<T> ThreadBound<T> {
    pub(crate) fn new(value: T) -> Self {
        Self {
            owner: thread::current().id(),
            value: ManuallyDrop::new(value),
        }
    }

    fn is_owner(&self) -> bool {
        thread::current().id() == self.owner
    }

    /// The value, or `None` on another thread than the one that made it.
    pub(crate) fn get(&self) -> Option<&T> {
        self.is_owner().then(|| &*self.value)
    }

    /// The value, or `None` on another thread than the one that made it.
    pub(crate) fn get_mut(&mut self) -> Option<&mut T> {
        self.is_owner().then(|| &mut *self.value)
    }
}

impl<T> Drop for ThreadBound<T> {
    fn drop(&mut self) {
        if self.is_owner() {
            // SAFETY: the value is dropped here only, and not used after `drop`.
            #[expect(
                unsafe_code,
                reason = "a value must be kept from its drop on another thread"
            )]
            unsafe {
                ManuallyDrop::drop(&mut self.value);
            }
        } else {
            tracing::error!(
                "leaked a {}, since it was dropped on another thread than the one that made it",
                std::any::type_name::<T>()
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use std::rc::Rc;

    use super::*;

    #[test]
    fn another_thread_neither_gets_nor_drops_the_value() {
        let count = Rc::new(());
        let mut kept = ThreadBound::new(Rc::clone(&count));
        assert!(kept.get().is_some());
        let dropped = ThreadBound::new(Rc::clone(&count));
        thread::scope(|scope| {
            scope.spawn(|| {
                assert!(kept.get().is_none());
                assert!(kept.get_mut().is_none());
            });
            scope.spawn(move || drop(dropped));
        });
        assert_eq!(Rc::strong_count(&count), 3, "the second clone must leak");
        assert!(kept.get_mut().is_some());
        drop(kept);
        assert_eq!(Rc::strong_count(&count), 2);
    }
}
