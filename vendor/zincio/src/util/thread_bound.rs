use std::mem::ManuallyDrop;
use std::thread::{self, ThreadId};

/// A value that only the thread that made it can use and drop.
///
/// The I/O handles of `zincio` share the driver of their thread without atomics, so they are not
/// `Send`. Libraries such as `quinn` and `hyper` want `Send` types, since a connection can be used
/// from any thread. This type can go to any thread, and gives out the value on the right one only.
///
/// Dropped on another thread, it leaks the value and logs an error.
///
/// # Invariants
///
/// `value` is used, and dropped, by the thread `owner` alone, and not used after its drop.
pub struct ThreadBound<T> {
    owner: ThreadId,
    value: ManuallyDrop<T>,
}

#[expect(
    unsafe_code,
    clippy::non_send_fields_in_send_ty,
    reason = "the compiler cannot see the check of the thread"
)]
// SAFETY: only `new`, `get`, `get_mut` and `drop` touch the value. `new` runs on the thread
// `owner`, and the others compare the current thread with it first. Every other thread sees only
// the `ThreadId`, which is `Send`.
unsafe impl<T> Send for ThreadBound<T> {}
#[expect(
    unsafe_code,
    reason = "the compiler cannot see the check of the thread"
)]
// SAFETY: `get` is the only way to the value through a shared reference, and gives it to the
// thread `owner` alone. The `ThreadId` is `Sync`.
unsafe impl<T> Sync for ThreadBound<T> {}

/// The ID of this thread. Each use of a value needs it, and `thread::current()` also counts a
/// reference to the thread.
fn current_thread_id() -> ThreadId {
    thread_local! {
        static THREAD_ID: ThreadId = thread::current().id();
    }
    THREAD_ID.with(|id| *id)
}

impl<T> ThreadBound<T> {
    /// Binds `value` to this thread.
    #[inline]
    pub fn new(value: T) -> Self {
        Self {
            owner: current_thread_id(),
            value: ManuallyDrop::new(value),
        }
    }

    fn is_owner(&self) -> bool {
        current_thread_id() == self.owner
    }

    /// The value, or `None` on another thread than the one that made it.
    #[inline]
    #[must_use]
    pub fn get(&self) -> Option<&T> {
        self.is_owner().then(|| &*self.value)
    }

    /// The value, or `None` on another thread than the one that made it.
    #[inline]
    pub fn get_mut(&mut self) -> Option<&mut T> {
        self.is_owner().then(|| &mut *self.value)
    }
}

impl<T> Drop for ThreadBound<T> {
    fn drop(&mut self) {
        if self.is_owner() {
            #[expect(
                unsafe_code,
                reason = "a value must be kept from its drop on another thread"
            )]
            // SAFETY: the value is dropped here only, and nothing can use it after `drop`.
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
