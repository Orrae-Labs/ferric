use std::sync::MutexGuard;

/// A wrapper around [`std::sync::Mutex`].
#[derive(Debug)]
pub(crate) struct Mutex<T> {
    inner: std::sync::Mutex<T>,
}

impl<T> Mutex<T> {
    /// Creates a new mutex in an unlocked state ready for use.
    pub(crate) const fn new(data: T) -> Self {
        Self {
            inner: std::sync::Mutex::new(data),
        }
    }

    /// Acquires the mutex, blocking the current thread until it is able to do so.
    ///
    /// This will return `None` in the case the mutex is poisoned.
    #[inline]
    pub(crate) fn lock(&self) -> Option<MutexGuard<'_, T>> {
        self.inner.lock().ok()
    }
}
