use std::time::Duration;

use crate::driver::{Driver, Interruptor};
use mio::{Interest, Token};

#[expect(
    clippy::redundant_pub_crate,
    reason = "a variant of a `pub(crate)` enum holds it, so it cannot be less visible; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct MockInterruptor {
    thread: std::thread::Thread,
}

impl Interruptor for MockInterruptor {
    #[inline]
    fn interrupt(&self) {
        self.thread.unpark();
    }
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "a variant of a `pub(crate)` enum holds it, so it cannot be less visible; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct MockDriver;

impl MockDriver {
    #[inline]
    pub(crate) const fn new() -> Self {
        Self {}
    }
}

impl Driver for MockDriver {
    type Interruptor = MockInterruptor;

    #[inline]
    fn wait(&self, timeout: Option<Duration>) {
        if let Some(timeout) = timeout {
            std::thread::park_timeout(timeout);
        } else {
            std::thread::park();
        }
    }

    #[inline]
    fn get_interruptor(&self) -> Self::Interruptor {
        MockInterruptor {
            thread: std::thread::current(),
        }
    }

    #[inline]
    fn register_handle_with_mode(
        &self,
        _handle: &crate::fd_inner::InnerRawHandle,
        _interest: Interest,
        _mode: super::RegistrationMode,
    ) -> Result<Token, std::io::Error> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "MockDriver does not support I/O handle registration",
        ))
    }

    #[inline]
    fn deregister_handle(
        &self,
        _handle: &crate::fd_inner::InnerRawHandle,
    ) -> Result<(), std::io::Error> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "MockDriver does not support I/O handle deregistration",
        ))
    }
}
