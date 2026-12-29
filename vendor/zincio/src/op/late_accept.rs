//! Connections that arrive for an accept that nobody waits for any more.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::os::fd::OwnedFd;
use std::rc::Rc;
use std::task::{Context, Waker};

use slab::Slab;
use smallvec::SmallVec;

use crate::driver::{replace_waker, LateResult};
use crate::fd_inner::InnerRawHandle;

/// The connections that a listener has accepted for operations that were dropped, for example
/// because a timeout was faster. The next accept takes them, so that no client is turned away.
#[derive(Default)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct LateAccepts {
    sockets: RefCell<VecDeque<OwnedFd>>,
    waiters: RefCell<Slab<Waker>>,
}

impl LateAccepts {
    pub(crate) fn push(&self, socket: OwnedFd) {
        self.sockets.borrow_mut().push_back(socket);
        let waiters: SmallVec<[Waker; 1]> = self
            .waiters
            .borrow()
            .iter()
            .map(|(_, waiter)| waiter.clone())
            .collect();
        for waiter in waiters {
            waiter.wake();
        }
    }
}

/// Waits for late connections as long as an accept lives.
pub(super) struct LateAcceptWaiter<'a> {
    accepts: &'a Rc<LateAccepts>,
    key: Option<usize>,
}

impl<'a> LateAcceptWaiter<'a> {
    #[inline]
    pub(crate) fn new(listener: &'a InnerRawHandle) -> Self {
        Self {
            accepts: listener.late_accepts(),
            key: None,
        }
    }

    /// Takes a late connection, or remembers the waker for the next one.
    #[inline]
    pub(crate) fn take(&mut self, cx: &Context<'_>) -> Option<OwnedFd> {
        let socket = self.accepts.sockets.borrow_mut().pop_front();
        if socket.is_none() {
            // Dropped after the borrow ends, because this can run any code.
            let _replaced = self.remember(cx.waker());
        }
        socket
    }

    /// Stores the waker, and returns the one that it replaces.
    fn remember(&mut self, waker: &Waker) -> Option<Waker> {
        let mut waiters = self.accepts.waiters.borrow_mut();
        if let Some(current) = self.key.and_then(|key| waiters.get_mut(key)) {
            return replace_waker(current, waker);
        }
        self.key = Some(waiters.insert(waker.clone()));
        None
    }

    /// What to do with the connection of an accept that is dropped.
    #[inline]
    pub(crate) fn late_result(&self) -> LateResult {
        LateResult::Accepted(Rc::downgrade(self.accepts))
    }
}

impl Drop for LateAcceptWaiter<'_> {
    #[inline]
    fn drop(&mut self) {
        if let Some(key) = self.key {
            let waiter = self.accepts.waiters.borrow_mut().remove(key);
            drop(waiter);
        }
    }
}
