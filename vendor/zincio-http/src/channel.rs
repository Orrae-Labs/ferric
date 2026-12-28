//! Channel halves for hand-written `poll` functions.
//!
//! The futures of `kanal` borrow the channel half they wait on, so a struct cannot hold both.
//! These types own the half together with the wait.

use std::{
    pin::Pin,
    task::{Context, Poll, ready},
};

use futures_util::{Stream, stream};
use kanal::AsyncReceiver;

/// A receiver that keeps its place in the channel between two polls.
pub(crate) enum PollReceiver<T> {
    Idle(AsyncReceiver<T>),
    Receiving(Pin<Box<dyn Stream<Item = T> + Send>>),
    Closed,
}

impl<T: Send + 'static> PollReceiver<T> {
    /// Resolves to `None` once the channel is closed.
    #[inline]
    pub(crate) fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<Option<T>> {
        if let Self::Idle(_) = self
            && let Self::Idle(receiver) = std::mem::replace(self, Self::Closed)
        {
            *self = Self::Receiving(Box::pin(stream::unfold(receiver, async |receiver| {
                let message = receiver.recv().await.ok()?;
                Some((message, receiver))
            })));
        }
        let Self::Receiving(messages) = self else {
            return Poll::Ready(None);
        };
        let message = ready!(messages.as_mut().poll_next(cx));
        if message.is_none() {
            *self = Self::Closed;
        }
        Poll::Ready(message)
    }
}

#[cfg(feature = "h2")]
mod send {
    use std::{
        marker::PhantomPinned,
        pin::Pin,
        task::{Context, Poll, ready},
    };

    use kanal::{AsyncSender, SendError, SendFuture};
    use pin_project_lite::pin_project;

    /// A sender that must not move while a [`SendFuture`] borrows it.
    struct PinnedSender<T> {
        sender: AsyncSender<T>,
        _pinned: PhantomPinned,
    }

    pin_project! {
        /// A sender with room for one message on its way into the channel.
        pub(crate) struct SendSlot<T: 'static> {
            // Borrows `sender`. Fields drop in declaration order, so this one stays first.
            #[pin]
            in_flight: Option<SendFuture<'static, T>>,
            #[pin]
            sender: PinnedSender<T>,
        }
    }

    impl<T: 'static> SendSlot<T> {
        #[inline]
        pub(crate) const fn new(sender: AsyncSender<T>) -> Self {
            Self {
                in_flight: None,
                sender: PinnedSender {
                    sender,
                    _pinned: PhantomPinned,
                },
            }
        }

        #[inline]
        pub(crate) const fn sender(&self) -> &AsyncSender<T> {
            &self.sender.sender
        }

        /// Puts `message` in the slot, in place of an earlier one that was not sent yet.
        /// [`Self::poll_sent`] sends it.
        #[inline]
        pub(crate) fn start_send(self: Pin<&mut Self>, message: T) {
            let mut this = self.project();
            let future = this.sender.as_ref().get_ref().sender.send(message);
            // SAFETY: Only the lifetime changes. The future borrows `sender`, which is pinned
            // with this struct and which no method moves, replaces or borrows mutably, so the
            // borrow is valid until the struct drops. The future never leaves `in_flight`,
            // which drops before `sender`.
            #[expect(
                unsafe_code,
                reason = "the slot stores a future that borrows from the slot; boxing it instead \
                          would allocate for every message"
            )]
            let future =
                unsafe { std::mem::transmute::<SendFuture<'_, T>, SendFuture<'static, T>>(future) };
            this.in_flight.set(Some(future));
        }

        /// Drives the message in the slot. Resolves to `None` when there is none.
        #[inline]
        pub(crate) fn poll_sent(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<(), SendError>>> {
            let mut in_flight = self.project().in_flight;
            let Some(future) = in_flight.as_mut().as_pin_mut() else {
                return Poll::Ready(None);
            };
            let result = ready!(future.poll(cx));
            in_flight.set(None);
            Poll::Ready(Some(result))
        }
    }
}
#[cfg(feature = "h2")]
pub(crate) use send::SendSlot;

#[cfg(test)]
mod tests {
    use std::task::{Context, Poll, Waker};

    use super::PollReceiver;

    #[test]
    fn a_receiver_moved_while_it_waits_still_gets_the_message() {
        let mut cx = Context::from_waker(Waker::noop());
        let (sender, receiver) = kanal::bounded_async::<String>(1);
        let mut receiver = Box::new(PollReceiver::Idle(receiver));
        assert_eq!(receiver.poll_recv(&mut cx), Poll::Pending);

        let mut moved = Box::new(*receiver);
        assert!(sender.try_send("message".to_owned()).unwrap());
        assert_eq!(
            moved.poll_recv(&mut cx),
            Poll::Ready(Some("message".to_owned()))
        );
        assert_eq!(moved.poll_recv(&mut cx), Poll::Pending);

        drop(sender);
        assert_eq!(moved.poll_recv(&mut cx), Poll::Ready(None));
        assert_eq!(moved.poll_recv(&mut cx), Poll::Ready(None));
    }

    #[test]
    fn a_waiting_receiver_is_the_last_owner_of_its_channel() {
        let mut cx = Context::from_waker(Waker::noop());
        let (sender, receiver) = kanal::bounded_async::<String>(1);
        let mut receiver = PollReceiver::Idle(receiver);
        assert_eq!(receiver.poll_recv(&mut cx), Poll::Pending);
        drop(sender);
        drop(receiver);
    }

    #[cfg(feature = "h2")]
    #[test]
    fn a_slot_sends_once_there_is_room() {
        let mut cx = Context::from_waker(Waker::noop());
        let (sender, receiver) = kanal::bounded_async::<String>(1);
        let mut slot = std::pin::pin!(super::SendSlot::new(sender));
        assert_eq!(slot.as_mut().poll_sent(&mut cx), Poll::Ready(None));

        slot.as_mut().start_send("first".to_owned());
        assert_eq!(slot.as_mut().poll_sent(&mut cx), Poll::Ready(Some(Ok(()))));
        slot.as_mut().start_send("second".to_owned());
        assert_eq!(slot.as_mut().poll_sent(&mut cx), Poll::Pending);

        assert_eq!(receiver.try_recv().unwrap().as_deref(), Some("first"));
        assert_eq!(slot.as_mut().poll_sent(&mut cx), Poll::Ready(Some(Ok(()))));
        assert_eq!(slot.as_mut().poll_sent(&mut cx), Poll::Ready(None));
        assert_eq!(receiver.try_recv().unwrap().as_deref(), Some("second"));
    }

    #[cfg(feature = "h2")]
    #[test]
    fn a_waiting_slot_is_the_last_owner_of_its_channel() {
        let mut cx = Context::from_waker(Waker::noop());
        let (sender, receiver) = kanal::bounded_async::<String>(1);
        let mut slot = Box::pin(super::SendSlot::new(sender));
        slot.as_mut().start_send("first".to_owned());
        assert_eq!(slot.as_mut().poll_sent(&mut cx), Poll::Ready(Some(Ok(()))));
        slot.as_mut().start_send("second".to_owned());
        assert_eq!(slot.as_mut().poll_sent(&mut cx), Poll::Pending);
        drop(receiver);
        drop(slot);
    }
}
