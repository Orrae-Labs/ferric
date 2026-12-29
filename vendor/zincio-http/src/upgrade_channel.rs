//! The way of the bytes that a tunnel writes to an upgraded HTTP/2 or HTTP/3 stream.
//!
//! The tunnel has an [`UpgradeWriter`]. The task of the stream takes the bytes from the
//! [`UpgradeOutput`] and sends them on the stream, as far as its flow control allows.

use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};

use bytes::Bytes;
use tokio::sync::mpsc;
use tokio_util::sync::PollSender;

pub(crate) fn upgrade_channel() -> (UpgradeWriter, UpgradeOutput) {
    let (sender, receiver) = mpsc::channel(1);
    let (error_sender, error) = oneshot::async_channel();
    (
        UpgradeWriter {
            sender: PollSender::new(sender),
            error: Some(error),
        },
        UpgradeOutput {
            receiver,
            error_sender,
        },
    )
}

/// The write half of an upgraded stream.
pub(crate) struct UpgradeWriter {
    sender: PollSender<Bytes>,
    /// Gets the error of the stream. `None` once the result of the stream has been returned.
    error: Option<oneshot::AsyncReceiver<io::Error>>,
}

impl UpgradeWriter {
    /// Takes all of `bytes` once the task has taken the bytes before them.
    pub(crate) fn poll_write(
        &mut self,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if ready!(self.sender.poll_reserve(cx)).is_ok()
            && self.sender.send_item(Bytes::copy_from_slice(bytes)).is_ok()
        {
            return Poll::Ready(Ok(bytes.len()));
        }
        // The task has ended, or this side was shut down before.
        let result = ready!(self.poll_ended(cx));
        Poll::Ready(result.and_then(|()| Err(io::ErrorKind::BrokenPipe.into())))
    }

    /// Ends the output, and waits until the task has sent all of it.
    pub(crate) fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.sender.close();
        self.poll_ended(cx)
    }

    fn poll_ended(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Some(error) = &mut self.error else {
            return Poll::Ready(Ok(()));
        };
        // The channel closes without an error if the task has sent everything.
        let error = ready!(Pin::new(error).poll(cx));
        self.error = None;
        Poll::Ready(error.map_or(Ok(()), Err))
    }
}

/// What the task of an upgraded stream has to send. The task drops it once everything is sent.
pub(crate) struct UpgradeOutput {
    receiver: mpsc::Receiver<Bytes>,
    error_sender: oneshot::Sender<io::Error>,
}

impl UpgradeOutput {
    /// Resolves to `None` after the last bytes, once the tunnel has shut down or dropped its side.
    pub(crate) fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<Option<Bytes>> {
        self.receiver.poll_recv(cx)
    }

    /// Ends the output, because the stream failed.
    pub(crate) fn fail(self, error: io::Error) {
        // Without the tunnel, nobody is left to tell.
        let _undelivered = self.error_sender.send(error);
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        task::{Context, Poll, Wake, Waker},
    };

    use super::upgrade_channel;

    #[derive(Default)]
    struct Wakes(AtomicUsize);

    impl Wake for Wakes {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    // Requirement: a write that has to wait is woken once there is room, without anything else
    // happening on the tunnel.
    #[test]
    fn a_waiting_write_is_woken() {
        let wakes = Arc::new(Wakes::default());
        let writer_waker = Waker::from(Arc::clone(&wakes));
        let mut writer_cx = Context::from_waker(&writer_waker);
        let mut task_cx = Context::from_waker(Waker::noop());
        let (mut writer, mut output) = upgrade_channel();

        assert!(matches!(
            writer.poll_write(&mut writer_cx, b"first"),
            Poll::Ready(Ok(5))
        ));
        assert!(writer.poll_write(&mut writer_cx, b"second").is_pending());
        assert_eq!(wakes.0.load(Ordering::Relaxed), 0);
        assert_eq!(
            output.poll_recv(&mut task_cx),
            Poll::Ready(Some("first".into()))
        );
        assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
        assert!(matches!(
            writer.poll_write(&mut writer_cx, b"second"),
            Poll::Ready(Ok(6))
        ));
        assert_eq!(
            output.poll_recv(&mut task_cx),
            Poll::Ready(Some("second".into()))
        );
    }

    // Requirement: a shutdown ends the stream after the data that was written before it, and
    // completes once that data is sent.
    #[test]
    fn a_shutdown_keeps_the_written_data() {
        let mut cx = Context::from_waker(Waker::noop());
        let (mut writer, mut output) = upgrade_channel();
        assert!(writer.poll_write(&mut cx, b"last").is_ready());
        assert!(writer.poll_shutdown(&mut cx).is_pending());

        assert_eq!(output.poll_recv(&mut cx), Poll::Ready(Some("last".into())));
        assert_eq!(output.poll_recv(&mut cx), Poll::Ready(None));
        assert!(writer.poll_shutdown(&mut cx).is_pending());
        drop(output);
        assert!(matches!(writer.poll_shutdown(&mut cx), Poll::Ready(Ok(()))));
        assert!(matches!(writer.poll_shutdown(&mut cx), Poll::Ready(Ok(()))));
        assert!(matches!(
            writer.poll_write(&mut cx, b"late"),
            Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::BrokenPipe
        ));
    }

    #[test]
    fn a_dropped_writer_keeps_the_written_data() {
        let mut cx = Context::from_waker(Waker::noop());
        let (mut writer, mut output) = upgrade_channel();
        assert!(writer.poll_write(&mut cx, b"last").is_ready());
        drop(writer);
        assert_eq!(output.poll_recv(&mut cx), Poll::Ready(Some("last".into())));
        assert_eq!(output.poll_recv(&mut cx), Poll::Ready(None));
    }

    #[test]
    fn a_write_gets_the_error_of_the_stream_once() {
        let mut cx = Context::from_waker(Waker::noop());
        let (mut writer, output) = upgrade_channel();
        output.fail(io::ErrorKind::ConnectionReset.into());
        for expected in [io::ErrorKind::ConnectionReset, io::ErrorKind::BrokenPipe] {
            assert!(matches!(
                writer.poll_write(&mut cx, b"late"),
                Poll::Ready(Err(error)) if error.kind() == expected
            ));
        }
    }

    #[test]
    fn a_shutdown_gets_the_error_of_the_stream() {
        let mut cx = Context::from_waker(Waker::noop());
        let (mut writer, output) = upgrade_channel();
        assert!(writer.poll_shutdown(&mut cx).is_pending());
        output.fail(io::ErrorKind::ConnectionReset.into());
        assert!(matches!(
            writer.poll_shutdown(&mut cx),
            Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::ConnectionReset
        ));
    }
}
