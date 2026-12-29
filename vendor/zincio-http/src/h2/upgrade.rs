use std::{
    future::Future,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
};

use bytes::{Buf, BufMut, Bytes};
use tokio::io::{AsyncWrite, ReadBuf};

use super::stream::send::ToConnection;
use crate::{
    channel::{PollReceiver, SendSlot},
    upgrade_channel::{UpgradeOutput, UpgradeWriter, upgrade_channel},
};

/// Wraps request stream in read and write halves for an
/// upgraded connection.
///
/// The returned `H2Upgraded` reads the remaining request body (and any
/// bytes the peer keeps sending) through the stream's receive path; the
/// returned task writes the consumer's output on the send path until the
/// consumer closes it. The returned receiver resolves once the consumer has
/// dropped the `H2Upgraded`.
#[inline]
pub(super) fn pair(
    inner_rx: kanal::AsyncReceiver<super::stream::BodyMsg>,
    connection: ToConnection,
    reset_rx: kanal::AsyncReceiver<u32>,
    is_aborted: Arc<AtomicBool>,
) -> (
    H2Upgraded,
    UpgradedSendStreamTask,
    oneshot::AsyncReceiver<()>,
) {
    let (writer, output) = upgrade_channel();
    let (open, closed) = oneshot::async_channel();
    (
        H2Upgraded {
            writer,
            messages: PollReceiver::Idle(inner_rx),
            buf: Bytes::new(),
            ended: false,
            _open: open,
        },
        UpgradedSendStreamTask {
            outbound: Box::pin(SendSlot::new(connection.messages.clone())),
            output: Some(output),
            is_aborted,
            reset: PollReceiver::Idle(reset_rx),
            connection,
            end: false,
        },
        closed,
    )
}

/// The read half of an upgraded stream.
pub(super) struct H2Upgraded {
    writer: UpgradeWriter,
    messages: PollReceiver<super::stream::BodyMsg>,
    buf: Bytes,
    /// The client has sent everything.
    ended: bool,
    /// Tells the task of the stream by its drop that nobody reads any more.
    _open: oneshot::Sender<()>,
}

impl tokio::io::AsyncRead for H2Upgraded {
    #[inline]
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        read_buf: &mut ReadBuf<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        // The request may not have been fully read when the upgrade happened;
        // drain whatever the stream still holds as raw bytes.
        if self.ended {
            return Poll::Ready(Ok(()));
        }
        if self.buf.is_empty() {
            self.buf = loop {
                match self.messages.poll_recv(cx) {
                    Poll::Ready(Some(super::stream::BodyMsg::EndStream)) => {
                        self.ended = true;
                        return Poll::Ready(Ok(()));
                    }
                    Poll::Ready(None) => {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::ConnectionReset,
                            "the stream was reset before its end",
                        )));
                    }
                    Poll::Ready(Some(super::stream::BodyMsg::Data(buf)))
                        if !buf.has_remaining() => {}
                    Poll::Ready(Some(super::stream::BodyMsg::Data(buf))) => break buf,
                    Poll::Ready(Some(super::stream::BodyMsg::Trailers)) => {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::BrokenPipe,
                            "client sent unexpected trailers",
                        )));
                    }
                    Poll::Pending => return Poll::Pending,
                }
            };
        }
        let count = std::cmp::min(self.buf.len(), read_buf.remaining());
        read_buf.put((&mut self.buf).take(count));
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for H2Upgraded {
    #[inline]
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, std::io::Error>> {
        self.get_mut().writer.poll_write(cx, buf)
    }

    #[inline]
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), std::io::Error>> {
        Poll::Ready(Ok(()))
    }

    #[inline]
    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        self.get_mut().writer.poll_shutdown(cx)
    }
}

/// Drives the send half of an upgraded stream: forwards the consumer's
/// writes from the channel onto the request stream and finishes it
/// when the consumer closes, propagating any stream error back.
pub(super) struct UpgradedSendStreamTask {
    outbound: Pin<Box<SendSlot<super::stream::StreamMsg>>>,
    /// `None` once the task has ended.
    output: Option<UpgradeOutput>,
    /// The owner wants the stream to be reset instead of ended.
    is_aborted: Arc<AtomicBool>,
    reset: PollReceiver<u32>,
    connection: ToConnection,
    end: bool,
}

impl UpgradedSendStreamTask {
    #[inline]
    fn tick(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), std::io::Error>> {
        let this = self.get_mut();
        let mut flush = false;

        // Manual `select()` over the in-flight send future and the consumer's
        // write channel, so the task lives no longer than necessary.
        loop {
            match this.outbound.as_mut().poll_sent(cx) {
                Poll::Ready(Some(Ok(()))) => flush = true,
                Poll::Ready(Some(Err(_))) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "request stream closed",
                    )));
                }
                Poll::Ready(None) => {}
                Poll::Pending => {
                    if flush {
                        this.connection.wake();
                    }
                    return Poll::Pending;
                }
            }

            if this.end {
                // The stream can stay open for the other direction, so nothing
                // later makes the connection send the end.
                if flush {
                    this.connection.wake();
                }
                return Poll::Ready(Ok(()));
            }

            if this.reset.poll_recv(cx).is_ready() {
                return Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "request stream reset",
                )));
            }

            if this.connection.queue.poll_room(cx).is_pending() {
                if flush {
                    this.connection.wake();
                }
                return Poll::Pending;
            }

            let Some(output) = &mut this.output else {
                return Poll::Ready(Ok(()));
            };
            match output.poll_recv(cx) {
                Poll::Ready(Some(data)) => {
                    let message = this.connection.data(data, false);
                    this.outbound.as_mut().start_send(message);
                }
                Poll::Ready(None) if this.is_aborted.load(Ordering::Acquire) => {
                    if flush {
                        this.connection.wake();
                    }
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(None) => {
                    this.outbound
                        .as_mut()
                        .start_send(super::stream::StreamMsg::Data {
                            data: Bytes::new(),
                            end_stream: true,
                        });
                    this.end = true;
                }
                Poll::Pending => {
                    if flush {
                        this.connection.wake();
                    }
                    return Poll::Pending;
                }
            }
        }
    }
}

impl Future for UpgradedSendStreamTask {
    type Output = ();

    #[inline]
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match self.as_mut().tick(cx) {
            Poll::Ready(result) => {
                if let Some(output) = self.output.take()
                    && let Err(error) = result
                {
                    output.fail(error);
                }
                Poll::Ready(())
            }
            Poll::Pending => Poll::Pending,
        }
    }
}
