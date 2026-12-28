use std::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};

use bytes::{Buf, Bytes};
use tokio::io::{AsyncWrite, ReadBuf};

use crate::channel::{PollReceiver, SendSlot};

/// Wraps request stream in read and write halves for an
/// upgraded connection.
///
/// The returned `H2Upgraded` reads the remaining request body (and any
/// bytes the peer keeps sending) through the stream's receive path; the
/// returned task writes the consumer's output on the send path until the
/// consumer closes it.
#[inline]
pub(super) fn pair(
    inner_rx: kanal::AsyncReceiver<super::stream::BodyMsg>,
    inner_tx: kanal::AsyncSender<super::stream::StreamMsg>,
    reset_rx: kanal::AsyncReceiver<u32>,
    wake_tx: kanal::AsyncSender<()>,
) -> (H2Upgraded, UpgradedSendStreamTask) {
    let (tx, rx) = kanal::bounded_async(1);
    let (error_tx, error_rx) = oneshot::async_channel();

    (
        H2Upgraded {
            send_stream: UpgradedSendStreamBridge { tx, error_rx },
            messages: PollReceiver::Idle(inner_rx),
            buf: Bytes::new(),
        },
        UpgradedSendStreamTask {
            outbound: Box::pin(SendSlot::new(inner_tx)),
            writes: PollReceiver::Idle(rx),
            error_tx: Some(error_tx),
            reset_rx,
            wake_tx,
            end: false,
        },
    )
}

/// The read half of an upgraded stream.
pub(super) struct H2Upgraded {
    send_stream: UpgradedSendStreamBridge,
    messages: PollReceiver<super::stream::BodyMsg>,
    buf: Bytes,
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
        if self.buf.is_empty() {
            self.buf = loop {
                match self.messages.poll_recv(cx) {
                    Poll::Ready(None | Some(super::stream::BodyMsg::EndStream)) => {
                        return Poll::Ready(Ok(()));
                    }
                    Poll::Ready(Some(super::stream::BodyMsg::Data(buf)))
                        if !buf.has_remaining() => {}
                    Poll::Ready(Some(super::stream::BodyMsg::Data(buf))) => break buf,
                    Poll::Ready(Some(super::stream::BodyMsg::Trailers(_))) => {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::BrokenPipe,
                            "client sent unexpected trailers",
                        )));
                    }
                    Poll::Pending => return Poll::Pending,
                }
            };
        }
        let cnt = std::cmp::min(self.buf.len(), read_buf.remaining());
        read_buf.put_slice(&self.buf[..cnt]);
        self.buf.advance(cnt);
        Poll::Ready(Ok(()))
    }
}

struct UpgradedSendStreamBridge {
    tx: kanal::AsyncSender<Box<[u8]>>,
    error_rx: oneshot::AsyncReceiver<std::io::Error>,
}

impl AsyncWrite for H2Upgraded {
    #[inline]
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, std::io::Error>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let n = buf.len();
        match std::pin::pin!(self.send_stream.tx.send(buf.into())).poll(cx) {
            Poll::Ready(Ok(())) => return Poll::Ready(Ok(n)),
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(_task_dropped)) => {
                // If the task dropped, check whether it did so with an error;
                // otherwise it is a broken pipe.
            }
        };
        match Pin::new(&mut self.send_stream.error_rx).poll(cx) {
            Poll::Ready(Ok(reason)) => Poll::Ready(Err(std::io::Error::other(reason))),
            Poll::Ready(Err(_task_dropped)) => {
                Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    #[inline]
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), std::io::Error>> {
        Poll::Ready(Ok(()))
    }

    #[inline]
    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        let _ = self.send_stream.tx.close();
        match Pin::new(&mut self.send_stream.error_rx).poll(cx) {
            Poll::Ready(Ok(reason)) => Poll::Ready(Err(std::io::Error::other(reason))),
            Poll::Ready(Err(_task_dropped)) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}

/// Drives the send half of an upgraded stream: forwards the consumer's
/// writes from the kanal bridge onto the request stream and finishes it
/// when the consumer closes, propagating any stream error back.
pub(super) struct UpgradedSendStreamTask {
    outbound: Pin<Box<SendSlot<super::stream::StreamMsg>>>,
    writes: PollReceiver<Box<[u8]>>,
    error_tx: Option<oneshot::Sender<std::io::Error>>,
    reset_rx: kanal::AsyncReceiver<u32>,
    wake_tx: kanal::AsyncSender<()>,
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
                Poll::Ready(Some(Ok(()))) => {
                    if !this.end {
                        flush = true;
                    }
                }
                Poll::Ready(Some(Err(_))) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "request stream closed",
                    )));
                }
                Poll::Ready(None) => {}
                Poll::Pending => {
                    if flush {
                        let _ = this.wake_tx.try_send(());
                    }
                    return Poll::Pending;
                }
            }

            if this.end {
                return Poll::Ready(Ok(()));
            }

            match std::pin::pin!(this.reset_rx.recv()).poll(cx) {
                Poll::Ready(_) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "request stream reset",
                    )));
                }
                Poll::Pending => {}
            }

            match this.writes.poll_recv(cx) {
                Poll::Ready(Some(data)) => {
                    this.outbound
                        .as_mut()
                        .start_send(super::stream::StreamMsg::Data {
                            data: Bytes::from_owner(data),
                            end_stream: false,
                        });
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
                        let _ = this.wake_tx.try_send(());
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
            Poll::Ready(Ok(())) => Poll::Ready(()),
            Poll::Ready(Err(err)) => {
                if let Some(tx) = self.error_tx.take() {
                    let _ = tx.send(err);
                }
                Poll::Ready(())
            }
            Poll::Pending => Poll::Pending,
        }
    }
}
