//! HTTP/3 request-stream upgrade to raw bidirectional I/O (CONNECT and
//! extended CONNECT; RFC 9114 Section 4.4, RFC 9220).
//!
//! After the server sends its final response, the application may take the
//! request stream over as raw [`tokio::io`] I/O, the [`H3Upgraded`]. It reads
//! the DATA frames of the peer from the shared stream itself. What it writes
//! goes through an [`UpgradeOutput`] to the task of the request, which sends
//! it with [`send_output`].

use std::{
    future::poll_fn,
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, ready},
};

use bytes::Bytes;
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::h3::{
    ConnResetState, SharedRequest, error::H3Error, fail_request_body, h3_stream_error_to_io, reset,
    stream::StreamError,
};
use crate::upgrade::Upgraded;
use crate::upgrade_channel::{UpgradeOutput, UpgradeWriter, upgrade_channel};

/// The application's side of a tunnel on a request stream.
pub(super) struct H3Upgraded {
    stream: SharedRequest,
    conn_state: Arc<Mutex<ConnResetState>>,
    /// Received and not read yet.
    unread: Bytes,
    writer: UpgradeWriter,
    /// Tells the task of the request by its drop that the tunnel has ended.
    _open: oneshot::Sender<()>,
}

/// The task's side of a tunnel.
pub(super) struct Tunnel {
    output: UpgradeOutput,
    closed: oneshot::AsyncReceiver<()>,
    /// Final once the application has let go of the tunnel.
    is_aborted: Arc<AtomicBool>,
}

/// Turns a request stream into a tunnel.
#[inline]
pub(super) fn pair(
    stream: SharedRequest,
    conn_state: Arc<Mutex<ConnResetState>>,
) -> (Upgraded, Tunnel) {
    let (writer, output) = upgrade_channel();
    let (open, closed) = oneshot::async_channel();
    let is_aborted = Arc::new(AtomicBool::new(false));
    let upgraded = H3Upgraded {
        stream,
        conn_state,
        unread: Bytes::new(),
        writer,
        _open: open,
    };
    (
        Upgraded::of_stream(upgraded, Arc::clone(&is_aborted)),
        Tunnel {
            output,
            closed,
            is_aborted,
        },
    )
}

impl Tunnel {
    /// Sends what the application writes, and ends when it has let go of the
    /// tunnel. Until then the request is in flight, so a graceful shutdown of
    /// the connection waits for it.
    ///
    /// # Errors
    ///
    /// Returns the failure of the sending side, which the application also
    /// gets from its next write.
    pub(super) async fn run(self, stream: &SharedRequest) -> Result<(), StreamError> {
        let Self {
            mut output,
            closed,
            is_aborted,
        } = self;
        let result = send_output(stream, &mut output, &is_aborted).await;
        match &result {
            // Completes the shutdown.
            Ok(()) => drop(output),
            Err(error) => output.fail(h3_stream_error_to_io(error.clone())),
        }
        // An error is the drop of the sender: nothing is ever sent.
        let _dropped = closed.await;
        let error = if is_aborted.load(Ordering::Acquire) {
            reset(stream, H3Error::Connect).await;
            H3Error::Connect
        } else {
            H3Error::RequestCancelled
        };
        // What the client still sends is lost, so its side is not complete. If
        // it has ended already, there is nothing to stop.
        let _stopped = poll_fn(|cx| stream.lock().poll_stop_sending(cx, error.code())).await;
        result
    }
}

/// Sends the output to its end, and then the end of the stream, unless the
/// application wants it to be reset.
async fn send_output(
    stream: &SharedRequest,
    output: &mut UpgradeOutput,
    is_aborted: &AtomicBool,
) -> Result<(), StreamError> {
    while let Some(data) = poll_fn(|cx| output.poll_recv(cx)).await {
        poll_fn(|cx| stream.lock().poll_send_data(cx, data.clone())).await?;
    }
    if is_aborted.load(Ordering::Acquire) {
        return Ok(());
    }
    poll_fn(|cx| stream.lock().poll_finish(cx)).await
}

impl AsyncRead for H3Upgraded {
    #[inline]
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        while this.unread.is_empty() {
            let mut stream = this.stream.lock();
            match ready!(stream.poll_recv_data(cx)) {
                Ok(Some(data)) => this.unread = data,
                Ok(None) => return Poll::Ready(Ok(())),
                Err(error) => {
                    fail_request_body(&mut stream, cx, &this.conn_state, &error);
                    return Poll::Ready(Err(h3_stream_error_to_io(error)));
                }
            }
        }
        let len = this.unread.len().min(buf.remaining());
        buf.put_slice(&this.unread.split_to(len));
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for H3Upgraded {
    #[inline]
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.writer.poll_write(cx, buf)
    }

    /// Does nothing: the task sends what was written without being asked.
    #[inline]
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    #[inline]
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.writer.poll_shutdown(cx)
    }
}
