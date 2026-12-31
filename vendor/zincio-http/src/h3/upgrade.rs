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
    pin::{Pin, pin},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, ready},
    time::Duration,
};

use bytes::Bytes;
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::sync::{CancellationToken, WaitForCancellationFutureOwned};

use crate::h3::{
    Cancellation, ConnResetState, Interruption, SharedRequest, WriteLimit, error::H3Error,
    fail_request_body, reset, stream::StreamError,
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
    client_left: CancellationToken,
    /// Waits for `client_left`. The receiving side of the stream does not show
    /// that the client stopped the other one.
    leaving: Pin<Box<WaitForCancellationFutureOwned>>,
    /// Tells the task of the request by its drop that the tunnel has ended.
    _open: oneshot::Sender<()>,
}

/// The task's side of a tunnel.
pub(super) struct Tunnel {
    output: UpgradeOutput,
    closed: oneshot::AsyncReceiver<()>,
    /// Final once the application has let go of the tunnel.
    is_aborted: Arc<AtomicBool>,
    /// Final then as well. The reset then says so.
    is_malformed: Arc<AtomicBool>,
    /// How the stream is reset if the application aborts the tunnel.
    abort_error: H3Error,
    /// Cancelled once the client has cancelled the tunnel, or is gone.
    client_left: CancellationToken,
}

/// Turns a request stream into a tunnel.
#[inline]
pub(super) fn pair(
    stream: SharedRequest,
    conn_state: Arc<Mutex<ConnResetState>>,
    abort_error: H3Error,
) -> (Upgraded, Tunnel) {
    let (writer, output) = upgrade_channel();
    let (open, closed) = oneshot::async_channel();
    let is_aborted = Arc::new(AtomicBool::new(false));
    let is_malformed = Arc::new(AtomicBool::new(false));
    let client_left = CancellationToken::new();
    let upgraded = H3Upgraded {
        stream,
        conn_state,
        unread: Bytes::new(),
        writer,
        client_left: client_left.clone(),
        leaving: Box::pin(client_left.clone().cancelled_owned()),
        _open: open,
    };
    (
        Upgraded::of_http3_stream(
            upgraded,
            Arc::clone(&is_aborted),
            Arc::clone(&is_malformed),
            client_left.clone(),
        ),
        Tunnel {
            output,
            closed,
            is_aborted,
            is_malformed,
            abort_error,
            client_left,
        },
    )
}

/// The application's hold on a tunnel.
struct Hold {
    closed: oneshot::AsyncReceiver<()>,
    is_over: bool,
}

impl Hold {
    /// Is ready once the application has let go of the tunnel.
    fn poll_over(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        if !self.is_over {
            // An error is the drop of the sender: nothing is ever sent.
            let _dropped = ready!(Pin::new(&mut self.closed).poll(cx));
            self.is_over = true;
        }
        Poll::Ready(())
    }
}

impl Tunnel {
    /// Sends what the application writes, and ends when it has let go of the
    /// tunnel and the client has all of it. Until then the request is in
    /// flight, so a graceful shutdown of the connection waits for it.
    ///
    /// The client can take its time while the application holds the tunnel.
    /// After that, `write_timeout` limits how long it may take nothing.
    ///
    /// # Errors
    ///
    /// Returns why not all of the output was sent.
    #[expect(
        clippy::future_not_send,
        reason = "the timers of zincio belong to the thread of the connection"
    )]
    pub(super) async fn run(
        self,
        stream: &SharedRequest,
        write_timeout: Option<Duration>,
    ) -> Result<(), Interruption> {
        let Self {
            mut output,
            closed,
            is_aborted,
            is_malformed,
            abort_error,
            client_left,
        } = self;
        let mut hold = Hold {
            closed,
            is_over: false,
        };
        let mut cancellation = Cancellation::new(stream);
        let mut write_limit = WriteLimit::new(write_timeout);
        let result = {
            let mut sending = pin!(send_output(stream, &mut output, &is_aborted));
            poll_fn(|cx| {
                // An idle tunnel sends nothing that could fail.
                if let Poll::Ready(error) = cancellation.poll(cx) {
                    return Poll::Ready(Err(Interruption::Cancelled(error)));
                }
                if let Poll::Ready(sent) = sending.as_mut().poll(cx) {
                    return Poll::Ready(sent.map_err(Interruption::Cancelled));
                }
                ready!(hold.poll_over(cx));
                if is_aborted.load(Ordering::Acquire) {
                    // The client may never make room for the rest.
                    return Poll::Ready(Ok(()));
                }
                let waiting_write = stream.lock().waiting_write();
                write_limit
                    .poll(cx, waiting_write)
                    .map(|()| Err(Interruption::Stalled))
            })
            .await
        };
        match &result {
            // Completes the shutdown.
            Ok(()) => drop(output),
            Err(error) => {
                client_left.cancel();
                output.fail(io::Error::new(io::ErrorKind::BrokenPipe, error.to_string()));
            }
        }
        poll_fn(|cx| {
            if !client_left.is_cancelled() && cancellation.poll(cx).is_ready() {
                client_left.cancel();
            }
            hold.poll_over(cx)
        })
        .await;

        let is_cancelled = client_left.is_cancelled();
        let is_aborted = is_aborted.load(Ordering::Acquire);
        let error = if !is_aborted || is_cancelled {
            H3Error::RequestCancelled
        } else if is_malformed.load(Ordering::Acquire) {
            H3Error::Message
        } else {
            abort_error
        };
        if is_aborted || is_cancelled {
            reset(stream, error).await;
        }
        // What the client still sends is lost, so its side is not complete. If
        // it has ended already, there is nothing to stop.
        let _stopped = poll_fn(|cx| stream.lock().poll_stop_sending(cx, error.code())).await;
        if !is_aborted && !is_cancelled {
            // A shutdown closes the connection after the last request, and
            // with it what the client does not have yet.
            cancellation.wait_until_received().await;
        }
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
            match stream.poll_recv_data(cx) {
                Poll::Ready(Ok(Some(data))) => this.unread = data,
                Poll::Ready(Ok(None)) => return Poll::Ready(Ok(())),
                Poll::Ready(Err(error)) => {
                    fail_request_body(&mut stream, cx, &this.conn_state, &error);
                    this.client_left.cancel();
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::ConnectionReset, error)));
                }
                // What has arrived is read before.
                Poll::Pending => {
                    ready!(this.leaving.as_mut().poll(cx));
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "the client cancelled the tunnel",
                    )));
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
