use std::{
    future::Future,
    io,
    pin::Pin,
    task::{Context, Poll},
};

use tracing::{Span, debug_span};

use super::{
    handle::ConnectionRef,
    state::{internal_error, no_error},
};

/// A future that drives protocol logic for a connection
///
/// This future handles the protocol logic for a single connection, routing events from the
/// `Connection` API object to the `Endpoint` task and the related stream-related interfaces.
/// It also keeps track of outstanding timeouts for the `Connection`.
///
/// If the connection encounters an error condition, this future will yield an error. It will
/// terminate (yielding `Ok(())`) if the connection was closed without error. Unlike other
/// connection-related futures, this waits for the draining period to complete to ensure that
/// packets still in flight from the peer are handled gracefully.
#[must_use = "connection drivers must be spawned for their connections to function"]
#[derive(Debug)]
pub(super) struct ConnectionDriver {
    conn: ConnectionRef,
    span: Span,
}

impl ConnectionDriver {
    pub(super) fn new(conn: ConnectionRef) -> Self {
        let span = {
            let conn = &mut conn.state.lock();
            debug_span!("drive", id = conn.handle.0)
        };

        Self { conn, span }
    }
}

impl Drop for ConnectionDriver {
    fn drop(&mut self) {
        // Handles to the connection and its streams can live on. They must not keep the socket of
        // the endpoint open.
        let output = self.conn.state.lock().output.take();
        drop(output);
    }
}

impl Future for ConnectionDriver {
    type Output = Result<(), io::Error>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context) -> Poll<Self::Output> {
        let conn = &mut *self.conn.state.lock();
        let _guard = self.span.enter();

        if let Err(e) = conn.process_conn_events(&self.conn.shared, cx) {
            conn.terminate(e, &self.conn.shared);
            return Poll::Ready(Ok(()));
        }
        let mut keep_going = match conn.drive_transmit(cx) {
            Ok(keep_going) => keep_going,
            Err(error) => {
                // Nothing drives the connection any more, so nobody must wait for it.
                let reason = internal_error(format!("cannot send: {error}"));
                conn.terminate(reason, &self.conn.shared);
                return Poll::Ready(Err(error));
            }
        };
        // If a timer expires, there might be more to transmit. When we transmit something, we
        // might need to reset a timer. Hence, we must loop until neither happens.
        keep_going |= conn.drive_timer(cx);
        conn.forward_endpoint_events();
        conn.forward_app_events(&self.conn.shared);

        if !conn.inner.is_drained() {
            if keep_going {
                // If the connection hasn't processed all tasks, schedule it again
                cx.waker().wake_by_ref();
            } else {
                match &mut conn.driver {
                    Some(waker) => waker.clone_from(cx.waker()),
                    none @ None => *none = Some(cx.waker().clone()),
                }
            }
            return Poll::Pending;
        }
        if conn.error.is_none() {
            // A drained connection always has an error; if not, nobody must wait forever
            conn.terminate(no_error(), &self.conn.shared);
        }
        Poll::Ready(Ok(()))
    }
}
