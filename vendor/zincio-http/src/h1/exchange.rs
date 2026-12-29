//! The futures of one request: they read its body, run its handler and write early hints.
//!
//! They run in one task and share the stream, so each step polls all that must go on meanwhile.

use std::{
    cell::{Cell, RefCell},
    future::{Future, poll_fn},
    io,
    pin::{Pin, pin},
    task::Poll,
    time::Duration,
};

use http::{Response, StatusCode};
use http_body::Body;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::{
    early_hints::InterimReceiver,
    h1::{
        ConnectionEnd, Unanswered,
        body::{BodyError, BodyMessage, BodyReader, ClientEnd, watch_client},
        head::{BodyLength, RequestError},
        io::{SharedIo, within, write_100_continue, write_interim_response},
        write::{ResponseWriter, WrittenResponse},
    },
};

/// How a request handler ended.
pub(super) enum Handled<T> {
    Done(T),
    /// The rest of the request is malformed or did not come.
    Refused,
    Abandoned(ClientEnd),
    /// An interim response broke off.
    Broken(io::Error),
}

/// What is known about the end of a request body.
pub(super) enum BodyState {
    Reading,
    Complete,
    /// The handler does not want the rest, which has not arrived yet.
    Unwanted,
    Failed(RequestError),
}

/// What the futures of a request tell each other.
pub(super) struct Progress {
    pub(super) body_state: RefCell<BodyState>,
    /// Whether the body need not be read to its end if the handler has dropped it.
    pub(super) is_body_optional: Cell<bool>,
    /// Whether the consumer has all of the body that there is.
    is_body_passed_on: Cell<bool>,
    is_handler_waiting: Cell<bool>,
    client_end: Cell<Option<ClientEnd>>,
    pub(super) continue_sent: Cell<bool>,
    /// Interim responses come from two futures and must not mix.
    pub(super) interim: tokio::sync::Mutex<()>,
    interim_error: Cell<Option<io::Error>>,
}

impl Progress {
    #[inline]
    pub(super) fn new() -> Self {
        Self {
            body_state: RefCell::new(BodyState::Reading),
            is_body_optional: Cell::new(false),
            is_body_passed_on: Cell::new(false),
            is_handler_waiting: Cell::new(false),
            client_end: Cell::new(None),
            continue_sent: Cell::new(false),
            interim: tokio::sync::Mutex::new(()),
            interim_error: Cell::new(None),
        }
    }

    /// Whether the client has sent the whole request.
    pub(super) fn is_body_complete(&self) -> bool {
        matches!(*self.body_state.borrow(), BodyState::Complete)
    }
}

impl<B, E: std::error::Error> Handled<Result<Response<B>, E>> {
    /// The response, or why there is none.
    #[inline]
    pub(super) fn into_response(self, progress: &Progress) -> Result<Response<B>, Unanswered> {
        let error = match self {
            Self::Done(Ok(response)) => return Ok(response),
            Self::Done(Err(error)) => match &*progress.body_state.borrow() {
                // This is why the handler failed.
                BodyState::Failed(cause) => cause.to_io_error(),
                BodyState::Reading | BodyState::Complete | BodyState::Unwanted => {
                    io::Error::other(error.to_string())
                }
            },
            Self::Broken(error) | Self::Abandoned(ClientEnd::Reset(error)) => error,
            Self::Abandoned(ClientEnd::StoppedSending) => io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "the client stopped sending and got no response in time",
            ),
            Self::Refused => {
                let body_state = progress.body_state.replace(BodyState::Reading);
                return Err(match body_state {
                    BodyState::Failed(error @ RequestError::Rejected(_)) => {
                        Unanswered::Refused(error)
                    }
                    BodyState::Failed(RequestError::Io(error)) => Unanswered::broken(error),
                    BodyState::Reading | BodyState::Complete | BodyState::Unwanted => {
                        Unanswered::Ended(ConnectionEnd::Orderly)
                    }
                });
            }
        };
        Err(Unanswered::broken(error))
    }
}

/// Reads the request body for the handler, and then watches the client while it waits for a
/// handler that takes its time.
#[expect(
    clippy::future_not_send,
    reason = "a connection stays on the thread that accepted it, so its stream and handler need not be `Send`"
)]
pub(super) async fn receive_body<Io: AsyncRead + AsyncWrite + Unpin>(
    mut reader: BodyReader<'_, Io>,
    length: BodyLength,
    progress: &Progress,
) {
    let state = match reader.read_body(length).await {
        Ok(()) => BodyState::Complete,
        Err(BodyError::Unwanted) => BodyState::Unwanted,
        Err(BodyError::Failed(error)) => BodyState::Failed(error),
    };
    let last_message = match &state {
        BodyState::Complete => Some(BodyMessage::End),
        BodyState::Failed(error) => Some(BodyMessage::Failed(error.to_io_error())),
        BodyState::Reading | BodyState::Unwanted => None,
    };
    let is_watched = matches!(state, BodyState::Complete | BodyState::Failed(_));
    let has_stopped_sending =
        matches!(&state, BodyState::Failed(error) if error.is_end_of_stream());
    progress.body_state.replace(state);
    let BodyReader {
        mut io,
        read_buf,
        options,
        body_tx,
        ..
    } = reader;
    if let Some(message) = last_message {
        // The handler may have dropped the body.
        let _unwanted = body_tx.send(message).await;
    }
    progress.is_body_passed_on.set(true);

    // This costs a read, so not for a handler that answers at once.
    poll_fn(|_cx| {
        if is_watched && progress.is_handler_waiting.get() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
    let end = watch_client(&mut io, read_buf, options, has_stopped_sending).await;
    progress.client_end.set(Some(end));
}

/// Writes the interim responses that others ask for, until this is dropped.
///
/// An HTTP/1.0 client does not know them, so `is_known` tells whether to write any.
#[expect(
    clippy::future_not_send,
    reason = "a connection stays on the thread that accepted it, so its stream and handler need not be `Send`"
)]
pub(super) async fn send_interim_responses<Io: AsyncRead + AsyncWrite + Unpin>(
    mut receiver: InterimReceiver,
    mut io: SharedIo<'_, '_, Io>,
    limit: Option<Duration>,
    is_known: bool,
    progress: &Progress,
) {
    loop {
        let mut next = Some(poll_fn(|cx| receiver.poll_recv(cx)).await);
        // The final response waits for this lock, so it comes after all that are there now.
        let _written_alone = progress.interim.lock().await;
        while let Some(interim) = next {
            let sent = if is_known {
                write_interim_response(&mut io, limit, interim.status, &interim.headers).await
            } else {
                // Nothing depends on them, so the handler need not know.
                Ok(())
            };
            if let Err(error) = &sent {
                let error = io::Error::new(error.kind(), error.to_string());
                progress.interim_error.set(Some(error));
            }
            interim.finish(sent);
            next = receiver.try_recv();
        }
    }
}

/// Runs the handler until it answers, or until there is nobody to answer.
#[expect(
    clippy::future_not_send,
    reason = "a connection stays on the thread that accepted it, so its stream and handler need not be `Send`"
)]
pub(super) async fn run_handler<T>(
    mut handler: Pin<&mut impl Future<Output = T>>,
    mut body: Pin<&mut impl Future<Output = ()>>,
    mut interim_responses: Pin<&mut Option<impl Future<Output = ()>>>,
    progress: &Progress,
) -> Handled<T> {
    poll_fn(|cx| {
        // This ends once the client has left.
        let _watching = body.as_mut().poll(cx);
        if let BodyState::Failed(error) = &*progress.body_state.borrow()
            && !error.is_end_of_stream()
        {
            return Poll::Ready(Handled::Refused);
        }
        if let Some(interim_responses) = interim_responses.as_mut().as_pin_mut() {
            let _sending = interim_responses.poll(cx);
        }
        if let Some(error) = progress.interim_error.take() {
            return Poll::Ready(Handled::Broken(error));
        }
        if let Poll::Ready(result) = handler.as_mut().poll(cx) {
            return Poll::Ready(Handled::Done(result));
        }
        if !progress.is_handler_waiting.replace(true) {
            let _watching = body.as_mut().poll(cx);
        }
        progress
            .client_end
            .take()
            .map_or(Poll::Pending, |end| Poll::Ready(Handled::Abandoned(end)))
    })
    .await
}

/// Drops the part of an unwanted body that has arrived. If the stream is then used for another
/// protocol, that can only start after the whole body.
#[expect(
    clippy::future_not_send,
    reason = "a connection stays on the thread that accepted it, so its stream and handler need not be `Send`"
)]
pub(super) async fn finish_body(
    mut body: Pin<&mut impl Future<Output = ()>>,
    is_upgrade: bool,
    progress: &Progress,
) {
    progress.is_body_optional.set(!is_upgrade);
    poll_fn(|cx| {
        let _reading = body.as_mut().poll(cx);
        if is_upgrade && matches!(*progress.body_state.borrow(), BodyState::Reading) {
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    })
    .await;
}

/// Ends the interim responses, since one after the final response would count as the next.
///
/// So the body gets its `100 Continue` now or never.
#[expect(
    clippy::future_not_send,
    reason = "a connection stays on the thread that accepted it, so its stream and handler need not be `Send`"
)]
pub(super) async fn finish_interim_responses<Io: AsyncRead + AsyncWrite + Unpin>(
    mut body: Pin<&mut impl Future<Output = ()>>,
    mut interim_responses: Pin<&mut Option<impl Future<Output = ()>>>,
    mut io: SharedIo<'_, '_, Io>,
    limit: Option<Duration>,
    is_100_continue: bool,
    status: StatusCode,
    progress: &Progress,
) -> io::Result<()> {
    let mut lock = pin!(progress.interim.lock());
    let _written_alone = poll_fn(|cx| {
        // One of these can be in the middle of an interim response.
        let _reading = body.as_mut().poll(cx);
        if let Some(interim_responses) = interim_responses.as_mut().as_pin_mut() {
            let _sending = interim_responses.poll(cx);
        }
        lock.as_mut().poll(cx)
    })
    .await;
    if let Some(error) = progress.interim_error.take() {
        return Err(error);
    }
    let is_body_wanted = matches!(
        *progress.body_state.borrow(),
        BodyState::Reading | BodyState::Complete
    );
    if is_100_continue
        && !progress.continue_sent.replace(true)
        && is_body_wanted
        && !status.is_client_error()
        && !status.is_server_error()
    {
        write_100_continue(&mut io, limit).await?;
    }
    interim_responses.set(None);
    Ok(())
}

/// Writes the response, and passes the rest of the request on meanwhile.
#[expect(
    clippy::future_not_send,
    reason = "a connection stays on the thread that accepted it, so its stream and handler need not be `Send`"
)]
pub(super) async fn write_response<Io, B>(
    writer: ResponseWriter<'_, SharedIo<'_, '_, Io>>,
    response: Response<B>,
    mut body: Pin<&mut impl Future<Output = ()>>,
    close_timeout: Option<Duration>,
    progress: &Progress,
) -> io::Result<WrittenResponse<B>>
where
    Io: AsyncRead + AsyncWrite + Unpin,
    B: Body<Data = bytes::Bytes, Error: std::error::Error> + Unpin,
{
    let mut write = pin!(writer.write(response));
    let written = poll_fn(|cx| {
        // The response may need the rest of the request.
        let _watching = body.as_mut().poll(cx);
        let written = write.as_mut().poll(cx);
        if written.is_pending()
            && let Some(ClientEnd::Reset(error)) = progress.client_end.take()
        {
            return Poll::Ready(Err(error));
        }
        written
    })
    .await?;
    // Another task may still read the body. A file goes first, since the client may wait for the
    // response.
    if written.zerocopy.is_none() {
        let passed_on = poll_fn(|cx| {
            let _watching = body.as_mut().poll(cx);
            if progress.is_body_passed_on.get() {
                Poll::Ready(Ok(()))
            } else {
                Poll::Pending
            }
        });
        // After that, the body breaks off for the task.
        let _late = within(close_timeout, passed_on).await;
    }
    Ok(written)
}
