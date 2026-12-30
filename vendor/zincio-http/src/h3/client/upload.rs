//! Sending the body of a request.

use std::error::Error;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use bytes::Bytes;
use http::HeaderMap;
use http_body::Body;

use super::UploadError;
use crate::h3::error::{H3Error, TransportError};
use crate::h3::stream::StreamError;
use crate::h3::{SharedRequest, remove_invalid_http3_headers};

/// What an upload does next.
enum UploadStep {
    Read,
    SendData(Bytes),
    SendTrailers(HeaderMap),
    Finish,
}

/// Sends the body of a request. The driver polls it.
pub(super) struct Upload<B> {
    stream: SharedRequest,
    body: B,
    step: UploadStep,
    /// The server can still ask to stop.
    is_stoppable: bool,
    /// `None` once the response is complete, as the upload then goes on by itself.
    released: Option<oneshot::AsyncReceiver<()>>,
    failed: Option<oneshot::Sender<UploadError>>,
}

impl<B> Upload<B> {
    /// `released` gets a message once the response is complete, and is dropped
    /// without one if the request is cancelled. `failed` gets the error of the body.
    pub(super) const fn new(
        stream: SharedRequest,
        body: B,
        released: oneshot::AsyncReceiver<()>,
        failed: oneshot::Sender<UploadError>,
    ) -> Self {
        Self {
            stream,
            body,
            step: UploadStep::Read,
            is_stoppable: true,
            released: Some(released),
            failed: Some(failed),
        }
    }
}

impl<B> Upload<B>
where
    B: Body<Data = Bytes, Error: Into<Box<dyn Error + Send + Sync>>> + Unpin,
{
    /// Whether the client gave the request up. An upload that goes on after the end
    /// of the response is not cancelled.
    fn is_cancelled(&mut self, cx: &mut Context<'_>) -> bool {
        let Some(released) = &mut self.released else {
            return false;
        };
        match Pin::new(released).poll(cx) {
            Poll::Ready(Ok(())) => {
                self.released = None;
                false
            }
            Poll::Ready(Err(_)) => true,
            Poll::Pending => false,
        }
    }

    fn poll_step(&mut self, cx: &mut Context<'_>) -> Poll<Result<bool, StreamError>> {
        match &self.step {
            UploadStep::Read => {
                self.step = match ready!(Pin::new(&mut self.body).poll_frame(cx)) {
                    None => UploadStep::Finish,
                    Some(Ok(frame)) => match frame.into_data() {
                        Ok(data) if data.is_empty() => UploadStep::Read,
                        Ok(data) => UploadStep::SendData(data),
                        Err(frame) => {
                            frame
                                .into_trailers()
                                .map_or(UploadStep::Read, |mut trailers| {
                                    remove_invalid_http3_headers(&mut trailers);
                                    UploadStep::SendTrailers(trailers)
                                })
                        }
                    },
                    Some(Err(error)) => {
                        // The server must not take it for a whole request.
                        let _already_ended = self
                            .stream
                            .lock()
                            .poll_reset(cx, H3Error::RequestCancelled.code());
                        if let Some(failed) = self.failed.take() {
                            let _request_gone = failed.send(Arc::from(error.into()));
                        }
                        return Poll::Ready(Ok(true));
                    }
                };
            }
            UploadStep::SendData(data) => {
                ready!(self.stream.lock().poll_send_data(cx, data.clone()))?;
                self.step = UploadStep::Read;
            }
            UploadStep::SendTrailers(trailers) => {
                ready!(self.stream.lock().poll_send_trailers(cx, trailers))?;
                self.step = UploadStep::Finish;
            }
            UploadStep::Finish => {
                ready!(self.stream.lock().poll_finish(cx))?;
                return Poll::Ready(Ok(true));
            }
        }
        Poll::Ready(Ok(false))
    }
}

/// An [`Upload`] with a limit for what is left of it after the end of the response.
pub(super) struct LimitedUpload<B, S> {
    upload: Upload<B>,
    begin_limit: fn() -> S,
    limit: Option<Pin<Box<S>>>,
}

impl<B, S> LimitedUpload<B, S> {
    pub(super) const fn new(upload: Upload<B>, begin_limit: fn() -> S) -> Self {
        Self {
            upload,
            begin_limit,
            limit: None,
        }
    }
}

impl<B, S> Future for LimitedUpload<B, S>
where
    B: Body<Data = Bytes, Error: Into<Box<dyn Error + Send + Sync>>> + Unpin,
    S: Future<Output = ()>,
{
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = self.get_mut();
        if Pin::new(&mut this.upload).poll(cx).is_ready() {
            return Poll::Ready(());
        }
        if this.upload.released.is_some() {
            return Poll::Pending;
        }
        let begin_limit = this.begin_limit;
        let limit = this.limit.get_or_insert_with(|| Box::pin(begin_limit()));
        ready!(limit.as_mut().poll(cx));
        // RFC 9114 Section 4.1.1: a client can cancel what the server does not take.
        let code = H3Error::RequestCancelled.code();
        let _already_ended = this.upload.stream.lock().poll_reset(cx, code);
        Poll::Ready(())
    }
}

impl<B> Future for Upload<B>
where
    B: Body<Data = Bytes, Error: Into<Box<dyn Error + Send + Sync>>> + Unpin,
{
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = self.get_mut();
        if this.is_cancelled(cx) {
            return Poll::Ready(());
        }
        // The client can be silent for long, so not only a write has to notice this.
        let stopped = if this.is_stoppable {
            this.stream.lock().poll_stopped(cx)
        } else {
            Poll::Pending
        };
        let mut result = match stopped {
            Poll::Ready(Ok(())) => {
                this.is_stoppable = false;
                Ok(false)
            }
            Poll::Ready(Err(error)) => Err(error),
            Poll::Pending => Ok(false),
        };
        while matches!(result, Ok(false)) {
            result = ready!(this.poll_step(cx));
        }
        if let Err(error) = result {
            // The server can stop the upload and still answer (RFC 9114 Section
            // 4.1), so the response tells what became of the request.
            let code = match error {
                StreamError::Transport(TransportError::Stopped { code }) => code,
                StreamError::Transport(_)
                | StreamError::Frame
                | StreamError::ExcessiveLoad
                | StreamError::FieldsTooLarge
                | StreamError::Message
                | StreamError::FrameUnexpected
                | StreamError::Push
                | StreamError::Qpack(_)
                | StreamError::HeadersTooBig { .. } => H3Error::RequestCancelled.code(),
            };
            let _already_ended = this.stream.lock().poll_reset(cx, code);
        }
        Poll::Ready(())
    }
}
