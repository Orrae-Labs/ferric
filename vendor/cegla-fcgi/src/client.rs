//! Sends HTTP requests to a `FastCGI` application.

mod record;

use std::{
    io::{Error, ErrorKind},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, ready},
};

pub use cegla::client::{CgiBuilder, InvalidResponse, read_error_output};
use cegla::{
    CgiEnvironment, CgiIncoming,
    client::{CgiRequest, CgiResponseInner, convert_to_http_response},
};
use futures_util::{FutureExt, StreamExt};
use http_body::Body;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, oneshot};
use tokio_util::{
    bytes::{Buf, Bytes, BytesMut},
    codec::FramedRead,
};

use record::{
    ProtocolStatus, Received, RecordDecoder, RequestId, Sent, append_empty_record, append_records,
    append_variable,
};

/// How many records of an application wait for their reader. The application is not read any
/// further then, so a slow client slows it down instead of filling the memory.
const WAITING_RECORDS: usize = 8;

/// What a [`Connection`] does after a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AfterRequest {
    Close,
    KeepOpen,
}

impl AfterRequest {
    /// The flags of a begin record, which only have `FCGI_KEEP_CONN`.
    const fn flags(self) -> u8 {
        match self {
            Self::Close => 0,
            Self::KeepOpen => 1,
        }
    }
}

/// A part of the output of an application.
enum Output {
    Data(Bytes),
    End,
    Failed(Error),
}

/// What a missing [`Output::End`] means.
#[derive(Clone, Copy)]
enum OnClose {
    Fail,
    End,
}

/// The output of an application as a stream of bytes.
pub struct FcgiOutput {
    records: mpsc::Receiver<Output>,
    rest_of_record: Bytes,
    on_close: OnClose,
    has_ended: bool,
}

impl FcgiOutput {
    fn new(on_close: OnClose) -> (mpsc::Sender<Output>, Self) {
        let (sender, records) = mpsc::channel(WAITING_RECORDS);
        let output = Self {
            records,
            rest_of_record: Bytes::new(),
            on_close,
            has_ended: false,
        };
        (sender, output)
    }
}

impl AsyncRead for FcgiOutput {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = &mut *self;
        while this.rest_of_record.is_empty() && !this.has_ended {
            match (ready!(this.records.poll_recv(cx)), this.on_close) {
                (Some(Output::Data(data)), _) => this.rest_of_record = data,
                (Some(Output::End), _) | (None, OnClose::End) => this.has_ended = true,
                (Some(Output::Failed(error)), _) => return Poll::Ready(Err(error)),
                (None, OnClose::Fail) => {
                    return Poll::Ready(Err(Error::new(
                        ErrorKind::UnexpectedEof,
                        "the application closed the connection before the end of its response",
                    )));
                }
            }
        }
        let length = this.rest_of_record.len().min(buf.remaining());
        buf.put_slice(&this.rest_of_record.split_to(length));
        Poll::Ready(Ok(()))
    }
}

/// How much of the body of a request is gone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BodyState {
    Untouched,
    /// The body has ended without any data.
    Empty,
    /// Some data is sent, or reading it failed.
    Consumed,
}

/// Whether a request can be sent again after the application may have started to work on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Repeat {
    /// The method is idempotent (RFC 9110 section 9.2.2).
    Allowed,
    /// The application could do something twice.
    Forbidden,
}

/// A request in the form that an application gets.
pub struct PreparedRequest<B> {
    params: Bytes,
    body: CgiRequest<B>,
    body_state: BodyState,
    repeat: Repeat,
}

impl<B> PreparedRequest<B>
where
    B: Body,
    B::Data: AsRef<[u8]> + Send + 'static,
    B::Error: Into<Error>,
{
    /// Turns the request into variables and a body.
    ///
    /// # Errors
    ///
    /// Returns an error when a variable is too long for `FastCGI`.
    pub fn new(request: http::Request<B>, builder: CgiBuilder) -> Result<Self, Error> {
        let repeat = if request.method().is_idempotent() {
            Repeat::Allowed
        } else {
            Repeat::Forbidden
        };
        let (environment, body) = builder.build(request);
        Ok(Self {
            params: encode_params(&environment)?.freeze(),
            body,
            body_state: BodyState::Untouched,
            repeat,
        })
    }
}

/// Why a request got no response.
pub enum SendError<B> {
    /// The connection was closed before any output, and the request can be sent again on another
    /// connection. Either nothing of it was sent, or its method is idempotent and its body is
    /// still complete.
    Unanswered(PreparedRequest<B>),
    Failed(Error),
}

/// A request on its way to the [`Connection`].
struct SentRequest<B> {
    request: PreparedRequest<B>,
    /// Takes the request back if it can be sent again.
    unanswered: oneshot::Sender<PreparedRequest<B>>,
    stdout: mpsc::Sender<Output>,
    stderr: mpsc::Sender<Output>,
    finished: oneshot::Receiver<()>,
}

impl<B> SentRequest<B> {
    /// Gives the request back before its reader notices that the output is missing.
    fn give_back(self) {
        // Fails only when nobody waits for the response any more.
        self.unanswered.send(self.request).ok();
    }
}

/// Closes the connection when dropped, unless [`ResponseGuard::finish`] was called, so that
/// the application does not go on for a client that is gone.
pub struct ResponseGuard {
    finished: Option<oneshot::Sender<()>>,
}

impl ResponseGuard {
    /// Leaves the application alone, because its response is complete.
    pub fn finish(&mut self) {
        if let Some(finished) = self.finished.take() {
            // Fails only when the connection is closed already.
            finished.send(()).ok();
        }
    }
}

/// What an application answered.
pub struct FcgiResponse {
    pub response: http::Response<CgiIncoming<CgiResponseInner<FcgiOutput>>>,
    pub guard: ResponseGuard,
}

/// Sends requests to a [`Connection`], one after the other.
pub struct SendRequest<B> {
    requests: mpsc::Sender<SentRequest<B>>,
    open_requests: Arc<AtomicUsize>,
}

impl<B> SendRequest<B>
where
    B: Body,
    B::Data: AsRef<[u8]> + Send + 'static,
    B::Error: Into<Error>,
{
    /// Sends a request and waits for the head of the response. Dropping the future closes the
    /// connection.
    ///
    /// `read_stderr` gets the error output of the application before the wait. It has to be read
    /// all the time, because the application is not read any further while a part of it waits.
    ///
    /// # Errors
    ///
    /// Returns an error when the connection is closed, and when the application sends no valid
    /// response.
    pub async fn send_request(
        &mut self,
        request: PreparedRequest<B>,
        read_stderr: impl FnOnce(FcgiOutput),
    ) -> Result<FcgiResponse, SendError<B>> {
        let (stdout, output) = FcgiOutput::new(OnClose::Fail);
        let (stderr, errors) = FcgiOutput::new(OnClose::End);
        let (sender, finished) = oneshot::channel();
        let guard = ResponseGuard {
            finished: Some(sender),
        };
        let (unanswered, mut given_back) = oneshot::channel();
        let request = SentRequest {
            request,
            unanswered,
            stdout,
            stderr,
            finished,
        };
        let Ok(place) = self.requests.reserve().await else {
            return Err(SendError::Unanswered(request.request));
        };
        self.open_requests.fetch_add(1, Ordering::Release);
        place.send(request);
        read_stderr(errors);
        match convert_to_http_response(output).await {
            Ok(response) => Ok(FcgiResponse { response, guard }),
            Err(error) => Err(given_back
                .try_recv()
                .map_or_else(|_kept| SendError::Failed(error), SendError::Unanswered)),
        }
    }

    /// Whether the connection is open and the application is done with all requests.
    #[must_use]
    pub fn is_idle(&self) -> bool {
        self.open_requests.load(Ordering::Acquire) == 0 && !self.requests.is_closed()
    }
}

/// Encodes the variables as the content of `FCGI_PARAMS` records.
fn encode_params(environment: &CgiEnvironment) -> Result<BytesMut, Error> {
    let mut params = BytesMut::new();
    for (name, value) in environment {
        append_variable(&mut params, name, value)?;
    }
    Ok(params)
}

/// A connection to an application, which a background task has to [`run`](Self::run).
pub struct Connection<Io, B> {
    io: Io,
    after_request: AfterRequest,
    requests: mpsc::Receiver<SentRequest<B>>,
    /// The requests that are sent and not ended. One that fails stays in it, because it closes
    /// the connection.
    open_requests: Arc<AtomicUsize>,
}

/// Prepares a connection to an application.
pub fn handshake<Io, B>(
    io: Io,
    after_request: AfterRequest,
) -> (SendRequest<B>, Connection<Io, B>) {
    let (sender, requests) = mpsc::channel(1);
    let open_requests = Arc::new(AtomicUsize::new(0));
    (
        SendRequest {
            requests: sender,
            open_requests: Arc::clone(&open_requests),
        },
        Connection {
            io,
            after_request,
            requests,
            open_requests,
        },
    )
}

impl<Io, B> Connection<Io, B>
where
    Io: AsyncRead + AsyncWrite,
    B: Body,
    B::Data: AsRef<[u8]> + Send + 'static,
    B::Error: Into<Error>,
{
    /// Serves requests until one fails, the application closes the connection or nobody can
    /// send requests any more. Dropping the future closes the connection.
    pub async fn run(self) {
        let mut requests = self.requests;
        serve(
            self.io,
            self.after_request,
            &mut requests,
            &self.open_requests,
        )
        .await;
        // A request can arrive just when the connection ends.
        requests.close();
        while let Some(request) = requests.recv().await {
            request.give_back();
        }
    }
}

/// Serves requests until the connection cannot take another one.
async fn serve<Io, B>(
    io: Io,
    after_request: AfterRequest,
    requests: &mut mpsc::Receiver<SentRequest<B>>,
    open_requests: &AtomicUsize,
) where
    Io: AsyncRead + AsyncWrite,
    B: Body,
    B::Data: AsRef<[u8]> + Send + 'static,
    B::Error: Into<Error>,
{
    let (reader, mut writer) = tokio::io::split(io);
    let first = RequestId::Odd;
    let mut records = FramedRead::new(reader, RecordDecoder { request_id: first });
    // Without a request, output belongs to nobody and must not become the response to the
    // next one. This includes a part of a record.
    while records.read_buffer().is_empty() {
        let mut unexpected = [0];
        let request = tokio::select! {
            biased;
            _end_or_output = records.get_mut().read(&mut unexpected) => return,
            request = requests.recv() => request,
        };
        let Some(mut request) = request else { return };
        match exchange(&mut records, &mut writer, after_request, &mut request).await {
            Ok(()) => {}
            Err(ExchangeError::Unanswered(error)) => {
                let prepared = &request.request;
                match (prepared.repeat, prepared.body_state) {
                    (Repeat::Allowed, BodyState::Untouched | BodyState::Empty) => {
                        request.give_back();
                    }
                    (Repeat::Forbidden, _) | (_, BodyState::Consumed) => {
                        request.stdout.try_send(Output::Failed(error)).ok();
                    }
                }
                return;
            }
            Err(ExchangeError::Failed(error)) => {
                // Without space for it, the reader gets an error for the missing end.
                request.stdout.try_send(Output::Failed(error)).ok();
                return;
            }
        }
        if after_request == AfterRequest::Close {
            return;
        }
        let decoder = records.decoder_mut();
        decoder.request_id = decoder.request_id.next();
        open_requests.fetch_sub(1, Ordering::Release);
    }
}

/// Why a connection cannot be used after a request.
enum ExchangeError {
    /// The connection was closed before any output.
    Unanswered(Error),
    Failed(Error),
}

impl From<Error> for ExchangeError {
    fn from(error: Error) -> Self {
        Self::Failed(error)
    }
}

/// How far the upload of a request is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Upload {
    Running,
    Complete,
    /// The application does not take the rest. It can still have sent a response.
    Refused,
}

/// Why an upload did not end.
enum UploadError {
    /// The application takes no more.
    Refused,
    /// The rest of the body is missing.
    BrokenOff(Error),
}

/// Sends one request and passes its response on.
///
/// # Errors
///
/// Returns an error when the connection cannot be used for another request, and when the
/// response is dropped before its end.
async fn exchange<R, W, B>(
    records: &mut FramedRead<R, RecordDecoder>,
    writer: &mut W,
    after_request: AfterRequest,
    sent: &mut SentRequest<B>,
) -> Result<(), ExchangeError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    B: Body,
    B::Data: AsRef<[u8]> + Send + 'static,
    B::Error: Into<Error>,
{
    // Both run at the same time, because an application can answer while it reads.
    let request_id = records.decoder().request_id;
    let mut sending = std::pin::pin!(upload(writer, request_id, after_request, &mut sent.request));
    let mut receiving = std::pin::pin!(download(records, &sent.stdout, &sent.stderr));
    let finished = &mut sent.finished;
    let mut upload = Upload::Running;
    let mut is_response_complete = false;
    loop {
        tokio::select! {
            biased;
            result = &mut sending, if upload == Upload::Running => {
                upload = match result {
                    Ok(()) => Upload::Complete,
                    Err(UploadError::Refused) => Upload::Refused,
                    Err(UploadError::BrokenOff(error)) => return Err(Error::new(
                        error.kind(),
                        format!("the upload broke off: {error}"),
                    ).into()),
                };
            }
            result = &mut *finished, if !is_response_complete => {
                if result.is_err() {
                    return Err(Error::other("the client is gone").into());
                }
                is_response_complete = true;
            }
            result = &mut receiving => {
                result?;
                return match upload {
                    Upload::Complete => Ok(()),
                    // The application would take the rest for the next request.
                    Upload::Running | Upload::Refused => Err(Error::other(
                        "the application ended the request before the end of the upload",
                    )
                    .into()),
                };
            }
        }
    }
}

/// Sends the variables and the body. Each part of the body is sent before the next one is
/// read, so a slow application slows the client down.
///
/// # Errors
///
/// Returns an error when the connection fails, and when reading the body does. The application
/// is told about the latter with an abort record, and the caller has to close the connection.
async fn upload<W, B>(
    writer: &mut W,
    request_id: RequestId,
    after_request: AfterRequest,
    request: &mut PreparedRequest<B>,
) -> Result<(), UploadError>
where
    W: AsyncWrite + Unpin,
    B: Body,
    B::Data: AsRef<[u8]> + Send + 'static,
    B::Error: Into<Error>,
{
    const RESPONDER: u8 = 1;
    let mut buffer = BytesMut::new();
    let begin = [0, RESPONDER, after_request.flags(), 0, 0, 0, 0, 0];
    append_records(&mut buffer, request_id, Sent::BeginRequest, &begin);
    append_records(&mut buffer, request_id, Sent::Params, &request.params);
    append_empty_record(&mut buffer, request_id, Sent::Params);
    send(writer, &mut buffer).await?;

    while request.body_state != BodyState::Empty {
        let Some(data) = request.body.next().await else {
            if request.body_state == BodyState::Untouched {
                request.body_state = BodyState::Empty;
            }
            break;
        };
        request.body_state = BodyState::Consumed;
        match data {
            Ok(data) => append_records(&mut buffer, request_id, Sent::Stdin, &data),
            Err(error) => {
                append_empty_record(&mut buffer, request_id, Sent::AbortRequest);
                // An application that does not read must not keep the connection open.
                let _is_sent = send(writer, &mut buffer).now_or_never();
                return Err(UploadError::BrokenOff(error));
            }
        }
        send(writer, &mut buffer).await?;
    }
    append_empty_record(&mut buffer, request_id, Sent::Stdin);
    send(writer, &mut buffer).await
}

/// Sends the records in the buffer and empties it.
///
/// # Errors
///
/// Returns an error when the connection fails.
async fn send<W>(writer: &mut W, buffer: &mut BytesMut) -> Result<(), UploadError>
where
    W: AsyncWrite + Unpin,
{
    let is_sent = writer.write_all_buf(buffer).await.is_ok() && writer.flush().await.is_ok();
    is_sent.then_some(()).ok_or(UploadError::Refused)
}

/// Passes the output of the application on until it ends the request.
///
/// # Errors
///
/// Returns an error when the connection fails or ends, and when the application refuses the
/// request.
async fn download<R>(
    records: &mut FramedRead<R, RecordDecoder>,
    stdout: &mpsc::Sender<Output>,
    stderr: &mpsc::Sender<Output>,
) -> Result<(), ExchangeError>
where
    R: AsyncRead + Unpin,
{
    // `None` after the end, or when nobody reads the output any more.
    let mut stdout = Some(stdout);
    let mut stderr = Some(stderr);
    let mut has_output = false;
    loop {
        let record = match records.next().await {
            Some(Ok(record)) => record,
            end => {
                let error = end.and_then(Result::err).unwrap_or_else(|| {
                    Error::new(
                        ErrorKind::UnexpectedEof,
                        "the application closed the connection before the end of the request",
                    )
                });
                has_output |= !records.read_buffer().is_empty();
                return Err(if has_output {
                    ExchangeError::Failed(error)
                } else {
                    ExchangeError::Unanswered(error)
                });
            }
        };
        has_output = true;
        match record {
            Received::Stdout(data) => pass_on(&mut stdout, data).await,
            Received::Stderr(data) => pass_on(&mut stderr, data).await,
            Received::EndRequest(ProtocolStatus::Complete) => {
                pass_on(&mut stdout, Bytes::new()).await;
                return Ok(());
            }
            Received::EndRequest(ProtocolStatus::Refused(reason)) => {
                return Err(
                    Error::other(format!("the application refused the request: {reason}")).into(),
                );
            }
            // No other request is open, so the application does not look at the IDs. Waiting for
            // the right one would take forever.
            Received::EndOtherRequest => {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "the application answered with the ID of another request",
                )
                .into());
            }
            Received::Other => {}
        }
    }
}

/// Passes a part of a stream on. An empty part ends the stream.
async fn pass_on(stream: &mut Option<&mpsc::Sender<Output>>, data: Bytes) {
    let Some(sender) = stream else { return };
    let is_end = !data.has_remaining();
    let output = if is_end {
        Output::End
    } else {
        Output::Data(data)
    };
    if sender.send(output).await.is_err() || is_end {
        *stream = None;
    }
}

#[cfg(test)]
mod tests {
    use http_body_util::{BodyExt, Empty};

    use super::*;

    fn request() -> PreparedRequest<impl Body<Data = Bytes, Error = Error> + Send + 'static> {
        let request = http::Request::new(Empty::<Bytes>::new().map_err(Error::other));
        PreparedRequest::new(request, CgiBuilder::new()).unwrap()
    }

    /// Reads a request to the end of its upload.
    async fn read_request(application: &mut (impl AsyncRead + Unpin), id: u8) {
        let end = [1, 5, 0, id, 0, 0, 0, 0];
        let mut received = BytesMut::new();
        while !received.ends_with(&end) {
            assert_ne!(application.read_buf(&mut received).await.unwrap(), 0);
        }
    }

    /// The start of a response, which has an empty head.
    const fn start_of_response(id: u8) -> [u8; 16] {
        [1, 6, 0, id, 0, 2, 6, 0, b'\n', b'\n', 0, 0, 0, 0, 0, 0]
    }

    const fn end_of_request(id: u8) -> [u8; 16] {
        [1, 3, 0, id, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    }

    // Requirement: a connection is idle only when the application is done with all requests, so
    // the end of one request does not hide the next one, which is sent already.
    #[tokio::test]
    async fn a_connection_is_idle_after_its_last_request() {
        let (io, mut application) = tokio::io::duplex(4096);
        let (mut sender, connection) = handshake(io, AfterRequest::KeepOpen);
        tokio::spawn(connection.run());
        assert!(sender.is_idle());

        let (first, ()) = tokio::join!(sender.send_request(request(), drop), async {
            read_request(&mut application, 1).await;
            let start = start_of_response(1);
            application.write_all(&start).await.unwrap();
        });
        let _first = first.ok().unwrap();
        assert!(!sender.is_idle());

        // The second request waits until the application ends the first one.
        let (second, ()) = tokio::join!(sender.send_request(request(), drop), async {
            application.write_all(&end_of_request(1)).await.unwrap();
            read_request(&mut application, 2).await;
            let start = start_of_response(2);
            application.write_all(&start).await.unwrap();
        });
        let second = second.ok().unwrap();
        assert!(!sender.is_idle());

        application.write_all(&end_of_request(2)).await.unwrap();
        second.response.into_body().collect().await.unwrap();
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
        assert!(sender.is_idle());
    }
}
