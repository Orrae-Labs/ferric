//! Sends HTTP requests to a `FastCGI` application.

use std::{
    io::{Error, ErrorKind},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, ready},
};

pub use cegla::client::{CgiBuilder, read_error_output};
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

use crate::record::{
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
    /// The rest of the current record.
    data: Bytes,
    on_close: OnClose,
    has_ended: bool,
}

impl FcgiOutput {
    fn new(on_close: OnClose) -> (mpsc::Sender<Output>, Self) {
        let (sender, records) = mpsc::channel(WAITING_RECORDS);
        let output = Self {
            records,
            data: Bytes::new(),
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
        while this.data.is_empty() && !this.has_ended {
            match (ready!(this.records.poll_recv(cx)), this.on_close) {
                (Some(Output::Data(data)), _) => this.data = data,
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
        let length = this.data.len().min(buf.remaining());
        buf.put_slice(&this.data.split_to(length));
        Poll::Ready(Ok(()))
    }
}

/// A request on its way to the [`Connection`].
struct SentRequest<B> {
    params: BytesMut,
    body: CgiRequest<B>,
    stdout: mpsc::Sender<Output>,
    stderr: mpsc::Sender<Output>,
    finished: oneshot::Receiver<()>,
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
    is_idle: Arc<AtomicBool>,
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
        &self,
        request: http::Request<B>,
        builder: CgiBuilder,
        read_stderr: impl FnOnce(FcgiOutput),
    ) -> Result<FcgiResponse, Error> {
        let (environment, body) = builder.build(request);
        let (stdout, output) = FcgiOutput::new(OnClose::Fail);
        let (stderr, errors) = FcgiOutput::new(OnClose::End);
        let (sender, finished) = oneshot::channel();
        let guard = ResponseGuard {
            finished: Some(sender),
        };
        let request = SentRequest {
            params: encode_params(&environment)?,
            body,
            stdout,
            stderr,
            finished,
        };
        self.is_idle.store(false, Ordering::Release);
        if self.requests.send(request).await.is_err() {
            return Err(Error::new(
                ErrorKind::NotConnected,
                "the connection to the application is closed",
            ));
        }
        read_stderr(errors);
        Ok(FcgiResponse {
            response: convert_to_http_response(output).await?,
            guard,
        })
    }

    /// Whether the connection is open and the application is done with the last request.
    #[must_use]
    pub fn is_idle(&self) -> bool {
        self.is_idle.load(Ordering::Acquire) && !self.requests.is_closed()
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
    is_idle: Arc<AtomicBool>,
}

/// Prepares a connection to an application.
pub fn handshake<Io, B>(
    io: Io,
    after_request: AfterRequest,
) -> (SendRequest<B>, Connection<Io, B>) {
    let (sender, requests) = mpsc::channel(1);
    let is_idle = Arc::new(AtomicBool::new(true));
    (
        SendRequest {
            requests: sender,
            is_idle: Arc::clone(&is_idle),
        },
        Connection {
            io,
            after_request,
            requests,
            is_idle,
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
    pub async fn run(mut self) {
        let (reader, mut writer) = tokio::io::split(self.io);
        let first = RequestId::Odd;
        let mut records = FramedRead::new(reader, RecordDecoder { request_id: first });
        // Without a request, output belongs to nobody and must not become the response to the
        // next one. This includes a part of a record.
        while records.read_buffer().is_empty() {
            let mut unexpected = [0];
            let request = tokio::select! {
                biased;
                _end_or_output = records.get_mut().read(&mut unexpected) => return,
                request = self.requests.recv() => request,
            };
            let Some(request) = request else { return };
            let failure = request.stdout.clone();
            if let Err(error) =
                exchange(&mut records, &mut writer, self.after_request, request).await
            {
                // Without space for it, the reader gets an error for the missing end.
                failure.try_send(Output::Failed(error)).ok();
                return;
            }
            if self.after_request == AfterRequest::Close {
                return;
            }
            let decoder = records.decoder_mut();
            decoder.request_id = decoder.request_id.next();
            self.is_idle.store(true, Ordering::Release);
        }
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
    request: SentRequest<B>,
) -> Result<(), Error>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    B: Body,
    B::Data: AsRef<[u8]> + Send + 'static,
    B::Error: Into<Error>,
{
    // Both run at the same time, because an application can answer while it reads.
    let request_id = records.decoder().request_id;
    let mut sending = std::pin::pin!(upload(
        writer,
        request_id,
        after_request,
        request.params,
        request.body
    ));
    let mut receiving = std::pin::pin!(download(records, request.stdout, request.stderr));
    let mut finished = request.finished;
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
                    )),
                };
            }
            result = &mut finished, if !is_response_complete => {
                if result.is_err() {
                    return Err(Error::other("the client is gone"));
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
                    )),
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
    params: BytesMut,
    mut body: CgiRequest<B>,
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
    append_records(&mut buffer, request_id, Sent::Params, &params);
    append_empty_record(&mut buffer, request_id, Sent::Params);
    drop(params);
    send(writer, &mut buffer).await?;

    while let Some(data) = body.next().await {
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
    stdout: mpsc::Sender<Output>,
    stderr: mpsc::Sender<Output>,
) -> Result<(), Error>
where
    R: AsyncRead + Unpin,
{
    // `None` after the end, or when nobody reads the output any more.
    let mut stdout = Some(stdout);
    let mut stderr = Some(stderr);
    while let Some(record) = records.next().await {
        match record? {
            Received::Stdout(data) => pass_on(&mut stdout, data).await,
            Received::Stderr(data) => pass_on(&mut stderr, data).await,
            Received::EndRequest(ProtocolStatus::Complete) => {
                pass_on(&mut stdout, Bytes::new()).await;
                return Ok(());
            }
            Received::EndRequest(ProtocolStatus::Refused(reason)) => {
                return Err(Error::other(format!(
                    "the application refused the request: {reason}"
                )));
            }
            Received::Other => {}
        }
    }
    Err(Error::new(
        ErrorKind::UnexpectedEof,
        "the application closed the connection before the end of the request",
    ))
}

/// Passes a part of a stream on. An empty part ends the stream.
async fn pass_on(stream: &mut Option<mpsc::Sender<Output>>, data: Bytes) {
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
