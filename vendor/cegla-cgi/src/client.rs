//! CGI implementation for web servers.

use std::{
    ffi::OsStr,
    io::Error,
    path::PathBuf,
    pin::Pin,
    task::{Context, Poll},
};

pub use cegla::client::{CgiBuilder, UploadBrokenOff, read_error_output};

use cegla::{
    CgiEnvironment, CgiIncoming,
    client::{CgiRequest, CgiResponseInner, convert_to_http_response},
};
use futures_util::StreamExt;
use http_body::Body;
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf},
    sync::oneshot,
};

pub trait Runtime {
    type Child: Child;

    fn spawn(&self, future: impl Future + 'static);

    /// # Errors
    ///
    /// Returns an error when the program cannot be started with pipes for all three streams.
    fn start_child(
        &self,
        cmd: &OsStr,
        args: &[&OsStr],
        env: CgiEnvironment,
        cwd: Option<PathBuf>,
    ) -> Result<StartedProgram<Self::Child>, Error>;
}

/// A program that runs, and the server's ends of its pipes.
pub struct StartedProgram<C: Child> {
    pub child: C,
    pub stdin: C::Stdin,
    pub stdout: C::Stdout,
    pub stderr: C::Stderr,
}

pub trait Child {
    type Stdin: Stdin;
    type Stdout: AsyncRead + Unpin + 'static;
    type Stderr: AsyncRead + Unpin + 'static;

    /// `None` while the process runs.
    ///
    /// # Errors
    ///
    /// Returns an error when the status is not available.
    fn try_status(&mut self) -> std::io::Result<Option<std::process::ExitStatus>>;
}

pub trait Stdin: AsyncWrite + Unpin + 'static {
    /// Stops the program, and closes the standard input only after that, because the program
    /// would take the end of the input for the end of the upload.
    fn stop_program(self) -> impl Future<Output = ()>;
}

pub type CgiResponse<O> = http::Response<CgiIncoming<CgiResponseInner<ProgramOutput<O>>>>;

/// What a CGI program sent.
pub struct CgiOutput<C: Child> {
    /// The response, or why the output is not a valid one.
    pub response: Result<CgiResponse<C::Stdout>, Error>,
    /// The exit status, if the program exited by the end of the response head.
    pub status: Option<std::process::ExitStatus>,
}

/// The standard output of a program, which fails as soon as the upload breaks off, because the
/// program is stopped then and what it has sent is not its whole answer.
pub struct ProgramOutput<O> {
    stdout: O,
    /// `None` when the upload cannot break off any more.
    broken_off: Option<oneshot::Receiver<Error>>,
}

impl<O: AsyncRead + Unpin> AsyncRead for ProgramOutput<O> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if let Some(broken_off) = &mut self.broken_off
            && let Poll::Ready(end) = Pin::new(broken_off).poll(cx)
        {
            self.broken_off = None;
            if let Ok(error) = end {
                return Poll::Ready(Err(error));
            }
        }
        Pin::new(&mut self.stdout).poll_read(cx, buf)
    }
}

/// Executes a CGI program until the end of its response head.
///
/// `read_stderr` gets the error output before the wait. It has to be read all the time, because
/// a program waits when the pipe is full.
///
/// # Errors
///
/// Returns an error when the program cannot be started, when the request body breaks off before
/// the end of the response head, and when the status is not available after it. An invalid
/// response is not an error here, but part of the output.
pub async fn execute_cgi<B, R>(
    request: http::Request<B>,
    runtime: R,
    cmd: &OsStr,
    args: &[&OsStr],
    env: CgiBuilder,
    cwd: Option<PathBuf>,
    read_stderr: impl FnOnce(<R::Child as Child>::Stderr),
) -> Result<CgiOutput<R::Child>, Error>
where
    B: Body + 'static,
    B::Data: AsRef<[u8]> + Send + 'static,
    B::Error: Into<Error>,
    R: Runtime,
{
    let (cgi_environment, cgi_data) = env.build(request);
    let StartedProgram {
        mut child,
        stdin,
        stdout,
        stderr,
    } = runtime.start_child(cmd, args, cgi_environment, cwd)?;
    read_stderr(stderr);
    let (sender, broken_off) = oneshot::channel();
    runtime.spawn(upload(cgi_data, stdin, sender));

    let response = convert_to_http_response(ProgramOutput {
        stdout,
        broken_off: Some(broken_off),
    })
    .await;
    // The status would only show that the program was stopped for this.
    let response = match response {
        Err(error) if UploadBrokenOff::is_reason_of(&error) => return Err(error),
        response => response,
    };
    Ok(CgiOutput {
        response,
        status: child.try_status()?,
    })
}

/// Passes the request body to the program, which is stopped if the body breaks off.
async fn upload<B, I>(mut body: CgiRequest<B>, mut stdin: I, broken_off: oneshot::Sender<Error>)
where
    B: Body,
    B::Data: AsRef<[u8]> + Send + 'static,
    B::Error: Into<Error>,
    I: Stdin,
{
    while let Some(data) = body.next().await {
        let data = match data {
            Ok(data) => data,
            Err(error) => {
                // Before the program ends, so that its end is not taken for its answer. Fails only
                // when nobody reads the output any more.
                broken_off.send(error).ok();
                stdin.stop_program().await;
                return;
            }
        };
        if stdin.write_all(&data).await.is_err() {
            // The program takes no more, but it can still answer.
            return;
        }
    }
    // A failure means the same here.
    stdin.flush().await.ok();
}
