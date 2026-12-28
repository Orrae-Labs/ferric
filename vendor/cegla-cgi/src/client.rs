//! CGI implementation for web servers.

use std::{ffi::OsStr, path::PathBuf};

pub use cegla::client::{CgiBuilder, read_error_output};

use cegla::{
    CgiEnvironment, CgiIncoming,
    client::{CgiRequest, CgiResponseInner, convert_to_http_response},
};
use futures_util::StreamExt;
use http_body::Body;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

/// Runtime trait for CGI "client".
pub trait Runtime {
    type Child: Child;

    /// Spawns a new task to execute the given future.
    fn spawn(&self, future: impl Future + 'static);

    /// Starts a child process with the given command and arguments.
    ///
    /// # Errors
    ///
    /// Returns an error when the program cannot be started.
    fn start_child(
        &self,
        cmd: &OsStr,
        args: &[&OsStr],
        env: CgiEnvironment,
        cwd: Option<PathBuf>,
    ) -> Result<Self::Child, std::io::Error>;
}

/// Runtime trait for CGI child process.
pub trait Child {
    type Stdin: Stdin;
    type Stdout: AsyncRead + Unpin + 'static;
    type Stderr: AsyncRead + Unpin + 'static;

    /// Obtains the standard input stream.
    fn stdin(&mut self) -> Option<Self::Stdin>;

    /// Obtains the standard output stream.
    fn stdout(&mut self) -> Option<Self::Stdout>;

    /// Obtains the standard error stream.
    fn stderr(&mut self) -> Option<Self::Stderr>;

    /// Returns the exit status if the process has exited.
    ///
    /// # Errors
    ///
    /// Returns an error when the status is not available.
    fn try_status(&mut self) -> std::io::Result<Option<std::process::ExitStatus>>;
}

/// The standard input of a CGI program.
pub trait Stdin: AsyncWrite + Unpin + 'static {
    /// Stops the program, and closes the standard input only after that, because the program
    /// would take the end of the input for the end of the upload.
    fn stop_program(self) -> impl Future<Output = ()>;
}

/// What a CGI program sent.
pub struct CgiOutput<C: Child> {
    /// The response, or why the output is not a valid one.
    pub response: Result<http::Response<CgiIncoming<CgiResponseInner<C::Stdout>>>, std::io::Error>,
    /// The exit status, if the program exited by the end of the response head.
    pub status: Option<std::process::ExitStatus>,
}

/// Executes a CGI program until the end of its response head.
///
/// `read_stderr` gets the error output before the wait. It has to be read all the time, because
/// a program waits when the pipe is full.
///
/// # Errors
///
/// Returns an error when the program cannot be started.
pub async fn execute_cgi<B, R>(
    request: http::Request<B>,
    runtime: R,
    cmd: &OsStr,
    args: &[&OsStr],
    env: CgiBuilder,
    cwd: Option<PathBuf>,
    read_stderr: impl FnOnce(<R::Child as Child>::Stderr),
) -> Result<CgiOutput<R::Child>, std::io::Error>
where
    B: Body + 'static,
    B::Data: AsRef<[u8]> + Send + 'static,
    B::Error: Into<std::io::Error>,
    R: Runtime,
{
    let (cgi_environment, cgi_data) = env.build(request);
    let mut child = runtime.start_child(cmd, args, cgi_environment, cwd)?;

    let stdin = child
        .stdin()
        .ok_or_else(|| std::io::Error::other("Failed to take stdin"))?;
    let stdout = child
        .stdout()
        .ok_or_else(|| std::io::Error::other("Failed to take stdout"))?;
    if let Some(stderr) = child.stderr() {
        read_stderr(stderr);
    }

    runtime.spawn(upload(cgi_data, stdin));

    let response = convert_to_http_response(stdout).await;
    Ok(CgiOutput {
        response,
        status: child.try_status()?,
    })
}

/// Passes the request body to the program, which is stopped if the body breaks off.
async fn upload<B, I>(mut body: CgiRequest<B>, mut stdin: I)
where
    B: Body,
    B::Data: AsRef<[u8]> + Send + 'static,
    B::Error: Into<std::io::Error>,
    I: Stdin,
{
    while let Some(data) = body.next().await {
        let Ok(data) = data else {
            stdin.stop_program().await;
            return;
        };
        if stdin.write_all(&data).await.is_err() {
            // The program takes no more, but it can still answer.
            return;
        }
    }
    // A failure means the same here.
    stdin.flush().await.ok();
}
