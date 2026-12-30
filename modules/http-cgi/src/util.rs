use std::error::Error;
use std::ffi::OsString;
use std::path::PathBuf;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Buf;
use ferric_observability::CompositeEventSink;
use zincio::fs;

use crate::output_timeout::{Activity, emit_timeout};
use crate::process::{ClientCheck, ResponseGuard};

#[cfg(unix)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
#[expect(
    clippy::future_not_send,
    reason = "zincio filesystem calls run on one thread-per-core runtime and never move between threads"
)]
pub(crate) async fn get_executable(
    execute_pathbuf: &PathBuf,
) -> Result<Vec<OsString>, Box<dyn Error + Send + Sync>> {
    use std::os::unix::fs::PermissionsExt;

    let metadata = fs::metadata(&execute_pathbuf).await?;
    let permissions = metadata.permissions();
    let is_executable = permissions.mode() & 0o111 != 0;

    if !is_executable {
        Err(anyhow::anyhow!("The CGI program is not executable"))?;
    }

    let executable_params_vector = vec![execute_pathbuf.clone().into_os_string()];
    Ok(executable_params_vector)
}

#[cfg(not(unix))]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
#[expect(
    clippy::future_not_send,
    reason = "zincio filesystem calls run on one thread-per-core runtime and never move between threads"
)]
pub(crate) async fn get_executable(
    execute_pathbuf: &PathBuf,
) -> Result<Vec<OsString>, Box<dyn Error + Send + Sync>> {
    let magic_signature_buffer = vec![0u8; 2].into_boxed_slice();
    let open_file = fs::File::open(&execute_pathbuf).await?;
    let open_file_result = open_file.read_exact_at(magic_signature_buffer, 0).await;
    if open_file_result.0.is_err() {
        Err(anyhow::anyhow!("Failed to read the CGI program signature"))?;
    }

    match bytes::Bytes::from_owner(open_file_result.1).as_ref() {
        // The `PE` of a Windows program comes only after its DOS header.
        b"MZ" => {
            let executable_params_vector = vec![execute_pathbuf.clone().into_os_string()];
            Ok(executable_params_vector)
        }
        b"#!" => {
            // Scripts with a shebang line
            let mut shebang_line_bytes = Vec::new();
            let mut shebang_bytes_read = 0;
            loop {
                let buf = vec![0u8; 1024].into_boxed_slice();
                let read_result = open_file.read_at(buf, shebang_bytes_read).await;
                let read = read_result.0?;
                let mut buf = bytes::Bytes::from_owner(read_result.1);
                buf.truncate(read);
                if read == 0 {
                    break;
                }

                shebang_bytes_read += read as u64;
                let line_end = memchr::memchr(b'\n', &buf).or_else(|| memchr::memchr(b'\r', &buf));
                if let Some(line) = line_end.and_then(|index| buf.get(..=index)) {
                    shebang_line_bytes.extend_from_slice(line);
                    break;
                }
                shebang_line_bytes.extend_from_slice(&buf);
            }
            let shebang_line = String::from_utf8_lossy(&shebang_line_bytes);

            // The buffer starts with `#!`, so the command follows it.
            let shebang_command = shebang_line
                .strip_prefix("#!")
                .unwrap_or(&shebang_line)
                .trim_end_matches(['\r', '\n']);
            let command_begin = shlex::split(shebang_command)
                .ok_or_else(|| anyhow::anyhow!("The CGI program shebang line is malformed"))?;
            if command_begin.is_empty() {
                Err(anyhow::anyhow!("The CGI program shebang line is empty"))?;
            }
            let mut command: Vec<OsString> = command_begin.into_iter().map(Into::into).collect();
            command.push(execute_pathbuf.clone().into_os_string());
            Ok(command)
        }
        _ => Err(anyhow::anyhow!("The CGI program is not executable"))?,
    }
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct CgiBody<B> {
    inner: send_wrapper::SendWrapper<LocalParts<B>>,
    /// `None` once the program was stopped because of its time limit.
    guard: Option<ResponseGuard>,
    /// Bytes until the announced end, which the server doesn't read past.
    remaining: Option<u64>,
}

/// What can't leave the thread.
struct LocalParts<B> {
    body: Pin<Box<B>>,
    client_check: ClientCheck,
    activity: Activity,
    events: CompositeEventSink,
}

impl<B> CgiBody<B> {
    pub(crate) fn new(
        inner: B,
        mut guard: ResponseGuard,
        content_length: Option<u64>,
        activity: Activity,
        events: CompositeEventSink,
    ) -> Self {
        if content_length == Some(0) {
            guard.finish();
        }
        activity.record();
        Self {
            inner: send_wrapper::SendWrapper::new(LocalParts {
                body: Box::pin(inner),
                client_check: ClientCheck::new(),
                activity,
                events,
            }),
            guard: Some(guard),
            remaining: content_length,
        }
    }
}

impl<B> http_body::Body for CgiBody<B>
where
    B: http_body::Body<Error = std::io::Error> + 'static,
{
    type Data = B::Data;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        let this = &mut *self;
        let Some(guard) = &mut this.guard else {
            return Poll::Ready(None);
        };
        let parts = &mut *this.inner;
        let polled = parts.body.as_mut().poll_frame(cx);
        match &polled {
            Poll::Ready(None) => guard.finish(),
            Poll::Ready(Some(Ok(frame))) => {
                parts.activity.record();
                if let (Some(remaining), Some(data)) = (this.remaining, frame.data_ref()) {
                    let length = u64::try_from(data.remaining()).unwrap_or(u64::MAX);
                    let remaining = remaining.saturating_sub(length);
                    this.remaining = Some(remaining);
                    if remaining == 0 {
                        guard.finish();
                    }
                }
            }
            Poll::Ready(Some(Err(_))) => {}
            Poll::Pending if parts.activity.has_timed_out() => {
                emit_timeout(&parts.events, None);
                // Stops the program.
                this.guard = None;
                return Poll::Ready(Some(Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "the CGI program sent no output for too long",
                ))));
            }
            Poll::Pending => parts.client_check.schedule(cx),
        }
        polled
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    // Requirement: a program of Windows runs without an interpreter, whatever its name is.
    #[test]
    fn a_windows_program_is_executable() {
        let program = std::env::current_exe().unwrap();
        let command = zincio::RuntimeBuilder::new().build().unwrap().block_on({
            let program = program.clone();
            async move { get_executable(&program).await.unwrap() }
        });
        assert_eq!(command, [program.into_os_string()]);
    }
}
