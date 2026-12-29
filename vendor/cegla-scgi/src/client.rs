//! Client-side SCGI implementation.

use std::{
    io::{Error, ErrorKind},
    pin::Pin,
    task::{Context, Poll, ready},
};

pub use cegla::client::{CgiBuilder, InvalidResponse};

use bytes::{Buf, Bytes};
use cegla::{
    CgiEnvironment, CgiIncoming,
    client::{CgiRequest, CgiResponseInner, convert_to_http_response},
};
use futures_util::Stream;
use http_body::Body;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// What the application sees when its connection is closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OnClose {
    /// An error, if the transport has one.
    Reset,
    /// The normal end.
    End,
}

/// A connection to an SCGI application.
pub trait Connection: AsyncRead + AsyncWrite + Unpin + 'static {
    /// Decides how the connection ends from now on. This has to hold as well when the process
    /// ends without closing the connection itself.
    fn set_on_close(&self, on_close: OnClose);
}

/// Handles SCGI client-side, returning the response
///
/// # Errors
///
/// Returns an error when the connection or the upload fails, and when the application sends no
/// valid response.
pub async fn client_handle_scgi<B, Io>(
    request: http::Request<B>,
    io: Io,
    env: CgiBuilder,
) -> Result<http::Response<CgiIncoming<CgiResponseInner<ScgiExchange<Io, B>>>>, Error>
where
    B: Body + 'static,
    B::Data: AsRef<[u8]> + Send + 'static,
    B::Error: Into<Error>,
    Io: Connection,
{
    // An upload can end at any point, even with this process. The application has to see each of
    // these ends as an error, so the normal end is only allowed after the whole upload.
    if !request.body().is_end_stream() {
        io.set_on_close(OnClose::Reset);
    }
    let (environment, body) = env
        .var("SCGI", "1".to_string())
        // CONTENT_LENGTH must be always present, according to SCGI specification
        .var_noreplace("CONTENT_LENGTH", "0".to_string())
        .build(request);
    convert_to_http_response(ScgiExchange {
        phase: Phase::Sending {
            io,
            unsent: construct_environment_netstring(&environment)?.into(),
            body,
        },
    })
    .await
}

/// The output of an application. Reading it sends the request as well, because an application
/// can answer while it reads.
pub struct ScgiExchange<Io, B> {
    phase: Phase<Io, B>,
}

enum Phase<Io, B> {
    Sending {
        io: Io,
        /// Bytes of the request to send before more of the body is read, so that a slow
        /// application slows the client down.
        unsent: Bytes,
        body: CgiRequest<B>,
    },
    /// The request is sent, or the application takes no more of it.
    Receiving { io: Io },
    /// The body of the request failed, and the connection is closed.
    BrokenOff,
}

/// Why nothing more of a request is sent.
#[derive(Clone, Copy)]
enum EndOfSending {
    Complete,
    /// The application takes no more, but it can have sent a response.
    Refused,
    /// The body of the request failed.
    BodyFailed,
}

impl<Io, B> Phase<Io, B> {
    /// Drops what is left of the request, and the connection as well if the body failed. The
    /// sending ends only once, so the other phases stay.
    fn end_sending(&mut self, end: EndOfSending) {
        *self = match (std::mem::replace(self, Self::BrokenOff), end) {
            (Self::Sending { io, .. }, EndOfSending::Complete | EndOfSending::Refused) => {
                Self::Receiving { io }
            }
            (Self::Sending { .. }, EndOfSending::BodyFailed) => Self::BrokenOff,
            (phase @ (Self::Receiving { .. } | Self::BrokenOff), _) => phase,
        };
    }
}

impl<Io, B> ScgiExchange<Io, B>
where
    B: Body,
    B::Data: AsRef<[u8]> + Send + 'static,
    B::Error: Into<Error>,
    Io: Connection,
{
    /// Sends as much of the request as possible. It is ready when there is nothing more to send.
    ///
    /// # Errors
    ///
    /// Returns an error when the body breaks off. The connection is closed then.
    fn poll_send(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        loop {
            let (io, unsent, body) = match &mut self.phase {
                Phase::Sending { io, unsent, body } => (io, unsent, body),
                Phase::Receiving { .. } | Phase::BrokenOff => return Poll::Ready(Ok(())),
            };
            if unsent.is_empty() {
                match ready!(Pin::new(body).poll_next(cx)) {
                    Some(Ok(data)) => *unsent = data,
                    Some(Err(error)) => {
                        self.phase.end_sending(EndOfSending::BodyFailed);
                        return Poll::Ready(Err(Error::new(
                            error.kind(),
                            format!("the upload broke off: {error}"),
                        )));
                    }
                    None => {
                        // The response shows whether the application got everything.
                        ready!(Pin::new(&mut *io).poll_flush(cx)).ok();
                        io.set_on_close(OnClose::End);
                        self.phase.end_sending(EndOfSending::Complete);
                    }
                }
                continue;
            }
            match ready!(Pin::new(io).poll_write(cx, unsent)) {
                Ok(length) if length > 0 => unsent.advance(length),
                Ok(_) | Err(_) => self.phase.end_sending(EndOfSending::Refused),
            }
        }
    }
}

impl<Io, B> AsyncRead for ScgiExchange<Io, B>
where
    B: Body,
    B::Data: AsRef<[u8]> + Send + 'static,
    B::Error: Into<Error>,
    Io: Connection,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if let Poll::Ready(result) = self.poll_send(cx) {
            result?;
        }
        match &mut self.phase {
            Phase::Sending { io, .. } | Phase::Receiving { io } => Pin::new(io).poll_read(cx, buf),
            Phase::BrokenOff => Poll::Ready(Err(Error::from(ErrorKind::NotConnected))),
        }
    }
}

/// The variables as one netstring, which starts with `CONTENT_LENGTH` as the specification of
/// SCGI requires.
///
/// # Errors
///
/// Returns an error for a variable with a NUL, which would end it early and shift the others.
fn construct_environment_netstring(environment: &CgiEnvironment) -> Result<Vec<u8>, Error> {
    if environment
        .iter()
        .any(|(name, value)| name.contains('\0') || value.contains('\0'))
    {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "a variable contains a NUL character",
        ));
    }
    let (first, others): (Vec<_>, Vec<_>) = environment
        .iter()
        .partition(|(name, _)| *name == "CONTENT_LENGTH");
    let variables: Vec<u8> = first
        .into_iter()
        .chain(others)
        .flat_map(<[&String; 2]>::from)
        .flat_map(|text| text.bytes().chain([0]))
        .collect();

    let mut netstring = format!("{}:", variables.len()).into_bytes();
    netstring.extend_from_slice(&variables);
    netstring.push(b',');
    Ok(netstring)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_netstring_starts_with_the_content_length() {
        let request = http::Request::builder()
            .uri("/")
            .header("content-length", "4")
            .body(http_body_util::Empty::<bytes::Bytes>::new())
            .unwrap()
            .map(|body| http_body_util::BodyExt::map_err(body, std::io::Error::other));
        let (environment, _) = CgiBuilder::new()
            .var("SCGI", "1".to_string())
            .build(request);
        let netstring = construct_environment_netstring(&environment).unwrap();
        let (length, rest) = netstring
            .split_at_checked(netstring.iter().position(|&byte| byte == b':').unwrap())
            .unwrap();
        let length: usize = std::str::from_utf8(length).unwrap().parse().unwrap();
        assert_eq!(rest.len(), length + 2);
        assert!(rest.starts_with(b":CONTENT_LENGTH\x004\x00SCGI\x001\x00"));
        assert!(rest.ends_with(b"\0,"));
    }

    // Requirement: a value cannot add or change other variables.
    #[test]
    fn a_variable_with_a_nul_is_refused() {
        let netstring = |name: &str, value: &str| {
            let request = http::Request::new(http_body_util::Empty::<bytes::Bytes>::new())
                .map(|body| http_body_util::BodyExt::map_err(body, std::io::Error::other));
            let (environment, _) = CgiBuilder::new()
                .var(name, value.to_string())
                .build(request);
            construct_environment_netstring(&environment)
        };
        for (name, value) in [("A\0B", "c"), ("A", "b\0REMOTE_USER\0admin")] {
            let error = netstring(name, value).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidInput);
            assert_eq!(error.to_string(), "a variable contains a NUL character");
        }
        for (name, value, variable) in [
            ("AB", "c", &b"AB\0c\0"[..]),
            ("A", "bREMOTE_USERadmin", b"A\0bREMOTE_USERadmin\0"),
        ] {
            let netstring = netstring(name, value).unwrap();
            assert!(
                netstring
                    .windows(variable.len())
                    .any(|part| part == variable)
            );
        }
    }
}
