//! Client-side SCGI implementation.

pub use cegla::client::CgiBuilder;

use cegla::{
    CgiEnvironment, CgiIncoming,
    client::{CgiResponseInner, convert_to_http_response},
};
use http_body::Body;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadHalf};
use tokio_util::io::StreamReader;

/// Runtime trait for SCGI client.
pub trait Runtime {
    /// Spawns a new task to execute the given future.
    fn spawn(&self, future: impl Future + 'static);
}

/// Handles SCGI client-side, returning the response
///
/// # Errors
///
/// Returns an error when the connection fails and when the application sends no valid response.
pub async fn client_handle_scgi<B, R, Io>(
    request: http::Request<B>,
    runtime: R,
    io: Io,
    env: CgiBuilder,
) -> Result<http::Response<CgiIncoming<CgiResponseInner<ReadHalf<Io>>>>, std::io::Error>
where
    B: Body + 'static,
    B::Data: AsRef<[u8]> + Send + 'static,
    B::Error: Into<std::io::Error>,
    R: Runtime,
    Io: AsyncRead + AsyncWrite + Unpin + 'static,
{
    let (cgi_environment, cgi_data) = env
        .var("SCGI", "1".to_string())
        // CONTENT_LENGTH must be always present, according to SCGI specification
        .var_noreplace("CONTENT_LENGTH", "0".to_string())
        .build(request);
    let (read_half, mut write_half) = tokio::io::split(io);

    // Write environment variables netstring before the request body
    write_half
        .write_all(&construct_environment_netstring(&cgi_environment))
        .await?;

    let mut stdin = write_half;
    let stdout = read_half;

    let mut cgi_data_reader = StreamReader::new(cgi_data);
    runtime.spawn(async move {
        // The response shows what the application makes of an incomplete upload.
        tokio::io::copy(&mut cgi_data_reader, &mut stdin).await.ok();
    });

    convert_to_http_response(stdout).await
}

/// The variables as one netstring, which starts with `CONTENT_LENGTH` as the specification of
/// SCGI requires.
fn construct_environment_netstring(environment: &CgiEnvironment) -> Vec<u8> {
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
    netstring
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
        let netstring = construct_environment_netstring(&environment);
        let (length, rest) = netstring
            .split_at_checked(netstring.iter().position(|&byte| byte == b':').unwrap())
            .unwrap();
        let length: usize = std::str::from_utf8(length).unwrap().parse().unwrap();
        assert_eq!(rest.len(), length + 2);
        assert!(rest.starts_with(b":CONTENT_LENGTH\x004\x00SCGI\x001\x00"));
        assert!(rest.ends_with(b"\0,"));
    }
}
