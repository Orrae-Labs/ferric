//! What the tests with the `h3` client share.

use bytes::Bytes;

/// Ends a request. The server may already have answered it, and then asks the
/// client with `H3_NO_ERROR` to stop sending, which is not a failure (RFC 9114
/// Section 4.1).
pub(super) async fn finish_request(
    stream: &mut h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
) -> Result<(), String> {
    match stream.finish().await {
        Ok(())
        | Err(h3::error::StreamError::RemoteTerminate {
            code: h3::error::Code::H3_NO_ERROR,
            ..
        }) => Ok(()),
        Err(error) => Err(format!("{error:?}")),
    }
}
