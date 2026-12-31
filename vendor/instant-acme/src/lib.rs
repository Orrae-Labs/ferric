//! ACME (RFC 8555) client, with renewal information (RFC 9773).

#![forbid(unsafe_code)]

use std::future::Future;
use std::pin::Pin;
use std::str::FromStr;
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use http::header::RETRY_AFTER;
use http::{Request, Response};
use http_body_util::{BodyExt, Full, Limited};
use httpdate::HttpDate;
use hyper_util::client::legacy::Client as HyperClient;
use hyper_util::client::legacy::connect::Connect;

mod account;
pub use account::{
    Account, AccountBuilder, AccountCredentials, AuthorizationHandle, Authorizations,
    CertificateFormat, ChallengeHandle, ExternalAccountKey, Identifiers, IssuedCertificate,
    KeyAuthorization, OptionalAlternate, Order, OrderState,
};
mod types;
pub use types::{
    AuthorizationStatus, AuthorizedIdentifier, CertificateIdentifier, ChallengeType, Error,
    Identifier, NewAccount, NewOrder, OrderStatus, Problem, RenewalInfo, ResponseFault, Subproblem,
    SuggestedWindow,
};

fn nonce_from_response(response: &Response<Bytes>) -> Option<String> {
    response
        .headers()
        .get(REPLAY_NONCE)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
}

/// The time in the `Retry-After` header (RFC 9110 section 10.2.3).
fn retry_after(response: &Response<Bytes>) -> Option<SystemTime> {
    let value = response.headers().get(RETRY_AFTER)?.to_str().ok()?.trim();
    u64::from_str(value).map_or_else(
        |_| HttpDate::from_str(value).ok().map(SystemTime::from),
        |seconds| {
            let delay = Duration::from_secs(seconds.min(MAX_RETRY_AFTER_SECS));
            SystemTime::now().checked_add(delay)
        },
    )
}

/// Sends a request and collects the response.
trait HttpClient: Send + Sync + 'static {
    fn request(
        &self,
        request: Request<Full<Bytes>>,
    ) -> Pin<Box<dyn Future<Output = Result<Response<Bytes>, Error>> + Send>>;
}

impl<C: Connect + Clone + Send + Sync + 'static> HttpClient for HyperClient<C, Full<Bytes>> {
    fn request(
        &self,
        request: Request<Full<Bytes>>,
    ) -> Pin<Box<dyn Future<Output = Result<Response<Bytes>, Error>> + Send>> {
        let response = self.request(request);
        Box::pin(async move {
            let (parts, body) = response
                .await
                .map_err(|error| Error::Transport(Box::new(error)))?
                .into_parts();
            Ok(Response::from_parts(parts, collect(body).await?))
        })
    }
}

/// The body of a response, of at most [`MAX_RESPONSE_BYTES`].
async fn collect<B>(body: B) -> Result<Bytes, Error>
where
    B: http_body::Body<Data = Bytes> + Send,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let body = Limited::new(body, MAX_RESPONSE_BYTES)
        .collect()
        .await
        .map_err(Error::Transport)?;
    Ok(body.to_bytes())
}

/// Longer than any response of an ACME server. A certificate chain has some tens of kilobytes.
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;

const CRATE_USER_AGENT: &str = concat!("instant-acme/", env!("CARGO_PKG_VERSION"));
const REPLAY_NONCE: &str = "Replay-Nonce";

/// Longest delay of a `Retry-After` header in seconds. An order ends long before it, and the
/// renewal information is fetched once a day at least. A longer delay could also be out of the
/// range of the clock.
const MAX_RETRY_AFTER_SECS: u64 = 24 * 60 * 60;

#[cfg(test)]
mod tests {
    use super::*;

    // Requirement (RFC 9110 section 10.2.3): Retry-After is a date or any number of seconds. A
    // number that no clock can hold is a long delay, of at most a day.
    #[test]
    fn a_huge_retry_after_is_limited() {
        for (value, seconds) in [
            ("18446744073709551615", 86400),
            (" 86401 ", 86400),
            ("86400", 86400),
            ("0", 0),
        ] {
            let response = Response::builder()
                .header(RETRY_AFTER, value)
                .body(Bytes::new())
                .unwrap();
            let before = SystemTime::now();
            let time = retry_after(&response).unwrap();
            let after = SystemTime::now();
            let delay = Duration::from_secs(seconds);
            assert!(before + delay <= time && time <= after + delay, "{value}");
        }
    }

    // Requirement (RFC 9110 section 10.2.3): the other form is an HTTP date.
    #[test]
    fn a_retry_after_date_is_that_time() {
        let response = Response::builder()
            .header(RETRY_AFTER, "Thu, 01 Jan 1970 00:01:00 GMT")
            .body(Bytes::new())
            .unwrap();
        assert_eq!(
            retry_after(&response),
            Some(SystemTime::UNIX_EPOCH + Duration::from_mins(1))
        );
    }

    // Requirement: a server cannot make the client hold a response of any size.
    #[tokio::test]
    async fn a_response_is_of_limited_size() {
        for (length, is_accepted) in [(1024 * 1024, true), (1024 * 1024 + 1, false)] {
            let collected = collect(Full::new(Bytes::from(vec![b'a'; length]))).await;
            match collected {
                Ok(body) => assert!(is_accepted && body.len() == length, "{length}"),
                Err(error) => assert!(
                    !is_accepted && matches!(error, Error::Transport(_)),
                    "{length}: {error}"
                ),
            }
        }
    }
}
