//! HTTP fetching, OCSP request building, and response decoding.

use std::time::{Duration, SystemTime};

use base64::Engine;
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::Request;
use hyper::body::Bytes;
use hyper_util::client::legacy::Client;
use rand::random_range;
use rasn::error::{DecodeError, EncodeError};
use rasn::prelude::*;
use rasn::types::{OctetString, Oid};
use rasn_ocsp::{
    BasicOcspResponse, CertId, OcspRequest, OcspResponse, OcspResponseStatus,
    Request as RasnOcspRequest, TbsRequest,
};
use rasn_pkix::AlgorithmIdentifier;
use rustls_pki_types::CertificateDer;

use crate::crypto::CertIdHash;
use crate::verify::{CurrentStatus, StatusError};

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) type OcspHttpClient = Client<
    hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>,
    Full<Bytes>,
>;

/// Build an `HttpsConnector` with native certificate store and webpki-roots fallback.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn build_https_connector() -> Result<
    hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>,
    std::io::Error,
> {
    let roots = ferric_tls::config::default_server_roots().map_err(std::io::Error::other)?;
    let tls_config = ferric_tls::builder::client_config_builder()
        .map_err(std::io::Error::other)?
        .with_root_certificates(roots)
        .with_no_client_auth();

    Ok(hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(tls_config)
        .https_or_http()
        .enable_http1()
        .enable_http2()
        .build())
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum FetchOutcome {
    Stapled(StapledResponse),
    /// The chain has no issuer certificate or the leaf names no OCSP
    /// responder.
    NotApplicable,
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
#[derive(Debug)]
pub(crate) struct StapledResponse {
    pub(crate) response_der: Vec<u8>,
    /// After this time the response is stale.
    pub(crate) next_update: SystemTime,
    /// When to fetch a fresh response, ahead of the `nextUpdate`.
    pub(crate) refresh_at: SystemTime,
    pub(crate) cert_status: rasn_ocsp::CertStatus,
}

#[derive(Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum FetchError {
    ParseLeaf(DecodeError),
    ParseIssuer(DecodeError),
    EncodeRequest(EncodeError),
    BuildRequest {
        url: String,
        source: hyper::http::Error,
    },
    Transport(hyper_util::client::legacy::Error),
    HttpStatus {
        status: hyper::StatusCode,
        url: String,
    },
    ReadBody(Box<dyn std::error::Error + Send + Sync>),
    /// The body is longer than [`MAX_RESPONSE_LEN`].
    ResponseTooLong,
    /// The fetch took longer than [`FETCH_TIMEOUT`].
    Timeout,
    DecodeResponse(DecodeError),
    ResponderStatus(OcspResponseStatus),
    NoResponseBytes,
    UnsupportedResponseType,
    DecodeBasicResponse(DecodeError),
    Verify(anyhow::Error),
    Status(StatusError),
}

impl FetchError {
    /// Whether the responder may not know the certificate under the SHA-256
    /// `CertID` of the request.
    #[cfg(not(feature = "fips"))]
    const fn may_be_unknown_cert_id(&self) -> bool {
        match self {
            Self::HttpStatus { .. }
            | Self::DecodeResponse(_)
            | Self::ResponderStatus(
                OcspResponseStatus::MalformedRequest
                | OcspResponseStatus::InternalError
                | OcspResponseStatus::Unauthorized,
            )
            | Self::Status(StatusError::NoEntry) => true,
            Self::ParseLeaf(_)
            | Self::ParseIssuer(_)
            | Self::EncodeRequest(_)
            | Self::BuildRequest { .. }
            | Self::Transport(_)
            | Self::ReadBody(_)
            | Self::ResponseTooLong
            | Self::Timeout
            | Self::ResponderStatus(
                OcspResponseStatus::Successful
                | OcspResponseStatus::TryLater
                | OcspResponseStatus::SigRequired,
            )
            | Self::NoResponseBytes
            | Self::UnsupportedResponseType
            | Self::DecodeBasicResponse(_)
            | Self::Verify(_)
            | Self::Status(
                StatusError::EncodeIssuer(_) | StatusError::NoNextUpdate | StatusError::NotCurrent,
            ) => false,
        }
    }
}

impl FetchError {
    /// Whether the same request can succeed with POST: the responder may not
    /// support GET, something in front of it may drop the long URL, or an HTTP
    /// cache may have an outdated response.
    const fn may_be_get_refusal(&self) -> bool {
        match self {
            Self::HttpStatus { .. }
            | Self::Transport(_)
            | Self::ReadBody(_)
            | Self::Timeout
            | Self::DecodeResponse(_)
            | Self::ResponderStatus(OcspResponseStatus::MalformedRequest)
            | Self::Status(StatusError::NotCurrent) => true,
            Self::ParseLeaf(_)
            | Self::ParseIssuer(_)
            | Self::EncodeRequest(_)
            | Self::BuildRequest { .. }
            | Self::ResponseTooLong
            | Self::ResponderStatus(
                OcspResponseStatus::Successful
                | OcspResponseStatus::InternalError
                | OcspResponseStatus::TryLater
                | OcspResponseStatus::SigRequired
                | OcspResponseStatus::Unauthorized,
            )
            | Self::NoResponseBytes
            | Self::UnsupportedResponseType
            | Self::DecodeBasicResponse(_)
            | Self::Verify(_)
            | Self::Status(
                StatusError::EncodeIssuer(_) | StatusError::NoEntry | StatusError::NoNextUpdate,
            ) => false,
        }
    }
}

impl std::fmt::Display for FetchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ParseLeaf(error) => write!(f, "Failed to parse leaf cert: {error}"),
            Self::ParseIssuer(error) => write!(f, "Failed to parse issuer cert: {error}"),
            Self::EncodeRequest(error) => write!(f, "{error}"),
            Self::BuildRequest { url, .. } => write!(f, "Failed to build OCSP request for {url}"),
            Self::Transport(error) => write!(f, "{error}"),
            Self::HttpStatus { status, url } => {
                write!(f, "OCSP request failed with status {status} for URL: {url}")
            }
            Self::ReadBody(error) => write!(f, "{error}"),
            Self::ResponseTooLong => {
                write!(f, "OCSP response is longer than {MAX_RESPONSE_LEN} bytes")
            }
            Self::Timeout => write!(
                f,
                "OCSP responder did not complete its response within {} seconds",
                FETCH_TIMEOUT.as_secs()
            ),
            Self::DecodeResponse(error) => write!(f, "Failed to decode OCSP response: {error}"),
            Self::ResponderStatus(status) => write!(
                f,
                "OCSP response status unsuccessful: {}",
                status.identifier()
            ),
            Self::NoResponseBytes => write!(f, "No response bytes in OCSP response"),
            Self::UnsupportedResponseType => write!(f, "Unsupported OCSP response type"),
            Self::DecodeBasicResponse(error) => {
                write!(f, "Failed to decode BasicOcspResponse: {error}")
            }
            Self::Verify(error) => write!(f, "{error}"),
            Self::Status(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for FetchError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::ParseLeaf(error)
            | Self::ParseIssuer(error)
            | Self::DecodeResponse(error)
            | Self::DecodeBasicResponse(error) => error.source(),
            Self::EncodeRequest(error) => error.source(),
            Self::BuildRequest { source, .. } => Some(source),
            Self::Transport(error) => error.source(),
            Self::ReadBody(error) => error.source(),
            Self::Verify(error) => error.source(),
            Self::HttpStatus { .. }
            | Self::ResponseTooLong
            | Self::Timeout
            | Self::ResponderStatus(_)
            | Self::NoResponseBytes
            | Self::UnsupportedResponseType
            | Self::Status(_) => None,
        }
    }
}

/// Limit for everything that one fetch does: connections, TLS handshakes, and
/// the requests with their responses, also when it asks more than once.
const FETCH_TIMEOUT: Duration = Duration::from_secs(15);

/// Limit for a GET request, which leaves time for the same request with POST.
const GET_TIMEOUT: Duration = Duration::from_secs(5);

/// Limit for a response, of which common ones have a few kilobytes.
const MAX_RESPONSE_LEN: usize = 64 * 1024;

const ID_PKIX_OCSP_BASIC: &Oid = rasn::oid!("1.3.6.1.5.5.7.48.1.1");

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) async fn fetch_ocsp_response(
    client: &OcspHttpClient,
    chain: &[CertificateDer<'_>],
) -> Result<FetchOutcome, FetchError> {
    tokio::time::timeout(FETCH_TIMEOUT, fetch_without_deadline(client, chain))
        .await
        .unwrap_or(Err(FetchError::Timeout))
}

/// The host and port of the responder that a certificate names.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn responder_authority(chain: &[CertificateDer<'_>]) -> Option<String> {
    let certificate = rasn::der::decode::<rasn_pkix::Certificate>(chain.first()?).ok()?;
    let url = extract_ocsp_url(&certificate)?.parse::<hyper::Uri>().ok()?;
    Some(url.authority()?.as_str().to_ascii_lowercase())
}

async fn fetch_without_deadline(
    client: &OcspHttpClient,
    chain: &[CertificateDer<'_>],
) -> Result<FetchOutcome, FetchError> {
    let [leaf, issuer, ..] = chain else {
        return Ok(FetchOutcome::NotApplicable);
    };
    let leaf_cert =
        rasn::der::decode::<rasn_pkix::Certificate>(leaf).map_err(FetchError::ParseLeaf)?;
    let issuer_cert =
        rasn::der::decode::<rasn_pkix::Certificate>(issuer).map_err(FetchError::ParseIssuer)?;
    let Some(url) = extract_ocsp_url(&leaf_cert) else {
        return Ok(FetchOutcome::NotApplicable);
    };
    let query = OcspQuery {
        client,
        url,
        leaf_cert,
        issuer_cert,
    };

    // RFC 9919 section 3.1.1: clients use SHA-256 for the CertID hashes.
    let result = query.ask(CertIdHash::Sha256).await;

    // Responders for the older RFC 5019 may only know certificates by SHA-1.
    #[cfg(not(feature = "fips"))]
    if is_certificate_unknown(&result)
        && let Ok(response) = query.ask(CertIdHash::Sha1).await
    {
        return Ok(FetchOutcome::Stapled(response));
    }

    result.map(FetchOutcome::Stapled)
}

#[cfg(not(feature = "fips"))]
const fn is_certificate_unknown(result: &Result<StapledResponse, FetchError>) -> bool {
    match result {
        Ok(response) => matches!(response.cert_status, rasn_ocsp::CertStatus::Unknown(())),
        Err(error) => error.may_be_unknown_cert_id(),
    }
}

/// A question to the responder of a certificate for its status.
struct OcspQuery<'a> {
    client: &'a OcspHttpClient,
    /// The responder URL in the certificate.
    url: String,
    leaf_cert: rasn_pkix::Certificate,
    issuer_cert: rasn_pkix::Certificate,
}

impl OcspQuery<'_> {
    async fn ask(&self, hash: CertIdHash) -> Result<StapledResponse, FetchError> {
        let request_der = create_ocsp_request(&self.leaf_cert, &self.issuer_cert, hash)
            .map_err(FetchError::EncodeRequest)?;

        if let Some(url) = get_url(&self.url, &request_der) {
            let request = Request::get(url).body(Full::default());
            let exchange = self.exchange(request, hash);
            let result = tokio::time::timeout(GET_TIMEOUT, exchange)
                .await
                .unwrap_or(Err(FetchError::Timeout));
            match result {
                Err(error) if error.may_be_get_refusal() => {}
                result => return result,
            }
        }

        let request = Request::post(&self.url)
            .header("Content-Type", "application/ocsp-request")
            .body(Full::new(Bytes::from(request_der)));
        self.exchange(request, hash).await
    }

    /// Sends `request` and verifies the response to it.
    async fn exchange(
        &self,
        request: Result<Request<Full<Bytes>>, hyper::http::Error>,
        hash: CertIdHash,
    ) -> Result<StapledResponse, FetchError> {
        let request = request.map_err(|source| FetchError::BuildRequest {
            url: self.url.clone(),
            source,
        })?;
        let response = self
            .client
            .request(request)
            .await
            .map_err(FetchError::Transport)?;
        if !response.status().is_success() {
            return Err(FetchError::HttpStatus {
                status: response.status(),
                url: self.url.clone(),
            });
        }
        let response_der = Limited::new(response, MAX_RESPONSE_LEN)
            .collect()
            .await
            .map_err(|error| {
                if error.is::<LengthLimitError>() {
                    FetchError::ResponseTooLong
                } else {
                    FetchError::ReadBody(error)
                }
            })?
            .to_bytes()
            .to_vec();

        accept_response(
            response_der,
            &self.leaf_cert,
            &self.issuer_cert,
            hash,
            SystemTime::now(),
        )
    }
}

/// The longest URL of a GET request (RFC 9919 section 6).
const MAX_GET_URL_LEN: usize = 255;

/// The URL for a GET request: the responder URL, a slash and the URL-encoded
/// base64 form of the request (RFC 6960 appendix A.1). Returns `None` when it
/// is too long, or when the responder URL has a query or a fragment, to which
/// no path can be appended.
fn get_url(responder_url: &str, request_der: &[u8]) -> Option<String> {
    if responder_url.contains(['?', '#']) {
        return None;
    }
    let request = base64::engine::general_purpose::STANDARD.encode(request_der);
    let url = format!(
        "{}/{}",
        responder_url.strip_suffix('/').unwrap_or(responder_url),
        urlencoding::encode(&request)
    );
    (url.len() <= MAX_GET_URL_LEN).then_some(url)
}

/// Decodes and verifies the response to a request with a `hash` `CertID`.
fn accept_response(
    response_der: Vec<u8>,
    leaf_cert: &rasn_pkix::Certificate,
    issuer_cert: &rasn_pkix::Certificate,
    hash: CertIdHash,
    now: SystemTime,
) -> Result<StapledResponse, FetchError> {
    let response: OcspResponse =
        rasn::der::decode(&response_der).map_err(FetchError::DecodeResponse)?;

    if response.status != OcspResponseStatus::Successful {
        return Err(FetchError::ResponderStatus(response.status));
    }

    let response_bytes = response.bytes.ok_or(FetchError::NoResponseBytes)?;

    if response_bytes.r#type != ID_PKIX_OCSP_BASIC {
        return Err(FetchError::UnsupportedResponseType);
    }

    let basic_response: BasicOcspResponse =
        rasn::der::decode(&response_bytes.response).map_err(FetchError::DecodeBasicResponse)?;

    crate::verify::verify_ocsp_signature_with_certs_field(
        &response_bytes.response,
        &basic_response,
        issuer_cert,
        now,
    )
    .map_err(FetchError::Verify)?;

    let CurrentStatus {
        cert_status,
        this_update,
        next_update,
    } = crate::verify::find_current_status(
        &basic_response.tbs_response_data.responses,
        leaf_cert,
        issuer_cert,
        hash,
        now,
    )
    .map_err(FetchError::Status)?;

    Ok(StapledResponse {
        response_der,
        next_update,
        refresh_at: refresh_time(this_update, next_update),
        cert_status,
    })
}

/// When to refresh a response: a quarter of its validity before `next_update`,
/// and earlier by a random part of another quarter, of up to 300 seconds.
fn refresh_time(this_update: SystemTime, next_update: SystemTime) -> SystemTime {
    let validity = next_update.duration_since(this_update).unwrap_or_default();
    let quarter = validity / 4;
    let margin = quarter + Duration::from_secs(random_range(0..=quarter.as_secs().min(300)));
    next_update.checked_sub(margin).unwrap_or(next_update)
}

fn extract_ocsp_url(cert: &rasn_pkix::Certificate) -> Option<String> {
    let extensions = cert.tbs_certificate.extensions.as_ref()?;

    extensions.iter().find_map(|e| {
        if e.extn_id == rasn::oid!("1.3.6.1.5.5.7.1.1") {
            let Ok(aia_parsed) = rasn::der::decode::<rasn_pkix::AuthorityInfoAccessSyntax>(&e.extn_value) else {
                return None;
            };
            aia_parsed.iter().find(|aia| aia.access_method == rasn::types::Oid::ISO_IDENTIFIED_ORGANISATION_DOD_INTERNET_SECURITY_MECHANISMS_PKIX_AD_OCSP).and_then(|aia| {
                match &aia.access_location {
                    rasn_pkix::GeneralName::Uri(uri) => {
                        Some(uri.to_string())
                    },
                    rasn_pkix::GeneralName::OtherName(_)
                    | rasn_pkix::GeneralName::Rfc822Name(_)
                    | rasn_pkix::GeneralName::DnsName(_)
                    | rasn_pkix::GeneralName::X400Address(_)
                    | rasn_pkix::GeneralName::DirectoryName(_)
                    | rasn_pkix::GeneralName::EdiPartyName(_)
                    | rasn_pkix::GeneralName::IpAddress(_)
                    | rasn_pkix::GeneralName::RegisteredId(_) => None
                }
            })
        } else {
            None
        }
    })
}

fn create_ocsp_request(
    leaf: &rasn_pkix::Certificate,
    issuer: &rasn_pkix::Certificate,
    hash: CertIdHash,
) -> Result<Vec<u8>, EncodeError> {
    let issuer_name_hash = hash.digest(&rasn::der::encode(&issuer.tbs_certificate.subject)?);

    // Hash issuer public key value (excluding tag/length per RFC 6960)
    let pub_key_bytes = &issuer
        .tbs_certificate
        .subject_public_key_info
        .subject_public_key
        .as_raw_slice();
    let issuer_key_hash = hash.digest(pub_key_bytes);

    let serial_int = leaf.tbs_certificate.serial_number.clone();

    let cert_id = CertId {
        hash_algorithm: AlgorithmIdentifier {
            algorithm: hash.oid().to_owned(),
            parameters: None,
        },
        issuer_name_hash: OctetString::from(issuer_name_hash),
        issuer_key_hash: OctetString::from(issuer_key_hash),
        serial_number: serial_int,
    };

    let req = OcspRequest {
        tbs_request: TbsRequest {
            version: Integer::from(0), // v1
            requestor_name: None,
            request_list: vec![RasnOcspRequest {
                req_cert: cert_id,
                single_request_extensions: None,
            }],
            request_extensions: None,
        },
        optional_signature: None,
    };

    rasn::der::encode(&req)
}

#[cfg(test)]
mod tests;
