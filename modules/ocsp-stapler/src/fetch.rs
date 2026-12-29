//! HTTP fetching, OCSP request building, and response decoding.

use std::time::{Duration, SystemTime};

use http_body_util::{BodyExt, Full};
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
use crate::verify::CurrentStatus;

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
    ReadBody(hyper::Error),
    DecodeResponse(DecodeError),
    ResponderStatus(OcspResponseStatus),
    NoResponseBytes,
    UnsupportedResponseType,
    DecodeBasicResponse(DecodeError),
    Verify(anyhow::Error),
}

impl FetchError {
    /// Whether the responder may have refused the SHA-1 `CertID`, so the fetch
    /// is worth repeating with a SHA-256 `CertID`.
    #[cfg(not(feature = "fips"))]
    const fn retry_with_sha256(&self) -> bool {
        match self {
            Self::HttpStatus { .. } | Self::DecodeResponse(_) | Self::ResponderStatus(_) => true,
            Self::ParseLeaf(_)
            | Self::ParseIssuer(_)
            | Self::EncodeRequest(_)
            | Self::BuildRequest { .. }
            | Self::Transport(_)
            | Self::ReadBody(_)
            | Self::NoResponseBytes
            | Self::UnsupportedResponseType
            | Self::DecodeBasicResponse(_)
            | Self::Verify(_) => false,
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
            | Self::ResponderStatus(_)
            | Self::NoResponseBytes
            | Self::UnsupportedResponseType => None,
        }
    }
}

const ID_PKIX_OCSP_BASIC: &Oid = rasn::oid!("1.3.6.1.5.5.7.48.1.1");

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) async fn fetch_ocsp_response(
    client: &OcspHttpClient,
    chain: &[CertificateDer<'_>],
) -> Result<FetchOutcome, FetchError> {
    #[cfg(not(feature = "fips"))]
    {
        // RFC 5019 section 2.1.1 requires lightweight OCSP clients to use SHA-1
        // for the CertID hashes, so SHA-1 is tried first.
        match fetch_ocsp_response_inner(client, chain, CertIdHash::Sha1).await {
            Err(error) if error.retry_with_sha256() => {}
            response => return response,
        }
    }

    fetch_ocsp_response_inner(client, chain, CertIdHash::Sha256).await
}

async fn fetch_ocsp_response_inner(
    client: &OcspHttpClient,
    chain: &[CertificateDer<'_>],
    hash: CertIdHash,
) -> Result<FetchOutcome, FetchError> {
    let [leaf, issuer, ..] = chain else {
        return Ok(FetchOutcome::NotApplicable);
    };

    let leaf_cert =
        rasn::der::decode::<rasn_pkix::Certificate>(leaf).map_err(FetchError::ParseLeaf)?;
    let issuer_cert =
        rasn::der::decode::<rasn_pkix::Certificate>(issuer).map_err(FetchError::ParseIssuer)?;

    let Some(ocsp_url) = extract_ocsp_url(&leaf_cert) else {
        return Ok(FetchOutcome::NotApplicable);
    };

    let req_der =
        create_ocsp_request(&leaf_cert, &issuer_cert, hash).map_err(FetchError::EncodeRequest)?;

    let req = Request::builder()
        .method("POST")
        .uri(&ocsp_url)
        .header("Content-Type", "application/ocsp-request")
        .body(Full::new(Bytes::from(req_der)));
    let req = match req {
        Ok(req) => req,
        Err(source) => {
            return Err(FetchError::BuildRequest {
                url: ocsp_url,
                source,
            });
        }
    };

    let res = client.request(req).await.map_err(FetchError::Transport)?;
    if !res.status().is_success() {
        return Err(FetchError::HttpStatus {
            status: res.status(),
            url: ocsp_url,
        });
    }

    let body_bytes = res
        .collect()
        .await
        .map_err(FetchError::ReadBody)?
        .to_bytes();

    accept_response(
        body_bytes.to_vec(),
        &leaf_cert,
        &issuer_cert,
        hash,
        SystemTime::now(),
    )
    .map(FetchOutcome::Stapled)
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
    .map_err(FetchError::Verify)?;

    Ok(StapledResponse {
        response_der,
        next_update,
        refresh_at: refresh_time(this_update, next_update),
        cert_status,
    })
}

/// When to refresh a response: a quarter of its validity and up to 300 seconds
/// before `next_update`.
fn refresh_time(this_update: SystemTime, next_update: SystemTime) -> SystemTime {
    let validity = next_update.duration_since(this_update).unwrap_or_default();
    let margin = validity / 4 + Duration::from_secs(random_range(0..=300));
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
mod acceptance_tests {
    use std::time::{Duration, SystemTime};

    use rasn_ocsp::CertStatus;

    use super::{FetchError, StapledResponse, accept_response};
    use crate::crypto::CertIdHash;
    use crate::test_pki::{Entry, TestPki};

    fn accept(
        pki: &TestPki,
        entries: &[Entry<'_>],
        now: SystemTime,
    ) -> Result<StapledResponse, FetchError> {
        accept_response(
            pki.response(entries, now),
            &pki.leaf,
            &pki.issuer,
            CertIdHash::Sha256,
            now,
        )
    }

    // Requirement (RFC 6960 section 3.2, RFC 9919 section 3.2.1): the response
    // has to be for the requested certificate, and a responder may add entries
    // for other certificates and other CertID hashes.
    #[test]
    fn the_entry_of_the_requested_certificate_counts() {
        let pki = TestPki::new();
        let now = SystemTime::now();
        let leaf = Entry::good(&pki.leaf);
        let other = Entry {
            // Outdated, which must not matter for our certificate.
            valid_for: Duration::ZERO,
            age: Duration::from_secs(7200),
            status: CertStatus::Unknown(()),
            ..Entry::good(&pki.other_leaf)
        };
        let leaf_sha384 = Entry {
            hash: CertIdHash::Sha384,
            ..leaf.clone()
        };

        for entries in [
            vec![leaf.clone()],
            vec![other.clone(), leaf.clone()],
            vec![leaf_sha384.clone()],
        ] {
            let accepted = accept(&pki, &entries, now).unwrap();
            assert_eq!(accepted.cert_status, CertStatus::Good);
            // GeneralizedTime has whole seconds.
            let lifetime = accepted.next_update.duration_since(now).unwrap();
            assert!((3599..=3600).contains(&lifetime.as_secs()), "{lifetime:?}");
        }
        for entries in [vec![], vec![other]] {
            assert_eq!(
                accept(&pki, &entries, now).unwrap_err().to_string(),
                "OCSP response has no status for the certificate"
            );
        }

        // The entry with the CertID hash of the request is preferred.
        let unknown_sha384 = Entry {
            status: CertStatus::Unknown(()),
            ..leaf_sha384
        };
        let accepted = accept(&pki, &[unknown_sha384, leaf], now).unwrap();
        assert_eq!(accepted.cert_status, CertStatus::Good);
    }

    // Requirement (RFC 6960 section 3.2): the signer has to be currently
    // authorized, so a delegate of the CA only counts while its certificate is
    // valid.
    #[test]
    fn a_delegated_signer_has_to_be_valid_now() {
        let pki = TestPki::new();
        let now = SystemTime::now();
        let day = Duration::from_hours(24);
        let (key, certificate) = pki.delegate(now - day, now + day);
        let result_at = |time: SystemTime| {
            accept_response(
                pki.response_signed_by(
                    &key,
                    Some(certificate.clone()),
                    &[Entry::good(&pki.leaf)],
                    time,
                ),
                &pki.leaf,
                &pki.issuer,
                CertIdHash::Sha256,
                time,
            )
            .map(|response| response.cert_status)
            .map_err(|error| error.to_string())
        };

        assert_eq!(result_at(now), Ok(CertStatus::Good));
        for time in [now - 2 * day, now + 2 * day] {
            assert_eq!(
                result_at(time),
                Err("OCSP signer certificate is expired or not yet valid".to_string())
            );
        }
    }
}

#[cfg(test)]
#[cfg(not(feature = "fips"))]
mod tests {
    use rasn_ocsp::OcspResponseStatus;

    use super::FetchError;

    fn decode_error() -> rasn::error::DecodeError {
        rasn::der::decode::<rasn_ocsp::OcspResponse>(&[0xFF])
            .expect_err("a single 0xFF byte is not an OcspResponse")
    }

    // Requirement: a responder answering a SHA-1 CertID with an HTTP error,
    // an undecodable body or an unsuccessful OCSP status is asked again with
    // a SHA-256 CertID.
    #[test]
    fn responder_refusals_retry_with_sha256() {
        let refusals = [
            FetchError::HttpStatus {
                status: hyper::StatusCode::BAD_REQUEST,
                url: "http://ocsp.example".to_string(),
            },
            FetchError::DecodeResponse(decode_error()),
            FetchError::ResponderStatus(OcspResponseStatus::MalformedRequest),
        ];
        for error in refusals {
            assert!(error.retry_with_sha256(), "{error}");
        }
    }

    // Requirement: failures that do not depend on the CertID hash are not
    // retried with SHA-256.
    #[test]
    fn hash_independent_failures_do_not_retry() {
        let failures = [
            FetchError::ParseLeaf(decode_error()),
            FetchError::ParseIssuer(decode_error()),
            FetchError::NoResponseBytes,
            FetchError::UnsupportedResponseType,
            FetchError::DecodeBasicResponse(decode_error()),
            FetchError::Verify(anyhow::anyhow!("Signature verification failed")),
        ];
        for error in failures {
            assert!(!error.retry_with_sha256(), "{error}");
        }
    }
}
