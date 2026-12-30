use std::sync::Arc;
use std::time::{Duration, SystemTime};

use base64::Engine;
use http_body_util::Full;
use hyper::body::Bytes;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use parking_lot::Mutex;
use rasn_ocsp::{CertStatus, OcspResponse, OcspResponseStatus};
use rustls_pki_types::CertificateDer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::{
    FetchError, FetchOutcome, MAX_RESPONSE_LEN, OcspHttpClient, StapledResponse, accept_response,
    fetch_ocsp_response, get_url,
};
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
                Some(rasn::der::encode(&certificate).unwrap()),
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
            Err(
                "OCSP response has no valid signature: issuer: Signature verification failed; \
                 responder certificate 1: expired or not yet valid"
                    .to_string()
            )
        );
    }
}

// Requirement: the error says why the issuer and each certificate in the
// response do not count as the signer.
#[test]
fn every_refused_signer_is_reported() {
    let pki = TestPki::new();
    let now = SystemTime::now();
    let day = Duration::from_hours(24);
    let (key, _) = pki.delegate(now - day, now + day);
    let (_, foreign) = TestPki::new().delegate(now - day, now + day);
    let (_, other_delegate) = pki.delegate(now - day, now + day);

    for (certificate, reason) in [
        (
            foreign,
            "not signed by the issuer (Signature verification failed)",
        ),
        (pki.leaf.clone(), "no extended key usage for OCSP signing"),
        (other_delegate, "Signature verification failed"),
    ] {
        let response = pki.response_signed_by(
            &key,
            Some(rasn::der::encode(&certificate).unwrap()),
            &[Entry::good(&pki.leaf)],
            now,
        );
        let error =
            accept_response(response, &pki.leaf, &pki.issuer, CertIdHash::Sha256, now).unwrap_err();
        assert_eq!(
            error.to_string(),
            format!(
                "OCSP response has no valid signature: issuer: Signature verification failed; \
                 responder certificate 1: {reason}"
            )
        );
    }
}

// Requirement (RFC 5280 section 4.1.1.3): the signature of the responder
// certificate is over the bytes that the CA wrote, also when they state a
// default value that DER leaves out.
#[test]
fn the_received_bytes_of_a_responder_certificate_count() {
    let pki = TestPki::new();
    let now = SystemTime::now();
    let day = Duration::from_hours(24);
    let (key, certificate) = pki.delegate(now - day, now + day);
    let received = pki.with_explicit_defaults(&certificate);
    let decoded: rasn_pkix::Certificate = rasn::der::decode(&received).unwrap();
    assert_ne!(rasn::der::encode(&decoded).unwrap(), received);

    let accepted = accept_response(
        pki.response_signed_by(&key, Some(received), &[Entry::good(&pki.leaf)], now),
        &pki.leaf,
        &pki.issuer,
        CertIdHash::Sha256,
        now,
    )
    .unwrap();
    assert_eq!(accepted.cert_status, CertStatus::Good);
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ReceivedRequest {
    method: String,
    path: String,
    body: Vec<u8>,
}

impl ReceivedRequest {
    /// The DER of the OCSP request, from the path of a GET request or from the
    /// body.
    fn request_der(&self) -> Vec<u8> {
        if self.method == "POST" {
            return self.body.clone();
        }
        let encoded = self.path.strip_prefix("/ocsp/").unwrap();
        // One path segment, so that the base64 text arrives unchanged.
        assert!(!encoded.contains(['/', '+', '=']), "{encoded}");
        base64::engine::general_purpose::STANDARD
            .decode(&*urlencoding::decode(encoded).unwrap())
            .unwrap()
    }

    /// The hash that the `CertID` of the request uses.
    fn hash(&self) -> CertIdHash {
        let request: rasn_ocsp::OcspRequest = rasn::der::decode(&self.request_der()).unwrap();
        let [entry] = request.tbs_request.request_list.as_slice() else {
            panic!("RFC 9919 section 3.1.1 allows only one Request");
        };
        CertIdHash::ALL
            .iter()
            .copied()
            .find(|hash| *entry.req_cert.hash_algorithm.algorithm == *hash.oid())
            .unwrap()
    }
}

type Refusal = fn(&TestPki) -> (u16, Vec<u8>);

/// What the test responder does with a request.
type Answer = dyn Fn(&TestPki, &ReceivedRequest) -> (u16, Vec<u8>) + Send + Sync;

async fn read_request(stream: &mut tokio::net::TcpStream) -> ReceivedRequest {
    let mut received = Vec::new();
    let head_len = loop {
        assert_ne!(stream.read_buf(&mut received).await.unwrap(), 0);
        if let Some(end) = received.windows(4).position(|end| end == b"\r\n\r\n") {
            break end + 4;
        }
    };
    let mut body = received.split_off(head_len);
    let head = String::from_utf8(received).unwrap();
    let body_len = head.lines().find_map(|line| {
        let (name, value) = line.split_once(": ")?;
        name.eq_ignore_ascii_case("content-length")
            .then(|| value.parse::<usize>().unwrap())
    });
    while body.len() < body_len.unwrap_or(0) {
        assert_ne!(stream.read_buf(&mut body).await.unwrap(), 0);
    }
    let mut request_line = head.split(' ');
    ReceivedRequest {
        method: request_line.next().unwrap().to_string(),
        path: request_line.next().unwrap().to_string(),
        body,
    }
}

fn http_client() -> OcspHttpClient {
    let tls_config = ferric_tls::builder::client_config_builder()
        .unwrap()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    let connector = hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(tls_config)
        .https_or_http()
        .enable_http1()
        .build();
    Client::builder(TokioExecutor::new()).build::<_, Full<Bytes>>(connector)
}

/// Fetches a response from a responder that behaves like `answer`, and
/// returns the outcome with the requests that it got.
async fn fetch(answer: Box<Answer>) -> (Result<StapledResponse, String>, Vec<ReceivedRequest>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/ocsp", listener.local_addr().unwrap());
    let pki = Arc::new(TestPki::with_responder(&url));
    let requests = Arc::new(Mutex::new(Vec::new()));

    let responder = tokio::spawn({
        let (pki, requests) = (pki.clone(), requests.clone());
        async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let request = read_request(&mut stream).await;
                let (status, body) = answer(&pki, &request);
                requests.lock().push(request);
                let head = format!(
                    "HTTP/1.1 {status} Test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                stream.write_all(head.as_bytes()).await.unwrap();
                stream.write_all(&body).await.unwrap();
            }
        }
    });

    let client = http_client();
    let chain = [&pki.leaf, &pki.issuer]
        .map(|certificate| CertificateDer::from(rasn::der::encode(certificate).unwrap()));
    let outcome = fetch_ocsp_response(&client, &chain).await;
    responder.abort();

    let outcome = match outcome {
        Ok(FetchOutcome::Stapled(response)) => Ok(response),
        Ok(FetchOutcome::NotApplicable) => panic!("the certificate names a responder"),
        Err(error) => Err(error.to_string()),
    };
    let requests = std::mem::take(&mut *requests.lock());
    (outcome, requests)
}

fn good_response(pki: &TestPki, hash: CertIdHash) -> Vec<u8> {
    let entry = Entry {
        hash,
        ..Entry::good(&pki.leaf)
    };
    pki.response(&[entry], SystemTime::now())
}

fn unsuccessful(status: OcspResponseStatus) -> Vec<u8> {
    rasn::der::encode(&OcspResponse {
        status,
        bytes: None,
    })
    .unwrap()
}

fn methods(requests: &[ReceivedRequest]) -> Vec<&str> {
    requests
        .iter()
        .map(|request| request.method.as_str())
        .collect()
}

fn hashes(requests: &[ReceivedRequest]) -> Vec<CertIdHash> {
    requests.iter().map(ReceivedRequest::hash).collect()
}

// Requirement (RFC 9919 section 3.1.1): the CertID uses SHA-256, and a
// responder that knows it is not asked again.
#[tokio::test]
async fn the_cert_id_uses_sha256() {
    let (outcome, requests) = fetch(Box::new(|pki, request| {
        (200, good_response(pki, request.hash()))
    }))
    .await;
    assert_eq!(outcome.unwrap().cert_status, CertStatus::Good);
    assert_eq!(hashes(&requests), [CertIdHash::Sha256]);
    // Requirement (RFC 9919 section 6): a short request uses GET.
    assert_eq!(methods(&requests), ["GET"]);
}

// Requirement: a responder that refuses GET, or an outdated response from an
// HTTP cache, is followed by the same request with POST.
#[tokio::test]
async fn post_is_the_fallback_for_get() {
    let refusals: [Refusal; 5] = [
        |_| (404, Vec::new()),
        |_| (405, Vec::new()),
        |_| (200, b"<html>".to_vec()),
        |_| (200, unsuccessful(OcspResponseStatus::MalformedRequest)),
        |pki| {
            let outdated = Entry {
                age: Duration::from_hours(2),
                ..Entry::good(&pki.leaf)
            };
            (200, pki.response(&[outdated], SystemTime::now()))
        },
    ];
    for refusal in refusals {
        let (outcome, requests) = fetch(Box::new(move |pki, request| {
            if request.method == "POST" {
                (200, good_response(pki, request.hash()))
            } else {
                refusal(pki)
            }
        }))
        .await;
        assert_eq!(outcome.unwrap().cert_status, CertStatus::Good);
        assert_eq!(methods(&requests), ["GET", "POST"]);
        assert_eq!(hashes(&requests), [CertIdHash::Sha256; 2]);
    }
}

// Requirement (RFC 9919 section 6): the whole URL counts, and only requests of
// more than 255 bytes use POST. The example is the one of that section.
#[test]
fn get_urls_have_at_most_255_bytes() {
    let request = base64::engine::general_purpose::STANDARD
        .decode(
            "MEowSDBGMEQwQjAKBggqhkiG9w0CBQQQ7sp6GTKpL2dAdeGaW267owQQqInESWQD0mGeBArSgv/\
             BWQIQLJx/g9xF8oySYzol80Mbpg==",
        )
        .unwrap();
    let example = "http://ocsp.example.com/MEowSDBGMEQwQjAKBggqhkiG9w0CBQQQ7sp6GTKpL2dA\
                   deGaW267owQQqInESWQD0mGeBArSgv%2FBWQIQLJx%2Fg9xF8oySYzol80Mbpg%3D%3D";
    for responder in ["http://ocsp.example.com", "http://ocsp.example.com/"] {
        assert_eq!(get_url(responder, &request).as_deref(), Some(example));
    }

    let padding = "x".repeat(255 - example.len() - 1);
    let longest = format!("http://ocsp.example.com/{padding}");
    assert_eq!(get_url(&longest, &request).unwrap().len(), 255);
    assert_eq!(get_url(&format!("{longest}x"), &request), None);

    // No path can be appended to a query.
    assert_eq!(get_url("http://ocsp.example.com/?ca=1", &request), None);
}

// Requirement: a responder that does not know the SHA-256 CertID is asked
// again with SHA-1.
#[cfg(not(feature = "fips"))]
#[tokio::test]
async fn sha1_is_the_fallback_for_an_unknown_sha256_cert_id() {
    let refusals: [Refusal; 7] = [
        |_| (400, Vec::new()),
        |_| (200, b"not DER".to_vec()),
        |_| (200, unsuccessful(OcspResponseStatus::MalformedRequest)),
        |_| (200, unsuccessful(OcspResponseStatus::InternalError)),
        |_| (200, unsuccessful(OcspResponseStatus::Unauthorized)),
        |pki| (200, pki.response(&[], SystemTime::now())),
        |pki| {
            let unknown = Entry {
                status: CertStatus::Unknown(()),
                ..Entry::good(&pki.leaf)
            };
            (200, pki.response(&[unknown], SystemTime::now()))
        },
    ];
    for refusal in refusals {
        let (outcome, requests) = fetch(Box::new(move |pki, request| {
            if request.hash() == CertIdHash::Sha1 {
                (200, good_response(pki, CertIdHash::Sha1))
            } else {
                refusal(pki)
            }
        }))
        .await;
        assert_eq!(outcome.unwrap().cert_status, CertStatus::Good);
        // Some refusals are repeated with POST before the change to SHA-1.
        let mut tried = hashes(&requests);
        tried.dedup();
        assert_eq!(tried, [CertIdHash::Sha256, CertIdHash::Sha1]);
    }
}

// Requirement: SHA-1 is only for responders that do not know the SHA-256
// CertID, and never used in FIPS builds.
#[tokio::test]
async fn other_failures_do_not_lead_to_sha1() {
    for status in [
        OcspResponseStatus::TryLater,
        OcspResponseStatus::SigRequired,
    ] {
        let (outcome, requests) = fetch(Box::new(move |_, _| (200, unsuccessful(status)))).await;
        assert_eq!(
            outcome.unwrap_err(),
            FetchError::ResponderStatus(status).to_string()
        );
        assert_eq!(hashes(&requests), [CertIdHash::Sha256]);
    }
}

// Requirement: when both CertID hashes fail, the SHA-256 error is reported.
#[cfg(not(feature = "fips"))]
#[tokio::test]
async fn the_sha256_error_is_reported_when_sha1_also_fails() {
    let (outcome, requests) = fetch(Box::new(|_, request| {
        let status = if request.hash() == CertIdHash::Sha1 {
            OcspResponseStatus::TryLater
        } else {
            OcspResponseStatus::Unauthorized
        };
        (200, unsuccessful(status))
    }))
    .await;
    assert_eq!(
        outcome.unwrap_err(),
        FetchError::ResponderStatus(OcspResponseStatus::Unauthorized).to_string()
    );
    assert_eq!(hashes(&requests), [CertIdHash::Sha256, CertIdHash::Sha1]);
}

/// Fetches a response from a responder that sends `start` after a request, then
/// `repeated` every second. Returns the error.
async fn fetch_from_slow_responder(start: &'static str, repeated: &'static [u8]) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/ocsp", listener.local_addr().unwrap());
    let pki = TestPki::with_responder(&url);
    let responder = tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                read_request(&mut stream).await;
                stream.write_all(start.as_bytes()).await.unwrap();
                // Fails once the client has given up.
                while stream.write_all(repeated).await.is_ok() {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            });
        }
    });
    let chain = [&pki.leaf, &pki.issuer]
        .map(|certificate| CertificateDer::from(rasn::der::encode(certificate).unwrap()));
    // The time is paused, so a fetch without a limit of its own ends here.
    let outcome = tokio::time::timeout(
        Duration::from_hours(1),
        fetch_ocsp_response(&http_client(), &chain),
    )
    .await
    .unwrap();
    responder.abort();
    outcome.err().unwrap().to_string()
}

// Requirement: a fetch ends after 15 seconds, whether the responder sends
// nothing or always a little more.
#[tokio::test(start_paused = true)]
async fn a_fetch_has_a_time_limit() {
    for (start, repeated) in [
        ("", b"".as_slice()),
        ("HTTP/1.1 200 OK\r\nContent-Length: 60000\r\n\r\n", b"x"),
    ] {
        assert_eq!(
            fetch_from_slow_responder(start, repeated).await,
            "OCSP responder did not complete its response within 15 seconds"
        );
    }
}

// Requirement: a response has at most 64 KiB, and a longer one is not asked for
// again. The content does not matter, so a response at the limit fails later.
#[tokio::test]
async fn a_response_has_a_length_limit() {
    let (outcome, requests) = fetch(Box::new(|_, _| (200, vec![0; MAX_RESPONSE_LEN + 1]))).await;
    assert_eq!(
        outcome.unwrap_err(),
        "OCSP response is longer than 65536 bytes"
    );
    assert_eq!(methods(&requests), ["GET"]);

    let (outcome, _) = fetch(Box::new(|_, _| (200, vec![0; MAX_RESPONSE_LEN]))).await;
    let error = outcome.unwrap_err();
    assert!(error.starts_with("Failed to decode"), "{error}");
}

// Requirement: something that drops or ignores GET requests with a long URL does
// not prevent stapling.
#[tokio::test]
async fn post_follows_a_get_without_an_answer() {
    for resets in [true, false] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/ocsp", listener.local_addr().unwrap());
        let pki = TestPki::with_responder(&url);
        let chain = [&pki.leaf, &pki.issuer]
            .map(|certificate| CertificateDer::from(rasn::der::encode(certificate).unwrap()));
        let responder = tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let request = read_request(&mut stream).await;
                if request.method == "GET" {
                    if !resets {
                        tokio::spawn(async move {
                            // Open until the client closes the connection.
                            let _end = stream.read(&mut [0]).await;
                        });
                    }
                    continue;
                }
                let body = good_response(&pki, request.hash());
                let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
                stream.write_all(head.as_bytes()).await.unwrap();
                stream.write_all(&body).await.unwrap();
            }
        });
        let outcome = fetch_ocsp_response(&http_client(), &chain).await;
        responder.abort();
        assert!(matches!(outcome, Ok(FetchOutcome::Stapled(_))), "{resets}");
    }
}
