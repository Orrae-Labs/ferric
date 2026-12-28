//! RFC 9842 compression dictionaries over HTTPS.

use std::io::Read;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;

use brotli_decompressor::{BrotliDecompressStream, BrotliResult, BrotliState, StandardAlloc};
use bytes::Buf;
use http::{HeaderMap, StatusCode, Version};
use rustls::DigitallySignedStruct;
use rustls::SignatureScheme;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};

mod dynamic;
mod static_delta;

#[derive(Debug)]
struct NoServerVerifier;

impl ServerCertVerifier for NoServerVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Text that compresses like source code: words from a fixed list, picked
/// by a linear congruential generator so every run gets the same bytes.
fn script(seed: u64, len: usize) -> Vec<u8> {
    const WORDS: [&str; 12] = [
        "const", "value", "return", "function", "render", "state", "props", "=>", "{", "}",
        "await", "fetch",
    ];
    let mut state = seed;
    let mut text = Vec::with_capacity(len + 16);
    while text.len() < len {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let word = WORDS[usize::try_from(state >> 60).unwrap() % WORDS.len()];
        text.extend_from_slice(word.as_bytes());
        text.push(if state.trailing_zeros() >= 4 {
            b'\n'
        } else {
            b' '
        });
    }
    text
}

fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .flat_map(|byte| [byte >> 4, byte & 0x0f])
        .map(|nibble| char::from_digit(nibble.into(), 16).unwrap())
        .collect()
}

/// RFC 9842 section 6.2 and the request headers the section 9.3.3 check
/// reads.
fn assert_dictionary_vary(headers: &HeaderMap) {
    let vary = header(headers, "vary").to_ascii_lowercase();
    let vary: Vec<&str> = vary.split(", ").collect();
    for name in [
        "accept-encoding",
        "available-dictionary",
        "sec-fetch-mode",
        "sec-fetch-site",
    ] {
        assert!(vary.contains(&name), "{name} {vary:?}");
    }
}

fn header<'a>(headers: &'a HeaderMap, name: &str) -> &'a str {
    headers
        .get(name)
        .unwrap_or_else(|| panic!("missing {name}"))
        .to_str()
        .unwrap()
}

/// The dictionary content codings of RFC 9842.
#[derive(Clone, Copy)]
enum DeltaCoding {
    Dcz,
    Dcb,
}

impl DeltaCoding {
    fn token(self) -> &'static str {
        match self {
            Self::Dcz => "dcz",
            Self::Dcb => "dcb",
        }
    }
}

/// Decodes a delta with independent decoders after checking its RFC 9842
/// section 4 or 5 header.
fn decode(coding: DeltaCoding, body: &[u8], dictionary: &[u8], dictionary_hash: &[u8]) -> Vec<u8> {
    match coding {
        DeltaCoding::Dcz => {
            let (magic, rest) = body.split_at(8);
            assert_eq!(magic, [0x5e, 0x2a, 0x4d, 0x18, 0x20, 0x00, 0x00, 0x00]);
            let (header_hash, stream) = rest.split_at(32);
            assert_eq!(header_hash, dictionary_hash);
            let mut decoder =
                zstd::stream::read::Decoder::with_ref_prefix(stream, dictionary).unwrap();
            // RFC 9842 section 5: the window must be below 8 MB for a
            // dictionary of at most 6.4 MB, as every dictionary here is.
            // 2^22 is the largest power of two below 8,000,000.
            assert!(dictionary.len() <= 6_400_000);
            decoder.window_log_max(22).unwrap();
            let mut content = Vec::new();
            decoder.read_to_end(&mut content).unwrap();
            content
        }
        DeltaCoding::Dcb => {
            let (magic, rest) = body.split_at(4);
            assert_eq!(magic, [0xff, 0x44, 0x43, 0x42]);
            let (header_hash, stream) = rest.split_at(32);
            assert_eq!(header_hash, dictionary_hash);
            decode_brotli(stream, dictionary)
        }
    }
}

/// Panics unless `stream` is exactly one complete Brotli stream.
fn decode_brotli(stream: &[u8], dictionary: &[u8]) -> Vec<u8> {
    let mut state = BrotliState::new_with_custom_dictionary(
        StandardAlloc::default(),
        StandardAlloc::default(),
        StandardAlloc::default(),
        dictionary.to_vec().into(),
    );
    let mut decoded = Vec::new();
    let mut output_buffer = [0_u8; 4096];
    let mut available_in = stream.len();
    let mut input_offset = 0;
    let mut total_out = 0;
    loop {
        let mut available_out = output_buffer.len();
        let mut output_offset = 0;
        let result = BrotliDecompressStream(
            &mut available_in,
            &mut input_offset,
            stream,
            &mut available_out,
            &mut output_offset,
            &mut output_buffer,
            &mut total_out,
            &mut state,
        );
        decoded.extend_from_slice(&output_buffer[..output_offset]);
        match result {
            BrotliResult::ResultSuccess => break,
            BrotliResult::NeedsMoreOutput => {}
            BrotliResult::NeedsMoreInput => panic!("the Brotli stream is truncated"),
            BrotliResult::ResultFailure => panic!("the Brotli stream is invalid"),
        }
    }
    assert_eq!(available_in, 0, "bytes follow the Brotli stream");
    decoded
}

/// A `dcb` body for the content `a`: the RFC 9842 section 4 header, then an
/// uncompressed Brotli meta-block and an empty last one.
fn dcb_body_of_a(dictionary_hash: &[u8; 32]) -> Vec<u8> {
    let mut body = vec![0xff, 0x44, 0x43, 0x42];
    body.extend_from_slice(dictionary_hash);
    body.extend_from_slice(&[0x0b, 0x00, 0x80, b'a', 0x03]);
    body
}

#[test]
fn a_complete_dcb_body_decodes() {
    let dictionary_hash = [7; 32];
    let body = dcb_body_of_a(&dictionary_hash);
    assert_eq!(
        decode(DeltaCoding::Dcb, &body, b"dictionary", &dictionary_hash),
        b"a"
    );
}

#[test]
#[should_panic(expected = "bytes follow the Brotli stream")]
fn a_dcb_body_with_trailing_bytes_is_refused() {
    let dictionary_hash = [7; 32];
    let mut body = dcb_body_of_a(&dictionary_hash);
    body.push(0);
    decode(DeltaCoding::Dcb, &body, b"dictionary", &dictionary_hash);
}

fn client(version: Version) -> reqwest::Client {
    let builder = reqwest::Client::builder()
        .no_gzip()
        .no_brotli()
        .no_deflate()
        .tls_danger_accept_invalid_certs(true)
        .tls_danger_accept_invalid_hostnames(true);
    match version {
        Version::HTTP_2 => builder.http2_prior_knowledge(),
        _ => builder.http1_only(),
    }
    .build()
    .unwrap()
}

async fn get(
    client: &reqwest::Client,
    url: String,
    headers: &[(&str, String)],
) -> (StatusCode, Version, HeaderMap, Vec<u8>) {
    let mut request = client.get(url);
    for (name, value) in headers {
        request = request.header(*name, value);
    }
    let response = request.send().await.unwrap();
    let status = response.status();
    let version = response.version();
    let headers = response.headers().clone();
    let body = response.bytes().await.unwrap().to_vec();
    (status, version, headers, body)
}

async fn get_h3(
    port: u16,
    path: &str,
    headers: &[(&str, String)],
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let mut tls_config = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoServerVerifier))
        .with_no_client_auth();
    tls_config.alpn_protocols = vec![b"h3".to_vec()];
    let mut endpoint = quinn::Endpoint::client("0.0.0.0:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(tls_config).unwrap(),
    )));
    let connection = endpoint
        .connect(
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)),
            "localhost",
        )
        .unwrap()
        .await
        .unwrap();
    let (mut driver, mut send_request) = h3::client::new(h3_quinn::Connection::new(connection))
        .await
        .unwrap();
    let drive = tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });

    let mut request = http::Request::builder().uri(format!("https://localhost:{port}{path}"));
    for (name, value) in headers {
        request = request.header(*name, value);
    }
    let mut stream = send_request
        .send_request(request.body(()).unwrap())
        .await
        .unwrap();
    stream.finish().await.unwrap();
    let response = stream.recv_response().await.unwrap();
    let mut body = Vec::new();
    while let Some(mut chunk) = stream.recv_data().await.unwrap() {
        while chunk.has_remaining() {
            let segment = chunk.chunk();
            body.extend_from_slice(segment);
            let len = segment.len();
            chunk.advance(len);
        }
    }
    drop(send_request);
    drive.abort();
    endpoint.close(0_u32.into(), b"done");
    (response.status(), response.headers().clone(), body)
}
