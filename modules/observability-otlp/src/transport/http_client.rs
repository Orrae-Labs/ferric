use std::error::Error;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::Response;
use http_body_util::Full;
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};

/// Certificate verifier for `no_verify`: accepts every server certificate
/// and handshake signature.
#[derive(Debug)]
struct NoServerVerifier;

impl ServerCertVerifier for NoServerVerifier {
    #[inline]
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

    #[inline]
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    #[inline]
    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    #[inline]
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::ED25519,
            rustls::SignatureScheme::RSA_PSS_SHA512,
            rustls::SignatureScheme::RSA_PSS_SHA384,
            rustls::SignatureScheme::RSA_PSS_SHA256,
            rustls::SignatureScheme::RSA_PKCS1_SHA512,
            rustls::SignatureScheme::RSA_PKCS1_SHA384,
            rustls::SignatureScheme::RSA_PKCS1_SHA256,
        ]
    }
}

/// HTTPS-or-HTTP connector (HTTP/1.1 and HTTP/2) shared by the HTTP and gRPC
/// transports. `no_verify` skips server certificate verification; otherwise
/// the native root store with `webpki-roots` fallback is used.
///
/// # Errors
///
/// Returns an error when the TLS protocol versions cannot be set up for the
/// crypto provider.
#[inline]
fn build_https_connector(
    no_verify: bool,
) -> Result<HttpsConnector<HttpConnector>, Box<dyn Error + Send + Sync>> {
    let tls_config = if no_verify {
        ferric_tls::builder::client_config_builder()
            .map_err(|e| format!("Failed to build TLS config: {e}"))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoServerVerifier))
            .with_no_client_auth()
    } else {
        let root_store = ferric_tls::config::default_server_roots()?;
        ferric_tls::builder::client_config_builder()
            .map_err(|e| format!("Failed to build TLS config: {e}"))?
            .with_root_certificates(root_store)
            .with_no_client_auth()
    };
    Ok(HttpsConnectorBuilder::new()
        .with_tls_config(tls_config)
        .https_or_http()
        .enable_http1()
        .enable_http2()
        .build())
}

/// Whether the TLS client refused the certificate of the receiver. This is a
/// matter of configuration, so another attempt ends the same.
pub(super) fn is_certificate_refused(error: &(dyn Error + 'static)) -> bool {
    std::iter::successors(Some(error), |&error| {
        // `io::Error::source` skips the error that it was made from.
        let wrapped = error
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::get_ref)
            .map(|wrapped| wrapped as &(dyn Error + 'static));
        wrapped.or_else(|| error.source())
    })
    .any(|error| {
        matches!(
            error.downcast_ref::<rustls::Error>(),
            Some(rustls::Error::InvalidCertificate(_))
        )
    })
}

/// Error produced by [`HyperOtelClient::send`].
#[derive(Debug)]
pub(super) enum ClientError {
    /// The response body exceeded the configured size cap.
    TooLargeResponse,
    /// No response arrived within the client timeout.
    Timeout,
    /// The request failed before a response arrived (connect, TLS, protocol).
    Request(hyper_util::client::legacy::Error),
    /// The response body could not be read.
    Body(Box<dyn Error + Send + Sync>),
}

impl std::fmt::Display for ClientError {
    #[inline]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLargeResponse => write!(f, "OTLP response body exceeds the size cap"),
            Self::Timeout => write!(f, "OTLP request timed out"),
            Self::Request(err) => write!(f, "{err}"),
            Self::Body(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for ClientError {
    #[inline]
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::TooLargeResponse | Self::Timeout => None,
            Self::Request(err) => err.source(),
            Self::Body(err) => err.source(),
        }
    }
}

/// Hyper-based HTTP client shared by all OTLP HTTP signal transports.
///
/// Uses hyper-util + hyper-rustls with the appropriate TLS config for OTLP
/// HTTP exporters: native certificate store with webpki-roots fallback.
#[derive(Clone, Debug)]
pub(super) struct HyperOtelClient {
    inner: Client<HttpsConnector<HttpConnector>, http_body_util::Full<hyper::body::Bytes>>,
    timeout: Duration,
}

impl HyperOtelClient {
    /// Build an HTTP client using hyper-util + hyper-rustls with the
    /// appropriate TLS config for OTLP HTTP exporters.
    ///
    /// # Errors
    ///
    /// Returns an error when the TLS protocol versions cannot be set up for
    /// the crypto provider.
    #[inline]
    pub(super) fn new(no_verify: bool) -> Result<Self, Box<dyn Error + Send + Sync>> {
        let client = Client::builder(hyper_util::rt::TokioExecutor::new())
            .build(build_https_connector(no_verify)?);

        Ok(Self {
            inner: client,
            timeout: Duration::from_secs(10),
        })
    }

    /// Send a request and collect the full response body, capping the body
    /// size at `max_response_size` bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::TooLargeResponse`] when the body exceeds
    /// `max_response_size`, [`ClientError::Timeout`] when no response
    /// arrives in time, [`ClientError::Request`] when the request fails, and
    /// [`ClientError::Body`] when the body cannot be read.
    #[inline]
    pub(super) async fn send(
        &self,
        request: hyper::Request<Full<Bytes>>,
        max_response_size: usize,
    ) -> Result<Response<Bytes>, ClientError> {
        use tokio::time::timeout;

        let fut = self.inner.request(request);
        let resp = timeout(self.timeout, fut)
            .await
            .map_err(|_| ClientError::Timeout)?
            .map_err(ClientError::Request)?;

        let (parts, body) = resp.into_parts();
        let limited = http_body_util::Limited::new(body, max_response_size);
        let body_bytes: Bytes = http_body_util::BodyExt::collect(limited)
            .await
            .map_err(|err| {
                if err
                    .downcast_ref::<http_body_util::LengthLimitError>()
                    .is_some()
                {
                    ClientError::TooLargeResponse
                } else {
                    ClientError::Body(err)
                }
            })?
            .to_bytes();

        Ok(Response::from_parts(parts, body_bytes))
    }
}

/// Build a tonic Channel with matching TLS config for use with OTLP gRPC
/// exporters. Uses native certificate store with webpki-roots fallback.
///
/// # Errors
///
/// Returns an error when the TLS configuration cannot be built.
#[inline]
pub(super) fn build_tonic_channel(
    endpoint: http::Uri,
    no_verify: bool,
) -> Result<tonic::transport::Channel, Box<dyn std::error::Error + Send + Sync>> {
    use tonic::transport::Endpoint;

    let https = build_https_connector(no_verify)?;
    Ok(Endpoint::from(endpoint).connect_with_connector_lazy(https))
}
