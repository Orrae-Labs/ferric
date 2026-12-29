use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::digest::{SHA256, digest};
use ferric_core::listeners::listen_when_released;
use http_body_util::Full;
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper::{Request, Response};
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::histogram::{Histogram, exponential_buckets};
use tokio_util::sync::CancellationToken;

use crate::config::EndpointFormat;
use crate::mutex::ListenerMutexGuard;

/// First wait after a failed `accept`; doubles on each further failure.
const ACCEPT_BACKOFF_MIN: Duration = Duration::from_millis(10);
/// Longest wait between `accept` attempts while they keep failing.
const ACCEPT_BACKOFF_MAX: Duration = Duration::from_secs(1);
/// How long a response in progress can take after another configuration has
/// replaced the one of its connection.
const RELOAD_GRACE_PERIOD: Duration = Duration::from_secs(5);

#[derive(Clone)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct EndpointState {
    pub(crate) registry: Arc<tokio::sync::RwLock<prometheus_client::registry::Registry>>,
    pub(crate) format: EndpointFormat,
    pub(crate) scrapes: ScrapeMetrics,
}

/// The metrics of an endpoint about itself.
#[derive(Clone)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ScrapeMetrics {
    duration: Histogram,
    total: Counter,
    errors: Counter,
}

impl Default for ScrapeMetrics {
    fn default() -> Self {
        Self {
            duration: Histogram::new(exponential_buckets(0.001, 2.0, 14)),
            total: Counter::default(),
            errors: Counter::default(),
        }
    }
}

impl ScrapeMetrics {
    pub(crate) fn register(&self, registry: &mut prometheus_client::registry::Registry) {
        registry.register(
            "ferric_prometheus_scrape_duration_seconds",
            "Duration of Prometheus scrape requests in seconds",
            self.duration.clone(),
        );
        registry.register(
            "ferric_prometheus_scrape",
            "Total number of Prometheus scrape requests",
            self.total.clone(),
        );
        registry.register(
            "ferric_prometheus_scrape_errors",
            "Total number of failed Prometheus scrape requests",
            self.errors.clone(),
        );
    }
}

fn plain_response(status: http::StatusCode, body: &'static [u8]) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from_static(body)));
    *response.status_mut() = status;
    response
}

fn reject_unauthorized(
    request: &Request<Incoming>,
    auth_token: Option<&str>,
) -> Option<Response<Full<Bytes>>> {
    let required_token = auth_token?;

    let challenge = bearer_challenge(request.headers(), required_token)?;
    let mut response = plain_response(http::StatusCode::UNAUTHORIZED, b"Unauthorized");
    response
        .headers_mut()
        .insert(http::header::WWW_AUTHENTICATE, challenge);
    Some(response)
}

/// The challenge for a request without the required token, or `None` when the request has it. It
/// has a parameter, and an error only when the request had a token (RFC 6750 section 3).
fn bearer_challenge(headers: &http::HeaderMap, required_token: &str) -> Option<http::HeaderValue> {
    let token = headers
        .get(http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("Bearer"))
        .map(|(_, token)| token.trim_start_matches(' '));
    let challenge = match token {
        Some(token) if tokens_match(token, required_token) => return None,
        Some(_wrong) => r#"Bearer realm="metrics", error="invalid_token""#,
        None => r#"Bearer realm="metrics""#,
    };
    Some(http::HeaderValue::from_static(challenge))
}

/// Compares digests, which have one length, so that the time tells a client neither how much of
/// its token is right nor how long the required one is.
fn tokens_match(token: &str, required_token: &str) -> bool {
    let [token, required_token] =
        [token, required_token].map(|text| digest(&SHA256, text.as_bytes()));
    verify_slices_are_equal(token.as_ref(), required_token.as_ref()).is_ok()
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) async fn endpoint_listener_fn(
    listen: SocketAddr,
    auth_token: Option<Arc<str>>,
    configuration_token: Arc<CancellationToken>,
    endpoint_state: EndpointState,
    listener_mutex: ListenerMutexGuard,
) -> Result<(), Box<dyn std::error::Error>> {
    let Some(listener) = listen_when_released(listen, &configuration_token).await? else {
        return Ok(());
    };
    ferric_core::log_info!("Prometheus endpoint listening on {}", listen);
    let server = async {
        let mut accept_backoff = ACCEPT_BACKOFF_MIN;
        loop {
            let sock = match listener.accept().await {
                Ok((sock, _)) => {
                    accept_backoff = ACCEPT_BACKOFF_MIN;
                    sock
                }
                Err(err) => {
                    ferric_core::log_warn!(
                        "Prometheus endpoint failed to accept a connection: {err}"
                    );
                    // Errors such as EMFILE repeat until descriptors are freed,
                    // so wait instead of spinning on them.
                    tokio::time::sleep(accept_backoff).await;
                    accept_backoff = accept_backoff.saturating_mul(2).min(ACCEPT_BACKOFF_MAX);
                    continue;
                }
            };

            // Nagle only adds latency here; the connection works either way.
            let _nodelay_is_best_effort = sock.set_nodelay(true);

            let auth_token = auth_token.clone();
            let endpoint_state = endpoint_state.clone();
            let configuration_token = configuration_token.clone();

            tokio::spawn(async move {
                let connection = hyper::server::conn::http1::Builder::new()
                    .timer(hyper_util::rt::TokioTimer::default())
                    .serve_connection(
                        hyper_util::rt::TokioIo::new(sock),
                        service_fn(|request| {
                            request_fn(request, auth_token.clone(), endpoint_state.clone())
                        }),
                    );
                let mut connection = std::pin::pin!(connection);
                // A failed connection affects only that scraper, and the
                // endpoint's own counters already track scrape errors.
                tokio::select! {
                    _ = connection.as_mut() => {}
                    // The connection checks the token of the old configuration.
                    () = configuration_token.cancelled() => {
                        connection.as_mut().graceful_shutdown();
                        let _last_response =
                            tokio::time::timeout(RELOAD_GRACE_PERIOD, connection).await;
                    }
                }
            });
        }
    };

    tokio::select! {
        () = configuration_token.cancelled() => {
            ferric_core::log_info!("Prometheus endpoint shutting down (reload)");
        }
        _ = server => {}
    }

    drop(listener_mutex);

    Ok(())
}

async fn request_fn(
    request: Request<Incoming>,
    auth_token: Option<Arc<str>>,
    endpoint_state: EndpointState,
) -> Result<hyper::Response<Full<Bytes>>, Infallible> {
    if let Some(rejection) = reject_unauthorized(&request, auth_token.as_deref()) {
        return Ok(rejection);
    }

    if request.uri().path() == "/metrics" {
        return Ok(endpoint_fn(endpoint_state).await.unwrap_or_else(|error| {
            ferric_core::log_error!("Prometheus endpoint cannot write the metrics: {error}");
            plain_response(
                http::StatusCode::INTERNAL_SERVER_ERROR,
                b"Internal server error",
            )
        }));
    }

    Ok(plain_response(http::StatusCode::NOT_FOUND, b"Not found"))
}

async fn endpoint_fn(
    EndpointState {
        registry,
        format,
        scrapes,
    }: EndpointState,
) -> anyhow::Result<hyper::Response<Full<Bytes>>> {
    let start = std::time::Instant::now();
    scrapes.total.inc();

    let result = endpoint_inner_fn(registry, format).await;

    let duration = start.elapsed().as_secs_f64();
    scrapes.duration.observe(duration);

    if result.is_err() {
        scrapes.errors.inc();
    }

    result
}

#[inline]
async fn endpoint_inner_fn(
    registry: Arc<tokio::sync::RwLock<prometheus_client::registry::Registry>>,
    format: EndpointFormat,
) -> anyhow::Result<hyper::Response<Full<Bytes>>> {
    match format {
        EndpointFormat::Protobuf { .. } => {
            let buffer = prometheus_client::encoding::prometheus_protobuf::encode_to_vec(
                &*registry.read().await,
            )?;

            Ok(http::Response::builder()
                .status(http::StatusCode::OK)
                .header(
                    http::header::CONTENT_TYPE,
                    "application/vnd.google.protobuf; proto=io.prometheus.client.MetricFamily; encode=delimited",
                )
                .body(Full::new(Bytes::from_owner(buffer)))?)
        }
        EndpointFormat::Text => {
            let mut buffer = String::new();
            prometheus_client::encoding::text::encode(&mut buffer, &*registry.read().await)?;

            Ok(http::Response::builder()
                .status(http::StatusCode::OK)
                .header(
                    http::header::CONTENT_TYPE,
                    "application/openmetrics-text; version=1.0.0; charset=utf-8",
                )
                .body(Full::new(Bytes::from_owner(buffer)))?)
        }
    }
}

#[cfg(test)]
mod tests {
    use ferric_core::listeners::HeldPort;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    fn endpoint_state() -> EndpointState {
        EndpointState {
            registry: Arc::default(),
            format: EndpointFormat::Text,
            scrapes: ScrapeMetrics::default(),
        }
    }

    // Requirement: an endpoint that still waits for its port gives up once
    // another configuration has replaced its own, so the next one can start.
    #[tokio::test]
    async fn a_reload_ends_the_wait_for_a_port() {
        let previous_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = previous_listener.local_addr().unwrap();
        let _held_port = HeldPort::new(address.port());
        let configuration_token = Arc::new(CancellationToken::new());
        let token = Arc::clone(&configuration_token);
        let endpoint = async move {
            endpoint_listener_fn(
                address,
                None,
                token,
                endpoint_state(),
                ListenerMutexGuard::acquire().await,
            )
            .await
            .unwrap();
        };
        let reload = async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            configuration_token.cancel();
        };
        let both = async { tokio::join!(endpoint, reload) };
        let ended = tokio::time::timeout(Duration::from_secs(2), both).await;
        ended.expect("the endpoint still waits");
    }

    // Requirement: a connection does not outlive the configuration whose token
    // it was opened with.
    #[tokio::test]
    async fn a_reload_closes_open_connections() {
        let free_port = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = free_port.local_addr().unwrap();
        drop(free_port);
        let configuration_token = Arc::new(CancellationToken::new());
        let listener_mutex = ListenerMutexGuard::acquire().await;
        let token = Arc::clone(&configuration_token);
        let endpoint = async move {
            endpoint_listener_fn(
                address,
                Some("old".into()),
                token,
                endpoint_state(),
                listener_mutex,
            )
            .await
            .unwrap();
        };
        let client = async move {
            let mut stream = loop {
                match tokio::net::TcpStream::connect(address).await {
                    Ok(stream) => break stream,
                    Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
                }
            };
            stream
                .write_all(b"GET /other HTTP/1.1\r\nHost: a\r\nAuthorization: Bearer old\r\n\r\n")
                .await
                .unwrap();
            let mut response = Vec::new();
            while !response.ends_with(b"Not found") {
                assert_ne!(stream.read_buf(&mut response).await.unwrap(), 0);
            }

            configuration_token.cancel();
            let end = tokio::time::timeout(Duration::from_secs(5), stream.read_u8()).await;
            let error = end.expect("the connection is still open").unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
        };
        tokio::join!(endpoint, client);
    }

    // Requirement: RFC 6750 section 3, the challenge has a parameter after `Bearer`, and
    // `invalid_token` only if the request had a token.
    #[test]
    fn a_refusal_says_what_is_wrong_with_the_token() {
        const NO_TOKEN: Option<&str> = Some(r#"Bearer realm="metrics""#);
        const WRONG_TOKEN: Option<&str> = Some(r#"Bearer realm="metrics", error="invalid_token""#);
        for (authorization, challenge) in [
            (None, NO_TOKEN),
            (Some("Basic dXNlcjpwYXNz"), NO_TOKEN),
            (Some("Bearer wrong"), WRONG_TOKEN),
            (Some("Bearer "), WRONG_TOKEN),
            (Some("Bearer secret"), None),
            // The name of a scheme has no case (RFC 9110 section 11.1).
            (Some("bearer secret"), None),
            (Some("BEARER  secret"), None),
            (Some("bearer SECRET"), WRONG_TOKEN),
            (Some("Bearersecret"), NO_TOKEN),
        ] {
            let headers = authorization
                .map(|value| {
                    let value = http::HeaderValue::from_static(value);
                    (http::header::AUTHORIZATION, value)
                })
                .into_iter()
                .collect();
            let received = bearer_challenge(&headers, "secret");
            let received = received.as_ref().map(|value| value.to_str().unwrap());
            assert_eq!(received, challenge, "{authorization:?}");
        }
    }
}
