//! Background OCSP fetching task owned by the ocsp-stapler module.
//!
//! This file contains the long-running task that periodically fetches and
//! refreshes OCSP responses. Keeping this code in the module crate keeps the
//! types crate lightweight and free of networking/parsing dependencies.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant, SystemTime};

use ferric_observability::{
    CompositeEventSink, LogAttributeValue, LogLevel, Measurement, MetricAttributeValue,
    MetricValue, UnsignedOrFloat,
};
use ferric_ocsp::{CachedResponse, OcspCache, OcspHostMap};
use futures_util::StreamExt;
use futures_util::stream::FuturesUnordered;
use http_body_util::Full;
use hyper::body::Bytes;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use rustls::sign::CertifiedKey;
use rustls_pki_types::CertificateDer;
use tokio::sync::{Semaphore, mpsc};
use tokio_util::sync::CancellationToken;

use crate::cert;
use crate::fetch::{
    FetchError, FetchOutcome, OcspHttpClient, StapledResponse, build_https_connector,
    fetch_ocsp_response, responder_authority,
};
use crate::telemetry::{emit_log, emit_metric};

/// Logging target used by all events emitted from this module.
const LOG_TARGET: &str = "ferric-ocsp-stapler";

const REFRESH_CHECK_INTERVAL: Duration = Duration::from_secs(60);

/// How long a certificate without a user is kept, so that a reload that installs
/// it again finds its response.
const UNUSED_GRACE_PERIOD: Duration = Duration::from_secs(60);

/// How many fetches one responder gets at the same time. Each responder has its
/// own limit, so that a slow one does not delay the fetches from others.
const MAX_FETCHES_PER_RESPONDER: usize = 4;

/// Resolve the metric label for a cert key, falling back to a global scope.
fn host_for_key(host_map: &OcspHostMap, key: &[u8]) -> String {
    host_map
        .read()
        .get(key)
        .cloned()
        .unwrap_or_else(|| "_global".to_string())
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) async fn background_ocsp_task(
    mut receiver: mpsc::UnboundedReceiver<Weak<CertifiedKey>>,
    cache: OcspCache,
    host_map: OcspHostMap,
    cancel_token: CancellationToken,
    event_sink: Arc<CompositeEventSink>,
) {
    let event_sink = &*event_sink;
    let mut tracked_certs: HashMap<Vec<u8>, TrackedCert> = HashMap::new();
    let mut responders = HashMap::new();
    let mut fetches = FuturesUnordered::new();

    // The connector depends only on the build and the system roots, so a
    // failure here does not go away on retry.
    let https_connector = match build_https_connector() {
        Ok(connector) => connector,
        Err(error) => {
            emit_log(
                event_sink,
                LogLevel::Error,
                "OCSP HTTPS initialization failed",
                format!(
                    "Failed to initialize HTTPS for OCSP fetching, so OCSP stapling is disabled: {error}"
                ),
                LOG_TARGET,
                Vec::new(),
            );
            return;
        }
    };

    let client: OcspHttpClient =
        Client::builder(TokioExecutor::new()).build::<_, Full<Bytes>>(https_connector);

    loop {
        tokio::select! {
            () = cancel_token.cancelled() => return,
            () = tokio::time::sleep(REFRESH_CHECK_INTERVAL) => {}
            message = receiver.recv() => match message {
                Some(certified_key) => {
                    register(event_sink, &certified_key, &mut tracked_certs, &mut responders);
                }
                None => return, // channel closed
            },
            Some(fetch) = fetches.next() => {
                finish_fetch(event_sink, fetch, &mut tracked_certs, &cache, &host_map);
            }
        }

        let now = SystemTime::now();
        forget_unneeded(now, &mut tracked_certs, &mut responders, &cache, &host_map);
        for (key, tracked_cert) in &mut tracked_certs {
            if tracked_cert.phase.is_due(now) {
                tracked_cert.phase = Phase::Fetching;
                fetches.push(fetch(
                    client.clone(),
                    key.clone(),
                    tracked_cert.chain.clone(),
                    tracked_cert.responder.clone(),
                ));
            }
        }

        let now = SystemTime::now();
        let stapled_count = cache
            .read()
            .values()
            .flatten()
            .filter(|response| response.current_at(now).is_some())
            .count();
        emit_cache_gauges(event_sink, tracked_certs.len(), stapled_count);
    }
}

struct FinishedFetch {
    /// The certificate leaf bytes.
    key: Vec<u8>,
    /// How long the fetch took, in seconds.
    duration: f64,
    result: Result<FetchOutcome, FetchError>,
}

/// Fetches the response for `chain` when its `responder` has a free place.
async fn fetch(
    client: OcspHttpClient,
    key: Vec<u8>,
    chain: Vec<CertificateDer<'static>>,
    responder: Option<Arc<Semaphore>>,
) -> FinishedFetch {
    let _permit = match &responder {
        // It fails only for a closed semaphore, and nothing closes this one.
        Some(responder) => responder.acquire().await.ok(),
        None => None,
    };
    let start = Instant::now();
    let result = fetch_ocsp_response(&client, &chain).await;
    FinishedFetch {
        key,
        duration: start.elapsed().as_secs_f64(),
        result,
    }
}

/// Caches and reports the result of a fetch, and schedules the next one.
fn finish_fetch(
    event_sink: &CompositeEventSink,
    fetch: FinishedFetch,
    tracked_certs: &mut HashMap<Vec<u8>, TrackedCert>,
    cache: &OcspCache,
    host_map: &OcspHostMap,
) {
    let FinishedFetch {
        key,
        duration,
        result,
    } = fetch;
    let Some(tracked_cert) = tracked_certs.get_mut(&key) else {
        return;
    };
    let cert = &tracked_cert.chain;
    let host = host_for_key(host_map, &key);
    tracked_cert.phase = match result {
        Ok(FetchOutcome::Stapled(StapledResponse {
            response_der,
            next_update,
            refresh_at,
            cert_status,
        })) => {
            report_fetch_success(event_sink, cert, host, duration, next_update, &cert_status);
            cache
                .write()
                .insert(key, Some(CachedResponse::new(response_der, next_update)));
            // An HTTP cache or a slow responder can send a response that is
            // already due for a refresh.
            Phase::Due(refresh_at.max(SystemTime::now() + REFRESH_CHECK_INTERVAL))
        }
        Ok(FetchOutcome::NotApplicable) => {
            report_fetch_skipped(event_sink, cert, host);
            cache.write().insert(key, None);
            Phase::NotApplicable
        }
        Err(error) => {
            report_fetch_error(event_sink, cert, host, duration, &error);
            // Retry later with randomness to avoid refresh storms
            let jitter = rand::random_range(100..=500);
            Phase::Due(SystemTime::now() + Duration::from_secs(jitter))
        }
    };
}

/// Forgets expired certificates, which clients refuse with and without a staple,
/// and those that no TLS provider uses any more.
fn forget_unneeded(
    now: SystemTime,
    tracked_certs: &mut HashMap<Vec<u8>, TrackedCert>,
    responders: &mut HashMap<String, Arc<Semaphore>>,
    cache: &OcspCache,
    host_map: &OcspHostMap,
) {
    let unneeded: Vec<_> = tracked_certs
        .extract_if(|_, tracked_cert| {
            tracked_cert.is_expired_at(now) || tracked_cert.is_abandoned_at(now)
        })
        .collect();
    if unneeded.is_empty() {
        return;
    }
    let mut cache = cache.write();
    let mut host_map = host_map.write();
    for (key, _) in &unneeded {
        cache.remove(key);
        host_map.remove(key);
    }
    drop((cache, host_map, unneeded));
    responders.retain(|_, responder| Arc::strong_count(responder) > 1);
}

struct TrackedCert {
    chain: Vec<CertificateDer<'static>>,
    /// `None` for a certificate that cannot be parsed.
    expires_at: Option<SystemTime>,
    /// Limits the fetches from the responder of the certificate, if it names one.
    responder: Option<Arc<Semaphore>>,
    phase: Phase,
    /// The keys with this certificate that TLS providers got. A reload gives
    /// the same certificate another key.
    users: Vec<Weak<CertifiedKey>>,
    /// Since when a check has found no user.
    unused_since: Option<SystemTime>,
}

impl TrackedCert {
    fn is_expired_at(&self, now: SystemTime) -> bool {
        self.expires_at.is_some_and(|expires_at| expires_at < now)
    }

    fn add_user(&mut self, certified_key: &Weak<CertifiedKey>) {
        if !self.users.iter().any(|user| user.ptr_eq(certified_key)) {
            self.users.push(Weak::clone(certified_key));
        }
    }

    /// Whether the certificate has had no user for `UNUSED_GRACE_PERIOD`.
    fn is_abandoned_at(&mut self, now: SystemTime) -> bool {
        self.users.retain(|user| user.strong_count() > 0);
        if !self.users.is_empty() {
            self.unused_since = None;
            return false;
        }
        *self.unused_since.get_or_insert(now) + UNUSED_GRACE_PERIOD <= now
    }
}

enum Phase {
    /// Fetch once this time has passed.
    Due(SystemTime),
    Fetching,
    /// The chain has no OCSP responder to ask, so it is never fetched again.
    NotApplicable,
}

impl Phase {
    fn is_due(&self, now: SystemTime) -> bool {
        match self {
            Self::Due(due_at) => *due_at <= now,
            Self::Fetching | Self::NotApplicable => false,
        }
    }
}

/// Records that `certified_key` is in use. The first time that its certificate
/// is seen, this starts to track it and schedules an immediate OCSP fetch.
fn register(
    event_sink: &CompositeEventSink,
    certified_key: &Weak<CertifiedKey>,
    tracked_certs: &mut HashMap<Vec<u8>, TrackedCert>,
    responders: &mut HashMap<String, Arc<Semaphore>>,
) {
    // The provider can have replaced it in the meantime.
    let Some(chain) = certified_key.upgrade().map(|key| key.cert.clone()) else {
        return;
    };
    let Some(leaf) = chain.first() else {
        return;
    };
    let slot = match tracked_certs.entry(leaf.to_vec()) {
        Entry::Occupied(mut tracked_cert) => {
            tracked_cert.get_mut().add_user(certified_key);
            return;
        }
        Entry::Vacant(slot) => slot,
    };
    let expires_at = cert::expiry(&chain);
    // Each handshake with a certificate that is still used after its expiry
    // comes here, because `forget_unneeded` leaves nothing in the cache.
    if expires_at.is_some_and(|expires_at| expires_at < SystemTime::now()) {
        return;
    }
    let ident = cert::cert_identifier(&chain);
    emit_log(
        event_sink,
        LogLevel::Debug,
        "OCSP fetch triggered",
        format!("OCSP fetch triggered for certificate {ident}"),
        LOG_TARGET,
        vec![("ferric.ocsp.cert.subject", LogAttributeValue::String(ident))],
    );
    let responder = responder_authority(&chain).map(|authority| {
        let responder = responders
            .entry(authority)
            .or_insert_with(|| Arc::new(Semaphore::new(MAX_FETCHES_PER_RESPONDER)));
        Arc::clone(responder)
    });
    // A time in the past makes the next refresh check fetch it.
    slot.insert(TrackedCert {
        expires_at,
        chain,
        responder,
        phase: Phase::Due(SystemTime::now() - Duration::from_secs(1)),
        users: vec![Weak::clone(certified_key)],
        unused_since: None,
    });
}

/// Logs a cached OCSP response and records the fetch count and duration.
fn report_fetch_success(
    event_sink: &CompositeEventSink,
    cert: &[CertificateDer<'static>],
    host: String,
    duration: f64,
    next_update: SystemTime,
    cert_status: &rasn_ocsp::CertStatus,
) {
    let cert_status_str = match cert_status {
        rasn_ocsp::CertStatus::Good => "good",
        rasn_ocsp::CertStatus::Revoked(_) => "revoked",
        rasn_ocsp::CertStatus::Unknown(()) => "unknown",
    };
    let ident = cert::cert_identifier(cert);
    // Saturates for a next-update time past year 292 billion, which no real
    // OCSP response carries.
    let next_update_ts = i64::try_from(
        next_update
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
    )
    .unwrap_or(i64::MAX);
    let primary_san = cert::primary_san(cert);
    let primary_san_formatted = primary_san
        .as_ref()
        .map_or_default(|san| format!(" ({san})"));
    let message = format!(
        "OCSP response cached for {ident}{primary_san_formatted}, valid until {}",
        chrono::DateTime::<chrono::Utc>::from(next_update).format("%Y-%m-%d %H:%M:%S")
    );

    let mut log_attributes = vec![
        ("ferric.ocsp.cert.subject", LogAttributeValue::String(ident)),
        (
            "ferric.ocsp.next_update",
            LogAttributeValue::I64(next_update_ts),
        ),
        (
            "ferric.ocsp.cert.status",
            LogAttributeValue::StaticStr(cert_status_str),
        ),
    ];
    if let Some(san) = primary_san {
        log_attributes.push((
            "ferric.ocsp.cert.primary_san",
            LogAttributeValue::String(san),
        ));
    }
    emit_log(
        event_sink,
        LogLevel::Info,
        "OCSP response cached",
        message,
        LOG_TARGET,
        log_attributes,
    );
    emit_fetch_count(event_sink, "success", host.clone(), Some(cert_status_str));
    emit_fetch_duration(event_sink, duration, host);
}

/// Logs that a chain has no usable OCSP responder and records the skipped fetch.
fn report_fetch_skipped(
    event_sink: &CompositeEventSink,
    cert: &[CertificateDer<'static>],
    host: String,
) {
    let ident = cert::cert_identifier(cert);
    emit_log(
        event_sink,
        LogLevel::Debug,
        "OCSP stapling skipped",
        format!(
            "OCSP stapling skipped — \
             no OCSP URL or incomplete chain in certificate {ident}"
        ),
        LOG_TARGET,
        vec![
            ("ferric.ocsp.cert.subject", LogAttributeValue::String(ident)),
            (
                "ferric.ocsp.reason",
                LogAttributeValue::StaticStr("no_ocsp_url_or_incomplete_chain"),
            ),
        ],
    );
    emit_fetch_count(event_sink, "skipped", host, None);
}

/// Logs a failed OCSP fetch and records the fetch count and duration.
fn report_fetch_error(
    event_sink: &CompositeEventSink,
    cert: &[CertificateDer<'static>],
    host: String,
    duration: f64,
    error: &FetchError,
) {
    let ident = cert::cert_identifier(cert);
    emit_log(
        event_sink,
        LogLevel::Warn,
        "OCSP fetch failed",
        format!("OCSP fetch failed for {ident}: {error}"),
        LOG_TARGET,
        vec![
            ("ferric.ocsp.cert.subject", LogAttributeValue::String(ident)),
            (
                "error.message",
                LogAttributeValue::String(error.to_string()),
            ),
        ],
    );
    emit_fetch_count(event_sink, "error", host.clone(), None);
    emit_fetch_duration(event_sink, duration, host);
}

fn emit_fetch_count(
    event_sink: &CompositeEventSink,
    status: &'static str,
    host: String,
    cert_status: Option<&'static str>,
) {
    let mut attributes = vec![
        (
            "ferric.ocsp.status",
            MetricAttributeValue::StaticStr(status),
        ),
        ("ferric.host", MetricAttributeValue::String(host)),
    ];
    if let Some(cert_status) = cert_status {
        attributes.push((
            "ferric.ocsp.cert.status",
            MetricAttributeValue::StaticStr(cert_status),
        ));
    }
    emit_metric(
        event_sink,
        "ferric.ocsp.fetches_total",
        Measurement::Counter(UnsignedOrFloat::U64(1)),
        Some("{fetch}"),
        Some("Total OCSP fetch attempts"),
        attributes,
    );
}

fn emit_fetch_duration(event_sink: &CompositeEventSink, duration: f64, host: String) {
    emit_metric(
        event_sink,
        "ferric.ocsp.fetch_duration_seconds",
        Measurement::Histogram {
            buckets: None,
            sample: UnsignedOrFloat::F64(duration),
        },
        Some("s"),
        Some("Time to fetch OCSP response"),
        vec![("ferric.host", MetricAttributeValue::String(host))],
    );
}

fn emit_cache_gauges(
    event_sink: &CompositeEventSink,
    tracked_cert_count: usize,
    stapled_count: usize,
) {
    emit_metric(
        event_sink,
        "ferric.ocsp.cached_certificates",
        Measurement::Gauge(MetricValue::U64(
            u64::try_from(tracked_cert_count).unwrap_or(u64::MAX),
        )),
        Some("{certificate}"),
        Some("Number of certificates in OCSP cache"),
        vec![],
    );
    emit_metric(
        event_sink,
        "ferric.ocsp.certificates_with_stapling",
        Measurement::Gauge(MetricValue::U64(
            u64::try_from(stapled_count).unwrap_or(u64::MAX),
        )),
        Some("{certificate}"),
        Some("Number of certificates with valid OCSP stapling"),
        vec![],
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::CertIdHash;
    use crate::test_pki::{Entry, TestPki};
    use rustls::sign::{Signer, SigningKey};
    use rustls::{SignatureAlgorithm, SignatureScheme};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[derive(Debug)]
    struct UnusedKey;

    impl SigningKey for UnusedKey {
        fn choose_scheme(&self, _offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
            None
        }

        fn algorithm(&self) -> SignatureAlgorithm {
            SignatureAlgorithm::ECDSA
        }
    }

    fn certified_key(chain: Vec<CertificateDer<'static>>) -> Arc<CertifiedKey> {
        Arc::new(CertifiedKey::new(chain, Arc::new(UnusedKey)))
    }

    fn leaf_and_issuer(pki: &TestPki) -> Vec<CertificateDer<'static>> {
        [&pki.leaf, &pki.issuer]
            .map(|certificate| CertificateDer::from(rasn::der::encode(certificate).unwrap()))
            .to_vec()
    }

    // Requirement: nothing is kept for a certificate after its expiry, and a
    // certificate that still can be in use stays.
    #[test]
    fn an_expired_certificate_is_forgotten() {
        let event_sink = CompositeEventSink::new(Vec::new());
        let now = SystemTime::now();
        let hour = Duration::from_hours(1);
        let (mut tracked_certs, mut responders) = (HashMap::new(), HashMap::new());
        let (cache, host_map) = (OcspCache::default(), OcspHostMap::default());

        let pki = TestPki::new();
        let (_, short_lived) = pki.delegate(now - hour, now + hour);
        let short_lived = CertificateDer::from(rasn::der::encode(&short_lived).unwrap());
        let long_lived = leaf_and_issuer(&pki);
        let long_lived_key = long_lived.first().unwrap().to_vec();
        let certified_keys = [vec![short_lived], long_lived].map(certified_key);
        for certified_key in &certified_keys {
            let key = certified_key.cert.first().unwrap().to_vec();
            register(
                &event_sink,
                &Arc::downgrade(certified_key),
                &mut tracked_certs,
                &mut responders,
            );
            cache.write().insert(key.clone(), None);
            host_map.write().insert(key, "example.com".to_string());
        }

        for (now, kept) in [(now, 2), (now + 2 * hour, 1)] {
            forget_unneeded(now, &mut tracked_certs, &mut responders, &cache, &host_map);
            assert_eq!(tracked_certs.len(), kept);
            assert_eq!(cache.read().len(), kept);
            assert_eq!(host_map.read().len(), kept);
        }
        assert!(tracked_certs.contains_key(&long_lived_key));
        assert_eq!(responders.len(), 1);

        let (_, expired) = pki.delegate(now - 2 * hour, now - hour);
        let expired = CertificateDer::from(rasn::der::encode(&expired).unwrap());
        register(
            &event_sink,
            &Arc::downgrade(&certified_key(vec![expired])),
            &mut tracked_certs,
            &mut responders,
        );
        assert_eq!(tracked_certs.len(), 1);
    }

    // Requirement: a replaced certificate is not refreshed until it expires, but
    // one that a reload installs again keeps its response.
    #[test]
    fn a_certificate_without_a_user_is_forgotten() {
        let event_sink = CompositeEventSink::new(Vec::new());
        let start = SystemTime::now();
        let minute = Duration::from_mins(1);
        let (mut tracked_certs, mut responders) = (HashMap::new(), HashMap::new());
        let (cache, host_map) = (OcspCache::default(), OcspHostMap::default());
        let chain = leaf_and_issuer(&TestPki::new());
        cache.write().insert(chain.first().unwrap().to_vec(), None);

        let mut in_use = certified_key(chain.clone());
        register(
            &event_sink,
            &Arc::downgrade(&in_use),
            &mut tracked_certs,
            &mut responders,
        );
        let mut is_tracked_at = |tracked_certs: &mut HashMap<_, _>, now| {
            forget_unneeded(now, tracked_certs, &mut responders, &cache, &host_map);
            assert_eq!(tracked_certs.len(), cache.read().len());
            !tracked_certs.is_empty()
        };
        assert!(is_tracked_at(&mut tracked_certs, start + 10 * minute));

        // A reload replaces the key object.
        in_use = certified_key(chain);
        assert!(is_tracked_at(&mut tracked_certs, start + 20 * minute));
        register(
            &event_sink,
            &Arc::downgrade(&in_use),
            &mut tracked_certs,
            &mut HashMap::new(),
        );
        assert!(is_tracked_at(&mut tracked_certs, start + 30 * minute));

        drop(in_use);
        assert!(is_tracked_at(&mut tracked_certs, start + 40 * minute));
        assert!(!is_tracked_at(&mut tracked_certs, start + 41 * minute));
    }

    // Requirement: a response that is due for a refresh when it arrives does
    // not make Ferric ask again and again.
    #[tokio::test]
    async fn an_old_response_is_not_refreshed_at_once() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let pki = TestPki::with_responder(&url);
        let (sender, receiver) = mpsc::unbounded_channel();
        let in_use = certified_key(leaf_and_issuer(&pki));
        sender.send(Arc::downgrade(&in_use)).unwrap();
        let cache = OcspCache::default();
        let task = tokio::spawn(background_ocsp_task(
            receiver,
            Arc::clone(&cache),
            OcspHostMap::default(),
            CancellationToken::new(),
            Arc::new(CompositeEventSink::new(Vec::new())),
        ));

        let mut requests = 0;
        let responder = async {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                requests += 1;
                assert_ne!(stream.read(&mut [0; 4096]).await.unwrap(), 0);
                let entry = Entry {
                    hash: CertIdHash::Sha256,
                    age: Duration::from_mins(55),
                    ..Entry::good(&pki.leaf)
                };
                let body = pki.response(&[entry], SystemTime::now());
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                stream.write_all(head.as_bytes()).await.unwrap();
                stream.write_all(&body).await.unwrap();
            }
        };
        assert!(
            tokio::time::timeout(Duration::from_secs(2), responder)
                .await
                .is_err()
        );
        assert_eq!(cache.read().values().flatten().count(), 1);
        assert_eq!(requests, 1);
        task.abort();
    }

    // Requirement: a responder that never answers does not delay the responses
    // for certificates of other responders, also when it has more certificates
    // than one responder gets fetches.
    #[tokio::test]
    async fn a_hanging_responder_does_not_delay_others() {
        // The system accepts connections for it, but nothing answers them.
        let hanging = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let working = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let [hanging_url, working_url] = [&hanging, &working]
            .map(|listener| format!("http://{}", listener.local_addr().unwrap()));

        let pki = TestPki::with_responder(&working_url);
        let chain = leaf_and_issuer(&pki);
        let responder = tokio::spawn(async move {
            let (mut stream, _) = working.accept().await.unwrap();
            assert_ne!(stream.read(&mut [0; 4096]).await.unwrap(), 0);
            let entry = Entry {
                hash: CertIdHash::Sha256,
                ..Entry::good(&pki.leaf)
            };
            let body = pki.response(&[entry], SystemTime::now());
            let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
            stream.write_all(head.as_bytes()).await.unwrap();
            stream.write_all(&body).await.unwrap();
        });

        let (sender, receiver) = mpsc::unbounded_channel();
        let key = chain.first().unwrap().to_vec();
        let in_use: Vec<_> = (0..=MAX_FETCHES_PER_RESPONDER)
            .map(|_| leaf_and_issuer(&TestPki::with_responder(&hanging_url)))
            .chain([chain])
            .map(certified_key)
            .collect();
        for certified_key in &in_use {
            sender.send(Arc::downgrade(certified_key)).unwrap();
        }

        let cache = OcspCache::default();
        let task = tokio::spawn(background_ocsp_task(
            receiver,
            Arc::clone(&cache),
            OcspHostMap::default(),
            CancellationToken::new(),
            Arc::new(CompositeEventSink::new(Vec::new())),
        ));
        // Shorter than the timeout of a single fetch.
        tokio::time::timeout(Duration::from_secs(10), async {
            while !cache.read().contains_key(&key) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert!(cache.read().get(&key).unwrap().is_some());
        assert_eq!(cache.read().len(), 1);
        task.abort();
        responder.await.unwrap();
    }
}
