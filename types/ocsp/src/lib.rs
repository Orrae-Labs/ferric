//! OCSP stapling support for Ferric TLS servers.
//!
//! This crate provides:
//! - `OcspStapler`: a `ResolvesServerCert` wrapper that attaches OCSP responses
//! - `OcspServiceHandle`: shared handle to the background OCSP fetching service
//! - `take_ocsp_startup_state()`: consume startup pieces so a module can spawn the background task
//! - `get_service_handle()`: global accessor for TLS providers
//!
//! # Architecture
//!
//! A single background task runs in a module-owned runtime (the `ocsp-stapler`
//! module owns the task and its heavy dependencies). The task fetches OCSP
//! responses over HTTPS and caches them. TLS providers wrap their certificate
//! resolver with `OcspStapler`, which intercepts `resolve()` calls and attaches
//! stapled responses from the cache.
//!
//! # Usage
//!
//! 1. Configure an event sink with `set_event_sink(...)` before startup so stapling metrics can be emitted.
//! 2. The `ocsp-stapler` module should call `take_ocsp_startup_state()` during its `ModuleLoader` startup
//!    and spawn the returned receiver task on the module's runtime.
//! 3. In your TLS provider, call `get_service_handle()` and wrap your resolver:
//!    ```ignore
//!    let handle = ferric_ocsp::get_service_handle();
//!    config.cert_resolver = Arc::new(OcspStapler::new(inner_resolver, &handle));
//!    ```

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::sync::{Arc, Weak};
use std::time::SystemTime;

use ferric_observability::{
    CompositeEventSink, Event, Measurement, MetricAttributeValue, MetricEvent, UnsignedOrFloat,
};
use parking_lot::RwLock;
use rasn::types::Oid;
use rustls::pki_types::CertificateDer;
use rustls::server::{ClientHello, ResolvedServerCert, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// An OCSP response that may be stapled until its `nextUpdate`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedResponse {
    response_der: Vec<u8>,
    next_update: SystemTime,
}

impl CachedResponse {
    #[must_use]
    pub const fn new(response_der: Vec<u8>, next_update: SystemTime) -> Self {
        Self {
            response_der,
            next_update,
        }
    }

    /// The response DER, or `None` when `nextUpdate` is before `now`. TLS
    /// clients reject such a response as stale (RFC 9919 section 5).
    #[must_use]
    pub fn current_at(&self, now: SystemTime) -> Option<&[u8]> {
        (now <= self.next_update).then_some(self.response_der.as_slice())
    }
}

/// Maps certificate leaf bytes to the OCSP response to staple. `None` marks
/// a certificate that has no usable OCSP responder, so `OcspStapler` does not
/// queue it for another fetch.
pub type OcspCache = Arc<RwLock<HashMap<Vec<u8>, Option<CachedResponse>>>>;

/// Maps certificate leaf bytes to hostname for per-host OCSP metrics.
pub type OcspHostMap = Arc<RwLock<HashMap<Vec<u8>, String>>>;

/// Error returned when `take_ocsp_startup_state` is called more than once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlreadyInitialized;

impl std::fmt::Display for AlreadyInitialized {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "OCSP service already initialized")
    }
}

impl std::error::Error for AlreadyInitialized {}

/// The channel is created on first access, so certs can be queued via the
/// sender before `take_ocsp_startup_state` hands the receiver to the
/// background task.
struct GlobalState {
    sender: mpsc::UnboundedSender<Weak<CertifiedKey>>,
    receiver: parking_lot::Mutex<Option<mpsc::UnboundedReceiver<Weak<CertifiedKey>>>>,
    cache: OcspCache,
    host_map: OcspHostMap,
    cancel_token: CancellationToken,
    event_sink: parking_lot::RwLock<Option<Arc<CompositeEventSink>>>,
}

static GLOBAL_STATE: std::sync::OnceLock<GlobalState> = std::sync::OnceLock::new();

fn get_or_init_global() -> &'static GlobalState {
    GLOBAL_STATE.get_or_init(|| {
        let (sender, receiver) = mpsc::unbounded_channel();
        GlobalState {
            sender,
            receiver: parking_lot::Mutex::new(Some(receiver)),
            cache: Arc::new(RwLock::new(HashMap::new())),
            host_map: Arc::new(RwLock::new(HashMap::new())),
            cancel_token: CancellationToken::new(),
            event_sink: parking_lot::RwLock::new(None),
        }
    })
}

/// Set the event sink that `OcspStapler` reports stapled responses to.
pub fn set_event_sink(event_sink: Arc<CompositeEventSink>) {
    let state = get_or_init_global();
    *state.event_sink.write() = Some(event_sink);
}

/// What the OCSP background task needs to start.
pub struct OcspStartupState {
    /// Certificates queued for OCSP fetching. Each one is in use for as long as
    /// a TLS provider holds it.
    pub receiver: mpsc::UnboundedReceiver<Weak<CertifiedKey>>,
    /// Shared OCSP response cache.
    pub cache: OcspCache,
    /// Hostname per certificate, for per-host metrics.
    pub host_map: OcspHostMap,
    /// Cancelled when the service shuts down.
    pub cancel_token: CancellationToken,
}

/// Take the startup pieces required to spawn the OCSP background task.
///
/// Another crate (e.g. the ocsp-stapler module) calls this. It consumes the
/// receiver, so the caller is responsible for spawning the background task.
///
/// # Errors
///
/// Returns `AlreadyInitialized` if the receiver was already taken (the
/// service is already running).
pub fn take_ocsp_startup_state() -> Result<OcspStartupState, AlreadyInitialized> {
    let state = get_or_init_global();
    let receiver = state.receiver.lock().take().ok_or(AlreadyInitialized)?;
    Ok(OcspStartupState {
        receiver,
        cache: state.cache.clone(),
        host_map: state.host_map.clone(),
        cancel_token: state.cancel_token.clone(),
    })
}

/// Get the global `OcspServiceHandle`.
///
/// The channel and cache are created on first access. Certs can be queued
/// via the returned handle before `take_ocsp_startup_state` hands the
/// receiver to the background task.
#[must_use]
pub fn get_service_handle() -> OcspServiceHandle {
    let state = get_or_init_global();
    OcspServiceHandle {
        sender: state.sender.clone(),
        cache: state.cache.clone(),
        host_map: state.host_map.clone(),
    }
}

/// Cheap to clone (`Arc`-backed channels and locks).
#[derive(Clone)]
pub struct OcspServiceHandle {
    sender: mpsc::UnboundedSender<Weak<CertifiedKey>>,
    cache: OcspCache,
    host_map: OcspHostMap,
}

impl OcspServiceHandle {
    /// Sends a certificate to the background task, which keeps its response fresh
    /// for as long as something holds `certified_key`. `hostname` is for the
    /// per-host OCSP metrics.
    pub fn preload(&self, certified_key: &Arc<CertifiedKey>, hostname: String) {
        if let Some(leaf) = certified_key.cert.first() {
            self.host_map.write().insert(leaf.to_vec(), hostname);
            // A send fails only after the background task has stopped.
            let _service_stopped = self.sender.send(Arc::downgrade(certified_key));
        }
    }
}

/// Prepares stapling for a certificate that a TLS provider installed for `host`.
///
/// With a `handle`, this starts to fetch the OCSP response, so that it does not
/// wait for the first handshake. Without one, stapling is off, and a certificate
/// that needs it is reported. The provider has to resolve handshakes to this
/// `certified_key`, because the response is refreshed only while it exists.
pub fn on_certificate_installed(
    handle: Option<&OcspServiceHandle>,
    host: &str,
    certified_key: &Arc<CertifiedKey>,
) {
    if let Some(handle) = handle {
        handle.preload(certified_key, host.to_string());
    } else if certified_key.cert.first().is_some_and(requires_stapling) {
        ferric_core::log_warn!(
            "The certificate for \"{host}\" has the OCSP Must-Staple extension, but OCSP stapling \
             is off, so clients can refuse it. Remove `ocsp false` from its TLS configuration."
        );
    }
}

/// Whether the certificate promises a stapled OCSP response with the TLS
/// feature `status_request` (RFC 7633).
fn requires_stapling(certificate: &CertificateDer<'_>) -> bool {
    const TLS_FEATURE: &Oid = rasn::oid!("1.3.6.1.5.5.7.1.24");
    const STATUS_REQUEST: u16 = 5;

    let Ok(certificate) = rasn::der::decode::<rasn_pkix::Certificate>(certificate) else {
        return false;
    };
    certificate
        .tbs_certificate
        .extensions
        .iter()
        .flat_map(|extensions| extensions.iter())
        .filter(|extension| extension.extn_id == *TLS_FEATURE)
        .filter_map(|extension| rasn::der::decode::<Vec<u16>>(&extension.extn_value).ok())
        .any(|features| features.contains(&STATUS_REQUEST))
}

/// Wraps an inner `ResolvesServerCert` and attaches OCSP responses from the
/// shared cache.
///
/// On the first `resolve()` call for a given certificate, the original key is
/// returned and a fetch is triggered in the background. Subsequent calls
/// return the key with the OCSP response attached while it is current.
pub struct OcspStapler {
    inner: Arc<dyn ResolvesServerCert>,
    cache: OcspCache,
    sender: mpsc::UnboundedSender<Weak<CertifiedKey>>,
    host_map: OcspHostMap,
}

impl std::fmt::Debug for OcspStapler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OcspStapler")
            .field("inner", &"<dyn ResolvesServerCert>")
            .finish()
    }
}

impl OcspStapler {
    /// Create a new `OcspStapler` wrapping `inner`.
    pub fn new(inner: Arc<dyn ResolvesServerCert>, handle: &OcspServiceHandle) -> Self {
        Self {
            inner,
            cache: handle.cache.clone(),
            sender: handle.sender.clone(),
            host_map: handle.host_map.clone(),
        }
    }

    /// Attaches the cached OCSP response for `original_key` if it is current at
    /// `now`, and queues a fetch for a certificate that is not in the cache.
    fn staple(&self, mut original_key: Arc<CertifiedKey>, now: SystemTime) -> Arc<CertifiedKey> {
        let Some(leaf) = original_key.cert.first() else {
            return original_key;
        };
        let leaf_bytes: &[u8] = leaf.as_ref();

        // parking_lot::RwLock is safe to call from any thread (including
        // zincio primary threads).
        let cached = self.cache.read();
        let Some(entry) = cached.get(leaf_bytes) else {
            drop(cached);
            // A send fails only after the background task has stopped.
            let _service_stopped = self.sender.send(Arc::downgrade(&original_key));
            return original_key;
        };
        let ocsp = entry
            .as_ref()
            .and_then(|response| response.current_at(now))
            .map(<[u8]>::to_vec);
        drop(cached);
        let Some(ocsp) = ocsp else {
            return original_key;
        };

        if let Some(event_sink) = get_or_init_global().event_sink.read().as_ref() {
            let host = self
                .host_map
                .read()
                .get(leaf_bytes)
                .cloned()
                .unwrap_or_else(|| "_global".to_string());
            event_sink.emit(Event::Metric(MetricEvent {
                name: "ferric.ocsp.stapling.hit_total",
                attributes: vec![("ferric.host", MetricAttributeValue::String(host))],
                measurement: Measurement::Counter(UnsignedOrFloat::U64(1)),
                unit: Some("{hit}"),
                description: Some("OCSP responses served to clients"),
                trace_context: None,
            }));
        }

        Arc::make_mut(&mut original_key).ocsp = Some(ocsp);
        original_key
    }
}

impl ResolvesServerCert for OcspStapler {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let original_key = self.inner.resolve(client_hello)?;
        Some(self.staple(original_key, SystemTime::now()))
    }

    fn resolve_path(&self, client_hello: ClientHello<'_>) -> Option<ResolvedServerCert> {
        let resolved = self.inner.resolve_path(client_hello)?;
        Some(ResolvedServerCert {
            certified_key: self.staple(resolved.certified_key, SystemTime::now()),
            ..resolved
        })
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use rustls::sign::{Signer, SigningKey};
    use rustls::{SignatureAlgorithm, SignatureScheme};

    use super::*;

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

    #[derive(Debug)]
    struct NoCertificate;

    impl ResolvesServerCert for NoCertificate {
        fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
            None
        }
    }

    fn certified_key(leaf: &[u8]) -> Arc<CertifiedKey> {
        Arc::new(CertifiedKey::new(
            vec![CertificateDer::from(leaf.to_vec())],
            Arc::new(UnusedKey),
        ))
    }

    fn handle(
        cache: HashMap<Vec<u8>, Option<CachedResponse>>,
    ) -> (
        OcspServiceHandle,
        mpsc::UnboundedReceiver<Weak<CertifiedKey>>,
    ) {
        let (sender, receiver) = mpsc::unbounded_channel();
        let handle = OcspServiceHandle {
            sender,
            cache: Arc::new(RwLock::new(cache)),
            host_map: OcspHostMap::default(),
        };
        (handle, receiver)
    }

    // Requirement (RFC 9919 section 5): a response is stale once the current
    // time is later than its nextUpdate, so it is stapled up to that time and
    // not after it, also when no fresh response could be fetched.
    #[test]
    fn a_response_is_stapled_until_its_next_update() {
        let next_update = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let response = CachedResponse::new(b"response".to_vec(), next_update);
        let (handle, mut receiver) = handle(HashMap::from([(b"leaf".to_vec(), Some(response))]));
        let stapler = OcspStapler::new(Arc::new(NoCertificate), &handle);

        for (now, stapled) in [
            (next_update, Some(b"response".to_vec())),
            (next_update + Duration::from_secs(1), None),
        ] {
            assert_eq!(stapler.staple(certified_key(b"leaf"), now).ocsp, stapled);
        }
        // The background task already refreshes this certificate.
        assert!(receiver.try_recv().is_err());
    }

    // Requirement: the response of an installed certificate is fetched before a
    // handshake asks for it.
    #[test]
    fn an_installed_certificate_is_queued() {
        let (handle, mut receiver) = handle(HashMap::new());
        let certified_key = certified_key(b"leaf");

        on_certificate_installed(Some(&handle), "example.com", &certified_key);
        let queued = receiver.try_recv().unwrap();
        assert!(Arc::ptr_eq(&queued.upgrade().unwrap(), &certified_key));
        assert_eq!(
            handle.host_map.read().get(b"leaf".as_slice()).unwrap(),
            "example.com"
        );
    }

    // Requirement (RFC 7633 section 4.2.3): a server certificate with the
    // feature status_request (5) has to be used with a stapled response. The
    // extension content is a DER SEQUENCE OF INTEGER.
    #[test]
    fn the_must_staple_extension_is_found() {
        for (features, required) in [
            (Some(vec![0x30, 3, 2, 1, 5]), true),
            (Some(vec![0x30, 6, 2, 1, 17, 2, 1, 5]), true),
            (Some(vec![0x30, 3, 2, 1, 17]), false),
            (Some(vec![0x30, 0]), false),
            (None, false),
        ] {
            let mut params = rcgen::CertificateParams::default();
            params
                .custom_extensions
                .extend(features.clone().map(|content| {
                    rcgen::CustomExtension::from_oid_content(&[1, 3, 6, 1, 5, 5, 7, 1, 24], content)
                }));
            let key = rcgen::KeyPair::generate().unwrap();
            let certificate = params.self_signed(&key).unwrap();
            assert_eq!(
                requires_stapling(certificate.der()),
                required,
                "{features:?}"
            );
        }
    }

    #[test]
    fn only_an_unknown_certificate_is_queued() {
        let (handle, mut receiver) = handle(HashMap::from([(b"no responder".to_vec(), None)]));
        let stapler = OcspStapler::new(Arc::new(NoCertificate), &handle);
        let now = SystemTime::UNIX_EPOCH;

        assert_eq!(
            stapler.staple(certified_key(b"no responder"), now).ocsp,
            None
        );
        assert!(receiver.try_recv().is_err());
        let new = certified_key(b"new");
        assert_eq!(stapler.staple(Arc::clone(&new), now).ocsp, None);
        let queued = receiver.try_recv().unwrap();
        assert!(Arc::ptr_eq(&queued.upgrade().unwrap(), &new));
    }
}
