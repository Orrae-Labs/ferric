//! Merkle Tree Certificates (draft-ietf-plants-merkle-tree-certs-09) next to the ordinary
//! certificate of a host.
//!
//! The CA issues a standalone certificate with the order. The smaller landmark-relative one
//! follows later, at the URL of a `Link` with the relation `acme-optional-alternate`.

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use ferric_core::config::ServerConfigurationBlock;
use ferric_observability::{CompositeEventSink, LogAttributeValue, LogLevel};
use ferric_tls::certification_path::{CertificationPath, CertificationPathError};
use ferric_tls::merkle_tree::{issuer_id, standalone_properties};
use ferric_tls::negotiation::NegotiatedCertificate;
use instant_acme::OptionalAlternate;
use rustls::sign::{CertifiedKey, SigningKey};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

use crate::cache::{CertificateCacheData, Landmark, get_certificate_cache_key};
use crate::config::{
    AcmeConfig, AcmeConfigError, AcmeProviderConfig, CertKeySpec, NonRsaAlgorithm,
};
use crate::emit_log;

/// The paths of a host that only clients get which request their trust anchors, the preferred one
/// first.
pub type NegotiatedLock = Arc<parking_lot::RwLock<Arc<[NegotiatedCertificate]>>>;

/// The delay before the next request for a landmark-relative certificate, if the CA gives none.
const DEFAULT_LANDMARK_DELAY: Duration = Duration::from_mins(10);
const MIN_LANDMARK_DELAY: Duration = Duration::from_mins(1);
const MAX_LANDMARK_DELAY: Duration = Duration::from_hours(24);
const LANDMARK_TIMEOUT: Duration = Duration::from_mins(1);

/// A `merkle_tree` block.
#[derive(Clone)]
pub struct MerkleTreeConfig {
    pub provider: AcmeProviderConfig,
    pub cert_key: CertKeySpec,
}

impl MerkleTreeConfig {
    /// Reads the `merkle_tree` block of `config`, if there is one. Without a `directory` in it,
    /// the CA and the account are those of `primary`.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`AcmeProviderConfig::from_block`], and one for an invalid key.
    pub fn from_config(
        config: &ServerConfigurationBlock,
        primary: &AcmeProviderConfig,
    ) -> Result<Option<Self>, AcmeConfigError> {
        let entry = config
            .directives
            .get("merkle_tree")
            .and_then(|entries| entries.last());
        entry
            .map(|entry| {
                let empty = ServerConfigurationBlock::default();
                Self::from_block(entry.children.as_ref().unwrap_or(&empty), primary)
            })
            .transpose()
    }

    pub(crate) fn from_block(
        block: &ServerConfigurationBlock,
        primary: &AcmeProviderConfig,
    ) -> Result<Self, AcmeConfigError> {
        let mut provider = AcmeProviderConfig::from_block(block, &primary.contact)?;
        if !block.directives.contains_key("directory") {
            provider.directory.clone_from(&primary.directory);
            provider.eab_key = provider.eab_key.or_else(|| primary.eab_key.clone());
        }
        let has_key = ["key_algo", "key_size"].map(|name| block.directives.contains_key(name));
        let cert_key = if has_key.contains(&true) {
            crate::config::parse_cert_key_spec(block).map_err(AcmeConfigError::CertKey)?
        } else {
            // The only key that Let's Encrypt puts into these certificates.
            CertKeySpec::NonRsa(NonRsaAlgorithm::MlDsa44)
        };
        Ok(Self { provider, cert_key })
    }
}

/// What an [`AcmeConfig`] for a Merkle Tree Certificate has in addition.
#[derive(Default)]
pub struct MerkleTreeState {
    pub(crate) negotiated: NegotiatedLock,
    pending_landmark: parking_lot::Mutex<Option<PendingLandmark>>,
}

/// A landmark-relative certificate that is yet to be fetched.
#[derive(Clone)]
struct PendingLandmark {
    /// The standalone certificate and the key of both.
    data: CertificateCacheData,
    url: String,
    next_request: Instant,
}

#[derive(Debug)]
pub enum MerkleTreeError {
    /// The PEM text of the CA cannot be used.
    Path(CertificationPathError),
    Certificate(rustls_pki_types::pem::Error),
    Key(rustls::Error),
    /// The CA issued an ordinary certificate.
    OrdinaryCertificate,
    /// The CA does not say which clients accept the landmark-relative certificate.
    UnknownLandmark,
}

impl std::fmt::Display for MerkleTreeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Path(error) => error.fmt(f),
            Self::Certificate(error) => error.fmt(f),
            Self::Key(error) => write!(f, "the private key cannot be used: {error}"),
            Self::OrdinaryCertificate => f.write_str(
                "the ACME server issued an ordinary certificate and not a Merkle Tree Certificate, \
                 so the `merkle_tree` block needs another `directory` or `profile`",
            ),
            Self::UnknownLandmark => {
                f.write_str("the landmark-relative certificate has no trust anchor ID")
            }
        }
    }
}

impl std::error::Error for MerkleTreeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Path(error) => Some(error),
            Self::Certificate(error) => Some(error),
            Self::Key(error) => Some(error),
            Self::OrdinaryCertificate | Self::UnknownLandmark => None,
        }
    }
}

/// The path in an answer of the CA for a standalone certificate. Its properties come from the
/// certificate if the CA did not send any.
fn standalone_path(pem: &str) -> Result<CertificationPath, MerkleTreeError> {
    let mut certificates = CertificateDer::pem_slice_iter(pem.as_bytes());
    let end_entity = certificates
        .next()
        .ok_or(MerkleTreeError::OrdinaryCertificate)?
        .map_err(MerkleTreeError::Certificate)?;
    let ca_id = issuer_id(&end_entity).ok_or(MerkleTreeError::OrdinaryCertificate)?;
    let sent = if pem.contains("-----BEGIN CERTIFICATE PROPERTIES-----") {
        CertificationPath::parse_pem_list(pem.as_bytes())
            .map_err(MerkleTreeError::Path)?
            .into_iter()
            .next()
            .filter(|path| path.properties.can_match())
    } else {
        None
    };
    if let Some(path) = sent {
        return Ok(path);
    }
    Ok(CertificationPath {
        properties: standalone_properties(ca_id).ok_or(MerkleTreeError::OrdinaryCertificate)?,
        end_entity,
        intermediates: certificates
            .collect::<Result<_, _>>()
            .map_err(MerkleTreeError::Certificate)?,
    })
}

fn landmark_path(pem: &str) -> Result<CertificationPath, MerkleTreeError> {
    CertificationPath::parse_pem_list(pem.as_bytes())
        .map_err(MerkleTreeError::Path)?
        .into_iter()
        .next()
        .filter(|path| path.properties.can_match())
        .ok_or(MerkleTreeError::UnknownLandmark)
}

/// The paths in `data`, the smallest first.
fn paths(data: &CertificateCacheData) -> Result<Vec<CertificationPath>, MerkleTreeError> {
    let landmark = match &data.landmark {
        Some(Landmark::Available {
            certificate_chain_pem,
        }) => Some(landmark_path(certificate_chain_pem)?),
        Some(Landmark::Pending { .. }) | None => None,
    };
    let standalone = standalone_path(&data.certificate_chain_pem)?;
    Ok(landmark.into_iter().chain([standalone]).collect())
}

/// Fails if an answer of the CA is not a usable Merkle Tree Certificate.
pub(crate) fn check(data: &CertificateCacheData) -> Result<(), MerkleTreeError> {
    paths(data).map(drop)
}

impl MerkleTreeState {
    /// Serves the paths in `data`, and asks for the landmark-relative certificate later if it is
    /// not there yet.
    pub(crate) fn install(
        &self,
        data: &CertificateCacheData,
        key: &Arc<dyn SigningKey>,
    ) -> Result<(), MerkleTreeError> {
        let negotiated = paths(data)?
            .into_iter()
            .map(|path| NegotiatedCertificate {
                properties: path.properties.clone(),
                certified_key: Arc::new(CertifiedKey::new(path.into_chain(), Arc::clone(key))),
            })
            .collect();
        *self.negotiated.write() = negotiated;
        *self.pending_landmark.lock() = match &data.landmark {
            Some(Landmark::Pending { url }) => Some(PendingLandmark {
                data: data.clone(),
                url: url.clone(),
                next_request: Instant::now(),
            }),
            Some(Landmark::Available { .. }) | None => None,
        };
        Ok(())
    }

    fn due_landmark(&self, now: Instant) -> Option<PendingLandmark> {
        let pending = self.pending_landmark.lock();
        pending
            .as_ref()
            .filter(|pending| pending.next_request <= now)
            .cloned()
    }

    pub(crate) fn delay_landmark(&self, delay: Duration) {
        if let Some(pending) = self.pending_landmark.lock().as_mut() {
            pending.next_request = Instant::now() + delay;
        }
    }
}

/// How long to wait when the CA has no landmark-relative certificate yet.
fn landmark_delay(retry_after: Option<SystemTime>, now: SystemTime) -> Duration {
    retry_after.map_or(DEFAULT_LANDMARK_DELAY, |time| {
        time.duration_since(now)
            .unwrap_or_default()
            .clamp(MIN_LANDMARK_DELAY, MAX_LANDMARK_DELAY)
    })
}

/// Fetches the landmark-relative certificate of `config` and serves it, if that is due. The
/// standalone certificate stays in use until then, so a failure is only logged.
pub(crate) async fn fetch_landmark(config: &AcmeConfig, event_sink: &Arc<CompositeEventSink>) {
    let Some(state) = &config.merkle_tree else {
        return;
    };
    let Some(pending) = state.due_landmark(Instant::now()) else {
        return;
    };
    let domains = config.domains.join(", ");
    let request = request_landmark(config, &pending.url, event_sink);
    let answer = tokio::time::timeout(LANDMARK_TIMEOUT, request)
        .await
        .unwrap_or_else(|elapsed| Err(elapsed.into()));
    let installed = match answer {
        Ok(OptionalAlternate::Pending { retry_after }) => {
            state.delay_landmark(landmark_delay(retry_after, SystemTime::now()));
            return;
        }
        Ok(OptionalAlternate::Available(certificate_chain_pem)) => {
            let data = CertificateCacheData {
                landmark: Some(Landmark::Available {
                    certificate_chain_pem,
                }),
                ..pending.data
            };
            install_landmark(config, state, &data).await
        }
        Err(error) => Err(error),
    };
    let (level, summary, message, error) = match installed {
        Ok(()) => (
            LogLevel::Info,
            "ACME landmark certificate installed",
            format!("Installed the landmark-relative Merkle Tree Certificate for {domains}"),
            None,
        ),
        Err(error) => {
            state.delay_landmark(DEFAULT_LANDMARK_DELAY);
            (
                LogLevel::Warn,
                "ACME landmark certificate not installed",
                format!(
                    "Failed to get the landmark-relative Merkle Tree Certificate for {domains}. \
                     The standalone one stays in use, and the next request is in {} seconds: \
                     {error}",
                    DEFAULT_LANDMARK_DELAY.as_secs()
                ),
                Some(error.to_string()),
            )
        }
    };
    let mut attributes = vec![("ferric.acme.domains", LogAttributeValue::String(domains))];
    attributes.extend(error.map(|error| ("error.message", LogAttributeValue::String(error))));
    emit_log(
        event_sink,
        level,
        summary,
        &message,
        "ferric-tls-acme",
        attributes,
    );
}

/// Asks with every account that the certificate can belong to.
async fn request_landmark(
    config: &AcmeConfig,
    url: &str,
    event_sink: &Arc<CompositeEventSink>,
) -> Result<OptionalAlternate, Box<dyn std::error::Error + Send + Sync>> {
    let mut last_error = "there is no ACME account".into();
    for account in crate::provision::validity::accounts(config, event_sink).await {
        match account.optional_alternate(url).await {
            Ok(answer) => return Ok(answer),
            Err(error) => last_error = crate::errors::acme_error_to_string(&error).into(),
        }
    }
    Err(last_error)
}

async fn install_landmark(
    config: &AcmeConfig,
    state: &MerkleTreeState,
    data: &CertificateCacheData,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let key = PrivateKeyDer::from_pem_slice(data.private_key_pem.as_bytes())?;
    let key = rustls::crypto::aws_lc_rs::default_provider()
        .key_provider
        .load_private_key(key)?;
    state.install(data, &key)?;

    // A peer can have put a newer certificate into a shared cache.
    let cache_key = get_certificate_cache_key(config);
    let cached = config.certificate_cache.get(&cache_key).await?;
    let is_same = cached
        .and_then(|bytes| serde_json::from_slice::<CertificateCacheData>(&bytes).ok())
        .is_some_and(|cached| cached.certificate_chain_pem == data.certificate_chain_pem);
    if is_same {
        config
            .certificate_cache
            .set(&cache_key, serde_json::to_vec(data)?)
            .await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use ferric_core::config::{ServerConfigurationDirectiveEntry, ServerConfigurationValue};
    use instant_acme::ExternalAccountKey;

    use super::*;

    fn block(directives: &[(&str, &str)]) -> ServerConfigurationBlock {
        let entry = |value: &str| ServerConfigurationDirectiveEntry {
            args: vec![ServerConfigurationValue::String(value.to_string(), None)],
            ..ServerConfigurationDirectiveEntry::default()
        };
        ServerConfigurationBlock {
            directives: Arc::new(
                directives
                    .iter()
                    .map(|(name, value)| ((*name).to_string(), vec![entry(value)]))
                    .collect(),
            ),
            ..ServerConfigurationBlock::default()
        }
    }

    // Requirement: credentials go only to the CA that they are for, and a profile of the ordinary
    // certificate cannot select a Merkle Tree Certificate.
    #[test]
    fn only_settings_for_the_same_ca_are_inherited() {
        let primary = AcmeProviderConfig {
            directory: "https://one.test/directory".to_string(),
            contact: vec!["mailto:admin@example.com".to_string()],
            eab_key: Some(Arc::new(ExternalAccountKey::new("id".to_string(), &[1]))),
            profile: Some("ordinary".to_string()),
        };

        let same = MerkleTreeConfig::from_block(&block(&[]), &primary).unwrap();
        assert_eq!(same.provider.directory, primary.directory);
        assert_eq!(same.provider.contact, primary.contact);
        assert!(same.provider.eab_key.is_some());
        assert_eq!(same.provider.profile, None);
        assert!(matches!(
            same.cert_key,
            CertKeySpec::NonRsa(NonRsaAlgorithm::MlDsa44)
        ));

        let other = block(&[
            ("directory", "https://two.test/directory"),
            ("profile", "mtc"),
        ]);
        let other = MerkleTreeConfig::from_block(&other, &primary).unwrap();
        assert_eq!(other.provider.directory, "https://two.test/directory");
        assert_eq!(other.provider.contact, primary.contact);
        assert!(other.provider.eab_key.is_none());
        assert_eq!(other.provider.profile.as_deref(), Some("mtc"));
    }

    #[test]
    fn the_delay_for_a_landmark_has_limits() {
        let now = SystemTime::now();
        for (seconds, expected) in [(0, 60), (300, 300), (1 << 30, 86_400)] {
            let retry_after = now + Duration::from_secs(seconds);
            let delay = landmark_delay(Some(retry_after), now);
            assert_eq!(delay, Duration::from_secs(expected));
        }
        assert_eq!(landmark_delay(None, now), DEFAULT_LANDMARK_DELAY);
        let past = now - Duration::from_secs(5);
        assert_eq!(landmark_delay(Some(past), now), MIN_LANDMARK_DELAY);
    }
}
