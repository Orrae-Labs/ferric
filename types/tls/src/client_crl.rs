//! Certificate revocation lists (CRLs) for client certificates.

use std::sync::Arc;
use std::time::SystemTime;

use parking_lot::Mutex;
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{ClientCertVerifierBuilder, VerifierBuilderError};
use rustls::{
    DigitallySignedStruct, DistinguishedName, Error, SignatureScheme,
    client::danger::HandshakeSignatureValid,
};
use rustls_pki_types::pem::{self, PemObject as _};

/// A `client_auth_crl` file that cannot be used.
#[derive(Debug)]
pub struct ClientCrlError {
    pub file: String,
    pub reason: UnusableCrlFile,
}

/// Why the revocation lists of a file cannot be used.
#[derive(Debug)]
pub enum UnusableCrlFile {
    Unreadable(std::io::Error),
    MalformedPem(pem::Error),
    NoLists,
    /// rustls refused a list, or there is no CA to check it against.
    Refused(VerifierBuilderError),
}

impl std::fmt::Display for ClientCrlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Cannot use the `client_auth_crl` file {:?}: ", self.file)?;
        match &self.reason {
            UnusableCrlFile::Unreadable(error) => error.fmt(f),
            UnusableCrlFile::MalformedPem(error) => error.fmt(f),
            UnusableCrlFile::NoLists => f.write_str(
                "it has no PEM certificate revocation list. `openssl crl -inform DER` converts a \
                 list in DER format",
            ),
            UnusableCrlFile::Refused(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for ClientCrlError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match &self.reason {
            // `Display` already prints these errors.
            UnusableCrlFile::Unreadable(error) => error.source(),
            UnusableCrlFile::MalformedPem(error) => error.source(),
            UnusableCrlFile::NoLists => None,
            UnusableCrlFile::Refused(error) => error.source(),
        }
    }
}

/// A verifier that also refuses certificates that the lists in a file revoke, certificates whose
/// CA has no list there, and certificates whose list has expired.
///
/// It looks at the file in every handshake, and reads it again after a change. If the new content
/// cannot be used, the old lists stay in use until they expire.
#[derive(Debug)]
pub(crate) struct RevocationVerifier {
    file: String,
    /// Makes a verifier once it has the lists.
    builder: ClientCertVerifierBuilder,
    /// The first verifier, for what does not depend on the lists.
    initial: Arc<dyn ClientCertVerifier>,
    current: Mutex<Current>,
}

#[derive(Debug)]
struct Current {
    /// The version of the file that was last looked at, even if it could not be used.
    version: Option<FileVersion>,
    verifier: Arc<dyn ClientCertVerifier>,
}

impl RevocationVerifier {
    /// # Errors
    ///
    /// Returns an error if the file cannot be read or has no usable list.
    pub(crate) fn new(
        file: String,
        builder: ClientCertVerifierBuilder,
    ) -> Result<Self, ClientCrlError> {
        let builder = builder.enforce_revocation_expiration();
        // Before reading, so that a later change is always seen as one.
        let version = FileVersion::of(&file).ok();
        let verifier = match load(&file, builder.clone()) {
            Ok(verifier) => verifier,
            Err(reason) => return Err(ClientCrlError { file, reason }),
        };
        Ok(Self {
            file,
            builder,
            initial: Arc::clone(&verifier),
            current: Mutex::new(Current { version, verifier }),
        })
    }

    /// The verifier for the lists that are in the file now.
    ///
    /// rustls calls verifiers synchronously, so this cannot use asynchronous file I/O. Other
    /// handshakes wait while the lists are read, as they must not use the old ones any more.
    fn current(&self) -> Arc<dyn ClientCertVerifier> {
        let mut current = self.current.lock();
        let (version, unreadable) = match FileVersion::of(&self.file) {
            Ok(version) => (Some(version), None),
            Err(error) => (None, Some(UnusableCrlFile::Unreadable(error))),
        };
        if version != current.version {
            current.version = version;
            let loaded = unreadable.map_or_else(|| load(&self.file, self.builder.clone()), Err);
            match loaded {
                Ok(verifier) => {
                    current.verifier = verifier;
                    ferric_core::log_info!(
                        "Loaded the changed `client_auth_crl` file {:?}",
                        self.file
                    );
                }
                Err(reason) => {
                    let error = ClientCrlError {
                        file: self.file.clone(),
                        reason,
                    };
                    ferric_core::log_error!(
                        "{error}. The lists that were read before stay in use until they expire"
                    );
                }
            }
        }
        Arc::clone(&current.verifier)
    }
}

impl ClientCertVerifier for RevocationVerifier {
    fn offer_client_auth(&self) -> bool {
        self.initial.offer_client_auth()
    }

    fn client_auth_mandatory(&self) -> bool {
        self.initial.client_auth_mandatory()
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.initial.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        self.current()
            .verify_client_cert(end_entity, intermediates, now)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.initial.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.initial.supported_verify_schemes()
    }
}

fn load(
    file: &str,
    builder: ClientCertVerifierBuilder,
) -> Result<Arc<dyn ClientCertVerifier>, UnusableCrlFile> {
    let content = std::fs::read(file).map_err(UnusableCrlFile::Unreadable)?;
    let lists = CertificateRevocationListDer::pem_slice_iter(&content)
        .collect::<Result<Vec<_>, _>>()
        .map_err(UnusableCrlFile::MalformedPem)?;
    // Without a list, rustls would check nothing.
    if lists.is_empty() {
        return Err(UnusableCrlFile::NoLists);
    }
    builder
        .with_crls(lists)
        .build()
        .map_err(UnusableCrlFile::Refused)
}

/// What changes when a file is written or replaced.
#[derive(Debug, PartialEq, Eq)]
struct FileVersion {
    len: u64,
    modified: SystemTime,
    /// The inode and the time of its last change, which also tell apart a replacement that keeps
    /// the length and modification time.
    #[cfg(unix)]
    inode: (u64, i64, i64),
}

impl FileVersion {
    fn of(file: &str) -> std::io::Result<Self> {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt as _;

        let metadata = std::fs::metadata(file)?;
        Ok(Self {
            len: metadata.len(),
            modified: metadata.modified()?,
            #[cfg(unix)]
            inode: (metadata.ino(), metadata.ctime(), metadata.ctime_nsec()),
        })
    }
}

#[cfg(test)]
mod tests;
