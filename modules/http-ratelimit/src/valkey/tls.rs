//! The TLS settings of the connections to a Valkey server.

use std::fmt;
use std::sync::Arc;

use ferric_tls::builder::client_config_builder;
use ferric_tls::config::{UnusableSystemRoots, default_server_roots};
use ferric_tls::trust_anchors::{self, TrustAnchors};
use rustls::client::Resumption;
use rustls::pki_types::pem::{self, PemObject as _};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore};

/// The files for TLS that a configuration names.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct TlsFiles {
    /// The authorities that the certificate of the server has to come from. Without it,
    /// those of the operating system.
    pub ca: Option<String>,
    /// The certificate that Ferric shows to the server.
    pub identity: Option<IdentityFiles>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct IdentityFiles {
    pub cert: String,
    pub key: String,
}

/// Why connections with TLS can't be opened.
#[derive(Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum TlsFilesError {
    Pem {
        directive: &'static str,
        path: String,
        source: pem::Error,
    },
    /// A certificate in the `ca` file is not valid.
    Ca {
        path: String,
        source: rustls::Error,
    },
    SystemRoots(UnusableSystemRoots),
    /// The certificate or the key is not supported, or they don't belong together.
    Identity {
        files: IdentityFiles,
        source: rustls::Error,
    },
    Provider(rustls::Error),
}

impl fmt::Display for TlsFilesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pem {
                directive,
                path,
                source,
            } => write!(f, "cannot use the `{directive}` file `{path}`: {source}"),
            Self::Ca { path, source } => {
                write!(f, "cannot use the `ca` file `{path}`: {source}")
            }
            Self::SystemRoots(error) => error.fmt(f),
            Self::Identity { files, source } => write!(
                f,
                "cannot use the client certificate `{}` with the key `{}`: {source}",
                files.cert, files.key
            ),
            Self::Provider(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for TlsFilesError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            // `Display` already prints these errors.
            Self::Pem { source, .. } => source.source(),
            Self::Ca { source, .. } | Self::Identity { source, .. } | Self::Provider(source) => {
                source.source()
            }
            Self::SystemRoots(error) => error.source(),
        }
    }
}

/// How connections use TLS. Two are equal if their files had the same certificates.
#[derive(Clone)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct TlsSettings {
    pub(super) config: Arc<ClientConfig>,
    /// The name that the certificate of the server must have.
    pub(super) server_name: ServerName<'static>,
    authorities: TrustAnchors,
    /// The certificate of the client, which also tells its key.
    identity: Vec<CertificateDer<'static>>,
}

impl PartialEq for TlsSettings {
    fn eq(&self, other: &Self) -> bool {
        self.server_name == other.server_name
            && self.authorities == other.authorities
            && self.identity == other.identity
    }
}

impl Eq for TlsSettings {}

impl TlsSettings {
    /// Reads the files for connections to the server with this name.
    ///
    /// # Errors
    ///
    /// Returns an error if one of the files can't be used, or if there is no `ca` file and
    /// no certificate authority of the operating system can be used.
    pub(crate) fn read(
        server_name: ServerName<'static>,
        files: &TlsFiles,
    ) -> Result<Self, TlsFilesError> {
        let roots = files.ca.as_deref().map_or_else(
            || default_server_roots().map_err(TlsFilesError::SystemRoots),
            read_authorities,
        )?;
        let authorities = TrustAnchors::of(&roots);
        let requested = trust_anchors::requested(&roots);
        let builder = client_config_builder()
            .map_err(TlsFilesError::Provider)?
            .with_root_certificates(roots);
        let (mut config, identity) = match &files.identity {
            Some(files) => {
                let (chain, key) = read_identity(files)?;
                let config =
                    builder
                        .with_client_auth_cert(chain.clone(), key)
                        .map_err(|source| TlsFilesError::Identity {
                            files: files.clone(),
                            source,
                        })?;
                (config, chain)
            }
            None => (builder.with_no_client_auth(), Vec::new()),
        };
        if !requested.is_empty() {
            config.trust_anchors = Some(requested);
        }
        // Connections last long, so each can check the certificate of the server again.
        config.resumption = Resumption::disabled();
        Ok(Self {
            config: Arc::new(config),
            server_name,
            authorities,
            identity,
        })
    }
}

fn read_authorities(path: &str) -> Result<RootCertStore, TlsFilesError> {
    let mut roots = RootCertStore::empty();
    for certificate in read_certificates("ca", path)? {
        trust_anchors::add(&mut roots, certificate).map_err(|source| TlsFilesError::Ca {
            path: path.to_owned(),
            source,
        })?;
    }
    Ok(roots)
}

fn read_identity(
    files: &IdentityFiles,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), TlsFilesError> {
    let key = PrivateKeyDer::from_pem_file(&files.key).map_err(|source| TlsFilesError::Pem {
        directive: "key",
        path: files.key.clone(),
        source,
    })?;
    Ok((read_certificates("cert", &files.cert)?, key))
}

/// The certificates in a PEM file, at least one.
fn read_certificates(
    directive: &'static str,
    path: &str,
) -> Result<Vec<CertificateDer<'static>>, TlsFilesError> {
    CertificateDer::pem_file_iter(path)
        .and_then(Iterator::collect::<Result<Vec<_>, _>>)
        .and_then(|certificates| {
            if certificates.is_empty() {
                Err(pem::Error::NoItemsFound)
            } else {
                Ok(certificates)
            }
        })
        .map_err(|source| TlsFilesError::Pem {
            directive,
            path: path.to_owned(),
            source,
        })
}

#[cfg(test)]
mod tests;
