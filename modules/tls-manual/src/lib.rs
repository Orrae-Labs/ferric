#![forbid(unsafe_code)]

use std::sync::Arc;

use ferric_core::config::validator::{ConfigurationValidationError, ConfigurationValidator};
use ferric_core::config_validator_scoped_key;
use ferric_core::loader::ModuleLoader;
use ferric_core::providers::Provider;
use ferric_observability::build_composite_sink;
use ferric_tls::builder::{SessionResumption, build_server_config_builder};
use ferric_tls::config::TlsServerConfig;
use ferric_tls::observability::{CertificateProvider, ExpiryReport, MountedCertificates};
use ferric_tls::{TlsContext, TlsResolver, host_name, validate_tls_common};
use rustls::ServerConfig;
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

pub struct TlsManualResolver {
    config: Arc<ServerConfig>,
}

#[async_trait::async_trait(?Send)]
impl TlsResolver for TlsManualResolver {
    #[inline]
    fn get_tls_config(&self) -> Arc<ServerConfig> {
        self.config.clone()
    }
}

pub struct TlsManualProvider {
    mounted: Arc<MountedCertificates>,
}

impl Provider<TlsContext> for TlsManualProvider {
    fn name(&self) -> &'static str {
        "manual"
    }

    fn execute(&self, ctx: &mut TlsContext) -> Result<(), Box<dyn std::error::Error>> {
        let tls_config = TlsServerConfig::from_config(&ctx.config)?;

        let config_builder =
            build_server_config_builder(&tls_config.crypto, &tls_config.client_auth)?;

        let resumption = SessionResumption::from_config(&ctx.config, &ctx.registry)?;

        let host = host_name(&ctx.domain);
        let cert_path = required(tls_config.cert_path, "cert")?;
        let certs = load_certs(&cert_path).map_err(|error| {
            std::io::Error::new(
                error.kind(),
                format!("Error while loading TLS certificate \"{cert_path}\": {error}"),
            )
        })?;
        let key_path = required(tls_config.key_path, "key")?;
        let private_key = load_private_key(&key_path).map_err(|error| {
            std::io::Error::new(
                error.kind(),
                format!("Error while loading TLS private key \"{key_path}\": {error}"),
            )
        })?;

        let certified_key = Arc::new(CertifiedKey::new(
            certs,
            config_builder
                .crypto_provider()
                .key_provider
                .load_private_key(private_key)?,
        ));
        certified_key.keys_match().map_err(|error| {
            invalid_input(format!(
                "Cannot use the certificate and the private key of \"{host}\" together: {error}"
            ))
        })?;
        self.mounted.add(host.clone(), &certified_key.cert);

        let resolver: Arc<SingleCertAndKey> = Arc::new(Arc::clone(&certified_key).into());
        let mut config_with_tickets = config_builder.with_cert_resolver(resolver);

        resumption.apply_to(&mut config_with_tickets);

        if let Some(alpn_protocols) = ctx.alpn.as_ref() {
            config_with_tickets
                .alpn_protocols
                .clone_from(alpn_protocols);
        }

        let ocsp_handle = tls_config
            .ocsp
            .enabled
            .then(ferric_ocsp::get_service_handle);
        if let Some(ocsp_handle) = &ocsp_handle {
            let inner_resolver = config_with_tickets.cert_resolver.clone();
            config_with_tickets.cert_resolver =
                Arc::new(ferric_ocsp::OcspStapler::new(inner_resolver, ocsp_handle));
        }
        ferric_ocsp::on_certificate_installed(ocsp_handle.as_ref(), &host, &certified_key);

        let config = Arc::new(config_with_tickets);

        ctx.resolver = Some(Arc::new(TlsManualResolver { config }));

        Ok(())
    }
}

fn required(path: Option<String>, parameter: &str) -> std::io::Result<String> {
    path.ok_or_else(|| invalid_input(format!("'{parameter}' TLS parameter missing or invalid")))
}

fn invalid_input(message: String) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidInput, message)
}

/// Loads a certificate chain from file
///
/// # Errors
///
/// Returns an error when the file cannot be read, holds invalid PEM, or has no
/// certificate.
pub fn load_certs(filename: &str) -> std::io::Result<Vec<CertificateDer<'static>>> {
    let mut certfile = std::fs::File::open(filename)?;
    match CertificateDer::pem_reader_iter(&mut certfile).collect::<Result<Vec<_>, _>>() {
        Ok(certs) if certs.is_empty() => Err(invalid_input(
            "the file has no PEM-encoded certificate".to_string(),
        )),
        Ok(certs) => Ok(certs),
        Err(rustls_pki_types::pem::Error::Io(err)) => Err(err),
        Err(err) => Err(std::io::Error::other(err)),
    }
}

/// Loads a private key from file
///
/// # Errors
///
/// Returns an error when the file cannot be read or holds no valid key.
pub fn load_private_key(filename: &str) -> std::io::Result<PrivateKeyDer<'static>> {
    let mut keyfile = std::fs::File::open(filename)?;
    match PrivateKeyDer::from_pem_reader(&mut keyfile) {
        Ok(private_key) => Ok(private_key),
        Err(rustls_pki_types::pem::Error::Io(err)) => Err(err),
        Err(err) => Err(std::io::Error::other(err)),
    }
}

pub struct TlsManualConfigurationValidator;

impl ConfigurationValidator for TlsManualConfigurationValidator {
    fn validate_block(
        &self,
        config: &ferric_core::config::ServerConfigurationBlock,
        validator_ctx: &mut ferric_core::config::validator::ConfigurationValidatorContext,
    ) -> Result<(), ConfigurationValidationError> {
        validate_tls_common!(config, validator_ctx);

        Ok(())
    }
}

pub struct TlsManualModuleLoader {
    mounted: Arc<MountedCertificates>,
}

impl Default for TlsManualModuleLoader {
    fn default() -> Self {
        Self {
            mounted: Arc::new(MountedCertificates::new(CertificateProvider::Manual)),
        }
    }
}

impl ModuleLoader for TlsManualModuleLoader {
    fn register_providers(
        &mut self,
        registry: ferric_core::registry::RegistryBuilder,
    ) -> ferric_core::registry::RegistryBuilder {
        let mounted = self.mounted.clone();
        registry.with_provider::<TlsContext, _>(move || {
            Arc::new(TlsManualProvider {
                mounted: mounted.clone(),
            })
        })
    }

    fn register_scoped_configuration_validators(
        &mut self,
        registry: &mut std::collections::HashMap<
            ferric_core::config::validator::ConfigurationValidatorScopedKey,
            Box<dyn ferric_core::config::validator::ConfigurationValidator>,
        >,
    ) {
        registry.insert(
            config_validator_scoped_key!("tls", "manual"),
            Box::new(TlsManualConfigurationValidator),
        );
    }

    fn prepare_configuration(
        &mut self,
        _config: &ferric_core::config::ServerConfiguration,
    ) -> Result<(), Box<dyn std::error::Error>> {
        self.mounted.begin_load();
        Ok(())
    }

    fn register_modules(
        &mut self,
        registry: Arc<ferric_core::registry::Registry>,
        modules: &mut Vec<Arc<dyn ferric_core::Module>>,
        config: Arc<ferric_core::config::ServerConfiguration>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        modules.push(Arc::new(ExpiryReport {
            certificates: self.mounted.clone(),
            event_sink: build_composite_sink(&registry, &config.global_config, None),
        }));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use ferric_core::config::{
        ServerConfigurationBlock, ServerConfigurationDirectiveEntry,
        ServerConfigurationHostFilters, ServerConfigurationValue,
    };

    use super::*;

    fn load(directives: &[(&str, &std::path::Path)]) -> Result<TlsContext, String> {
        let directives = directives.iter().map(|(name, path)| {
            let path = path.to_str().unwrap().to_string();
            let entry = ServerConfigurationDirectiveEntry {
                args: vec![ServerConfigurationValue::String(path, None)],
                ..Default::default()
            };
            ((*name).to_string(), vec![entry])
        });
        let mut ctx = TlsContext {
            config: ServerConfigurationBlock {
                directives: Arc::new(directives.collect()),
                ..Default::default()
            },
            alpn: None,
            domain: ServerConfigurationHostFilters {
                ip: None,
                host: Some("example.com".to_string()),
            },
            port: 443,
            resolver: None,
            registry: ferric_core::registry::RegistryBuilder::new().build(),
        };
        let mounted = Arc::new(MountedCertificates::new(CertificateProvider::Manual));
        TlsManualProvider { mounted }
            .execute(&mut ctx)
            .map_err(|error| error.to_string())?;
        Ok(ctx)
    }

    // Requirement: the OCSP response of a loaded certificate is fetched at
    // startup, and refreshed for as long as its resolver exists.
    #[test]
    fn a_loaded_certificate_is_in_use_for_ocsp() {
        let dir = tempfile::tempdir().unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let certificate = rcgen::CertificateParams::default()
            .self_signed(&key)
            .unwrap();
        let (cert_path, key_path) = (dir.path().join("cert.pem"), dir.path().join("key.pem"));
        std::fs::write(&cert_path, certificate.pem()).unwrap();
        std::fs::write(&key_path, key.serialize_pem()).unwrap();

        let ctx = load(&[("cert", &cert_path), ("key", &key_path)]).unwrap();
        let mut ocsp = ferric_ocsp::take_ocsp_startup_state().unwrap();
        // The other test also loads certificates.
        let certified_key = std::iter::from_fn(|| ocsp.receiver.try_recv().ok()).find(|queued| {
            queued
                .upgrade()
                .is_some_and(|queued| queued.cert.first() == Some(certificate.der()))
        });
        let certified_key = certified_key.unwrap();
        assert!(certified_key.strong_count() > 0);
        drop(ctx);
        assert_eq!(certified_key.strong_count(), 0);
    }

    // Requirement: an error names the parameter or the file that is wrong.
    #[test]
    fn errors_name_what_is_wrong() {
        let dir = tempfile::tempdir().unwrap();
        let write = |name: &str, content: String| {
            let path = dir.path().join(name);
            std::fs::write(&path, content).unwrap();
            path
        };
        let key = rcgen::KeyPair::generate().unwrap();
        let certificate = rcgen::CertificateParams::default()
            .self_signed(&key)
            .unwrap();
        let cert_path = write("cert.pem", certificate.pem());
        let key_path = write("key.pem", key.serialize_pem());
        let other_key = rcgen::KeyPair::generate().unwrap();
        let other_key_path = write("other.pem", other_key.serialize_pem());

        load(&[("cert", &cert_path), ("key", &key_path)]).unwrap();
        for (directives, expected) in [
            (vec![("key", &key_path)], "'cert' TLS parameter"),
            (vec![("cert", &cert_path)], "'key' TLS parameter"),
            (
                vec![("cert", &key_path), ("key", &key_path)],
                "no PEM-encoded certificate",
            ),
            (
                vec![("cert", &cert_path), ("key", &other_key_path)],
                "together",
            ),
        ] {
            let directives: Vec<_> = directives
                .into_iter()
                .map(|(name, path)| (name, path.as_path()))
                .collect();
            let error = load(&directives).err().unwrap();
            assert!(error.contains(expected), "{error}");
        }
    }
}
