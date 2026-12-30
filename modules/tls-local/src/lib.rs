#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::Arc;

use ferric_core::config::{
    SecretError, ServerConfigurationBlock, ServerConfigurationDirectiveEntry,
};
use ferric_core::config_validator_scoped_key;
use ferric_core::loader::ModuleLoader;
use ferric_core::providers::Provider;
use ferric_core::registry::RegistryBuilder;
use ferric_observability::build_composite_sink;
use ferric_tls::builder::{SessionResumption, build_server_config_builder};
use ferric_tls::config::TlsServerConfig;
use ferric_tls::observability::{CertificateProvider, ExpiryReport, MountedCertificates};
use ferric_tls::{TlsContext, TlsResolver, host_name};
use rustls::ServerConfig;
use rustls::server::ResolvesServerCert;
use rustls::sign::CertifiedKey;

pub mod cache;
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches `provision` and the tests; `pub` would trip `unreachable_pub`"
)]
mod mldsa;
pub use mldsa::KeyLoadError;
pub mod provision;
#[cfg(test)]
mod tests;
mod validator;

use crate::cache::LocalTlsCache;
use crate::provision::provision_local_cert;

#[derive(Debug)]
struct LocalSingleCertResolver(Arc<CertifiedKey>);

impl ResolvesServerCert for LocalSingleCertResolver {
    fn resolve(&self, _client_hello: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

pub struct TlsLocalResolver {
    config: Arc<ServerConfig>,
}

impl TlsResolver for TlsLocalResolver {
    #[inline]
    fn get_tls_config(&self) -> Arc<ServerConfig> {
        self.config.clone()
    }
}

pub struct TlsLocalProvider {
    /// The cache of blocks without a `cache` directive, opened by the first one.
    default_cache: Arc<parking_lot::Mutex<Option<Arc<LocalTlsCache>>>>,
    mounted: Arc<MountedCertificates>,
}

impl TlsLocalProvider {
    fn cache(
        &self,
        config: &ServerConfigurationBlock,
    ) -> Result<Arc<LocalTlsCache>, Box<dyn std::error::Error>> {
        if let Some(path) = cache_path(config)? {
            let cache = LocalTlsCache::new(PathBuf::from(&path)).map_err(|error| {
                std::io::Error::new(
                    error.kind(),
                    format!("Cannot create the `cache` directory \"{path}\": {error}"),
                )
            })?;
            return Ok(Arc::new(cache));
        }
        let mut default_cache = self.default_cache.lock();
        if let Some(cache) = &*default_cache {
            return Ok(cache.clone());
        }
        let path = dirs::data_local_dir().map(|path| path.join("ferric-local-tls"));
        let cache = Arc::new(LocalTlsCache::new_or_temporary(path)?);
        *default_cache = Some(cache.clone());
        drop(default_cache);
        Ok(cache)
    }
}

impl Provider<TlsContext> for TlsLocalProvider {
    fn name(&self) -> &'static str {
        "local"
    }

    fn execute(&self, ctx: &mut TlsContext) -> Result<(), Box<dyn std::error::Error>> {
        let tls_config = TlsServerConfig::from_config(&ctx.config)?;

        let certified_key = provision_local_cert(&*self.cache(&ctx.config)?, &ctx.domain)?;
        let host = host_name(&ctx.domain);
        self.mounted.add(host.clone(), &certified_key.cert);

        let config_builder =
            build_server_config_builder(&tls_config.crypto, &tls_config.client_auth)?;

        let resumption = SessionResumption::from_config(&ctx.config, &ctx.registry)?;

        let mut config_with_tickets = config_builder
            .with_cert_resolver(Arc::new(LocalSingleCertResolver(certified_key.clone())));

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
        ferric_ocsp::on_certificate_installed(ocsp_handle.as_ref(), &host, &certified_key.cert);

        ctx.resolver = Some(Arc::new(TlsLocalResolver {
            config: Arc::new(config_with_tickets),
        }));

        Ok(())
    }
}

/// The path of the `cache` directive.
fn cache_path(config: &ServerConfigurationBlock) -> Result<Option<String>, InvalidCachePath> {
    config
        .directives
        .get("cache")
        .and_then(|entries| entries.last())
        .map(ServerConfigurationDirectiveEntry::get_secret)
        .transpose()
        .map_err(InvalidCachePath)
}

/// The `cache` directive has no usable path.
#[derive(Debug)]
struct InvalidCachePath(SecretError);

impl std::fmt::Display for InvalidCachePath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Invalid `cache` - {}", self.0)
    }
}

impl std::error::Error for InvalidCachePath {}

pub struct LocalTlsModuleLoader {
    mounted: Arc<MountedCertificates>,
}

impl Default for LocalTlsModuleLoader {
    fn default() -> Self {
        Self {
            mounted: Arc::new(MountedCertificates::new(CertificateProvider::Local)),
        }
    }
}

impl ModuleLoader for LocalTlsModuleLoader {
    fn register_providers(&mut self, registry: RegistryBuilder) -> RegistryBuilder {
        let default_cache = Arc::default();
        let mounted = self.mounted.clone();
        registry.with_provider::<TlsContext, _>(move || {
            Arc::new(TlsLocalProvider {
                default_cache: Arc::clone(&default_cache),
                mounted: mounted.clone(),
            })
        })
    }

    fn register_directives(&mut self, registry: &mut ferric_core::directives::DirectiveRegistry) {
        use ferric_core::directives::{Directive, DirectiveSubblock};
        registry.register(
            Directive {
                name: "cache",
                usage: "cache <path>",
                description: "This directive specifies the directory for the local CA and its certificates.",
                applicable_protocols: None,
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("tls"),
        );
    }

    fn register_scoped_configuration_validators(
        &mut self,
        registry: &mut std::collections::HashMap<
            ferric_core::config::validator::ConfigurationValidatorScopedKey,
            Box<dyn ferric_core::config::validator::ConfigurationValidator>,
        >,
    ) {
        registry.insert(
            config_validator_scoped_key!("tls", "local"),
            Box::new(validator::TlsLocalConfigurationValidator),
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
