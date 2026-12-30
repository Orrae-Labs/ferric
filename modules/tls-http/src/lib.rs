#![forbid(unsafe_code)]

use std::ops::Deref;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};

use ferric_core::config_validator_scoped_key;
use ferric_core::loader::ModuleLoader;
use ferric_core::providers::Provider;
use ferric_observability::{CompositeEventSink, build_composite_sink};
use ferric_ocsp::OcspServiceHandle;
use ferric_tls::builder::{SessionResumption, build_server_config_builder};
use ferric_tls::config::TlsServerConfig;
use ferric_tls::{TlsContext, TlsResolver};
use rustls::server::{ResolvesServerCert, WantsServerCert};
use rustls::{ConfigBuilder, ServerConfig};
use tokio_util::sync::CancellationToken;

use crate::config::{Mode, TlsHttpConfig, TlsHttpOnDemandConfigData};
use crate::fetch::{
    ErrorMessageLock, EventSinkLock, OnDemandHost, OnDemandRequest, PolledHost,
    fetch_tls_cert_loop, https_client, run_tls_http_background_task,
};

mod config;
mod fetch;
#[cfg(test)]
mod tests;
mod validator;

/// Work for the background tasks of the module, which run across reloads.
struct TlsHttpState {
    /// Hosts to poll, each until its configuration is replaced.
    polled_tx: async_channel::Sender<(PolledHost, Arc<CancellationToken>)>,
    polled_rx: async_channel::Receiver<(PolledHost, Arc<CancellationToken>)>,
    /// On-demand hosts of the configurations in use, and of the one being loaded.
    on_demand_hosts: parking_lot::Mutex<Vec<Weak<OnDemandHost>>>,
    /// The ones of the configuration that was loaded last.
    loaded_hosts: parking_lot::Mutex<Vec<Weak<OnDemandHost>>>,
    on_demand_tx: async_channel::Sender<OnDemandRequest>,
    on_demand_rx: async_channel::Receiver<OnDemandRequest>,
    event_sink: EventSinkLock,
    is_started: AtomicBool,
}

impl TlsHttpState {
    fn new() -> Self {
        let (polled_tx, polled_rx) = async_channel::unbounded();
        let (on_demand_tx, on_demand_rx) =
            async_channel::bounded(ferric_tls::on_demand::REQUEST_QUEUE_LEN);
        Self {
            polled_tx,
            polled_rx,
            on_demand_hosts: parking_lot::Mutex::new(Vec::new()),
            loaded_hosts: parking_lot::Mutex::new(Vec::new()),
            on_demand_tx,
            on_demand_rx,
            event_sink: Arc::new(parking_lot::RwLock::new(Arc::new(CompositeEventSink::new(
                Vec::new(),
            )))),
            is_started: AtomicBool::new(false),
        }
    }

    /// The on-demand state for `config`: that of a host still in use with the
    /// same settings, or a new one.
    fn on_demand_host(
        &self,
        config: TlsHttpOnDemandConfigData,
    ) -> Result<Arc<OnDemandHost>, Box<dyn std::error::Error>> {
        let mut hosts = self.on_demand_hosts.lock();
        hosts.retain(|host| host.strong_count() > 0);
        if let Some(host) = hosts
            .iter()
            .filter_map(Weak::upgrade)
            .find(|host| *host.config() == config)
        {
            return Ok(host);
        }
        let host =
            OnDemandHost::new(config).map_err(|error| error as Box<dyn std::error::Error>)?;
        let host = Arc::new(host);
        hosts.push(Arc::downgrade(&host));
        drop(hosts);
        Ok(host)
    }

    /// Reports the expiry of the certificates that on-demand hosts of the loaded
    /// configuration have.
    fn report_kept_certificates(&self, event_sink: &Arc<CompositeEventSink>) {
        for host in self.loaded_hosts.lock().iter().filter_map(Weak::upgrade) {
            host.report_expiry(event_sink);
        }
    }
}

/// Where a resolver finds the reason why there is no certificate.
enum ErrorSource {
    Polled(ErrorMessageLock),
    OnDemand(Arc<OnDemandHost>),
}

struct TlsHttpResolver {
    config: Arc<ServerConfig>,
    error_source: ErrorSource,
}

#[async_trait::async_trait(?Send)]
impl TlsResolver for TlsHttpResolver {
    #[inline]
    fn get_tls_config(&self) -> Arc<ServerConfig> {
        self.config.clone()
    }

    #[inline]
    fn get_tls_background_error(&self, server_name: Option<&str>) -> Option<String> {
        match &self.error_source {
            ErrorSource::Polled(error_message) => error_message.read().clone(),
            ErrorSource::OnDemand(host) => host.error(server_name?),
        }
    }
}

impl TlsHttpResolver {
    fn new(
        config_builder: ConfigBuilder<ServerConfig, WantsServerCert>,
        cert_resolver: Arc<dyn ResolvesServerCert>,
        resumption: &SessionResumption,
        alpn: Option<&Vec<Vec<u8>>>,
        ocsp_handle: Option<&OcspServiceHandle>,
        error_source: ErrorSource,
    ) -> Self {
        let mut config = config_builder.with_cert_resolver(cert_resolver);

        resumption.apply_to(&mut config);

        if let Some(alpn_protocols) = alpn {
            config.alpn_protocols.clone_from(alpn_protocols);
        }

        if let Some(ocsp_handle) = ocsp_handle {
            let inner_resolver = config.cert_resolver.clone();
            config.cert_resolver =
                Arc::new(ferric_ocsp::OcspStapler::new(inner_resolver, ocsp_handle));
        }

        Self {
            config: Arc::new(config),
            error_source,
        }
    }
}

struct TlsHttpProvider {
    state: Arc<TlsHttpState>,
}

impl Provider<TlsContext> for TlsHttpProvider {
    fn name(&self) -> &'static str {
        "http"
    }

    fn execute(&self, ctx: &mut TlsContext) -> Result<(), Box<dyn std::error::Error>> {
        let tls_config = TlsServerConfig::from_config(&ctx.config)?;
        let http_config = TlsHttpConfig::from_config(&ctx.config)
            .map_err(|e| std::io::Error::other(format!("Invalid `tls-http` configuration: {e}")))?;

        let config_builder =
            build_server_config_builder(&tls_config.crypto, &tls_config.client_auth)?;

        let resumption = SessionResumption::from_config(&ctx.config, &ctx.registry)?;

        let ocsp_handle = tls_config
            .ocsp
            .enabled
            .then(ferric_ocsp::get_service_handle);

        match http_config.mode {
            Mode::OnDemand { ask } => {
                let host = self.state.on_demand_host(TlsHttpOnDemandConfigData {
                    endpoint: http_config.endpoint,
                    ask,
                    filters: ctx.domain.clone(),
                    port: ctx.port,
                    is_ocsp_enabled: tls_config.ocsp.enabled,
                })?;
                self.state.loaded_hosts.lock().push(Arc::downgrade(&host));
                let resolver = crate::fetch::OnDemandCertResolver::new(
                    host.clone(),
                    self.state.on_demand_tx.clone(),
                );

                ctx.resolver = Some(Arc::new(TlsHttpResolver::new(
                    config_builder,
                    Arc::new(resolver),
                    &resumption,
                    ctx.alpn.as_ref(),
                    ocsp_handle.as_ref(),
                    ErrorSource::OnDemand(host),
                )));
            }
            Mode::Polled => {
                let client = https_client(http_config.endpoint.verification)
                    .map_err(|error| error as Box<dyn std::error::Error>)?;
                let polled = PolledHost {
                    client,
                    endpoint: http_config.endpoint,
                    certified_key: Arc::default(),
                    error_message: Arc::default(),
                    host: ferric_tls::host_name(&ctx.domain),
                    ocsp_handle: ocsp_handle.clone(),
                };
                let resolver = crate::fetch::PolledCertResolver::new(polled.certified_key.clone());

                ctx.resolver = Some(Arc::new(TlsHttpResolver::new(
                    config_builder,
                    Arc::new(resolver),
                    &resumption,
                    ctx.alpn.as_ref(),
                    ocsp_handle.as_ref(),
                    ErrorSource::Polled(polled.error_message.clone()),
                )));

                // The channel is unbounded and the state keeps the receiver, so
                // the send cannot fail while this provider exists.
                let cancel = ferric_core::shutdown::CONFIGURATION_TOKEN.load_full();
                let _receiver_gone = self.state.polled_tx.try_send((polled, cancel));
            }
        }

        Ok(())
    }
}

/// Polls each host until its configuration is replaced.
async fn run_polling(
    polled_rx: async_channel::Receiver<(PolledHost, Arc<CancellationToken>)>,
    event_sink: EventSinkLock,
) {
    while let Ok((polled, cancel)) = polled_rx.recv().await {
        let polling = fetch_tls_cert_loop(polled, event_sink.clone());
        tokio::spawn(cancel.deref().clone().run_until_cancelled_owned(polling));
    }
}

struct TlsHttpModule {
    state: Arc<TlsHttpState>,
    event_sink: Arc<CompositeEventSink>,
}

impl ferric_core::Module for TlsHttpModule {
    fn name(&self) -> &'static str {
        "tls-http"
    }

    fn start(
        &self,
        runtime: &mut ferric_core::runtime::Runtime,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let state = &self.state;
        *state.event_sink.write() = self.event_sink.clone();
        // The new sinks do not know the certificates that a host kept.
        state.report_kept_certificates(&self.event_sink);
        // The tasks serve every configuration, because each message has the
        // settings that it is for.
        if !state.is_started.swap(true, Ordering::Relaxed) {
            runtime.spawn_secondary_task(run_polling(
                state.polled_rx.clone(),
                state.event_sink.clone(),
            ));
            runtime.spawn_secondary_task(run_tls_http_background_task(
                state.on_demand_rx.clone(),
                state.event_sink.clone(),
            ));
        }

        Ok(())
    }
}

pub struct TlsHttpModuleLoader {
    state: Arc<TlsHttpState>,
}

impl Default for TlsHttpModuleLoader {
    fn default() -> Self {
        Self {
            state: Arc::new(TlsHttpState::new()),
        }
    }
}

impl ModuleLoader for TlsHttpModuleLoader {
    fn register_providers(
        &mut self,
        registry: ferric_core::registry::RegistryBuilder,
    ) -> ferric_core::registry::RegistryBuilder {
        let state = self.state.clone();
        registry.with_provider::<TlsContext, _>(move || {
            Arc::new(TlsHttpProvider {
                state: state.clone(),
            })
        })
    }

    fn prepare_configuration(
        &mut self,
        _config: &ferric_core::config::ServerConfiguration,
    ) -> Result<(), Box<dyn std::error::Error>> {
        self.state.loaded_hosts.lock().clear();
        Ok(())
    }

    fn register_modules(
        &mut self,
        registry: Arc<ferric_core::registry::Registry>,
        modules: &mut Vec<Arc<dyn ferric_core::Module>>,
        config: Arc<ferric_core::config::ServerConfiguration>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        modules.push(Arc::new(TlsHttpModule {
            state: self.state.clone(),
            event_sink: build_composite_sink(&registry, &config.global_config, None),
        }));
        Ok(())
    }

    fn register_directives(&mut self, registry: &mut ferric_core::directives::DirectiveRegistry) {
        use ferric_core::directives::{Directive, DirectiveSubblock};
        registry
            .register(
                Directive {
                    name: "url",
                    usage: "url <url>",
                    description: "This directive specifies the URL of the remote TLS certificate endpoint.",
                    applicable_protocols: None,
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("tls"),
            )
            .register(
                Directive {
                    name: "refresh_interval",
                    usage: "refresh_interval <duration>",
                    description: "This directive specifies how often to refresh TLS certificates from the remote endpoint.",
                    applicable_protocols: None,
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("tls"),
            )
            .register(
                Directive {
                    name: "no_verification",
                    usage: "no_verification [bool]",
                    description: "This directive disables TLS certificate verification for the remote certificate endpoint.",
                    applicable_protocols: None,
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("tls"),
            )
            .register(
                Directive {
                    name: "on_demand",
                    usage: "on_demand [bool]",
                    description: "This directive enables automatic certificate fetching on demand for unknown hostnames.",
                    applicable_protocols: None,
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("tls"),
            )
            .register(
                Directive {
                    name: "on_demand_ask",
                    usage: "on_demand_ask <url>",
                    description: "This directive specifies the approval endpoint URL for on-demand certificate requests.",
                    applicable_protocols: None,
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("tls"),
            )
            .register(
                Directive {
                    name: "on_demand_ask_auth",
                    usage: "on_demand_ask_auth <header>",
                    description: "This directive sets the Authorization header value for the on-demand approval endpoint.",
                    applicable_protocols: None,
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("tls"),
            )
            .register(
                Directive {
                    name: "on_demand_ask_no_verification",
                    usage: "on_demand_ask_no_verification [bool]",
                    description: "This directive disables TLS verification for the on-demand approval endpoint.",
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
            config_validator_scoped_key!("tls", "http"),
            Box::new(validator::TlsHttpConfigurationValidator),
        );
    }
}
