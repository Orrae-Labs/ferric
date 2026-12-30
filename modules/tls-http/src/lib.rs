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

use crate::config::{CertEndpoint, Mode, TlsHttpConfig, TlsHttpOnDemandConfigData};
use crate::fetch::{
    CertifiedKeyLock, ErrorMessageLock, EventSinkLock, OnDemandHost, OnDemandRequest,
    fetch_tls_cert_loop, run_tls_http_background_task,
};

mod config;
mod fetch;
#[cfg(test)]
mod tests;
mod validator;

/// A certificate endpoint to poll for `host`, until `cancel` fires.
struct PollJob {
    endpoint: CertEndpoint,
    certified_key: CertifiedKeyLock,
    error_message: ErrorMessageLock,
    host: String,
    ocsp_handle: Option<OcspServiceHandle>,
    cancel: Arc<CancellationToken>,
}

/// On-demand mode state, shared by every on-demand config block and the
/// background listener, across reloads.
struct OnDemandState {
    /// Hosts of the configurations in use, and of the one being loaded.
    hosts: parking_lot::Mutex<Vec<Weak<OnDemandHost>>>,
    on_demand_tx: async_channel::Sender<OnDemandRequest>,
    on_demand_rx: async_channel::Receiver<OnDemandRequest>,
    event_sink: EventSinkLock,
    is_listening: AtomicBool,
}

impl OnDemandState {
    fn new() -> Self {
        let (tx, rx) = async_channel::bounded(ferric_tls::on_demand::REQUEST_QUEUE_LEN);
        Self {
            hosts: parking_lot::Mutex::new(Vec::new()),
            on_demand_tx: tx,
            on_demand_rx: rx,
            event_sink: Arc::new(parking_lot::RwLock::new(Arc::new(CompositeEventSink::new(
                Vec::new(),
            )))),
            is_listening: AtomicBool::new(false),
        }
    }

    /// The state for `config`: that of a host still in use with the same
    /// settings, or a new one.
    fn host(&self, config: TlsHttpOnDemandConfigData) -> Arc<OnDemandHost> {
        let mut hosts = self.hosts.lock();
        hosts.retain(|host| host.strong_count() > 0);
        if let Some(host) = hosts
            .iter()
            .filter_map(Weak::upgrade)
            .find(|host| *host.config() == config)
        {
            return host;
        }
        let host = Arc::new(OnDemandHost::new(config));
        hosts.push(Arc::downgrade(&host));
        host
    }
}

struct TlsHttpResolver {
    config: Arc<ServerConfig>,
    error_message: ErrorMessageLock,
}

#[async_trait::async_trait(?Send)]
impl TlsResolver for TlsHttpResolver {
    #[inline]
    fn get_tls_config(&self) -> Arc<ServerConfig> {
        self.config.clone()
    }

    #[inline]
    fn get_tls_background_error(&self, _server_name: Option<&str>) -> Option<String> {
        self.error_message.read().clone()
    }
}

impl TlsHttpResolver {
    fn new(
        config_builder: ConfigBuilder<ServerConfig, WantsServerCert>,
        cert_resolver: Arc<dyn ResolvesServerCert>,
        resumption: &SessionResumption,
        alpn: Option<&Vec<Vec<u8>>>,
        ocsp_handle: Option<&OcspServiceHandle>,
        error_message: ErrorMessageLock,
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
            error_message,
        }
    }
}

struct TlsHttpProvider {
    tx: async_channel::Sender<PollJob>,
    on_demand: Arc<OnDemandState>,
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
        let error_message = Arc::new(parking_lot::RwLock::new(None));

        let ocsp_handle = tls_config
            .ocsp
            .enabled
            .then(ferric_ocsp::get_service_handle);

        match http_config.mode {
            Mode::OnDemand { ask } => {
                let task_state = &self.on_demand;

                let host = task_state.host(TlsHttpOnDemandConfigData {
                    endpoint: http_config.endpoint,
                    ask,
                    filters: ctx.domain.clone(),
                    port: ctx.port,
                    is_ocsp_enabled: tls_config.ocsp.enabled,
                });

                let on_demand_resolver =
                    crate::fetch::OnDemandCertResolver::new(host, task_state.on_demand_tx.clone());

                ctx.resolver = Some(Arc::new(TlsHttpResolver::new(
                    config_builder,
                    Arc::new(on_demand_resolver),
                    &resumption,
                    ctx.alpn.as_ref(),
                    ocsp_handle.as_ref(),
                    error_message,
                )));
            }
            Mode::Polled => {
                let host = ctx
                    .domain
                    .host
                    .clone()
                    .or_else(|| ctx.domain.ip.map(|i| i.to_canonical().to_string()))
                    .unwrap_or_default();
                let certified_key = Arc::new(parking_lot::RwLock::new(None));
                let resolver = crate::fetch::PolledCertResolver::new(certified_key.clone());

                ctx.resolver = Some(Arc::new(TlsHttpResolver::new(
                    config_builder,
                    Arc::new(resolver),
                    &resumption,
                    ctx.alpn.as_ref(),
                    ocsp_handle.as_ref(),
                    error_message.clone(),
                )));

                // The channel is unbounded and the module loader keeps the receiver,
                // so the send cannot fail while this provider exists.
                let _receiver_gone = self.tx.try_send(PollJob {
                    endpoint: http_config.endpoint,
                    certified_key,
                    error_message,
                    host,
                    ocsp_handle,
                    cancel: ferric_core::shutdown::CONFIGURATION_TOKEN.load_full(),
                });
            }
        }

        Ok(())
    }
}

struct TlsHttpModule {
    rx: async_channel::Receiver<PollJob>,
    on_demand: Arc<OnDemandState>,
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
        let rx = self.rx.clone();
        let sink = self.event_sink.clone();
        runtime.spawn_secondary_task(async move {
            while let Ok(job) = rx.recv().await {
                tokio::spawn(job.cancel.deref().clone().run_until_cancelled_owned(
                    fetch_tls_cert_loop(
                        job.endpoint,
                        job.certified_key,
                        job.error_message,
                        job.host,
                        job.ocsp_handle,
                        sink.clone(),
                    ),
                ));
            }
        });

        // One listener serves every configuration, because each request names
        // the host it is for.
        let task_state = &self.on_demand;
        *task_state.event_sink.write() = self.event_sink.clone();
        if !task_state.is_listening.swap(true, Ordering::Relaxed) {
            runtime.spawn_secondary_task(run_tls_http_background_task(
                task_state.on_demand_rx.clone(),
                task_state.event_sink.clone(),
            ));
        }

        Ok(())
    }
}

#[derive(Clone)]
pub struct TlsHttpModuleLoader {
    tx: async_channel::Sender<PollJob>,
    rx: async_channel::Receiver<PollJob>,
    on_demand: Arc<OnDemandState>,
    loaded_module: Option<Arc<dyn ferric_core::Module>>,
}

impl Default for TlsHttpModuleLoader {
    fn default() -> Self {
        let (tx, rx) = async_channel::unbounded();
        Self {
            tx,
            rx,
            on_demand: Arc::new(OnDemandState::new()),
            loaded_module: None,
        }
    }
}

impl ModuleLoader for TlsHttpModuleLoader {
    fn register_providers(
        &mut self,
        registry: ferric_core::registry::RegistryBuilder,
    ) -> ferric_core::registry::RegistryBuilder {
        let tx = self.tx.clone();
        let on_demand = self.on_demand.clone();
        registry.with_provider::<TlsContext, _>(move || {
            Arc::new(TlsHttpProvider {
                tx: tx.clone(),
                on_demand: on_demand.clone(),
            })
        })
    }

    fn register_modules(
        &mut self,
        registry: Arc<ferric_core::registry::Registry>,
        modules: &mut Vec<Arc<dyn ferric_core::Module>>,
        config: Arc<ferric_core::config::ServerConfiguration>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let event_sink = build_composite_sink(&registry, &config.global_config, None);

        if self.loaded_module.is_none() {
            let module = Arc::new(TlsHttpModule {
                rx: self.rx.clone(),
                on_demand: self.on_demand.clone(),
                event_sink,
            });
            modules.push(module);
        }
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
