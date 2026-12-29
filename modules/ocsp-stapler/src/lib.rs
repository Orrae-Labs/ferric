//! OCSP stapler module for Ferric.
//!
//! This module initializes the OCSP stapling service on the secondary tokio
//! runtime during server startup.
//!
//! Once loaded, any TLS provider can use `ferric_ocsp::get_service_handle()` to
//! wrap its certificate resolver with `OcspStapler` for automatic OCSP stapling.

#![forbid(unsafe_code)]

use std::sync::Arc;

mod background;
mod cert;
mod crypto;
mod der;
mod fetch;
mod telemetry;
#[cfg(test)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches the tests; `pub` would trip `unreachable_pub`"
)]
mod test_pki;
mod verify;

use ferric_core::loader::ModuleLoader;
use ferric_core::registry::Registry;
use ferric_core::{Module, log_debug};
use ferric_observability::build_composite_sink;

struct OcspStaplerModule {
    event_sink: Arc<ferric_observability::CompositeEventSink>,
}

impl Module for OcspStaplerModule {
    fn name(&self) -> &'static str {
        "ocsp-stapler"
    }

    fn start(
        &self,
        runtime: &mut ferric_core::runtime::Runtime,
    ) -> Result<(), Box<dyn std::error::Error>> {
        ferric_ocsp::set_event_sink(self.event_sink.clone());

        match ferric_ocsp::take_ocsp_startup_state() {
            Ok(ferric_ocsp::OcspStartupState {
                receiver,
                cache,
                host_map,
                cancel_token,
            }) => {
                runtime.spawn_secondary_task(crate::background::background_ocsp_task(
                    receiver,
                    cache,
                    host_map,
                    cancel_token,
                    self.event_sink.clone(),
                ));
            }
            Err(ferric_ocsp::AlreadyInitialized) => {
                log_debug!("OCSP stapling service already running (reusing existing instance)");
            }
        }
        Ok(())
    }
}

#[derive(Clone, Default)]
pub struct OcspStaplerModuleLoader;

impl ModuleLoader for OcspStaplerModuleLoader {
    fn register_modules(
        &mut self,
        registry: Arc<Registry>,
        modules: &mut Vec<Arc<dyn ferric_core::Module>>,
        config: Arc<ferric_core::config::ServerConfiguration>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let event_sink = build_composite_sink(&registry, &config.global_config, None);
        modules.push(Arc::new(OcspStaplerModule { event_sink }));
        Ok(())
    }
}
