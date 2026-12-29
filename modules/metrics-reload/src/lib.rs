#![forbid(unsafe_code)]

use std::sync::Arc;

use ferric_core::Module;
use ferric_core::loader::ModuleLoader;
use ferric_core::registry::Registry;
use ferric_observability::build_composite_sink;

mod collect;

/// Module loader for the reload metrics collector.
#[derive(Default)]
pub struct ReloadMetricsModuleLoader {
    cache: Option<Arc<ReloadMetricsModule>>,
}

impl ModuleLoader for ReloadMetricsModuleLoader {
    fn register_modules(
        &mut self,
        registry: Arc<Registry>,
        modules: &mut Vec<Arc<dyn Module>>,
        config: Arc<ferric_core::config::ServerConfiguration>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let event_sink = build_composite_sink(&registry, &config.global_config, None);

        if self.cache.is_none() {
            let module = Arc::new(ReloadMetricsModule::new(event_sink));
            self.cache = Some(module.clone());
            modules.push(module);
        }

        Ok(())
    }
}

pub struct ReloadMetricsModule {
    event_sink: Arc<ferric_observability::CompositeEventSink>,
    cancel_token: tokio_util::sync::CancellationToken,
}

impl ReloadMetricsModule {
    fn new(event_sink: Arc<ferric_observability::CompositeEventSink>) -> Self {
        Self {
            event_sink,
            cancel_token: tokio_util::sync::CancellationToken::new(),
        }
    }
}

impl Module for ReloadMetricsModule {
    fn name(&self) -> &'static str {
        "metrics-reload"
    }

    fn start(
        &self,
        runtime: &mut ferric_core::runtime::Runtime,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let cancel_token = self.cancel_token.clone();
        let event_sink = self.event_sink.clone();

        runtime.spawn_secondary_task(async move {
            collect::collect_reload_metrics(event_sink, cancel_token).await;
        });

        Ok(())
    }
}

impl Drop for ReloadMetricsModule {
    fn drop(&mut self) {
        self.cancel_token.cancel();
    }
}
