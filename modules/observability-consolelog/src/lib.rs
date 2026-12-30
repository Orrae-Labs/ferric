#![forbid(unsafe_code)]

use std::sync::Arc;

use ferric_core::config::validator::{
    ConfigurationValidationError, ConfigurationValidator, validate_scoped_block_flat,
};
use ferric_core::loader::ModuleLoader;
use ferric_core::providers::Provider;
use ferric_core::registry::Registry;
use ferric_core::{Module, config_validator_scoped_key, log_debug, log_error, log_info, log_warn};
use ferric_observability::log_output::{FailureLog, format_access_event};
use ferric_observability::module::{
    ConfiguredEvent, EventSender, SharedEventChannel, config_uses_provider, count_received,
    finish_before_exit, format_metadata_prefix,
};
use ferric_observability::{Event, EventSink, LogLevel, ObservabilityContext};

struct ConsoleEventSink {
    events: EventSender,
}

#[inline]
const fn is_console_event(event: &Event) -> bool {
    match event {
        Event::Access(_) | Event::Log(_) => true,
        Event::Metric(_) | Event::Trace(_) => false,
    }
}

impl EventSink for ConsoleEventSink {
    #[inline]
    fn emit(&self, event: Event) {
        if is_console_event(&event) {
            self.events.send(Arc::new(event));
        }
    }

    #[inline]
    fn emit_arc(&self, event: std::sync::Arc<Event>) {
        if is_console_event(&event) {
            self.events.send(event);
        }
    }

    fn processes_access(&self) -> bool {
        true
    }
}

struct ConsoleObservabilityModule {
    inner: async_channel::Receiver<ConfiguredEvent>,
    cancel_token: tokio_util::sync::CancellationToken,
    registry: Arc<Registry>,
}

impl Module for ConsoleObservabilityModule {
    fn name(&self) -> &'static str {
        "observability-consolelog"
    }

    fn start(
        &self,
        _runtime: &mut ferric_core::runtime::Runtime,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let cancel_token = self.cancel_token.clone();
        let registry = self.registry.clone();

        let rx = self.inner.clone();
        let runtime = tokio::runtime::Builder::new_current_thread().build()?;
        let unfinished = finish_before_exit("console", cancel_token.clone());
        std::thread::Builder::new()
            .name("Console logging".to_string())
            .spawn(move || {
                runtime.block_on(write_events(rx, cancel_token, registry));
                drop(unfinished);
            })?;

        Ok(())
    }
}

/// Writes the events until `cancel_token` is cancelled, then those that are queued.
async fn write_events(
    events: async_channel::Receiver<ConfiguredEvent>,
    cancel_token: tokio_util::sync::CancellationToken,
    registry: Arc<Registry>,
) {
    let mut failures = FailureLog::new();
    while let Some(Ok(event)) = cancel_token.run_until_cancelled(events.recv()).await {
        write_event(&count_received(event), &registry, &mut failures);
    }
    for _ in 0..events.len() {
        if let Ok(event) = events.try_recv() {
            write_event(&count_received(event), &registry, &mut failures);
        }
    }
}

fn write_event(event: &ConfiguredEvent, registry: &Registry, failures: &mut FailureLog) {
    match &*event.event {
        Event::Access(access_event) => {
            // Prefer event-level metadata over provider-level metadata
            let effective_metadata = access_event
                .control_plane_metadata()
                .or(event.control_plane_metadata.as_deref());
            let cp_prefix = format_metadata_prefix(effective_metadata);
            match format_access_event(access_event, &event.log_config, registry) {
                Ok(message) => log_info!("{}{}", cp_prefix, message),
                Err(error) => failures.report(&error),
            }
        }
        Event::Log(log_event) => {
            let trace_id_part = log_event
                .trace_context
                .as_ref()
                .map_or_default(|t| format!("[trace={}] ", t.trace_id));
            match log_event.level {
                LogLevel::Error => log_error!("{}{}", trace_id_part, log_event.message),
                LogLevel::Warn => log_warn!("{}{}", trace_id_part, log_event.message),
                LogLevel::Info => log_info!("{}{}", trace_id_part, log_event.message),
                LogLevel::Debug => log_debug!("{}{}", trace_id_part, log_event.message),
            }
        }
        // Console logging does not print metrics or traces.
        Event::Metric(_) | Event::Trace(_) => (),
    }
}

impl Drop for ConsoleObservabilityModule {
    fn drop(&mut self) {
        self.cancel_token.cancel();
    }
}

struct ConsoleObservabilityProvider {
    shared: Arc<SharedEventChannel>,
}

impl Provider<ObservabilityContext> for ConsoleObservabilityProvider {
    fn name(&self) -> &'static str {
        "console"
    }

    fn execute(&self, ctx: &mut ObservabilityContext) -> Result<(), Box<dyn std::error::Error>> {
        ctx.sink = Some(Arc::new(ConsoleEventSink {
            events: self.shared.sender(ctx, "console"),
        }));
        Ok(())
    }
}

pub struct ConsoleObservabilityModuleLoader {
    cache: Option<Arc<ConsoleObservabilityModule>>,
    shared: Arc<SharedEventChannel>,
}

impl Default for ConsoleObservabilityModuleLoader {
    fn default() -> Self {
        Self {
            cache: None,
            // The event channel is allocated lazily once the backend is
            // actually selected by the configuration (see `register_modules`
            // and provider `execute`), avoiding ~4 MB of idle memory per
            // unused backend.
            shared: Arc::new(SharedEventChannel::new()),
        }
    }
}

impl ModuleLoader for ConsoleObservabilityModuleLoader {
    fn register_providers(
        &mut self,
        registry: ferric_core::registry::RegistryBuilder,
    ) -> ferric_core::registry::RegistryBuilder {
        let shared = self.shared.clone();

        registry.with_provider::<ObservabilityContext, _>(move || {
            Arc::new(ConsoleObservabilityProvider {
                shared: shared.clone(),
            })
        })
    }

    fn register_modules(
        &mut self,
        registry: Arc<ferric_core::registry::Registry>,
        modules: &mut Vec<Arc<dyn ferric_core::Module>>,
        config: Arc<ferric_core::config::ServerConfiguration>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        if !config_uses_provider(&config, "console") {
            return Ok(());
        }
        if self.cache.is_none() {
            let module = Arc::new(ConsoleObservabilityModule {
                inner: self.shared.receiver(),
                cancel_token: tokio_util::sync::CancellationToken::new(),
                registry,
            });

            self.cache = Some(module.clone());
            modules.push(module);
        }

        Ok(())
    }

    fn register_directives(&mut self, registry: &mut ferric_core::directives::DirectiveRegistry) {
        use ferric_core::directives::{Directive, DirectiveSubblock};
        registry.register(
            Directive {
                name: "format",
                usage: "format { ... }",
                description: "This directive configures the log format for the console provider. Delegates to a log format sub-block (text or json).",
                applicable_protocols: None,
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("observability"),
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
            config_validator_scoped_key!("observability", "console"),
            Box::new(ConsoleObservabilityConfigValidator),
        );
    }
}

struct ConsoleObservabilityConfigValidator;

impl ConfigurationValidator for ConsoleObservabilityConfigValidator {
    fn validate_block(
        &self,
        config: &ferric_core::config::ServerConfigurationBlock,
        validator_ctx: &mut ferric_core::config::validator::ConfigurationValidatorContext,
    ) -> Result<(), ConfigurationValidationError> {
        validate_scoped_block_flat(config, validator_ctx, "format", "logformat", Some("text"))?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;

    use ferric_observability::LogEvent;

    use super::*;

    // Requirement: a shutdown leaves no event in the queue, nor in the gauge of its length.
    #[tokio::test]
    async fn queued_events_are_written_at_the_end() {
        let channel = SharedEventChannel::new();
        let sender = channel.sender(&ObservabilityContext::new(Arc::default()), "console");
        for _ in 0..100 {
            sender.send(Arc::new(Event::Log(LogEvent {
                level: LogLevel::Debug,
                message: String::new(),
                summary: "".into(),
                target: "test",
                attributes: Vec::new(),
                trace_context: None,
            })));
        }
        let queue_len = &ferric_core::admin::ADMIN_METRICS.observability_event_queue_len;
        let queued = queue_len.load(Ordering::Relaxed);

        let cancel_token = tokio_util::sync::CancellationToken::new();
        cancel_token.cancel();
        let registry = ferric_core::registry::RegistryBuilder::new().build();
        write_events(channel.receiver(), cancel_token, registry).await;

        assert!(channel.receiver().is_empty());
        assert_eq!(queue_len.load(Ordering::Relaxed), queued - 100);
    }
}
