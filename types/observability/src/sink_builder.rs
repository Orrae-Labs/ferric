use std::sync::Arc;

use ferric_core::config::ServerConfigurationBlock;
use ferric_core::registry::Registry;

use crate::control_plane::ControlPlaneConfig;
use crate::sampler::{TraceSampler, TraceSamplingConfig};
use crate::{CompositeEventSink, ObservabilityConfigExtractor, ObservabilityContext};

/// Materializes sinks from observability providers using the global config.
///
/// Extracts observability blocks from the global configuration (both explicit
/// `observability { }` blocks and alias directives like `log`, `error_log`,
/// `console_log`), looks up each provider by name, and calls `provider.execute()`
/// to materialize the sinks.
///
/// When `trace_sampling` is provided, a `TraceSampler` is attached to the
/// resulting `CompositeEventSink` so that trace events are sampled before
/// dispatching to individual sinks.
///
/// When the global config contains a `control_plane { metadata { ... } }`
/// block, the metadata key-value pairs are passed to each provider via the
/// `ObservabilityContext` so they can be included as attributes in
/// observability signals.
pub fn build_composite_sink(
    registry: &Registry,
    global_config: &Arc<ServerConfigurationBlock>,
    trace_sampling: Option<&TraceSamplingConfig>,
) -> Arc<CompositeEventSink> {
    let mut sinks = Vec::new();

    let control_plane_metadata = ControlPlaneConfig::from_block(global_config).map(|c| c.metadata);

    if let Some(observability_registry) = registry.get_provider_registry::<ObservabilityContext>() {
        let extractor = ObservabilityConfigExtractor::new(global_config.as_ref());
        let observability_blocks = extractor.extract_observability_blocks();

        for block in observability_blocks {
            let Some(provider_name) = block.get_value("provider").and_then(|v| v.as_str()) else {
                continue;
            };

            // Validation refuses a block with a missing or unknown provider.
            let Some(provider) = observability_registry.get(provider_name) else {
                continue;
            };

            let mut ctx = ObservabilityContext {
                log_config: Arc::new(block),
                sink: None,
                control_plane_metadata: control_plane_metadata.clone(),
            };
            match provider.execute(&mut ctx) {
                Ok(()) => sinks.extend(ctx.sink),
                Err(error) => {
                    ferric_core::log_error!(
                        "The observability provider '{}' does not work: {error}",
                        provider.name()
                    );
                }
            }
        }
    }

    let sampler = trace_sampling.map(TraceSampler::new);
    CompositeEventSink::for_global_configuration(sinks, sampler)
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc::{Sender, channel};

    use ferric_core::config::{ServerConfigurationDirectiveEntry, ServerConfigurationValue};
    use ferric_core::providers::Provider;
    use ferric_core::registry::RegistryBuilder;
    use ferric_core::shutdown::ConfigurationLoad;

    use super::*;
    use crate::{Event, EventSink, Measurement, MetricEvent, UnsignedOrFloat};

    /// Reports the `target` of its block for each event.
    struct ReportsTarget(Sender<String>);

    struct TargetSink(Sender<String>, String);

    impl EventSink for TargetSink {
        fn processes_traces(&self) -> bool {
            self.1 == "second"
        }

        fn processes_access(&self) -> bool {
            self.1 == "second"
        }

        fn emit(&self, _event: Event) {
            self.0.send(self.1.clone()).unwrap();
        }
    }

    impl Provider<ObservabilityContext> for ReportsTarget {
        fn name(&self) -> &'static str {
            "test"
        }

        fn execute(
            &self,
            ctx: &mut ObservabilityContext,
        ) -> Result<(), Box<dyn std::error::Error>> {
            let target = ctx.log_config.get_value("target").unwrap();
            let target = target.as_str().unwrap().to_owned();
            ctx.sink = Some(Arc::new(TargetSink(self.0.clone(), target)));
            Ok(())
        }
    }

    fn block<const N: usize>(
        directives: [(&str, ServerConfigurationDirectiveEntry); N],
    ) -> ServerConfigurationBlock {
        ServerConfigurationBlock {
            directives: Arc::new(
                directives
                    .into_iter()
                    .map(|(name, entry)| (name.to_owned(), vec![entry]))
                    .collect(),
            ),
            ..ServerConfigurationBlock::default()
        }
    }

    fn global_config(target: &str) -> Arc<ServerConfigurationBlock> {
        let value = |value: &str| ServerConfigurationDirectiveEntry {
            args: vec![ServerConfigurationValue::String(value.to_owned(), None)],
            ..ServerConfigurationDirectiveEntry::default()
        };
        Arc::new(block([(
            "observability",
            ServerConfigurationDirectiveEntry {
                children: Some(block([
                    ("provider", value("test")),
                    ("target", value(target)),
                ])),
                ..ServerConfigurationDirectiveEntry::default()
            },
        )]))
    }

    // Requirement: work that a reload does not stop reports to the sinks of
    // the configuration in use, not to those it was started with.
    #[test]
    fn a_kept_sink_follows_the_configuration_in_use() {
        let _loads = crate::CONFIGURATION_LOADS.lock();
        let (sender, targets) = channel();
        let registry = RegistryBuilder::new()
            .with_provider::<ObservabilityContext, _>(move || {
                Arc::new(ReportsTarget(sender.clone()))
            })
            .build();
        let load = |target| {
            let load = ConfigurationLoad::begin();
            let sink = build_composite_sink(&registry, &global_config(target), None);
            (load, sink)
        };
        let target_of = |sink: &CompositeEventSink| {
            assert!(!sink.is_empty());
            sink.emit(Event::Metric(MetricEvent {
                name: "test",
                attributes: Vec::new(),
                measurement: Measurement::Counter(UnsignedOrFloat::U64(1)),
                unit: None,
                description: None,
                trace_context: None,
            }));
            targets.try_recv().unwrap()
        };

        let (first_load, first) = load("first");
        first_load.accept();
        assert_eq!(target_of(&first), "first");

        let (refused_load, refused) = load("refused");
        assert_eq!(target_of(&first), "first");
        drop(refused_load);
        assert_eq!(target_of(&first), "first");
        assert_eq!(target_of(&refused), "first");
        assert!(!first.has_trace_sinks() && !first.has_access_sinks());

        let (second_load, second) = load("second");
        second_load.accept();
        assert_eq!(target_of(&first), "second");
        assert_eq!(target_of(&second), "second");
        assert!(first.has_trace_sinks() && first.has_access_sinks());
    }
}
