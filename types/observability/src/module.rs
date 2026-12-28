//! Types used by observability sink modules.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Once};

use crate::Event;

/// An event bundled with its configuration for channel transport.
///
/// Observability backend modules (console, file, Prometheus, `StatsD`, OTLP)
/// receive events through an `async_channel`. This wrapper carries the event
/// along with the configuration block and control plane metadata needed
/// to format and emit it.
pub struct ConfiguredEvent {
    /// The observability event.
    pub event: Arc<Event>,
    /// The observability configuration block for the target backend.
    pub log_config: Arc<ferron_core::config::ServerConfigurationBlock>,
    /// Control plane metadata to include as attributes.
    pub control_plane_metadata: Option<Arc<BTreeMap<String, String>>>,
}

/// Capacity of the bounded event channel for observability backends.
///
/// Each queue slot holds a `ConfiguredEvent` envelope; the events themselves
/// are reference-counted so payloads are shared between sender and receiver.
pub const EVENT_CHANNEL_CAPACITY: usize = 131_072;

/// Lazily-initialized bounded event channel shared between an observability
/// backend's provider factory and its background module.
///
/// Module loaders are constructed for every backend in `default_profile()`
/// before the configuration is known, so allocating the channel eagerly in
/// `Default` wastes ~4 MB per backend when it is never configured. Holding
/// this shared cell instead defers the allocation until the backend is
/// actually selected by the configuration.
pub struct SharedEventChannel {
    cell: std::sync::OnceLock<(
        async_channel::Sender<ConfiguredEvent>,
        async_channel::Receiver<ConfiguredEvent>,
    )>,
}

impl SharedEventChannel {
    /// Create an empty (unallocated) channel cell.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            cell: std::sync::OnceLock::new(),
        }
    }

    /// Get the channel, allocating it on first use.
    pub fn get_or_init(
        &self,
    ) -> &(
        async_channel::Sender<ConfiguredEvent>,
        async_channel::Receiver<ConfiguredEvent>,
    ) {
        self.cell
            .get_or_init(|| async_channel::bounded(EVENT_CHANNEL_CAPACITY))
    }
}

impl Default for SharedEventChannel {
    fn default() -> Self {
        Self::new()
    }
}

/// Returns the observability blocks of the global configuration and of the
/// hosts that select `provider_name`.
///
/// This covers both explicit `observability { provider <name>; ... }` blocks
/// and alias directives (`log`/`error_log` map to `file`, `console_log`
/// maps to `console`).
///
/// A backend takes its endpoints from here, not from the events it receives.
/// Those can come from a request that a replaced configuration still serves.
#[must_use]
pub fn provider_blocks(
    config: &ferron_core::config::ServerConfiguration,
    provider_name: &str,
) -> Vec<ferron_core::config::ServerConfigurationBlock> {
    use crate::config::ObservabilityConfigExtractor;

    let hosts = config
        .ports
        .values()
        .flatten()
        .flat_map(|port| port.hosts.iter().map(|(_, host_block)| host_block));
    std::iter::once(config.global_config.as_ref())
        .chain(hosts)
        .filter_map(|block| {
            ObservabilityConfigExtractor::new(block)
                .extract_observability_blocks()
                .ok()
        })
        .flatten()
        .filter(|block| block.get_value("provider").and_then(|v| v.as_str()) == Some(provider_name))
        .collect()
}

/// Returns true if any of the [`provider_blocks`] selects `provider_name`.
#[must_use]
pub fn config_uses_provider(
    config: &ferron_core::config::ServerConfiguration,
    provider_name: &str,
) -> bool {
    !provider_blocks(config, provider_name).is_empty()
}

/// Once guard shared by all observability backends for warn-once dropped-event
/// logging. The warning text includes the backend name, so the single guard is
/// sufficient.
static DROPPED_EVENT: Once = Once::new();

/// Send an event through the channel, updating queue and drop metrics.
///
/// If the channel is full, the event is dropped and a warn-once log is emitted.
pub fn try_send_event(
    sender: &async_channel::Sender<ConfiguredEvent>,
    event: Arc<Event>,
    log_config: &Arc<ferron_core::config::ServerConfigurationBlock>,
    control_plane_metadata: &Option<Arc<BTreeMap<String, String>>>,
    backend_name: &str,
) {
    if matches!(
        sender.try_send(ConfiguredEvent {
            event,
            log_config: log_config.clone(),
            control_plane_metadata: control_plane_metadata.clone(),
        }),
        Ok(())
    ) {
        ferron_core::admin::ADMIN_METRICS
            .observability_event_queue_len
            .fetch_add(1, Ordering::Relaxed);
    } else {
        ferron_core::admin::ADMIN_METRICS
            .observability_events_dropped
            .fetch_add(1, Ordering::Relaxed);

        DROPPED_EVENT.call_once(|| {
            ferron_core::log_warn!(
                "Observability event dropped (`{}` observability backend). \
                 This may be caused by high server load.",
                backend_name
            );
        });
    }
}

/// Format control-plane metadata as a `[k=v ...] ` prefix for log lines.
///
/// Returns an empty string when there is no metadata.
#[must_use]
pub fn format_metadata_prefix(metadata: Option<&BTreeMap<String, String>>) -> String {
    match metadata {
        Some(meta) if !meta.is_empty() => {
            let parts: Vec<String> = meta.iter().map(|(k, v)| format!("{k}={v}")).collect();
            format!("[{}] ", parts.join(" "))
        }
        _ => String::new(),
    }
}
