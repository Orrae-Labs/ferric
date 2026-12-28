use std::collections::BTreeMap;
use std::sync::Arc;

use ferron_core::config::layer::LayeredConfiguration;

use crate::{HexId, SpanId, TraceId};

/// A single OpenTelemetry span link configuration.
///
/// Span links connect causally related spans that do not have a direct
/// parent-child relationship. For example, a control plane event that
/// triggers multiple data plane requests would link to each resulting
/// request span.
#[derive(Clone, Debug)]
pub struct SpanLinkConfig {
    pub trace_id: TraceId,
    pub span_id: SpanId,
    /// Whether the linked span was sampled (defaults to false).
    pub sampled: bool,
    pub attributes: Arc<BTreeMap<String, String>>,
}

/// Configuration for cross-plane traceability metadata.
///
/// The `control_plane` block allows the control plane (e.g. a Kubernetes
/// ingress controller) to embed arbitrary key-value pairs and static OpenTelemetry
/// span links in the server configuration. Metadata values are automatically
/// included as attributes on all observability signals (traces, logs, metrics,
/// access logs) under the `ferron.control_plane.*` namespace. Span links
/// establish causal relationships between control plane events and data plane
/// traces.
///
/// The directive can appear at global, host, or location levels. When present
/// at multiple levels, the most specific level wins (location > host > global).
#[derive(Clone, Debug, Default)]
pub struct ControlPlaneConfig {
    /// Arbitrary key-value metadata defined by the control plane.
    pub metadata: Arc<BTreeMap<String, String>>,
    /// Static OpenTelemetry span links defined by the control plane.
    pub span_links: Arc<Vec<SpanLinkConfig>>,
}

impl ControlPlaneConfig {
    /// Reads the first `control_plane` directive of a block.
    ///
    /// Returns `None` when there is no `control_plane` directive with a block.
    /// The block itself may lack `metadata` and `span_links`.
    #[must_use]
    pub fn from_block(block: &ferron_core::config::ServerConfigurationBlock) -> Option<Self> {
        let cp_entry = block.directives.get("control_plane")?.first()?;
        let cp_children = cp_entry.children.as_ref()?;
        Some(Self::extract(cp_children))
    }

    /// Reads the `control_plane` directive of a layered configuration.
    ///
    /// Uses the most specific (highest priority) `control_plane` directive
    /// across all layers. This implements the precedence: location > host > global.
    #[must_use]
    pub fn from_layered(config: &LayeredConfiguration) -> Option<Self> {
        let entries = config.get_entries("control_plane", true);
        let entry = entries.first()?;
        let children = entry.children.as_ref()?;
        Some(Self::extract(children))
    }

    fn extract(cp_children: &ferron_core::config::ServerConfigurationBlock) -> Self {
        let metadata = Self::extract_metadata(cp_children);
        let span_links = Self::extract_span_links(cp_children);
        Self {
            metadata,
            span_links,
        }
    }

    fn extract_metadata(
        cp_children: &ferron_core::config::ServerConfigurationBlock,
    ) -> Arc<BTreeMap<String, String>> {
        let Some(metadata_children) = cp_children
            .directives
            .get("metadata")
            .and_then(|entries| entries.first())
            .and_then(|entry| entry.children.as_ref())
        else {
            return Arc::default();
        };

        let mut metadata = BTreeMap::new();
        for (key, entries) in metadata_children.directives.iter() {
            if let Some(entry) = entries.first()
                && let Some(value) = entry
                    .args
                    .first()
                    .and_then(|v| v.as_str())
                    .map(std::string::ToString::to_string)
            {
                metadata.insert(key.clone(), value);
            }
        }
        Arc::new(metadata)
    }

    /// Extract span links from `span_links { ... }` sub-blocks.
    ///
    /// Each `span_links` block defines one link with `trace_id`, `span_id`,
    /// optional `sampled`, and optional `attributes`. A block without two valid
    /// ids defines none.
    fn extract_span_links(
        cp_children: &ferron_core::config::ServerConfigurationBlock,
    ) -> Arc<Vec<SpanLinkConfig>> {
        let Some(entries) = cp_children.directives.get("span_links") else {
            return Arc::new(Vec::new());
        };

        let mut links = Vec::new();
        for entry in entries {
            let Some(children) = entry.children.as_ref() else {
                continue;
            };

            let (Some(trace_id), Some(span_id)) = (
                configured_id(children, "trace_id"),
                configured_id(children, "span_id"),
            ) else {
                continue;
            };

            // `sampled` is a boolean flag, so the bare directive form means
            // `true`, the same as every other boolean directive.
            let sampled = children.get_flag("sampled");

            let mut attributes = BTreeMap::new();
            if let Some(attrs_entries) = children.directives.get("attributes")
                && let Some(attrs_entry) = attrs_entries.first()
                && let Some(attrs_children) = attrs_entry.children.as_ref()
            {
                for (key, key_entries) in attrs_children.directives.iter() {
                    if let Some(key_entry) = key_entries.first()
                        && let Some(value) = key_entry
                            .args
                            .first()
                            .and_then(|v| v.as_str())
                            .map(std::string::ToString::to_string)
                    {
                        attributes.insert(key.clone(), value);
                    }
                }
            }

            links.push(SpanLinkConfig {
                trace_id,
                span_id,
                sampled,
                attributes: Arc::new(attributes),
            });
        }

        Arc::new(links)
    }
}

fn configured_id<const DIGITS: usize>(
    link: &ferron_core::config::ServerConfigurationBlock,
    name: &str,
) -> Option<HexId<DIGITS>> {
    link.get_value(name)?.as_str()?.parse().ok()
}

#[cfg(test)]
mod tests {
    use ferron_core::config::{
        ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationValue,
    };

    use super::*;

    const TRACE_ID: &str = "4bf92f3577b34da6a3ce929d0e0e4736";
    const SPAN_ID: &str = "00f067aa0ba902b7";

    fn block(
        directives: Vec<(&str, Vec<ServerConfigurationDirectiveEntry>)>,
    ) -> ServerConfigurationBlock {
        ServerConfigurationBlock {
            directives: Arc::new(
                directives
                    .into_iter()
                    .map(|(name, entries)| (name.to_owned(), entries))
                    .collect(),
            ),
            ..ServerConfigurationBlock::default()
        }
    }

    fn nested(children: ServerConfigurationBlock) -> ServerConfigurationDirectiveEntry {
        ServerConfigurationDirectiveEntry {
            children: Some(children),
            ..ServerConfigurationDirectiveEntry::default()
        }
    }

    fn link(ids: &[(&str, &str)]) -> ServerConfigurationDirectiveEntry {
        let id = |value: &str| ServerConfigurationDirectiveEntry {
            args: vec![ServerConfigurationValue::String(value.to_owned(), None)],
            ..ServerConfigurationDirectiveEntry::default()
        };
        nested(block(
            ids.iter()
                .map(|(name, value)| (*name, vec![id(value)]))
                .collect(),
        ))
    }

    // Requirement: a span link needs a trace id of 32 and a span id of 16 hex
    // digits, and a bad link does not affect the others.
    #[test]
    fn a_link_without_two_valid_ids_is_left_out() {
        let links = vec![
            link(&[("trace_id", "zzzz"), ("span_id", "zzzz")]),
            link(&[("trace_id", TRACE_ID)]),
            link(&[("trace_id", SPAN_ID), ("span_id", TRACE_ID)]),
            link(&[("trace_id", TRACE_ID), ("span_id", SPAN_ID)]),
        ];
        let control_plane = nested(block(vec![("span_links", links)]));
        let config = block(vec![("control_plane", vec![control_plane])]);

        let parsed = ControlPlaneConfig::from_block(&config).unwrap();
        let ids: Vec<_> = parsed
            .span_links
            .iter()
            .map(|link| (link.trace_id.to_string(), link.span_id.to_string()))
            .collect();
        assert_eq!(ids, [(TRACE_ID.to_owned(), SPAN_ID.to_owned())]);
    }
}
