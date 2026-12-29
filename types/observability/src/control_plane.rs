use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use ferric_core::config::layer::LayeredConfiguration;
use ferric_core::config::{
    ServerConfigurationBlock, ServerConfigurationInterpolatedStringPart, ServerConfigurationValue,
    Variables,
};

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
/// access logs) under the `ferric.control_plane.*` namespace. Span links
/// establish causal relationships between control plane events and data plane
/// traces.
///
/// The directive can appear at global, host, or location levels. When present
/// at multiple levels, the most specific level wins (location > host > global).
#[derive(Clone, Debug, Default)]
pub struct ControlPlaneConfig {
    /// Arbitrary key-value metadata defined by the control plane. A value with a variable that
    /// has no value is left out.
    pub metadata: Arc<BTreeMap<String, String>>,
    /// Static OpenTelemetry span links defined by the control plane.
    pub span_links: Arc<Vec<SpanLinkConfig>>,
}

impl ControlPlaneConfig {
    /// Reads the last `control_plane` directive of a block.
    ///
    /// Returns `None` when there is no `control_plane` directive with a block.
    /// The block itself may lack `metadata` and `span_links`. Only environment variables have a
    /// value here, since there is no request yet.
    #[must_use]
    pub fn from_block(block: &ServerConfigurationBlock) -> Option<Self> {
        let cp_entry = block.directives.get("control_plane")?.last()?;
        let cp_children = cp_entry.children.as_ref()?;
        Some(Self::extract(cp_children, &HashMap::new()))
    }

    /// Reads the `control_plane` directive of a layered configuration.
    ///
    /// Uses the most specific (highest priority) `control_plane` directive
    /// across all layers. This implements the precedence: location > host > global.
    #[must_use]
    pub fn from_layered(config: &LayeredConfiguration, variables: &impl Variables) -> Option<Self> {
        let entry = config.get_entry("control_plane", true)?;
        let children = entry.children.as_ref()?;
        Some(Self::extract(children, variables))
    }

    fn extract(cp_children: &ServerConfigurationBlock, variables: &impl Variables) -> Self {
        let metadata = cp_children
            .directives
            .get("metadata")
            .and_then(|entries| entries.last())
            .and_then(|entry| entry.children.as_ref())
            .map_or_default(|block| texts(block, variables));
        let span_links = Self::extract_span_links(cp_children, variables);
        Self {
            metadata: Arc::new(metadata),
            span_links,
        }
    }

    /// Extract span links from `span_links { ... }` sub-blocks.
    ///
    /// Each `span_links` block defines one link with `trace_id`, `span_id`,
    /// optional `sampled`, and optional `attributes`. A block without two valid
    /// ids defines none.
    fn extract_span_links(
        cp_children: &ServerConfigurationBlock,
        variables: &impl Variables,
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

            let attributes = children
                .directives
                .get("attributes")
                .and_then(|entries| entries.last())
                .and_then(|entry| entry.children.as_ref())
                .map_or_default(|block| texts(block, variables));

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

/// The `key "value"` directives of a block, without those that have no text.
fn texts(block: &ServerConfigurationBlock, variables: &impl Variables) -> BTreeMap<String, String> {
    block
        .directives
        .iter()
        .filter_map(|(key, entries)| {
            let value = entries.last()?.args.first()?;
            Some((key.clone(), text(value, variables)?))
        })
        .collect()
}

/// The text of a value, or `None` if it is no text or a variable in it has no value.
fn text(value: &ServerConfigurationValue, variables: &impl Variables) -> Option<String> {
    match value {
        ServerConfigurationValue::String(text, _) => Some(text.clone()),
        ServerConfigurationValue::InterpolatedString(parts, _) => parts
            .iter()
            .map(|part| match part {
                ServerConfigurationInterpolatedStringPart::String(text) => Some(text.clone()),
                ServerConfigurationInterpolatedStringPart::Variable(name) => {
                    name.strip_prefix("env.").map_or_else(
                        || variables.resolve(name),
                        |env_name| variables.resolve_env(env_name),
                    )
                }
            })
            .collect(),
        ServerConfigurationValue::Number(..)
        | ServerConfigurationValue::Float(..)
        | ServerConfigurationValue::Boolean(..) => None,
    }
}

fn configured_id<const DIGITS: usize>(
    link: &ServerConfigurationBlock,
    name: &str,
) -> Option<HexId<DIGITS>> {
    link.get_value(name)?.as_str()?.parse().ok()
}

#[cfg(test)]
mod tests {
    use ferric_core::config::ServerConfigurationDirectiveEntry;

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

    // Requirement: docs/configuration/observability/control-plane.md, "Variable interpolation":
    // a value has the text of its variables, and is left out where one has no value.
    #[test]
    fn variables_are_replaced_or_the_value_is_left_out() {
        let value = |parts: &[(&str, bool)]| {
            let parts = parts
                .iter()
                .map(|&(text, is_variable)| {
                    if is_variable {
                        ServerConfigurationInterpolatedStringPart::Variable(text.to_owned())
                    } else {
                        ServerConfigurationInterpolatedStringPart::String(text.to_owned())
                    }
                })
                .collect();
            vec![ServerConfigurationDirectiveEntry {
                args: vec![ServerConfigurationValue::InterpolatedString(parts, None)],
                ..ServerConfigurationDirectiveEntry::default()
            }]
        };
        let texts = || {
            nested(block(vec![
                ("host", value(&[("at ", false), ("request.host", true)])),
                // Cargo sets `CARGO_MANIFEST_DIR` for every test run.
                ("directory", value(&[("env.CARGO_MANIFEST_DIR", true)])),
                ("unset", value(&[("env.FERRIC_TEST_UNSET_METADATA", true)])),
            ]))
        };
        let mut span_link = link(&[("trace_id", TRACE_ID), ("span_id", SPAN_ID)]);
        let children = span_link.children.as_mut().unwrap();
        Arc::make_mut(&mut children.directives).insert("attributes".to_owned(), vec![texts()]);
        let control_plane = nested(block(vec![
            ("metadata", vec![texts()]),
            ("span_links", vec![span_link]),
        ]));
        let config = Arc::new(block(vec![("control_plane", vec![control_plane])]));
        let directory = std::env::var("CARGO_MANIFEST_DIR").unwrap();

        let before_a_request = ControlPlaneConfig::from_block(&config).unwrap();
        let expected = BTreeMap::from([("directory".to_owned(), directory.clone())]);
        assert_eq!(*before_a_request.metadata, expected);
        assert_eq!(*before_a_request.span_links[0].attributes, expected);

        let mut layered = LayeredConfiguration::new();
        layered.add_layer(config);
        let request = HashMap::from([("request.host".to_owned(), "a.example".to_owned())]);
        let in_a_request = ControlPlaneConfig::from_layered(&layered, &request).unwrap();
        let expected = BTreeMap::from([
            ("directory".to_owned(), directory),
            ("host".to_owned(), "at a.example".to_owned()),
        ]);
        assert_eq!(*in_a_request.metadata, expected);
        assert_eq!(*in_a_request.span_links[0].attributes, expected);
    }
}
