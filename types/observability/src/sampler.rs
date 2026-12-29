use std::borrow::Cow;
use std::fmt;

use ferric_core::cast::{f64_to_u64_saturating, u64_to_f64};
use ferric_core::config::validator::ConfigurationValidatorContext;
use ferric_core::config::{
    ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationValue,
};

use crate::{Parent, TraceAttributeValue, TraceId};

/// Sampling mode for traces.
#[derive(Debug, Clone, PartialEq)]
pub enum TraceSamplingMode {
    /// Sample every trace.
    AlwaysOn,
    /// Sample no traces.
    AlwaysOff,
    /// Respect the parent span's sampling decision; `AlwaysOn` for root spans.
    ParentBasedAlwaysOn,
    /// Sample a fixed ratio of traces based on trace ID.
    TraceIdRatioBased {
        /// Sampling ratio in [0.0, 1.0]. 0.0 means never sample, 1.0 means always sample.
        ratio: f64,
    },
    /// Parent-based with `TraceIdRatioBased` for root spans.
    ParentBasedTraceIdRatio {
        /// Sampling ratio for root spans in [0.0, 1.0].
        ratio: f64,
    },
    /// Sample a trace based on the attributes of its root span set before the span is built.
    AttributeBased {
        /// Rules evaluated in order; the first matching rule causes sampling.
        rules: Vec<AttributeSamplingRule>,
        /// Action when no rule matches.
        default_action: AttributeBasedDefaultAction,
    },
}

impl TraceSamplingMode {
    /// Whether a trace without a parent starts as sampled.
    ///
    /// `AttributeBased` decides about a trace once the attributes of its root span
    /// are known, so its traces start as sampled.
    #[must_use]
    pub fn keeps_root(&self, trace_id: &TraceId) -> bool {
        match self {
            Self::AlwaysOn | Self::ParentBasedAlwaysOn | Self::AttributeBased { .. } => true,
            Self::AlwaysOff => false,
            Self::TraceIdRatioBased { ratio } | Self::ParentBasedTraceIdRatio { ratio } => {
                trace_id_ratio_sample(trace_id, *ratio)
            }
        }
    }

    /// The threshold that decides about a trace without a parent.
    ///
    /// `None` when the mode does not sample by ratio, or when the ratio keeps
    /// every trace or none.
    #[must_use]
    pub fn root_threshold(&self) -> Option<SamplingThreshold> {
        match self {
            Self::TraceIdRatioBased { ratio } | Self::ParentBasedTraceIdRatio { ratio } => {
                SamplingThreshold::from_ratio(*ratio)
            }
            Self::AlwaysOn
            | Self::ParentBasedAlwaysOn
            | Self::AlwaysOff
            | Self::AttributeBased { .. } => None,
        }
    }
}

/// The part of all traces that a ratio rejects, in units of 2^-56.
///
/// A trace is kept when its randomness, the last 56 bits of its ID, reaches the
/// threshold. All services that follow this rule keep the same traces
/// (OpenTelemetry, `TraceState: Probability Sampling`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SamplingThreshold(u64);

impl SamplingThreshold {
    const HEX_DIGITS: usize = 14;
    const END: u64 = 1 << 56;

    /// `None` for a ratio that keeps every trace or none.
    #[must_use]
    pub fn from_ratio(ratio: f64) -> Option<Self> {
        if !(ratio > 0.0 && ratio < 1.0) {
            return None;
        }
        let kept = f64_to_u64_saturating(ratio * u64_to_f64(Self::END));
        // The smallest ratio that a threshold can express is 2^-56.
        Some(Self(Self::END.saturating_sub(kept.max(1))))
    }

    #[must_use]
    pub fn keeps(self, trace_id: &TraceId) -> bool {
        trace_id.low_u64() % Self::END >= self.0
    }
}

/// The `th` value of the `ot` entry in `tracestate`: 14 hex digits without the
/// zeros at the end.
impl fmt::Display for SamplingThreshold {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let digits = format!("{:0width$x}", self.0, width = Self::HEX_DIGITS);
        let significant = digits.trim_end_matches('0');
        f.write_str(if significant.is_empty() {
            "0"
        } else {
            significant
        })
    }
}

/// A rule for attribute-based sampling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttributeSamplingRule {
    /// The attribute key to match against.
    pub attribute: String,
    /// How to match the attribute value.
    pub matcher: AttributeMatcher,
}

/// Matcher for attribute-based sampling rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttributeMatcher {
    Exact(String),
    Prefix(String),
    /// Match if the attribute exists (any value).
    Exists,
}

/// Default action when no attribute-based sampling rules match.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AttributeBasedDefaultAction {
    /// Sample traces that don't match any rule.
    Sample,
    /// Drop traces that don't match any rule.
    #[default]
    Drop,
}

/// Trace sampling configuration.
#[derive(Debug, Clone, PartialEq)]
pub struct TraceSamplingConfig {
    /// The sampling mode to use.
    pub mode: TraceSamplingMode,
}

impl Default for TraceSamplingConfig {
    #[inline]
    fn default() -> Self {
        Self {
            mode: TraceSamplingMode::ParentBasedAlwaysOn,
        }
    }
}

/// Trace sampler that evaluates sampling decisions without `OTel` SDK dependencies.
#[derive(Debug, Clone, PartialEq)]
pub struct TraceSampler {
    mode: TraceSamplingMode,
}

impl TraceSampler {
    #[inline]
    #[must_use]
    pub fn new(config: &TraceSamplingConfig) -> Self {
        Self {
            mode: config.mode.clone(),
        }
    }

    /// Evaluate whether a span should be sampled.
    ///
    /// - `parent`: The parent span reference, if any. A [`Parent::ByKey`] is a
    ///   span of the same request that was sampled, so its children are too.
    /// - `trace_id`: The trace ID from the event trace context.
    /// - `builder_attributes`: Attributes set on the `SpanBuilder` before build.
    #[inline]
    #[must_use]
    pub fn should_sample(
        &self,
        parent: Option<&Parent>,
        trace_id: Option<&TraceId>,
        builder_attributes: &[(&str, &TraceAttributeValue)],
    ) -> bool {
        if let Some(Parent::ByKey(_)) = parent {
            return true;
        }
        match &self.mode {
            TraceSamplingMode::AlwaysOn => true,
            TraceSamplingMode::AlwaysOff => false,
            TraceSamplingMode::ParentBasedAlwaysOn => Self::parent_based_always_on(parent),
            TraceSamplingMode::TraceIdRatioBased { ratio } => {
                trace_id.is_none_or(|tid| trace_id_ratio_sample(tid, *ratio))
            }
            TraceSamplingMode::ParentBasedTraceIdRatio { ratio } => {
                Self::parent_based_trace_id_ratio(parent, trace_id, *ratio)
            }
            TraceSamplingMode::AttributeBased {
                rules,
                default_action,
            } => attribute_based_sample(rules, *default_action, builder_attributes),
        }
    }

    #[inline]
    fn parent_based_always_on(parent: Option<&Parent>) -> bool {
        match parent {
            Some(Parent::ById { sampled, .. }) => sampled.unwrap_or(true),
            Some(Parent::ByKey(_)) | None => true,
        }
    }

    #[inline]
    fn parent_based_trace_id_ratio(
        parent: Option<&Parent>,
        trace_id: Option<&TraceId>,
        ratio: f64,
    ) -> bool {
        match parent {
            Some(Parent::ById { sampled, .. }) => sampled.unwrap_or(true),
            None => trace_id.is_none_or(|tid| trace_id_ratio_sample(tid, ratio)),
            Some(Parent::ByKey(_)) => true,
        }
    }
}

#[inline]
fn trace_id_ratio_sample(trace_id: &TraceId, ratio: f64) -> bool {
    SamplingThreshold::from_ratio(ratio).map_or(ratio >= 1.0, |threshold| threshold.keeps(trace_id))
}

/// Evaluate attribute-based sampling rules.
#[inline]
fn attribute_based_sample(
    rules: &[AttributeSamplingRule],
    default_action: AttributeBasedDefaultAction,
    builder_attributes: &[(&str, &TraceAttributeValue)],
) -> bool {
    let matched = rules.iter().any(|rule| {
        builder_attributes.iter().any(|(key, value)| {
            if *key != rule.attribute.as_str() {
                return false;
            }
            match &rule.matcher {
                AttributeMatcher::Exact(expected) => attribute_text(value) == expected.as_str(),
                AttributeMatcher::Prefix(prefix) => {
                    attribute_text(value).starts_with(prefix.as_str())
                }
                AttributeMatcher::Exists => true,
            }
        })
    });

    matched
        || match default_action {
            AttributeBasedDefaultAction::Sample => true,
            AttributeBasedDefaultAction::Drop => false,
        }
}

/// The text that a rule compares, such as `8443` for the number in `server.port`.
fn attribute_text(value: &TraceAttributeValue) -> Cow<'_, str> {
    match value {
        TraceAttributeValue::String(text) => Cow::Borrowed(text),
        TraceAttributeValue::StaticStr(text) => Cow::Borrowed(text),
        TraceAttributeValue::Bool(flag) => Cow::Owned(flag.to_string()),
        TraceAttributeValue::I64(number) => Cow::Owned(number.to_string()),
        TraceAttributeValue::F64(number) => Cow::Owned(number.to_string()),
    }
}

/// Parse the `trace_sampling` directive from an HTTP config block.
///
/// Expected format:
/// ```text
/// trace_sampling "parentbased_traceidratio" {
///     ratio 0.1
/// }
/// ```
pub fn parse_trace_sampling_config(
    entry: &ServerConfigurationDirectiveEntry,
) -> TraceSamplingConfig {
    let mode = match entry.args.first().and_then(|v| v.as_str()) {
        Some("always_on") => TraceSamplingMode::AlwaysOn,
        Some("always_off") => TraceSamplingMode::AlwaysOff,
        Some("parentbased_always_on") => TraceSamplingMode::ParentBasedAlwaysOn,
        Some("traceidratio") => {
            let ratio = entry
                .children
                .as_ref()
                .and_then(|c| c.get_value("ratio"))
                .and_then(ferric_core::config::ServerConfigurationValue::as_float)
                .unwrap_or(1.0);
            TraceSamplingMode::TraceIdRatioBased { ratio }
        }
        Some("parentbased_traceidratio") => {
            let ratio = entry
                .children
                .as_ref()
                .and_then(|c| c.get_value("ratio"))
                .and_then(ferric_core::config::ServerConfigurationValue::as_float)
                .unwrap_or(1.0);
            TraceSamplingMode::ParentBasedTraceIdRatio { ratio }
        }
        Some("attribute_based") => {
            let default_action = entry
                .children
                .as_ref()
                .and_then(|c| c.get_value("default_action"))
                .and_then(|v| v.as_str())
                .and_then(parse_attribute_based_default_action)
                .unwrap_or_default();
            let rules = entry
                .children
                .as_ref()
                .map_or_default(parse_attribute_sampling_rules);
            TraceSamplingMode::AttributeBased {
                rules,
                default_action,
            }
        }
        _ => return TraceSamplingConfig::default(),
    };

    TraceSamplingConfig { mode }
}

/// Parse attribute sampling rules from a `rules { ... }` block.
fn parse_attribute_sampling_rules(
    children: &ServerConfigurationBlock,
) -> Vec<AttributeSamplingRule> {
    let Some(rules_entries) = children.directives.get("rules") else {
        return Vec::new();
    };
    let Some(rules_block) = rules_entries.last().and_then(|e| e.children.as_ref()) else {
        return Vec::new();
    };

    let Some(rule_directives) = rules_block.directives.get("rule") else {
        return Vec::new();
    };

    let mut rules = Vec::new();
    for entry in rule_directives {
        let Some(match_type) = entry.args.first().and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(attribute) = entry.args.get(1).and_then(|v| v.as_str()) else {
            continue;
        };

        let matcher = match match_type {
            "exact" => {
                let Some(value) = entry.args.get(2).and_then(|v| v.as_str()) else {
                    continue;
                };
                AttributeMatcher::Exact(value.to_string())
            }
            "prefix" => {
                let Some(value) = entry.args.get(2).and_then(|v| v.as_str()) else {
                    continue;
                };
                AttributeMatcher::Prefix(value.to_string())
            }
            "exists" => AttributeMatcher::Exists,
            _ => continue,
        };

        rules.push(AttributeSamplingRule {
            attribute: attribute.to_string(),
            matcher,
        });
    }

    rules
}

/// Parse a `default_action` directive value for attribute-based sampling.
fn parse_attribute_based_default_action(value: &str) -> Option<AttributeBasedDefaultAction> {
    match value {
        "sample" => Some(AttributeBasedDefaultAction::Sample),
        "drop" => Some(AttributeBasedDefaultAction::Drop),
        _ => None,
    }
}

/// Checks that a `ratio` entry is one float between 0.0 and 1.0.
fn check_ratio_entry(
    ratio_entry: &ServerConfigurationDirectiveEntry,
) -> Result<(), Box<dyn std::error::Error>> {
    match ratio_entry.args.as_slice() {
        [ServerConfigurationValue::Float(r, _)] if (0.0..=1.0).contains(r) => Ok(()),
        [ServerConfigurationValue::Float(..)] => {
            Err("Invalid `ratio` value: must be between 0.0 and 1.0".into())
        }
        [_] => Err("Invalid `ratio` value: must be a float between 0.0 and 1.0".into()),
        _ => Err(
            "Invalid `ratio` directive: expected exactly 1 argument (a float between 0.0 and 1.0)"
                .into(),
        ),
    }
}

/// Checks that a `default_action` entry is one of `sample` or `drop`.
fn check_default_action_entry(
    da_entry: &ServerConfigurationDirectiveEntry,
) -> Result<(), Box<dyn std::error::Error>> {
    let [value] = da_entry.args.as_slice() else {
        return Err(
            "Invalid `default_action` directive: expected exactly 1 argument ('sample' or 'drop')"
                .into(),
        );
    };
    match value.as_str() {
        Some("sample" | "drop") => Ok(()),
        Some(value) => Err(format!(
            "Invalid `default_action` value '{value}': must be 'sample' or 'drop'"
        )
        .into()),
        None => Err("Invalid `default_action` value: must be a string ('sample' or 'drop')".into()),
    }
}

/// Checks the arguments of an `attribute_based` sampling `rule`.
fn check_rule_entry(
    rule_entry: &ServerConfigurationDirectiveEntry,
) -> Result<(), Box<dyn std::error::Error>> {
    let arg_count = rule_entry.args.len();
    if !(2..=3).contains(&arg_count) {
        return Err(format!(
            "Invalid `rule` directive: expected 2 or 3 arguments (match_type, attribute, [value]), got {arg_count}"
        )
        .into());
    }
    if rule_entry.args.iter().any(|value| value.as_str().is_none()) {
        return Err(
            "Invalid `rule` directive: each argument must be a string without variables; put a number or a boolean in quotes"
                .into(),
        );
    }
    match rule_entry.args.first().and_then(|v| v.as_str()) {
        Some(match_type @ ("exact" | "prefix")) if arg_count != 3 => Err(format!(
            "Invalid `{match_type}` rule: expected 3 arguments (match_type, attribute, value), got {arg_count}"
        )
        .into()),
        Some("exists") if arg_count != 2 => Err(format!(
            "Invalid `exists` rule: expected 2 arguments (match_type, attribute), got {arg_count}"
        )
        .into()),
        Some("exact" | "prefix" | "exists") | None => Ok(()),
        Some(other) => Err(format!(
            "Invalid rule match type '{other}': must be 'exact', 'prefix', or 'exists'"
        )
        .into()),
    }
}

/// Validate a `trace_sampling` directive.
///
/// # Errors
///
/// Returns an error when a child directive has the wrong number or type of
/// arguments.
pub fn validate_trace_sampling_directive(
    entry: &ServerConfigurationDirectiveEntry,
    validator_ctx: &mut ConfigurationValidatorContext,
) -> Result<(), Box<dyn std::error::Error>> {
    let mode = entry.args.first().and_then(|v| v.as_str());
    match mode {
        Some("always_on" | "always_off" | "parentbased_always_on") => {}
        Some("traceidratio" | "parentbased_traceidratio") => {
            if let Some(children) = &entry.children
                && let Some(ratio_entries) = children.directives.get("ratio")
            {
                for ratio_entry in ratio_entries {
                    check_ratio_entry(ratio_entry)?;
                }
            }
        }
        Some("attribute_based") => {
            if let Some(children) = &entry.children {
                if let Some(da_entries) = children.directives.get("default_action") {
                    for da_entry in da_entries {
                        check_default_action_entry(da_entry)?;
                    }
                }

                if children.directives.get("default_action").is_none() {
                    validator_ctx.add_best_practice_violation(
                        "`attribute_based` sampling without explicit `default_action`; \
                         requests not matching any rule are silently left out of the traces",
                        entry.span.clone(),
                    );
                }
            }

            if let Some(children) = &entry.children
                && let Some(rules_entries) = children.directives.get("rules")
            {
                for rules_entry in rules_entries {
                    if let Some(rules_block) = &rules_entry.children
                        && let Some(rule_entries) = rules_block.directives.get("rule")
                    {
                        for rule_entry in rule_entries {
                            check_rule_entry(rule_entry)?;
                        }
                    }
                }
            }
        }
        Some(other) => {
            let err: Box<dyn std::error::Error> = format!(
                "Invalid trace sampling mode '{other}': must be one of 'always_on', 'always_off', 'parentbased_always_on', 'traceidratio', 'parentbased_traceidratio', 'attribute_based'"
            )
            .into();
            Err(err)?;
        }
        None => {
            let err: Box<dyn std::error::Error> =
                "The `trace_sampling` directive requires a mode argument"
                    .to_string()
                    .into();
            Err(err)?;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SpanId;

    fn attrs<'a>(
        pairs: &'a [(&str, TraceAttributeValue)],
    ) -> Vec<(&'a str, &'a TraceAttributeValue)> {
        pairs.iter().map(|(k, v)| (*k, v)).collect()
    }

    #[test]
    fn always_on_samples_everything() {
        let sampler = TraceSampler::new(&TraceSamplingConfig {
            mode: TraceSamplingMode::AlwaysOn,
        });
        assert!(sampler.should_sample(None, None, &[]));
    }

    #[test]
    fn always_off_samples_nothing() {
        let sampler = TraceSampler::new(&TraceSamplingConfig {
            mode: TraceSamplingMode::AlwaysOff,
        });
        assert!(!sampler.should_sample(None, None, &[]));
    }

    #[test]
    fn parentbased_always_on_root_span() {
        let sampler = TraceSampler::new(&TraceSamplingConfig {
            mode: TraceSamplingMode::ParentBasedAlwaysOn,
        });
        assert!(sampler.should_sample(None, None, &[]));
    }

    #[test]
    fn parentbased_always_on_parent_sampled() {
        let sampler = TraceSampler::new(&TraceSamplingConfig {
            mode: TraceSamplingMode::ParentBasedAlwaysOn,
        });
        let parent = Parent::ById {
            trace_id: TraceId::from_low_nibbles([1; 32]),
            span_id: SpanId::from_low_nibbles([1; 16]),
            sampled: Some(true),
            baggage: None,
        };
        assert!(sampler.should_sample(Some(&parent), None, &[]));
    }

    #[test]
    fn parentbased_always_on_parent_not_sampled() {
        let sampler = TraceSampler::new(&TraceSamplingConfig {
            mode: TraceSamplingMode::ParentBasedAlwaysOn,
        });
        let parent = Parent::ById {
            trace_id: TraceId::from_low_nibbles([1; 32]),
            span_id: SpanId::from_low_nibbles([1; 16]),
            sampled: Some(false),
            baggage: None,
        };
        assert!(!sampler.should_sample(Some(&parent), None, &[]));
    }

    #[test]
    fn parentbased_always_on_parent_sampled_none() {
        let sampler = TraceSampler::new(&TraceSamplingConfig {
            mode: TraceSamplingMode::ParentBasedAlwaysOn,
        });
        let parent = Parent::ById {
            trace_id: TraceId::from_low_nibbles([1; 32]),
            span_id: SpanId::from_low_nibbles([1; 16]),
            sampled: None,
            baggage: None,
        };
        assert!(sampler.should_sample(Some(&parent), None, &[]));
    }

    #[test]
    fn traceidratio_zero_always_off() {
        let sampler = TraceSampler::new(&TraceSamplingConfig {
            mode: TraceSamplingMode::TraceIdRatioBased { ratio: 0.0 },
        });
        let trace_id = TraceId::from_low_nibbles([1; 32]);
        assert!(!sampler.should_sample(None, Some(&trace_id), &[]));
    }

    #[test]
    fn traceidratio_one_always_on() {
        let sampler = TraceSampler::new(&TraceSamplingConfig {
            mode: TraceSamplingMode::TraceIdRatioBased { ratio: 1.0 },
        });
        let trace_id = TraceId::from_low_nibbles([1; 32]);
        assert!(sampler.should_sample(None, Some(&trace_id), &[]));
    }

    #[test]
    fn parentbased_traceidratio_parent_sampled() {
        let sampler = TraceSampler::new(&TraceSamplingConfig {
            mode: TraceSamplingMode::ParentBasedTraceIdRatio { ratio: 0.0 },
        });
        let parent = Parent::ById {
            trace_id: TraceId::from_low_nibbles([1; 32]),
            span_id: SpanId::from_low_nibbles([1; 16]),
            sampled: Some(true),
            baggage: None,
        };
        assert!(sampler.should_sample(Some(&parent), None, &[]));
    }

    #[test]
    fn parentbased_traceidratio_parent_not_sampled() {
        let sampler = TraceSampler::new(&TraceSamplingConfig {
            mode: TraceSamplingMode::ParentBasedTraceIdRatio { ratio: 1.0 },
        });
        let parent = Parent::ById {
            trace_id: TraceId::from_low_nibbles([1; 32]),
            span_id: SpanId::from_low_nibbles([1; 16]),
            sampled: Some(false),
            baggage: None,
        };
        assert!(!sampler.should_sample(Some(&parent), None, &[]));
    }

    #[test]
    fn parentbased_traceidratio_root_uses_ratio() {
        let sampler_zero = TraceSampler::new(&TraceSamplingConfig {
            mode: TraceSamplingMode::ParentBasedTraceIdRatio { ratio: 0.0 },
        });
        let sampler_one = TraceSampler::new(&TraceSamplingConfig {
            mode: TraceSamplingMode::ParentBasedTraceIdRatio { ratio: 1.0 },
        });
        let trace_id = TraceId::from_low_nibbles([10; 32]);
        assert!(!sampler_zero.should_sample(None, Some(&trace_id), &[]));
        assert!(sampler_one.should_sample(None, Some(&trace_id), &[]));
    }

    #[test]
    fn attribute_based_exact_match() {
        let sampler = TraceSampler::new(&TraceSamplingConfig {
            mode: TraceSamplingMode::AttributeBased {
                rules: vec![AttributeSamplingRule {
                    attribute: "http.request.method".to_string(),
                    matcher: AttributeMatcher::Exact("POST".to_string()),
                }],
                default_action: AttributeBasedDefaultAction::Drop,
            },
        });
        let post = vec![(
            "http.request.method",
            TraceAttributeValue::String("POST".to_string()),
        )];
        assert!(sampler.should_sample(None, None, &attrs(&post)));

        let get = vec![(
            "http.request.method",
            TraceAttributeValue::String("GET".to_string()),
        )];
        assert!(!sampler.should_sample(None, None, &attrs(&get)));
    }

    #[test]
    fn attribute_based_prefix_match() {
        let sampler = TraceSampler::new(&TraceSamplingConfig {
            mode: TraceSamplingMode::AttributeBased {
                rules: vec![AttributeSamplingRule {
                    attribute: "url.path".to_string(),
                    matcher: AttributeMatcher::Prefix("/api/".to_string()),
                }],
                default_action: AttributeBasedDefaultAction::Drop,
            },
        });
        let api = vec![(
            "url.path",
            TraceAttributeValue::String("/api/users".to_string()),
        )];
        assert!(sampler.should_sample(None, None, &attrs(&api)));

        let static_file = vec![(
            "url.path",
            TraceAttributeValue::String("/static/file".to_string()),
        )];
        assert!(!sampler.should_sample(None, None, &attrs(&static_file)));
    }

    #[test]
    fn attribute_based_exists_match() {
        let sampler = TraceSampler::new(&TraceSamplingConfig {
            mode: TraceSamplingMode::AttributeBased {
                rules: vec![AttributeSamplingRule {
                    attribute: "error.type".to_string(),
                    matcher: AttributeMatcher::Exists,
                }],
                default_action: AttributeBasedDefaultAction::Drop,
            },
        });
        let with_error = vec![("error.type", TraceAttributeValue::String("500".to_string()))];
        assert!(sampler.should_sample(None, None, &attrs(&with_error)));

        let without_error = vec![(
            "status.code",
            TraceAttributeValue::String("200".to_string()),
        )];
        assert!(!sampler.should_sample(None, None, &attrs(&without_error)));
    }

    #[test]
    fn attribute_based_default_action_sample() {
        let sampler = TraceSampler::new(&TraceSamplingConfig {
            mode: TraceSamplingMode::AttributeBased {
                rules: vec![AttributeSamplingRule {
                    attribute: "http.request.method".to_string(),
                    matcher: AttributeMatcher::Exact("POST".to_string()),
                }],
                default_action: AttributeBasedDefaultAction::Sample,
            },
        });
        let get = vec![(
            "http.request.method",
            TraceAttributeValue::String("GET".to_string()),
        )];
        assert!(sampler.should_sample(None, None, &attrs(&get)));
    }

    // Requirement: docs/configuration/observability/tracing.md: the rules decide for the whole
    // trace, so a child span, which has other attributes, follows the span of the request.
    #[test]
    fn attribute_based_children_follow_the_request_span() {
        let sampler = TraceSampler::new(&TraceSamplingConfig {
            mode: TraceSamplingMode::AttributeBased {
                rules: Vec::new(),
                default_action: AttributeBasedDefaultAction::Drop,
            },
        });
        let child_of_the_request = Parent::ByKey("ferric.request".to_string());
        let caller = Parent::ById {
            trace_id: TraceId::from_low_nibbles([1; 32]),
            span_id: SpanId::from_low_nibbles([1; 16]),
            sampled: Some(true),
            baggage: None,
        };
        assert!(sampler.should_sample(Some(&child_of_the_request), None, &[]));
        assert!(!sampler.should_sample(Some(&caller), None, &[]));
        assert!(!sampler.should_sample(None, None, &[]));
    }

    // Requirement: a rule can use every attribute that the docs list, and `server.port` is a
    // number.
    #[test]
    fn a_rule_matches_the_text_of_a_number() {
        for (matcher, matches) in [
            (AttributeMatcher::Exact("8443".to_string()), true),
            (AttributeMatcher::Exact("443".to_string()), false),
            (AttributeMatcher::Prefix("84".to_string()), true),
        ] {
            let sampler = TraceSampler::new(&TraceSamplingConfig {
                mode: TraceSamplingMode::AttributeBased {
                    rules: vec![AttributeSamplingRule {
                        attribute: "server.port".to_string(),
                        matcher: matcher.clone(),
                    }],
                    default_action: AttributeBasedDefaultAction::Drop,
                },
            });
            let port = [("server.port", TraceAttributeValue::I64(8443))];
            let is_sampled = sampler.should_sample(None, None, &attrs(&port));
            assert_eq!(is_sampled, matches, "{matcher:?}");
        }
    }

    // Requirement: a rule that cannot be used is an error, not a rule that never matches.
    #[test]
    fn a_rule_takes_only_strings() {
        let text = |value: &str| ServerConfigurationValue::String(value.to_string(), None);
        let number = || ServerConfigurationValue::Number(1, None);
        for (args, is_valid) in [
            (vec![text("exact"), text("url.path"), text("5")], true),
            (vec![text("exists"), text("url.path")], true),
            (vec![number(), text("url.path")], false),
            (vec![text("exists"), number()], false),
            (vec![text("exact"), text("url.path"), number()], false),
            (
                vec![
                    text("prefix"),
                    text("url.path"),
                    ServerConfigurationValue::InterpolatedString(Vec::new(), None),
                ],
                false,
            ),
        ] {
            let entry = ServerConfigurationDirectiveEntry {
                args,
                ..ServerConfigurationDirectiveEntry::default()
            };
            assert_eq!(check_rule_entry(&entry).is_ok(), is_valid, "{entry:?}");
        }
    }

    #[test]
    fn attribute_based_empty_rules_with_default() {
        let sampler_sample = TraceSampler::new(&TraceSamplingConfig {
            mode: TraceSamplingMode::AttributeBased {
                rules: vec![],
                default_action: AttributeBasedDefaultAction::Sample,
            },
        });
        assert!(sampler_sample.should_sample(None, None, &[]));

        let sampler_drop = TraceSampler::new(&TraceSamplingConfig {
            mode: TraceSamplingMode::AttributeBased {
                rules: vec![],
                default_action: AttributeBasedDefaultAction::Drop,
            },
        });
        assert!(!sampler_drop.should_sample(None, None, &[]));
    }

    #[test]
    fn trace_id_ratio_deterministic() {
        let sampler = TraceSampler::new(&TraceSamplingConfig {
            mode: TraceSamplingMode::TraceIdRatioBased { ratio: 0.5 },
        });
        let trace_id = TraceId::from_low_nibbles([11; 32]);
        let first = sampler.should_sample(None, Some(&trace_id), &[]);
        let second = sampler.should_sample(None, Some(&trace_id), &[]);
        assert_eq!(first, second);
    }

    // Requirement: the threshold is (1 - ratio) * 2^56 as up to 14 hex digits,
    // without the zeros at the end (OpenTelemetry, `TraceState: Probability
    // Sampling`, `th`).
    #[test]
    fn thresholds_are_written_as_shortened_hex_digits() {
        for (ratio, expected) in [
            (0.5, Some("8")),
            (0.25, Some("c")),
            (0.1, Some("e6666666666666")),
            (0.0001, Some("fff972474538f")),
            (1e-30, Some("ffffffffffffff")),
            // Both lose nothing that a backend could scale back up.
            (1.0, None),
            (0.0, None),
            (f64::NAN, None),
        ] {
            assert_eq!(
                SamplingThreshold::from_ratio(ratio)
                    .map(|threshold| threshold.to_string())
                    .as_deref(),
                expected,
                "{ratio}"
            );
        }
        // 1 - 2^-53 keeps so much that only the last digits are left.
        assert_eq!(
            SamplingThreshold::from_ratio(1.0 - f64::EPSILON / 2.0).map(|t| t.to_string()),
            Some("00000000000008".to_string())
        );
    }

    // Requirement: a trace is kept when the last 56 bits of its ID reach the
    // threshold, so that other services keep the same traces.
    #[test]
    fn a_ratio_keeps_the_traces_whose_last_56_bits_reach_the_threshold() {
        for mode in [
            TraceSamplingMode::TraceIdRatioBased { ratio: 0.5 },
            TraceSamplingMode::ParentBasedTraceIdRatio { ratio: 0.5 },
        ] {
            let sampler = TraceSampler::new(&TraceSamplingConfig { mode });
            for (trace_id, kept) in [
                ("00000000000000000080000000000000", true),
                ("0000000000000000007fffffffffffff", false),
                ("ffffffffffffffffff00000000000000", false),
                ("000000000000000000ffffffffffffff", true),
            ] {
                assert_eq!(
                    sampler.should_sample(None, Some(&trace_id.parse().unwrap()), &[]),
                    kept,
                    "{trace_id}"
                );
            }
        }
    }

    #[test]
    fn only_a_ratio_has_a_root_threshold() {
        for (mode, has_threshold) in [
            (TraceSamplingMode::TraceIdRatioBased { ratio: 0.1 }, true),
            (
                TraceSamplingMode::ParentBasedTraceIdRatio { ratio: 0.1 },
                true,
            ),
            (TraceSamplingMode::AlwaysOn, false),
            (TraceSamplingMode::AlwaysOff, false),
            (TraceSamplingMode::ParentBasedAlwaysOn, false),
            (
                TraceSamplingMode::AttributeBased {
                    rules: vec![],
                    default_action: AttributeBasedDefaultAction::Drop,
                },
                false,
            ),
        ] {
            assert_eq!(mode.root_threshold().is_some(), has_threshold, "{mode:?}");
        }
    }
}
