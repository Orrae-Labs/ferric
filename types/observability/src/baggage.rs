use ferric_core::config::validator::{
    ConfigurationValidationError, ConfigurationValidatorContext, entry_span, validate_single_entry,
};
use ferric_core::config::{
    ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationValue,
};

/// Bitflag-style set of telemetry signal types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SignalSet(u8);

impl SignalSet {
    pub const TRACES: Self = Self(1);
    pub const LOGS: Self = Self(2);
    pub const METRICS: Self = Self(4);
    pub const ALL: Self = Self(7);

    #[must_use]
    pub const fn empty() -> Self {
        Self(0)
    }

    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    #[must_use]
    pub const fn insert(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

/// Configuration for promoting a single W3C Baggage key into telemetry attributes.
#[derive(Debug, Clone)]
pub struct BaggageKeyPromotion {
    /// The W3C Baggage key to extract.
    pub baggage_key: String,
    /// The OpenTelemetry attribute name to use. Defaults to `baggage_key` if None.
    pub attribute_name: Option<String>,
    pub signals: SignalSet,
    /// Maximum distinct values for metrics before dropping. None means no cap.
    pub max_distinct: Option<usize>,
}

impl BaggageKeyPromotion {
    /// The cap on distinct values for a key without `max_distinct`.
    pub const DEFAULT_MAX_DISTINCT: usize = 100;

    /// Reads `max_distinct` from the block of a baggage `key`. `None`, for
    /// `max_distinct false`, means no cap.
    #[must_use]
    pub fn parse_max_distinct(key_block: Option<&ServerConfigurationBlock>) -> Option<usize> {
        match key_block.and_then(|block| block.get_value("max_distinct")) {
            Some(ServerConfigurationValue::Boolean(false, _)) => None,
            value => Some(
                value
                    .and_then(ServerConfigurationValue::as_number)
                    .and_then(|number| usize::try_from(number).ok())
                    .unwrap_or(Self::DEFAULT_MAX_DISTINCT),
            ),
        }
    }

    /// The effective attribute name (falls back to the baggage key).
    #[must_use]
    pub fn effective_attribute_name(&self) -> &str {
        self.attribute_name.as_deref().unwrap_or(&self.baggage_key)
    }

    #[must_use]
    pub const fn applies_to(&self, signal: SignalSet) -> bool {
        self.signals.contains(signal)
    }
}

/// Checks the `baggage` directive of an observability backend. `has_signals` tells whether its keys
/// can have a `signals` directive.
///
/// # Errors
///
/// Returns an error for a `baggage` block that cannot do what it says. Unknown directives are
/// diagnostics of `ctx`.
pub fn validate_baggage(
    config: &ServerConfigurationBlock,
    ctx: &mut ConfigurationValidatorContext,
    has_signals: bool,
) -> Result<(), ConfigurationValidationError> {
    validate_single_entry(config, "baggage")?;
    let entries = config.directives.get("baggage");
    let Some(entry) = entries.and_then(|entries| entries.first()) else {
        return Ok(());
    };
    ctx.used_directives.insert("baggage".to_owned());
    let (Some(block), []) = (&entry.children, entry.args.as_slice()) else {
        return Err(invalid(entry, "baggage", "expected a block and no value"));
    };
    let keys = block.directives.get("key");
    for key in keys.into_iter().flatten() {
        let [ServerConfigurationValue::String(..)] = key.args.as_slice() else {
            return Err(invalid(key, "key", "expected one name of a baggage key"));
        };
        if let Some(settings) = &key.children {
            validate_key_settings(settings, ctx, has_signals)?;
        }
    }
    ferric_core::check_unused_subdirectives!(
        block,
        [String::from("key")],
        ctx.diagnostics,
        ctx.scope
    );
    Ok(())
}

fn validate_key_settings(
    settings: &ServerConfigurationBlock,
    ctx: &mut ConfigurationValidatorContext,
    has_signals: bool,
) -> Result<(), ConfigurationValidationError> {
    let entries = |name: &str| settings.directives.get(name).into_iter().flatten();

    for attribute in entries("attribute") {
        let [ServerConfigurationValue::String(..)] = attribute.args.as_slice() else {
            return Err(invalid(attribute, "attribute", "expected one name"));
        };
    }

    for limit in entries("max_distinct") {
        match limit.args.as_slice() {
            [ServerConfigurationValue::Boolean(false, _)] => ctx.add_best_practice_violation(
                "`max_distinct` set to `false`, high cardinality might be allowed.",
                limit.span.clone(),
            ),
            [ServerConfigurationValue::Number(0.., _)] => {}
            [ServerConfigurationValue::Number(..)] => {
                return Err(invalid(limit, "max_distinct", "must not be negative"));
            }
            _ => {
                return Err(invalid(
                    limit,
                    "max_distinct",
                    "expected a number or `false`",
                ));
            }
        }
    }

    let mut used = vec!["attribute".to_owned(), "max_distinct".to_owned()];
    if has_signals {
        used.push("signals".to_owned());
        validate_single_entry(settings, "signals")?;
        for signals in entries("signals") {
            let is_known = |value: &ServerConfigurationValue| {
                matches!(value.as_str(), Some("traces" | "logs" | "metrics"))
            };
            if signals.args.is_empty() || !signals.args.iter().all(is_known) {
                let problem = "expected one or more of `traces`, `logs` and `metrics`";
                return Err(invalid(signals, "signals", problem));
            }
        }
    }
    ferric_core::check_unused_subdirectives!(settings, used, ctx.diagnostics, ctx.scope);
    Ok(())
}

fn invalid(
    entry: &ServerConfigurationDirectiveEntry,
    directive: &str,
    problem: &str,
) -> ConfigurationValidationError {
    ConfigurationValidationError::from(format!("Invalid `{directive}` - {problem}"))
        .with_span(entry_span(entry))
}

/// A single extracted baggage key-value pair ready to become an attribute.
#[derive(Debug, Clone)]
pub struct ExtractedBaggageAttr {
    pub attribute_name: String,
    pub value: String,
    /// [`BaggageKeyPromotion::max_distinct`] of the key.
    pub max_distinct: Option<usize>,
}

/// Tracks distinct baggage values per key and drops the values over a cap, which
/// bounds the number of metric series that clients can create.
pub struct DistinctValueTracker {
    /// Maps baggage key -> set of seen values.
    seen: std::collections::HashMap<String, std::collections::HashSet<String>>,
}

impl DistinctValueTracker {
    #[must_use]
    pub fn new() -> Self {
        Self {
            seen: std::collections::HashMap::new(),
        }
    }

    /// Canonicalize a baggage value for use as a metric label.
    ///
    /// If `max_distinct` is set and the number of distinct values for this key
    /// has reached the cap, the value is dropped.
    /// All values also go through control-character sanitization.
    pub fn canonicalize(
        &mut self,
        key: &str,
        value: &str,
        max_distinct: Option<usize>,
    ) -> Option<String> {
        let sanitized = sanitize_attribute_value(value);

        if let Some(cap) = max_distinct {
            let entry = self.seen.entry(key.to_string()).or_default();
            if !entry.contains(&sanitized) {
                if entry.len() >= cap {
                    // Cap reached: drop new values
                    return None;
                }
                entry.insert(sanitized.clone());
            }
        }

        Some(sanitized)
    }
}

impl Default for DistinctValueTracker {
    fn default() -> Self {
        Self::new()
    }
}

/// Trims surrounding whitespace and replaces each control character with `?`.
#[must_use]
pub fn sanitize_attribute_value(s: &str) -> String {
    let s = s.trim();
    s.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

/// Parse a raw W3C Baggage header value into key-value pairs.
///
/// Handles URL encoding, comma separation, and optional metadata (stripped).
/// An item without `=` or without a key is skipped. Bytes of a value that are
/// no UTF-8 become U+FFFD (W3C Baggage, "value").
#[must_use]
pub fn parse_baggage_string(raw: &str) -> Vec<(String, String)> {
    let mut result = Vec::new();
    for item in raw.split(',') {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        // Split off metadata (after ';')
        let kv_part = item.find(';').map_or(item, |idx| &item[..idx]);
        let Some((key, value)) = kv_part.split_once('=') else {
            continue;
        };
        let key = key.trim().to_string();
        let value = urlencoding::decode_binary(value.trim().as_bytes());
        let value = String::from_utf8_lossy(&value).into_owned();
        if !key.is_empty() {
            result.push((key, value));
        }
    }
    result
}

/// Extract promoted baggage attributes from a raw baggage string.
///
/// Returns the attributes of the `promotions` for `signal`, in their order. Values are URL-decoded.
///
/// The client chooses the order of its baggage, so the configuration has to decide which of two keys
/// with one attribute counts: the first one that the client sends.
#[must_use]
pub fn extract_promoted_keys(
    raw: &str,
    promotions: &[BaggageKeyPromotion],
    signal: SignalSet,
) -> Vec<ExtractedBaggageAttr> {
    if promotions.is_empty() {
        return Vec::new();
    }
    let parsed = parse_baggage_string(raw);
    let mut extracted: Vec<ExtractedBaggageAttr> = Vec::new();
    for promotion in promotions
        .iter()
        .filter(|promotion| promotion.applies_to(signal))
    {
        let attribute_name = promotion.effective_attribute_name();
        if extracted
            .iter()
            .any(|attribute| attribute.attribute_name == attribute_name)
        {
            continue;
        }
        if let Some((_, value)) = parsed.iter().find(|(key, _)| *key == promotion.baggage_key) {
            extracted.push(ExtractedBaggageAttr {
                attribute_name: attribute_name.to_owned(),
                value: value.clone(),
                max_distinct: promotion.max_distinct,
            });
        }
    }
    extracted
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_simple_baggage() {
        let result = parse_baggage_string("key1=value1,key2=value2");
        assert_eq!(result.len(), 2);
        assert_eq!(result[0], ("key1".to_string(), "value1".to_string()));
        assert_eq!(result[1], ("key2".to_string(), "value2".to_string()));
    }

    #[test]
    fn parse_baggage_with_metadata() {
        let result = parse_baggage_string("key1=value1;properties,key2=value2");
        assert_eq!(result.len(), 2);
        assert_eq!(result[0].1, "value1");
    }

    #[test]
    fn parse_baggage_url_encoded() {
        let result = parse_baggage_string("key1=hello%20world");
        assert_eq!(result[0].1, "hello world");
    }

    // Requirement: W3C Baggage, "value": octets that are no UTF-8 after percent-decoding are
    // replaced with U+FFFD.
    #[test]
    fn parse_baggage_that_is_not_utf8() {
        let result = parse_baggage_string("key1=a%FFb,key2=caf%C3%A9");
        assert_eq!(result[0].1, "a\u{fffd}b");
        assert_eq!(result[1].1, "caf\u{e9}");
    }

    #[test]
    fn parse_empty_baggage() {
        assert_eq!(parse_baggage_string(""), [] as [(String, String); 0]);
        assert_eq!(parse_baggage_string("  "), [] as [(String, String); 0]);
    }

    #[test]
    fn parse_baggage_malformed() {
        // Missing value
        let result = parse_baggage_string("key1=");
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].1, "");
    }

    #[test]
    fn parse_baggage_no_equals() {
        let result = parse_baggage_string("noequalssign");
        assert_eq!(result, [] as [(String, String); 0]);
    }

    #[test]
    fn extract_promotes_matching_keys() {
        let promotions = vec![
            BaggageKeyPromotion {
                baggage_key: "tenant.id".to_string(),
                attribute_name: None,
                signals: SignalSet::ALL,
                max_distinct: None,
            },
            BaggageKeyPromotion {
                baggage_key: "user.role".to_string(),
                attribute_name: Some("ferric.user_role".to_string()),
                signals: SignalSet::ALL,
                max_distinct: None,
            },
        ];
        let extracted = extract_promoted_keys(
            "tenant.id=acme,user.role=admin,other=skip",
            &promotions,
            SignalSet::ALL,
        );
        assert_eq!(extracted.len(), 2);
        assert_eq!(extracted[0].attribute_name, "tenant.id");
        assert_eq!(extracted[0].value, "acme");
        assert_eq!(extracted[1].attribute_name, "ferric.user_role");
        assert_eq!(extracted[1].value, "admin");
    }

    // Requirement: the configuration decides which of two keys with one attribute counts, and the
    // limit is that of the key that does.
    #[test]
    fn keys_with_one_attribute_keep_their_limits() {
        let promotion = |key: &str, attribute: &str, limit| BaggageKeyPromotion {
            baggage_key: key.to_owned(),
            attribute_name: Some(attribute.to_owned()),
            signals: SignalSet::ALL,
            max_distinct: Some(limit),
        };
        let promotions = [
            promotion("tenant.id", "tenant", 1),
            promotion("tenantId", "tenant", 2),
            promotion("tenantId", "id", 3),
        ];
        for (baggage, expected) in [
            (
                "tenantId=b,tenant.id=a",
                vec![("tenant", "a", Some(1)), ("id", "b", Some(3))],
            ),
            (
                "tenantId=b",
                vec![("tenant", "b", Some(2)), ("id", "b", Some(3))],
            ),
            ("other=c", vec![]),
        ] {
            let extracted = extract_promoted_keys(baggage, &promotions, SignalSet::METRICS);
            let extracted: Vec<_> = extracted
                .iter()
                .map(|attribute| {
                    let ExtractedBaggageAttr {
                        attribute_name,
                        value,
                        max_distinct,
                    } = attribute;
                    (attribute_name.as_str(), value.as_str(), *max_distinct)
                })
                .collect();
            assert_eq!(extracted, expected, "{baggage}");
        }
    }

    // Requirement: a `baggage` block that promotes nothing, or not what it says, is reported.
    #[test]
    fn invalid_baggage_blocks_are_reported() {
        use ServerConfigurationValue::{Boolean, Number, String as Text};

        let text = |text: &str| Text(text.to_owned(), None);
        let entry = |args, children| ServerConfigurationDirectiveEntry {
            args,
            children,
            span: None,
        };
        let block = |name: &str, entry| ServerConfigurationBlock {
            directives: std::sync::Arc::new(
                std::iter::once((name.to_owned(), vec![entry])).collect(),
            ),
            ..ServerConfigurationBlock::default()
        };
        let check = |baggage, has_signals| {
            let mut ctx = ConfigurationValidatorContext {
                used_directives: std::collections::HashSet::new(),
                is_global: false,
                scoped_validators: std::rc::Rc::default(),
                diagnostics: Vec::new(),
                scope: None,
            };
            validate_baggage(&block("baggage", baggage), &mut ctx, has_signals)
                .map_err(|error| error.to_string())?;
            Ok::<_, String>(ctx.diagnostics.len())
        };
        let key = |settings| {
            let key = entry(vec![text("tenant.id")], settings);
            entry(vec![], Some(block("key", key)))
        };
        let setting = |name, args| key(Some(block(name, entry(args, None))));

        assert_eq!(check(key(None), false), Ok(0));
        let typo = block("kye", entry(vec![text("tenant.id")], None));
        assert_eq!(check(entry(vec![], Some(typo)), false), Ok(1));
        assert_eq!(check(setting("atribute", vec![text("a")]), false), Ok(1));
        assert_eq!(check(setting("signals", vec![text("logs")]), false), Ok(1));
        assert_eq!(check(setting("signals", vec![text("logs")]), true), Ok(0));
        assert_eq!(
            check(setting("max_distinct", vec![Number(0, None)]), false),
            Ok(0)
        );
        // A limit that is turned off gets a warning.
        assert_eq!(
            check(setting("max_distinct", vec![Boolean(false, None)]), false),
            Ok(1)
        );

        for (baggage, culprit) in [
            (entry(vec![], None), "`baggage`"),
            (entry(vec![text("a")], key(None).children), "`baggage`"),
            (
                entry(vec![], Some(block("key", entry(vec![], None)))),
                "`key`",
            ),
            (setting("attribute", vec![]), "`attribute`"),
            (
                setting("max_distinct", vec![Number(-1, None)]),
                "`max_distinct`",
            ),
            (
                setting("max_distinct", vec![text("many")]),
                "`max_distinct`",
            ),
            (setting("signals", vec![]), "`signals`"),
            (setting("signals", vec![text("metric")]), "`signals`"),
        ] {
            let error = check(baggage, true).unwrap_err();
            assert!(error.contains(culprit), "{error}");
        }
    }

    #[test]
    fn extract_respects_signal_filter() {
        let promotions = vec![BaggageKeyPromotion {
            baggage_key: "tenant.id".to_string(),
            attribute_name: None,
            signals: SignalSet::TRACES,
            max_distinct: None,
        }];
        let extracted_logs = extract_promoted_keys("tenant.id=acme", &promotions, SignalSet::LOGS);
        assert!(extracted_logs.is_empty());

        let extracted_traces =
            extract_promoted_keys("tenant.id=acme", &promotions, SignalSet::TRACES);
        assert_eq!(extracted_traces.len(), 1);
    }

    #[test]
    fn signal_set_basics() {
        assert!(SignalSet::ALL.contains(SignalSet::TRACES));
        assert!(SignalSet::ALL.contains(SignalSet::LOGS));
        assert!(SignalSet::ALL.contains(SignalSet::METRICS));
        assert!(!SignalSet::TRACES.contains(SignalSet::LOGS));
        assert!(
            SignalSet::TRACES
                .insert(SignalSet::LOGS)
                .contains(SignalSet::LOGS)
        );
    }

    #[test]
    fn effective_attribute_name_fallback() {
        let promo = BaggageKeyPromotion {
            baggage_key: "key".to_string(),
            attribute_name: None,
            signals: SignalSet::ALL,
            max_distinct: None,
        };
        assert_eq!(promo.effective_attribute_name(), "key");

        let promo2 = BaggageKeyPromotion {
            baggage_key: "key".to_string(),
            attribute_name: Some("custom.name".to_string()),
            signals: SignalSet::ALL,
            max_distinct: None,
        };
        assert_eq!(promo2.effective_attribute_name(), "custom.name");
    }

    #[test]
    fn tracker_no_cap_passes_through() {
        let mut tracker = DistinctValueTracker::new();
        assert_eq!(
            tracker.canonicalize("key", "value1", None),
            Some("value1".into())
        );
        assert_eq!(
            tracker.canonicalize("key", "value2", None),
            Some("value2".into())
        );
    }

    #[test]
    fn tracker_respects_cap() {
        let mut tracker = DistinctValueTracker::new();
        assert_eq!(
            tracker.canonicalize("key", "v1", Some(2)),
            Some("v1".into())
        );
        assert_eq!(
            tracker.canonicalize("key", "v2", Some(2)),
            Some("v2".into())
        );
        // Third distinct value should be dropped
        assert_eq!(tracker.canonicalize("key", "v3", Some(2)), None);
    }

    #[test]
    fn tracker_accepts_a_seen_value_at_the_cap() {
        let mut tracker = DistinctValueTracker::new();
        assert_eq!(
            tracker.canonicalize("key", "v1", Some(1)),
            Some("v1".into())
        );
        // Same value again should not be dropped
        assert_eq!(
            tracker.canonicalize("key", "v1", Some(1)),
            Some("v1".into())
        );
    }

    #[test]
    fn tracker_sanitizes_control_chars() {
        let mut tracker = DistinctValueTracker::new();
        assert_eq!(
            tracker.canonicalize("key", "hello\x00world", None),
            Some("hello?world".into())
        );
    }

    #[test]
    fn tracker_independent_per_key() {
        let mut tracker = DistinctValueTracker::new();
        assert_eq!(
            tracker.canonicalize("key1", "v1", Some(1)),
            Some("v1".into())
        );
        // A set shared by all keys would be full here.
        assert_eq!(
            tracker.canonicalize("key2", "v2", Some(1)),
            Some("v2".into())
        );
        assert_eq!(tracker.canonicalize("key1", "v2", Some(1)), None);
    }

    fn max_distinct_entry(value: ServerConfigurationValue) -> ServerConfigurationDirectiveEntry {
        ServerConfigurationDirectiveEntry {
            args: vec![value],
            children: None,
            span: None,
        }
    }

    // Requirement: only `max_distinct false` removes the cap.
    #[test]
    fn a_key_without_max_distinct_has_the_default_cap() {
        let parse = |value| {
            BaggageKeyPromotion::parse_max_distinct(Some(&ServerConfigurationBlock {
                directives: std::sync::Arc::new(
                    std::iter::once(("max_distinct".to_string(), vec![max_distinct_entry(value)]))
                        .collect(),
                ),
                ..Default::default()
            }))
        };
        assert_eq!(BaggageKeyPromotion::parse_max_distinct(None), Some(100));
        assert_eq!(
            BaggageKeyPromotion::parse_max_distinct(Some(&ServerConfigurationBlock::default())),
            Some(100)
        );
        assert_eq!(parse(ServerConfigurationValue::Number(5, None)), Some(5));
        assert_eq!(parse(ServerConfigurationValue::Number(-1, None)), Some(100));
        assert_eq!(parse(ServerConfigurationValue::Boolean(false, None)), None);
    }
}
