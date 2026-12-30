//! Configuration system for server setup with hierarchical structures and value interpolation.
//!
//! This module provides the data model for Ferric's configuration. It is
//! protocol-agnostic: the types here represent the parsed configuration
//! without interpreting any specific directives.
//!
//! # Configuration hierarchy
//!
//! ```text
//! Global Configuration
//!  |
//!  +-- Port/IP (TCP/HTTP/etc.)
//!      |
//!      +-- Host/SNI Filter
//!          |
//!          +-- Matchers and Directives
//!               |
//!               +-- Error Handling
//! ```
//!
//! # Key types
//!
//! | Type | Purpose |
//! |---|---|
//! | [`ServerConfiguration`] | Top-level configuration: global block + per-port entries |
//! | [`ServerConfigurationBlock`] | A block of directives with optional nested children |
//! | [`ServerConfigurationDirectiveEntry`] | One occurrence of a directive (args + children) |
//! | [`ServerConfigurationValue`] | A typed value: string, number, float, bool, or interpolated |
//! | [`LayeredConfiguration`](layer::LayeredConfiguration) | Multiple blocks merged with override semantics |
//!
//! # Module authors
//!
//! Modules typically read configuration through [`LayeredConfiguration`](layer::LayeredConfiguration)
//! in their [`Stage::run`](crate::pipeline::Stage::run) implementation. Configuration
//! adapters and validators are registered via [`ModuleLoader`](crate::loader::ModuleLoader).

pub mod adapter;
mod duration;
pub mod file_source;
pub mod layer;
mod macros;
mod secret;
pub mod validator;

pub use duration::*;
pub use secret::SecretError;

use rustc_hash::FxHashMap;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

/// Source location of a configuration element for error reporting.
///
/// Tracks line, column, and file path so that validation errors and
/// diagnostics can point back to the exact position in the configuration
/// file.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct ServerConfigurationSpan {
    /// Line number (1-indexed)
    pub line: usize,
    /// Column number (1-indexed)
    pub column: usize,
    /// Source file path
    pub file: Option<String>,
}

/// Top-level server configuration containing global and per-port settings.
///
/// The configuration is organized hierarchically:
///
/// - [`global_config`](Self::global_config) -- applies to all protocols.
/// - [`ports`](Self::ports) -- maps protocol names to lists of
///   [`ServerConfigurationPort`], each binding a port to one or more host
///   blocks with optional SNI/IP filters.
///
/// Modules receive an `Arc<ServerConfiguration>` in
/// [`ModuleLoader::register_modules`](crate::loader::ModuleLoader::register_modules)
/// and typically read from `global_config` or per-host blocks.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct ServerConfiguration {
    /// Global configuration block applying to all protocols
    pub global_config: Arc<ServerConfigurationBlock>,
    /// Port configurations indexed by protocol name (e.g., "http", "https", "tcp")
    pub ports: BTreeMap<String, Vec<ServerConfigurationPort>>,
}

impl ServerConfiguration {
    /// The entries of `directive` in all blocks, those of nested blocks too, in no particular
    /// order.
    #[must_use]
    pub fn entries_in_all_blocks(
        &self,
        directive: &str,
    ) -> Vec<&ServerConfigurationDirectiveEntry> {
        let hosts = self.ports.values().flatten().flat_map(|port| &port.hosts);
        let mut blocks: Vec<_> = hosts.map(|(_, block)| block).collect();
        blocks.push(&self.global_config);

        let mut found = Vec::new();
        while let Some(block) = blocks.pop() {
            for (name, entries) in block.directives.iter() {
                if name == directive {
                    found.extend(entries);
                }
                blocks.extend(entries.iter().filter_map(|entry| entry.children.as_ref()));
            }
        }
        found
    }
}

/// Configuration for a specific port and its associated host blocks.
///
/// Each port entry binds a port number (or inherits the protocol default)
/// and maps it to a list of
/// ([`ServerConfigurationHostFilters`], [`ServerConfigurationBlock`])
/// pairs. The filters determine which incoming connections match the host
/// block (by SNI hostname or local IP address).
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct ServerConfigurationPort {
    /// Port number (optional, may be inherited from protocol defaults)
    pub port: Option<u16>,
    /// Host configurations with filters for SNI hostname and IP address matching
    pub hosts: Vec<(ServerConfigurationHostFilters, ServerConfigurationBlock)>,
}

/// Filters for matching incoming connections to a specific host block.
///
/// When a connection arrives, the server evaluates these filters to
/// determine which [`ServerConfigurationBlock`] applies:
///
/// - `ip` matches the local IP address the connection was accepted on.
/// - `host` matches the SNI hostname (TLS) or the `Host` header (HTTP).
#[derive(Debug, Default, Eq, PartialEq, Clone, Serialize, Deserialize)]
pub struct ServerConfigurationHostFilters {
    /// IP address to match (for multi-homed servers)
    pub ip: Option<IpAddr>,
    /// Host/domain name to match (for SNI)
    pub host: Option<String>,
}

/// A block of configuration directives with optional nested children.
///
/// This is the primary unit of configuration in Ferric. Directives are
/// organized by name, with support for:
///
/// - Multiple values per directive (each value is a
///   [`ServerConfigurationValue`]).
/// - Nested child blocks (e.g. `runtime { io_uring true }`).
/// - Named matchers for conditional directives.
/// - Source location tracking for error reporting.
///
/// Modules typically read directives via [`get_value`](Self::get_value),
/// [`get_flag`](Self::get_flag), or [`has_directive`](Self::has_directive).
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct ServerConfigurationBlock {
    /// All directives in this block, indexed by name
    pub directives: Arc<FxHashMap<String, Vec<ServerConfigurationDirectiveEntry>>>,
    /// Named matcher expressions for conditional directives
    pub matchers: FxHashMap<String, ServerConfigurationMatcher>,
    pub span: Option<ServerConfigurationSpan>,
}

impl ServerConfigurationBlock {
    /// Get the value of a directive.
    ///
    /// Returns the first argument of the last entry for the given directive
    /// name, or `None` if the directive does not exist.
    ///
    /// # Example
    ///
    /// ```ignore
    /// if let Some(port) = block.get_value("port") {
    ///     if let Some(n) = port.as_number() {
    ///         // use port number
    ///     }
    /// }
    /// ```
    #[inline]
    #[must_use]
    pub fn get_value(&self, directive: &str) -> Option<&ServerConfigurationValue> {
        self.directives
            .get(directive)
            .and_then(|entries| entries.last())
            .and_then(|entry| entry.args.first())
    }

    /// Get a directive as a boolean flag.
    ///
    /// Returns `true` if the directive is present and the first argument of its last entry is
    /// a boolean with value `true`, or if the directive is present with no
    /// arguments (flag-style). Returns `false` if the directive is absent.
    #[inline]
    #[must_use]
    pub fn get_flag(&self, directive: &str) -> bool {
        self.directives
            .get(directive)
            .and_then(|entries| entries.last())
            .is_some_and(ServerConfigurationDirectiveEntry::get_flag)
    }

    /// Check if a directive exists anywhere in this block tree (recursively).
    ///
    /// Returns `true` if the directive is present at this level or in any
    /// nested child block. Useful for `is_applicable` checks in stages.
    #[must_use]
    pub fn has_directive(&self, directive: &str) -> bool {
        if self.directives.contains_key(directive) {
            return true;
        }
        self.directives.values().any(|entries| {
            entries.iter().any(|e| {
                e.children
                    .as_ref()
                    .is_some_and(|c| c.has_directive(directive))
            })
        })
    }

    /// Build a merged block containing the union of all directive keys from
    /// multiple configuration blocks.
    ///
    /// This is useful for [`is_applicable`](crate::pipeline::Stage::is_applicable)
    /// checks at server initialization: if any host block (or the global config)
    /// uses a directive, the corresponding stage should be included in the
    /// pipeline.
    ///
    /// The merged block has empty directive entries (only keys matter), since
    /// `has_directive` only checks key presence.
    pub fn merge_from<'a>(blocks: impl IntoIterator<Item = &'a Self>) -> Self {
        let mut all_keys = FxHashMap::default();
        for block in blocks {
            for key in block.directives.keys() {
                all_keys.entry(key.clone()).or_insert_with(Vec::new);
            }
        }
        Self {
            directives: Arc::new(all_keys),
            matchers: FxHashMap::default(),
            span: None,
        }
    }
}

/// A single directive entry with arguments and optional nested configuration.
///
/// A configuration block may contain multiple entries for the same directive
/// name (e.g. multiple `listen` directives). Each entry holds its own
/// arguments and optional child block.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct ServerConfigurationDirectiveEntry {
    pub args: Vec<ServerConfigurationValue>,
    /// Optional nested configuration block
    pub children: Option<ServerConfigurationBlock>,
    pub span: Option<ServerConfigurationSpan>,
}

impl ServerConfigurationDirectiveEntry {
    #[inline]
    #[must_use]
    pub fn get_value(&self) -> Option<&ServerConfigurationValue> {
        self.args.first()
    }

    /// Get this directive as a boolean flag.
    ///
    /// Returns the boolean value if present, or true for flag-style directives.
    /// Any other value counts as true, too, so the validator of the directive has
    /// to refuse it, for example with [`validate_flag`](validator::validate_flag).
    #[inline]
    #[must_use]
    pub fn get_flag(&self) -> bool {
        if let Some(ServerConfigurationValue::Boolean(value, _)) = self.args.first() {
            *value
        } else {
            true
        }
    }
}

/// A typed configuration value with optional source location.
///
/// Supports four base types (string, integer, float, boolean) plus an
/// interpolated string variant that contains `{{variable}}` references.
/// Use the `as_*` methods to extract typed values:
///
/// - [`as_str`](Self::as_str) -- plain string reference
/// - [`as_string_with_interpolations`](Self::as_string_with_interpolations) -- string with variable substitution
/// - [`as_number`](Self::as_number) -- integer
/// - [`as_float`](Self::as_float) -- floating-point
/// - [`as_boolean`](Self::as_boolean) -- boolean
/// - [`as_duration`](Self::as_duration) -- duration (parses `"12h"`, `"30m"`, etc.)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ServerConfigurationValue {
    /// Plain string value
    String(String, Option<ServerConfigurationSpan>),
    /// Integer value
    Number(i64, Option<ServerConfigurationSpan>),
    /// Floating-point value
    Float(f64, Option<ServerConfigurationSpan>),
    /// Boolean value
    Boolean(bool, Option<ServerConfigurationSpan>),
    /// String with variable interpolation support
    InterpolatedString(
        Vec<ServerConfigurationInterpolatedStringPart>,
        Option<ServerConfigurationSpan>,
    ),
}

impl ServerConfigurationValue {
    #[inline]
    #[must_use]
    pub const fn span(&self) -> Option<&ServerConfigurationSpan> {
        match self {
            Self::String(_, span)
            | Self::Number(_, span)
            | Self::Float(_, span)
            | Self::Boolean(_, span)
            | Self::InterpolatedString(_, span) => span.as_ref(),
        }
    }

    #[inline]
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s, _) => Some(s),
            Self::Number(..)
            | Self::Float(..)
            | Self::Boolean(..)
            | Self::InterpolatedString(..) => None,
        }
    }

    /// The replacement for `Regex::replace`, with resolved variables. `$1` refers to a
    /// group only in the text of the configuration, and not in the value of a variable, which
    /// can come from the client.
    pub fn as_regex_replacement(&self, variables: &impl Variables) -> Option<String> {
        match self {
            Self::String(text, _) => Some(text.clone()),
            Self::InterpolatedString(parts, _) => Some(
                parts
                    .iter()
                    .map(|part| match part {
                        ServerConfigurationInterpolatedStringPart::String(text) => {
                            close_last_reference(text)
                        }
                        ServerConfigurationInterpolatedStringPart::Variable(_) => {
                            part.resolve(variables).replace('$', "$$")
                        }
                    })
                    .collect(),
            ),
            Self::Number(..) | Self::Float(..) | Self::Boolean(..) => None,
        }
    }

    /// Get this value as a string with variable interpolation applied.
    ///
    /// Supports two types of variables:
    /// - `env.NAME` - Resolved by [`Variables::resolve_env`] (the process
    ///   environment by default)
    /// - `NAME` - Resolved from the provided variables map
    ///
    /// Unresolved variables are left as `{{NAME}}` in the output.
    pub fn as_string_with_interpolations(&self, variables: &impl Variables) -> Option<String> {
        match self {
            Self::String(s, _) => Some(s.clone()),
            Self::InterpolatedString(parts, _) => {
                let mut result = String::new();
                for part in parts {
                    result.push_str(&part.resolve(variables));
                }
                Some(result)
            }
            Self::Number(..) | Self::Float(..) | Self::Boolean(..) => None,
        }
    }

    #[inline]
    #[must_use]
    pub const fn as_number(&self) -> Option<i64> {
        if let Self::Number(n, _) = self {
            Some(*n)
        } else {
            None
        }
    }

    #[inline]
    #[must_use]
    pub const fn as_float(&self) -> Option<f64> {
        if let Self::Float(f, _) = self {
            Some(*f)
        } else {
            None
        }
    }

    #[inline]
    #[must_use]
    pub const fn as_boolean(&self) -> Option<bool> {
        if let Self::Boolean(b, _) = self {
            Some(*b)
        } else {
            None
        }
    }

    /// `Number` is whole seconds, `Float` is seconds, and `String` is parsed by
    /// [`parse_duration`]. Gives `None` for other variants, for a value that is
    /// negative or not finite, for one longer than [`MAX_DURATION`], and for a
    /// string that does not parse.
    // FIXME: `None` means both "not a duration type" and "a malformed
    // duration string"; `parse_duration`'s error is dropped, so validators
    // can only print a generic message. Return a typed error instead.
    #[inline]
    #[must_use]
    pub fn as_duration(&self) -> Option<Duration> {
        let duration = match self {
            Self::Number(n, _) => u64::try_from(*n).ok().map(Duration::from_secs),
            Self::Float(f, _) => Duration::try_from_secs_f64(*f).ok(),
            Self::String(s, _) => parse_duration(s).ok(),
            Self::Boolean(..) | Self::InterpolatedString(..) => None,
        };
        duration.filter(|duration| *duration <= MAX_DURATION)
    }
}

/// Keeps the end of `text`, a part of a replacement for `Regex::replace`, apart from what follows.
/// Otherwise `$1` and a value `a` would be the group `1a`, and `$` and a value `1` a reference.
fn close_last_reference(text: &str) -> String {
    let before_name = text.trim_end_matches(|c: char| c.is_ascii_alphanumeric() || c == '_');
    let dollars = before_name.len() - before_name.trim_end_matches('$').len();
    let name = text.strip_prefix(before_name).unwrap_or_default();
    if dollars.is_multiple_of(2) {
        text.to_owned()
    } else if name.is_empty() {
        format!("{text}$")
    } else {
        format!("{before_name}{{{name}}}")
    }
}

/// Part of an interpolated string: either literal text or a variable reference.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ServerConfigurationInterpolatedStringPart {
    /// Literal string content
    String(String),
    /// Variable reference to be resolved
    Variable(String),
}

impl ServerConfigurationInterpolatedStringPart {
    /// The text that this part stands for. A variable without a value is `{{NAME}}`.
    pub fn resolve(&self, variables: &impl Variables) -> Cow<'_, str> {
        match self {
            Self::String(text) => Cow::Borrowed(text),
            Self::Variable(name) => {
                let value = name.strip_prefix("env.").map_or_else(
                    || variables.resolve(name),
                    |environment_name| variables.resolve_env(environment_name),
                );
                Cow::Owned(value.unwrap_or_else(|| format!("{{{{{name}}}}}")))
            }
        }
    }
}

/// A matcher for conditional configuration directives.
///
/// Matchers evaluate expressions like `$request_method == "GET"` to
/// conditionally apply directives. The server evaluates all expressions
/// in the matcher; if all pass, the associated directives are applied.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct ServerConfigurationMatcher {
    /// List of expressions to evaluate (all must pass).
    pub exprs: Vec<ServerConfigurationMatcherExpr>,
    /// Source location.
    pub span: Option<ServerConfigurationSpan>,
}

/// A single matcher expression: `left op right`.
#[derive(Debug, Eq, PartialEq, Ord, PartialOrd, Clone, Serialize, Deserialize)]
pub struct ServerConfigurationMatcherExpr {
    /// Left operand (typically a variable like `$request_method`).
    pub left: ServerConfigurationMatcherOperand,
    /// Right operand (typically a literal value).
    pub right: ServerConfigurationMatcherOperand,
    /// Comparison operator.
    pub op: ServerConfigurationMatcherOperator,
}

/// An operand in a matcher expression: identifier, string, integer, or float.
///
/// Identifiers (e.g. `$request_method`) are resolved at runtime from the
/// request context. Literals are compared directly.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ServerConfigurationMatcherOperand {
    /// Variable/identifier reference (e.g., `$request_method`)
    Identifier(String),
    /// String literal value
    String(String),
    /// Integer literal value
    Integer(i64),
    /// Float literal value
    Float(f64),
}

impl ServerConfigurationMatcherOperand {
    /// Position of the variant in the cross-type ordering.
    const fn variant_rank(&self) -> u8 {
        match self {
            Self::Identifier(_) => 0,
            Self::String(_) => 1,
            Self::Integer(_) => 2,
            Self::Float(_) => 3,
        }
    }
}

impl PartialEq for ServerConfigurationMatcherOperand {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}

impl Eq for ServerConfigurationMatcherOperand {}

impl PartialOrd for ServerConfigurationMatcherOperand {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ServerConfigurationMatcherOperand {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        match (self, other) {
            (Self::Identifier(a), Self::Identifier(b)) | (Self::String(a), Self::String(b)) => {
                a.cmp(b)
            }
            (Self::Integer(a), Self::Integer(b)) => a.cmp(b),
            (Self::Float(a), Self::Float(b)) => a.total_cmp(b),
            // Different variants order by variant: identifier, string, integer, float.
            (Self::Identifier(_) | Self::String(_) | Self::Integer(_) | Self::Float(_), _) => {
                self.variant_rank().cmp(&other.variant_rank())
            }
        }
    }
}

/// Comparison operators for matcher expressions.
///
/// Used in [`ServerConfigurationMatcherExpr`] to compare left and right
/// operands.
#[derive(Debug, Eq, PartialEq, Ord, PartialOrd, Clone, Serialize, Deserialize)]
pub enum ServerConfigurationMatcherOperator {
    /// Equal: `==`
    Eq,
    /// Not equal: `!=`
    NotEq,
    /// Regular expression match: `~`
    Regex,
    /// Regular expression non-match: `!~`
    NotRegex,
    /// Membership test: `in`
    In,
}

/// Trait for resolving variables in configuration values.
///
/// Implement this trait to provide custom variable resolution for
/// interpolated strings. The default implementation for
/// [`HashMap<String, String>`](std::collections::HashMap) does direct
/// key lookup.
pub trait Variables {
    fn resolve(&self, name: &str) -> Option<String>;

    /// Resolve `{{env.NAME}}`; `name` is `NAME`. The default reads the
    /// process environment and treats a variable that is unset or not
    /// valid Unicode as unresolved.
    fn resolve_env(&self, name: &str) -> Option<String> {
        std::env::var(name).ok()
    }
}

impl<S: std::hash::BuildHasher> Variables for HashMap<String, String, S> {
    #[inline]
    fn resolve(&self, name: &str) -> Option<String> {
        self.get(name).cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::{
        MAX_DURATION, ServerConfiguration, ServerConfigurationBlock,
        ServerConfigurationDirectiveEntry, ServerConfigurationInterpolatedStringPart,
        ServerConfigurationMatcherOperand, ServerConfigurationPort, ServerConfigurationValue,
        Variables,
    };

    struct FixedVariables;

    impl Variables for FixedVariables {
        fn resolve(&self, name: &str) -> Option<String> {
            (name == "host").then(|| "example.com".to_string())
        }

        fn resolve_env(&self, name: &str) -> Option<String> {
            (name == "PORT").then(|| "8080".to_string())
        }
    }

    // Requirement: operands can be sorted and used as keys, also a NaN, which every other float
    // is above or below.
    #[test]
    fn operands_have_a_total_order() {
        use ServerConfigurationMatcherOperand::{Float, Identifier, Integer, String};
        let ordered = [
            Identifier("b".to_string()),
            String("a".to_string()),
            Integer(2),
            Float(-0.0),
            Float(0.0),
            Float(1.0),
            Float(f64::NAN),
        ];
        for (index, operand) in ordered.iter().enumerate() {
            for (other_index, other) in ordered.iter().enumerate() {
                assert_eq!(operand.cmp(other), index.cmp(&other_index));
                assert_eq!(operand == other, index == other_index);
            }
        }
    }

    #[test]
    fn entries_are_found_in_all_blocks() {
        let entry = |name: &str, children| {
            let value = ServerConfigurationValue::String(name.to_string(), None);
            ServerConfigurationDirectiveEntry {
                args: vec![value],
                children,
                span: None,
            }
        };
        let block = |directive: &str, entries| ServerConfigurationBlock {
            directives: std::sync::Arc::new(
                std::iter::once((directive.to_string(), entries)).collect(),
            ),
            ..ServerConfigurationBlock::default()
        };
        let location = block("map", vec![entry("location", None)]);
        let configuration = ServerConfiguration {
            global_config: std::sync::Arc::new(block(
                "map",
                vec![entry("first", None), entry("second", None)],
            )),
            ports: [(
                "http".to_string(),
                vec![ServerConfigurationPort {
                    port: None,
                    hosts: vec![(
                        super::ServerConfigurationHostFilters::default(),
                        block("location", vec![entry("/", Some(location))]),
                    )],
                }],
            )]
            .into(),
        };
        let mut found: Vec<_> = configuration
            .entries_in_all_blocks("map")
            .into_iter()
            .filter_map(|entry| entry.args.first()?.as_str())
            .collect();
        found.sort_unstable();
        assert_eq!(found, ["first", "location", "second"]);
    }

    // Requirement: a client cannot change which group the configuration refers to.
    #[test]
    fn a_reference_ends_before_a_variable() {
        struct Digit;
        impl Variables for Digit {
            fn resolve(&self, _name: &str) -> Option<String> {
                Some("1".to_string())
            }
        }
        for (text, replacement) in [
            ("/$1", "/${1}1"),
            ("/$name", "/${name}1"),
            ("/${1}", "/${1}1"),
            ("/$", "/$$1"),
            ("/$$1", "/$$11"),
            ("/a", "/a1"),
        ] {
            let value = ServerConfigurationValue::InterpolatedString(
                vec![
                    ServerConfigurationInterpolatedStringPart::String(text.to_string()),
                    ServerConfigurationInterpolatedStringPart::Variable("digit".to_string()),
                ],
                None,
            );
            assert_eq!(
                value.as_regex_replacement(&Digit).as_deref(),
                Some(replacement)
            );
        }
    }

    // Requirement: a client cannot refer to a group with a `$` in what it sends.
    #[test]
    fn the_value_of_a_variable_has_no_group_references() {
        struct FromClient;
        impl Variables for FromClient {
            fn resolve(&self, _name: &str) -> Option<String> {
                Some("$1".to_string())
            }
        }
        let value = ServerConfigurationValue::InterpolatedString(
            vec![
                ServerConfigurationInterpolatedStringPart::String("$1-".to_string()),
                ServerConfigurationInterpolatedStringPart::Variable("request.uri".to_string()),
            ],
            None,
        );
        assert_eq!(
            value.as_regex_replacement(&FromClient).as_deref(),
            Some("$1-$$1")
        );
        let number = ServerConfigurationValue::Number(1, None);
        assert_eq!(number.as_regex_replacement(&FromClient), None);
    }

    // Requirement: `{{env.NAME}}` resolves through the caller's variables,
    // other names through `resolve`, and an unresolved name stays as written.
    #[test]
    fn interpolation_resolves_env_through_the_caller() {
        let value = ServerConfigurationValue::InterpolatedString(
            vec![
                ServerConfigurationInterpolatedStringPart::Variable("host".to_string()),
                ServerConfigurationInterpolatedStringPart::String(":".to_string()),
                ServerConfigurationInterpolatedStringPart::Variable("env.PORT".to_string()),
                ServerConfigurationInterpolatedStringPart::String("/".to_string()),
                ServerConfigurationInterpolatedStringPart::Variable("env.MISSING".to_string()),
                ServerConfigurationInterpolatedStringPart::Variable("missing".to_string()),
            ],
            None,
        );
        assert_eq!(
            value
                .as_string_with_interpolations(&FixedVariables)
                .as_deref(),
            Some("example.com:8080/{{env.MISSING}}{{missing}}")
        );
    }

    #[test]
    fn a_float_that_is_no_duration_gives_none() {
        let duration = |value| ServerConfigurationValue::Float(value, None).as_duration();
        assert_eq!(duration(1.5), Some(std::time::Duration::from_millis(1500)));
        for value in [-1.5, 1e300, 1e19, f64::NAN, f64::INFINITY] {
            assert_eq!(duration(value), None, "{value}");
        }
    }

    // Requirement: a deadline that starts now never overflows.
    #[test]
    fn a_number_longer_than_100_years_is_no_duration() {
        let duration = |value| ServerConfigurationValue::Number(value, None).as_duration();
        let max = i64::try_from(MAX_DURATION.as_secs()).unwrap();
        assert_eq!(duration(max), Some(MAX_DURATION));
        for value in [max + 1, i64::MAX, -1] {
            assert_eq!(duration(value), None, "{value}");
        }
        assert!(
            std::time::Instant::now()
                .checked_add(MAX_DURATION)
                .is_some()
        );
    }
}
