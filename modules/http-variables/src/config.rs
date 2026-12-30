//! Evaluation of the `set_var` and `log_field` directives.

use ferric_core::config::layer::LayeredConfiguration;
use ferric_core::config::{ServerConfiguration, ServerConfigurationDirectiveEntry, Variables};
use ferric_http::regexes::RegexTable;
use ferric_http::variables::resolve_source;

const DEFAULT_SET_VAR_VALUE: &str = "1";

/// A directive in the block of `set_var`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum SetVarOption {
    Value,
    CaseInsensitive,
    Negate,
}

impl SetVarOption {
    pub(crate) const ALL: [Self; 3] = [Self::Value, Self::CaseInsensitive, Self::Negate];

    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Value => "value",
            Self::CaseInsensitive => "case_insensitive",
            Self::Negate => "negate",
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct UnknownSetVarOption;

impl TryFrom<&str> for SetVarOption {
    type Error = UnknownSetVarOption;

    fn try_from(name: &str) -> Result<Self, Self::Error> {
        Self::ALL
            .into_iter()
            .find(|option| option.name() == name)
            .ok_or(UnknownSetVarOption)
    }
}

/// The variables that the `set_var` rules set, and their values. Of rules for one variable,
/// the last counts.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn evaluate_set_var_rules(
    config: &LayeredConfiguration,
    variables: &impl Variables,
    regexes: &RegexTable,
) -> Vec<(String, String)> {
    config
        .get_entries_in_application_order("set_var", true)
        .into_iter()
        .filter_map(|entry| evaluate_set_var(entry, variables, regexes))
        .collect()
}

/// Returns `None` if the rule does not apply, or is one that the validator refuses.
fn evaluate_set_var(
    entry: &ServerConfigurationDirectiveEntry,
    variables: &impl Variables,
    regexes: &RegexTable,
) -> Option<(String, String)> {
    let [source, pattern, variable] = entry.args.as_slice() else {
        return None;
    };
    let is_case_insensitive = is_on(entry, SetVarOption::CaseInsensitive);
    let pattern = regexes.get(pattern.as_str()?, is_case_insensitive)?;
    // A header that the request does not have is like an empty one.
    let source = resolve_source(source, variables).unwrap_or_default();
    if pattern.is_match(&source) == is_on(entry, SetVarOption::Negate) {
        return None;
    }

    let value = entry
        .children
        .as_ref()
        .and_then(|block| block.get_value(SetVarOption::Value.name()))
        .and_then(|value| value.as_string_with_interpolations(variables))
        .unwrap_or_else(|| DEFAULT_SET_VAR_VALUE.to_string());
    Some((variable.as_str()?.to_string(), value))
}

/// Whether `option` of a `set_var` rule is on.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn is_on(entry: &ServerConfigurationDirectiveEntry, option: SetVarOption) -> bool {
    let options = entry.children.as_ref();
    options.is_some_and(|block| block.get_flag(option.name()))
}

/// The regular expressions of all `set_var` rules, and whether each matches without regard to
/// case.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn configured_patterns(
    configuration: &ServerConfiguration,
) -> impl Iterator<Item = (&str, bool)> {
    configuration
        .entries_in_all_blocks("set_var")
        .into_iter()
        .filter_map(|entry| {
            let pattern = entry.args.get(1)?.as_str()?;
            Some((pattern, is_on(entry, SetVarOption::CaseInsensitive)))
        })
}

/// The `log_field` fields whose source has a value. Of rules for one field, the last counts.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn evaluate_log_field_rules(
    config: &LayeredConfiguration,
    variables: &impl Variables,
) -> Vec<(String, String)> {
    config
        .get_entries_in_application_order("log_field", true)
        .into_iter()
        .filter_map(|entry| match entry.args.as_slice() {
            [field, source] => {
                let value = resolve_source(source, variables)?;
                Some((field.as_str()?.to_string(), value))
            }
            _ => None,
        })
        .collect()
}
