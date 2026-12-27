use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use ferron_core::config::{
    ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationMatcherExpr,
};
use rustc_hash::FxHashMap;

use super::resolver::{InvalidPattern, check_patterns};

/// A directive whose child block becomes a configuration of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum BlockDirective {
    Location,
    If,
    IfNot,
    HandleError,
}

impl BlockDirective {
    const fn name(self) -> &'static str {
        match self {
            Self::Location => "location",
            Self::If => "if",
            Self::IfNot => "if_not",
            Self::HandleError => "handle_error",
        }
    }
}

#[derive(Debug, PartialEq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum PrepareError {
    MissingBlock {
        directive: BlockDirective,
    },
    UndefinedMatcher {
        name: String,
    },
    InvalidMatcher {
        name: String,
        directive: BlockDirective,
        source: InvalidPattern,
    },
    InvalidErrorCode {
        code: i64,
    },
}

impl fmt::Display for PrepareError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingBlock { directive } => {
                let label = match directive {
                    BlockDirective::Location => "Location",
                    BlockDirective::If => "`if`",
                    BlockDirective::IfNot => "`if_not`",
                    BlockDirective::HandleError => "Error",
                };
                write!(f, "{label} directive must have a block")
            }
            Self::UndefinedMatcher { name } => write!(f, "Undefined matcher '{name}'"),
            Self::InvalidMatcher {
                name,
                directive,
                source,
            } => write!(
                f,
                "Invalid matcher '{name}' for `{}` block: {source}",
                directive.name()
            ),
            Self::InvalidErrorCode { code } => {
                write!(f, "Invalid error code {code} in `handle_error` directive")
            }
        }
    }
}

impl std::error::Error for PrepareError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            // `Display` already prints the pattern error.
            Self::InvalidMatcher { source, .. } => source.source(),
            Self::MissingBlock { .. }
            | Self::UndefinedMatcher { .. }
            | Self::InvalidErrorCode { .. } => None,
        }
    }
}

#[derive(Debug, Clone, Default)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct HostConfigs {
    pub default_host: Option<Arc<PreparedHostConfigurationBlock>>,
    pub named_hosts: HashMap<String, Arc<PreparedHostConfigurationBlock>>,
}

impl HostConfigs {
    #[cfg(test)]
    #[inline]
    pub(super) fn new() -> Self {
        Self::default()
    }

    /// A `None` hostname sets the default host.
    #[inline]
    pub(super) fn insert(
        &mut self,
        hostname: Option<String>,
        config: Arc<PreparedHostConfigurationBlock>,
    ) {
        match hostname {
            Some(name) => {
                self.named_hosts.insert(name, config);
            }
            None => {
                self.default_host = Some(config);
            }
        }
    }
}

pub(super) type PreparedConfiguration = HashMap<Option<IpAddr>, HostConfigs>;

#[derive(Debug, Clone)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct PreparedHostConfigurationBlock {
    pub directives: Arc<FxHashMap<String, Vec<ServerConfigurationDirectiveEntry>>>,
    pub matches: Vec<PreparedHostConfigurationMatch>,
    pub error_config: Vec<PreparedHostConfigurationErrorConfig>,
}

impl TryFrom<ServerConfigurationBlock> for PreparedHostConfigurationBlock {
    type Error = PrepareError;

    #[inline]
    fn try_from(value: ServerConfigurationBlock) -> Result<Self, Self::Error> {
        prepare_host_block(value)
    }
}

#[derive(Debug, Clone)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct PreparedHostConfigurationMatch {
    pub matcher: PreparedHostConfigurationMatcher,
    pub config: Arc<PreparedHostConfigurationBlock>,
}

#[derive(Eq, PartialEq, Ord, PartialOrd, Debug, Clone)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum PreparedHostConfigurationMatcher {
    Location(String),
    IfConditional(Vec<ServerConfigurationMatcherExpr>),
    IfNotConditional(Vec<ServerConfigurationMatcherExpr>),
}

/// Builds a conditional matcher from the expressions of a named matcher.
type MakeConditionalMatcher =
    fn(Vec<ServerConfigurationMatcherExpr>) -> PreparedHostConfigurationMatcher;

#[derive(Debug, Clone)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct PreparedHostConfigurationErrorConfig {
    pub error_code: Option<u16>,
    pub config: PreparedHostConfigurationBlock,
}

/// Prepares host blocks for routing, grouped by IP scope and hostname.
///
/// # Errors
///
/// Returns an error if a `location`, `if`, `if_not` or `handle_error`
/// directive has no block, an `if`/`if_not` names an undefined matcher or one
/// with an invalid regex, or a `handle_error` code is outside `0..=65535`.
#[inline]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn prepare_host_config(
    hosts: Vec<(
        ferron_core::config::ServerConfigurationHostFilters,
        ServerConfigurationBlock,
    )>,
) -> Result<PreparedConfiguration, PrepareError> {
    let mut result: PreparedConfiguration = PreparedConfiguration::new();
    for host in hosts {
        let ip = host.0.ip;
        let hostname = host.0.host;
        let config = host.1;

        let prepared_config = Arc::new(prepare_host_block(config)?);

        result
            .entry(ip)
            .or_default()
            .insert(hostname, prepared_config);
    }
    Ok(result)
}

/// Merges `other` into `target`: directive entries are appended per name,
/// nested matches and error configurations are appended.
fn merge_block_into(
    target: &mut PreparedHostConfigurationBlock,
    other: PreparedHostConfigurationBlock,
) {
    let directives = Arc::make_mut(&mut target.directives);
    for (name, entries) in Arc::unwrap_or_clone(other.directives) {
        directives.entry(name).or_default().extend(entries);
    }
    target.matches.extend(other.matches);
    target.error_config.extend(other.error_config);
}

/// Adds a match block, merging it into an earlier block with the same
/// matcher (duplicate `location`, `if` or `if_not` blocks).
fn push_or_merge_match(
    matches: &mut Vec<PreparedHostConfigurationMatch>,
    new_match: PreparedHostConfigurationMatch,
) {
    if let Some(existing) = matches.iter_mut().find(|m| m.matcher == new_match.matcher) {
        merge_block_into(
            Arc::make_mut(&mut existing.config),
            Arc::unwrap_or_clone(new_match.config),
        );
    } else {
        matches.push(new_match);
    }
}

/// Prepares the child block of a `location`, `if`, `if_not` or
/// `handle_error` directive.
///
/// # Errors
///
/// Returns an error naming `directive` if the entry has no block, or the
/// error of preparing the block.
fn prepare_child_block(
    entry: ServerConfigurationDirectiveEntry,
    directive: BlockDirective,
) -> Result<PreparedHostConfigurationBlock, PrepareError> {
    prepare_host_block(
        entry
            .children
            .ok_or(PrepareError::MissingBlock { directive })?,
    )
}

/// The error code a `handle_error` entry applies to, or `None` for all codes.
///
/// # Errors
///
/// Returns an error if the code is outside `0..=65535`.
fn handle_error_code(
    entry: &ServerConfigurationDirectiveEntry,
) -> Result<Option<u16>, PrepareError> {
    let Some(ferron_core::config::ServerConfigurationValue::Number(code, _)) = entry.args.first()
    else {
        return Ok(None);
    };
    u16::try_from(*code)
        .map(Some)
        .map_err(|_| PrepareError::InvalidErrorCode { code: *code })
}

#[inline]
fn prepare_host_block(
    config: ferron_core::config::ServerConfigurationBlock,
) -> Result<PreparedHostConfigurationBlock, PrepareError> {
    let mut directives = Arc::unwrap_or_clone(config.directives);
    let mut match_blocks = Vec::new();
    let mut error_configs: Vec<PreparedHostConfigurationErrorConfig> = Vec::new();

    for entry in directives
        .remove(BlockDirective::Location.name())
        .unwrap_or_default()
    {
        if let Some(ferron_core::config::ServerConfigurationValue::String(location, _)) =
            entry.args.first()
        {
            let matcher = PreparedHostConfigurationMatcher::Location(location.clone());
            let config = Arc::new(prepare_child_block(entry, BlockDirective::Location)?);
            push_or_merge_match(
                &mut match_blocks,
                PreparedHostConfigurationMatch { matcher, config },
            );
        }
    }

    let conditionals: [(BlockDirective, MakeConditionalMatcher); 2] = [
        (
            BlockDirective::If,
            PreparedHostConfigurationMatcher::IfConditional,
        ),
        (
            BlockDirective::IfNot,
            PreparedHostConfigurationMatcher::IfNotConditional,
        ),
    ];
    for (directive, make_matcher) in conditionals {
        for entry in directives.remove(directive.name()).unwrap_or_default() {
            if let Some(ferron_core::config::ServerConfigurationValue::String(matcher_name, _)) =
                entry.args.first()
            {
                let exprs = config
                    .matchers
                    .get(matcher_name)
                    .ok_or_else(|| PrepareError::UndefinedMatcher {
                        name: matcher_name.clone(),
                    })?
                    .exprs
                    .clone();
                check_patterns(&exprs).map_err(|source| PrepareError::InvalidMatcher {
                    name: matcher_name.clone(),
                    directive,
                    source,
                })?;
                let matcher = make_matcher(exprs);
                let config = Arc::new(prepare_child_block(entry, directive)?);
                push_or_merge_match(
                    &mut match_blocks,
                    PreparedHostConfigurationMatch { matcher, config },
                );
            }
        }
    }

    for entry in directives
        .remove(BlockDirective::HandleError.name())
        .unwrap_or_default()
    {
        let error_code = handle_error_code(&entry)?;
        let error_config = PreparedHostConfigurationErrorConfig {
            error_code,
            config: prepare_child_block(entry, BlockDirective::HandleError)?,
        };
        if let Some(existing) = error_configs
            .iter_mut()
            .find(|e| e.error_code == error_code)
        {
            merge_block_into(&mut existing.config, error_config.config);
        } else {
            error_configs.push(error_config);
        }
    }

    Ok(PreparedHostConfigurationBlock {
        directives: Arc::new(directives),
        matches: match_blocks,
        error_config: error_configs,
    })
}

#[cfg(test)]
mod tests;
