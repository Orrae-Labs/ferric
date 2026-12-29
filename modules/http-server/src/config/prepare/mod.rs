use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use ferric_core::config::{
    ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationMatcherExpr,
    ServerConfigurationValue,
};
use ferric_http::client_ip::{InvalidTrustedProxy, TrustedProxies};
use rustc_hash::FxHashMap;

use super::path::path_segments;
use super::resolver::{InvalidMatcher, check_matcher};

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
    pub(crate) const ALL: [Self; 4] = [Self::Location, Self::If, Self::IfNot, Self::HandleError];

    pub(crate) const fn name(self) -> &'static str {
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
        source: InvalidMatcher,
    },
    InvalidArgument {
        directive: BlockDirective,
    },
    DotSegmentInLocation {
        path: String,
    },
    InvalidErrorCode {
        code: i64,
    },
    ConditionalClientIp {
        directive: BlockDirective,
    },
    InvalidTrustedProxy(InvalidTrustedProxy),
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
            Self::InvalidArgument { directive } => {
                let expected = match directive {
                    BlockDirective::Location => "must have one argument, a path string",
                    BlockDirective::If | BlockDirective::IfNot => {
                        "must have one argument, a matcher name"
                    }
                    BlockDirective::HandleError => "arguments must be integer status codes",
                };
                write!(f, "`{}` directive {expected}", directive.name())
            }
            Self::DotSegmentInLocation { path } => write!(
                f,
                "`location` path `{path}` has a `.` or `..` segment, which Ferric resolves in \
                 request paths before it compares them, so no request can match"
            ),
            Self::InvalidErrorCode { code } => {
                write!(f, "Invalid error code {code} in `handle_error` directive")
            }
            Self::ConditionalClientIp { directive } => write!(
                f,
                "`client_ip_from_header` cannot be used in `{}` blocks, because the client IP is \
                 known before Ferric evaluates them",
                directive.name()
            ),
            Self::InvalidTrustedProxy(error) => error.fmt(f),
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
            | Self::InvalidArgument { .. }
            | Self::DotSegmentInLocation { .. }
            | Self::InvalidErrorCode { .. }
            | Self::ConditionalClientIp { .. }
            // `Display` already prints the error.
            | Self::InvalidTrustedProxy(_) => None,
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

    /// A `None` hostname sets the default host. A second block for a host is
    /// layered over the first one.
    pub(super) fn insert(
        &mut self,
        hostname: Option<String>,
        config: Arc<PreparedHostConfigurationBlock>,
    ) {
        let existing = match &hostname {
            Some(name) => self.named_hosts.get_mut(name),
            None => self.default_host.as_mut(),
        };
        if let Some(existing) = existing {
            overlay_block(Arc::make_mut(existing), Arc::unwrap_or_clone(config));
            return;
        }
        match hostname {
            Some(name) => {
                self.named_hosts.insert(name, config);
            }
            None => self.default_host = Some(config),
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
    pub directives: Arc<PreparedDirectives>,
    /// Directives of blocks for the same requests that take precedence over
    /// `directives`, the most specific last.
    pub overlays: Vec<Arc<PreparedDirectives>>,
    pub matches: Vec<PreparedHostConfigurationMatch>,
    pub error_config: Vec<PreparedHostConfigurationErrorConfig>,
}

type PreparedDirectives = FxHashMap<String, Vec<ServerConfigurationDirectiveEntry>>;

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

impl PreparedHostConfigurationMatcher {
    /// Whether both match the same requests, so that their blocks are one.
    fn is_same_as(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Location(a), Self::Location(b)) => path_segments(a) == path_segments(b),
            (Self::IfConditional(a), Self::IfConditional(b))
            | (Self::IfNotConditional(a), Self::IfNotConditional(b)) => a == b,
            (
                Self::Location(_) | Self::IfConditional(_) | Self::IfNotConditional(_),
                Self::Location(_) | Self::IfConditional(_) | Self::IfNotConditional(_),
            ) => false,
        }
    }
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

/// Prepares host blocks for routing, grouped by IP scope and hostname. When a
/// host has several blocks, a later one takes precedence over an earlier one.
///
/// # Errors
///
/// Returns an error if a `location`, `if`, `if_not` or `handle_error`
/// directive has no block or an argument it cannot use, or an `if`/`if_not`
/// names an undefined matcher or one with an invalid regex. Also returns one for
/// a `trusted_proxy` that is not an address.
#[inline]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn prepare_host_config(
    hosts: Vec<(
        ferric_core::config::ServerConfigurationHostFilters,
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
    target.overlays.extend(other.overlays);
    target.matches.extend(other.matches);
    target.error_config.extend(other.error_config);
}

/// Layers `other` over `target`, which applies to the same requests. The two
/// keep their own directives, so that a lookup that uses one entry finds the
/// one of `other`, and one that uses all of them finds both.
fn overlay_block(
    target: &mut PreparedHostConfigurationBlock,
    other: PreparedHostConfigurationBlock,
) {
    target.overlays.push(other.directives);
    target.overlays.extend(other.overlays);
    for new_match in other.matches {
        let existing = match new_match.matcher {
            PreparedHostConfigurationMatcher::Location(_) => target
                .matches
                .iter_mut()
                .find(|existing| existing.matcher.is_same_as(&new_match.matcher)),
            // Conditional blocks apply in order, so this one has to stay
            // behind all of those that it takes precedence over.
            PreparedHostConfigurationMatcher::IfConditional(_)
            | PreparedHostConfigurationMatcher::IfNotConditional(_) => None,
        };
        if let Some(existing) = existing {
            overlay_block(
                Arc::make_mut(&mut existing.config),
                Arc::unwrap_or_clone(new_match.config),
            );
        } else {
            target.matches.push(new_match);
        }
    }
    target.error_config.extend(other.error_config);
}

/// Adds a match block, merging it into an earlier block with the same
/// matcher (duplicate `location`, `if` or `if_not` blocks).
fn push_or_merge_match(
    matches: &mut Vec<PreparedHostConfigurationMatch>,
    new_match: PreparedHostConfigurationMatch,
) {
    if let Some(existing) = matches
        .iter_mut()
        .find(|m| m.matcher.is_same_as(&new_match.matcher))
    {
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
/// Returns an error naming `directive` if the entry has no block or sets how
/// the client IP is found under a condition, or the error of preparing the
/// block.
fn prepare_child_block(
    entry: ServerConfigurationDirectiveEntry,
    directive: BlockDirective,
) -> Result<PreparedHostConfigurationBlock, PrepareError> {
    let block = entry
        .children
        .ok_or(PrepareError::MissingBlock { directive })?;
    check_client_ip_is_unconditional(&block, directive)?;
    prepare_host_block(block)
}

/// Checks that the block of `directive` does not set how the client IP is
/// found, if the block applies only under a condition. Conditions can test the
/// client IP, so it has to be known before them.
///
/// # Errors
///
/// Returns an error naming `directive` if `block` or a block nested in it has
/// `client_ip_from_header`.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn check_client_ip_is_unconditional(
    block: &ServerConfigurationBlock,
    directive: BlockDirective,
) -> Result<(), PrepareError> {
    match directive {
        BlockDirective::Location => return Ok(()),
        BlockDirective::If | BlockDirective::IfNot | BlockDirective::HandleError => {}
    }
    if block.has_directive("client_ip_from_header") {
        return Err(PrepareError::ConditionalClientIp { directive });
    }
    BlockDirective::ALL
        .iter()
        .filter_map(|nested| block.directives.get(nested.name()))
        .flatten()
        .filter_map(|entry| entry.children.as_ref())
        .try_for_each(|children| check_client_ip_is_unconditional(children, directive))
}

/// The path or matcher name that is the only argument of a `location`, `if` or
/// `if_not` entry.
///
/// # Errors
///
/// Returns an error naming `directive` if there is not exactly one argument or
/// it is not a plain string, and one for a path that no request can have.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn block_argument(
    entry: &ServerConfigurationDirectiveEntry,
    directive: BlockDirective,
) -> Result<&str, PrepareError> {
    match entry.args.as_slice() {
        [ServerConfigurationValue::String(argument, _)] => {
            let has_dot_segment = directive == BlockDirective::Location
                && path_segments(argument)
                    .iter()
                    .any(|segment| matches!(segment.as_str(), "." | ".."));
            if has_dot_segment {
                return Err(PrepareError::DotSegmentInLocation {
                    path: argument.clone(),
                });
            }
            Ok(argument)
        }
        _ => Err(PrepareError::InvalidArgument { directive }),
    }
}

/// The error codes a `handle_error` entry applies to; a single `None` stands
/// for all codes.
///
/// # Errors
///
/// Returns an error if an argument is not an integer in `0..=65535`.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn handle_error_codes(
    entry: &ServerConfigurationDirectiveEntry,
) -> Result<Vec<Option<u16>>, PrepareError> {
    if entry.args.is_empty() {
        return Ok(vec![None]);
    }
    entry
        .args
        .iter()
        .map(|arg| {
            let code = arg.as_number().ok_or(PrepareError::InvalidArgument {
                directive: BlockDirective::HandleError,
            })?;
            u16::try_from(code)
                .map(Some)
                .map_err(|_| PrepareError::InvalidErrorCode { code })
        })
        .collect()
}

#[inline]
fn prepare_host_block(
    config: ferric_core::config::ServerConfigurationBlock,
) -> Result<PreparedHostConfigurationBlock, PrepareError> {
    let client_ip_entries = config.directives.get("client_ip_from_header");
    for entry in client_ip_entries.into_iter().flatten() {
        TrustedProxies::from_entry(entry).map_err(PrepareError::InvalidTrustedProxy)?;
    }

    let mut directives = Arc::unwrap_or_clone(config.directives);
    let mut match_blocks = Vec::new();
    let mut error_configs: Vec<PreparedHostConfigurationErrorConfig> = Vec::new();

    for entry in directives
        .remove(BlockDirective::Location.name())
        .unwrap_or_default()
    {
        let location = block_argument(&entry, BlockDirective::Location)?;
        let matcher = PreparedHostConfigurationMatcher::Location(location.to_string());
        let config = Arc::new(prepare_child_block(entry, BlockDirective::Location)?);
        push_or_merge_match(
            &mut match_blocks,
            PreparedHostConfigurationMatch { matcher, config },
        );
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
            let matcher_name = block_argument(&entry, directive)?;
            let exprs = config
                .matchers
                .get(matcher_name)
                .ok_or_else(|| PrepareError::UndefinedMatcher {
                    name: matcher_name.to_string(),
                })?
                .exprs
                .clone();
            check_matcher(&exprs).map_err(|source| PrepareError::InvalidMatcher {
                name: matcher_name.to_string(),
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

    for entry in directives
        .remove(BlockDirective::HandleError.name())
        .unwrap_or_default()
    {
        let error_codes = handle_error_codes(&entry)?;
        let config = prepare_child_block(entry, BlockDirective::HandleError)?;
        for error_code in error_codes {
            if let Some(existing) = error_configs
                .iter_mut()
                .find(|e| e.error_code == error_code)
            {
                merge_block_into(&mut existing.config, config.clone());
            } else {
                error_configs.push(PreparedHostConfigurationErrorConfig {
                    error_code,
                    config: config.clone(),
                });
            }
        }
    }

    Ok(PreparedHostConfigurationBlock {
        directives: Arc::new(directives),
        overlays: Vec::new(),
        matches: match_blocks,
        error_config: error_configs,
    })
}

#[cfg(test)]
mod tests;
