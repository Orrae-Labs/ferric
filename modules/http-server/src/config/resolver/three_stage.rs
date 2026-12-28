use std::net::IpAddr;
use std::sync::Arc;

use ferron_core::config::layer::LayeredConfiguration;
use ferron_core::config::{ServerConfigurationBlock, ServerConfigurationMatcherExpr};
use ferron_http::HttpContext;
use ferron_http::configuration_id::ConfigurationId;
use rustc_hash::FxHashMap;

#[cfg(test)]
use crate::client_auth::ClientAuthPolicy;
use crate::client_auth::{HostPolicies, RequestPolicy};

use super::super::host_map::RadixTree;
use super::super::path::path_segments;
use super::super::prepare::{
    PreparedConfiguration, PreparedHostConfigurationBlock, PreparedHostConfigurationErrorConfig,
    PreparedHostConfigurationMatch, PreparedHostConfigurationMatcher,
};
use super::tree::{
    ConditionalLookupKey, ConditionalMatcher, Conditions, HostLookupKey, HostLookupMatch,
    HostLookupTree,
};
use super::types::{ResolutionResult, ResolvedLocationPath};

const CLIENT_IP_DIRECTIVE: &str = "client_ip_from_header";

fn finds_forwarded_client_ip(block: &PreparedHostConfigurationBlock) -> bool {
    std::iter::once(&block.directives)
        .chain(&block.overlays)
        .any(|directives| directives.contains_key(CLIENT_IP_DIRECTIVE))
        || block
            .matches
            .iter()
            .any(|nested| finds_forwarded_client_ip(&nested.config))
}

#[derive(Debug, Clone, Default)]
struct ErrorHandlerStatusLookup<T> {
    catchall_values: Vec<T>,
    status_code_values: FxHashMap<u16, Vec<T>>,
}

impl<T> ErrorHandlerStatusLookup<T> {
    #[inline]
    fn new() -> Self {
        Self {
            catchall_values: Vec::new(),
            status_code_values: FxHashMap::default(),
        }
    }

    #[inline]
    fn get(&self, status_code: u16) -> Vec<&T> {
        let mut values = Vec::new();

        for value in &self.catchall_values {
            values.push(value);
        }

        if let Some(exact_values) = self.status_code_values.get(&status_code) {
            for value in exact_values {
                values.push(value);
            }
        }

        values
    }

    #[inline]
    fn insert(&mut self, status_code: Option<u16>, value: T) {
        if let Some(code) = status_code {
            self.status_code_values.entry(code).or_default().push(value);
        } else {
            self.catchall_values.push(value);
        }
    }
}

/// The identity that `parts` have together. Each part counts with its length,
/// so that no other division of the same bytes has the same identity.
fn identity_of<'a>(parts: impl IntoIterator<Item = &'a [u8]>) -> ConfigurationId {
    let mut hasher = xxhash_rust::xxh3::Xxh3::new();
    for part in parts {
        hasher.update(&part.len().to_be_bytes());
        hasher.update(part);
    }
    ConfigurationId::from_bytes(hasher.digest128().to_be_bytes())
}

fn host_id(ip: Option<IpAddr>, hostname: Option<&str>) -> ConfigurationId {
    identity_of([format!("{ip:?} {hostname:?}").as_bytes()])
}

#[derive(Debug)]
struct CompiledBlock {
    /// Made from what the block and the ones around it match, not from their
    /// directives.
    id: ConfigurationId,
    /// At least one, the most specific last.
    layers: Vec<Arc<ServerConfigurationBlock>>,
    branches: HostLookupTree<Arc<Self>>,
    error_handlers: ErrorHandlerStatusLookup<Arc<Self>>,
}

impl BaseResolution {
    /// The identities of the blocks in `configuration`.
    fn block_ids(&self) -> Vec<ConfigurationId> {
        self.matched_scopes
            .iter()
            .map(|scope| scope.block.id)
            .collect()
    }
}

impl CompiledBlock {
    fn add_layers_to(&self, configuration: &mut LayeredConfiguration) {
        for layer in &self.layers {
            configuration.add_layer(Arc::clone(layer));
        }
    }
}

/// A host block and the hostname it is configured for.
#[derive(Debug)]
struct CompiledHost {
    block: Arc<CompiledBlock>,
    /// Empty for a block without a hostname.
    hostname_segments: Vec<String>,
}

#[derive(Debug, Clone)]
struct ResolvedBlockMatch {
    block: Arc<CompiledBlock>,
    matched_keys: Vec<HostLookupKey>,
    consumed_input_len: usize,
}

/// A block nested in a host block or an error handler that matches the request.
struct MatchedBranch {
    /// The length of the location path that this block has priority over, as
    /// [`ThreeStageResolver::collect_branches`] defines it.
    rank: usize,
    block: Arc<CompiledBlock>,
    /// The matched location path, with that of the enclosing blocks.
    path_segments: Vec<String>,
    remaining_path_segments: Vec<String>,
    conditionals: Vec<ServerConfigurationMatcherExpr>,
}

#[derive(Debug)]
struct MatchedScope {
    block: Arc<CompiledBlock>,
    remaining_path_segments: Vec<String>,
}

struct BaseResolution {
    configuration: LayeredConfiguration,
    location_path: ResolvedLocationPath,
    /// The host blocks and all blocks nested in them that match.
    matched_scopes: Vec<MatchedScope>,
}

#[cfg_attr(
    not(feature = "fuzz"),
    expect(
        unreachable_pub,
        reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
    )
)]
pub struct ThreeStageResolver {
    global: Option<Arc<ServerConfigurationBlock>>,
    hosts: RadixTree<CompiledHost>,
    client_auth: HostPolicies,
    /// Whether some block finds the client IP in a header.
    has_forwarded_client_ip: bool,
}

impl ThreeStageResolver {
    #[inline]
    #[must_use]
    #[cfg_attr(
        not(feature = "fuzz"),
        expect(
            unreachable_pub,
            reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
        )
    )]
    pub fn new() -> Self {
        Self {
            global: None,
            hosts: RadixTree::new(),
            client_auth: HostPolicies::default(),
            has_forwarded_client_ip: false,
        }
    }

    #[inline]
    pub(super) fn from_prepared(prepared: PreparedConfiguration) -> Self {
        let mut resolver = Self::new();
        resolver.has_forwarded_client_ip = prepared
            .values()
            .flat_map(|hosts| hosts.default_host.iter().chain(hosts.named_hosts.values()))
            .any(|block| finds_forwarded_client_ip(block));

        for (ip_opt, hosts) in prepared {
            if let Some(default_host) = &hosts.default_host {
                let compiled = Self::compile_block(default_host, host_id(ip_opt, None));
                resolver.insert_host(ip_opt, None, compiled);
            }

            for (hostname, block) in &hosts.named_hosts {
                let compiled = Self::compile_block(block, host_id(ip_opt, Some(hostname)));
                resolver.insert_host(ip_opt, Some(hostname.as_str()), compiled);
            }
        }

        resolver
    }

    #[inline]
    pub(crate) fn from_prepared_with_global(
        prepared: PreparedConfiguration,
        global: Arc<ServerConfigurationBlock>,
        client_auth: HostPolicies,
    ) -> Self {
        let mut resolver = Self::from_prepared(prepared);
        resolver.has_forwarded_client_ip |= global.has_directive(CLIENT_IP_DIRECTIVE);
        resolver.global = Some(global);
        resolver.client_auth = client_auth;
        resolver
    }

    /// The client authentication that a connection must have done for the host
    /// blocks that [`resolve`](Self::resolve) finds for the same address and
    /// hostname.
    pub(crate) fn request_policy(
        &self,
        ip: Option<IpAddr>,
        hostname: &str,
    ) -> Option<RequestPolicy> {
        self.client_auth.for_request(ip, hostname)
    }

    /// The policy of the requested name alone.
    #[cfg(test)]
    pub(crate) fn client_auth(
        &self,
        ip: Option<IpAddr>,
        hostname: &str,
    ) -> Option<Arc<ClientAuthPolicy>> {
        self.client_auth.lookup(ip, Some(hostname))
    }

    /// The configuration that says how to find the client IP of a request: that
    /// of all matching blocks but `if` and `if_not`, which can test the client
    /// IP themselves. `None` if no block of the server uses a header for it.
    pub(crate) fn client_ip_configuration(
        &self,
        ip: Option<IpAddr>,
        hostname: &str,
        path: &str,
    ) -> Option<LayeredConfiguration> {
        if !self.has_forwarded_client_ip {
            return None;
        }
        let ip = ip.map(|a| a.to_canonical());
        self.resolve_base(ip, hostname, path, Conditions::NotEvaluated)
            .map(|base| base.configuration)
    }

    #[inline]
    pub(crate) fn resolve(
        &self,
        ip: Option<IpAddr>,
        hostname: &str,
        path: &str,
        ctx: &HttpContext,
    ) -> Option<ResolutionResult> {
        let ip = ip.map(|a| a.to_canonical());
        let base = self.resolve_base(ip, hostname, path, Conditions::MetBy(ctx))?;
        let block_ids = base.block_ids();
        Some(ResolutionResult::new(
            base.configuration,
            identity_of(block_ids.iter().map(|id| id.as_bytes().as_slice())),
            base.location_path,
            // FIXME: scopes whose only `handle_error` blocks have no status code are not counted, so
            // the request handler keeps no copy of the request for them.
            base.matched_scopes
                .iter()
                .any(|s| !s.block.error_handlers.status_code_values.is_empty()),
        ))
    }

    #[inline]
    pub(crate) fn resolve_error_scoped(
        &self,
        ip: Option<IpAddr>,
        hostname: &str,
        path: &str,
        error_code: u16,
        ctx: &HttpContext,
    ) -> Option<ResolutionResult> {
        let ip = ip.map(|a| a.to_canonical());
        let mut base = self.resolve_base(ip, hostname, path, Conditions::MetBy(ctx))?;
        base.location_path.error_key = Some(error_code);

        let mut block_ids = base.block_ids();
        let mut has_error_config = false;
        for scope in &base.matched_scopes {
            let remaining_path_keys =
                Self::path_lookup_key_from_segments(&scope.remaining_path_segments);
            for handler in scope.block.error_handlers.get(error_code) {
                handler.add_layers_to(&mut base.configuration);
                block_ids.push(handler.id);
                has_error_config = true;
                for branch in Self::matched_branches(
                    handler,
                    &remaining_path_keys,
                    &scope.remaining_path_segments,
                    Conditions::MetBy(ctx),
                ) {
                    branch.block.add_layers_to(&mut base.configuration);
                    block_ids.push(branch.block.id);
                }
            }
        }

        Some(ResolutionResult::new(
            base.configuration,
            identity_of(block_ids.iter().map(|id| id.as_bytes().as_slice())),
            base.location_path,
            has_error_config,
        ))
    }

    #[inline]
    pub(crate) fn global(&self) -> Option<Arc<ServerConfigurationBlock>> {
        self.global.clone()
    }

    #[inline]
    fn insert_host(
        &mut self,
        ip: Option<IpAddr>,
        hostname: Option<&str>,
        block: Arc<CompiledBlock>,
    ) {
        let host = CompiledHost {
            block,
            hostname_segments: hostname
                .into_iter()
                .flat_map(|hostname| hostname.split('.'))
                .filter(|segment| !segment.is_empty())
                .map(str::to_string)
                .collect(),
        };
        self.hosts.insert(ip, hostname, host);
    }

    /// The key of a location or request path: its non-empty segments. A nested
    /// location is looked up in what its parent left of the request path, so
    /// the key must not mark where a path starts.
    #[inline]
    fn path_lookup_key(path: &str) -> Vec<HostLookupKey> {
        Self::path_lookup_key_from_segments(&path_segments(path))
    }

    #[inline]
    fn path_lookup_key_from_segments(segments: &[String]) -> Vec<HostLookupKey> {
        segments
            .iter()
            .cloned()
            .map(HostLookupKey::LocationSegment)
            .collect()
    }

    #[inline]
    fn compile_block(
        block: &PreparedHostConfigurationBlock,
        id: ConfigurationId,
    ) -> Arc<CompiledBlock> {
        let mut branches = HostLookupTree::new();

        for matcher in &block.matches {
            if let Some((branch_key, child_block)) = Self::compile_match_branch(matcher, id)
                && let Some(slot) = branches.insert_node(branch_key)
            {
                *slot = Some(child_block);
            }
        }

        let mut error_handlers = ErrorHandlerStatusLookup::new();
        for error_config in &block.error_config {
            error_handlers.insert(
                error_config.error_code,
                Self::compile_error_block(error_config, id),
            );
        }

        Arc::new(CompiledBlock {
            id,
            layers: std::iter::once(&block.directives)
                .chain(&block.overlays)
                .map(|directives| {
                    Arc::new(ServerConfigurationBlock {
                        directives: Arc::clone(directives),
                        matchers: FxHashMap::default(),
                        span: None,
                    })
                })
                .collect(),
            branches,
            error_handlers,
        })
    }

    #[inline]
    fn compile_match_branch(
        matcher: &PreparedHostConfigurationMatch,
        parent_id: ConfigurationId,
    ) -> Option<(Vec<HostLookupKey>, Arc<CompiledBlock>)> {
        let description = match &matcher.matcher {
            PreparedHostConfigurationMatcher::Location(path) => {
                format!("location {:?}", path_segments(path))
            }
            PreparedHostConfigurationMatcher::IfConditional(exprs) => format!("if {exprs:?}"),
            PreparedHostConfigurationMatcher::IfNotConditional(exprs) => {
                format!("if_not {exprs:?}")
            }
        };
        let id = identity_of([parent_id.as_bytes().as_slice(), description.as_bytes()]);
        let child_block = Self::compile_block(&matcher.config, id);

        match &matcher.matcher {
            PreparedHostConfigurationMatcher::Location(path) => {
                Some((Self::path_lookup_key(path), child_block))
            }
            PreparedHostConfigurationMatcher::IfConditional(exprs) => {
                let key = ConditionalLookupKey {
                    exprs: exprs.clone(),
                    negated: false,
                };
                ConditionalMatcher::compile(&key)?;
                Some((vec![HostLookupKey::Conditional(key)], child_block))
            }
            PreparedHostConfigurationMatcher::IfNotConditional(exprs) => {
                let key = ConditionalLookupKey {
                    exprs: exprs.clone(),
                    negated: true,
                };
                ConditionalMatcher::compile(&key)?;
                Some((vec![HostLookupKey::Conditional(key)], child_block))
            }
        }
    }

    #[inline]
    fn compile_error_block(
        error_config: &PreparedHostConfigurationErrorConfig,
        parent_id: ConfigurationId,
    ) -> Arc<CompiledBlock> {
        let description = format!("handle_error {:?}", error_config.error_code);
        let id = identity_of([parent_id.as_bytes().as_slice(), description.as_bytes()]);
        Self::compile_block(&error_config.config, id)
    }

    #[inline]
    fn resolve_base(
        &self,
        ip: Option<IpAddr>,
        hostname: &str,
        path: &str,
        conditions: Conditions<'_>,
    ) -> Option<BaseResolution> {
        let mut host_matches = Vec::new();
        self.hosts
            .for_each_match(ip, Some(hostname), |host| host_matches.push(host));
        if host_matches.is_empty() {
            return None;
        }

        let request_path_keys = Self::path_lookup_key(path);
        let request_path_segments = path_segments(path);

        let mut configuration = LayeredConfiguration::new();
        if let Some(global) = self.global.clone() {
            configuration.add_layer(global);
        }
        // Layers added so far are global scope: they stay inheritable even
        // for host-isolated (`inherit = false`) lookups.
        configuration.mark_end_of_global_layers();

        let mut matched_scopes = Vec::new();
        let mut matched_path_segments = Vec::new();
        let mut matched_conditionals = Vec::new();

        for host_match in &host_matches {
            // Lookups that do not inherit start at the first layer of the last
            // host, so that they skip the less specific hosts.
            let mut layers = host_match.block.layers.iter().cloned();
            if let Some(layer) = layers.next() {
                configuration.add_layer(layer);
                configuration.mark_current_skip_noinherit();
            }
            for layer in layers {
                configuration.add_layer(layer);
            }
            matched_scopes.push(MatchedScope {
                block: Arc::clone(&host_match.block),
                remaining_path_segments: request_path_segments.clone(),
            });
        }

        if let Some(host_match) = host_matches.last() {
            // Don't add higher-level scopes under hosts that are less specific than the last
            // matched host, as they are overridden by the last match.
            for branch in Self::matched_branches(
                &host_match.block,
                &request_path_keys,
                &request_path_segments,
                conditions,
            ) {
                branch.block.add_layers_to(&mut configuration);
                if branch.path_segments.len() >= matched_path_segments.len() {
                    matched_path_segments = branch.path_segments;
                }
                matched_conditionals.extend(branch.conditionals);
                matched_scopes.push(MatchedScope {
                    block: branch.block,
                    remaining_path_segments: branch.remaining_path_segments,
                });
            }
        }

        let hostname_segments = host_matches
            .last()
            .map_or_default(|host_match| host_match.hostname_segments.clone());

        Some(BaseResolution {
            configuration,
            location_path: ResolvedLocationPath {
                ip,
                hostname_segments,
                path_segments: matched_path_segments,
                conditionals: matched_conditionals,
                error_key: None,
            },
            matched_scopes,
        })
    }

    #[inline]
    fn owned_lookup_match(
        match_result: HostLookupMatch<'_, Arc<CompiledBlock>>,
    ) -> ResolvedBlockMatch {
        ResolvedBlockMatch {
            block: Arc::clone(match_result.value),
            matched_keys: match_result.matched_keys,
            consumed_input_len: match_result.consumed_input_len,
        }
    }

    /// The blocks nested in `block`, at any depth, that match the request, the
    /// one with the highest priority last.
    fn matched_branches(
        block: &Arc<CompiledBlock>,
        request_path_keys: &[HostLookupKey],
        request_path_segments: &[String],
        conditions: Conditions<'_>,
    ) -> Vec<MatchedBranch> {
        let mut branches = Vec::new();
        Self::collect_branches(
            block,
            (request_path_keys, request_path_segments),
            conditions,
            &[],
            0,
            &mut branches,
        );
        // Stable, so that a nested block stays behind its enclosing block and
        // conditions stay in configuration order.
        branches.sort_by_key(|branch| branch.rank);
        branches
    }

    /// Adds the matching blocks nested in `block` with their ranks, and returns
    /// the highest rank among them and `block_rank`, the rank of `block`.
    ///
    /// A location ranks by its whole matched path, so that it does not matter
    /// how the path is divided into nested blocks. A condition ranks with the
    /// longest location next to it, as it applies on top of all of them. No
    /// block ranks lower than the one it is nested in.
    fn collect_branches(
        block: &Arc<CompiledBlock>,
        (request_path_keys, request_path_segments): (&[HostLookupKey], &[String]),
        conditions: Conditions<'_>,
        path_prefix: &[String],
        block_rank: usize,
        branches: &mut Vec<MatchedBranch>,
    ) -> usize {
        let mut highest_rank = block_rank;
        // Locations come before conditions.
        for branch_match in block.branches.get(request_path_keys, conditions) {
            let branch_match = Self::owned_lookup_match(branch_match);
            let mut path_segments = path_prefix.to_vec();
            path_segments.extend(Self::matched_location_segments(&branch_match.matched_keys));
            let conditionals = Self::matched_conditionals(&branch_match.matched_keys);
            let rank = if conditionals.is_empty() {
                path_segments.len().max(block_rank)
            } else {
                highest_rank
            };
            let (remaining_path_keys, remaining_path_segments) =
                Self::remaining_after(&branch_match, request_path_keys, request_path_segments);

            branches.push(MatchedBranch {
                rank,
                block: Arc::clone(&branch_match.block),
                path_segments: path_segments.clone(),
                remaining_path_segments: remaining_path_segments.to_vec(),
                conditionals,
            });
            let nested_rank = Self::collect_branches(
                &branch_match.block,
                (remaining_path_keys, remaining_path_segments),
                conditions,
                &path_segments,
                rank,
                branches,
            );
            highest_rank = highest_rank.max(nested_rank);
        }
        highest_rank
    }

    /// The request path keys and segments left after a branch match consumed
    /// its part. A count past the end leaves nothing.
    #[inline]
    fn remaining_after<'k, 's>(
        branch_match: &ResolvedBlockMatch,
        request_path_keys: &'k [HostLookupKey],
        request_path_segments: &'s [String],
    ) -> (&'k [HostLookupKey], &'s [String]) {
        let consumed_path_segments = Self::consumed_location_segments(&branch_match.matched_keys);
        (
            request_path_keys
                .get(branch_match.consumed_input_len..)
                .unwrap_or_default(),
            request_path_segments
                .get(consumed_path_segments..)
                .unwrap_or_default(),
        )
    }

    #[inline]
    fn matched_location_segments(keys: &[HostLookupKey]) -> Vec<String> {
        keys.iter()
            .filter_map(HostLookupKey::location_segment)
            .map(str::to_string)
            .collect()
    }

    #[inline]
    fn matched_conditionals(keys: &[HostLookupKey]) -> Vec<ServerConfigurationMatcherExpr> {
        keys.iter()
            .filter_map(HostLookupKey::conditional)
            .flat_map(|conditional| conditional.exprs.iter().cloned())
            .collect()
    }

    #[inline]
    fn consumed_location_segments(keys: &[HostLookupKey]) -> usize {
        keys.iter()
            .filter_map(HostLookupKey::location_segment)
            .count()
    }
}

impl Default for ThreeStageResolver {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}
