use rustc_hash::FxHashMap;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::IpAddr;
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;

use crate::error::{
    CrossFileHost, MAX_INCLUDE_DEPTH, MAX_REPEATED_INCLUDES, MAX_SNIPPET_STATEMENTS,
    PlainStringUse, SourcePosition, TranslationError,
};
use ferric_core::config::file_source::{ConfigurationFile, IncludedPaths};
use ferric_core::config::{
    ServerConfiguration, ServerConfigurationBlock, ServerConfigurationDirectiveEntry,
    ServerConfigurationHostFilters, ServerConfigurationInterpolatedStringPart,
    ServerConfigurationMatcher, ServerConfigurationMatcherExpr, ServerConfigurationMatcherOperand,
    ServerConfigurationMatcherOperator, ServerConfigurationPort, ServerConfigurationSpan,
    ServerConfigurationValue,
};
use ferricconf::{
    Block, Config, Directive, HostLabels, ListedStatement, MAX_BLOCK_DEPTH, MatchBlock, Operand,
    Operator, SnippetBlock, Statement, StringPart, Value,
};

type GroupedPorts = BTreeMap<
    String,
    BTreeMap<Option<u16>, Vec<(ServerConfigurationHostFilters, ServerConfigurationBlock)>>,
>;

#[derive(Debug, Clone)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct SourceStatement {
    statement: Statement,
    file: PathBuf,
}

#[derive(Clone, Copy)]
struct SnippetDefinition<'a> {
    name: &'a str,
    block: &'a Block,
    file: &'a Path,
}

#[derive(Default)]
struct ScopeDefinitions<'a> {
    matchers: FxHashMap<String, ServerConfigurationMatcher>,
    snippets: FxHashMap<&'a str, SnippetDefinition<'a>>,
}

struct TranslationScope<'p, 'a> {
    /// How many blocks this one is in.
    depth: usize,
    definitions: ScopeDefinitions<'a>,
    parent: Option<&'p Self>,
}

/// The snippets around the block that is translated.
#[derive(Default)]
struct SnippetExpansion<'a> {
    /// The outermost one first.
    names: Vec<&'a str>,
    /// How many statements the `use` of the outermost one has added.
    statements: usize,
}

impl<'a> SnippetExpansion<'a> {
    fn enter(&mut self, name: &'a str) -> Result<(), TranslationError> {
        if self.names.contains(&name) {
            let chain = self.names.iter().copied().chain([name]);
            return Err(TranslationError::SnippetCycle {
                chain: chain.map(ToString::to_string).collect(),
            });
        }
        if self.names.is_empty() {
            self.statements = 0;
        }
        self.names.push(name);
        Ok(())
    }

    fn leave(&mut self) {
        self.names.pop();
    }

    /// Adds the statements of a block, which can be one outside of all snippets.
    fn count(&mut self, statements: usize) -> Result<(), TranslationError> {
        let Some(snippet) = self.names.first() else {
            return Ok(());
        };
        self.statements = self.statements.saturating_add(statements);
        if self.statements > MAX_SNIPPET_STATEMENTS {
            return Err(TranslationError::SnippetTooLarge {
                snippet: (*snippet).to_string(),
            });
        }
        Ok(())
    }
}

impl<'a> TranslationScope<'_, 'a> {
    fn snippet(&self, name: &str) -> Option<SnippetDefinition<'a>> {
        self.definitions
            .snippets
            .get(name)
            .copied()
            .or_else(|| self.parent.and_then(|parent| parent.snippet(name)))
    }

    fn visible_matchers(&self) -> FxHashMap<String, ServerConfigurationMatcher> {
        let mut matchers = self
            .parent
            .map_or_else(FxHashMap::default, Self::visible_matchers);
        matchers.extend(
            self.definitions
                .matchers
                .iter()
                .map(|(name, matcher)| (name.clone(), matcher.clone())),
        );
        matchers
    }
}

#[derive(Debug, Clone, Default)]
struct MergedBlock {
    directives: FxHashMap<String, Vec<ServerConfigurationDirectiveEntry>>,
    matchers: FxHashMap<String, ServerConfigurationMatcher>,
    span: Option<ServerConfigurationSpan>,
}

impl MergedBlock {
    #[inline]
    fn new(span: Option<ServerConfigurationSpan>) -> Self {
        Self {
            directives: FxHashMap::default(),
            matchers: FxHashMap::default(),
            span,
        }
    }

    #[inline]
    fn push_directive(
        &mut self,
        name: impl Into<String>,
        entry: ServerConfigurationDirectiveEntry,
    ) {
        self.directives.entry(name.into()).or_default().push(entry);
    }

    fn merge(&mut self, other: Self) {
        for (name, mut entries) in other.directives {
            self.directives
                .entry(name)
                .or_default()
                .append(&mut entries);
        }

        self.matchers.extend(other.matchers);

        if self.span.is_none() {
            self.span = other.span;
        }
    }

    #[inline]
    fn into_block(self) -> ServerConfigurationBlock {
        ServerConfigurationBlock {
            directives: Arc::new(self.directives),
            matchers: self.matchers,
            span: self.span,
        }
    }
}

impl From<ServerConfigurationBlock> for MergedBlock {
    #[inline]
    fn from(block: ServerConfigurationBlock) -> Self {
        Self {
            directives: Arc::try_unwrap(block.directives).unwrap_or_else(|arc| (*arc).clone()),
            matchers: block.matchers,
            span: block.span,
        }
    }
}

#[derive(Debug, Clone, Eq, PartialEq, Ord, PartialOrd)]
struct HostMergeKey {
    protocol: String,
    port: Option<u16>,
    label: HostLabel,
}

/// Variant order is the merged hosts' output order within a port.
#[derive(Debug, Clone, Eq, PartialEq, Ord, PartialOrd)]
enum HostLabel {
    Wildcard,
    Name(String),
    Ip(IpAddr),
}

impl From<HostLabel> for ServerConfigurationHostFilters {
    fn from(label: HostLabel) -> Self {
        match label {
            HostLabel::Wildcard => Self {
                ip: None,
                host: None,
            },
            HostLabel::Name(host) => Self {
                ip: None,
                host: Some(host),
            },
            HostLabel::Ip(ip) => Self {
                ip: Some(ip),
                host: None,
            },
        }
    }
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn load_configuration(path: &Path) -> Result<LoadedSource, TranslationError> {
    let mut loader = SourceLoader::default();
    let statements = loader.load(path)?;
    Ok(LoadedSource {
        statements,
        files: loader.loaded_files,
        hash: loader.hasher.digest(),
        included: loader.included,
        include_patterns: loader.include_patterns,
    })
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct LoadedSource {
    pub(crate) statements: Vec<SourceStatement>,
    /// Every file read, main file first, each listed once.
    pub(crate) files: Vec<ConfigurationFile>,
    /// Of the texts of the files, in their order.
    pub(crate) hash: u64,
    /// What the patterns matched.
    pub(crate) included: IncludedPaths,
    pub(crate) include_patterns: IncludePatterns,
}

/// The absolute glob patterns of the `include` directives.
#[derive(Default)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct IncludePatterns(Vec<String>);

impl IncludePatterns {
    /// What the patterns match now.
    pub(crate) fn find(&self) -> Result<IncludedPaths, TranslationError> {
        let mut included = IncludedPaths::default();
        for pattern in &self.0 {
            included.files.extend(matching_paths(pattern)?);
            included.directories.extend(pattern_directories(pattern)?);
        }
        Ok(included)
    }
}

/// The directories in which a new entry can lead to a match of `pattern`: those that match
/// its parents, up to the first parent without a wildcard that exists.
fn pattern_directories(pattern: &str) -> Result<BTreeSet<PathBuf>, TranslationError> {
    let mut directories = BTreeSet::new();
    for parent in Path::new(pattern).ancestors().skip(1) {
        let Some(parent) = parent.to_str().filter(|parent| !parent.is_empty()) else {
            break;
        };
        let mut matches = matching_paths(parent)?;
        matches.retain(|path| path.is_dir());
        let is_end = !matches.is_empty() && !has_wildcard(parent);
        directories.extend(matches);
        if is_end {
            break;
        }
    }
    Ok(directories)
}

/// Whether a glob pattern has more than characters that [`glob::Pattern::escape`] has escaped.
fn has_wildcard(pattern: &str) -> bool {
    ["[[]", "[]]", "[?]", "[*]"]
        .into_iter()
        .fold(pattern.to_owned(), |rest, escaped| {
            rest.replace(escaped, "")
        })
        .contains(['*', '?', '['])
}

#[derive(Default)]
struct SourceLoader {
    include_stack: Vec<PathBuf>,
    loaded_files: Vec<ConfigurationFile>,
    repeated_includes: usize,
    hasher: xxhash_rust::xxh3::Xxh3Default,
    include_patterns: IncludePatterns,
    included: IncludedPaths,
}

impl SourceLoader {
    fn load(&mut self, path: &Path) -> Result<Vec<SourceStatement>, TranslationError> {
        let path = fs::canonicalize(path).map_err(|source| TranslationError::ResolveFile {
            path: path.to_path_buf(),
            source,
        })?;

        if let Some(existing) = self
            .include_stack
            .iter()
            .position(|included| included == &path)
        {
            let mut chain = self.include_stack.split_off(existing);
            chain.push(path);
            return Err(TranslationError::IncludeCycle { chain });
        }

        if self.include_stack.len() == MAX_INCLUDE_DEPTH {
            return Err(TranslationError::IncludeTooDeep { path });
        }

        let (file, text) = match ConfigurationFile::read(path.clone()) {
            Ok(read) => read,
            Err(source) => return Err(TranslationError::ReadFile { path, source }),
        };
        if self.loaded_files.iter().any(|loaded| loaded.path() == path) {
            self.repeated_includes += 1;
            if self.repeated_includes > MAX_REPEATED_INCLUDES {
                return Err(TranslationError::TooManyRepeatedIncludes { path });
            }
        } else {
            self.loaded_files.push(file);
            self.hasher.update(text.as_bytes());
        }
        let config = match Config::from_str(&text) {
            Ok(config) => config,
            Err(source) => return Err(TranslationError::Parse { path, source }),
        };

        self.include_stack.push(path.clone());

        let mut statements = Vec::new();
        for listed in config.statements {
            match listed.statement {
                Statement::Directive(directive) if directive.name == "include" => {
                    let include_path = extract_top_level_include_path(&directive, &path)?;
                    let directory = path.parent().unwrap_or_else(|| Path::new("."));
                    let is_pattern = include_path.contains(['*', '?', '['])
                        && !directory.join(&include_path).is_file();
                    let include_paths = if is_pattern {
                        let pattern = absolute_pattern(directory, include_path)?;
                        let paths = matching_paths(&pattern)?;
                        self.included.files.extend(paths.iter().cloned());
                        self.included
                            .directories
                            .extend(pattern_directories(&pattern)?);
                        self.include_patterns.0.push(pattern);
                        paths
                    } else {
                        // `load` reports a file that does not exist.
                        vec![directory.join(include_path)]
                    };
                    for include_pathbuf in include_paths {
                        statements.extend(self.load(include_pathbuf.as_path())?);
                    }
                }
                statement @ (Statement::Directive(_)
                | Statement::HostBlock(_)
                | Statement::MatchBlock(_)
                | Statement::GlobalBlock(_)
                | Statement::SnippetBlock(_)
                | Statement::Comment(..)) => statements.push(SourceStatement {
                    statement,
                    file: path.clone(),
                }),
            }
        }

        self.include_stack.pop();
        Ok(statements)
    }
}

/// Makes the glob pattern of an `include` absolute. The names in `directory`
/// stand for themselves, also with characters such as `[`.
fn absolute_pattern(directory: &Path, pattern: String) -> Result<String, TranslationError> {
    if Path::new(&pattern).has_root() {
        return Ok(pattern);
    }
    let mut absolute = PathBuf::new();
    for component in directory.components() {
        let name =
            component
                .as_os_str()
                .to_str()
                .ok_or_else(|| TranslationError::IncludeDirectory {
                    directory: directory.to_path_buf(),
                })?;
        match component {
            Component::Normal(_) => absolute.push(glob::Pattern::escape(name)),
            // On Windows, a prefix has a `?` that `glob` knows.
            Component::Prefix(_)
            | Component::RootDir
            | Component::CurDir
            | Component::ParentDir => absolute.push(name),
        }
    }
    absolute.push(pattern);
    Ok(absolute.to_string_lossy().into_owned())
}

/// The files that `pattern` matches, by name. There can be none, for example in an
/// empty `conf.d` directory.
fn matching_paths(pattern: &str) -> Result<Vec<PathBuf>, TranslationError> {
    let mut paths = glob::glob(pattern)
        .map_err(|source| TranslationError::IncludePattern {
            pattern: pattern.to_owned(),
            source,
        })?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|source| TranslationError::IncludeEntry {
            pattern: pattern.to_owned(),
            source,
        })?;
    paths.sort_unstable();
    Ok(paths)
}

fn extract_top_level_include_path(
    directive: &Directive,
    file: &Path,
) -> Result<String, TranslationError> {
    let ([include_path], None) = (directive.args.as_slice(), &directive.block) else {
        return Err(TranslationError::IncludeArgumentCount {
            at: position(file, directive.span.line, directive.span.column),
        });
    };

    value_to_plain_string(include_path, file, PlainStringUse::TopLevelInclude)
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn translate_configuration(
    statements: &[SourceStatement],
) -> Result<ServerConfiguration, TranslationError> {
    let top_scope = TranslationScope {
        depth: 0,
        definitions: collect_top_level_scope(statements)?,
        parent: None,
    };
    let mut global = MergedBlock {
        matchers: top_scope.visible_matchers(),
        ..Default::default()
    };

    let mut hosts = HostCollector::default();

    for statement in statements {
        match &statement.statement {
            Statement::Directive(directive) => {
                merge_directive_into_block(
                    directive,
                    &statement.file,
                    &top_scope,
                    &mut global,
                    &mut SnippetExpansion::default(),
                )?;
            }
            Statement::GlobalBlock(block) => {
                global.merge(MergedBlock::from(translate_block(
                    block,
                    &statement.file,
                    &top_scope,
                    &mut SnippetExpansion::default(),
                )?));
            }
            Statement::HostBlock(host_block) => {
                let host_config = MergedBlock::from(translate_block(
                    &host_block.block,
                    &statement.file,
                    &top_scope,
                    &mut SnippetExpansion::default(),
                )?);
                hosts.add_host_block(host_block, &statement.file, host_config);
            }
            Statement::MatchBlock(_) | Statement::SnippetBlock(_) | Statement::Comment(..) => {}
        }
    }

    let global = global.into_block();
    if global.get_flag("strict_hosts") && !hosts.cross_file_duplicates.is_empty() {
        return Err(TranslationError::HostsInSeveralFiles {
            duplicates: hosts.cross_file_duplicates,
        });
    }

    Ok(ServerConfiguration {
        global_config: Arc::new(global),
        ports: group_hosts_by_port(hosts.hosts),
    })
}

/// Host blocks merged by host key, plus what is needed to report a host that is
/// defined in more than one file.
#[derive(Default)]
struct HostCollector<'a> {
    hosts: BTreeMap<HostMergeKey, HostEntry<'a>>,
    cross_file_duplicates: Vec<CrossFileHost>,
}

struct HostEntry<'a> {
    /// Where the first host block for this host starts.
    origin: SourceLocation<'a>,
    block: MergedBlock,
}

#[derive(Clone, Copy)]
struct SourceLocation<'a> {
    file: &'a Path,
    line: usize,
    column: usize,
}

impl SourceLocation<'_> {
    fn to_position(self) -> SourcePosition {
        position(self.file, self.line, self.column)
    }
}

impl<'a> HostCollector<'a> {
    fn add_host_block(
        &mut self,
        host_block: &ferricconf::HostBlock,
        file: &'a Path,
        host_config: MergedBlock,
    ) {
        let origin = SourceLocation {
            file,
            line: host_block.span.line,
            column: host_block.span.column,
        };

        let keys = host_block
            .hosts
            .iter()
            .map(translate_host_pattern)
            .collect::<Vec<_>>();
        let mut seen_keys = BTreeSet::new();
        let first_occurrences = keys
            .iter()
            .map(|key| seen_keys.insert(key))
            .collect::<Vec<_>>();
        let mut unique_keys = keys
            .into_iter()
            .zip(first_occurrences)
            .filter_map(|(key, first)| first.then_some(key))
            .collect::<Vec<_>>();

        let Some(last_key) = unique_keys.pop() else {
            return;
        };
        for key in unique_keys {
            self.add_host(key, origin, host_config.clone());
        }
        self.add_host(last_key, origin, host_config);
    }

    fn add_host(&mut self, key: HostMergeKey, origin: SourceLocation<'a>, block: MergedBlock) {
        match self.hosts.entry(key) {
            std::collections::btree_map::Entry::Occupied(mut entry) => {
                let first = entry.get().origin;
                if first.file != origin.file {
                    self.cross_file_duplicates.push(CrossFileHost {
                        host: describe_host_key(entry.key()),
                        first: first.to_position(),
                        again: origin.to_position(),
                    });
                }
                entry.get_mut().block.merge(block);
            }
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(HostEntry { origin, block });
            }
        }
    }
}

fn group_hosts_by_port(
    hosts: BTreeMap<HostMergeKey, HostEntry<'_>>,
) -> BTreeMap<String, Vec<ServerConfigurationPort>> {
    let mut grouped_ports: GroupedPorts = BTreeMap::new();

    for (key, HostEntry { block, .. }) in hosts {
        grouped_ports
            .entry(key.protocol)
            .or_default()
            .entry(key.port)
            .or_default()
            .push((key.label.into(), block.into_block()));
    }

    grouped_ports
        .into_iter()
        .map(|(protocol, port_groups)| {
            let ports = port_groups
                .into_iter()
                .map(|(port, hosts)| ServerConfigurationPort { port, hosts })
                .collect::<Vec<_>>();
            (protocol, ports)
        })
        .collect::<BTreeMap<_, _>>()
}

fn collect_top_level_scope(
    statements: &[SourceStatement],
) -> Result<ScopeDefinitions<'_>, TranslationError> {
    let mut scope = ScopeDefinitions::default();

    for statement in statements {
        collect_global_scope_from_statement(&statement.statement, &statement.file, &mut scope)?;
    }

    Ok(scope)
}

fn collect_global_scope_from_statement<'a>(
    statement: &'a Statement,
    file: &'a Path,
    scope: &mut ScopeDefinitions<'a>,
) -> Result<(), TranslationError> {
    match statement {
        Statement::MatchBlock(match_block) => register_matcher(scope, match_block, file)?,
        Statement::SnippetBlock(snippet_block) => register_snippet(scope, snippet_block, file)?,
        Statement::GlobalBlock(block) => {
            for nested in &block.statements {
                collect_global_scope_from_statement(&nested.statement, file, scope)?;
            }
        }
        Statement::Directive(_) | Statement::HostBlock(_) | Statement::Comment(..) => {}
    }

    Ok(())
}

fn collect_block_scope<'a>(
    statements: &'a [ListedStatement],
    file: &'a Path,
) -> Result<ScopeDefinitions<'a>, TranslationError> {
    let mut scope = ScopeDefinitions::default();

    for listed in statements {
        match &listed.statement {
            Statement::MatchBlock(match_block) => register_matcher(&mut scope, match_block, file)?,
            Statement::SnippetBlock(snippet_block) => {
                register_snippet(&mut scope, snippet_block, file)?;
            }
            Statement::Directive(_)
            | Statement::HostBlock(_)
            | Statement::GlobalBlock(_)
            | Statement::Comment(..) => {}
        }
    }

    Ok(scope)
}

fn register_matcher(
    scope: &mut ScopeDefinitions<'_>,
    match_block: &MatchBlock,
    file: &Path,
) -> Result<(), TranslationError> {
    let matcher = translate_match_block(match_block, file);
    if scope
        .matchers
        .insert(match_block.matcher.clone(), matcher)
        .is_some()
    {
        return Err(TranslationError::DuplicateMatcher {
            name: match_block.matcher.clone(),
            at: position(file, match_block.span.line, match_block.span.column),
        });
    }

    Ok(())
}

fn register_snippet<'a>(
    scope: &mut ScopeDefinitions<'a>,
    snippet_block: &'a SnippetBlock,
    file: &'a Path,
) -> Result<(), TranslationError> {
    let snippet = SnippetDefinition {
        name: &snippet_block.name,
        block: &snippet_block.block,
        file,
    };

    if scope
        .snippets
        .insert(&snippet_block.name, snippet)
        .is_some()
    {
        return Err(TranslationError::DuplicateSnippet {
            name: snippet_block.name.clone(),
            at: position(file, snippet_block.span.line, snippet_block.span.column),
        });
    }

    Ok(())
}

fn translate_block<'a>(
    block: &'a Block,
    file: &'a Path,
    inherited_scope: &TranslationScope<'_, 'a>,
    expansion: &mut SnippetExpansion<'a>,
) -> Result<ServerConfigurationBlock, TranslationError> {
    let depth = inherited_scope.depth + 1;
    if depth > MAX_BLOCK_DEPTH {
        return Err(TranslationError::BlockTooDeep {
            at: position(file, block.span.line, block.span.column),
        });
    }
    let scope = TranslationScope {
        depth,
        definitions: collect_block_scope(&block.statements, file)?,
        parent: Some(inherited_scope),
    };
    let mut translated =
        MergedBlock::new(Some(span_from(file, block.span.line, block.span.column)));
    translated.matchers = scope.visible_matchers();

    expansion.count(block.statements.len())?;
    for listed in &block.statements {
        match &listed.statement {
            Statement::Directive(directive) => {
                merge_directive_into_block(directive, file, &scope, &mut translated, expansion)?;
            }
            Statement::GlobalBlock(nested) => {
                translated.merge(MergedBlock::from(translate_block(
                    nested, file, &scope, expansion,
                )?));
            }
            Statement::HostBlock(host_block) => {
                return Err(TranslationError::NestedHostBlock {
                    at: position(file, host_block.span.line, host_block.span.column),
                });
            }
            Statement::MatchBlock(_) | Statement::SnippetBlock(_) | Statement::Comment(..) => {}
        }
    }

    Ok(translated.into_block())
}

fn merge_directive_into_block<'a>(
    directive: &'a Directive,
    file: &'a Path,
    scope: &TranslationScope<'_, 'a>,
    block: &mut MergedBlock,
    expansion: &mut SnippetExpansion<'a>,
) -> Result<(), TranslationError> {
    if let Some(snippet) = resolve_snippet_directive(directive, scope, file)? {
        expansion.enter(snippet.name)?;
        block.merge(MergedBlock::from(translate_block(
            snippet.block,
            snippet.file,
            scope,
            expansion,
        )?));
        expansion.leave();
        return Ok(());
    }

    let children = directive
        .block
        .as_ref()
        .map(|child| translate_block(child, file, scope, expansion))
        .transpose()?;

    let entry = ServerConfigurationDirectiveEntry {
        args: directive
            .args
            .iter()
            .map(|value| translate_value(value, file))
            .collect(),
        children,
        span: Some(span_from(file, directive.span.line, directive.span.column)),
    };

    block.push_directive(directive.name.clone(), entry);

    Ok(())
}

fn resolve_snippet_directive<'a>(
    directive: &Directive,
    scope: &TranslationScope<'_, 'a>,
    file: &Path,
) -> Result<Option<SnippetDefinition<'a>>, TranslationError> {
    if directive.name != "include" && directive.name != "use" {
        return Ok(None);
    }

    let at = || position(file, directive.span.line, directive.span.column);
    let ([snippet_arg], None) = (directive.args.as_slice(), &directive.block) else {
        return Err(TranslationError::SnippetArgumentCount {
            directive: directive.name.clone(),
            at: at(),
        });
    };

    let snippet_name = value_to_plain_string(snippet_arg, file, PlainStringUse::SnippetReference)?;

    scope.snippet(&snippet_name).map_or_else(
        || {
            Err(TranslationError::UnknownSnippet {
                name: snippet_name.clone(),
                at: at(),
            })
        },
        |snippet| Ok(Some(snippet)),
    )
}

fn translate_host_pattern(host_pattern: &ferricconf::HostPattern) -> HostMergeKey {
    let protocol = host_pattern
        .protocol
        .clone()
        .unwrap_or_else(|| "http".to_string());

    let label = match &host_pattern.labels {
        HostLabels::IpAddr(ip) => HostLabel::Ip(*ip),
        HostLabels::Hostname(labels) => HostLabel::Name(labels.join(".")),
        HostLabels::Wildcard => HostLabel::Wildcard,
    };

    HostMergeKey {
        protocol,
        port: host_pattern.port,
        label,
    }
}

/// Human-readable form of a host key, e.g. `http example.com:8080`.
fn describe_host_key(key: &HostMergeKey) -> String {
    let host = match &key.label {
        HostLabel::Name(host) => host.clone(),
        HostLabel::Ip(IpAddr::V6(ip)) => format!("[{ip}]"),
        HostLabel::Ip(IpAddr::V4(ip)) => ip.to_string(),
        HostLabel::Wildcard => "*".to_string(),
    };
    key.port.map_or_else(
        || format!("{} {host}", key.protocol),
        |port| format!("{} {host}:{port}", key.protocol),
    )
}

fn translate_match_block(match_block: &MatchBlock, file: &Path) -> ServerConfigurationMatcher {
    ServerConfigurationMatcher {
        exprs: match_block
            .expr
            .iter()
            .map(translate_match_expression)
            .collect(),
        span: Some(span_from(
            file,
            match_block.span.line,
            match_block.span.column,
        )),
    }
}

fn translate_match_expression(
    expression: &ferricconf::MatcherExpression,
) -> ServerConfigurationMatcherExpr {
    ServerConfigurationMatcherExpr {
        left: translate_operand(&expression.left),
        right: translate_operand(&expression.right),
        op: match expression.op {
            Operator::Eq => ServerConfigurationMatcherOperator::Eq,
            Operator::NotEq => ServerConfigurationMatcherOperator::NotEq,
            Operator::Regex => ServerConfigurationMatcherOperator::Regex,
            Operator::NotRegex => ServerConfigurationMatcherOperator::NotRegex,
            Operator::In => ServerConfigurationMatcherOperator::In,
        },
    }
}

fn translate_operand(operand: &Operand) -> ServerConfigurationMatcherOperand {
    match operand {
        Operand::Identifier(parts, _) | Operand::Placeholder(parts, _) => {
            ServerConfigurationMatcherOperand::Identifier(parts.join("."))
        }
        Operand::String(value, _) => ServerConfigurationMatcherOperand::String(value.clone()),
        Operand::Integer(value, _) => ServerConfigurationMatcherOperand::Integer(*value),
        Operand::Float(value, _) => ServerConfigurationMatcherOperand::Float(value.get()),
    }
}

fn translate_value(value: &Value, file: &Path) -> ServerConfigurationValue {
    match value {
        Value::String(value, span) => ServerConfigurationValue::String(
            value.clone(),
            Some(span_from(file, span.line, span.column)),
        ),
        Value::Integer(value, span) => {
            ServerConfigurationValue::Number(*value, Some(span_from(file, span.line, span.column)))
        }
        Value::Float(value, span) => ServerConfigurationValue::Float(
            value.get(),
            Some(span_from(file, span.line, span.column)),
        ),
        Value::Boolean(value, span) => {
            ServerConfigurationValue::Boolean(*value, Some(span_from(file, span.line, span.column)))
        }
        Value::InterpolatedString(parts, span) => ServerConfigurationValue::InterpolatedString(
            parts.iter().map(translate_string_part).collect(),
            Some(span_from(file, span.line, span.column)),
        ),
    }
}

fn translate_string_part(part: &StringPart) -> ServerConfigurationInterpolatedStringPart {
    match part {
        StringPart::Literal(value) => {
            ServerConfigurationInterpolatedStringPart::String(value.clone())
        }
        StringPart::Expression(path) => {
            ServerConfigurationInterpolatedStringPart::Variable(path.join("."))
        }
    }
}

fn value_to_plain_string(
    value: &Value,
    file: &Path,
    usage: PlainStringUse,
) -> Result<String, TranslationError> {
    let plain = match value {
        Value::String(value, _) => Some(value.clone()),
        // An interpolated string is plain only when every part is a literal.
        Value::InterpolatedString(parts, _span) => parts
            .iter()
            .map(|part| match part {
                StringPart::Literal(literal) => Some(literal.as_str()),
                StringPart::Expression(_) => None,
            })
            .collect::<Option<String>>(),
        Value::Integer(..) | Value::Float(..) | Value::Boolean(..) => None,
    };
    plain.ok_or_else(|| TranslationError::NotPlainString {
        usage,
        at: position(file, value.span().line, value.span().column),
    })
}

#[inline]
fn span_from(file: &Path, line: usize, column: usize) -> ServerConfigurationSpan {
    ServerConfigurationSpan {
        line,
        column,
        file: Some(file.display().to_string()),
    }
}

#[inline]
fn position(file: &Path, line: usize, column: usize) -> SourcePosition {
    SourcePosition {
        file: file.to_path_buf(),
        line,
        column,
    }
}
