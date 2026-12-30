//! Configuration parsing for `rewrite` directives.
//!
//! Parses `rewrite <regex> <replacement> { ... }` entries from layered
//! configuration into typed `RewriteRule` structures.

use std::borrow::Cow;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use ferric_core::config::layer::LayeredConfiguration;
use ferric_core::config::{ServerConfigurationBlock, Variables};
use http::uri::PathAndQuery;
use regex::{Regex, RegexBuilder};

use crate::RewriteEngine;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PathKind {
    File,
    Directory,
    /// Something else, such as a socket.
    Other,
}

/// A TTL cache for file/directory metadata lookups.
struct MetadataCache {
    cache: dashmap::DashMap<PathBuf, (PathKind, std::time::Instant)>,
    ttl: Duration,
}

impl MetadataCache {
    fn new(ttl: Duration) -> Self {
        Self {
            cache: dashmap::DashMap::new(),
            ttl,
        }
    }

    fn get(&self, path: &Path) -> Option<PathKind> {
        self.cache.get(path).and_then(|r| {
            let (kind, ts) = r.value();
            if ts.elapsed() < self.ttl {
                Some(*kind)
            } else {
                None
            }
        })
    }

    fn insert(&self, path: PathBuf, kind: PathKind) {
        if self.cache.len() > 10_000 {
            let ttl = self.ttl;
            self.cache.retain(|_, (_, ts)| ts.elapsed() < ttl);
        }
        self.cache.insert(path, (kind, std::time::Instant::now()));
    }
}

/// Global shared metadata cache to avoid repeated filesystem lookups.
fn metadata_cache() -> &'static MetadataCache {
    static CACHE: std::sync::OnceLock<MetadataCache> = std::sync::OnceLock::new();
    CACHE.get_or_init(|| MetadataCache::new(Duration::from_millis(100)))
}

/// A single URL rewrite rule parsed from configuration.
#[derive(Debug, Clone)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct RewriteRule {
    /// Compiled regex for matching the request URL.
    pub regex: Arc<Regex>,
    /// Replacement string for this request (may contain capture group references like `$1`).
    pub replacement: String,
    /// Optional operator-chosen identifier, surfaced in observability output.
    /// Must be a plain (non-interpolated) string so metric labels stay bounded.
    pub name: Option<String>,
    options: RewriteOptions,
}

/// The on/off options of a `rewrite` block.
#[derive(Debug, Clone, Copy)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each bool mirrors one independent on/off option of the `rewrite` block (`directory`, `file`, `last`, `allow_double_slashes`); they are not a hidden state machine"
)]
struct RewriteOptions {
    /// Whether the rule applies when the path corresponds to a directory.
    is_directory: bool,
    /// Whether the rule applies when the path corresponds to a file.
    is_file: bool,
    /// Whether this is the last rule to apply when it matches.
    last: bool,
    /// Whether double slashes are allowed in the rewritten URL.
    allow_double_slashes: bool,
}

impl Default for RewriteOptions {
    fn default() -> Self {
        Self {
            is_directory: true,
            is_file: true,
            last: false,
            allow_double_slashes: false,
        }
    }
}

/// Parse all `rewrite` directives from the layered configuration.
///
/// Each `rewrite <regex> <replacement> { ... }` becomes a `RewriteRule`, with the
/// `variables` in its replacement resolved.
/// If no `rewrite` entries are present, returns an empty vec.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn parse_rewrite_config(
    config: &LayeredConfiguration,
    engine: &RewriteEngine,
    variables: &impl Variables,
) -> Vec<RewriteRule> {
    let mut rules = Vec::new();
    let entries = config.get_entries("rewrite", true);

    for entry in entries {
        if let Some(rule) = parse_rewrite_entry(entry, engine, variables) {
            rules.push(rule);
        }
    }

    rules
}

fn parse_rewrite_entry(
    entry: &ferric_core::config::ServerConfigurationDirectiveEntry,
    engine: &RewriteEngine,
    variables: &impl Variables,
) -> Option<RewriteRule> {
    let [regex_str, replacement] = entry.args.as_slice() else {
        return None;
    };

    let regex_str = regex_str.as_str()?;
    let replacement = replacement.as_regex_replacement(variables)?;

    let regex = if let Some(cached) = engine.compiled_regexes.get(regex_str) {
        cached.clone()
    } else {
        let regex = Arc::new(
            RegexBuilder::new(regex_str)
                .case_insensitive(cfg!(windows))
                .build()
                .ok()?,
        );
        engine
            .compiled_regexes
            .insert(regex_str.to_string(), regex.clone());
        regex
    };

    let options = entry
        .children
        .as_ref()
        .map_or_else(RewriteOptions::default, parse_rewrite_options);

    // `name` must be a plain string (interpolated values are rejected by the
    // validator), so it is safe to reuse as a metric label.
    let name = entry
        .children
        .as_ref()
        .and_then(|children| children.get_value("name"))
        .and_then(|v| v.as_str())
        .map(str::to_string);

    Some(RewriteRule {
        regex,
        replacement,
        name,
        options,
    })
}

fn parse_rewrite_options(block: &ServerConfigurationBlock) -> RewriteOptions {
    let defaults = RewriteOptions::default();
    let flag = |option: &str, default: bool| {
        block.directives.get(option).and_then(|e| e.last()).map_or(
            default,
            ferric_core::config::ServerConfigurationDirectiveEntry::get_flag,
        )
    };
    RewriteOptions {
        is_directory: flag("directory", defaults.is_directory),
        is_file: flag("file", defaults.is_file),
        last: flag("last", defaults.last),
        allow_double_slashes: flag("allow_double_slashes", defaults.allow_double_slashes),
    }
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn is_rewrite_log_enabled(config: &LayeredConfiguration) -> bool {
    config
        .get_entry("rewrite_log", true)
        .is_some_and(ferric_core::config::ServerConfigurationDirectiveEntry::get_flag)
}

#[expect(
    clippy::future_not_send,
    reason = "zincio filesystem calls run on one thread-per-core runtime and never move between threads"
)]
async fn path_kind(target: &str, root: &str) -> Option<PathKind> {
    // The same decoding as for the file that is served, so `%2E%2E` and `%2F` are found below.
    let encoded_path = target.split_once('?').map_or(target, |(path, _)| path);
    let path = urlencoding::decode(encoded_path).ok()?;
    let relative = path.trim_start_matches('/');

    // On Windows, `join` would replace the root with a path such as `C:/Windows`.
    let is_below_root = Path::new(relative).components().all(|part| match part {
        Component::Normal(_) | Component::CurDir => true,
        Component::Prefix(_) | Component::RootDir | Component::ParentDir => false,
    });
    if !is_below_root {
        return None;
    }

    let joined = Path::new(root).join(relative);
    let cache = metadata_cache();
    if let Some(meta) = cache.get(&joined) {
        return Some(meta);
    }

    let metadata = zincio::fs::metadata(&joined).await.ok()?;
    let kind = if metadata.is_file() {
        PathKind::File
    } else if metadata.is_dir() {
        PathKind::Directory
    } else {
        PathKind::Other
    };
    cache.insert(joined, kind);
    Some(kind)
}

/// Replaces repeated slashes in the path by one. The query stays as it is, because it can have
/// a URL in it.
fn collapse_slashes(target: &str) -> Cow<'_, str> {
    let path_end = target.find('?').unwrap_or(target.len());
    let (path, query) = target.split_at(path_end);
    if !path.contains("//") {
        return Cow::Borrowed(target);
    }
    let mut collapsed = String::with_capacity(target.len());
    for character in path.chars() {
        if character != '/' || !collapsed.ends_with('/') {
            collapsed.push(character);
        }
    }
    collapsed.push_str(query);
    Cow::Owned(collapsed)
}

/// One rewrite rule firing within a request: which rule ran and what it did.
#[derive(Debug, PartialEq, Clone)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct RewriteStep {
    /// 0-based position of the rule among the evaluated rules.
    pub rule_index: usize,
    /// URL before this rule ran.
    pub from: String,
    /// URL after this rule ran.
    pub to: String,
}

/// Result of applying rewrite rules.
#[derive(Debug, PartialEq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum RewriteResult {
    /// No rules changed the URL.
    NoMatch,
    /// URL was successfully rewritten, with one step per rule that fired.
    Rewritten {
        target: PathAndQuery,
        steps: Vec<RewriteStep>,
    },
    /// The rule at the 0-based position produced a URL that is not a path with an optional
    /// query.
    InvalidRewrite { rule_index: usize, url: String },
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
#[expect(
    clippy::future_not_send,
    reason = "zincio filesystem calls run on one thread-per-core runtime and never move between threads"
)]
pub(crate) async fn apply_rewrite_rules(
    url: &str,
    rules: &[RewriteRule],
    root: Option<&str>,
) -> RewriteResult {
    // `OPTIONS *` and `CONNECT example.com:443` have no path (RFC 9112 section 3.2).
    if !url.starts_with('/') {
        return RewriteResult::NoMatch;
    }

    let mut rewritten = url.to_string();
    let mut steps: Vec<RewriteStep> = Vec::new();

    for (rule_index, rule) in rules.iter().enumerate() {
        let candidate = if rule.options.allow_double_slashes {
            Cow::Borrowed(rewritten.as_str())
        } else {
            collapse_slashes(&rewritten)
        };

        if (!rule.options.is_file || !rule.options.is_directory)
            && let Some(root) = root
        {
            let is_skipped = match path_kind(&candidate, root).await {
                Some(PathKind::File) => !rule.options.is_file,
                Some(PathKind::Directory) => !rule.options.is_directory,
                Some(PathKind::Other) | None => false,
            };
            if is_skipped {
                continue;
            }
        }

        // The result is borrowed if the rule does not match.
        let Cow::Owned(replaced) = rule.regex.replace(&candidate, &rule.replacement) else {
            continue;
        };
        if !replaced.starts_with('/') {
            return RewriteResult::InvalidRewrite {
                rule_index,
                url: replaced,
            };
        }
        if replaced != *candidate {
            steps.push(RewriteStep {
                rule_index,
                from: candidate.into_owned(),
                to: replaced.clone(),
            });
        }
        rewritten = replaced;

        if rule.options.last {
            break;
        }
    }

    let Some(last_step) = steps.last() else {
        return RewriteResult::NoMatch;
    };
    let rule_index = last_step.rule_index;
    if let Ok(target) = rewritten.parse() {
        return RewriteResult::Rewritten { target, steps };
    }
    RewriteResult::InvalidRewrite {
        rule_index,
        url: rewritten,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Requirement: the `file` and `directory` options look only below the root.
    #[tokio::test]
    async fn only_paths_below_the_root_are_looked_up() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir(&root).unwrap();
        let outside = dir.path().join("outside.txt");
        for file in [&outside, &root.join("page.html")] {
            std::fs::write(file, b"hello").unwrap();
        }
        let root = root.to_str().unwrap();

        for path in [
            "/page.html",
            "//page.html?a=../b",
            "/./page.html",
            "/p%61ge.html",
        ] {
            let kind = path_kind(path, root).await;
            assert_eq!(kind, Some(PathKind::File), "{path}");
        }
        // On Windows, this path has a drive letter.
        let absolute = format!("/{}", outside.display());
        for path in [
            "/../outside.txt",
            "/..",
            "/%2E%2E/outside.txt",
            "/..%2Foutside.txt",
            "/%2F..%2Foutside.txt",
            "/page.html%00",
            "/%FF",
            &absolute,
        ] {
            let kind = path_kind(path, root).await;
            assert!(kind.is_none(), "{path}");
        }
    }

    // Requirement: only the path has its slashes collapsed, as `//` in a query is data.
    #[test]
    fn slashes_in_the_query_stay() {
        for (target, collapsed) in [
            ("/a///b//?u=http://x//y", "/a/b/?u=http://x//y"),
            ("/a?u=http://x", "/a?u=http://x"),
            ("//", "/"),
        ] {
            assert_eq!(collapse_slashes(target), collapsed);
        }
    }
}
