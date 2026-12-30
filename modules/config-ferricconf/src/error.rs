use std::fmt;
use std::io;
use std::path::PathBuf;

use ferric_core::config::ServerConfigurationSpan;
use ferric_core::config::adapter::ConfigurationAdapterError;
use ferricconf::MAX_BLOCK_DEPTH;

/// How many files can include each other in a chain.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) const MAX_INCLUDE_DEPTH: usize = 100;

/// How many statements one `use` can add, with those of the snippets in its snippet. Without
/// a limit, 60 short snippets that each use the next one twice fill the memory.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) const MAX_SNIPPET_STATEMENTS: usize = 100_000;

/// How many times files that are already loaded can be included again, for the same reason.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) const MAX_REPEATED_INCLUDES: usize = 10_000;

#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct SourcePosition {
    pub(crate) file: PathBuf,
    pub(crate) line: usize,
    pub(crate) column: usize,
}

impl fmt::Display for SourcePosition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "file '{}' at line {}, column {}",
            self.file.display(),
            self.line,
            self.column
        )
    }
}

/// Where a value that must be a plain string literal was used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum PlainStringUse {
    TopLevelInclude,
    SnippetReference,
}

impl fmt::Display for PlainStringUse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TopLevelInclude => "Top-level include directives",
            Self::SnippetReference => "Snippet references",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct CrossFileHost {
    /// The host key as written in messages, for example `http example.com:8080`.
    pub(crate) host: String,
    pub(crate) first: SourcePosition,
    pub(crate) again: SourcePosition,
}

#[derive(Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum TranslationError {
    ResolveFile {
        path: PathBuf,
        source: io::Error,
    },
    ReadFile {
        path: PathBuf,
        source: io::Error,
    },
    Parse {
        path: PathBuf,
        source: ferricconf::ParseError,
    },
    /// `chain` starts and ends with the same file.
    IncludeCycle {
        chain: Vec<PathBuf>,
    },
    /// The file at `path` is in more than [`MAX_INCLUDE_DEPTH`] files that include each other.
    IncludeTooDeep {
        path: PathBuf,
    },
    /// The file at `path` is the one after [`MAX_REPEATED_INCLUDES`] repeated ones.
    TooManyRepeatedIncludes {
        path: PathBuf,
    },
    IncludeArgumentCount {
        at: SourcePosition,
    },
    /// A pattern can only be relative to a directory with a UTF-8 name.
    IncludeDirectory {
        directory: PathBuf,
    },
    IncludePattern {
        pattern: String,
        source: glob::PatternError,
    },
    IncludeEntry {
        pattern: String,
        source: glob::GlobError,
    },
    NotPlainString {
        usage: PlainStringUse,
        at: SourcePosition,
    },
    DuplicateMatcher {
        name: String,
        at: SourcePosition,
    },
    DuplicateSnippet {
        name: String,
        at: SourcePosition,
    },
    /// A `use`, or an `include` inside a block, without exactly one name.
    SnippetArgumentCount {
        directive: String,
        at: SourcePosition,
    },
    UnknownSnippet {
        name: String,
        at: SourcePosition,
    },
    NestedHostBlock {
        at: SourcePosition,
    },
    /// The block at `at` is too deep, counting the blocks of the snippets around it.
    BlockTooDeep {
        at: SourcePosition,
    },
    /// `chain` ends with the first snippet name it repeats.
    SnippetCycle {
        chain: Vec<String>,
    },
    /// A `use` of `snippet` adds more than [`MAX_SNIPPET_STATEMENTS`] statements.
    SnippetTooLarge {
        snippet: String,
    },
    /// Raised only when `strict_hosts` is enabled.
    HostsInSeveralFiles {
        duplicates: Vec<CrossFileHost>,
    },
}

impl fmt::Display for TranslationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ResolveFile { path, .. } => write!(
                f,
                "Failed to resolve configuration file '{}'",
                path.display()
            ),
            Self::ReadFile { path, .. } => {
                write!(f, "Failed to read configuration file '{}'", path.display())
            }
            Self::Parse { path, source } => write!(
                f,
                "Failed to parse configuration file '{}': {source}",
                path.display()
            ),
            Self::IncludeCycle { chain } => {
                f.write_str("Include cycle detected: ")?;
                for (index, path) in chain.iter().enumerate() {
                    if index > 0 {
                        f.write_str(" -> ")?;
                    }
                    write!(f, "{}", path.display())?;
                }
                Ok(())
            }
            Self::IncludeTooDeep { path } => write!(
                f,
                "'{}' is included through more than {MAX_INCLUDE_DEPTH} files",
                path.display()
            ),
            Self::TooManyRepeatedIncludes { path } => write!(
                f,
                "'{}' is included again, and files that are already included can be included again at most {MAX_REPEATED_INCLUDES} times in total",
                path.display()
            ),
            Self::IncludeArgumentCount { at } => write!(
                f,
                "Top-level include directives require exactly one string argument ({at})"
            ),
            Self::IncludeDirectory { directory } => write!(
                f,
                "Relative include paths don't work in '{}', because its name is not valid UTF-8",
                directory.display()
            ),
            Self::IncludePattern { pattern, source } => write!(
                f,
                "Failed to expand top-level include path \"{pattern}\": {source}"
            ),
            Self::IncludeEntry { pattern, source } => write!(
                f,
                "Failed to expand top-level include path \"{pattern}\": {source}"
            ),
            Self::NotPlainString { usage, at } => {
                write!(f, "{usage} must use a plain string literal ({at})")
            }
            Self::DuplicateMatcher { name, at } => write!(f, "Duplicate matcher '{name}' ({at})"),
            Self::DuplicateSnippet { name, at } => write!(f, "Duplicate snippet '{name}' ({at})"),
            Self::SnippetArgumentCount { directive, at } => write!(
                f,
                "`{directive}` requires exactly one snippet name and no block ({at})"
            ),
            Self::UnknownSnippet { name, at } => write!(
                f,
                "Unknown snippet '{name}' ({at}). Files can only be included at the top level"
            ),
            Self::NestedHostBlock { at } => {
                write!(f, "Host blocks are only supported at the top level ({at})")
            }
            Self::BlockTooDeep { at } => write!(
                f,
                "Blocks and the snippets used in them are nested deeper than {MAX_BLOCK_DEPTH} levels ({at})"
            ),
            Self::SnippetCycle { chain } => {
                write!(f, "Snippet cycle detected: {}", chain.join(" -> "))
            }
            Self::SnippetTooLarge { snippet } => write!(
                f,
                "A `use` of the snippet '{snippet}' adds more than {MAX_SNIPPET_STATEMENTS} statements, counting those of the snippets used in it"
            ),
            Self::HostsInSeveralFiles { duplicates } => {
                for (index, duplicate) in duplicates.iter().enumerate() {
                    if index > 0 {
                        f.write_str("; ")?;
                    }
                    write!(
                        f,
                        "Host '{}' is defined in more than one file: first in {}, again in {}",
                        duplicate.host, duplicate.first, duplicate.again
                    )?;
                }
                f.write_str(" (`strict_hosts` is enabled)")
            }
        }
    }
}

impl std::error::Error for TranslationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::ResolveFile { source, .. } | Self::ReadFile { source, .. } => Some(source),
            // These messages already print the wrapped error.
            Self::Parse { source, .. } => source.source(),
            Self::IncludePattern { source, .. } => source.source(),
            Self::IncludeEntry { source, .. } => source.source(),
            Self::IncludeCycle { .. }
            | Self::IncludeTooDeep { .. }
            | Self::TooManyRepeatedIncludes { .. }
            | Self::SnippetTooLarge { .. }
            | Self::BlockTooDeep { .. }
            | Self::IncludeArgumentCount { .. }
            | Self::IncludeDirectory { .. }
            | Self::NotPlainString { .. }
            | Self::DuplicateMatcher { .. }
            | Self::DuplicateSnippet { .. }
            | Self::SnippetArgumentCount { .. }
            | Self::UnknownSnippet { .. }
            | Self::NestedHostBlock { .. }
            | Self::SnippetCycle { .. }
            | Self::HostsInSeveralFiles { .. } => None,
        }
    }
}

impl From<TranslationError> for ConfigurationAdapterError {
    fn from(error: TranslationError) -> Self {
        let span = match &error {
            TranslationError::Parse { path, source } => Some(ServerConfigurationSpan {
                line: source.span.line,
                column: source.span.column,
                file: Some(path.display().to_string()),
            }),
            TranslationError::ResolveFile { .. }
            | TranslationError::ReadFile { .. }
            | TranslationError::IncludeCycle { .. }
            | TranslationError::IncludeTooDeep { .. }
            | TranslationError::TooManyRepeatedIncludes { .. }
            | TranslationError::SnippetTooLarge { .. }
            | TranslationError::BlockTooDeep { .. }
            | TranslationError::IncludeArgumentCount { .. }
            | TranslationError::IncludeDirectory { .. }
            | TranslationError::IncludePattern { .. }
            | TranslationError::IncludeEntry { .. }
            | TranslationError::NotPlainString { .. }
            | TranslationError::DuplicateMatcher { .. }
            | TranslationError::DuplicateSnippet { .. }
            | TranslationError::SnippetArgumentCount { .. }
            | TranslationError::UnknownSnippet { .. }
            | TranslationError::NestedHostBlock { .. }
            | TranslationError::SnippetCycle { .. }
            | TranslationError::HostsInSeveralFiles { .. } => None,
        };
        Self {
            inner: Box::new(error),
            span,
        }
    }
}
