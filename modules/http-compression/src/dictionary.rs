//! Dictionaries for dynamic compression (RFC 9842), configured with
//! `compression_dictionary <file> <match>`.
//!
//! Ferric reads and hashes every configured file when the configuration
//! loads, serves each one at a URL derived from its pattern and hash, and
//! compresses matching responses against it for clients that hold it.

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::sync::{Arc, Weak};

use arc_swap::ArcSwap;
use bytes::Bytes;
use ferric_compression_dictionary::{DictionaryHash, MatchPattern, PatternError};
use ferric_core::config::layer::LayeredConfiguration;
use ferric_core::config::{
    ServerConfiguration, ServerConfigurationBlock, ServerConfigurationDirectiveEntry,
    ServerConfigurationValue,
};
use http::HeaderValue;

pub(crate) const DIRECTIVE: &str = "compression_dictionary";

/// The longest dictionary Ferric loads: the largest Brotli window (2^24
/// bytes) minus the 16 bytes the Brotli encoder keeps free. A longer
/// dictionary would be cut short for `dcb`.
pub(crate) const MAX_DICTIONARY_LEN: u64 = (1 << 24) - 16;

/// Dictionary content and its hash, shared by every response that uses it.
#[derive(Debug)]
pub(crate) struct LoadedDictionary {
    content: Bytes,
    hash: DictionaryHash,
}

impl LoadedDictionary {
    pub(crate) fn new(content: Bytes) -> Self {
        let hash = DictionaryHash::of_content(&content);
        Self { content, hash }
    }

    #[must_use]
    pub(crate) const fn content(&self) -> &Bytes {
        &self.content
    }

    #[must_use]
    pub(crate) fn content_len(&self) -> u64 {
        byte_len(&self.content)
    }

    #[must_use]
    pub(crate) const fn hash(&self) -> &DictionaryHash {
        &self.hash
    }
}

/// One `compression_dictionary` entry, ready for requests.
#[derive(Debug)]
pub(crate) struct ConfiguredDictionary {
    dictionary: Arc<LoadedDictionary>,
    pattern: MatchPattern,
    /// The path Ferric serves the dictionary at.
    url: String,
    /// `Link` for responses the pattern matches.
    link: HeaderValue,
}

impl ConfiguredDictionary {
    /// Configures `dictionary` for `pattern`: its URL, its
    /// `Use-As-Dictionary` value and the `Link` value for matching
    /// responses, all derived from the two.
    ///
    /// # Errors
    ///
    /// [`LoadError::Header`] when a derived header value is invalid.
    pub(crate) fn new(
        dictionary: Arc<LoadedDictionary>,
        pattern: MatchPattern,
    ) -> Result<Self, LoadError> {
        let url = dictionary_url(&pattern, dictionary.hash());
        let header = |value: String| {
            HeaderValue::try_from(value).map_err(|_invalid| LoadError::Header {
                pattern: pattern.as_str().to_owned(),
            })
        };
        let link = header(format!("<{url}>; rel=\"compression-dictionary\""))?;
        Ok(Self {
            dictionary,
            pattern,
            url,
            link,
        })
    }

    #[must_use]
    pub(crate) const fn dictionary(&self) -> &Arc<LoadedDictionary> {
        &self.dictionary
    }

    #[must_use]
    pub(crate) const fn pattern(&self) -> &MatchPattern {
        &self.pattern
    }

    #[must_use]
    pub(crate) fn url(&self) -> &str {
        &self.url
    }

    #[must_use]
    pub(crate) const fn use_as_dictionary(&self) -> &HeaderValue {
        self.pattern.use_as_dictionary_value()
    }

    #[must_use]
    pub(crate) const fn link(&self) -> &HeaderValue {
        &self.link
    }
}

/// The two arguments of a `compression_dictionary` entry, as written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DictionarySource<'config> {
    pub(crate) file: &'config str,
    pub(crate) pattern: &'config str,
}

impl<'config> DictionarySource<'config> {
    /// The entry's arguments when it has exactly two plain strings.
    pub(crate) fn of_entry(entry: &'config ServerConfigurationDirectiveEntry) -> Option<Self> {
        match entry.args.as_slice() {
            [
                ServerConfigurationValue::String(file, _),
                ServerConfigurationValue::String(pattern, _),
            ] => Some(Self { file, pattern }),
            _ => None,
        }
    }
}

/// Why a configured dictionary could not be loaded.
#[derive(Debug)]
pub(crate) enum LoadError {
    /// The file could not be read.
    Read { file: String, source: io::Error },
    /// The path is not a regular file, such as a directory or a FIFO.
    NotAFile { file: String },
    /// The file is empty.
    Empty { file: String },
    /// The file is longer than [`MAX_DICTIONARY_LEN`].
    TooLarge { file: String, len: u64 },
    /// The match pattern is not supported.
    Pattern {
        pattern: String,
        source: PatternError,
    },
    /// A header built from the pattern is not a valid header value.
    /// `MatchPattern::parse` refuses every byte that could cause this, so
    /// this reports a broken invariant instead of hiding it.
    Header { pattern: String },
}

impl fmt::Display for LoadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read { file, source } => {
                write!(
                    formatter,
                    "cannot read compression dictionary `{file}`: {source}"
                )
            }
            Self::NotAFile { file } => write!(
                formatter,
                "compression dictionary `{file}` is not a regular file"
            ),
            Self::Empty { file } => write!(formatter, "compression dictionary `{file}` is empty"),
            Self::TooLarge { file, len } => write!(
                formatter,
                "compression dictionary `{file}` is {len} bytes; the limit is {MAX_DICTIONARY_LEN}"
            ),
            Self::Pattern { pattern, source } => {
                write!(
                    formatter,
                    "match pattern `{pattern}` is not supported: {source}"
                )
            }
            Self::Header { pattern } => write!(
                formatter,
                "match pattern `{pattern}` gives an invalid header value"
            ),
        }
    }
}

impl std::error::Error for LoadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Read { source, .. } => Some(source),
            Self::Pattern { source, .. } => Some(source),
            Self::NotAFile { .. }
            | Self::Empty { .. }
            | Self::TooLarge { .. }
            | Self::Header { .. } => None,
        }
    }
}

/// The length of `bytes` as a `u64`. Exact wherever `usize` has at most
/// 64 bits, which is every target Rust supports; saturates at `u64::MAX`
/// rather than wrapping on a wider one.
pub(crate) fn byte_len(bytes: &[u8]) -> u64 {
    u64::try_from(bytes.len()).unwrap_or(u64::MAX)
}

/// The capacity to reserve for a file of `len` bytes: `len` when it fits
/// a `usize`, else nothing, and the read grows the buffer as it goes.
/// Only an allocation hint; it never limits what is read.
fn capacity_hint(len: u64) -> usize {
    usize::try_from(len).unwrap_or(0)
}

/// Checks the size of a dictionary file.
///
/// # Errors
///
/// [`LoadError::Empty`] or [`LoadError::TooLarge`].
fn check_len(file: &str, len: u64) -> Result<(), LoadError> {
    if len == 0 {
        return Err(LoadError::Empty {
            file: file.to_owned(),
        });
    }
    if len > MAX_DICTIONARY_LEN {
        return Err(LoadError::TooLarge {
            file: file.to_owned(),
            len,
        });
    }
    Ok(())
}

/// The path a dictionary is served at:
/// `.dictionary/<content hash>-<pattern id>` in the directory part of the
/// pattern's literal prefix. For `/articles/*` that is
/// `/articles/.dictionary/<hex>-<id>`. Every request a `location` block
/// covering the pattern sees also reaches this path. The content hash
/// changes whenever the file does. The pattern id, the first 16 hex digits
/// of the pattern's SHA-256, keeps apart one file configured under two
/// patterns in the same directory: each URL answers with its own
/// `Use-As-Dictionary` pattern.
pub(crate) fn dictionary_url(pattern: &MatchPattern, hash: &DictionaryHash) -> String {
    let directory = pattern.literal_directory();
    let pattern_hash = DictionaryHash::of_content(pattern.as_str().as_bytes()).to_string();
    let pattern_id = pattern_hash.get(..16).unwrap_or(&pattern_hash);
    format!("{directory}.dictionary/{hash}-{pattern_id}")
}

/// Every configured dictionary, keyed by the entry's file and pattern as
/// written.
#[derive(Debug, Default)]
pub(crate) struct DictionaryTable {
    by_file: HashMap<String, HashMap<String, Arc<ConfiguredDictionary>>>,
}

impl DictionaryTable {
    /// The dictionaries that the `compression_dictionary` entries in effect
    /// for a request name, in configuration order.
    pub(crate) fn for_request(
        &self,
        configuration: &LayeredConfiguration,
    ) -> Vec<Arc<ConfiguredDictionary>> {
        configuration
            .get_entries(DIRECTIVE, true)
            .into_iter()
            .filter_map(DictionarySource::of_entry)
            .filter_map(|source| self.get(source).cloned())
            .collect()
    }

    /// Reads and hashes every file a `compression_dictionary` entry names,
    /// anywhere in `config`. A file named by several entries is read once.
    ///
    /// # Errors
    ///
    /// The first [`LoadError`].
    pub(crate) fn load(config: &ServerConfiguration) -> Result<Self, LoadError> {
        let mut sources = Vec::new();
        collect_sources(&config.global_config, &mut sources);
        for port in config.ports.values().flatten() {
            for (_filters, host) in &port.hosts {
                collect_sources(host, &mut sources);
            }
        }
        let mut loaded: HashMap<&str, Arc<LoadedDictionary>> = HashMap::new();
        let mut table = Self::default();
        for source in sources {
            let pattern =
                MatchPattern::parse(source.pattern).map_err(|error| LoadError::Pattern {
                    pattern: source.pattern.to_owned(),
                    source: error,
                })?;
            let dictionary = if let Some(dictionary) = loaded.get(source.file) {
                Arc::clone(dictionary)
            } else {
                let dictionary = Arc::new(read_dictionary(source.file)?);
                loaded.insert(source.file, Arc::clone(&dictionary));
                dictionary
            };
            let configured = ConfiguredDictionary::new(dictionary, pattern)?;
            table
                .by_file
                .entry(source.file.to_owned())
                .or_default()
                .insert(source.pattern.to_owned(), Arc::new(configured));
        }
        Ok(table)
    }

    pub(crate) fn get(&self, source: DictionarySource<'_>) -> Option<&Arc<ConfiguredDictionary>> {
        self.by_file.get(source.file)?.get(source.pattern)
    }
}

/// The dictionaries of the configurations in use, shared by the module loader
/// and the stages.
///
/// A request uses one configuration to its end, also while a reload replaces it.
/// So it must find the files that were read for that one.
#[derive(Debug, Default)]
pub(crate) struct Dictionaries {
    tables: ArcSwap<Vec<ConfigurationTable>>,
}

/// The table of one configuration.
#[derive(Clone, Debug)]
struct ConfigurationTable {
    /// The global block, which is the first layer of each request that uses the
    /// configuration. The table is of no use once it is dropped.
    global: Weak<ServerConfigurationBlock>,
    table: Arc<DictionaryTable>,
}

impl ConfigurationTable {
    fn is_of(&self, global: &Arc<ServerConfigurationBlock>) -> bool {
        std::ptr::eq(self.global.as_ptr(), Arc::as_ptr(global))
    }

    fn is_in_use(&self) -> bool {
        self.global.strong_count() > 0
    }
}

pub(crate) type SharedDictionaries = Arc<Dictionaries>;

impl Dictionaries {
    /// Loads the dictionaries of `config`. Requests of other configurations don't
    /// see them.
    ///
    /// # Errors
    ///
    /// The first [`LoadError`]. Nothing changes then.
    pub(crate) fn load(&self, config: &ServerConfiguration) -> Result<(), LoadError> {
        let added = ConfigurationTable {
            global: Arc::downgrade(&config.global_config),
            table: Arc::new(DictionaryTable::load(config)?),
        };
        self.tables.rcu(|tables| {
            tables
                .iter()
                .filter(|table| table.is_in_use() && !table.is_of(&config.global_config))
                .chain([&added])
                .cloned()
                .collect::<Vec<_>>()
        });
        Ok(())
    }

    /// The dictionaries for a request, see [`DictionaryTable::for_request`].
    pub(crate) fn for_request(
        &self,
        configuration: &LayeredConfiguration,
    ) -> Vec<Arc<ConfiguredDictionary>> {
        let tables = self.tables.load();
        // The table of a replaced configuration can be large, and the next reload
        // can be far away.
        if !tables.iter().all(ConfigurationTable::is_in_use) {
            self.tables.rcu(|tables| {
                tables
                    .iter()
                    .filter(|table| table.is_in_use())
                    .cloned()
                    .collect::<Vec<_>>()
            });
        }
        configuration
            .layers
            .first()
            .and_then(|global| tables.iter().find(|table| table.is_of(global)))
            .map_or_else(Vec::new, |table| table.table.for_request(configuration))
    }
}

fn collect_sources<'config>(
    block: &'config ServerConfigurationBlock,
    sources: &mut Vec<DictionarySource<'config>>,
) {
    for (name, entries) in block.directives.iter() {
        for entry in entries {
            if name == DIRECTIVE {
                sources.extend(DictionarySource::of_entry(entry));
            }
            if let Some(children) = &entry.children {
                collect_sources(children, sources);
            }
        }
    }
}

/// A dictionary file opened for reading: a regular file whose length,
/// when it was opened, was within the limits.
pub(crate) struct OpenedDictionary {
    file: std::fs::File,
    len: u64,
}

/// Opens a file for reading; what [`open_dictionary`] uses outside tests.
///
/// On Unix, the open of a FIFO without a writer returns at once.
///
/// # Errors
///
/// The error from [`std::fs::OpenOptions::open`].
pub(crate) fn open_file(file: &str) -> io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;

        // No effect on the regular files that are read.
        options.custom_flags(nix::fcntl::OFlag::O_NONBLOCK.bits());
    }
    options.open(file)
}

/// Opens `file` as a dictionary with `open`, with every check loading
/// makes before it reads. A test passes an `open` that fails, to check
/// the error a caller reports, whatever the permissions of the user
/// running it.
///
/// # Errors
///
/// [`LoadError::Read`] when the metadata cannot be read or the file
/// cannot be opened, [`LoadError::NotAFile`], [`LoadError::Empty`] or
/// [`LoadError::TooLarge`].
pub(crate) fn open_dictionary(
    file: &str,
    open: impl FnOnce(&str) -> io::Result<std::fs::File>,
) -> Result<OpenedDictionary, LoadError> {
    let read_error = |source| LoadError::Read {
        file: file.to_owned(),
        source,
    };
    let not_a_file = || LoadError::NotAFile {
        file: file.to_owned(),
    };
    // Check the type before opening: the open of a device can have effects, and
    // the open of a FIFO is visible to its writer.
    if !std::fs::metadata(file).map_err(read_error)?.is_file() {
        return Err(not_a_file());
    }
    // The metadata can be read without permission to read the file.
    let opened = open(file).map_err(read_error)?;
    // The path can be replaced between the two checks; this one is about
    // the file that is actually read.
    let metadata = opened.metadata().map_err(read_error)?;
    if !metadata.is_file() {
        return Err(not_a_file());
    }
    check_len(file, metadata.len())?;
    Ok(OpenedDictionary {
        file: opened,
        len: metadata.len(),
    })
}

/// Reads a dictionary file, never buffering more than
/// [`MAX_DICTIONARY_LEN`] + 1 bytes of it.
fn read_dictionary(file: &str) -> Result<LoadedDictionary, LoadError> {
    let opened = open_dictionary(file, open_file)?;
    let content = read_capped(file, opened.file, capacity_hint(opened.len))?;
    Ok(LoadedDictionary::new(Bytes::from(content)))
}

/// Reads at most [`MAX_DICTIONARY_LEN`] + 1 bytes of `reader`, the
/// opened `file`, and checks the length of what was read: the file can
/// grow or shrink after its length was checked.
fn read_capped(file: &str, reader: impl io::Read, capacity: usize) -> Result<Vec<u8>, LoadError> {
    use std::io::Read as _;

    let mut content = Vec::with_capacity(capacity);
    reader
        .take(MAX_DICTIONARY_LEN + 1)
        .read_to_end(&mut content)
        .map_err(|source| LoadError::Read {
            file: file.to_owned(),
            source,
        })?;
    check_len(file, byte_len(&content))?;
    Ok(content)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use ferric_core::config::{ServerConfigurationHostFilters, ServerConfigurationPort};

    use super::*;

    fn string(text: &str) -> ServerConfigurationValue {
        ServerConfigurationValue::String(text.to_owned(), None)
    }

    fn entry(file: &str, pattern: &str) -> ServerConfigurationDirectiveEntry {
        ServerConfigurationDirectiveEntry {
            args: vec![string(file), string(pattern)],
            ..ServerConfigurationDirectiveEntry::default()
        }
    }

    fn block(
        directives: Vec<(&str, Vec<ServerConfigurationDirectiveEntry>)>,
    ) -> ServerConfigurationBlock {
        ServerConfigurationBlock {
            directives: Arc::new(
                directives
                    .into_iter()
                    .map(|(name, entries)| (name.to_owned(), entries))
                    .collect(),
            ),
            ..ServerConfigurationBlock::default()
        }
    }

    fn config(
        global: ServerConfigurationBlock,
        host: ServerConfigurationBlock,
    ) -> ServerConfiguration {
        ServerConfiguration {
            global_config: Arc::new(global),
            ports: BTreeMap::from([(
                "http".to_owned(),
                vec![ServerConfigurationPort {
                    port: Some(443),
                    hosts: vec![(ServerConfigurationHostFilters::default(), host)],
                }],
            )]),
        }
    }

    fn source<'config>(file: &'config str, pattern: &'config str) -> DictionarySource<'config> {
        DictionarySource { file, pattern }
    }

    #[test]
    fn entries_anywhere_in_the_configuration_are_loaded() {
        let dir = tempfile::tempdir().unwrap();
        let shared = dir.path().join("shared.dict");
        std::fs::write(&shared, b"shared template").unwrap();
        let shared = shared.to_str().unwrap();
        let location = ServerConfigurationDirectiveEntry {
            args: vec![string("/articles")],
            children: Some(block(vec![(DIRECTIVE, vec![entry(shared, "/articles/*")])])),
            ..ServerConfigurationDirectiveEntry::default()
        };
        let loaded = DictionaryTable::load(&config(
            block(vec![(DIRECTIVE, vec![entry(shared, "/*.html")])]),
            block(vec![("location", vec![location])]),
        ))
        .unwrap();
        let global = loaded.get(source(shared, "/*.html")).expect("global entry");
        let nested = loaded
            .get(source(shared, "/articles/*"))
            .expect("nested entry");
        // One file named twice is read once.
        assert!(Arc::ptr_eq(global.dictionary(), nested.dictionary()));
        // SHA-256("shared template"), from `sha256sum`.
        let content_hash = "0b8ece6c130ec554a1e9e20b5b778df220315fb8a28b5d338c809a7ac9214fe6";
        assert_eq!(global.dictionary().hash().to_string(), content_hash);
        // The ids are the first 16 hex digits of SHA-256("/*.html") and
        // SHA-256("/articles/*").
        assert_eq!(
            global.url(),
            format!("/.dictionary/{content_hash}-9778c79b85292da8")
        );
        assert_eq!(
            *nested.link(),
            format!(
                "</articles/.dictionary/{content_hash}-595dc12b25fff648>; rel=\"compression-dictionary\""
            )
        );
        assert_eq!(nested.use_as_dictionary(), r#"match="/articles/*""#);
        assert!(loaded.get(source(shared, "/other/*")).is_none());
    }

    #[test]
    fn each_load_failure_names_its_cause() {
        let dir = tempfile::tempdir().unwrap();
        let good = dir.path().join("good.dict");
        std::fs::write(&good, b"template").unwrap();
        let good = good.to_str().unwrap();
        let empty = dir.path().join("empty.dict");
        std::fs::write(&empty, b"").unwrap();
        let empty = empty.to_str().unwrap();
        let missing = dir.path().join("missing.dict");
        let missing = missing.to_str().unwrap();
        let load = |file: &str, pattern: &str| {
            DictionaryTable::load(&config(
                block(vec![(DIRECTIVE, vec![entry(file, pattern)])]),
                ServerConfigurationBlock::default(),
            ))
        };
        std::assert_matches!(load(missing, "/*"), Err(LoadError::Read { .. }));
        std::assert_matches!(load(empty, "/*"), Err(LoadError::Empty { .. }));
        std::assert_matches!(
            load(dir.path().to_str().unwrap(), "/*"),
            Err(LoadError::NotAFile { .. })
        );
        std::assert_matches!(
            load(good, "/a:b"),
            Err(LoadError::Pattern {
                source: PatternError::UnsupportedByte { offset: 2 },
                ..
            })
        );
        // A `Link` URL under `//evil.example/` would point browsers at
        // another host.
        for pattern in ["//evil.example/js/*", "//*"] {
            std::assert_matches!(
                load(good, pattern),
                Err(LoadError::Pattern {
                    source: PatternError::NetworkPath,
                    ..
                }),
                "{pattern}"
            );
        }
        assert!(load(good, "/*").is_ok());
    }

    #[test]
    fn an_oversized_file_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let large = dir.path().join("large.dict");
        // Sparse, so the test writes no real data.
        std::fs::File::create(&large)
            .unwrap()
            .set_len(MAX_DICTIONARY_LEN + 1)
            .unwrap();
        std::assert_matches!(
            read_dictionary(large.to_str().unwrap()),
            Err(LoadError::TooLarge {
                len: 16_777_201,
                ..
            })
        );
    }

    #[test]
    fn what_was_read_is_checked_again() {
        // The file can change between the length check and the read: a
        // reader without end stops one byte past the limit, and nothing
        // read is as empty as an empty file.
        std::assert_matches!(
            read_capped("dict", io::repeat(b'a'), 0),
            Err(LoadError::TooLarge {
                len: 16_777_201,
                ..
            })
        );
        std::assert_matches!(
            read_capped("dict", io::empty(), 0),
            Err(LoadError::Empty { .. })
        );
        // Control: content within the limits is returned as read.
        assert_eq!(
            read_capped("dict", &b"template"[..], 0).unwrap(),
            b"template"
        );
    }

    // Requirement: a request keeps the dictionaries of the configuration that it
    // started with, also when a reload has read other content or no dictionary.
    #[test]
    fn a_reload_does_not_change_the_dictionaries_of_running_requests() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("site.dict");
        let path = file.to_str().unwrap();
        let dictionaries = Dictionaries::default();
        let load = |content: &str, entries| {
            std::fs::write(&file, content).unwrap();
            let config = config(block(vec![(DIRECTIVE, entries)]), block(Vec::new()));
            dictionaries.load(&config).unwrap();
            let mut request = LayeredConfiguration::new();
            request.add_layer(config.global_config);
            request
        };
        let contents = |request: &LayeredConfiguration| -> Vec<Bytes> {
            dictionaries
                .for_request(request)
                .iter()
                .map(|configured| configured.dictionary().content().clone())
                .collect()
        };

        let old = load("old", vec![entry(path, "/*")]);
        let new = load("new", vec![entry(path, "/*")]);
        let without = load("new", Vec::new());
        assert_eq!(contents(&old), ["old"]);
        assert_eq!(contents(&new), ["new"]);
        assert_eq!(contents(&without).len(), 0);

        // The content of a configuration that nothing uses is freed.
        assert_eq!(dictionaries.tables.load().len(), 3);
        drop(old);
        assert_eq!(contents(&new), ["new"]);
        assert_eq!(dictionaries.tables.load().len(), 2);

        // A configuration that is refused changes nothing.
        let refused = config(
            block(vec![(DIRECTIVE, vec![entry("/nonexistent.dict", "/*")])]),
            block(Vec::new()),
        );
        assert!(dictionaries.load(&refused).is_err());
        assert_eq!(contents(&new), ["new"]);
    }

    #[cfg(unix)]
    #[test]
    fn a_fifo_is_refused_without_blocking() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("fifo.dict");
        crate::test_support::make_fifo(&fifo);
        let file = fifo.to_str().unwrap().to_owned();
        let result = crate::test_support::without_blocking(move || read_dictionary(&file));
        std::assert_matches!(result, Err(LoadError::NotAFile { .. }));
    }

    // Requirement: loading doesn't wait for a writer when the file becomes a FIFO
    // between the check and the open.
    #[cfg(unix)]
    #[test]
    fn a_file_replaced_by_a_fifo_is_refused_without_blocking() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("swapped.dict");
        std::fs::write(&path, "template").unwrap();
        let file = path.to_str().unwrap().to_owned();
        let result = crate::test_support::without_blocking(move || {
            open_dictionary(&file, |file| {
                std::fs::remove_file(file)?;
                crate::test_support::make_fifo(std::path::Path::new(file));
                open_file(file)
            })
            .map(|opened| opened.len)
        });
        std::assert_matches!(result, Err(LoadError::NotAFile { .. }));
    }

    #[test]
    fn the_size_limit_is_the_largest_brotli_window_minus_16() {
        assert_eq!(MAX_DICTIONARY_LEN, 16_777_200);
        assert!(check_len("dict", MAX_DICTIONARY_LEN).is_ok());
        std::assert_matches!(
            check_len("dict", MAX_DICTIONARY_LEN + 1),
            Err(LoadError::TooLarge {
                len: 16_777_201,
                ..
            })
        );
        std::assert_matches!(check_len("dict", 0), Err(LoadError::Empty { .. }));
    }

    #[test]
    fn the_url_sits_in_the_patterns_literal_directory() {
        let hash = DictionaryHash::of_content(b"template");
        // SHA-256("template"), from `sha256sum`.
        assert_eq!(
            hash.to_string(),
            "5cde0f1298f41f7d1c8b907a36992a7a513225a2615bd6e307bf1a9149b06b40"
        );
        let url = |pattern: &str| dictionary_url(&MatchPattern::parse(pattern).unwrap(), &hash);
        // Each id is the first 16 hex digits of SHA-256(pattern), from
        // `printf '%s' <pattern> | sha256sum`.
        for (pattern, directory, id) in [
            ("/articles/*", "/articles/", "595dc12b25fff648"),
            ("/a/b*", "/a/", "0045165e0fe8592a"),
            ("/a/*/b/*", "/a/", "ae5cb60483dcf1e6"),
            ("/*.html", "/", "9778c79b85292da8"),
            ("/page", "/", "c6377dd9ce6a1c2c"),
        ] {
            assert_eq!(
                url(pattern),
                format!("{directory}.dictionary/{hash}-{id}"),
                "{pattern}"
            );
        }
    }
}
