//! The certificate files that `proxy` blocks name.
//!
//! Every file whose path is known when the configuration loads is read and
//! checked then, so a credential that cannot be used stops the load instead of
//! a request. A path with a variable of the request is checked on first use.

use std::collections::HashMap;
use std::hash::Hash;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::{fmt, io};

use ferron_core::config::{
    ServerConfiguration, ServerConfigurationBlock, ServerConfigurationDirectiveEntry, Variables,
};
use parking_lot::RwLock;
use rustls::pki_types::pem::{self, PemObject};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

use crate::types::upstream::{CaBundle, MtlsCredentials};

/// The files in use, replaced as a whole on each configuration load.
// FIXME: this has no owner, so all loads and tests share it. The proxy state of
// a load could own it, but then requests of the previous load would keep using
// their old files after a reload.
static TLS_FILES: LazyLock<RwLock<TlsFiles>> = LazyLock::new(RwLock::default);

/// How many files of each kind are kept whose paths depend on the request.
const MAX_RECENT_FILES: usize = 1024;

/// Why the certificate files of an upstream cannot be used.
#[derive(Debug)]
pub(crate) enum TlsFileError {
    /// Only one of `cert` and `key` is set.
    Unpaired {
        present: &'static str,
        missing: &'static str,
    },
    /// The directive has no value, or one that is not a file path.
    NotAPath { directive: &'static str },
    /// The file could not be read.
    Read {
        directive: &'static str,
        path: String,
        source: io::Error,
    },
    /// The file is not PEM, or has no section of the kind the directive needs.
    Pem {
        directive: &'static str,
        path: String,
        source: pem::Error,
    },
    /// None of the certificates in a CA bundle can be parsed.
    NoUsableCa { path: String },
    /// The certificate or the key is not supported, or they do not belong
    /// together.
    Credential {
        cert: String,
        key: String,
        source: rustls::Error,
    },
}

impl fmt::Display for TlsFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unpaired { present, missing } => write!(
                f,
                "`{present}` needs `{missing}` next to it, or the upstream gets no client certificate"
            ),
            Self::NotAPath { directive } => {
                write!(f, "Invalid `{directive}`: expected the path of a PEM file")
            }
            Self::Read {
                directive,
                path,
                source,
            } => write!(f, "Cannot read the `{directive}` file `{path}`: {source}"),
            Self::Pem {
                directive,
                path,
                source,
            } => write!(f, "Cannot use the `{directive}` file `{path}`: {source}"),
            Self::NoUsableCa { path } => write!(
                f,
                "Cannot use the `ca` file `{path}`: it has no valid certificate"
            ),
            Self::Credential { cert, key, source } => write!(
                f,
                "Cannot use the client certificate `{cert}` with the key `{key}`: {source}"
            ),
        }
    }
}

impl std::error::Error for TlsFileError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Unpaired { .. } | Self::NotAPath { .. } | Self::NoUsableCa { .. } => None,
            Self::Read { source, .. } => Some(source),
            Self::Pem { source, .. } => Some(source),
            Self::Credential { source, .. } => Some(source),
        }
    }
}

/// Certificate files, parsed.
#[derive(Default)]
pub(crate) struct TlsFiles {
    /// Client credentials by the paths of `cert` and `key`.
    credentials: FileCache<(String, String), MtlsCredentials>,
    /// Bundles of trusted certificate authorities by the path of `ca`.
    ca_bundles: FileCache<String, CaBundle>,
    /// Tells apart the files of different loads.
    generation: u64,
}

/// Parsed files of one kind.
struct FileCache<K, V> {
    /// The files that the configuration names. They stay until the next load.
    fixed: HashMap<K, Arc<V>>,
    /// The most recently used of the files that only a request names. A client
    /// can spell one path in many ways, so their number has a limit.
    recent: HashMap<K, RecentFile<V>>,
    /// Counts the uses of `recent`.
    uses: AtomicU64,
}

struct RecentFile<V> {
    file: Arc<V>,
    /// The value of [`FileCache::uses`] at the last use.
    last_use: AtomicU64,
}

impl<K, V> Default for FileCache<K, V> {
    fn default() -> Self {
        Self {
            fixed: HashMap::new(),
            recent: HashMap::new(),
            uses: AtomicU64::new(0),
        }
    }
}

impl<K: Eq + Hash + Clone, V> FileCache<K, V> {
    fn get(&self, key: &K) -> Option<Arc<V>> {
        if let Some(file) = self.fixed.get(key) {
            return Some(Arc::clone(file));
        }
        let recent = self.recent.get(key)?;
        recent.last_use.store(self.next_use(), Ordering::Relaxed);
        Some(Arc::clone(&recent.file))
    }

    /// Keeps a file that a request named, in place of the least recently used
    /// one if there are too many.
    fn remember(&mut self, key: K, file: Arc<V>) {
        if self.recent.len() >= MAX_RECENT_FILES
            && !self.recent.contains_key(&key)
            && let Some(unused) = self
                .recent
                .iter()
                .min_by_key(|(_, recent)| recent.last_use.load(Ordering::Relaxed))
                .map(|(key, _)| key.clone())
        {
            self.recent.remove(&unused);
        }
        let last_use = AtomicU64::new(self.next_use());
        self.recent.insert(key, RecentFile { file, last_use });
    }

    fn next_use(&self) -> u64 {
        self.uses.fetch_add(1, Ordering::Relaxed)
    }
}

impl TlsFiles {
    /// Reads every file that a `proxy` block anywhere in `config` names.
    ///
    /// # Errors
    ///
    /// The first [`TlsFileError`].
    pub(crate) fn load(config: &ServerConfiguration) -> Result<Self, TlsFileError> {
        let mut files = Self::default();
        files.load_block(&config.global_config)?;
        for port in config.ports.values().flatten() {
            for (_filters, host) in &port.hosts {
                files.load_block(host)?;
            }
        }
        Ok(files)
    }

    fn load_block(&mut self, block: &ServerConfigurationBlock) -> Result<(), TlsFileError> {
        for (name, entries) in block.directives.iter() {
            for children in entries.iter().filter_map(|entry| entry.children.as_ref()) {
                if name == "proxy" {
                    self.load_proxy(children)?;
                }
                self.load_block(children)?;
            }
        }
        Ok(())
    }

    fn load_proxy(&mut self, proxy: &ServerConfigurationBlock) -> Result<(), TlsFileError> {
        if let Some(path) = fixed_ca_path(proxy)? {
            let bundle = Arc::new(read_ca_bundle(&path)?);
            self.ca_bundles.fixed.insert(path, bundle);
        }
        for upstream in ["upstream", "srv"]
            .into_iter()
            .filter_map(|name| proxy.directives.get(name))
            .flatten()
            .filter_map(|entry| entry.children.as_ref())
        {
            if let Some(paths) =
                CredentialEntries::of(upstream)?.and_then(CredentialEntries::fixed_paths)
            {
                let credentials = Arc::new(read_credentials(&paths.0, &paths.1)?);
                self.credentials.fixed.insert(paths, credentials);
            }
        }
        Ok(())
    }

    /// Makes these the files that requests use.
    pub(crate) fn install(self) {
        self.replace(&TLS_FILES);
    }

    fn replace(mut self, files: &RwLock<Self>) {
        let mut files = files.write();
        self.generation = files.generation.wrapping_add(1);
        *files = self;
    }
}

/// The `cert` and `key` directives of an `upstream` or `srv` block.
#[derive(Clone, Copy)]
pub(crate) struct CredentialEntries<'config> {
    pub(crate) cert: &'config ServerConfigurationDirectiveEntry,
    pub(crate) key: &'config ServerConfigurationDirectiveEntry,
}

impl<'config> CredentialEntries<'config> {
    /// The credential that `block` configures, if any.
    ///
    /// # Errors
    ///
    /// When only one of the two directives is set, or one is not a path.
    pub(crate) fn of(
        block: &'config ServerConfigurationBlock,
    ) -> Result<Option<Self>, TlsFileError> {
        let entries = match (last_entry(block, "cert"), last_entry(block, "key")) {
            (None, None) => return Ok(None),
            (Some(cert), Some(key)) => Self { cert, key },
            (Some(_), None) => {
                return Err(TlsFileError::Unpaired {
                    present: "cert",
                    missing: "key",
                });
            }
            (None, Some(_)) => {
                return Err(TlsFileError::Unpaired {
                    present: "key",
                    missing: "cert",
                });
            }
        };
        let no_variables = HashMap::new();
        path(entries.cert, "cert", &no_variables)?;
        path(entries.key, "key", &no_variables)?;
        Ok(Some(entries))
    }

    /// The paths, unless they depend on the request.
    pub(crate) fn fixed_paths(self) -> Option<(String, String)> {
        Some((fixed_path(self.cert, "cert")?, fixed_path(self.key, "key")?))
    }
}

/// The client certificate that `block` configures for its upstream, if any.
///
/// # Errors
///
/// When a configured certificate cannot be used. There is no fallback to a
/// connection without one.
pub(super) fn client_credentials(
    block: &ServerConfigurationBlock,
    variables: &impl Variables,
) -> Result<Option<Arc<MtlsCredentials>>, TlsFileError> {
    client_credentials_from(&TLS_FILES, block, variables)
}

fn client_credentials_from(
    files: &RwLock<TlsFiles>,
    block: &ServerConfigurationBlock,
    variables: &impl Variables,
) -> Result<Option<Arc<MtlsCredentials>>, TlsFileError> {
    let Some(entries) = CredentialEntries::of(block)? else {
        return Ok(None);
    };
    let paths = (
        path(entries.cert, "cert", variables)?,
        path(entries.key, "key", variables)?,
    );
    let (known, generation) = {
        let files = files.read();
        (files.credentials.get(&paths), files.generation)
    };
    if known.is_some() {
        return Ok(known);
    }
    let credentials = Arc::new(read_credentials(&paths.0, &paths.1)?);
    let mut files = files.write();
    // After a reload, the files on disk can be newer than what was read.
    if files.generation == generation {
        files.credentials.remember(paths, Arc::clone(&credentials));
    }
    drop(files);
    Ok(Some(credentials))
}

/// The path of the `ca` directive of a `proxy` block, unless it depends on
/// the request.
///
/// # Errors
///
/// When the value is not a path.
pub(crate) fn fixed_ca_path(
    proxy: &ServerConfigurationBlock,
) -> Result<Option<String>, TlsFileError> {
    let Some(entry) = last_entry(proxy, "ca") else {
        return Ok(None);
    };
    path(entry, "ca", &HashMap::new())?;
    Ok(fixed_path(entry, "ca"))
}

/// The CA bundle that a `proxy` block configures, if any.
///
/// # Errors
///
/// When a configured bundle cannot be used. There is no fallback to the
/// public certificate authorities.
pub(super) fn ca_bundle(
    proxy: &ServerConfigurationBlock,
    variables: &impl Variables,
) -> Result<Option<Arc<CaBundle>>, TlsFileError> {
    ca_bundle_from(&TLS_FILES, proxy, variables)
}

fn ca_bundle_from(
    files: &RwLock<TlsFiles>,
    proxy: &ServerConfigurationBlock,
    variables: &impl Variables,
) -> Result<Option<Arc<CaBundle>>, TlsFileError> {
    let Some(entry) = last_entry(proxy, "ca") else {
        return Ok(None);
    };
    let path = path(entry, "ca", variables)?;
    let (known, generation) = {
        let files = files.read();
        (files.ca_bundles.get(&path), files.generation)
    };
    if known.is_some() {
        return Ok(known);
    }
    let bundle = Arc::new(read_ca_bundle(&path)?);
    let mut files = files.write();
    // After a reload, the file on disk can be newer than what was read.
    if files.generation == generation {
        files.ca_bundles.remember(path, Arc::clone(&bundle));
    }
    drop(files);
    Ok(Some(bundle))
}

/// Reads a CA bundle.
///
/// # Errors
///
/// When the file cannot be read or parsed, or has no usable certificate.
pub(crate) fn read_ca_bundle(path: &str) -> Result<CaBundle, TlsFileError> {
    let (bundle, left_out) =
        CaBundle::new(read_certificates("ca", path)?).ok_or_else(|| TlsFileError::NoUsableCa {
            path: path.to_owned(),
        })?;
    if left_out > 0 {
        ferron_core::log_warn!(
            "Ferron does not trust {left_out} certificates of the `ca` file `{path}`, because it cannot parse them"
        );
    }
    Ok(bundle)
}

/// Reads a client certificate chain and its key.
///
/// # Errors
///
/// When a file cannot be read or parsed, or the two do not belong together.
pub(crate) fn read_credentials(cert: &str, key: &str) -> Result<MtlsCredentials, TlsFileError> {
    let chain = read_certificates("cert", cert)?;
    let pem = read_file("key", key)?;
    let private_key = PrivateKeyDer::from_pem_slice(&pem).map_err(|source| TlsFileError::Pem {
        directive: "key",
        path: key.to_owned(),
        source,
    })?;
    MtlsCredentials::new(chain, private_key).map_err(|source| TlsFileError::Credential {
        cert: cert.to_owned(),
        key: key.to_owned(),
        source,
    })
}

/// Reads the certificates of a PEM file, at least one.
fn read_certificates(
    directive: &'static str,
    path: &str,
) -> Result<Vec<CertificateDer<'static>>, TlsFileError> {
    let pem_error = |source| TlsFileError::Pem {
        directive,
        path: path.to_owned(),
        source,
    };
    let certificates = CertificateDer::pem_slice_iter(&read_file(directive, path)?)
        .collect::<Result<Vec<_>, _>>()
        .map_err(pem_error)?;
    if certificates.is_empty() {
        return Err(pem_error(pem::Error::NoItemsFound));
    }
    Ok(certificates)
}

fn read_file(directive: &'static str, path: &str) -> Result<Vec<u8>, TlsFileError> {
    std::fs::read(path).map_err(|source| TlsFileError::Read {
        directive,
        path: path.to_owned(),
        source,
    })
}

fn last_entry<'config>(
    block: &'config ServerConfigurationBlock,
    directive: &str,
) -> Option<&'config ServerConfigurationDirectiveEntry> {
    block
        .directives
        .get(directive)
        .and_then(|entries| entries.last())
}

fn path(
    entry: &ServerConfigurationDirectiveEntry,
    directive: &'static str,
    variables: &impl Variables,
) -> Result<String, TlsFileError> {
    entry
        .args
        .first()
        .and_then(|value| value.as_string_with_interpolations(variables))
        .filter(|path| !path.is_empty())
        .ok_or(TlsFileError::NotAPath { directive })
}

/// The path of `entry`, unless it has a variable other than `env.NAME`.
fn fixed_path(
    entry: &ServerConfigurationDirectiveEntry,
    directive: &'static str,
) -> Option<String> {
    if entry.args.first().is_some_and(super::depends_on_request) {
        return None;
    }
    path(entry, directive, &HashMap::new()).ok()
}

#[cfg(test)]
mod tests {
    use ferron_core::config::{
        ServerConfigurationInterpolatedStringPart, ServerConfigurationValue,
    };

    use super::*;

    struct Files {
        dir: tempfile::TempDir,
    }

    impl Files {
        fn new() -> Self {
            Self {
                dir: tempfile::tempdir().unwrap(),
            }
        }

        fn write(&self, name: &str, content: &str) -> String {
            let path = self.path(name);
            std::fs::write(&path, content).unwrap();
            path
        }

        fn path(&self, name: &str) -> String {
            self.dir.path().join(name).to_str().unwrap().to_owned()
        }

        /// A certificate and its key.
        fn identity(&self, name: &str) -> (String, String) {
            let key = rcgen::KeyPair::generate().unwrap();
            let cert = rcgen::CertificateParams::default()
                .self_signed(&key)
                .unwrap();
            (
                self.write(&format!("{name}.crt"), &cert.pem()),
                self.write(&format!("{name}.key"), &key.serialize_pem()),
            )
        }
    }

    fn text(value: &str) -> ServerConfigurationValue {
        ServerConfigurationValue::String(value.to_owned(), None)
    }

    fn entry(
        args: Vec<ServerConfigurationValue>,
        children: Option<ServerConfigurationBlock>,
    ) -> ServerConfigurationDirectiveEntry {
        ServerConfigurationDirectiveEntry {
            args,
            children,
            span: None,
        }
    }

    fn block(
        directives: Vec<(&str, ServerConfigurationDirectiveEntry)>,
    ) -> ServerConfigurationBlock {
        ServerConfigurationBlock {
            directives: Arc::new(
                directives
                    .into_iter()
                    .map(|(name, entry)| (name.to_owned(), vec![entry]))
                    .collect(),
            ),
            ..ServerConfigurationBlock::default()
        }
    }

    /// `location /app { proxy { <directive> <argument> { <upstream> } } }`
    fn configuration(directive: &str, upstream: ServerConfigurationBlock) -> ServerConfiguration {
        let proxy = block(vec![(
            directive,
            entry(vec![text("backend")], Some(upstream)),
        )]);
        let location = block(vec![("proxy", entry(Vec::new(), Some(proxy)))]);
        ServerConfiguration {
            global_config: Arc::new(block(vec![(
                "location",
                entry(vec![text("/app")], Some(location)),
            )])),
            ..ServerConfiguration::default()
        }
    }

    fn credentials(
        cert: Option<ServerConfigurationValue>,
        key: Option<ServerConfigurationValue>,
    ) -> ServerConfigurationBlock {
        block(
            [("cert", cert), ("key", key)]
                .into_iter()
                .filter_map(|(name, value)| Some((name, entry(vec![value?], None))))
                .collect(),
        )
    }

    // Requirement: the last `ca`, `cert` and `key` of a block count.
    #[test]
    fn the_last_path_of_a_repeated_directive_counts() {
        let paths = |name| {
            vec![
                entry(vec![text("first")], None),
                entry(vec![text(name)], None),
            ]
        };
        let block = ServerConfigurationBlock {
            directives: Arc::new(
                ["ca", "cert", "key"]
                    .map(|name| (name.to_owned(), paths(name)))
                    .into_iter()
                    .collect(),
            ),
            ..ServerConfigurationBlock::default()
        };
        assert_eq!(fixed_ca_path(&block).unwrap().as_deref(), Some("ca"));
        let credentials = CredentialEntries::of(&block).unwrap().unwrap();
        let paths = credentials.fixed_paths().unwrap();
        assert_eq!(paths, ("cert".to_owned(), "key".to_owned()));
    }

    #[test]
    fn a_ca_bundle_that_cannot_be_used_is_refused() {
        let files = Files::new();
        let (cert, key) = files.identity("ca");
        let invalid = files.write(
            "invalid.pem",
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        );
        let load = |value: ServerConfigurationValue| {
            let proxy = block(vec![("ca", entry(vec![value], None))]);
            let on_request = ca_bundle(&proxy, &HashMap::new());
            let config = ServerConfiguration {
                global_config: Arc::new(block(vec![("proxy", entry(Vec::new(), Some(proxy)))])),
                ..ServerConfiguration::default()
            };
            assert_eq!(
                TlsFiles::load(&config).err().map(|e| e.to_string()),
                on_request.as_ref().err().map(ToString::to_string)
            );
            on_request.map(|bundle| bundle.unwrap().roots().len())
        };

        for (value, reason) in [
            (ServerConfigurationValue::Number(1, None), "Invalid `ca`"),
            (text(&files.write("empty.pem", "")), "Cannot use the `ca`"),
            (text(&key), "Cannot use the `ca`"),
            (text(&invalid), "no valid certificate"),
            (text(&files.path("missing.pem")), "Cannot read the `ca`"),
        ] {
            let refusal = load(value).unwrap_err().to_string();
            assert!(refusal.contains(reason), "{refusal:?} for {reason:?}");
        }
        assert_eq!(load(text(&cert)).unwrap(), 1);

        // One certificate that cannot be parsed does not disable the others.
        let mixed = ["ca.crt", "invalid.pem"]
            .map(|name| std::fs::read_to_string(files.path(name)).unwrap())
            .concat();
        assert_eq!(load(text(&files.write("mixed.pem", &mixed))).unwrap(), 1);
    }

    /// Refused on load and for a request, for the same reason.
    fn refusal(upstream: &ServerConfigurationBlock) -> String {
        let mut reasons = ["upstream", "srv"].map(|directive| {
            TlsFiles::load(&configuration(directive, upstream.clone()))
                .err()
                .unwrap()
                .to_string()
        });
        reasons.sort();
        let on_request = client_credentials(upstream, &HashMap::new())
            .unwrap_err()
            .to_string();
        assert!(reasons.iter().all(|reason| *reason == on_request));
        on_request
    }

    #[test]
    fn a_client_certificate_that_cannot_be_used_is_refused() {
        let files = Files::new();
        let (cert, key) = files.identity("one");
        let (_, other_key) = files.identity("two");
        let empty = files.write("empty.pem", "");
        let garbage = files.write(
            "garbage.pem",
            "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
        );
        let missing = files.path("missing.pem");
        let number = ServerConfigurationValue::Number(1, None);

        for (cert, key, reason) in [
            (Some(text(&cert)), None, "`cert` needs `key`"),
            (None, Some(text(&key)), "`key` needs `cert`"),
            (Some(number.clone()), Some(text(&key)), "Invalid `cert`"),
            (Some(text(&cert)), Some(number), "Invalid `key`"),
            (Some(text("")), Some(text(&key)), "Invalid `cert`"),
            (Some(text(&empty)), Some(text(&key)), "`cert` file"),
            (Some(text(&cert)), Some(text(&empty)), "`key` file"),
            (Some(text(&key)), Some(text(&key)), "`cert` file"),
            (Some(text(&cert)), Some(text(&cert)), "`key` file"),
            (Some(text(&missing)), Some(text(&key)), "Cannot read"),
            (Some(text(&cert)), Some(text(&missing)), "Cannot read"),
            (
                Some(text(&cert)),
                Some(text(&garbage)),
                "Cannot use the client",
            ),
            (
                Some(text(&cert)),
                Some(text(&other_key)),
                "Cannot use the client",
            ),
        ] {
            let refusal = refusal(&credentials(cert, key));
            assert!(refusal.contains(reason), "{refusal:?} for {reason:?}");
            assert!(!refusal.contains("AAAA"), "{refusal}");
        }
    }

    #[test]
    fn a_matching_certificate_and_key_are_loaded_once() {
        let files = Files::new();
        let (cert, key) = files.identity("one");
        let upstream = credentials(Some(text(&cert)), Some(text(&key)));
        TlsFiles::load(&configuration("upstream", upstream.clone())).unwrap();

        let first = client_credentials(&upstream, &HashMap::new()).unwrap();
        let second = client_credentials(&upstream, &HashMap::new()).unwrap();
        assert!(Arc::ptr_eq(&first.unwrap(), &second.unwrap()));
        assert!(
            client_credentials(&credentials(None, None), &HashMap::new())
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn a_path_with_a_request_variable_is_checked_per_request() {
        let files = Files::new();
        let (cert, key) = files.identity("app");
        let interpolated = |extension: &str| {
            ServerConfigurationValue::InterpolatedString(
                vec![
                    ServerConfigurationInterpolatedStringPart::String(files.path("")),
                    ServerConfigurationInterpolatedStringPart::Variable("request.host".to_owned()),
                    ServerConfigurationInterpolatedStringPart::String(extension.to_owned()),
                ],
                None,
            )
        };
        assert_eq!((cert, key), (files.path("app.crt"), files.path("app.key")));
        let upstream = credentials(Some(interpolated(".crt")), Some(interpolated(".key")));
        TlsFiles::load(&configuration("upstream", upstream.clone())).unwrap();

        let host = |name: &str| HashMap::from([("request.host".to_owned(), name.to_owned())]);
        assert!(
            client_credentials(&upstream, &host("app"))
                .unwrap()
                .is_some()
        );
        std::assert_matches!(
            client_credentials(&upstream, &host("other")),
            Err(TlsFileError::Read { directive: "cert", path, .. })
                if path == files.path("other.crt")
        );
    }

    // Requirement: a client cannot fill the memory with spellings of a path,
    // and neither those nor a changed file replace a credential in use.
    #[test]
    fn only_the_recently_used_files_of_requests_are_kept() {
        let files = Files::new();
        files.identity("app");
        files.identity("fixed");
        let interpolated = |extension: &str| {
            ServerConfigurationValue::InterpolatedString(
                vec![
                    ServerConfigurationInterpolatedStringPart::String(files.path("")),
                    ServerConfigurationInterpolatedStringPart::Variable("request.host".to_owned()),
                    ServerConfigurationInterpolatedStringPart::String(extension.to_owned()),
                ],
                None,
            )
        };
        let of_request = credentials(Some(interpolated(".crt")), Some(interpolated(".key")));
        let fixed = credentials(
            Some(text(&files.path("fixed.crt"))),
            Some(text(&files.path("fixed.key"))),
        );
        let loaded = TlsFiles::load(&configuration("upstream", fixed.clone())).unwrap();
        let loaded = RwLock::new(loaded);
        let request = |host: String| {
            let variables = HashMap::from([("request.host".to_owned(), host)]);
            client_credentials_from(&loaded, &of_request, &variables)
        };

        let in_use = request("app".to_owned()).unwrap();
        for depth in 1..=MAX_RECENT_FILES + 10 {
            request(format!("{}app", "./".repeat(depth))).unwrap();
            assert_eq!(request("app".to_owned()).unwrap(), in_use);
        }
        assert_eq!(loaded.read().credentials.recent.len(), MAX_RECENT_FILES);

        for name in ["app.crt", "app.key", "fixed.crt", "fixed.key"] {
            std::fs::remove_file(files.path(name)).unwrap();
        }
        assert_eq!(request("app".to_owned()).unwrap(), in_use);
        assert!(
            client_credentials_from(&loaded, &fixed, &HashMap::new())
                .unwrap()
                .is_some()
        );
        // The first spelling made way for the later ones.
        std::assert_matches!(
            request("./app".to_owned()),
            Err(TlsFileError::Read {
                directive: "cert",
                ..
            })
        );
    }

    // Requirement: a file that a request read before a reload is not used after
    // it, because the reload is how an operator replaces files.
    #[cfg(unix)]
    #[test]
    fn a_file_read_before_a_reload_is_not_kept() {
        let files = Files::new();
        let (cert, key) = files.identity("app");
        // Reading a FIFO waits for a writer, and so the reload comes first.
        let fifo = |name: &str| {
            let path = files.path(name);
            let made = std::process::Command::new("mkfifo").arg(&path).status();
            assert!(made.unwrap().success());
            path
        };
        let (slow_key, slow_ca) = (fifo("slow.key"), fifo("slow.crt"));
        let upstream = credentials(Some(text(&cert)), Some(text(&slow_key)));
        let proxy = block(vec![("ca", entry(vec![text(&slow_ca)], None))]);
        let in_use = RwLock::new(TlsFiles::default());

        std::thread::scope(|scope| {
            let request = scope.spawn(|| {
                let no_variables = HashMap::new();
                client_credentials_from(&in_use, &upstream, &no_variables)
                    .unwrap()
                    .unwrap();
                ca_bundle_from(&in_use, &proxy, &no_variables)
                    .unwrap()
                    .unwrap();
            });
            for (fifo, content) in [(&slow_key, &key), (&slow_ca, &cert)] {
                let content = std::fs::read(content).unwrap();
                // Opens once the request has opened it as well.
                let mut writer = std::fs::File::options().write(true).open(fifo).unwrap();
                TlsFiles::default().replace(&in_use);
                std::io::Write::write_all(&mut writer, &content).unwrap();
            }
            request.join().unwrap();
        });
        let in_use = in_use.into_inner();
        assert!(in_use.credentials.recent.is_empty());
        assert!(in_use.ca_bundles.recent.is_empty());
    }
}
