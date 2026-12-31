//! Keys for Encrypted Client Hello (RFC 9849) that are kept in a file.
//!
//! # Key file format
//!
//! The file has pairs of PEM blocks: a private key, and an `ECHCONFIG` block with
//! an `ECHConfigList` that has the config of the key. A file with one X25519 key is
//! what RFC 9934 describes. For X-Wing, there is no standard format that the
//! cryptography library could read, so its private key has a label of its own.
//!
//! The first key of each method is given to clients, in the order of the file. The
//! other keys only decrypt.
//!
//! # Security
//!
//! X25519 does not protect the names from a later decryption with a quantum
//! computer. RFC 9849 section 9 requires it, and browsers have nothing else yet.
//! Ferric uses it for nothing but this. Clients that know X-Wing take that.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use std::{fmt, fs, io};

use base64::Engine as _;
use base64::prelude::BASE64_STANDARD;
use ferric_core::config::validator::{ConfigurationValidationError, entry_span};
use ferric_core::config::{ServerConfigurationBlock, ServerConfigurationDirectiveEntry};
use rustls::crypto::hpke::{Hpke, HpkePrivateKey};
use rustls::server::{Acceptor, EchKey, EchKeys, ProvidesEchKeys};
use rustls_pki_types::{DnsName, EchConfigListBytes};

use crate::config::{last_entry, string_value, unset_variable};
use crate::key_file::{AbandonedLocks, create_key_file_once, write_key_file};

/// Clients pad shorter names to this length, so that the length of the message tells
/// less about the name.
const PADDED_NAME_LENGTH: u8 = 64;

/// How long a start or reload waits for another server that creates the file.
const PATIENCE: Duration = Duration::from_secs(5);

const CONFIG_LABEL: &str = "ECHCONFIG";

#[cfg(not(feature = "fips"))]
mod suites {
    use rustls::crypto::aws_lc_rs::hpke::{
        DH_KEM_X25519_HKDF_SHA256_AES_128, DH_KEM_X25519_HKDF_SHA256_AES_256,
        DH_KEM_X25519_HKDF_SHA256_CHACHA20_POLY1305, X_WING_HKDF_SHA256_AES_128,
        X_WING_HKDF_SHA256_AES_256, X_WING_HKDF_SHA256_CHACHA20_POLY1305,
    };
    use rustls::crypto::hpke::Hpke;

    pub(super) static X_WING: &[&dyn Hpke] = &[
        X_WING_HKDF_SHA256_AES_256,
        X_WING_HKDF_SHA256_CHACHA20_POLY1305,
        X_WING_HKDF_SHA256_AES_128,
    ];

    /// RFC 9849 section 9: the one with AES-128-GCM is mandatory.
    pub(super) static X25519: &[&dyn Hpke] = &[
        DH_KEM_X25519_HKDF_SHA256_AES_128,
        DH_KEM_X25519_HKDF_SHA256_CHACHA20_POLY1305,
        DH_KEM_X25519_HKDF_SHA256_AES_256,
    ];
}

/// A FIPS build refuses the directive, so there are no keys that need these.
#[cfg(feature = "fips")]
mod suites {
    use rustls::crypto::hpke::Hpke;

    pub(super) static X_WING: &[&dyn Hpke] = &[];
    pub(super) static X25519: &[&dyn Hpke] = &[];
}

/// How the names are encrypted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Method {
    /// The hybrid of ML-KEM-768 and X25519.
    XWing,
    X25519,
}

impl Method {
    /// The preferred one first.
    const ALL: [Self; 2] = [Self::XWing, Self::X25519];

    /// What a key can be used with.
    fn suites(self) -> &'static [&'static dyn Hpke] {
        match self {
            Self::XWing => suites::X_WING,
            Self::X25519 => suites::X25519,
        }
    }

    const fn private_key_label(self) -> &'static str {
        match self {
            // The ML-KEM key in the expanded format of FIPS 203, then the X25519 key.
            Self::XWing => "X-WING EXPANDED PRIVATE KEY",
            Self::X25519 => "PRIVATE KEY",
        }
    }

    fn from_private_key_label(label: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|method| method.private_key_label() == label)
    }

    fn encode_private_key(self, key: &HpkePrivateKey) -> Vec<u8> {
        match self {
            Self::XWing => key.secret_bytes().to_vec(),
            Self::X25519 => [PKCS8_X25519, key.secret_bytes()].concat(),
        }
    }

    fn decode_private_key(self, bytes: &[u8]) -> Option<HpkePrivateKey> {
        match self {
            Self::XWing => Some(bytes.to_vec().into()),
            Self::X25519 => bytes
                .strip_prefix(PKCS8_X25519)
                .filter(|key| key.len() == 32)
                .map(|key| key.to_vec().into()),
        }
    }
}

impl fmt::Display for Method {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::XWing => "X-Wing",
            Self::X25519 => "X25519",
        })
    }
}

/// The PKCS#8 encoding of an X25519 private key up to the 32 bytes of the key (RFC 8410
/// section 7).
const PKCS8_X25519: &[u8] = &[
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20,
];

/// A setting of `ech` that cannot be applied.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UnusableEch {
    /// This is a FIPS build.
    NotInFipsBuild,
    /// There is no value, several ones, or one that is not a host name.
    InvalidPublicName,
    NoFile,
    /// `file` has no value, several ones, an empty one or one that is not text.
    FileNotOnePath,
    VariableNotSet(String),
}

impl fmt::Display for UnusableEch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotInFipsBuild => f.write_str(
                "`ech` is not available in a FIPS build, because no FIPS module has the X25519 \
                 encryption that Encrypted Client Hello requires",
            ),
            Self::InvalidPublicName => f.write_str(
                "`ech` takes one host name, the public name that clients send in place of the \
                 real one",
            ),
            Self::NoFile => f.write_str("`ech` needs `file`, the path of the file with the keys"),
            Self::FileNotOnePath => f.write_str("`file` in `ech` takes one path that is not empty"),
            Self::VariableNotSet(variable) => {
                write!(f, "`ech` uses the variable `{variable}`, which is not set")
            }
        }
    }
}

impl std::error::Error for UnusableEch {}

/// The settings of the `ech` directive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EchSettings {
    public_name: DnsName<'static>,
    file: String,
}

impl EchSettings {
    /// `None` without `ech`.
    ///
    /// # Errors
    ///
    /// Returns an [`UnusableEch`] with its location.
    pub fn from_config(
        config: &ServerConfigurationBlock,
    ) -> Result<Option<Self>, ConfigurationValidationError> {
        let Some(entry) = last_entry(config, "ech") else {
            return Ok(None);
        };
        if cfg!(feature = "fips") {
            return Err(unusable(entry, UnusableEch::NotInFipsBuild));
        }
        let public_name = one_text(entry, UnusableEch::InvalidPublicName)?;
        let public_name = DnsName::try_from(public_name)
            .map_err(|_| unusable(entry, UnusableEch::InvalidPublicName))?
            .to_lowercase_owned();
        let file = entry
            .children
            .as_ref()
            .and_then(|block| last_entry(block, "file"))
            .ok_or_else(|| unusable(entry, UnusableEch::NoFile))?;
        let file = one_text(file, UnusableEch::FileNotOnePath)?;
        Ok(Some(Self { public_name, file }))
    }

    /// The name that clients send in the clear in place of the real one.
    #[must_use]
    pub fn public_name(&self) -> &str {
        self.public_name.as_ref()
    }

    /// The keys in the file. If the file does not exist, it is created with new keys.
    ///
    /// This can wait some seconds for another server that creates the file.
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be created or used, or if its keys are for
    /// another public name.
    pub fn load(&self) -> Result<StoredEchKeys, EchFileError> {
        self.load_within(PATIENCE).map_err(|problem| EchFileError {
            file: self.file.clone(),
            problem,
        })
    }

    fn load_within(&self, patience: Duration) -> Result<StoredEchKeys, FileProblem> {
        create_key_file_once(
            &self.file,
            "file with the keys for Encrypted Client Hello",
            &AbandonedLocks::default(),
            patience,
            || self.create(),
        )?;
        let keys = read_keys(&fs::read(&self.file)?)?;
        let keys = split_keys(keys)?;
        for name in keys.current.iter().map(EchKey::public_name) {
            if !name.as_ref().eq_ignore_ascii_case(self.public_name()) {
                return Err(FileProblem::OtherPublicName {
                    found: name.as_ref().to_owned(),
                    wanted: self.public_name().to_owned(),
                });
            }
        }
        let keys = EchKeys::new(keys.current, keys.previous)?;
        Ok(StoredEchKeys(Arc::new(keys)))
    }

    fn create(&self) -> io::Result<()> {
        ferric_core::log_info!(
            "Generating keys for Encrypted Client Hello at {}",
            self.file
        );
        let mut content = String::new();
        for (config_id, method) in new_config_ids()?.into_iter().zip(Method::ALL) {
            let key = EchKey::generate(
                config_id,
                self.public_name.clone(),
                PADDED_NAME_LENGTH,
                method.suites(),
            )
            .map_err(io::Error::other)?;
            content.push_str(&encode_key(method, &key));
        }
        write_key_file(Path::new(&self.file), content.as_bytes(), ".ech-keys-")
    }
}

fn unusable(
    entry: &ServerConfigurationDirectiveEntry,
    error: UnusableEch,
) -> ConfigurationValidationError {
    ConfigurationValidationError {
        inner: error.into(),
        span: entry_span(entry),
    }
}

/// The only value of `entry`, or else `error`.
fn one_text(
    entry: &ServerConfigurationDirectiveEntry,
    error: UnusableEch,
) -> Result<String, ConfigurationValidationError> {
    let [value] = entry.args.as_slice() else {
        return Err(unusable(entry, error));
    };
    if let Some(variable) = unset_variable(value) {
        let variable = variable.to_owned();
        return Err(unusable(entry, UnusableEch::VariableNotSet(variable)));
    }
    string_value(value)
        .filter(|text| !text.is_empty())
        .ok_or_else(|| unusable(entry, error))
}

/// Random identifiers (RFC 9849 section 10.4), which differ, so that the server tries only
/// one key for a client.
fn new_config_ids() -> io::Result<[u8; Method::ALL.len()]> {
    loop {
        let mut ids = [0; Method::ALL.len()];
        getrandom::fill(&mut ids).map_err(io::Error::other)?;
        let [first, second] = ids;
        if first != second {
            return Ok(ids);
        }
    }
}

fn encode_key(method: Method, key: &EchKey) -> String {
    let private_key = method.encode_private_key(key.private_key());
    let config = key.config_list().to_vec();
    [
        pem::Pem::new(method.private_key_label(), private_key),
        pem::Pem::new(CONFIG_LABEL, config),
    ]
    .iter()
    .map(|block| {
        let line_ending = pem::LineEnding::LF;
        pem::encode_config(block, pem::EncodeConfig::new().set_line_ending(line_ending))
    })
    .collect()
}

/// The keys of a key file, in its order.
fn read_keys(content: &[u8]) -> Result<Vec<(Method, EchKey)>, FileProblem> {
    let blocks = pem::parse_many(content).map_err(FileProblem::NotPem)?;
    let mut keys = Vec::new();
    let mut blocks = blocks.iter();
    while let Some(private_key) = blocks.next() {
        let method = Method::from_private_key_label(private_key.tag())
            .ok_or_else(|| FileProblem::UnexpectedBlock(private_key.tag().to_owned()))?;
        let config = blocks
            .next()
            .filter(|block| block.tag() == CONFIG_LABEL)
            .ok_or(FileProblem::KeyWithoutConfig(method))?;
        let private_key = method
            .decode_private_key(private_key.contents())
            .ok_or(FileProblem::OtherKindOfKey)?;
        let config_list = EchConfigListBytes::from(config.contents());
        let found = EchKey::from_config_list(&config_list, private_key, method.suites())?;
        keys.extend(found.into_iter().map(|key| (method, key)));
    }
    Ok(keys)
}

struct SplitKeys {
    /// The first of each method.
    current: Vec<EchKey>,
    previous: Vec<EchKey>,
}

fn split_keys(keys: Vec<(Method, EchKey)>) -> Result<SplitKeys, FileProblem> {
    let mut methods = Vec::new();
    let mut split = SplitKeys {
        current: Vec::new(),
        previous: Vec::new(),
    };
    for (method, key) in keys {
        if methods.contains(&method) {
            split.previous.push(key);
        } else {
            methods.push(method);
            split.current.push(key);
        }
    }
    if split.current.is_empty() {
        return Err(FileProblem::NoKeys);
    }
    Ok(split)
}

/// Why the file of `ech` cannot be used.
#[derive(Debug)]
pub struct EchFileError {
    file: String,
    problem: FileProblem,
}

#[derive(Debug)]
enum FileProblem {
    Io(io::Error),
    NotPem(pem::PemError),
    NoKeys,
    UnexpectedBlock(String),
    KeyWithoutConfig(Method),
    /// A PKCS#8 key that is not one for X25519.
    OtherKindOfKey,
    /// The TLS library refuses a key or its config.
    Unusable(rustls::Error),
    OtherPublicName {
        found: String,
        wanted: String,
    },
}

impl From<io::Error> for FileProblem {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<rustls::Error> for FileProblem {
    fn from(error: rustls::Error) -> Self {
        Self::Unusable(error)
    }
}

impl fmt::Display for FileProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => error.fmt(f),
            Self::NotPem(error) => error.fmt(f),
            Self::NoKeys => f.write_str("the file has no keys"),
            Self::UnexpectedBlock(label) => write!(
                f,
                "expected a private key for X25519 or X-Wing, but found a `{label}` block"
            ),
            Self::KeyWithoutConfig(method) => write!(
                f,
                "a private key for {method} has no `{CONFIG_LABEL}` block after it"
            ),
            Self::OtherKindOfKey => {
                f.write_str("a `PRIVATE KEY` block is not an X25519 key in PKCS#8 format")
            }
            Self::Unusable(error) => error.fmt(f),
            Self::OtherPublicName { found, wanted } => write!(
                f,
                "its keys are for the public name `{found}`, not for `{wanted}`. Use another \
                 file for the new name"
            ),
        }
    }
}

impl fmt::Display for EchFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Cannot use the file {} of `ech`: {}",
            self.file, self.problem
        )
    }
}

impl std::error::Error for EchFileError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match &self.problem {
            FileProblem::Io(error) => Some(error),
            FileProblem::NotPem(error) => Some(error),
            FileProblem::Unusable(error) => Some(error),
            FileProblem::NoKeys
            | FileProblem::UnexpectedBlock(_)
            | FileProblem::KeyWithoutConfig(_)
            | FileProblem::OtherKindOfKey
            | FileProblem::OtherPublicName { .. } => None,
        }
    }
}

/// The keys of a key file.
#[derive(Clone, Debug)]
pub struct StoredEchKeys(Arc<EchKeys>);

impl StoredEchKeys {
    /// The value of the `ech` parameter of an HTTPS record (RFC 9848 section 3).
    #[must_use]
    pub fn dns_parameter(&self) -> String {
        BASE64_STANDARD.encode(self.0.config_list())
    }
}

/// Reads a `ClientHello`, and decrypts it with `keys` if there are any.
#[must_use]
pub fn acceptor(keys: Option<&StoredEchKeys>) -> Acceptor {
    keys.map_or_else(Acceptor::default, |keys| {
        Acceptor::with_ech_keys(Arc::clone(&keys.0))
    })
}

impl ProvidesEchKeys for StoredEchKeys {
    fn ech_keys(&self) -> Option<Arc<EchKeys>> {
        Some(Arc::clone(&self.0))
    }
}

#[cfg(test)]
#[cfg(not(feature = "fips"))]
mod tests;
