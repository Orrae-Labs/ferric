//! TLS session ticket keys that are kept in a file, so that sessions resume
//! across server instances and configuration reloads.
//!
//! # Key file format
//!
//! The file consists of 80-byte records:
//! - 16 bytes: key name
//! - 32 bytes: AES-256-CBC key
//! - 32 bytes: HMAC-SHA256 key
//!
//! The key of the first record encrypts tickets, and every key that is kept
//! decrypts them. To rotate keys by hand, put a random record at the start of
//! the file, keep 1-2 older ones, and reload the configuration.
//!
//! # Security
//!
//! - Only the server user may read a key file (`chmod 600`).
//! - Keys must come from a cryptographically secure random generator.
//! - Key material must never be logged.

use aws_lc_rs::cipher::{
    AES_256, AES_CBC_IV_LEN, PaddedBlockDecryptingKey, PaddedBlockEncryptingKey, UnboundCipherKey,
};
use aws_lc_rs::hmac::{self, Key as HmacKey};
use aws_lc_rs::iv::FixedLength;
use rustls::server::ProducesTickets;
use rustls_pki_types::UnixTime;
use std::collections::HashSet;
use std::fs::TryLockError;
use std::hash::{Hash, Hasher};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, UNIX_EPOCH};
use std::{fmt, fs};

use parking_lot::{Mutex, RwLock, RwLockReadGuard};

use ferron_core::config::validator::{ConfigurationValidationError, entry_span};
use ferron_core::config::{
    ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationValue,
    parse_duration,
};

use crate::config::{first_entry, string_value, ticket_keys_enabled, unset_variable};

#[derive(Debug, Clone)]
pub struct TicketKeyRotationConfig {
    pub file: String,
    /// `None`: the keys are not rotated.
    pub rotation_interval: Option<Duration>,
    pub max_keys: usize,
}

impl TicketKeyRotationConfig {
    /// `None` without `ticket_keys`, and with `ticket_keys false`.
    ///
    /// # Errors
    ///
    /// Returns an [`UnusableTicketKeys`] with its location.
    pub fn from_config(
        config: &ServerConfigurationBlock,
    ) -> Result<Option<Self>, ConfigurationValidationError> {
        let Some(settings) = TicketKeySettings::from_config(config)? else {
            return Ok(None);
        };
        let max_keys = match settings.max_keys {
            0..=1 => {
                ferron_core::log_warn!(
                    "ticket_keys.max_keys={} is too small, using minimum of 2",
                    settings.max_keys
                );
                2
            }
            in_range @ 2..=MAX_TICKET_KEYS => in_range,
            _ => {
                ferron_core::log_warn!(
                    "ticket_keys.max_keys={} is too large, using maximum of 5",
                    settings.max_keys
                );
                MAX_TICKET_KEYS
            }
        };

        Ok(Some(Self {
            file: settings.file,
            rotation_interval: settings.auto_rotate.then_some(settings.rotation_interval),
            max_keys,
        }))
    }
}

/// The settings of `ticket_keys` as they are written.
struct TicketKeySettings {
    file: String,
    auto_rotate: bool,
    rotation_interval: Duration,
    /// At least 1.
    max_keys: usize,
}

impl TicketKeySettings {
    /// `None` without `ticket_keys`, and with `ticket_keys false`.
    fn from_config(
        config: &ServerConfigurationBlock,
    ) -> Result<Option<Self>, ConfigurationValidationError> {
        let Some(entry) =
            first_entry(config, "ticket_keys").filter(|entry| ticket_keys_enabled(entry))
        else {
            return Ok(None);
        };
        let file = entry.children.as_ref().and_then(|b| first_entry(b, "file"));
        let (Some(block), Some(file)) = (&entry.children, file) else {
            return Err(unusable(entry, UnusableTicketKeys::NoFile));
        };
        Ok(Some(Self {
            file: key_file(file).map_err(|error| unusable(file, error))?,
            auto_rotate: block.get_flag("auto_rotate"),
            rotation_interval: rotation_interval(block)?,
            max_keys: max_keys(block)?,
        }))
    }
}

/// Checks the settings of `ticket_keys` that [`TicketKeyRotationConfig`] needs.
///
/// # Errors
///
/// Returns an error if [`TicketKeyRotationConfig::from_config`] would.
pub fn validate_ticket_keys(
    config: &ServerConfigurationBlock,
) -> Result<(), ConfigurationValidationError> {
    TicketKeySettings::from_config(config).map(|_| ())
}

/// A setting of `ticket_keys` that cannot be applied. With a default in its
/// place, other servers and the next start would not have the same keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnusableTicketKeys {
    NoFile,
    /// `file` has no value, several ones, an empty one or one that is not text.
    FileNotOnePath,
    /// The value of `file` has a variable that is not set.
    FileWithUnsetVariable(String),
    IntervalNotADuration,
    IntervalTooShort,
    MaxKeysNotPositive,
}

impl fmt::Display for UnusableTicketKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoFile => f.write_str(
                "`ticket_keys` needs `file`, the path of the file with the keys. Without \
                 `ticket_keys`, Ferron uses random keys that it keeps in memory",
            ),
            Self::FileNotOnePath => {
                f.write_str("`file` in `ticket_keys` takes one path that is not empty")
            }
            Self::FileWithUnsetVariable(variable) => write!(
                f,
                "`file` in `ticket_keys` uses the variable `{variable}`, which is not set"
            ),
            Self::IntervalNotADuration => f.write_str(
                "`rotation_interval` in `ticket_keys` is not a duration. Use one value such as \
                 `12h` or `30m`, and set the variables that it uses",
            ),
            Self::IntervalTooShort => {
                f.write_str("`rotation_interval` in `ticket_keys` must be at least one second")
            }
            Self::MaxKeysNotPositive => f.write_str(
                "`max_keys` in `ticket_keys` takes one whole number from 2 to 5, the number of \
                 keys to keep",
            ),
        }
    }
}

impl std::error::Error for UnusableTicketKeys {}

fn unusable(
    entry: &ServerConfigurationDirectiveEntry,
    error: UnusableTicketKeys,
) -> ConfigurationValidationError {
    ConfigurationValidationError {
        inner: error.into(),
        span: entry_span(entry),
    }
}

fn key_file(entry: &ServerConfigurationDirectiveEntry) -> Result<String, UnusableTicketKeys> {
    let [value] = entry.args.as_slice() else {
        return Err(UnusableTicketKeys::FileNotOnePath);
    };
    if let Some(variable) = unset_variable(value) {
        let variable = variable.to_owned();
        return Err(UnusableTicketKeys::FileWithUnsetVariable(variable));
    }
    string_value(value)
        .filter(|path| !path.is_empty())
        .ok_or(UnusableTicketKeys::FileNotOnePath)
}

/// The `max_keys` of a `ticket_keys` block, or the default.
fn max_keys(ticket_keys: &ServerConfigurationBlock) -> Result<usize, ConfigurationValidationError> {
    let Some(entry) = first_entry(ticket_keys, "max_keys") else {
        return Ok(3);
    };
    let number = match entry.args.as_slice() {
        [value] => value.as_number().filter(|number| *number > 0),
        _ => None,
    };
    number
        .map(|number| usize::try_from(number).unwrap_or(usize::MAX))
        .ok_or_else(|| unusable(entry, UnusableTicketKeys::MaxKeysNotPositive))
}

/// The `rotation_interval` of a `ticket_keys` block, or the default.
pub(crate) fn rotation_interval(
    ticket_keys: &ServerConfigurationBlock,
) -> Result<Duration, ConfigurationValidationError> {
    let Some(entry) = first_entry(ticket_keys, "rotation_interval") else {
        return Ok(Duration::from_hours(12));
    };
    let interval = match entry.args.as_slice() {
        [value @ ServerConfigurationValue::InterpolatedString(..)] => {
            string_value(value).and_then(|text| parse_duration(&text).ok())
        }
        [value] => value.as_duration(),
        _ => None,
    };
    match interval {
        None => Err(unusable(entry, UnusableTicketKeys::IntervalNotADuration)),
        // Rotation times and ticket lifetimes are whole seconds.
        Some(interval) if interval < Duration::from_secs(1) => {
            Err(unusable(entry, UnusableTicketKeys::IntervalTooShort))
        }
        Some(interval) => Ok(interval),
    }
}

pub const TICKET_KEY_RECORD_SIZE: usize = 80;

/// Maximum number of ticket keys to load, matching the largest accepted
/// `max_keys` value.
///
/// Keys beyond this limit are ignored, with a warning logged.
pub const MAX_TICKET_KEYS: usize = 5;

/// 7 days in seconds, the longest ticket lifetime that a server may send
/// (RFC 8446 section 4.6.1). rustls sends the value of the ticketer unchanged.
const MAX_TICKET_LIFETIME: u32 = 604_800;

/// A random record from the system's cryptographically secure generator.
///
/// The result is key material: never log it.
///
/// # Example
///
/// ```
/// use ferron_tls::tickets::generate_ticket_key;
///
/// let key = generate_ticket_key().unwrap();
/// assert_eq!(key.len(), 80);
/// ```
///
/// # Errors
///
/// Returns an error if the system random number generator fails.
pub fn generate_ticket_key() -> std::io::Result<[u8; TICKET_KEY_RECORD_SIZE]> {
    let mut key = [0u8; TICKET_KEY_RECORD_SIZE];
    getrandom::fill(&mut key).map_err(std::io::Error::other)?;
    Ok(key)
}

/// Replaces the file with `num_keys` (clamped to 1..=5) random keys that, on
/// Unix, only the owner can read.
///
/// # Errors
///
/// Returns an error if the file or its parent directory cannot be created or
/// written, or if random key generation fails.
///
/// # Example
///
/// ```no_run
/// use ferron_tls::tickets::generate_initial_ticket_keys;
///
/// generate_initial_ticket_keys("/path/to/session_tickets.keys", 3)
///     .expect("Failed to generate ticket keys");
/// ```
pub fn generate_initial_ticket_keys(filename: &str, num_keys: usize) -> std::io::Result<()> {
    let num_keys = num_keys.clamp(1, 5);

    let mut data = Vec::with_capacity(num_keys * TICKET_KEY_RECORD_SIZE);
    for _ in 0..num_keys {
        let key = generate_ticket_key()?;
        data.extend_from_slice(&key);
    }

    write_key_file(Path::new(filename), &data)
}

/// Writes a temporary file and renames it to the target path, so that a crash
/// never leaves a partly written key file. On Unix, only the owner can read it.
///
/// # Errors
///
/// Returns an error if `keys` is empty or the file cannot be written.
pub fn persist_ticket_keys(filename: &str, keys: &[TicketKey]) -> std::io::Result<()> {
    if keys.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Cannot persist empty ticket keys",
        ));
    }

    let mut data = Vec::with_capacity(keys.len() * TICKET_KEY_RECORD_SIZE);
    for key in keys {
        data.extend_from_slice(&key.key_name);
        data.extend_from_slice(&key.aes_key);
        data.extend_from_slice(&key.hmac_key);
    }

    write_key_file(Path::new(filename), &data)
}

fn directory_of(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        Some(_) | None => Path::new("."),
    }
}

/// The file that `path` stands for, which is `path` itself unless it is a
/// symbolic link. The file does not have to exist.
fn link_target(path: &Path) -> std::io::Result<PathBuf> {
    // As many as Linux follows.
    const MAX_LINKS: usize = 40;

    let mut path = path.to_path_buf();
    for _ in 0..=MAX_LINKS {
        let Ok(target) = fs::read_link(&path) else {
            return Ok(path);
        };
        // A relative target starts at the directory of the link.
        path.pop();
        path.push(target);
    }
    Err(std::io::Error::other(
        "the TLS ticket key file has too many levels of symbolic links",
    ))
}

/// When the file was last written, as Unix time in seconds, or `now` if that is
/// unknown or in the future. The keys are as old as the file, not as the server
/// or its configuration.
fn written_at(filename: &str, now: u64) -> u64 {
    fs::metadata(filename)
        .and_then(|metadata| metadata.modified())
        .ok()
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map_or(now, |time| time.as_secs().min(now))
}

/// Takes the lock that everyone who rotates or creates the keys in `filename`
/// holds from reading the file until it is replaced. Dropping the result releases it.
///
/// The lock is on a file of its own, as the key file is a new one after each
/// rotation and network file systems cannot lock a directory.
fn lock_key_file(filename: &str) -> Result<fs::File, TryLockError> {
    let path = link_target(Path::new(filename)).map_err(TryLockError::Error)?;
    fs::create_dir_all(directory_of(&path)).map_err(TryLockError::Error)?;
    let mut path = path.into_os_string();
    path.push(".lock");
    let mut options = fs::OpenOptions::new();
    options.create(true).truncate(false).write(true);
    // Whoever can open the file can keep the keys from being rotated.
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let file = options.open(path).map_err(TryLockError::Error)?;
    file.try_lock()?;
    Ok(file)
}

/// The key files whose lock was not released in time during one start or reload.
/// Other hosts with the same file do not wait for it again.
#[derive(Default)]
pub(crate) struct AbandonedLocks(Mutex<HashSet<PathBuf>>);

/// Creates the key file with `num_keys` random keys, unless another instance
/// does so first.
///
/// # Errors
///
/// Returns an error if the file cannot be written, or if another instance holds
/// the lock on it for several seconds without creating it.
pub(crate) fn create_ticket_keys(
    filename: &str,
    num_keys: usize,
    abandoned: &AbandonedLocks,
) -> std::io::Result<()> {
    create_ticket_keys_within(filename, num_keys, abandoned, Duration::from_secs(5))
}

/// As [`create_ticket_keys`], but waits for the lock for `patience`.
fn create_ticket_keys_within(
    filename: &str,
    num_keys: usize,
    abandoned: &AbandonedLocks,
    patience: Duration,
) -> std::io::Result<()> {
    let path = link_target(Path::new(filename))?;
    let start = Instant::now();
    let _lock = loop {
        match lock_key_file(filename) {
            Ok(lock) => break Some(lock),
            // The file appears with all keys in it, so the lock no longer matters.
            Err(TryLockError::WouldBlock) if path.exists() => return Ok(()),
            Err(TryLockError::WouldBlock)
                if start.elapsed() < patience && !abandoned.0.lock().contains(&path) =>
            {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(TryLockError::WouldBlock) => {
                abandoned.0.lock().insert(path);
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!("another process holds the lock {filename}.lock"),
                ));
            }
            Err(TryLockError::Error(error)) => {
                ferron_core::log_warn!(
                    "Cannot lock the TLS session ticket key file {filename}: {error}. If another \
                     server creates it at the same time, the servers can have different keys"
                );
                break None;
            }
        }
    };
    if path.exists() {
        return Ok(());
    }
    ferron_core::log_info!("Generating initial ticket keys at {filename} ({num_keys} keys)");
    generate_initial_ticket_keys(filename, num_keys)
}

/// Replaces the file that `path` stands for with one that holds `data`. A
/// symbolic link stays, so that others who use its target get the keys too.
fn write_key_file(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let path = &link_target(path)?;
    let directory = directory_of(path);
    fs::create_dir_all(directory)?;

    // Several hosts and servers can write the same file at the same time, so
    // each writer has a temporary file of its own. On Unix, it is created with
    // mode 0600, so that nobody else can open it before the keys are in it.
    let mut file = tempfile::Builder::new()
        .prefix(".ticket-keys-")
        .suffix(".tmp")
        .tempfile_in(directory)?;
    file.write_all(data)?;
    file.as_file().sync_all()?;
    file.persist(path).map_err(|error| error.error)?;

    // Without this, a power failure can undo the rename. Not every platform and
    // file system can sync a directory.
    if let Ok(directory) = fs::File::open(directory) {
        directory.sync_all().ok();
    }
    Ok(())
}

/// Checks the size of a key file and returns the number of records in it. The
/// file permissions are not checked.
///
/// # Errors
///
/// Returns an error if:
/// - The metadata of the file cannot be read
/// - The file size is not a multiple of [`TICKET_KEY_RECORD_SIZE`]
/// - The file is empty (zero keys)
///
/// # Example
///
/// ```no_run
/// use ferron_tls::tickets::validate_ticket_keys_file;
///
/// let num_keys = validate_ticket_keys_file("/path/to/session_tickets.keys")
///     .expect("Failed to validate ticket keys file");
/// println!("File contains {} valid keys", num_keys);
/// ```
pub fn validate_ticket_keys_file(filename: &str) -> std::io::Result<usize> {
    let metadata = fs::metadata(filename)?;
    let file_size = metadata.len();

    if file_size == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "TLS ticket key file is empty",
        ));
    }

    if !file_size.is_multiple_of(TICKET_KEY_RECORD_SIZE as u64) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "TLS ticket key file size ({file_size}) is not a multiple of {TICKET_KEY_RECORD_SIZE} bytes"
            ),
        ));
    }

    let num_keys = usize::try_from(file_size / TICKET_KEY_RECORD_SIZE as u64).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("TLS ticket key file size ({file_size}) is too large"),
        )
    })?;

    if num_keys > MAX_TICKET_KEYS {
        ferron_core::log_warn!(
            "TLS ticket key file contains {} keys, but only the first {} will be used. \
             Consider removing older keys to avoid confusion.",
            num_keys,
            MAX_TICKET_KEYS
        );
    }

    Ok(num_keys)
}

/// The first [`MAX_TICKET_KEYS`] keys of a key file. Records whose name, AES key
/// or HMAC key is all zeros are not random, so they are skipped with a warning
/// and do not count.
///
/// The result is key material: never log it.
///
/// # Errors
///
/// Returns an error if:
/// - The file cannot be opened or read
/// - The file size is not a multiple of [`TICKET_KEY_RECORD_SIZE`]
/// - No key is left
pub fn load_ticket_keys(filename: &str) -> std::io::Result<Vec<TicketKey>> {
    let data = fs::read(filename)?;

    if data.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "TLS ticket key file is empty",
        ));
    }

    if !data.len().is_multiple_of(TICKET_KEY_RECORD_SIZE) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "TLS ticket key file size ({}) is not a multiple of {} bytes",
                data.len(),
                TICKET_KEY_RECORD_SIZE
            ),
        ));
    }

    let num_keys = data.len() / TICKET_KEY_RECORD_SIZE;

    if num_keys > MAX_TICKET_KEYS {
        ferron_core::log_warn!(
            "TLS ticket key file contains {} keys, but only the first {} will be used. \
             Consider removing older keys to avoid confusion.",
            num_keys,
            MAX_TICKET_KEYS
        );
    }

    let mut keys: Vec<TicketKey> = data
        .as_chunks::<TICKET_KEY_RECORD_SIZE>()
        .0
        .iter()
        .map(parse_ticket_key_record)
        .collect();
    keys.retain(TicketKey::is_filled);
    let skipped = num_keys - keys.len();
    if skipped > 0 {
        ferron_core::log_warn!(
            "Skipped {skipped} of {num_keys} TLS session ticket keys in {filename}, because their \
             name, AES key or HMAC key is all zeros. Replace them with random keys"
        );
    }
    keys.truncate(MAX_TICKET_KEYS);

    if keys.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "No valid ticket keys found in file",
        ));
    }

    Ok(keys)
}

const fn parse_ticket_key_record(record: &[u8; TICKET_KEY_RECORD_SIZE]) -> TicketKey {
    let mut key = TicketKey {
        key_name: [0; 16],
        aes_key: [0; 32],
        hmac_key: [0; 32],
    };
    let (key_name, secrets) = record.split_at(key.key_name.len());
    let (aes_key, hmac_key) = secrets.split_at(key.aes_key.len());
    key.key_name.copy_from_slice(key_name);
    key.aes_key.copy_from_slice(aes_key);
    key.hmac_key.copy_from_slice(hmac_key);
    key
}

#[derive(Clone, Hash)]
pub struct TicketKey {
    pub key_name: [u8; 16],
    pub aes_key: [u8; 32],
    pub hmac_key: [u8; 32],
}

impl TicketKey {
    /// Whether no part of the record is all zeros, as in a file that was
    /// allocated but not written.
    fn is_filled(&self) -> bool {
        [&self.key_name[..], &self.aes_key, &self.hmac_key]
            .into_iter()
            .all(|part| part.iter().any(|&byte| byte != 0))
    }

    /// The same value for the same keys. Only for comparisons within one
    /// process.
    fn hash_all(keys: &[Self]) -> u64 {
        let mut hasher = std::hash::DefaultHasher::default();
        keys.hash(&mut hasher);
        hasher.finish()
    }
}

impl fmt::Debug for TicketKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TicketKey")
            .field("key_name", &self.key_name)
            .finish_non_exhaustive()
    }
}

/// Encrypts and decrypts tickets with one key.
///
/// A ticket is a random IV (16 bytes), the AES-256-CBC ciphertext with PKCS#7
/// padding, and an HMAC-SHA256 tag (32 bytes) over both. Unlike the format
/// recommended in RFC 5077, it does not name its key.
struct CustomTicketEncryptor {
    encryption: PaddedBlockEncryptingKey,
    decryption: PaddedBlockDecryptingKey,
    authentication: HmacKey,
}

impl CustomTicketEncryptor {
    fn new(key: &TicketKey) -> Result<Self, aws_lc_rs::error::Unspecified> {
        let aes_unbound = UnboundCipherKey::new(&AES_256, &key.aes_key)?;
        let encryption = PaddedBlockEncryptingKey::cbc_pkcs7(aes_unbound)?;

        let aes_unbound = UnboundCipherKey::new(&AES_256, &key.aes_key)?;
        let decryption = PaddedBlockDecryptingKey::cbc_pkcs7(aes_unbound)?;

        let authentication = HmacKey::new(hmac::HMAC_SHA256, &key.hmac_key);

        Ok(Self {
            encryption,
            decryption,
            authentication,
        })
    }

    fn encrypt(&self, plaintext: &[u8]) -> Option<Vec<u8>> {
        let mut in_out = plaintext.to_vec();

        let decrypt_ctx = self.encryption.encrypt(&mut in_out).ok()?;

        let iv: &[u8] = (&decrypt_ctx).try_into().ok()?;

        let mut ticket = iv.to_vec();
        ticket.extend_from_slice(&in_out);

        let tag = hmac::sign(&self.authentication, &ticket);
        ticket.extend_from_slice(tag.as_ref());

        Some(ticket)
    }

    fn decrypt(&self, ticket: &[u8]) -> Option<Vec<u8>> {
        let (authenticated, hmac_received) = ticket.split_last_chunk::<32>()?;
        let (iv, ciphertext) = authenticated.split_first_chunk::<AES_CBC_IV_LEN>()?;

        hmac::verify(&self.authentication, authenticated, hmac_received).ok()?;

        let mut plaintext = ciphertext.to_vec();
        let decrypt_ctx = aws_lc_rs::cipher::DecryptionContext::Iv128(FixedLength::from(*iv));
        let decrypted = self.decryption.decrypt(&mut plaintext, decrypt_ctx).ok()?;

        Some(decrypted.to_vec())
    }
}

struct TicketRotatorState {
    current: CustomTicketEncryptor,
    /// Newest first; these only decrypt.
    previous: Vec<CustomTicketEncryptor>,
    /// When `current` was put into the key file, as Unix time in seconds.
    current_since: u64,
    /// The keys last read from or written to the key file, to notice that
    /// another instance rotated them.
    stek_hash: u64,
}

/// Why a [`TicketKeyRotator`] cannot be created.
#[derive(Debug)]
pub enum TicketKeyError {
    NoKeys,
    /// The cryptography library refused a key.
    UnusableKey(aws_lc_rs::error::Unspecified),
}

impl fmt::Display for TicketKeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoKeys => f.write_str("At least one ticket key is required"),
            Self::UnusableKey(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for TicketKeyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::NoKeys => None,
            Self::UnusableKey(error) => error.source(),
        }
    }
}

/// A rotation that is due while another instance holds the lock on the key file.
#[derive(Debug)]
struct Delay {
    /// When the rotation was first put off, as Unix time in seconds.
    since: u64,
    is_reported: bool,
}

impl Delay {
    /// Logs a warning, once, when the rotation has waited for more than another
    /// `interval`. A lock is held for much less, unless its owner hangs or a
    /// file server has kept the lock of a server that is gone.
    fn report_if_long(&mut self, now: u64, interval: u32, key_file: &str) {
        if self.is_reported || now <= self.since.saturating_add(u64::from(interval)) {
            return;
        }
        self.is_reported = true;
        ferron_core::log_warn!(
            "The TLS session ticket keys have not been rotated for more than two intervals, \
             because another process holds the lock on the file next to {key_file} with `.lock` \
             at the end. Until it releases the lock, the old keys stay in use"
        );
    }
}

/// What a rotation did.
#[derive(Debug)]
enum Rotation {
    /// Another instance had rotated the keys in the file.
    Reloaded,
    /// Another instance is changing the file. The next ticket operation tries
    /// again.
    PutOff,
    /// The file has the new key. If it could not be locked, for the reason
    /// given, another instance can have replaced it at the same time.
    Saved { unlocked: Option<std::io::Error> },
    /// Only this instance has the new key, as the file cannot be read or
    /// written.
    InMemoryOnly(std::io::Error),
}

impl Rotation {
    fn log(&self, key_file: &str) {
        match self {
            Self::Reloaded => ferron_core::log_info!(
                "TLS session ticket keys already rotated, keys reloaded successfully"
            ),
            Self::PutOff => {}
            Self::Saved { unlocked: None } => {
                ferron_core::log_info!("TLS session ticket keys rotated successfully");
            }
            Self::Saved {
                unlocked: Some(error),
            } => ferron_core::log_warn!(
                "Rotated the TLS session ticket keys without a lock on the key file {key_file}: \
                 {error}. If another server rotates the keys in it at the same time, one of the \
                 new keys is lost"
            ),
            Self::InMemoryOnly(error) => ferron_core::log_warn!(
                "Rotated the TLS session ticket keys only in memory, because the key file \
                 {key_file} cannot be updated: {error}. After a restart and on other servers that \
                 share the file, sessions with the new key cannot be resumed"
            ),
        }
    }
}

/// A ticketer whose keys are in a file that several instances can share, and
/// are rotated at a fixed interval.
///
/// # Rotation Behavior
///
/// - Once `rotation_interval` seconds have passed, the next ticket operation
///   generates a new key
/// - The current key becomes the newest previous key (still valid for decryption)
/// - The new key becomes current (used for encryption)
/// - Up to `max_keys - 1` previous keys are kept, so old tickets remain valid
///   for `(max_keys - 1)` × `rotation_interval`
pub struct TicketKeyRotator {
    state: RwLock<TicketRotatorState>,
    /// Held by the thread that rotates, from the check of the interval until
    /// the key file and `state` have the new key. The content is about the
    /// rotation that is put off, if there is one.
    rotating: Mutex<Option<Delay>>,
    /// In seconds. `None`: the keys are not rotated.
    rotation_interval: Option<u32>,
    key_file: String,
    /// Most keys kept, in memory and in the key file (current plus previous)
    max_keys: usize,
}

impl TicketKeyRotator {
    /// The first of `keys` encrypts, and the first `max_keys` of them decrypt.
    /// Without a `rotation_interval`, the keys stay as they are. A `max_keys`
    /// below 2 is raised to 2.
    ///
    /// # Errors
    ///
    /// Returns an error if `keys` is empty or a key cannot be used to build an
    /// AES or HMAC key.
    pub fn new(
        keys: &[TicketKey],
        rotation_interval: Option<std::time::Duration>,
        key_file: String,
        max_keys: usize,
    ) -> Result<Self, TicketKeyError> {
        let max_keys = max_keys.max(2);
        let [first_key, other_keys @ ..] = keys else {
            return Err(TicketKeyError::NoKeys);
        };

        let lifetime = rotation_interval.map(|d| u32::try_from(d.as_secs()).unwrap_or(u32::MAX));

        let current = CustomTicketEncryptor::new(first_key).map_err(TicketKeyError::UnusableKey)?;

        // The keys after the first decrypt older tickets.
        let previous = other_keys
            .iter()
            .take(max_keys.saturating_sub(1))
            .map(CustomTicketEncryptor::new)
            .collect::<Result<Vec<_>, _>>()
            .map_err(TicketKeyError::UnusableKey)?;

        let state = TicketRotatorState {
            current,
            previous,
            current_since: written_at(&key_file, UnixTime::now().as_secs()),
            stek_hash: TicketKey::hash_all(keys),
        };

        Ok(Self {
            state: RwLock::new(state),
            rotating: Mutex::new(None),
            rotation_interval: lifetime,
            key_file,
            max_keys,
        })
    }

    /// `now` is Unix time in seconds.
    fn is_rotation_due(&self, state: &TicketRotatorState, now: u64) -> bool {
        self.rotation_interval
            .is_some_and(|interval| now > state.current_since.saturating_add(u64::from(interval)))
    }

    /// The keys to use at `now`, rotated first if the interval has passed.
    fn maybe_roll(&self, now: UnixTime) -> Option<RwLockReadGuard<'_, TicketRotatorState>> {
        let now = now.as_secs();

        {
            let read = self.state.read();
            if !self.is_rotation_due(&read, now) {
                return Some(read);
            }
        }

        // Other threads go on with the current keys, rather than wait for the
        // disk or replace the key that this one writes to the file.
        if let Some(mut delay) = self.rotating.try_lock() {
            let is_due = self.is_rotation_due(&self.state.read(), now);
            if is_due && let Some(interval) = self.rotation_interval {
                let rotation = self.rotate(now)?;
                match rotation {
                    Rotation::PutOff => delay
                        .get_or_insert(Delay {
                            since: now,
                            is_reported: false,
                        })
                        .report_if_long(now, interval, &self.key_file),
                    done @ (Rotation::Reloaded
                    | Rotation::Saved { .. }
                    | Rotation::InMemoryOnly(_)) => {
                        *delay = None;
                        done.log(&self.key_file);
                    }
                }
            }
        }
        Some(self.state.read())
    }

    /// Takes the keys of the file if another instance has rotated them, or else
    /// adds a new one. The caller holds `rotating`.
    fn rotate(&self, now: u64) -> Option<Rotation> {
        // Held until the file is replaced. To wait for it would hold up a
        // handshake.
        let (_lock, unlocked) = match lock_key_file(&self.key_file) {
            Ok(lock) => (Some(lock), None),
            Err(TryLockError::WouldBlock) => return Some(Rotation::PutOff),
            // Not every file system has locks, and old keys are the greater risk.
            Err(TryLockError::Error(error)) => (None, Some(error)),
        };
        let existing_keys = load_ticket_keys(&self.key_file);
        if let Ok(existing_keys) = &existing_keys {
            let stek_hash = TicketKey::hash_all(existing_keys);
            if let [first_key, older_keys @ ..] = existing_keys.as_slice()
                && self.state.read().stek_hash != stek_hash
            {
                let current = CustomTicketEncryptor::new(first_key).ok()?;
                let previous = older_keys
                    .iter()
                    .take(self.max_keys.saturating_sub(1))
                    .map(CustomTicketEncryptor::new)
                    .collect::<Result<Vec<_>, _>>()
                    .ok()?;
                let mut state = TicketRotatorState {
                    current,
                    previous,
                    current_since: written_at(&self.key_file, now),
                    stek_hash,
                };
                // Another instance rotates these keys, so if they look overdue,
                // the clock of the file server is likely behind.
                if self.is_rotation_due(&state, now) {
                    state.current_since = now;
                }
                *self.state.write() = state;
                return Some(Rotation::Reloaded);
            }
        }

        // The new key is generated and written to the file outside the lock.
        let new_key = generate_ticket_key().ok()?;
        let new_ticket_key = parse_ticket_key_record(&new_key);

        let new_encryptor = CustomTicketEncryptor::new(&new_ticket_key).ok()?;

        // The new key still serves this instance if it cannot be saved.
        let saved_hash = match existing_keys {
            Ok(keys) => Ok(keys),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            // Whoever wrote this file can still repair it.
            Err(error) => Err(error),
        }
        .and_then(|mut keys| {
            keys.insert(0, new_ticket_key);
            keys.truncate(self.max_keys);
            persist_ticket_keys(&self.key_file, &keys)?;
            Ok(TicketKey::hash_all(&keys))
        });

        let mut write = self.state.write();
        let old_current = std::mem::replace(&mut write.current, new_encryptor);
        write.previous.insert(0, old_current);
        write.previous.truncate(self.max_keys.saturating_sub(1));
        write.current_since = now;
        // Record the file as this instance wrote it, so the next rotation doesn't mistake its own
        // write for a rotation by another instance.
        let rotation = match saved_hash {
            Ok(hash) => {
                write.stek_hash = hash;
                Rotation::Saved { unlocked }
            }
            Err(error) => Rotation::InMemoryOnly(error),
        };
        drop(write);
        Some(rotation)
    }
}

impl ProducesTickets for TicketKeyRotator {
    fn enabled(&self) -> bool {
        true
    }

    /// Returns the ticket lifetime in seconds: `(max_keys - 1)` rotation intervals,
    /// but at most 7 days.
    ///
    /// A ticket issued just before a rotation stays decryptable while its key
    /// is one of the `max_keys - 1` previous keys.
    fn lifetime(&self) -> u32 {
        let previous_keys = u32::try_from(self.max_keys.saturating_sub(1)).unwrap_or(u32::MAX);
        self.rotation_interval
            .map_or(MAX_TICKET_LIFETIME, |interval| {
                interval
                    .saturating_mul(previous_keys)
                    .min(MAX_TICKET_LIFETIME)
            })
    }

    fn encrypt(&self, message: &[u8]) -> Option<Vec<u8>> {
        self.maybe_roll(UnixTime::now())?.current.encrypt(message)
    }

    fn decrypt(&self, ciphertext: &[u8]) -> Option<Vec<u8>> {
        let state = self.maybe_roll(UnixTime::now())?;

        state.current.decrypt(ciphertext).or_else(|| {
            state
                .previous
                .iter()
                .find_map(|previous| previous.decrypt(ciphertext))
        })
    }
}

impl fmt::Debug for TicketKeyRotator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TicketKeyRotator")
            .field("rotation_interval", &self.rotation_interval)
            .field("key_file", &self.key_file)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod client_auth_tests;
#[cfg(test)]
mod tests;
