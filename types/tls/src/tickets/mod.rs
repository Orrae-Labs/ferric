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
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::io::Write;
use std::path::Path;
use std::time::Duration;
use std::{fmt, fs};

use parking_lot::{RwLock, RwLockReadGuard};

use ferron_core::config::ServerConfigurationBlock;

mod client_auth;
pub(crate) use client_auth::ClientAuthTicketer;

#[derive(Debug, Clone)]
pub struct TicketKeyRotationConfig {
    pub file: String,
    pub auto_rotate: bool,
    pub rotation_interval: Duration,
    pub max_keys: usize,
}

impl Default for TicketKeyRotationConfig {
    fn default() -> Self {
        Self {
            file: String::new(),
            auto_rotate: false,
            rotation_interval: Duration::from_hours(12),
            max_keys: 3,
        }
    }
}

impl TicketKeyRotationConfig {
    #[must_use]
    pub fn from_config(config: &ServerConfigurationBlock) -> Option<Self> {
        let ticket_keys_directive = config.directives.get("ticket_keys")?;
        let ticket_keys_entry = ticket_keys_directive.first()?;
        let ticket_keys_block = ticket_keys_entry.children.as_ref()?;

        let file = ticket_keys_block
            .get_value("file")
            .and_then(|v| v.as_string_with_interpolations(&HashMap::new()))?;

        let auto_rotate = ticket_keys_block.get_flag("auto_rotate");

        let rotation_interval = ticket_keys_block
            .get_value("rotation_interval")
            .and_then(ferron_core::config::ServerConfigurationValue::as_duration)
            .unwrap_or(Duration::from_hours(12));

        let max_keys = ticket_keys_block
            .get_value("max_keys")
            .and_then(ferron_core::config::ServerConfigurationValue::as_number)
            .map_or(3, |n| {
                if n < 2 {
                    ferron_core::log_warn!(
                        "ticket_keys.max_keys={} is too small, using minimum of 2",
                        n
                    );
                    2
                } else if n > 5 {
                    ferron_core::log_warn!(
                        "ticket_keys.max_keys={} is too large, using maximum of 5",
                        n
                    );
                    5
                } else {
                    // `n` is in 2..=5 here, so the conversion cannot fail.
                    usize::try_from(n).unwrap_or(3)
                }
            });

        Some(Self {
            file,
            auto_rotate,
            rotation_interval,
            max_keys,
        })
    }
}

pub const TICKET_KEY_RECORD_SIZE: usize = 80;

/// Maximum number of ticket keys to load, matching the largest accepted
/// `max_keys` value.
///
/// Keys beyond this limit are ignored, with a warning logged.
pub const MAX_TICKET_KEYS: usize = 5;

/// The key name, AES key and HMAC key of a record.
pub type TicketKeyComponents = ([u8; 16], [u8; 32], [u8; 32]);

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

    let path = Path::new(filename);

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }

    let mut data = Vec::with_capacity(num_keys * TICKET_KEY_RECORD_SIZE);
    for _ in 0..num_keys {
        let key = generate_ticket_key()?;
        data.extend_from_slice(&key);
    }

    let tmp_path = path.with_extension("keys.tmp");
    {
        let mut file = fs::File::create(&tmp_path)?;

        // Set restrictive permissions on Unix before writing (to prevent compromise
        // by the unprivileged)
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = file.metadata()?.permissions();
            perms.set_mode(0o600);
            file.set_permissions(perms)?;
        }

        file.write_all(&data)?;
        file.sync_all()?;
    }

    fs::rename(&tmp_path, path)?;

    // Sync parent directory to ensure rename is persisted
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        let parent_dir = fs::File::open(parent)?;
        parent_dir.sync_all().ok(); // Ignore errors on some filesystems
    }

    Ok(())
}

/// Writes a temporary file and renames it to the target path, so that a crash
/// never leaves a partly written key file. On Unix, only the owner can read it.
///
/// # Errors
///
/// Returns an error if `keys` is empty or the file cannot be written.
pub fn persist_ticket_keys(filename: &str, keys: &[TicketKeyComponents]) -> std::io::Result<()> {
    if keys.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Cannot persist empty ticket keys",
        ));
    }

    let path = Path::new(filename);

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }

    let mut data = Vec::with_capacity(keys.len() * TICKET_KEY_RECORD_SIZE);
    for (key_name, aes_key, hmac_key) in keys {
        data.extend_from_slice(key_name);
        data.extend_from_slice(aes_key);
        data.extend_from_slice(hmac_key);
    }

    let tmp_path = path.with_extension("keys.tmp");
    {
        let mut file = fs::File::create(&tmp_path)?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = file.metadata()?.permissions();
            perms.set_mode(0o600);
            file.set_permissions(perms)?;
        }

        file.write_all(&data)?;
        file.sync_all()?;
    }

    fs::rename(&tmp_path, path)?;

    if let Some(parent) = path.parent() {
        let parent_dir = fs::File::open(parent)?;
        parent_dir.sync_all().ok();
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

    if num_keys == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "TLS ticket key file contains no keys",
        ));
    }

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

/// The first [`MAX_TICKET_KEYS`] keys of a key file, not counting records with
/// an all-zero name, which are skipped.
///
/// The result is key material: never log it.
///
/// # Errors
///
/// Returns an error if:
/// - The file cannot be opened or read
/// - The file size is not a multiple of [`TICKET_KEY_RECORD_SIZE`]
/// - No key is left
pub fn load_ticket_keys(filename: &str) -> std::io::Result<Vec<TicketKeyComponents>> {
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

    if num_keys == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "TLS ticket key file contains no keys",
        ));
    }

    if num_keys > MAX_TICKET_KEYS {
        ferron_core::log_warn!(
            "TLS ticket key file contains {} keys, but only the first {} will be used. \
             Consider removing older keys to avoid confusion.",
            num_keys,
            MAX_TICKET_KEYS
        );
    }

    let mut keys = Vec::new();
    for (i, chunk) in data
        .as_chunks::<TICKET_KEY_RECORD_SIZE>()
        .0
        .iter()
        .enumerate()
    {
        if keys.len() >= MAX_TICKET_KEYS {
            break;
        }

        let key = parse_ticket_key_record(chunk, i)?;

        if key.0.iter().all(|&b| b == 0) {
            continue;
        }

        keys.push(key);
    }

    if keys.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "No valid ticket keys found in file",
        ));
    }

    Ok(keys)
}

/// `index` is the position of the record in the file, for error messages.
fn parse_ticket_key_record(
    data: &[u8],
    index: usize,
) -> std::io::Result<([u8; 16], [u8; 32], [u8; 32])> {
    if data.len() != TICKET_KEY_RECORD_SIZE {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "Ticket key record {} is {} bytes, expected {} bytes",
                index,
                data.len(),
                TICKET_KEY_RECORD_SIZE
            ),
        ));
    }

    let too_short = || {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("Ticket key record {index} is truncated"),
        )
    };
    let (key_name, rest) = data.split_first_chunk::<16>().ok_or_else(too_short)?;
    let (aes_key, rest) = rest.split_first_chunk::<32>().ok_or_else(too_short)?;
    let (hmac_key, _) = rest.split_first_chunk::<32>().ok_or_else(too_short)?;

    Ok((*key_name, *aes_key, *hmac_key))
}

#[derive(Clone, Hash)]
pub struct TicketKey {
    pub key_name: [u8; 16],
    pub aes_key: [u8; 32],
    pub hmac_key: [u8; 32],
}

impl TicketKey {
    #[must_use]
    pub const fn new(key_name: [u8; 16], aes_key: [u8; 32], hmac_key: [u8; 32]) -> Self {
        Self {
            key_name,
            aes_key,
            hmac_key,
        }
    }
}

impl fmt::Debug for TicketKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TicketKey")
            .field("key_name", &self.key_name)
            .finish_non_exhaustive()
    }
}

impl From<TicketKeyComponents> for TicketKey {
    fn from(value: TicketKeyComponents) -> Self {
        Self {
            key_name: value.0,
            aes_key: value.1,
            hmac_key: value.2,
        }
    }
}

/// A single ticket encryptor using a specific key.
///
/// Implements RFC 5077 ticket format:
/// - Encryption: AES-256-CBC with PKCS#7 padding
/// - Authentication: HMAC-SHA256
/// - Ticket structure: IV (16B) || Ciphertext || HMAC (32B)
struct CustomTicketEncryptor {
    encrypt_key: PaddedBlockEncryptingKey,
    decrypt_key: PaddedBlockDecryptingKey,
    hmac_key: HmacKey,
    /// Key name (sent in clear with tickets)
    _key_name: [u8; 16],
}

impl CustomTicketEncryptor {
    fn new(key: &TicketKey) -> Result<Self, aws_lc_rs::error::Unspecified> {
        let aes_unbound = UnboundCipherKey::new(&AES_256, &key.aes_key)?;
        let encrypt_key = PaddedBlockEncryptingKey::cbc_pkcs7(aes_unbound)?;

        let aes_unbound = UnboundCipherKey::new(&AES_256, &key.aes_key)?;
        let decrypt_key = PaddedBlockDecryptingKey::cbc_pkcs7(aes_unbound)?;

        let hmac_key = HmacKey::new(hmac::HMAC_SHA256, &key.hmac_key);

        Ok(Self {
            encrypt_key,
            decrypt_key,
            hmac_key,
            _key_name: key.key_name,
        })
    }

    fn encrypt(&self, plaintext: &[u8]) -> Option<Vec<u8>> {
        let mut in_out = plaintext.to_vec();

        let decrypt_ctx = self.encrypt_key.encrypt(&mut in_out).ok()?;

        let iv: &[u8] = (&decrypt_ctx).try_into().ok()?;

        let mut ticket = iv.to_vec();
        ticket.extend_from_slice(&in_out);

        let hmac = hmac::sign(&self.hmac_key, &ticket);
        ticket.extend_from_slice(hmac.as_ref());

        Some(ticket)
    }

    fn decrypt(&self, ticket: &[u8]) -> Option<Vec<u8>> {
        let (authenticated, hmac_received) = ticket.split_last_chunk::<32>()?;
        let (iv, ciphertext) = authenticated.split_first_chunk::<AES_CBC_IV_LEN>()?;

        hmac::verify(&self.hmac_key, authenticated, hmac_received).ok()?;

        let mut plaintext = ciphertext.to_vec();
        let decrypt_ctx = aws_lc_rs::cipher::DecryptionContext::Iv128(FixedLength::from(*iv));
        let decrypted = self.decrypt_key.decrypt(&mut plaintext, decrypt_ctx).ok()?;

        Some(decrypted.to_vec())
    }
}

struct TicketRotatorState {
    current: CustomTicketEncryptor,
    /// Newest first; these only decrypt.
    previous: Vec<CustomTicketEncryptor>,
    /// Unix time in seconds. `None`: the keys are not rotated.
    next_switch_time: Option<u64>,
    /// The keys last read from or written to the key file, to notice that
    /// another instance rotated them.
    stek_hash: u64,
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
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let max_keys = max_keys.max(2);
        let [first_key, other_keys @ ..] = keys else {
            return Err("At least one ticket key is required".into());
        };
        let mut hasher = std::hash::DefaultHasher::default();
        keys.hash(&mut hasher);
        let keys_hash = hasher.finish();

        let lifetime = rotation_interval.map(|d| u32::try_from(d.as_secs()).unwrap_or(u32::MAX));

        let current = CustomTicketEncryptor::new(first_key)?;

        // The keys after the first decrypt older tickets.
        let previous = other_keys
            .iter()
            .take(max_keys.saturating_sub(1))
            .map(CustomTicketEncryptor::new)
            .collect::<Result<Vec<_>, _>>()?;

        let state = TicketRotatorState {
            current,
            previous,
            next_switch_time: lifetime
                .map(|l| UnixTime::now().as_secs().saturating_add(u64::from(l))),
            stek_hash: keys_hash,
        };

        Ok(Self {
            state: RwLock::new(state),
            rotation_interval: lifetime,
            key_file,
            max_keys,
        })
    }

    /// The keys to use at `now`, rotated first if the interval has passed.
    fn maybe_roll(&self, now: UnixTime) -> Option<RwLockReadGuard<'_, TicketRotatorState>> {
        let now = now.as_secs();

        {
            let read = self.state.read();
            if read.next_switch_time.is_none_or(|t| now <= t) {
                return Some(read);
            }
        }

        let existing_keys = load_ticket_keys(&self.key_file);
        if let Ok(existing_keys) = &existing_keys {
            let ticket_keys: Vec<TicketKey> =
                existing_keys.iter().map(|v| v.to_owned().into()).collect();
            let mut hasher = std::hash::DefaultHasher::default();
            existing_keys.hash(&mut hasher);
            let stek_hash = hasher.finish();
            if let [first_key, older_keys @ ..] = ticket_keys.as_slice() {
                let state = self.state.read();
                if state.stek_hash != stek_hash {
                    // Seems already rotated, reload it...
                    let new_encryptor = CustomTicketEncryptor::new(first_key).ok()?;
                    let older_encryptors = older_keys
                        .iter()
                        .take(self.max_keys.saturating_sub(1))
                        .map(CustomTicketEncryptor::new)
                        .collect::<Result<Vec<_>, _>>()
                        .ok()?;
                    drop(state);
                    let mut write = self.state.write();

                    // Double-check time (another thread might have rotated)
                    if write.next_switch_time.is_none_or(|t| now <= t) {
                        drop(write);
                        return Some(self.state.read());
                    }

                    // Take the keys as the other instance wrote them.
                    write.current = new_encryptor;
                    write.previous = older_encryptors;
                    write.next_switch_time = self
                        .rotation_interval
                        .map(|interval| now.saturating_add(u64::from(interval)));
                    write.stek_hash = stek_hash;

                    ferron_core::log_info!(
                        "TLS session ticket keys already rotated, \
                        keys reloaded successfully"
                    );

                    drop(write);
                    return Some(self.state.read());
                }
            }
        }

        // The new key is generated and written to the file outside the lock.
        let new_key = generate_ticket_key().ok()?;
        let (key_name, aes_key, hmac_key) = parse_ticket_key_record(&new_key, 0).ok()?;
        let new_ticket_key = TicketKey::new(key_name, aes_key, hmac_key);

        let new_encryptor = CustomTicketEncryptor::new(&new_ticket_key).ok()?;

        let mut persisted_hash = None;
        if let Ok(mut existing_keys) = existing_keys {
            existing_keys.insert(
                0,
                (
                    new_ticket_key.key_name,
                    new_ticket_key.aes_key,
                    new_ticket_key.hmac_key,
                ),
            );
            existing_keys.truncate(self.max_keys);

            // Don't fail rotation if the file write fails; the new key still
            // serves this instance.
            match persist_ticket_keys(&self.key_file, &existing_keys) {
                Ok(()) => {
                    let mut hasher = std::hash::DefaultHasher::default();
                    existing_keys.hash(&mut hasher);
                    persisted_hash = Some(hasher.finish());
                }
                Err(error) => ferron_core::log_warn!(
                    "Failed to persist rotated TLS session ticket keys: {error}"
                ),
            }
        }

        let mut write = self.state.write();

        // Double-check time (another thread might have rotated)
        if write.next_switch_time.is_none_or(|t| now <= t) {
            drop(write);
            return Some(self.state.read());
        }

        let old_current = std::mem::replace(&mut write.current, new_encryptor);
        write.previous.insert(0, old_current);
        write.previous.truncate(self.max_keys.saturating_sub(1));
        write.next_switch_time = self
            .rotation_interval
            .map(|interval| now.saturating_add(u64::from(interval)));
        // Record the file as this instance wrote it, so the next rotation doesn't mistake its own
        // write for a rotation by another instance.
        if let Some(hash) = persisted_hash {
            write.stek_hash = hash;
        }

        ferron_core::log_info!("TLS session ticket keys rotated successfully");

        drop(write);
        Some(self.state.read())
    }
}

impl ProducesTickets for TicketKeyRotator {
    fn enabled(&self) -> bool {
        true
    }

    /// Returns the ticket lifetime in seconds: `(max_keys - 1)` rotation intervals.
    ///
    /// A ticket issued just before a rotation stays decryptable while its key
    /// is one of the `max_keys - 1` previous keys.
    fn lifetime(&self) -> u32 {
        let previous_keys = u32::try_from(self.max_keys.saturating_sub(1)).unwrap_or(u32::MAX);
        // If rotation is disabled, return a large lifetime to effectively never expire tickets
        self.rotation_interval
            .map_or(u32::MAX, |l| l.saturating_mul(previous_keys))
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
