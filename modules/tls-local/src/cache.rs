use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use tempfile::NamedTempFile;

pub struct LocalTlsCache {
    path: PathBuf,
    /// Deletes a temporary cache directory in the end.
    _temporary: Option<tempfile::TempDir>,
}

impl LocalTlsCache {
    /// Uses `path`, which is created if necessary.
    ///
    /// # Errors
    ///
    /// Returns an error when the directory cannot be created.
    pub fn new(path: PathBuf) -> std::io::Result<Self> {
        fs::create_dir_all(&path)?;
        Ok(Self {
            path,
            _temporary: None,
        })
    }

    /// Uses `path`, or a temporary directory if there is no `path` or it cannot
    /// be created.
    ///
    /// # Errors
    ///
    /// Returns an error when there cannot be a temporary directory either.
    pub fn new_or_temporary(path: Option<PathBuf>) -> std::io::Result<Self> {
        let reason = match path {
            Some(path) => match Self::new(path.clone()) {
                Ok(cache) => return Ok(cache),
                Err(error) => format!("Cannot create \"{}\" ({error})", path.display()),
            },
            None => "There is no data directory for this user".to_string(),
        };
        let temporary = tempfile::Builder::new()
            .prefix("ferric-local-tls-")
            .tempdir()?;
        ferric_core::log_warn!(
            "{reason}, so the local CA is in \"{}\" and is lost when Ferric stops. Set `cache` \
            to keep it.",
            temporary.path().display()
        );
        Ok(Self {
            path: temporary.path().to_path_buf(),
            _temporary: Some(temporary),
        })
    }

    /// Returns `None` when the file does not exist.
    ///
    /// # Errors
    ///
    /// Returns an error when the file exists but cannot be read.
    pub fn get_ca_cert(&self) -> Result<Option<String>, CacheReadError> {
        read_if_exists(self.path.join("ca.crt"))
    }

    /// Returns `None` when the file does not exist.
    ///
    /// # Errors
    ///
    /// Returns an error when the file exists but cannot be read.
    pub fn get_ca_key(&self) -> Result<Option<String>, CacheReadError> {
        read_if_exists(self.path.join("ca.key"))
    }

    /// # Errors
    ///
    /// Returns an error when either file cannot be written.
    pub fn save_ca(&self, cert: &str, key: &str) -> std::io::Result<()> {
        self.save_pair("ca", cert, key)
    }

    #[must_use]
    pub fn get_leaf_cert(&self, san_hash: &str) -> Option<String> {
        fs::read_to_string(self.path.join(format!("{san_hash}.crt"))).ok()
    }

    #[must_use]
    pub fn get_leaf_key(&self, san_hash: &str) -> Option<String> {
        fs::read_to_string(self.path.join(format!("{san_hash}.key"))).ok()
    }

    /// # Errors
    ///
    /// Returns an error when either file cannot be written.
    pub fn save_leaf(&self, san_hash: &str, cert: &str, key: &str) -> std::io::Result<()> {
        self.save_pair(san_hash, cert, key)
    }

    fn save_pair(&self, name: &str, cert: &str, key: &str) -> std::io::Result<()> {
        let cert_path = self.path.join(format!("{name}.crt"));
        let new_cert = new_file(&self.path, Access::Everyone, cert)?;
        let new_key = new_file(&self.path, Access::Owner, key)?;
        new_cert.persist(&cert_path)?;
        new_key
            .persist(self.path.join(format!("{name}.key")))
            .inspect_err(|_| {
                // The new certificate does not belong to a key that is still there.
                // The key error is the one to report.
                let _removal_error_dropped = fs::remove_file(&cert_path);
            })?;
        Ok(())
    }

    #[must_use]
    pub fn ca_path(&self) -> PathBuf {
        self.path.join("ca.crt")
    }
}

fn read_if_exists(path: PathBuf) -> Result<Option<String>, CacheReadError> {
    match fs::read_to_string(&path) {
        Ok(contents) => Ok(Some(contents)),
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(CacheReadError { path, source }),
    }
}

/// A cached file that exists but cannot be read.
#[derive(Debug)]
pub struct CacheReadError {
    pub path: PathBuf,
    pub source: std::io::Error,
}

impl std::fmt::Display for CacheReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "cannot read \"{}\"", self.path.display())
    }
}

impl std::error::Error for CacheReadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

/// Who can read a file, as far as the umask permits.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Access {
    Owner,
    Everyone,
}

#[cfg(unix)]
fn create_file(directory: &Path, access: Access) -> std::io::Result<NamedTempFile> {
    use std::os::unix::fs::PermissionsExt;

    tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(match access {
            Access::Owner => 0o600,
            Access::Everyone => 0o644,
        }))
        .tempfile_in(directory)
}

/// The access follows the access control list of the directory here.
#[cfg(not(unix))]
fn create_file(directory: &Path, _access: Access) -> std::io::Result<NamedTempFile> {
    NamedTempFile::new_in(directory)
}

/// Writes a complete temporary file to replace an old one with, so a file left
/// with wider permissions does not pass them on, and a failed write does not
/// damage the old one.
fn new_file(directory: &Path, access: Access, content: &str) -> std::io::Result<NamedTempFile> {
    let mut file = create_file(directory, access)?;
    file.write_all(content.as_bytes())?;
    file.as_file().sync_all()?;
    Ok(file)
}
