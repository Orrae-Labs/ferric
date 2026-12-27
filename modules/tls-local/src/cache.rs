use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

pub struct LocalTlsCache {
    path: PathBuf,
}

impl LocalTlsCache {
    #[must_use]
    pub fn new(path: PathBuf) -> Self {
        if !path.exists() {
            fs::create_dir_all(&path).ok();
        }
        Self { path }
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
        fs::write(&cert_path, cert)?;
        write_private_key(&self.path, &format!("{name}.key"), key).inspect_err(|_| {
            // The new certificate does not belong to a key that is still there.
            // The key error is the one to report.
            let _removal_error_dropped = fs::remove_file(&cert_path);
        })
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

/// Writes a private key through a temporary file that only its owner can read,
/// so a key file left with wider permissions does not pass them on, and a
/// failed write does not damage the old key.
fn write_private_key(directory: &Path, name: &str, key: &str) -> std::io::Result<()> {
    let mut file = tempfile::NamedTempFile::new_in(directory)?;
    file.write_all(key.as_bytes())?;
    file.as_file().sync_all()?;
    file.persist(directory.join(name))?;
    Ok(())
}
