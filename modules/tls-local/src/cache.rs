use std::fs;
use std::path::PathBuf;

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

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
        fs::write(self.path.join("ca.crt"), cert)?;

        write_private_key(&self.path.join("ca.key"), key)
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
        fs::write(self.path.join(format!("{san_hash}.crt")), cert)?;

        write_private_key(&self.path.join(format!("{san_hash}.key")), key)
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

/// Writes a private key, created with mode 0o600 on Unix.
fn write_private_key(key_path: &std::path::Path, key: &str) -> std::io::Result<()> {
    let mut open_options = std::fs::OpenOptions::new();
    open_options.write(true).create(true).truncate(true);

    #[cfg(unix)]
    open_options.mode(0o600);

    let mut file = open_options.open(key_path)?;
    std::io::Write::write_all(&mut file, key.as_bytes())
}
