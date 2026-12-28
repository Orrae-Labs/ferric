use std::path::{Path, PathBuf};
use std::time::Duration;

use testcontainers::{
    ContainerAsync, GenericBuildableImage, GenericImage, ImageExt, TestcontainersError,
    core::{BuildImageOptions, ContainerPort, Mount, WaitFor, wait::HttpWaitStrategy},
    runners::{AsyncBuilder, AsyncRunner},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::OnceCell;

static FERRON_IMAGE: OnceCell<GenericImage> = OnceCell::const_new();
static BACKEND_IMAGE: OnceCell<GenericImage> = OnceCell::const_new();
static BACKEND_GRPC_IMAGE: OnceCell<GenericImage> = OnceCell::const_new();
static CGI_IMAGE: OnceCell<GenericImage> = OnceCell::const_new();
static FCGIWRAP_IMAGE: OnceCell<GenericImage> = OnceCell::const_new();
static OTLP_IMAGE: OnceCell<GenericImage> = OnceCell::const_new();
static STATSD_IMAGE: OnceCell<GenericImage> = OnceCell::const_new();
static OCSP_IMAGE: OnceCell<GenericImage> = OnceCell::const_new();
static BIND9_IMAGE: OnceCell<GenericImage> = OnceCell::const_new();
static AUTH_BACKEND_IMAGE: OnceCell<GenericImage> = OnceCell::const_new();
static LSCACHE_BACKEND_IMAGE: OnceCell<GenericImage> = OnceCell::const_new();
static MOCK_CONTROL_PLANE_IMAGE: OnceCell<GenericImage> = OnceCell::const_new();

pub fn ensure_crypto_provider() {
    // Installing fails only when another test in this binary did it first.
    let _provider_already_installed =
        rustls::crypto::aws_lc_rs::default_provider().install_default();
}

/// Repeats `attempt` until it returns a value.
///
/// # Errors
///
/// Returns an error when there is no value after 30 seconds.
pub async fn poll_until<T>(
    mut attempt: impl AsyncFnMut() -> Option<T>,
) -> Result<T, tokio::time::error::Elapsed> {
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            if let Some(value) = attempt().await {
                return value;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
}

/// Sends `request` as it is to a port on localhost and reads until the server closes the
/// connection.
///
/// # Errors
///
/// Returns the error of a failed connect, write or read, or `TimedOut` when the exchange takes
/// longer than 10 seconds.
pub async fn raw_exchange(port: u16, request: &[u8]) -> std::io::Result<String> {
    tokio::time::timeout(Duration::from_secs(10), async {
        let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port)).await?;
        stream.write_all(request).await?;
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await?;
        Ok(String::from_utf8_lossy(&response).into_owned())
    })
    .await?
}

/// # Errors
///
/// Returns the error of a failed image build or container start.
pub async fn create_ferron_container(
    webroot_dir: &Path,
    config_file: &Path,
) -> Result<ContainerAsync<GenericImage>, TestcontainersError> {
    let ferron_image = build_ferron_image().await?;
    ferron_image
        .with_exposed_port(ContainerPort::Tcp(80))
        .with_wait_for(WaitFor::Http(Box::new(
            HttpWaitStrategy::new("/")
                .with_port(ContainerPort::Tcp(80))
                .with_response_matcher(|_| true),
        )))
        .with_network("bridge")
        .with_mount(Mount::bind_mount(
            webroot_dir.to_string_lossy(),
            "/var/www/ferron",
        ))
        .with_mount(Mount::bind_mount(
            config_file.to_string_lossy(),
            "/etc/ferron.conf",
        ))
        // Read by test configurations as `{{env.FERRON_ROOT}}`.
        .with_env_var("FERRON_ROOT", "/var/www/ferron")
        .start()
        .await
}

pub async fn stdout_text(container: &ContainerAsync<GenericImage>) -> String {
    log_text(container.stdout_to_vec().await)
}

pub async fn stderr_text(container: &ContainerAsync<GenericImage>) -> String {
    log_text(container.stderr_to_vec().await)
}

fn log_text(log: Result<Vec<u8>, TestcontainersError>) -> String {
    match log {
        Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        Err(error) => format!("<failed to read the container log: {error}>"),
    }
}

/// Containers run as other users than the test, so they need permissions for everyone. The mode is
/// set after the creation, because the umask of the test process applies to the creation itself.
fn allow_everyone(path: impl AsRef<Path>, mode: u32) -> std::io::Result<()> {
    #[cfg(unix)]
    std::fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(mode))?;
    #[cfg(not(unix))]
    let _unused = (path, mode);
    Ok(())
}

/// # Panics
///
/// Panics when the directory cannot be created.
#[must_use]
#[expect(
    clippy::unwrap_used,
    reason = "a test without its fixture cannot run, and every caller is a test"
)]
pub fn create_temp_dir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    allow_everyone(dir.path(), 0o777).unwrap();
    dir
}

/// # Panics
///
/// Panics when the file cannot be created.
#[must_use]
#[expect(
    clippy::unwrap_used,
    reason = "a test without its fixture cannot run, and every caller is a test"
)]
pub fn create_temp_file() -> tempfile::NamedTempFile {
    let file = tempfile::NamedTempFile::new().unwrap();
    allow_everyone(file.path(), 0o666).unwrap();
    file
}

/// # Errors
///
/// Returns the error of a failed image build.
pub async fn build_ferron_image() -> Result<GenericImage, TestcontainersError> {
    FERRON_IMAGE
        .get_or_try_init(|| async {
            let mut builder = GenericBuildableImage::new("e2e-test-ferron", "latest")
                .with_dockerfile(concat!(env!("CARGO_MANIFEST_DIR"), "/Dockerfile.test"));
            for entry in glob::glob(concat!(env!("CARGO_MANIFEST_DIR"), "/../*"))
                .map_err(TestcontainersError::other)?
            {
                let entry = entry.map_err(TestcontainersError::other)?;
                let Some(dest) = entry.file_name().and_then(|name| name.to_str()) else {
                    return Err(TestcontainersError::other(format!(
                        "no UTF-8 file name in {}",
                        entry.display()
                    )));
                };
                if dest != "target"
                    && dest != "fuzz"
                    && dest != "e2e"
                    && dest != ".git"
                    && dest != "Dockerfile"
                    && dest != "cross-build"
                    && !dest.starts_with("Dockerfile.")
                {
                    let target = format!("./{dest}");
                    builder = builder.with_file(entry, target);
                }
            }
            builder
                .build_image_with(BuildImageOptions::new().with_skip_if_exists(true))
                .await
        })
        .await
        .cloned()
}

async fn build_cached_image(
    cache: &OnceCell<GenericImage>,
    image_name: &str,
    dockerfile: &str,
    files: &[(&str, &str)],
) -> Result<GenericImage, TestcontainersError> {
    cache
        .get_or_try_init(|| async {
            let mut builder = GenericBuildableImage::new(image_name, "latest")
                .with_dockerfile(format!("{}{dockerfile}", env!("CARGO_MANIFEST_DIR")));
            for (local, dest) in files {
                builder =
                    builder.with_file(format!("{}{local}", env!("CARGO_MANIFEST_DIR")), *dest);
            }
            builder.build_image().await
        })
        .await
        .cloned()
}

/// # Errors
///
/// Returns the error of a failed image build.
pub async fn build_backend_image() -> Result<GenericImage, TestcontainersError> {
    build_cached_image(
        &BACKEND_IMAGE,
        "e2e-test-backend-v2",
        "/images/backend/Dockerfile",
        &[("/images/backend", ".")],
    )
    .await
}

/// # Errors
///
/// Returns the error of a failed image build.
pub async fn build_backend_grpc_image() -> Result<GenericImage, TestcontainersError> {
    build_cached_image(
        &BACKEND_GRPC_IMAGE,
        "e2e-test-backend-grpc",
        "/images/backend-grpc/Dockerfile",
        &[("/images/backend-grpc", ".")],
    )
    .await
}

/// # Errors
///
/// Returns the error of a failed image build.
pub async fn build_cgi_image() -> Result<GenericImage, TestcontainersError> {
    build_cached_image(
        &CGI_IMAGE,
        "e2e-test-cgi",
        "/images/cgi/Dockerfile",
        &[("/images/cgi", ".")],
    )
    .await
}

/// # Errors
///
/// Returns the error of a failed image build.
pub async fn build_fcgiwrap_image() -> Result<GenericImage, TestcontainersError> {
    build_cached_image(
        &FCGIWRAP_IMAGE,
        "e2e-test-fcgiwrap",
        "/images/fcgiwrap/Dockerfile",
        &[("/images/fcgiwrap", ".")],
    )
    .await
}

/// # Errors
///
/// Returns the error of a failed image build.
pub async fn build_otlp_image() -> Result<GenericImage, TestcontainersError> {
    build_cached_image(
        &OTLP_IMAGE,
        "e2e-test-otlp",
        "/images/otlp/Dockerfile",
        &[("/images/otlp", ".")],
    )
    .await
}

/// # Errors
///
/// Returns the error of a failed image build.
pub async fn build_statsd_image() -> Result<GenericImage, TestcontainersError> {
    build_cached_image(
        &STATSD_IMAGE,
        "e2e-test-statsd",
        "/images/statsd/Dockerfile",
        &[("/images/statsd", ".")],
    )
    .await
}

/// # Errors
///
/// Returns the error of a failed image build.
pub async fn build_ocsp_image() -> Result<GenericImage, TestcontainersError> {
    build_cached_image(
        &OCSP_IMAGE,
        "e2e-test-ocsp",
        "/images/ocsp/Dockerfile",
        &[("/images/ocsp", ".")],
    )
    .await
}

/// # Errors
///
/// Returns the error of a failed image build.
pub async fn build_bind9_image() -> Result<GenericImage, TestcontainersError> {
    build_cached_image(
        &BIND9_IMAGE,
        "e2e-test-bind9",
        "/images/bind9/Dockerfile",
        &[("/images/bind9/entrypoint.sh", "/entrypoint.sh")],
    )
    .await
}

/// # Errors
///
/// Returns the error of a failed image build.
pub async fn build_auth_backend_image() -> Result<GenericImage, TestcontainersError> {
    build_cached_image(
        &AUTH_BACKEND_IMAGE,
        "e2e-test-auth-backend",
        "/images/auth-backend/Dockerfile",
        &[("/images/auth-backend", ".")],
    )
    .await
}

/// # Errors
///
/// Returns the error of a failed image build.
pub async fn build_lscache_backend_image() -> Result<GenericImage, TestcontainersError> {
    build_cached_image(
        &LSCACHE_BACKEND_IMAGE,
        "e2e-test-lscache-backend",
        "/images/lscache-backend/Dockerfile",
        &[("/images/lscache-backend", ".")],
    )
    .await
}

/// # Errors
///
/// Returns the error of a failed image build.
pub async fn build_mock_control_plane_image() -> Result<GenericImage, TestcontainersError> {
    build_cached_image(
        &MOCK_CONTROL_PLANE_IMAGE,
        "e2e-test-mock-control-plane",
        "/images/mock-control-plane/Dockerfile",
        &[("/images/mock-control-plane", ".")],
    )
    .await
}

/// # Errors
///
/// Returns the error of a failed write or change of the permissions.
pub fn write_file(path: PathBuf, content: &[u8]) -> Result<(), std::io::Error> {
    std::fs::write(&path, content)?;
    allow_everyone(path, 0o666)
}

/// # Errors
///
/// Returns the error of a failed write or change of the permissions.
pub fn write_executable(path: PathBuf, content: &[u8]) -> Result<(), std::io::Error> {
    std::fs::write(&path, content)?;
    allow_everyone(path, 0o777)
}

/// # Errors
///
/// Returns the error of a failed directory creation or change of the permissions.
pub fn create_dir(path: PathBuf) -> Result<(), std::io::Error> {
    std::fs::create_dir(&path)?;
    allow_everyone(path, 0o777)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Requirement: diagnostics keep the readable part of a log that is not UTF-8.
    #[test]
    fn log_text_keeps_text_around_invalid_utf8() {
        assert_eq!(log_text(Ok(b"up\xffdown".to_vec())), "up\u{fffd}down");
    }

    // Requirement: a log that cannot be read does not look like an empty log.
    #[test]
    fn log_text_reports_a_read_error() {
        let text = log_text(Err(TestcontainersError::other("docker is gone")));
        assert!(text.contains("docker is gone"), "{text}");
    }

    // Requirement: containers that run as another user can use every fixture, whatever the umask is.
    #[cfg(unix)]
    #[test]
    fn fixtures_are_open_to_every_user() {
        let mode = |path: &Path| {
            let permissions = std::fs::metadata(path).unwrap().permissions();
            std::os::unix::fs::PermissionsExt::mode(&permissions) & 0o777
        };
        let dir = create_temp_dir();
        let subdir = dir.path().join("subdir");
        let page = dir.path().join("page");
        let script = dir.path().join("script");
        create_dir(subdir.clone()).unwrap();
        write_file(page.clone(), b"page").unwrap();
        write_executable(script.clone(), b"script").unwrap();

        assert_eq!(mode(dir.path()), 0o777);
        assert_eq!(mode(create_temp_file().path()), 0o666);
        assert_eq!(mode(&subdir), 0o777);
        assert_eq!(mode(&page), 0o666);
        assert_eq!(mode(&script), 0o777);
    }
}
