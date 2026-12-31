use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use ferric_tls::observability::CertificateProvider;
use rustls::sign::CertifiedKey;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

use crate::cache::CertificateCacheData;
use crate::config::AcmeConfig;
use crate::emit_log;
use crate::provision::save::{Content, Replacement};

/// How long a post-obtain command may run. The order holds its locks until then.
const POST_OBTAIN_TIMEOUT: Duration = Duration::from_mins(5);

/// Installs a certified key into the config and optionally saves to disk.
///
/// The certificate is in use once it is installed, so a failed save is logged and
/// is not an error, which would lead to another order.
///
/// # Errors
///
/// Returns an error when the private key cannot be used. Nothing is installed then.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) async fn install_certified_key(
    config: &AcmeConfig,
    certs: Vec<CertificateDer<'static>>,
    private_key: PrivateKeyDer<'static>,
    cache_data: &CertificateCacheData,
    event_sink: &Arc<ferric_observability::CompositeEventSink>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let domains = config.domains.join(", ");
    let chain_len = certs.len();

    let signing_key = rustls::crypto::aws_lc_rs::default_provider()
        .key_provider
        .load_private_key(private_key)?;

    if let Some(merkle_tree) = &config.merkle_tree {
        merkle_tree.install(cache_data, &signing_key)?;
    }
    let certified_key = Arc::new(CertifiedKey::new(certs, signing_key));
    ferric_ocsp::on_certificate_installed(
        config.ocsp_handle.as_ref(),
        config.domains.first().map_or("", String::as_str),
        &certified_key,
    );
    *config.certified_key_lock.write() = Some(Arc::clone(&certified_key));
    *config.error_message.write() = None;

    // Emit the unified `ferric.tls.certificate_not_after` gauge for the leaf
    // of the just-mounted chain.
    if let Some(leaf) = certified_key.cert.first() {
        ferric_tls::observability::emit_certificate_not_after(
            event_sink,
            if config.merkle_tree.is_some() {
                CertificateProvider::AcmeMerkleTree
            } else {
                CertificateProvider::Acme
            },
            config.domains.first().map_or("", String::as_str),
            leaf,
        );
    }

    emit_log(
        event_sink,
        ferric_observability::LogLevel::Debug,
        "ACME certificate installed",
        &format!("Certificate installed for {domains}, chain length: {chain_len}"),
        "ferric-tls-acme",
        vec![
            (
                "ferric.acme.domains",
                ferric_observability::LogAttributeValue::String(domains.clone()),
            ),
            (
                "ferric.acme.chain_length",
                ferric_observability::LogAttributeValue::I64(
                    i64::try_from(chain_len).unwrap_or(i64::MAX),
                ),
            ),
        ],
    );

    if let Some((cert_path, key_path)) = &config.save_paths {
        if let Err(error) = save_pair(cert_path, key_path, cache_data).await {
            log_failure(
                event_sink,
                "ACME certificate not saved",
                &format!(
                    "Failed to save the ACME certificate for {domains} to {} and {}. Ferric uses \
                     it, and saves it again after a reload: {error}",
                    cert_path.display(),
                    key_path.display()
                ),
                &domains,
                error.to_string(),
            );
        } else if let Some(command) = &config.post_obtain_command {
            run_post_obtain_command(config, command, cert_path, key_path, &domains, event_sink)
                .await;
        }
    }

    Ok(())
}

/// Replaces the saved certificate and its key. Both are prepared first, so that
/// a refused key does not leave the new certificate with the old key.
async fn save_pair(
    cert_path: &Path,
    key_path: &Path,
    cache_data: &CertificateCacheData,
) -> std::io::Result<()> {
    let cert_path = cert_path.to_path_buf();
    let key_path = key_path.to_path_buf();
    let cache_data = cache_data.clone();
    tokio::task::spawn_blocking(move || {
        let certificate = Replacement::prepare(
            &cert_path,
            Content::Certificate,
            &cache_data.certificate_chain_pem,
        )?;
        let key =
            Replacement::prepare(&key_path, Content::PrivateKey, &cache_data.private_key_pem)?;
        certificate.commit(Content::Certificate)?;
        key.commit(Content::PrivateKey)
    })
    .await?
}

/// Logs a failure after the installation of a certificate.
fn log_failure(
    event_sink: &Arc<ferric_observability::CompositeEventSink>,
    summary: &'static str,
    message: &str,
    domains: &str,
    error_message: String,
) {
    emit_log(
        event_sink,
        ferric_observability::LogLevel::Warn,
        summary,
        message,
        "ferric-tls-acme",
        vec![
            (
                "ferric.acme.domains",
                ferric_observability::LogAttributeValue::String(domains.to_string()),
            ),
            (
                "error.message",
                ferric_observability::LogAttributeValue::String(error_message),
            ),
        ],
    );
}

/// Runs `command` for at most [`POST_OBTAIN_TIMEOUT`].
///
/// # Errors
///
/// Returns an error when the command does not start, does not end in time or does
/// not succeed.
async fn run_to_success(mut command: tokio::process::Command) -> std::io::Result<()> {
    let mut child = command.spawn()?;
    let Ok(status) = tokio::time::timeout(POST_OBTAIN_TIMEOUT, child.wait()).await else {
        child.kill().await?;
        return Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!("stopped after {} seconds", POST_OBTAIN_TIMEOUT.as_secs()),
        ));
    };
    let status = status?;
    if status.success() {
        Ok(())
    } else {
        Err(std::io::Error::other(status.to_string()))
    }
}

/// Runs the configured post-obtain command after the certificate and key were
/// saved. Failures are logged and never fail the installation.
async fn run_post_obtain_command(
    config: &AcmeConfig,
    command: &str,
    cert_path: &Path,
    key_path: &Path,
    domains: &str,
    event_sink: &Arc<ferric_observability::CompositeEventSink>,
) {
    emit_log(
        event_sink,
        ferric_observability::LogLevel::Info,
        "ACME post-obtain command started",
        &format!("Post-obtain command started for {domains}"),
        "ferric-tls-acme",
        vec![(
            "ferric.acme.domains",
            ferric_observability::LogAttributeValue::String(domains.to_string()),
        )],
    );

    let Some(parts) = shlex::split(command) else {
        emit_log(
            event_sink,
            ferric_observability::LogLevel::Warn,
            "ACME post-obtain command malformed",
            &format!("Post-obtain command has malformed quoting for {domains}"),
            "ferric-tls-acme",
            vec![(
                "ferric.acme.domains",
                ferric_observability::LogAttributeValue::String(domains.to_string()),
            )],
        );
        return;
    };

    if let Some((program, args)) = parts.split_first() {
        let mut cmd = tokio::process::Command::new(program);
        cmd.args(args)
            .env("FERRIC_ACME_DOMAIN", config.domains.join(","))
            .env("FERRIC_ACME_CERT_PATH", cert_path)
            .env("FERRIC_ACME_KEY_PATH", key_path)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            // An order that is cancelled must not leave the command behind.
            .kill_on_drop(true);

        if let Err(error) = run_to_success(cmd).await {
            log_failure(
                event_sink,
                "ACME post-obtain command failed",
                &format!("Post-obtain command failed for {domains}: {error}"),
                domains,
                error.to_string(),
            );
        }
    } else {
        emit_log(
            event_sink,
            ferric_observability::LogLevel::Warn,
            "ACME post-obtain command empty",
            &format!("Post-obtain command is empty for {domains}"),
            "ferric-tls-acme",
            vec![(
                "ferric.acme.domains",
                ferric_observability::LogAttributeValue::String(domains.to_string()),
            )],
        );
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::provision::order_tests::LogRecorder;

    // Requirement: the OCSP response of an installed certificate is fetched at
    // once, not after the next handshake.
    // An error of an earlier order no longer applies.
    #[tokio::test]
    async fn an_installed_certificate_is_queued_for_ocsp() {
        let key = rcgen::KeyPair::generate().unwrap();
        let certificate = rcgen::CertificateParams::default()
            .self_signed(&key)
            .unwrap();
        let mut config = crate::cache::tests::test_config(
            &["ocsp.example.com"],
            crate::config::CertKeySpec::default(),
        );
        config.ocsp_handle = Some(ferric_ocsp::get_service_handle());
        *config.error_message.write() = Some("order failed".to_string());

        install_certified_key(
            &config,
            vec![certificate.der().clone()],
            PrivateKeyDer::try_from(key.serialize_der()).unwrap(),
            &CertificateCacheData {
                certificate_chain_pem: certificate.pem(),
                private_key_pem: key.serialize_pem(),
                landmark: None,
            },
            &Arc::new(ferric_observability::CompositeEventSink::new(vec![])),
        )
        .await
        .unwrap();

        assert!(config.certified_key_lock.read().is_some());
        assert_eq!(*config.error_message.read(), None);
        let ocsp = ferric_ocsp::take_ocsp_startup_state().unwrap();
        assert_eq!(
            ocsp.host_map.read().get(certificate.der().as_ref()),
            Some(&"ocsp.example.com".to_string())
        );
    }

    // Requirement: a key that could not be written is logged, and the post-obtain
    // command does not run with it. The certificate is in use, so this is not an
    // error, which would place an order with the next provider. A key file that cannot be
    // opened leaves the certificate as it was.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_failed_key_write_skips_the_post_obtain_command() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("command-ran");
        let key = rcgen::KeyPair::generate().unwrap();
        let certificate = rcgen::CertificateParams::default()
            .self_signed(&key)
            .unwrap();
        let cache_data = CertificateCacheData {
            certificate_chain_pem: certificate.pem(),
            private_key_pem: key.serialize_pem(),
            landmark: None,
        };

        let cert_path = dir.path().join("saved.crt");

        for (key_path, cert_saved, saved) in [
            (dir.path().join("saved.key"), true, true),
            // Every write to this device fails with "no space left on device".
            (Path::new("/dev/full").to_path_buf(), true, false),
            // A directory cannot be opened for writing.
            (dir.path().to_path_buf(), false, false),
        ] {
            std::fs::write(&cert_path, "old").unwrap();
            let mut config = crate::cache::tests::test_config(
                &["example.com"],
                crate::config::CertKeySpec::default(),
            );
            config.save_paths = Some((cert_path.clone(), key_path));
            config.post_obtain_command = Some(format!("touch '{}'", marker.display()));

            let log = Arc::new(LogRecorder::default());
            install_certified_key(
                &config,
                vec![certificate.der().clone()],
                PrivateKeyDer::try_from(key.serialize_der()).unwrap(),
                &cache_data,
                &log.event_sink(),
            )
            .await
            .unwrap();

            assert!(config.certified_key_lock.read().is_some());
            let failures = log.messages("ACME certificate not saved").len();
            assert_eq!(failures, usize::from(!saved));
            assert_eq!(marker.exists(), saved);
            let cert_is_old = std::fs::read_to_string(&cert_path).unwrap() == "old";
            assert_eq!(cert_is_old, !cert_saved);
            let _already_missing = std::fs::remove_file(&marker);
        }
    }

    /// Runs `command` as the post-obtain command, and returns the logged failures.
    async fn failures_of(command: &str) -> Vec<String> {
        let config = crate::cache::tests::test_config(
            &["example.com"],
            crate::config::CertKeySpec::default(),
        );
        let log = Arc::new(LogRecorder::default());
        let path = Path::new("/unused");
        run_post_obtain_command(
            &config,
            command,
            path,
            path,
            "example.com",
            &log.event_sink(),
        )
        .await;
        log.messages("ACME post-obtain command failed")
    }

    // Requirement: a post-obtain command that did not succeed is logged.
    #[tokio::test]
    async fn a_failed_post_obtain_command_is_logged() {
        assert_eq!(failures_of("true").await, Vec::<String>::new());
        let failures = failures_of("sh -c 'exit 3'").await;
        assert_eq!(failures.len(), 1);
        assert!(failures[0].contains("exit status: 3"), "{failures:?}");
        assert_eq!(failures_of("/does/not/exist").await.len(), 1);
    }

    // Requirement: a post-obtain command that does not end is stopped, because it
    // holds up the next orders for its names.
    #[tokio::test(start_paused = true)]
    async fn a_hanging_post_obtain_command_is_stopped() {
        let started = std::time::Instant::now();
        let failures = failures_of("sleep 120").await;
        assert_eq!(failures.len(), 1);
        assert!(
            failures[0].contains("stopped after 300 seconds"),
            "{failures:?}"
        );
        // The paused clock jumps to the limit. The call returns after the end of
        // the process.
        assert!(started.elapsed() < Duration::from_mins(1));
    }
}
