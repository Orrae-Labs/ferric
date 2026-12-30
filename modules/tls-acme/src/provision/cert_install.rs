use std::sync::Arc;

use rustls::sign::CertifiedKey;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::AsyncWriteExt;

use crate::cache::CertificateCacheData;
use crate::config::AcmeConfig;
use crate::emit_log;

/// Installs a certified key into the config and optionally saves to disk.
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

    ferric_ocsp::on_certificate_installed(
        config.ocsp_handle.as_ref(),
        config.domains.first().map_or("", String::as_str),
        &certs,
    );

    let certified_key = Arc::new(CertifiedKey::new(certs, signing_key));
    *config.certified_key_lock.write() = Some(Arc::clone(&certified_key));
    *config.error_message.write() = None;

    // Emit the unified `ferric.tls.certificate_not_after` gauge for the leaf
    // of the just-mounted chain.
    if let Some(leaf) = certified_key.cert.first() {
        ferric_tls::observability::emit_certificate_not_after(
            event_sink,
            ferric_tls::observability::CertificateProvider::Acme,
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
        // Opened first, so that a refused key does not leave the new certificate
        // with the old key.
        let key_file = open_private_key(key_path).await?;
        tokio::fs::write(cert_path, &cache_data.certificate_chain_pem).await?;
        write_private_key(key_file, &cache_data.private_key_pem).await?;

        if let Some(command) = &config.post_obtain_command {
            run_post_obtain_command(config, command, cert_path, key_path, &domains, event_sink)
                .await;
        }
    }

    Ok(())
}

/// Opens a private key file that users other than the owner and the group cannot
/// access. The file is written in place, because it can be a symbolic link, and
/// its owner and group can be set up for another program that reads the key.
async fn open_private_key(key_path: &std::path::Path) -> std::io::Result<tokio::fs::File> {
    let mut open_options = tokio::fs::OpenOptions::new();
    // `write_private_key` truncates, so the old key stays if the permissions
    // are refused.
    open_options.write(true).create(true).truncate(false);

    #[cfg(unix)]
    open_options.mode(0o600);

    let file = open_options.open(key_path).await?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let metadata = file.metadata().await?;
        let mode = metadata.permissions().mode();
        if metadata.is_file() && mode & 0o007 != 0 {
            file.set_permissions(std::fs::Permissions::from_mode(mode & 0o770))
                .await?;
        }
    }
    Ok(file)
}

/// Replaces the content of a file from [`open_private_key`].
async fn write_private_key(mut file: tokio::fs::File, key_pem: &str) -> std::io::Result<()> {
    if file.metadata().await?.is_file() {
        file.set_len(0).await?;
    }
    file.write_all(key_pem.as_bytes()).await?;
    // `write_all` can return before the write reaches the file. Only the flush
    // reports an error such as a full disk.
    file.flush().await
}

/// Runs the configured post-obtain command after the certificate and key were
/// saved. Failures are logged and never fail the installation.
async fn run_post_obtain_command(
    config: &AcmeConfig,
    command: &str,
    cert_path: &std::path::Path,
    key_path: &std::path::Path,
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
            .stderr(std::process::Stdio::null());

        match cmd.spawn() {
            Ok(mut child) => {
                // The post-obtain command's outcome does not affect the installed
                // certificate; waiting only reaps the child process.
                let _exit_status = child.wait().await;
            }
            Err(e) => {
                emit_log(
                    event_sink,
                    ferric_observability::LogLevel::Warn,
                    "ACME post-obtain command failed",
                    &format!("Post-obtain command failed for {domains}: {e}"),
                    "ferric-tls-acme",
                    vec![
                        (
                            "ferric.acme.domains",
                            ferric_observability::LogAttributeValue::String(domains.to_string()),
                        ),
                        (
                            "error.message",
                            ferric_observability::LogAttributeValue::String(e.to_string()),
                        ),
                    ],
                );
            }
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
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    use super::*;

    // Requirement: other users cannot read a saved key, whatever permissions the
    // file had. Access for a group and symbolic links keep working.
    #[tokio::test]
    async fn saved_keys_are_not_readable_by_others() {
        let dir = tempfile::tempdir().unwrap();
        for (before, after) in [
            (None, 0o600),
            (Some(0o644), 0o640),
            (Some(0o666), 0o660),
            (Some(0o640), 0o640),
            (Some(0o600), 0o600),
        ] {
            let target = dir.path().join(format!("{before:?}.key"));
            let link = dir.path().join(format!("{before:?}.link"));
            if let Some(before) = before {
                std::fs::write(&target, "a longer old key").unwrap();
                std::fs::set_permissions(&target, std::fs::Permissions::from_mode(before)).unwrap();
            }
            std::os::unix::fs::symlink(&target, &link).unwrap();

            let file = open_private_key(&link).await.unwrap();
            write_private_key(file, "new key").await.unwrap();

            assert_eq!(std::fs::read_to_string(&target).unwrap(), "new key");
            let mode = std::fs::metadata(&target).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, after);
            assert!(std::fs::symlink_metadata(&link).unwrap().is_symlink());
        }
    }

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
            crate::config::CertKeySpec::Default,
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

    // Requirement: a key that could not be written is an error, and the
    // post-obtain command does not run with it. A key file that cannot be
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
        };
        let event_sink = Arc::new(ferric_observability::CompositeEventSink::new(vec![]));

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
                crate::config::CertKeySpec::Default,
            );
            config.save_paths = Some((cert_path.clone(), key_path));
            config.post_obtain_command = Some(format!("touch '{}'", marker.display()));

            let result = install_certified_key(
                &config,
                vec![certificate.der().clone()],
                PrivateKeyDer::try_from(key.serialize_der()).unwrap(),
                &cache_data,
                &event_sink,
            )
            .await;

            assert_eq!(result.is_ok(), saved);
            assert_eq!(marker.exists(), saved);
            let cert_is_old = std::fs::read_to_string(&cert_path).unwrap() == "old";
            assert_eq!(cert_is_old, !cert_saved);
            let _already_missing = std::fs::remove_file(&marker);
        }
    }
}
