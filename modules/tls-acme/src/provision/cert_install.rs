use std::path::Path;
use std::sync::Arc;

use rustls::sign::CertifiedKey;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

use crate::cache::CertificateCacheData;
use crate::config::AcmeConfig;
use crate::emit_log;
use crate::provision::save::{Content, Replacement};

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
        save_pair(cert_path, key_path, cache_data).await?;

        if let Some(command) = &config.post_obtain_command {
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
    use super::*;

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
