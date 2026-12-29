use crate::cache::LocalTlsCache;
use crate::provision::{compute_san_hash, normalize_san_set, provision_local_cert};
use ferric_core::config::{ServerConfigurationBlock, ServerConfigurationHostFilters};
use ferric_core::providers::Provider;
use ferric_tls::TlsContext;
use tempfile::tempdir;

#[test]
fn test_local_tls_provisioning() {
    let temp_dir = tempdir().unwrap();
    let cache = LocalTlsCache::new(temp_dir.path().to_path_buf());
    let filters = ServerConfigurationHostFilters {
        host: Some("localhost".to_string()),
        ip: None,
    };

    let certified_key = provision_local_cert(&cache, &filters, None).unwrap();
    assert_ne!(
        certified_key.cert,
        [] as [rustls_pki_types::CertificateDer<'_>; 0]
    );

    assert!(temp_dir.path().join("ca.crt").exists());
    assert!(temp_dir.path().join("ca.key").exists());

    let san_hash =
        crate::provision::compute_san_hash(&crate::provision::normalize_san_set(&filters));
    let files: std::collections::BTreeSet<String> = std::fs::read_dir(temp_dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    let expected: std::collections::BTreeSet<String> = [
        "ca.crt".to_owned(),
        "ca.key".to_owned(),
        format!("{san_hash}.crt"),
        format!("{san_hash}.key"),
    ]
    .into();
    assert_eq!(files, expected);
}

#[test]
fn test_local_tls_cache_reuse() {
    let temp_dir = tempdir().unwrap();
    let cache = LocalTlsCache::new(temp_dir.path().to_path_buf());
    let filters = ServerConfigurationHostFilters {
        host: Some("localhost".to_string()),
        ip: None,
    };

    let first_result = provision_local_cert(&cache, &filters, None).unwrap();
    let second_result = provision_local_cert(&cache, &filters, None).unwrap();

    assert_eq!(first_result.cert, second_result.cert);
}

// Requirement: the OCSP response is fetched at startup, not after the first
// handshake.
#[test]
fn a_loaded_certificate_is_queued_for_ocsp() {
    let temp_dir = tempdir().unwrap();
    let mut ctx = TlsContext {
        config: ServerConfigurationBlock::default(),
        alpn: None,
        domain: localhost_filters(),
        port: 443,
        resolver: None,
        registry: ferric_core::registry::RegistryBuilder::new().build(),
    };
    crate::TlsLocalProvider::new(temp_dir.path().to_path_buf())
        .execute(&mut ctx)
        .unwrap();

    let mut ocsp = ferric_ocsp::take_ocsp_startup_state().unwrap();
    let chain = ocsp.receiver.try_recv().unwrap();
    assert_eq!(
        ocsp.host_map.read().get(chain.first().unwrap().as_ref()),
        Some(&"localhost".to_string())
    );
}

fn localhost_filters() -> ServerConfigurationHostFilters {
    ServerConfigurationHostFilters {
        host: Some("localhost".to_string()),
        ip: None,
    }
}

fn cached_ca_der(dir: &std::path::Path) -> rustls_pki_types::CertificateDer<'static> {
    use rustls_pki_types::pem::PemObject;
    rustls_pki_types::CertificateDer::from_pem_file(dir.join("ca.crt")).unwrap()
}

#[test]
fn test_local_tls_issues_ml_dsa_certificates() {
    let temp_dir = tempdir().unwrap();
    let cache = LocalTlsCache::new(temp_dir.path().to_path_buf());

    let certified_key = provision_local_cert(&cache, &localhost_filters(), None).unwrap();

    assert!(crate::mldsa::is_ml_dsa_leaf(&certified_key.cert[0]));
    let ca_key_pem = cache.get_ca_key().unwrap().unwrap();
    assert!(crate::mldsa::MlDsaSigningKey::from_pem(&crate::mldsa::CA_LEVEL, &ca_key_pem).is_ok());
}

#[test]
fn test_local_tls_reuses_cached_ml_dsa_ca() {
    let temp_dir = tempdir().unwrap();
    let cache = LocalTlsCache::new(temp_dir.path().to_path_buf());
    provision_local_cert(&cache, &localhost_filters(), None).unwrap();
    let ca_before = cache.get_ca_cert().unwrap().unwrap();

    // A second host loads the cached CA key from PEM to sign its leaf.
    let other = ServerConfigurationHostFilters {
        host: Some("example.test".to_string()),
        ip: None,
    };
    let certified_key = provision_local_cert(&cache, &other, None).unwrap();

    assert_eq!(cache.get_ca_cert().unwrap().unwrap(), ca_before);
    assert!(crate::mldsa::is_ml_dsa_leaf(&certified_key.cert[0]));
}

#[test]
fn test_local_tls_replaces_legacy_ecdsa_cache() {
    let temp_dir = tempdir().unwrap();
    let cache = LocalTlsCache::new(temp_dir.path().to_path_buf());

    // Cache contents as earlier releases wrote them: an ECDSA P-256 CA and leaf.
    let legacy_ca_key = rcgen::KeyPair::generate().unwrap();
    let mut legacy_ca_params = rcgen::CertificateParams::default();
    legacy_ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let legacy_ca = legacy_ca_params.self_signed(&legacy_ca_key).unwrap();
    cache
        .save_ca(&legacy_ca.pem(), &legacy_ca_key.serialize_pem())
        .unwrap();
    let legacy_leaf_key = rcgen::KeyPair::generate().unwrap();
    let issuer = rcgen::Issuer::from_params(&legacy_ca_params, &legacy_ca_key);
    let legacy_leaf = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
        .unwrap()
        .signed_by(&legacy_leaf_key, &issuer)
        .unwrap();
    let san_hash = crate::provision::compute_san_hash(&crate::provision::normalize_san_set(
        &localhost_filters(),
    ));
    cache
        .save_leaf(
            &san_hash,
            &legacy_leaf.pem(),
            &legacy_leaf_key.serialize_pem(),
        )
        .unwrap();

    let certified_key = provision_local_cert(&cache, &localhost_filters(), None).unwrap();

    assert_ne!(cache.get_ca_cert().unwrap().unwrap(), legacy_ca.pem());
    assert!(crate::mldsa::is_ml_dsa_leaf(&certified_key.cert[0]));
    let cached_leaf =
        <rustls_pki_types::CertificateDer<'_> as rustls_pki_types::pem::PemObject>::from_pem_slice(
            cache.get_leaf_cert(&san_hash).unwrap().as_bytes(),
        )
        .unwrap();
    assert_eq!(cached_leaf, certified_key.cert[0]);
}

#[test]
fn test_local_tls_handshake_with_ml_dsa_certificate() {
    use std::sync::Arc;

    let temp_dir = tempdir().unwrap();
    let cache = LocalTlsCache::new(temp_dir.path().to_path_buf());
    let certified_key = provision_local_cert(&cache, &localhost_filters(), None).unwrap();

    let server_config = ferric_tls::builder::server_config_builder()
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(
            certified_key,
        )));
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cached_ca_der(temp_dir.path())).unwrap();
    let client_config = ferric_tls::builder::client_config_builder()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();

    let mut client = rustls::ClientConnection::new(
        Arc::new(client_config),
        rustls_pki_types::ServerName::try_from("localhost").unwrap(),
    )
    .unwrap();
    let mut server = rustls::ServerConnection::new(Arc::new(server_config)).unwrap();
    // Bounded so a stalled handshake fails the test instead of hanging it.
    for _ in 0..16 {
        if !(client.is_handshaking() || server.is_handshaking()) {
            break;
        }
        transfer(&mut client, &mut server);
        transfer(&mut server, &mut client);
    }

    // The client verified the ML-DSA-65 leaf and its ML-DSA-87 CA signature.
    assert!(!client.is_handshaking());
    assert_eq!(
        client.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
}

/// Moves every pending TLS byte from `from` to `to`. An empty read would tell
/// rustls the peer closed the connection, so nothing is read when nothing was
/// written.
fn transfer<A, B, DA, DB>(from: &mut A, to: &mut B)
where
    A: std::ops::DerefMut<Target = rustls::ConnectionCommon<DA>>,
    B: std::ops::DerefMut<Target = rustls::ConnectionCommon<DB>>,
    DA: rustls::SideData,
    DB: rustls::SideData,
{
    let mut buf = Vec::new();
    while from.wants_write() {
        from.write_tls(&mut buf).unwrap();
    }
    let mut pending = buf.as_slice();
    while !pending.is_empty() {
        to.read_tls(&mut pending).unwrap();
        to.process_new_packets().unwrap();
    }
}

#[test]
fn test_local_tls_rejects_non_ia5_host() {
    let temp_dir = tempdir().unwrap();
    let cache = LocalTlsCache::new(temp_dir.path().to_path_buf());
    let filters = ServerConfigurationHostFilters {
        host: Some("bücher.test".to_string()),
        ip: None,
    };

    let error = provision_local_cert(&cache, &filters, None).unwrap_err();

    // Requirement: a SAN that is not IA5 fails leaf generation with this text.
    assert_eq!(
        error.to_string(),
        "Leaf certificate generation failed: Invalid SAN entry"
    );
    std::assert_matches!(
        error,
        crate::provision::ProvisionError::LeafGeneration(
            crate::provision::LeafGenerationError::InvalidSan { ref san }
        ) if san == "bücher.test"
    );
}

fn certificate_valid_between(
    not_before_unix_seconds: i64,
    not_after_unix_seconds: i64,
) -> rustls_pki_types::CertificateDer<'static> {
    let mut params = rcgen::CertificateParams::default();
    params.not_before = time::OffsetDateTime::from_unix_timestamp(not_before_unix_seconds).unwrap();
    params.not_after = time::OffsetDateTime::from_unix_timestamp(not_after_unix_seconds).unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    params.self_signed(&key).unwrap().der().clone()
}

fn at(unix_seconds: i64) -> chrono::DateTime<chrono::Utc> {
    chrono::DateTime::from_timestamp(unix_seconds, 0).unwrap()
}

// Requirement: a certificate is renewed once less than min(half its lifetime,
// one day) remains before notAfter.
#[test]
fn test_renewal_window_is_one_day_for_long_lifetimes() {
    use crate::provision::is_outside_renewal_window;
    const DAY: i64 = 24 * 60 * 60;
    let not_after = 2_000_000_000;
    let certificate = certificate_valid_between(not_after - 365 * DAY, not_after);

    assert!(is_outside_renewal_window(&certificate, at(not_after - DAY)).unwrap());
    assert!(!is_outside_renewal_window(&certificate, at(not_after - DAY + 1)).unwrap());
    assert!(!is_outside_renewal_window(&certificate, at(not_after + 1)).unwrap());
}

#[test]
fn test_renewal_window_is_half_of_short_lifetimes() {
    use crate::provision::is_outside_renewal_window;
    const HOUR: i64 = 60 * 60;
    let not_after = 2_000_000_000;
    let certificate = certificate_valid_between(not_after - 2 * HOUR, not_after);

    assert!(is_outside_renewal_window(&certificate, at(not_after - HOUR)).unwrap());
    assert!(!is_outside_renewal_window(&certificate, at(not_after - HOUR + 1)).unwrap());
}

// Requirement: a CA that exists but cannot be read is an error that names the
// file, and both files stay as they are.
#[test]
fn test_unreadable_ca_is_not_replaced() {
    for name in ["ca.key", "ca.crt"] {
        let temp_dir = tempdir().unwrap();
        let cache = LocalTlsCache::new(temp_dir.path().to_path_buf());
        cache.save_ca("certificate", "key").unwrap();
        // Not UTF-8. A permission error takes the same path, but tests may run
        // as root, which can read every file.
        std::fs::write(temp_dir.path().join(name), [0xff, 0xfe]).unwrap();
        let read_files =
            || ["ca.crt", "ca.key"].map(|file| std::fs::read(temp_dir.path().join(file)).unwrap());
        let before = read_files();

        let error = provision_local_cert(&cache, &localhost_filters(), None).unwrap_err();

        assert!(error.to_string().contains(name), "{error}");
        assert_eq!(read_files(), before);
    }
}

// Requirement: a certificate whose key could not be saved does not stay in the
// cache, where it would be served with the old key.
#[test]
fn test_failed_key_write_removes_the_certificate() {
    let temp_dir = tempdir().unwrap();
    let cache = LocalTlsCache::new(temp_dir.path().to_path_buf());
    for name in ["ca", "leaf"] {
        // A key file cannot replace a directory.
        std::fs::create_dir_all(temp_dir.path().join(format!("{name}.key/full"))).unwrap();
    }

    assert!(cache.save_ca("certificate", "key").is_err());
    assert!(cache.save_leaf("leaf", "certificate", "key").is_err());

    assert!(!temp_dir.path().join("ca.crt").exists());
    assert!(!temp_dir.path().join("leaf.crt").exists());
}

// Requirement: a cached certificate that does not belong to the cached key is
// replaced.
#[test]
fn test_mismatched_leaf_pair_is_replaced() {
    let temp_dir = tempdir().unwrap();
    let cache = LocalTlsCache::new(temp_dir.path().to_path_buf());
    let other_dir = tempdir().unwrap();
    let other_cache = LocalTlsCache::new(other_dir.path().to_path_buf());
    let filters = localhost_filters();
    provision_local_cert(&cache, &filters, None).unwrap();
    provision_local_cert(&other_cache, &filters, None).unwrap();
    let san_hash = compute_san_hash(&normalize_san_set(&filters));
    let key_name = format!("{san_hash}.key");
    std::fs::copy(
        other_dir.path().join(&key_name),
        temp_dir.path().join(&key_name),
    )
    .unwrap();

    let certified_key = provision_local_cert(&cache, &filters, None).unwrap();

    assert!(certified_key.keys_match().is_ok());
}

// Requirement: only the owner can read a saved key, also when a file with
// wider permissions was there before.
#[cfg(unix)]
#[test]
fn test_saved_keys_are_private() {
    use std::os::unix::fs::PermissionsExt;

    let temp_dir = tempdir().unwrap();
    let cache = LocalTlsCache::new(temp_dir.path().to_path_buf());
    for name in ["ca.key", "leaf.key"] {
        let path = temp_dir.path().join(name);
        std::fs::write(&path, "old").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    }

    cache.save_ca("certificate", "new").unwrap();
    cache.save_leaf("leaf", "certificate", "new").unwrap();

    for name in ["ca.key", "leaf.key"] {
        let path = temp_dir.path().join(name);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "new");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "{name}");
    }
    assert_eq!(std::fs::read_dir(temp_dir.path()).unwrap().count(), 4);
}
