use crate::cache::LocalTlsCache;
use crate::provision::{compute_san_hash, normalize_san_set, provision_local_cert};
use ferric_core::config::{ServerConfigurationBlock, ServerConfigurationHostFilters};
use ferric_core::providers::Provider;
use ferric_tls::TlsContext;
use tempfile::tempdir;

#[test]
fn test_local_tls_provisioning() {
    let temp_dir = tempdir().unwrap();
    let cache = LocalTlsCache::new(temp_dir.path().to_path_buf()).unwrap();
    let filters = localhost_filters();

    let certified_key = provision_local_cert(&cache, &filters).unwrap();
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
    let cache = LocalTlsCache::new(temp_dir.path().to_path_buf()).unwrap();
    let filters = localhost_filters();

    let first_result = provision_local_cert(&cache, &filters).unwrap();
    let second_result = provision_local_cert(&cache, &filters).unwrap();

    assert_eq!(first_result.cert, second_result.cert);
}

// Requirement: the OCSP response is fetched at startup, not after the first
// handshake.
#[test]
fn a_loaded_certificate_is_queued_for_ocsp() {
    let temp_dir = tempdir().unwrap();
    let mut ctx = context(temp_dir.path());
    provider().execute(&mut ctx).unwrap();

    let mut ocsp = ferric_ocsp::take_ocsp_startup_state().unwrap();
    let queued = ocsp.receiver.try_recv().unwrap().upgrade().unwrap();
    assert_eq!(
        ocsp.host_map
            .read()
            .get(queued.cert.first().unwrap().as_ref()),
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
    let cache = LocalTlsCache::new(temp_dir.path().to_path_buf()).unwrap();

    let certified_key = provision_local_cert(&cache, &localhost_filters()).unwrap();

    assert!(crate::mldsa::is_ml_dsa_leaf(&certified_key.cert[0]));
    let ca_key_pem = cache.get_ca_key().unwrap().unwrap();
    assert!(crate::mldsa::MlDsaSigningKey::from_pem(&crate::mldsa::CA_LEVEL, &ca_key_pem).is_ok());
}

/// The object identifiers of the extensions of a certificate, and the value of each.
fn extensions(certificate: &[u8]) -> std::collections::BTreeMap<String, Vec<u8>> {
    let certificate: rasn_pkix::Certificate = rasn::der::decode(certificate).unwrap();
    certificate
        .tbs_certificate
        .extensions
        .unwrap()
        .iter()
        .map(|extension| {
            let id: Vec<String> = extension.extn_id.iter().map(u32::to_string).collect();
            (id.join("."), extension.extn_value.to_vec())
        })
        .collect()
}

// Requirement: RFC 5280 sections 4.2.1.1 to 4.2.1.3. A CA certificate names its key and says that
// it signs certificates, and each certificate names the key of its issuer. Clients that check this
// refuse the others.
#[test]
fn certificates_have_the_extensions_that_strict_clients_need() {
    const SUBJECT_KEY: &str = "2.5.29.14";
    const KEY_USAGE: &str = "2.5.29.15";
    const AUTHORITY_KEY: &str = "2.5.29.35";
    const EXTENDED_KEY_USAGE: &str = "2.5.29.37";

    let temp_dir = tempdir().unwrap();
    let cache = LocalTlsCache::new(temp_dir.path().to_path_buf()).unwrap();
    let certified_key = provision_local_cert(&cache, &localhost_filters()).unwrap();
    let ca = extensions(&cached_ca_der(temp_dir.path()));
    let leaf = extensions(&certified_key.cert[0]);

    // An octet string within the sequence of the authority key identifier.
    let ca_key: &[u8] = &ca[SUBJECT_KEY][2..];
    assert_eq!(&leaf[AUTHORITY_KEY][4..], ca_key);
    // keyCertSign and cRLSign, digitalSignature, and id-kp-serverAuth.
    assert_eq!(ca[KEY_USAGE], [0x03, 0x02, 0x01, 0x06]);
    assert_eq!(leaf[KEY_USAGE], [0x03, 0x02, 0x07, 0x80]);
    assert_eq!(
        leaf[EXTENDED_KEY_USAGE],
        [
            0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01
        ]
    );
}

#[test]
fn test_local_tls_reuses_cached_ml_dsa_ca() {
    let temp_dir = tempdir().unwrap();
    let cache = LocalTlsCache::new(temp_dir.path().to_path_buf()).unwrap();
    provision_local_cert(&cache, &localhost_filters()).unwrap();
    let ca_before = cache.get_ca_cert().unwrap().unwrap();

    // A second host loads the cached CA key from PEM to sign its leaf.
    let other = ServerConfigurationHostFilters {
        host: Some("example.test".to_string()),
        ip: None,
    };
    let certified_key = provision_local_cert(&cache, &other).unwrap();

    assert_eq!(cache.get_ca_cert().unwrap().unwrap(), ca_before);
    assert!(crate::mldsa::is_ml_dsa_leaf(&certified_key.cert[0]));
}

// Requirement: a CA or leaf certificate in the cache that is not ML-DSA is not
// used, although its key belongs to it.
#[test]
fn test_local_tls_replaces_cached_ecdsa_certificates() {
    let temp_dir = tempdir().unwrap();
    let cache = LocalTlsCache::new(temp_dir.path().to_path_buf()).unwrap();

    let ecdsa_ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ecdsa_ca_params = rcgen::CertificateParams::default();
    ecdsa_ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ecdsa_ca = ecdsa_ca_params.self_signed(&ecdsa_ca_key).unwrap();
    cache
        .save_ca(&ecdsa_ca.pem(), &ecdsa_ca_key.serialize_pem())
        .unwrap();
    let ecdsa_leaf_key = rcgen::KeyPair::generate().unwrap();
    let issuer = rcgen::Issuer::from_params(&ecdsa_ca_params, &ecdsa_ca_key);
    let ecdsa_leaf = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
        .unwrap()
        .signed_by(&ecdsa_leaf_key, &issuer)
        .unwrap();
    let san_hash = crate::provision::compute_san_hash(&crate::provision::normalize_san_set(
        &localhost_filters(),
    ));
    cache
        .save_leaf(
            &san_hash,
            &ecdsa_leaf.pem(),
            &ecdsa_leaf_key.serialize_pem(),
        )
        .unwrap();

    let certified_key = provision_local_cert(&cache, &localhost_filters()).unwrap();

    assert_ne!(cache.get_ca_cert().unwrap().unwrap(), ecdsa_ca.pem());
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
    let cache = LocalTlsCache::new(temp_dir.path().to_path_buf()).unwrap();
    let certified_key = provision_local_cert(&cache, &localhost_filters()).unwrap();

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
    let cache = LocalTlsCache::new(temp_dir.path().to_path_buf()).unwrap();
    let filters = ServerConfigurationHostFilters {
        host: Some("bücher.test".to_string()),
        ip: None,
    };

    let error = provision_local_cert(&cache, &filters).unwrap_err();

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
        let cache = LocalTlsCache::new(temp_dir.path().to_path_buf()).unwrap();
        cache.save_ca("certificate", "key").unwrap();
        // Not UTF-8. A permission error takes the same path, but tests may run
        // as root, which can read every file.
        std::fs::write(temp_dir.path().join(name), [0xff, 0xfe]).unwrap();
        let read_files =
            || ["ca.crt", "ca.key"].map(|file| std::fs::read(temp_dir.path().join(file)).unwrap());
        let before = read_files();

        let error = provision_local_cert(&cache, &localhost_filters()).unwrap_err();

        assert!(error.to_string().contains(name), "{error}");
        assert_eq!(read_files(), before);
    }
}

// Requirement: a certificate whose key could not be saved does not stay in the
// cache, where it would be served with the old key.
#[test]
fn test_failed_key_write_removes_the_certificate() {
    let temp_dir = tempdir().unwrap();
    let cache = LocalTlsCache::new(temp_dir.path().to_path_buf()).unwrap();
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
    let cache = LocalTlsCache::new(temp_dir.path().to_path_buf()).unwrap();
    let other_dir = tempdir().unwrap();
    let other_cache = LocalTlsCache::new(other_dir.path().to_path_buf()).unwrap();
    let filters = localhost_filters();
    provision_local_cert(&cache, &filters).unwrap();
    provision_local_cert(&other_cache, &filters).unwrap();
    let san_hash = compute_san_hash(&normalize_san_set(&filters));
    let key_name = format!("{san_hash}.key");
    std::fs::copy(
        other_dir.path().join(&key_name),
        temp_dir.path().join(&key_name),
    )
    .unwrap();

    let certified_key = provision_local_cert(&cache, &filters).unwrap();

    assert!(certified_key.keys_match().is_ok());
}

// Requirement: only the owner can read a saved key, also when a file with
// wider permissions was there before.
#[cfg(unix)]
#[test]
fn test_saved_keys_are_private() {
    use std::os::unix::fs::PermissionsExt;

    let temp_dir = tempdir().unwrap();
    let cache = LocalTlsCache::new(temp_dir.path().to_path_buf()).unwrap();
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

fn provider() -> crate::TlsLocalProvider {
    crate::TlsLocalProvider {
        default_cache: std::sync::Arc::default(),
        mounted: std::sync::Arc::new(ferric_tls::observability::MountedCertificates::new(
            ferric_tls::observability::CertificateProvider::Local,
        )),
    }
}

/// The TLS block of `localhost` with a `cache` directive.
fn context(cache: &std::path::Path) -> TlsContext {
    let entry = ferric_core::config::ServerConfigurationDirectiveEntry {
        args: vec![ferric_core::config::ServerConfigurationValue::String(
            cache.to_str().unwrap().to_string(),
            None,
        )],
        ..Default::default()
    };
    TlsContext {
        config: ServerConfigurationBlock {
            directives: std::sync::Arc::new(
                std::iter::once(("cache".to_string(), vec![entry])).collect(),
            ),
            ..Default::default()
        },
        alpn: None,
        domain: localhost_filters(),
        port: 443,
        resolver: None,
        registry: ferric_core::registry::RegistryBuilder::new().build(),
    }
}

// Requirement: `cache` sets the directory, and a directory that cannot be created
// is an error that names it.
#[test]
fn the_cache_directive_sets_the_directory() {
    let temp_dir = tempdir().unwrap();
    let path = temp_dir.path().join("new/cache");
    provider().execute(&mut context(&path)).unwrap();
    assert!(path.join("ca.crt").exists());

    let file = temp_dir.path().join("file");
    std::fs::write(&file, "").unwrap();
    let path = file.join("cache");
    let error = provider().execute(&mut context(&path)).unwrap_err();
    assert!(
        error.to_string().contains(path.to_str().unwrap()),
        "{error}"
    );
}

// Requirement: without a usable data directory, the CA is in a temporary
// directory that exists for as long as the cache.
#[test]
fn a_temporary_cache_exists_while_it_is_used() {
    let temp_dir = tempdir().unwrap();
    let file = temp_dir.path().join("file");
    std::fs::write(&file, "").unwrap();
    for path in [None, Some(file.join("cache"))] {
        let cache = LocalTlsCache::new_or_temporary(path).unwrap();
        provision_local_cert(&cache, &localhost_filters()).unwrap();
        let ca_path = cache.ca_path();
        assert!(ca_path.exists());
        drop(cache);
        assert!(!ca_path.exists());
    }
}

// Requirement: a certificate names its host, so a block for all hosts gets none.
#[test]
fn a_block_for_all_hosts_gets_no_certificate() {
    let temp_dir = tempdir().unwrap();
    let cache = LocalTlsCache::new(temp_dir.path().to_path_buf()).unwrap();
    for host in [None, Some("*".to_string())] {
        let filters = ServerConfigurationHostFilters { host, ip: None };
        let error = provision_local_cert(&cache, &filters).unwrap_err();
        assert!(matches!(error, crate::provision::ProvisionError::NoName));
    }
}

// Requirement: a new release of Rust or Ferric finds the cached certificates, so
// the file names are those of a fixed hash.
#[test]
fn cache_file_names_are_stable() {
    let sans = normalize_san_set(&localhost_filters());
    assert_eq!(
        compute_san_hash(&sans),
        "0a1e18fb37f676fb099ecaf2f1a629918a8574ec33d5d689a4dabba86df63e48"
    );
}
