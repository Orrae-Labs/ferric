use std::path::Path;
use std::time::Duration;
use std::{io::Write, net::IpAddr};

use rand::RngCore;
use rsa::pkcs8::EncodePrivateKey;
use rustls::client::danger::{ServerCertVerified, ServerCertVerifier};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use testcontainers::{
    ContainerAsync, GenericImage, ImageExt, TestcontainersError,
    core::{ContainerPort, Mount, WaitFor},
    runners::AsyncRunner,
};

mod common;

const WRITABLE_CACHE: &str = "/var/cache/ferron-acme";

#[derive(Debug, Clone)]
struct DnsConfig {
    key_name: String,
    key_secret: String,
    domains: Vec<String>,
}

#[derive(Debug, Clone)]
enum Challenge {
    Http01,
    TlsAlpn01,
    Dns01(DnsConfig),
}

struct KeyOids {
    algorithm: &'static [u32],
    named_curve: Option<&'static [u32]>,
}

#[derive(Debug, Clone, Copy)]
enum CsrConfig {
    Unspecified,
    Rsa,
    EcdsaP384,
}

#[derive(Debug)]
struct NoServerVerifier;

impl ServerCertVerifier for NoServerVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        use rustls::SignatureScheme::*;
        vec![
            ECDSA_NISTP384_SHA384,
            ECDSA_NISTP256_SHA256,
            ED25519,
            RSA_PSS_SHA512,
            RSA_PSS_SHA384,
            RSA_PSS_SHA256,
            RSA_PKCS1_SHA512,
            RSA_PKCS1_SHA384,
            RSA_PKCS1_SHA256,
        ]
    }
}

async fn create_pebble_container(
    network: &str,
    config_file: &Path,
    cert_dir: &Path,
    resolv_conf: Option<&Path>,
) -> Result<ContainerAsync<GenericImage>, TestcontainersError> {
    let mut builder = GenericImage::new("ghcr.io/letsencrypt/pebble", "latest")
        .with_exposed_port(ContainerPort::Tcp(14000))
        // Wait for Pebble to be ready.
        // Since we can't easily do a secure HTTP check against self-signed cert in wait strategy,
        // we'll wait some time.
        .with_wait_for(WaitFor::seconds(5))
        .with_network(network)
        .with_hostname("pebble")
        .with_mount(Mount::bind_mount(
            config_file.to_string_lossy().to_string(),
            "/etc/pebble-config.json",
        ))
        .with_mount(Mount::bind_mount(
            cert_dir.to_string_lossy().to_string(),
            "/etc/certs",
        ))
        .with_cmd(vec!["-config", "/etc/pebble-config.json"]);

    if let Some(resolv_path) = resolv_conf {
        builder = builder.with_mount(Mount::bind_mount(
            resolv_path.to_string_lossy().to_string(),
            "/etc/resolv.conf",
        ));
    }

    builder.start().await
}

async fn create_ferron_container(
    network: &str,
    webroot_dir: &Path,
    config_file: &Path,
    cache_dir: &Path,
    alias: &str,
    resolv_conf: Option<&Path>,
) -> Result<ContainerAsync<GenericImage>, TestcontainersError> {
    let ferron_image = self::common::build_ferron_image().await?;
    let mut builder = ferron_image
        .with_exposed_port(ContainerPort::Tcp(80))
        .with_exposed_port(ContainerPort::Tcp(443))
        // No wait strategy here because we want to test availability which might take time due to ACME
        .with_network(network)
        .with_hostname(alias)
        .with_mount(Mount::bind_mount(
            webroot_dir.to_string_lossy().to_string(),
            "/var/www/ferron",
        ))
        .with_mount(Mount::bind_mount(
            config_file.to_string_lossy().to_string(),
            "/etc/ferron.conf",
        ))
        .with_mount(Mount::bind_mount(
            cache_dir.to_string_lossy().to_string(),
            WRITABLE_CACHE,
        ));

    if let Some(resolv_path) = resolv_conf {
        builder = builder.with_mount(Mount::bind_mount(
            resolv_path.to_string_lossy().to_string(),
            "/etc/resolv.conf",
        ));
    }

    builder.start().await
}

async fn create_bind9_container(
    network: &str,
    bind9_config_file: &Path,
    zones_dir: &Path,
) -> Result<ContainerAsync<GenericImage>, TestcontainersError> {
    let bind9_image = self::common::build_bind9_image().await?;
    bind9_image
        .with_exposed_port(ContainerPort::Tcp(53))
        .with_exposed_port(ContainerPort::Udp(53))
        .with_wait_for(WaitFor::seconds(3))
        .with_network(network)
        .with_hostname("bind9")
        .with_mount(Mount::bind_mount(
            bind9_config_file.to_string_lossy().to_string(),
            "/etc/bind/named.conf.tmpl",
        ))
        .with_mount(Mount::bind_mount(
            zones_dir.to_string_lossy().to_string(),
            "/etc/bind/zones",
        ))
        .start()
        .await
}

fn generate_tsig_secret_base64() -> String {
    let mut key_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut key_bytes);

    base64::Engine::encode(&base64::engine::general_purpose::STANDARD, key_bytes)
}

pub fn generate_bind9_named_conf_tmpl(
    domains: &[&str],
    tsig_key_name: &str,
    tsig_key_secret: &str,
) -> String {
    let mut conf = String::new();

    conf.push_str(&format!(
        r#"key "{}" {{
    algorithm HMAC-SHA256;
    secret "{}";
}};

"#,
        tsig_key_name, tsig_key_secret
    ));

    conf.push_str(
        r#"options {
    directory "/var/lib/bind";

    // Allow RFC 2136 updates from localhost
    allow-update {
        127.0.0.1;
        ::1;
        10.0.0.0/8;      // Docker network ranges
        172.16.0.0/12;
        192.168.0.0/16;
    };

    // Logging
    querylog yes;

    // Disable DNSSEC validation to make it work with Docker's DNS server
    dnssec-validation no;
};

"#,
    );

    conf.push_str(
        r#"logging {
    channel default_debug {
        file "/var/log/bind/named.log";
        severity dynamic;
        print-time yes;
    };

    channel update_log {
        file "/var/log/bind/update.log";
        severity info;
    };

    category default { default_debug; };
    category update { update_log; };
};

"#,
    );

    for domain in domains {
        conf.push_str(&format!(
            r#"zone "{}" {{
    type primary;
    file "/etc/bind/zones/db.{}";
    allow-update {{ key "{}"; }};
}};

"#,
            domain, domain, tsig_key_name
        ));
    }

    conf.push_str(
        r#"zone "." {
    type forward;
    {{FORWARDERS}}
    forward only;
};

"#,
    );

    conf
}

pub fn generate_bind9_zone_file(domain: &str) -> String {
    format!(
        r#"$TTL 300
@   IN  SOA bind9. admin.{domain}. (
            2024051901  ; serial
            3600        ; refresh
            1800        ; retry
            604800      ; expire
            300         ; minimum
            )

    IN  NS  bind9.

; Wildcard record for DNS-01 challenges
*   IN  TXT "placeholder"
"#,
        domain = domain,
    )
}

pub fn generate_custom_resolv_conf(
    bind9_container_ip: &IpAddr,
    search_domains: Option<&[&str]>,
) -> String {
    let mut conf = String::new();

    conf.push_str(&format!("nameserver {}\n", bind9_container_ip));

    if let Some(domains) = search_domains
        && !domains.is_empty()
    {
        conf.push_str("search ");
        conf.push_str(&domains.join(" "));
        conf.push('\n');
    }

    conf.push_str("options edns0 trust-ad\n");
    conf.push_str("search .\n");

    conf
}

/// The BIND 9 container and the files that it and the other containers mount,
/// which are dropped after it.
struct DnsFixture {
    _container: ContainerAsync<GenericImage>,
    _bind9_config: tempfile::NamedTempFile,
    resolv_conf: tempfile::NamedTempFile,
    _zones_dir: tempfile::TempDir,
}

impl DnsFixture {
    async fn start(network: &str, dns_config: &DnsConfig) -> Self {
        let zones_dir = common::create_temp_dir();
        let mut bind9_config = common::create_temp_file();
        let mut resolv_conf = common::create_temp_file();

        let domains: Vec<&str> = dns_config.domains.iter().map(String::as_str).collect();
        bind9_config
            .as_file_mut()
            .write_all(
                generate_bind9_named_conf_tmpl(
                    &domains,
                    &dns_config.key_name,
                    &dns_config.key_secret,
                )
                .as_bytes(),
            )
            .unwrap();
        for domain in domains {
            common::write_file(
                zones_dir.path().join(format!("db.{domain}")),
                generate_bind9_zone_file(domain).as_bytes(),
            )
            .unwrap();
        }

        let container = create_bind9_container(network, bind9_config.path(), zones_dir.path())
            .await
            .unwrap();
        resolv_conf
            .as_file_mut()
            .write_all(
                generate_custom_resolv_conf(
                    &container.get_bridge_ip_address().await.unwrap(),
                    None,
                )
                .as_bytes(),
            )
            .unwrap();

        Self {
            _container: container,
            _bind9_config: bind9_config,
            resolv_conf,
            _zones_dir: zones_dir,
        }
    }
}

async fn wait_for_https(hostname: &str, port: u16, attempts: usize) -> bool {
    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .resolve(
            hostname,
            std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port)),
        )
        .build()
        .unwrap();
    for _ in 0..attempts {
        if let Ok(response) = client
            .get(format!("https://{hostname}:{port}/"))
            .send()
            .await
            && response.status().is_success()
        {
            return true;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    false
}

async fn test_acme_common(
    challenge: Challenge,
    hostname: &str,
    cache_path: &str,
    extra_host_config: &str,
    csr_config: CsrConfig,
) -> String {
    common::ensure_crypto_provider();

    let webroot_dir = crate::common::create_temp_dir();
    let cert_dir = crate::common::create_temp_dir();
    let cache_dir = crate::common::create_temp_dir();

    let mut ferron_config = crate::common::create_temp_file();
    let mut pebble_config = crate::common::create_temp_file();

    let (cert, key) = match csr_config {
        CsrConfig::Unspecified | CsrConfig::EcdsaP384 => {
            let cert_key =
                rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
            (cert_key.cert, cert_key.signing_key)
        }
        CsrConfig::Rsa => {
            // Since `ring` doesn't support RSA key generation, let's use RustCrypto instead
            let mut rng = rand::thread_rng();
            let private_key = rsa::RsaPrivateKey::new(&mut rng, 2048).unwrap();

            let pem_string = private_key
                .to_pkcs8_pem(rsa::pkcs8::LineEnding::LF)
                .unwrap();

            let key = rcgen::KeyPair::from_pem_and_sign_algo(&pem_string, &rcgen::PKCS_RSA_SHA256)
                .unwrap();
            let params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();

            let cert = params.self_signed(&key).unwrap();
            (cert, key)
        }
    };

    std::fs::write(cert_dir.path().join("ca.crt"), cert.pem()).unwrap();
    std::fs::write(cert_dir.path().join("ca.key"), key.serialize_pem()).unwrap();

    pebble_config
        .as_file_mut()
        .write_all(
            br#"{
  "pebble": {
    "listenAddress": "0.0.0.0:14000",
    "managementListenAddress": "0.0.0.0:15000",
    "certificate": "/etc/certs/ca.crt",
    "privateKey": "/etc/certs/ca.key",
    "httpPort": 80,
    "tlsPort": 443,
    "externalAccountBindingRequired": false,
    "domainBlocklist": [],
    "retryAfter": {
      "authz": 3,
      "order": 5
    }
  }
}"#,
        )
        .unwrap();

    let (challenge_type, dns_provider_config) = match &challenge {
        Challenge::Http01 => ("http-01", String::new()),
        Challenge::TlsAlpn01 => ("tls-alpn-01", String::new()),
        Challenge::Dns01(dns_config) => (
            "dns-01",
            format!(
                r#"    dns {{
      provider rfc2136
      server "udp://bind9:53"
      key_name "{}"
      key_secret "{}"
      key_algorithm "HMAC-SHA256"
    }}"#,
                dns_config.key_name, dns_config.key_secret
            ),
        ),
    };

    let csr_ferron_config = match csr_config {
        CsrConfig::Unspecified => "",
        CsrConfig::Rsa => "key_algo PKCS_RSA_SHA256\nkey_size 2048",
        CsrConfig::EcdsaP384 => "key_algo PKCS_ECDSA_P384_SHA384",
    };

    ferron_config
        .as_file_mut()
        .write_all(
            format!(
                r#"
{{
  console_log
}}

{} {{
  tls {{
    provider acme
    cache "{}"
    directory "https://pebble:14000/dir"
    no_verification true
    challenge "{}"
    {}
    {}
    {}
  }}
  root "/var/www/ferron"
}}
"#,
                hostname,
                cache_path,
                challenge_type,
                extra_host_config,
                csr_ferron_config,
                dns_provider_config
            )
            .as_bytes(),
        )
        .unwrap();

    self::common::write_file(
        webroot_dir.path().join("index.html"),
        b"Ferron is installed successfully!",
    )
    .unwrap();

    let network = format!("e2e-test-ferronacme-{}", hostname);

    let dns = match &challenge {
        Challenge::Http01 | Challenge::TlsAlpn01 => None,
        Challenge::Dns01(dns_config) => Some(DnsFixture::start(&network, dns_config).await),
    };

    let _pebble = create_pebble_container(
        &network,
        pebble_config.path(),
        cert_dir.path(),
        dns.as_ref().map(|dns| dns.resolv_conf.path()),
    )
    .await
    .unwrap();

    let ferron = create_ferron_container(
        &network,
        webroot_dir.path(),
        ferron_config.path(),
        cache_dir.path(),
        hostname,
        dns.as_ref().map(|dns| dns.resolv_conf.path()),
    )
    .await
    .unwrap();

    let port = ferron
        .get_host_port_ipv4(ContainerPort::Tcp(443))
        .await
        .unwrap();

    assert!(
        wait_for_https(hostname, port, 100).await,
        "Failed to connect to Ferron via HTTPS with auto-obtained certificate"
    );

    let requested_key = match csr_config {
        CsrConfig::Unspecified => None,
        CsrConfig::Rsa => Some(KeyOids {
            algorithm: &[1, 2, 840, 113549, 1, 1, 1],
            named_curve: None,
        }),
        CsrConfig::EcdsaP384 => Some(KeyOids {
            algorithm: &[1, 2, 840, 10045, 2, 1],
            named_curve: Some(&[1, 3, 132, 0, 34]),
        }),
    };
    if let Some(requested_key) = requested_key {
        let tcp_socket = tokio::net::TcpStream::connect((
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
            port,
        ))
        .await
        .unwrap();
        let client = tokio_rustls::client::TlsConnector::from(std::sync::Arc::new(
            rustls::ClientConfig::builder()
                .dangerous()
                .with_custom_certificate_verifier(std::sync::Arc::new(NoServerVerifier))
                .with_no_client_auth(),
        ))
        .connect(
            rustls_pki_types::ServerName::try_from(hostname.to_owned()).unwrap(),
            tcp_socket,
        )
        .await
        .unwrap();

        let peer_certificates = client.get_ref().1.peer_certificates().unwrap();
        let leaf = peer_certificates.first().cloned().unwrap();
        let leaf_asn = rasn::der::decode::<rasn_pkix::Certificate>(&leaf).unwrap();

        let leaf_key_algorithm = &leaf_asn.tbs_certificate.subject_public_key_info.algorithm;
        assert_eq!(
            &*leaf_key_algorithm.algorithm, requested_key.algorithm,
            "Obtained TLS certificate doesn't use the public key algorithm of {csr_config:?}"
        );
        if let Some(named_curve) = requested_key.named_curve {
            let parameters = leaf_key_algorithm.parameters.as_ref().unwrap();
            let leaf_curve =
                rasn::der::decode::<rasn::types::ObjectIdentifier>(parameters.as_bytes()).unwrap();
            assert_eq!(
                &*leaf_curve, named_curve,
                "Obtained TLS certificate doesn't use the curve of {csr_config:?}"
            );
        }
    }

    String::from_utf8(ferron.stdout_to_vec().await.unwrap()).unwrap()
}

#[tokio::test]
async fn test_acme_http01() {
    test_acme_common(
        Challenge::Http01,
        "ferron-http01",
        WRITABLE_CACHE,
        "",
        CsrConfig::Unspecified,
    )
    .await;
}

#[tokio::test]
async fn test_acme_http01_rsa() {
    test_acme_common(
        Challenge::Http01,
        "ferron-http01-rsa",
        WRITABLE_CACHE,
        "",
        CsrConfig::Rsa,
    )
    .await;
}

#[tokio::test]
async fn test_acme_http01_ecdsa() {
    test_acme_common(
        Challenge::Http01,
        "ferron-http01-ecdsa",
        WRITABLE_CACHE,
        "",
        CsrConfig::EcdsaP384,
    )
    .await;
}

#[tokio::test]
async fn test_acme_tls_alpn_01() {
    test_acme_common(
        Challenge::TlsAlpn01,
        "ferron-tlsalpn01",
        WRITABLE_CACHE,
        "",
        CsrConfig::Unspecified,
    )
    .await;
}

#[tokio::test]
async fn test_acme_broken_cache() {
    // Requirement: a cache that cannot be written does not stop issuance.
    // Ferron runs as `nobody` in the test image, which has no access to /root.
    let ferron_log = test_acme_common(
        Challenge::Http01,
        "ferron-brokencache",
        "/root/cache",
        "",
        CsrConfig::Unspecified,
    )
    .await;

    assert!(
        ferron_log.contains(
            "Failed to acquire ACME provisioning lock for ferron-brokencache, \
             proceeding without it: Permission denied"
        ),
        "Ferron did not report the unwritable cache:\n{ferron_log}"
    );
}

#[tokio::test]
async fn test_acme_ondemand() {
    test_acme_common(
        Challenge::TlsAlpn01,
        "ferron-ondemand",
        WRITABLE_CACHE,
        "on_demand",
        CsrConfig::Unspecified,
    )
    .await;
}

#[tokio::test]
async fn test_acme_http01_ondemand() {
    test_acme_common(
        Challenge::Http01,
        "ferron-http01-ondemand",
        WRITABLE_CACHE,
        "on_demand",
        CsrConfig::Unspecified,
    )
    .await;
}

#[tokio::test]
async fn test_acme_dns01_basic() {
    let dns_config = DnsConfig {
        key_name: "ferron-test-key".to_string(),
        key_secret: generate_tsig_secret_base64(),
        domains: vec!["ferron-dns01".to_string()],
    };
    test_acme_common(
        Challenge::Dns01(dns_config),
        "ferron-dns01",
        WRITABLE_CACHE,
        "",
        CsrConfig::Unspecified,
    )
    .await;
}

#[tokio::test]
async fn test_acme_dns01_ondemand() {
    let dns_config = DnsConfig {
        key_name: "ferron-test-key-ondemand".to_string(),
        key_secret: generate_tsig_secret_base64(),
        domains: vec!["ferron-dns01-ondemand".to_string()],
    };
    test_acme_common(
        Challenge::Dns01(dns_config),
        "ferron-dns01-ondemand",
        WRITABLE_CACHE,
        "on_demand",
        CsrConfig::Unspecified,
    )
    .await;
}

#[tokio::test]
async fn test_acme_fallback_provider() {
    common::ensure_crypto_provider();

    let webroot_dir = crate::common::create_temp_dir();
    let cert_dir = crate::common::create_temp_dir();
    let cache_dir = crate::common::create_temp_dir();

    let mut ferron_config = crate::common::create_temp_file();
    let mut pebble_config = crate::common::create_temp_file();

    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    std::fs::write(cert_dir.path().join("ca.crt"), cert.cert.pem()).unwrap();
    std::fs::write(
        cert_dir.path().join("ca.key"),
        cert.signing_key.serialize_pem(),
    )
    .unwrap();

    pebble_config
        .as_file_mut()
        .write_all(
            br#"{
  "pebble": {
    "listenAddress": "0.0.0.0:14000",
    "managementListenAddress": "0.0.0.0:15000",
    "certificate": "/etc/certs/ca.crt",
    "privateKey": "/etc/certs/ca.key",
    "httpPort": 80,
    "tlsPort": 443,
    "externalAccountBindingRequired": false,
    "domainBlocklist": [],
    "retryAfter": {
      "authz": 3,
      "order": 5
    }
  }
}"#,
        )
        .unwrap();

    // The primary provider points to a non-existent host (will fail).
    // The fallback provider points to Pebble (will succeed).
    ferron_config
        .as_file_mut()
        .write_all(
            r#"
ferron-fallback {
  tls {
    provider acme
    cache "/var/cache/ferron-acme"
    directory "https://nonexistent-acme-ca.example.com/directory"
    challenge "http-01"
    contact "admin@example.com"
    no_verification true

    fallback {
      directory "https://pebble:14000/dir"
      contact "admin@example.com"
      no_verification true
    }
  }
  root "/var/www/ferron"
}
"#
            .to_string()
            .as_bytes(),
        )
        .unwrap();

    self::common::write_file(
        webroot_dir.path().join("index.html"),
        b"Ferron is installed successfully!",
    )
    .unwrap();

    let network = "e2e-test-ferronacme-fallback";

    let _pebble = create_pebble_container(network, pebble_config.path(), cert_dir.path(), None)
        .await
        .unwrap();

    let ferron = create_ferron_container(
        network,
        webroot_dir.path(),
        ferron_config.path(),
        cache_dir.path(),
        "ferron-fallback",
        None,
    )
    .await
    .unwrap();

    let port = ferron
        .get_host_port_ipv4(ContainerPort::Tcp(443))
        .await
        .unwrap();

    assert!(
        wait_for_https("ferron-fallback", port, 100).await,
        "Failed to connect to Ferron via HTTPS with fallback ACME provider"
    );
}

/// Two nodes share one cache directory. Exactly one must win the certificate
/// lock and obtain the certificate; the peer reuses it, so the CA issues one
/// certificate and no lockfiles remain.
#[tokio::test]
async fn test_acme_http01_shared_cache_two_nodes() {
    common::ensure_crypto_provider();

    let hostname = "ferron-shared";
    let webroot_dir = self::common::create_temp_dir();
    let cert_dir = self::common::create_temp_dir();
    // Single shared cache dir bind-mounted into both Ferron containers.
    let cache_dir = self::common::create_temp_dir();
    let mut ferron_config = self::common::create_temp_file();
    let mut pebble_config = self::common::create_temp_file();

    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    std::fs::write(cert_dir.path().join("ca.crt"), cert.cert.pem()).unwrap();
    std::fs::write(
        cert_dir.path().join("ca.key"),
        cert.signing_key.serialize_pem(),
    )
    .unwrap();

    pebble_config
        .as_file_mut()
        .write_all(
            br#"{
  "pebble": {
    "listenAddress": "0.0.0.0:14000",
    "managementListenAddress": "0.0.0.0:15000",
    "certificate": "/etc/certs/ca.crt",
    "privateKey": "/etc/certs/ca.key",
    "httpPort": 80,
    "tlsPort": 443,
    "externalAccountBindingRequired": false,
    "domainBlocklist": [],
    "retryAfter": {
      "authz": 3,
      "order": 5
    }
  }
}"#,
        )
        .unwrap();

    ferron_config
        .as_file_mut()
        .write_all(
            format!(
                r#"
{} {{
  tls {{
    provider acme
    cache "/var/cache/ferron-acme"
    directory "https://pebble:14000/dir"
    no_verification true
    challenge "http-01"
  }}
  root "/var/www/ferron"
}}
"#,
                hostname
            )
            .as_bytes(),
        )
        .unwrap();

    self::common::write_file(
        webroot_dir.path().join("index.html"),
        b"Ferron is installed successfully!",
    )
    .unwrap();

    let network = "e2e-test-ferronacme-shared";

    let pebble = create_pebble_container(network, pebble_config.path(), cert_dir.path(), None)
        .await
        .unwrap();

    let ferron1 = create_ferron_container(
        network,
        webroot_dir.path(),
        ferron_config.path(),
        cache_dir.path(),
        hostname,
        None,
    )
    .await
    .unwrap();
    let ferron2 = create_ferron_container(
        network,
        webroot_dir.path(),
        ferron_config.path(),
        cache_dir.path(),
        hostname,
        None,
    )
    .await
    .unwrap();

    let port1 = ferron1
        .get_host_port_ipv4(ContainerPort::Tcp(443))
        .await
        .unwrap();
    let port2 = ferron2
        .get_host_port_ipv4(ContainerPort::Tcp(443))
        .await
        .unwrap();

    let (success1, success2) = tokio::join!(
        wait_for_https(hostname, port1, 150),
        wait_for_https(hostname, port2, 150),
    );

    assert!(
        success1 && success2,
        "Both Ferron nodes must serve HTTPS with the shared-cached certificate \
         (node1: {success1}, node2: {success2})"
    );

    // Lock release is async after issuance, so allow a grace period.
    let mut cert_files = Vec::new();
    let mut lock_files = Vec::new();
    for _ in 0..30 {
        cert_files.clear();
        lock_files.clear();
        let mut entries = tokio::fs::read_dir(cache_dir.path()).await.unwrap();
        while let Some(entry) = entries.next_entry().await.unwrap() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with("certificate_") {
                cert_files.push(name);
            } else if name.starts_with("lock_") {
                lock_files.push(name);
            }
        }
        if cert_files.len() == 1 && lock_files.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }

    assert_eq!(
        cert_files.len(),
        1,
        "Expected exactly one shared certificate file, found: {cert_files:?}"
    );
    assert!(
        lock_files.is_empty(),
        "Expected no leftover lockfiles after issuance, found: {lock_files:?}"
    );

    // Nodes that order separately overwrite the same cache file, so only the CA
    // sees a duplicate.
    let pebble_log = String::from_utf8(pebble.stdout_to_vec().await.unwrap()).unwrap();
    assert_eq!(
        pebble_log.matches("Issued certificate serial ").count(),
        1,
        "Expected one issued certificate for both nodes:\n{pebble_log}"
    );
}
