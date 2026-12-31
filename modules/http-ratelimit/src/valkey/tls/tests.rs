use std::time::Duration;

use ferric_tls::builder::server_config_builder;
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use rustls::server::WebPkiClientVerifier;
use tokio::io::{AsyncWriteExt as _, BufReader};
use tokio_rustls::TlsAcceptor;

use super::*;
use crate::backends::{ValkeyBackend, check};
use crate::config::ValkeyConfig;
use crate::test_valkey::{ALLOWED, answer_setup, config, read_command};

/// A certificate authority with the files for a server and a client.
struct Authority {
    directory: tempfile::TempDir,
    issuer: Issuer<'static, KeyPair>,
}

impl Authority {
    fn new() -> Self {
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let key = KeyPair::generate().unwrap();
        let directory = tempfile::tempdir().unwrap();
        let certificate = params.self_signed(&key).unwrap();
        std::fs::write(directory.path().join("ca.pem"), certificate.pem()).unwrap();
        Self {
            directory,
            issuer: Issuer::new(params, key),
        }
    }

    fn path(&self, name: &str) -> String {
        self.directory.path().join(name).display().to_string()
    }

    /// Writes a new certificate for `localhost`.
    fn issue(&self) -> IdentityFiles {
        let key = KeyPair::generate().unwrap();
        let certificate = CertificateParams::new(vec!["localhost".to_string()])
            .unwrap()
            .signed_by(&key, &self.issuer)
            .unwrap();
        let files = IdentityFiles {
            cert: self.path("cert.pem"),
            key: self.path("key.pem"),
        };
        std::fs::write(&files.cert, certificate.pem()).unwrap();
        std::fs::write(&files.key, key.serialize_pem()).unwrap();
        files
    }

    /// Starts a server that needs a certificate of this authority from its clients.
    async fn server(&self) -> String {
        let (chain, key) = read_identity(&self.issue()).unwrap();
        let clients = Arc::new(read_authorities(&self.path("ca.pem")).unwrap());
        let provider = Arc::new(ferric_tls::builder::post_quantum_provider());
        let verifier = WebPkiClientVerifier::builder_with_provider(clients, provider)
            .build()
            .unwrap();
        let config = server_config_builder()
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(chain, key)
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let Ok(mut stream) = acceptor.accept(stream).await else {
                    continue;
                };
                let (reader, mut writer) = tokio::io::split(&mut stream);
                let mut reader = BufReader::new(reader);
                while let Some(args) = read_command(&mut reader).await {
                    let answer = if args[0] == "EVALSHA" {
                        ALLOWED.to_string()
                    } else {
                        answer_setup(&args)
                    };
                    writer.write_all(answer.as_bytes()).await.unwrap();
                    writer.flush().await.unwrap();
                }
            }
        });
        format!("valkeys://localhost:{port}")
    }
}

fn config_with(url: &str, ca: Option<&Authority>, identity: Option<IdentityFiles>) -> ValkeyConfig {
    ValkeyConfig {
        tls: TlsFiles {
            ca: ca.map(|authority| authority.path("ca.pem")),
            identity,
        },
        ..config(url, "", Duration::from_secs(5))
    }
}

// Requirement: Ferric and the server only talk if each has a certificate that the other
// one trusts.
#[tokio::test]
async fn both_sides_need_a_trusted_certificate() {
    let authority = Authority::new();
    let other = Authority::new();
    let url = authority.server().await;
    let identity = authority.issue();
    for (ca, identity, problem) in [
        (Some(&authority), Some(identity.clone()), None),
        (
            Some(&other),
            Some(identity.clone()),
            Some("invalid peer certificate"),
        ),
        (None, Some(identity), Some("invalid peer certificate")),
        (Some(&authority), None, Some("CertificateRequired")),
        (Some(&authority), Some(other.issue()), Some("alert")),
    ] {
        let backend = ValkeyBackend::new(&config_with(&url, ca, identity)).unwrap();
        match (check(&backend).await, problem) {
            (Ok(()), None) => {}
            (Err(message), Some(problem)) => assert!(message.contains(problem), "{message}"),
            (result, problem) => panic!("{result:?} instead of {problem:?}"),
        }
    }
}

// Requirement: a reload uses new certificates in the same files.
#[test]
fn settings_are_equal_while_the_certificates_are() {
    let authority = Authority::new();
    let identity = authority.issue();
    let config = config_with("valkeys://localhost", Some(&authority), Some(identity));
    let before = ValkeyBackend::new(&config).unwrap();
    assert!(before.has_same_tls(&ValkeyBackend::new(&config).unwrap()));
    authority.issue();
    assert!(!before.has_same_tls(&ValkeyBackend::new(&config).unwrap()));
}

#[test]
fn files_that_cannot_be_used_are_named() {
    let authority = Authority::new();
    let identity = authority.issue();
    let missing = authority.path("missing.pem");
    let empty = authority.path("empty.pem");
    std::fs::write(&empty, "").unwrap();
    let other = Authority::new();
    let foreign_key = IdentityFiles {
        key: other.issue().key,
        ..identity.clone()
    };
    for (ca, identity, problem) in [
        (Some(&missing), None, "`ca` file"),
        (Some(&empty), None, "`ca` file"),
        (
            None,
            Some(IdentityFiles {
                cert: missing.clone(),
                ..identity.clone()
            }),
            "`cert` file",
        ),
        (
            None,
            Some(IdentityFiles {
                key: missing.clone(),
                ..identity
            }),
            "`key` file",
        ),
        (None, Some(foreign_key), "with the key"),
    ] {
        let files = TlsFiles {
            ca: ca.cloned(),
            identity,
        };
        let name = ServerName::try_from("localhost").unwrap();
        let error = TlsSettings::read(name, &files).err().unwrap();
        assert!(error.to_string().contains(problem), "{error}");
    }
}
