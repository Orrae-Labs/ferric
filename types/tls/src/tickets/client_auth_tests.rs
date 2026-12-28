//! Resumption between hosts that share ticket keys, with a real rustls client.

use std::sync::Arc;

use ferron_core::config::{
    ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationValue,
};
use rustls::HandshakeKind;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};

use crate::builder::{build_server_config_builder, build_ticketer, client_config_builder};
use crate::config::{TlsClientAuthConfig, TlsCryptoConfig};

struct Identity {
    cert: CertificateDer<'static>,
    key: PrivatePkcs8KeyDer<'static>,
    pem: String,
}

fn identity() -> Identity {
    let key_pair = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
        .unwrap()
        .self_signed(&key_pair)
        .unwrap();
    Identity {
        cert: cert.der().clone(),
        key: PrivatePkcs8KeyDer::from(key_pair.serialize_der()),
        pem: cert.pem(),
    }
}

fn entry(
    args: Vec<ServerConfigurationValue>,
    children: Option<ServerConfigurationBlock>,
) -> Vec<ServerConfigurationDirectiveEntry> {
    vec![ServerConfigurationDirectiveEntry {
        args,
        children,
        span: None,
    }]
}

fn block(
    directives: Vec<(&str, Vec<ServerConfigurationDirectiveEntry>)>,
) -> ServerConfigurationBlock {
    ServerConfigurationBlock {
        directives: Arc::new(
            directives
                .into_iter()
                .map(|(name, entries)| (name.to_owned(), entries))
                .collect(),
        ),
        matchers: rustc_hash::FxHashMap::default(),
        span: None,
    }
}

fn string(value: &std::path::Path) -> Vec<ServerConfigurationValue> {
    vec![ServerConfigurationValue::String(
        value.display().to_string(),
        None,
    )]
}

/// A server as a TLS provider builds it from a `tls` block with this
/// `client_auth_ca` (none: no `client_auth`).
fn server(
    identity: &Identity,
    ticket_keys: &std::path::Path,
    client_ca: Option<(&std::path::Path, bool)>,
) -> Arc<rustls::ServerConfig> {
    let keys = block(vec![("file", entry(string(ticket_keys), None))]);
    let mut directives = vec![("ticket_keys", entry(Vec::new(), Some(keys)))];
    if let Some((client_ca, required)) = client_ca {
        directives.push(("client_auth", entry(Vec::new(), None)));
        directives.push((
            "client_auth_required",
            entry(
                vec![ServerConfigurationValue::Boolean(required, None)],
                None,
            ),
        ));
        directives.push(("client_auth_ca", entry(string(client_ca), None)));
    }
    let config = block(directives);
    let mut server = build_server_config_builder(
        &TlsCryptoConfig::default(),
        &TlsClientAuthConfig::from_config(&config).unwrap(),
    )
    .unwrap()
    .with_single_cert(
        vec![identity.cert.clone()],
        PrivateKeyDer::Pkcs8(identity.key.clone_key()),
    )
    .unwrap();
    server.ticketer = build_ticketer(&config).unwrap().unwrap();
    Arc::new(server)
}

/// Connects, lets the client receive its tickets, and returns the kind of the
/// handshake and whether the server knows the client's certificate.
fn connect(
    server: &Arc<rustls::ServerConfig>,
    client: &Arc<rustls::ClientConfig>,
) -> Result<(HandshakeKind, bool), rustls::Error> {
    let mut client = rustls::ClientConnection::new(
        Arc::clone(client),
        ServerName::try_from("localhost").unwrap(),
    )?;
    let mut server = rustls::ServerConnection::new(Arc::clone(server))?;
    while client.wants_write() || server.wants_write() {
        let mut buffer = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut buffer).unwrap();
        }
        let mut received = buffer.as_slice();
        while !received.is_empty() {
            server.read_tls(&mut received).unwrap();
            server.process_new_packets()?;
        }
        buffer.clear();
        while server.wants_write() {
            server.write_tls(&mut buffer).unwrap();
        }
        let mut received = buffer.as_slice();
        while !received.is_empty() {
            client.read_tls(&mut received).unwrap();
            client.process_new_packets()?;
        }
    }
    Ok((
        server.handshake_kind().unwrap(),
        server.peer_certificates().is_some(),
    ))
}

// Requirement: a client cannot use a ticket to skip a client certificate check
// that the server which issued the ticket did not make.
#[test]
fn a_ticket_does_not_replace_a_client_certificate_check() {
    let directory = tempfile::tempdir().unwrap();
    let keys = directory.path().join("tickets.key");
    crate::tickets::generate_initial_ticket_keys(keys.to_str().unwrap(), 3).unwrap();
    let ca_file = |name: &str, identity: &Identity| {
        let path = directory.path().join(name);
        std::fs::write(&path, &identity.pem).unwrap();
        path
    };

    let localhost = identity();
    let trusted = identity();
    let ca = ca_file("ca.pem", &trusted);
    let other_ca = ca_file("other-ca.pem", &identity());

    let public = server(&localhost, &keys, None);
    let optional = server(&localhost, &keys, Some((&ca, false)));
    let required = server(&localhost, &keys, Some((&ca, true)));
    let other = server(&localhost, &keys, Some((&other_ca, true)));

    let client = |identity: Option<&Identity>| {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(localhost.cert.clone()).unwrap();
        let builder = client_config_builder()
            .unwrap()
            .with_root_certificates(roots);
        Arc::new(match identity {
            Some(identity) => builder
                .with_client_auth_cert(
                    vec![identity.cert.clone()],
                    PrivateKeyDer::Pkcs8(identity.key.clone_key()),
                )
                .unwrap(),
            None => builder.with_no_client_auth(),
        })
    };

    for issuer in [&public, &optional] {
        let anonymous = client(None);
        connect(issuer, &anonymous).unwrap();
        assert_eq!(
            connect(&required, &anonymous).unwrap_err(),
            rustls::Error::NoCertificatesPresented
        );
    }
    let authenticated = client(Some(&trusted));
    connect(&required, &authenticated).unwrap();
    // Both test CAs have the same subject, so only the signature tells them apart.
    assert_eq!(
        connect(&other, &authenticated).unwrap_err(),
        rustls::Error::InvalidCertificate(rustls::CertificateError::BadSignature)
    );

    // A server for hosts without client certificates does not take over the
    // identity in the ticket of another one either.
    let authenticated = client(Some(&trusted));
    connect(&required, &authenticated).unwrap();
    assert_eq!(
        connect(&public, &authenticated).unwrap(),
        (HandshakeKind::Full, false)
    );

    // Equal settings, such as those of another server in a cluster or those
    // after a reload, still resume.
    for (first, second, has_certificate) in [
        (&public, server(&localhost, &keys, None), false),
        (
            &required,
            server(&localhost, &keys, Some((&ca, true))),
            true,
        ),
        (
            &optional,
            server(&localhost, &keys, Some((&ca, false))),
            true,
        ),
    ] {
        let client = client(Some(&trusted));
        assert_eq!(
            connect(first, &client).unwrap(),
            (HandshakeKind::Full, has_certificate)
        );
        assert_eq!(
            connect(&second, &client).unwrap(),
            (HandshakeKind::Resumed, has_certificate)
        );
    }
}
