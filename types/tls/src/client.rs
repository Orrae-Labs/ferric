use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::RwLock;
use rustls::ClientConfig;
use rustls::client::Resumption;

/// How long sessions are resumed after the first of them began.
///
/// The server only shows its certificate in a full handshake. Each resumed
/// session brings tickets for the next one, so without a limit an expired
/// certificate would never be noticed.
const MAX_SESSION_AGE: Duration = Duration::from_hours(1);

/// A TLS client that resumes sessions, but checks the certificate of each server
/// at least once an hour.
#[derive(Debug)]
pub struct ResumingClient {
    current: RwLock<Generation>,
}

#[derive(Debug)]
struct Generation {
    config: Arc<ClientConfig>,
    began: Instant,
}

impl ResumingClient {
    /// Connects with the settings of `config`, but not with its sessions.
    #[must_use]
    pub fn new(config: ClientConfig) -> Self {
        Self {
            current: RwLock::new(Generation::new(config, Instant::now())),
        }
    }

    /// The configuration for a new connection. Do not keep it for later ones.
    #[must_use]
    pub fn config(&self) -> Arc<ClientConfig> {
        self.config_at(Instant::now())
    }

    fn config_at(&self, now: Instant) -> Arc<ClientConfig> {
        {
            let current = self.current.read();
            if !current.is_over(now) {
                return Arc::clone(&current.config);
            }
        }
        let mut current = self.current.write();
        // Another connection can have been faster.
        if current.is_over(now) {
            *current = Generation::new(ClientConfig::clone(&current.config), now);
        }
        Arc::clone(&current.config)
    }
}

impl Generation {
    /// Connections that still use an older generation store their tickets there,
    /// so none of them reaches this one.
    fn new(mut config: ClientConfig, now: Instant) -> Self {
        config.resumption = Resumption::default();
        Self {
            config: Arc::new(config),
            began: now,
        }
    }

    fn is_over(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.began) >= MAX_SESSION_AGE
    }
}

#[cfg(test)]
mod tests {
    use rustls::HandshakeKind;
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};

    use super::*;
    use crate::builder::{client_config_builder, server_config_builder};

    fn client_and_server() -> (ResumingClient, Arc<rustls::ServerConfig>) {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.der().clone()).unwrap();
        let client = client_config_builder()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        let server = server_config_builder()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], key)
            .unwrap();
        (ResumingClient::new(client), Arc::new(server))
    }

    /// Connects, and gives the client its tickets.
    fn connect(client: Arc<ClientConfig>, server: &Arc<rustls::ServerConfig>) -> HandshakeKind {
        let name = ServerName::try_from("localhost").unwrap();
        let mut client = rustls::ClientConnection::new(client, name).unwrap();
        let mut server = rustls::ServerConnection::new(Arc::clone(server)).unwrap();
        while client.wants_write() || server.wants_write() {
            let mut sent = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut sent).unwrap();
            }
            let mut sent = sent.as_slice();
            while !sent.is_empty() {
                server.read_tls(&mut sent).unwrap();
                server.process_new_packets().unwrap();
            }
            let mut answer = Vec::new();
            while server.wants_write() {
                server.write_tls(&mut answer).unwrap();
            }
            let mut answer = answer.as_slice();
            while !answer.is_empty() {
                client.read_tls(&mut answer).unwrap();
                client.process_new_packets().unwrap();
            }
        }
        client.handshake_kind().unwrap()
    }

    // Requirement: sessions are resumed, but the certificate of the server is
    // checked at least once an hour, however often sessions are resumed.
    #[test]
    fn sessions_end_an_hour_after_the_first_one() {
        let (client, server) = client_and_server();
        let start = Instant::now();
        let kinds = [0, 20, 40, 59, 61, 80].map(|minutes| {
            let now = start + Duration::from_mins(minutes);
            connect(client.config_at(now), &server)
        });
        assert_eq!(
            kinds,
            [
                HandshakeKind::Full,
                HandshakeKind::Resumed,
                HandshakeKind::Resumed,
                HandshakeKind::Resumed,
                HandshakeKind::Full,
                HandshakeKind::Resumed,
            ]
        );
    }

    // Requirement: a connection from before the end of the hour does not hand its
    // tickets to later ones.
    #[test]
    fn late_tickets_are_not_used() {
        let (client, server) = client_and_server();
        let before = client.config();
        let after = client.config_at(Instant::now() + Duration::from_mins(61));
        assert_eq!(connect(before, &server), HandshakeKind::Full);
        assert_eq!(connect(after, &server), HandshakeKind::Full);
    }
}
