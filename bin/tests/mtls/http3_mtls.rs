//! Client certificates over HTTP/3, on their own and between two Ferrics.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Buf as _;
use parking_lot::Mutex;
use rcgen::{PKCS_ECDSA_P256_SHA256, PKCS_ML_DSA_65};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{
    ClientSessionMemoryCache, ClientSessionStore, Resumption, Tls13ClientSessionValue,
};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{AlertDescription, DigitallySignedStruct, NamedGroup, SignatureScheme};
use tokio::net::UdpSocket;

use super::http3_tunnel::http1_backend;
use super::support::{
    Ca, Ferric, Http3Client, Identity, Validity, block_on, free_port, get, get_tls, tls_refusal,
    wait_until,
};
use super::websocket::{echo, pattern, websocket};
use super::{ECHO, GLOBAL, Lab, assert_ok, backend_config, upstream};

/// A host block for `name`, which answers with [`ECHO`].
fn host(lab: &Lab, port: u16, name: &str, tls: &str) -> String {
    format!(
        "{name}:{port} {{\ntls {{\nprovider manual\ncert \"{}\"\nkey \"{}\"\n{tls}\n}}\n{ECHO}\n}}\n",
        lab.server.cert.display(),
        lab.server.key.display(),
    )
}

fn required(ca: &Ca) -> String {
    format!("client_auth\nclient_auth_ca \"{}\"", ca.cert.display())
}

fn optional(ca: &Ca) -> String {
    format!("{}\nclient_auth_required false", required(ca))
}

/// Accepts every server certificate, and counts the handshakes that had one. A
/// resumed session has none.
#[derive(Debug, Default)]
struct FullHandshakes(AtomicUsize);

impl ServerCertVerifier for FullHandshakes {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        ferric_tls::builder::post_quantum_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Offers every session to every server, as an attacker can.
#[derive(Debug)]
struct SessionsForAnyName(ClientSessionMemoryCache);

impl SessionsForAnyName {
    #[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
    fn name() -> ServerName<'static> {
        ServerName::try_from("any.test").unwrap()
    }
}

impl ClientSessionStore for SessionsForAnyName {
    fn set_kx_hint(&self, _server_name: ServerName<'static>, _group: NamedGroup) {}

    fn kx_hint(&self, _server_name: &ServerName<'_>) -> Option<NamedGroup> {
        None
    }

    fn insert_tls13_ticket(&self, _name: ServerName<'static>, ticket: Tls13ClientSessionValue) {
        self.0.insert_tls13_ticket(Self::name(), ticket);
    }

    fn take_tls13_ticket(&self, _name: &ServerName<'static>) -> Option<Tls13ClientSessionValue> {
        self.0.take_tls13_ticket(&Self::name())
    }
}

/// A client that keeps its TLS sessions for later connections.
struct Client {
    tls: quinn::ClientConfig,
    handshakes: Arc<FullHandshakes>,
}

/// Why there is no connection, or none any more.
#[derive(Debug, PartialEq, Eq)]
enum Refused {
    Alert(AlertDescription),
    Other(String),
}

impl From<quinn::ConnectionError> for Refused {
    fn from(error: quinn::ConnectionError) -> Self {
        let quinn::ConnectionError::ConnectionClosed(close) = &error else {
            return Self::Other(error.to_string());
        };
        let code = u64::from(close.error_code);
        // RFC 9001 section 4.8.
        match code.checked_sub(0x100).map(u8::try_from) {
            Some(Ok(alert)) => Self::Alert(alert.into()),
            Some(Err(_)) | None => Self::Other(error.to_string()),
        }
    }
}

struct Connected {
    connection: quinn::Connection,
    client: Http3Client,
    port: u16,
}

impl Client {
    #[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
    fn new(identity: Option<&Identity>) -> Self {
        let handshakes = Arc::new(FullHandshakes::default());
        let builder = ferric_tls::builder::client_config_builder()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::clone(&handshakes) as _);
        let mut tls = match identity {
            Some(identity) => builder
                .with_client_auth_cert(identity.chain(), identity.private_key())
                .unwrap(),
            None => builder.with_no_client_auth(),
        };
        tls.alpn_protocols = vec![b"h3".to_vec()];
        tls.enable_early_data = true;
        tls.resumption = Resumption::store(Arc::new(SessionsForAnyName(
            ClientSessionMemoryCache::new(32),
        )));
        let tls = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
        Self {
            tls: quinn::ClientConfig::new(Arc::new(tls)),
            handshakes,
        }
    }

    /// Connects through `address` with `name` as the server name. An IP address
    /// is not sent as one (RFC 6066 section 3).
    #[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
    async fn connect(&self, address: SocketAddr, name: &str) -> Result<Connected, Refused> {
        let endpoint = quinn::Endpoint::client(([127, 0, 0, 1], 0).into()).unwrap();
        let connecting = endpoint
            .connect_with(self.tls.clone(), address, name)
            .unwrap();
        let connection = match connecting.into_0rtt() {
            Ok(_) => return Err(Refused::Other("the server allows 0-RTT".to_owned())),
            Err(connecting) => connecting.await?,
        };
        let transport = h3_quinn::Connection::new(connection.clone());
        let Ok((mut driver, client)) = h3::client::new(transport).await else {
            return Err(connection.closed().await.into());
        };
        tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
        Ok(Connected {
            connection,
            client,
            port: address.port(),
        })
    }

    /// The answer of `host` over a new connection that names it.
    async fn get(&self, port: u16, host: &str) -> Result<String, Refused> {
        let mut connected = self.connect(([127, 0, 0, 1], port).into(), host).await?;
        connected.get(host).await
    }
}

impl Connected {
    /// The answer of `host`, or its status if it is not 200.
    async fn get(&mut self, host: &str) -> Result<String, Refused> {
        // The server refuses a certificate after the handshake of the client.
        match self.try_get(host).await {
            Ok(answer) => Ok(answer),
            Err(_) => Err(self.connection.closed().await.into()),
        }
    }

    #[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
    async fn try_get(&mut self, host: &str) -> Result<String, h3::error::StreamError> {
        let request = http::Request::get(format!("https://{host}:{}/", self.port))
            .body(())
            .unwrap();
        let mut stream = self.client.send_request(request).await?;
        stream.finish().await?;
        let status = stream.recv_response().await?.status();
        let mut body = Vec::new();
        while let Some(mut data) = stream.recv_data().await? {
            body.extend_from_slice(&data.copy_to_bytes(data.remaining()));
        }
        if status != 200 {
            return Ok(status.as_str().to_owned());
        }
        Ok(String::from_utf8(body).unwrap())
    }
}

// Requirement: a certificate on the revocation list is refused over TCP and QUIC, also when it
// got there after the start, and a session from before does not get around that. A connection
// whose handshake used another list does not reach the host.
#[test]
fn a_revoked_client_certificate_is_refused_without_a_reload() {
    use AlertDescription::CertificateRevoked;

    let lab = Lab::new();
    let lists = [lab.path().join("crl.pem"), lab.path().join("other.pem")];
    for list in &lists {
        lab.ca.write_crl(list, &[]);
    }
    let with_list =
        |list: &std::path::Path| format!("{}\nclient_auth_crl {list:?}", required(&lab.ca));
    let port = free_port();
    let config = [
        GLOBAL.to_owned(),
        host(&lab, port, "localhost", &with_list(&lists[0])),
        host(&lab, port, "other.test", &with_list(&lists[1])),
        host(&lab, port, "unchecked.test", &required(&lab.ca)),
        // QUIC has a verifier of its own without `TLS_AES_128_GCM_SHA256`.
        host(
            &lab,
            port,
            "suite.test",
            &format!(
                "{}\ncipher_suite TLS_AES_256_GCM_SHA384",
                with_list(&lists[0])
            ),
        ),
    ]
    .concat();
    let _ferric = Ferric::start(lab.path(), "server", port, &config);

    let (good, bad) = (lab.ca.client("good"), lab.ca.client("bad"));
    let (good_quic, bad_quic) = (Client::new(Some(&good)), Client::new(Some(&bad)));
    let roots = lab.ca.roots();
    let tcp = |identity| get_tls(port, &roots, Some(identity), "localhost", &[]).unwrap();
    assert_ok(&tcp(&good), "cn=<good>");
    assert_ok(&tcp(&bad), "cn=<bad>");
    for name in ["localhost", "suite.test"] {
        assert_answer(block_on(bad_quic.get(port, name)), Ok("cn=<bad>"), name);
    }
    let answers = block_on(async {
        let address = ([127, 0, 0, 1], port).into();
        let mut connected = good_quic.connect(address, "localhost").await?;
        let other = connected.get("other.test").await?;
        let unchecked = connected.get("unchecked.test").await?;
        Ok::<_, Refused>([other, unchecked])
    });
    assert_eq!(answers, Ok(["421".to_owned(), "421".to_owned()]));

    lab.ca.write_crl(&lists[0], &["bad"]);
    assert_eq!(tls_refusal(port, &roots, Some(&bad)), CertificateRevoked);
    assert_ok(&tcp(&good), "cn=<good>");
    for name in ["localhost", "suite.test"] {
        assert_answer(
            block_on(bad_quic.get(port, name)),
            refused(CertificateRevoked),
            name,
        );
        assert_answer(block_on(good_quic.get(port, name)), Ok("cn=<good>"), name);
    }
    for name in ["other.test", "unchecked.test"] {
        assert_answer(block_on(bad_quic.get(port, name)), Ok("cn=<bad>"), name);
    }

    let absent = lab.path().join("absent.pem");
    let config = config.replace(&format!("{:?}", lists[1]), &format!("{absent:?}"));
    let log = Ferric::refused(lab.path(), "absent", &config);
    assert!(log.contains("`client_auth_crl` file"), "{log}");
}

const fn refused(alert: AlertDescription) -> Result<&'static str, Refused> {
    Err(Refused::Alert(alert))
}

#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
fn assert_answer(answer: Result<String, Refused>, expected: Result<&str, Refused>, context: &str) {
    match expected {
        Ok(part) => {
            let answer = answer.unwrap();
            assert!(answer.contains(part), "{context}: {answer}");
        }
        Err(refused) => assert_eq!(answer, Err(refused), "{context}"),
    }
}

// Requirement: each host of a listener asks for the client certificates that its own
// `client_auth` settings name, also over HTTP/3, and tells who the client is. A client
// that a host does not accept gets the alert that it gets over TCP.
#[test]
fn each_host_checks_client_certificates_by_its_own_policy() {
    use AlertDescription::{AccessDenied, CertificateExpired, CertificateRequired, UnknownCA};

    let lab = Lab::new();
    let other_ca = Ca::new(lab.path(), "other-ca");
    let port = free_port();
    let config = [
        GLOBAL.to_owned(),
        host(&lab, port, "required.test", &required(&lab.ca)),
        host(&lab, port, "optional.test", &optional(&lab.ca)),
        host(&lab, port, "other.test", &required(&other_ca)),
        host(&lab, port, "public.test", ""),
        host(&lab, port, "127.0.0.1", &required(&lab.ca)),
    ]
    .concat();
    let _ferric = Ferric::start(lab.path(), "server", port, &config);

    let expired = lab
        .ca
        .issue("expired", &PKCS_ECDSA_P256_SHA256, Validity::Expired);
    let post_quantum = lab.ca.issue("pq", &PKCS_ML_DSA_65, Validity::Current);
    let anonymous = Client::new(None);
    let valid = Client::new(Some(&lab.ca.client("edge")));
    let foreign = Client::new(Some(&other_ca.client("foreign")));
    let expired = Client::new(Some(&expired));
    let post_quantum = Client::new(Some(&post_quantum));

    for (client_name, client, host, expected) in [
        ("valid", &valid, "required.test", Ok("cn=<edge>")),
        (
            "post-quantum",
            &post_quantum,
            "required.test",
            Ok("cn=<pq>"),
        ),
        (
            "anonymous",
            &anonymous,
            "required.test",
            refused(CertificateRequired),
        ),
        ("foreign", &foreign, "required.test", refused(UnknownCA)),
        (
            "expired",
            &expired,
            "required.test",
            refused(CertificateExpired),
        ),
        ("valid", &valid, "optional.test", Ok("cn=<edge>")),
        ("anonymous", &anonymous, "optional.test", Ok("cn=<>")),
        ("foreign", &foreign, "optional.test", refused(UnknownCA)),
        ("foreign", &foreign, "other.test", Ok("cn=<foreign>")),
        ("valid", &valid, "other.test", refused(UnknownCA)),
        ("anonymous", &anonymous, "public.test", Ok("cn=<>")),
        ("valid", &valid, "public.test", Ok("cn=<>")),
        // No server name: the host for the address.
        ("valid", &valid, "127.0.0.1", Ok("cn=<edge>")),
        (
            "anonymous",
            &anonymous,
            "127.0.0.1",
            refused(CertificateRequired),
        ),
        // A name without a host block has the TLS of the address too.
        (
            "anonymous",
            &anonymous,
            "unknown.test",
            refused(CertificateRequired),
        ),
    ] {
        let context = format!("{client_name} {host}");
        let answer = block_on(client.get(port, host));
        assert_answer(answer, expected, &context);
    }

    // Without a host for the address, there is no certificate for these names.
    let port = free_port();
    let config = format!(
        "{GLOBAL}{}",
        host(&lab, port, "required.test", &required(&lab.ca))
    );
    let _ferric = Ferric::start(lab.path(), "one-host", port, &config);
    for host in ["127.0.0.1", "unknown.test"] {
        let answer = block_on(valid.get(port, host));
        assert_answer(answer, refused(AccessDenied), host);
    }
    let answer = block_on(valid.get(port, "required.test"));
    assert_answer(answer, Ok("version=<HTTP/3.0>"), "control");
}

// Requirement: requests for several hosts over one connection get the content of those
// whose policy the handshake met, and 421 (RFC 9110 section 15.5.20) for the others.
#[test]
fn a_shared_connection_opens_no_other_policy() {
    let lab = Lab::new();
    let other_ca = Ca::new(lab.path(), "other-ca");
    let port = free_port();
    let config = [
        GLOBAL.to_owned(),
        host(&lab, port, "required.test", &required(&lab.ca)),
        host(&lab, port, "same.test", &required(&lab.ca)),
        host(&lab, port, "optional.test", &optional(&lab.ca)),
        host(&lab, port, "other.test", &required(&other_ca)),
        host(&lab, port, "public.test", ""),
    ]
    .concat();
    let _ferric = Ferric::start(lab.path(), "server", port, &config);
    let client = Client::new(Some(&lab.ca.client("edge")));
    let known = "cn=<edge>";
    let unknown = "cn=<>";
    for (server_name, expected) in [
        ("required.test", [known, known, "421", "421", unknown]),
        ("optional.test", ["421", "421", known, "421", unknown]),
        ("public.test", ["421", "421", "421", "421", unknown]),
    ] {
        block_on(async {
            let address = ([127, 0, 0, 1], port).into();
            let mut connected = client.connect(address, server_name).await.unwrap();
            let hosts = [
                "required.test",
                "same.test",
                "optional.test",
                "other.test",
                "public.test",
            ];
            for (host, expected) in hosts.into_iter().zip(expected) {
                let answer = connected.get(host).await;
                assert_answer(answer, Ok(expected), &format!("{server_name} {host}"));
            }
        });
    }
}

// Requirement: a session is resumed only for the host that it was made with, and never
// for one with `client_auth`, even if the hosts share their ticket keys. 0-RTT is off,
// which `Client::connect` checks.
#[test]
fn a_session_does_not_resume_into_another_host() {
    let lab = Lab::new();
    let port = free_port();
    let keys = format!(
        "ticket_keys {{\nfile \"{}\"\nauto_rotate\n}}",
        lab.path().join("tickets").display()
    );
    let with_client_auth = |more: &str| format!("{}\n{keys}\n{more}", required(&lab.ca));
    let config = [
        GLOBAL.to_owned(),
        host(&lab, port, "public.test", &keys),
        host(&lab, port, "other-public.test", &keys),
        host(&lab, port, "required.test", &with_client_auth("")),
        // This host does not allow the cipher suite that QUIC starts with.
        host(
            &lab,
            port,
            "aes256.test",
            &with_client_auth("cipher_suite TLS_AES_256_GCM_SHA384"),
        ),
    ]
    .concat();
    let _ferric = Ferric::start(lab.path(), "server", port, &config);

    let certificate = lab.ca.client("edge");
    for (identity, first, second, is_resumed) in [
        (None, "public.test", "public.test", true),
        (None, "public.test", "other-public.test", false),
        (Some(&certificate), "public.test", "required.test", false),
        (Some(&certificate), "required.test", "required.test", false),
        (Some(&certificate), "aes256.test", "aes256.test", false),
    ] {
        let context = format!("{first} {second}");
        let client = Client::new(identity);
        assert_answer(block_on(client.get(port, first)), Ok("cn="), &context);
        assert_answer(block_on(client.get(port, second)), Ok("cn="), &context);
        let expected = if is_resumed { 1 } else { 2 };
        let handshakes = client.handshakes.0.load(Ordering::SeqCst);
        assert_eq!(handshakes, expected, "{context}");
    }

    let anonymous = Client::new(None);
    let answer = block_on(anonymous.get(port, "public.test"));
    assert_answer(answer, Ok("cn=<>"), "public.test");
    let answer = block_on(anonymous.get(port, "required.test"));
    let expected = refused(AlertDescription::CertificateRequired);
    assert_answer(
        answer,
        expected,
        "a session of public.test for required.test",
    );
}

// Requirement: after a reload that adds, tightens or changes `client_auth`, no new
// connection gets in under the old policy, also not with an old session. A request on
// an old connection never gets content of the new configuration.
#[test]
fn a_reload_applies_a_new_policy() {
    let lab = Lab::new();
    let other_ca = Ca::new(lab.path(), "other-ca");
    let port = free_port();
    let config = |tls: &str| format!("{GLOBAL}{}", host(&lab, port, "app.test", tls));
    let ferric = Ferric::start(lab.path(), "server", port, &config(""));

    let anonymous = Client::new(None);
    let known = Client::new(Some(&lab.ca.client("edge")));
    let changed = Client::new(Some(&other_ca.client("other")));
    let get = |client: &Client| block_on(client.get(port, "app.test"));
    assert_answer(get(&anonymous), Ok("cn=<>"), "no policy");

    let required_certificate = || refused(AlertDescription::CertificateRequired);
    for (tls, served, cn, turned_away, alert) in [
        (
            optional(&lab.ca),
            &known,
            "cn=<edge>",
            &changed,
            refused(AlertDescription::UnknownCA),
        ),
        (
            required(&lab.ca),
            &known,
            "cn=<edge>",
            &anonymous,
            required_certificate(),
        ),
        (
            required(&other_ca),
            &changed,
            "cn=<other>",
            &known,
            refused(AlertDescription::UnknownCA),
        ),
    ] {
        let old = tokio::runtime::Runtime::new().unwrap();
        let mut connected = old
            .block_on(turned_away.connect(([127, 0, 0, 1], port).into(), "app.test"))
            .unwrap();
        ferric.reload_with(&config(&tls));
        wait_until("the new policy counts", || {
            get(served).is_ok_and(|answer| answer.contains(cn))
        });
        assert_answer(get(turned_away), alert, &tls);
        let answer = old.block_on(connected.get("app.test"));
        assert!(!answer.is_ok_and(|answer| answer.contains(cn)), "{tls}");
    }
}

/// Passes datagrams of one client on to `port`, with `change` for those of the
/// client that came by some moment. Returns its address.
#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
async fn network(
    port: u16,
    mut change: impl FnMut(&mut Vec<Vec<u8>>) + Send + 'static,
) -> (SocketAddr, Arc<Mutex<usize>>) {
    let outside = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = outside.local_addr().unwrap();
    let inside = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    inside.connect(("127.0.0.1", port)).await.unwrap();
    let first_flight = Arc::new(Mutex::new(0));
    let count = Arc::clone(&first_flight);
    tokio::spawn(async move {
        let (mut from_client, mut from_server) = (vec![0; 65_535], vec![0; 65_535]);
        let mut client = None;
        let mut held = Vec::new();
        loop {
            tokio::select! {
                Ok((length, sender)) = outside.recv_from(&mut from_client) => {
                    client = Some(sender);
                    held.push(from_client.iter().take(length).copied().collect());
                }
                Ok(length) = inside.recv(&mut from_server) => {
                    let client = client.unwrap();
                    let datagram = from_server.get(..length).unwrap();
                    outside.send_to(datagram, client).await.unwrap();
                }
                () = tokio::time::sleep(Duration::from_millis(20)), if !held.is_empty() => {
                    let mut datagrams = std::mem::take(&mut held);
                    {
                        let mut first_flight = first_flight.lock();
                        if *first_flight == 0 {
                            *first_flight = datagrams.len();
                        }
                    }
                    change(&mut datagrams);
                    for datagram in datagrams {
                        inside.send(&datagram).await.unwrap();
                    }
                }
            }
        }
    });
    (address, count)
}

// Requirement: a post-quantum `ClientHello` needs several datagrams, which can arrive in
// any order and more than once. The policy of its host applies all the same.
#[test]
fn a_client_hello_can_arrive_out_of_order() {
    let lab = Lab::new();
    let port = free_port();
    let config = format!(
        "{GLOBAL}{}{}",
        host(&lab, port, "required.test", &required(&lab.ca)),
        host(&lab, port, "public.test", "")
    );
    let _ferric = Ferric::start(lab.path(), "server", port, &config);
    let known = Client::new(Some(&lab.ca.client("edge")));
    let anonymous = Client::new(None);
    let twice = |datagrams: &mut Vec<Vec<u8>>| datagrams.extend_from_within(..);
    for change in [
        (|datagrams: &mut Vec<_>| datagrams.reverse()) as fn(&mut _),
        twice,
    ] {
        for (client, host, expected) in [
            (&known, "required.test", Ok("cn=<edge>")),
            (
                &anonymous,
                "required.test",
                refused(AlertDescription::CertificateRequired),
            ),
            (&anonymous, "public.test", Ok("cn=<>")),
        ] {
            block_on(async {
                let (address, first_flight) = network(port, change).await;
                let answer = match client.connect(address, host).await {
                    Ok(mut connected) => connected.get(host).await,
                    Err(refused) => Err(refused),
                };
                assert_answer(answer, expected, host);
                assert!(*first_flight.lock() >= 2, "one datagram has no order");
            });
        }
    }
}

// Requirement: a client that never completes its `ClientHello` is let go after the 15
// seconds that a client has over TCP, although it still sends.
#[test]
fn an_incomplete_handshake_ends() {
    let lab = Lab::new();
    let port = free_port();
    let config = format!(
        "{GLOBAL}{}",
        host(&lab, port, "127.0.0.1", "").replace("status 200", "console_log\nstatus 200")
    );
    let ferric = Ferric::start(lab.path(), "server", port, &config);
    let start = std::time::Instant::now();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.spawn(async move {
        let mut first = None;
        let only_first = move |datagrams: &mut Vec<Vec<u8>>| {
            datagrams.truncate(1);
            datagrams.clone_from(first.get_or_insert_with(|| datagrams.clone()));
        };
        let (address, _) = network(port, only_first).await;
        let _never = Client::new(None).connect(address, "public.test").await;
    });
    wait_until("the client is let go", || {
        ferric.log().contains("took too long to set up")
    });
    assert!(start.elapsed() >= Duration::from_secs(14));
}

// Requirement: HTTP/3 is advertised for a host with `client_auth`, unless a client that
// cannot send its certificate over HTTP/3 would become an unknown one without notice.
#[test]
fn hosts_that_require_a_certificate_advertise_http3() {
    let lab = Lab::new();
    let identity = lab.ca.client("edge");
    for (tls, is_advertised) in [
        (required(&lab.ca), true),
        (optional(&lab.ca), false),
        (String::new(), true),
    ] {
        let port = free_port();
        let config = format!("{GLOBAL}{}", host(&lab, port, "localhost", &tls));
        let _ferric = Ferric::start(lab.path(), "server", port, &config);
        let response = get_tls(port, &lab.ca.roots(), Some(&identity), "localhost", &[]);
        let response = response.unwrap();
        assert_ok(&response, "cn=");
        let head = response.text.to_lowercase();
        let field = format!("alt-svc: h3=\":{port}\"");
        assert_eq!(head.contains(&field), is_advertised, "{tls}");
    }
}

/// An edge whose only way to the backend is HTTP/3.
fn http3_edge(lab: &Lab, backend_port: u16, identity: &Identity) -> (u16, Ferric) {
    let url = format!("https://localhost:{backend_port}");
    let upstream = upstream(&url, &lab.ca, identity, "");
    lab.edge(&format!("http3_only\ncircuit_breaker false\n{upstream}"))
}

// Requirement: Ferric reaches a Ferric backend with `client_auth` over HTTP/3. The
// backend knows the certificate and serves no other client, over neither HTTP/3 nor TCP.
#[test]
fn ferric_authenticates_to_ferric_over_http3() {
    let lab = Lab::new();
    let (backend_port, _backend) = lab.backend(ECHO);
    let (port, _edge) = http3_edge(&lab, backend_port, &lab.ca.client("edge"));
    for host in ["a.example", "b.example", "a.example"] {
        let response = get(port, host, &[("X-Forwarded-For", "203.0.113.9")]);
        let expected = format!("cn=<edge> host=<{host}> ip=<203.0.113.9> version=<HTTP/3.0>");
        assert_ok(&response, &expected);
    }

    let other_ca = Ca::new(lab.path(), "other-ca");
    let expired = lab
        .ca
        .issue("expired", &PKCS_ECDSA_P256_SHA256, Validity::Expired);
    for (identity, alert) in [
        (other_ca.client("edge"), "UnknownCA"),
        (expired, "CertificateExpired"),
    ] {
        let (port, edge) = http3_edge(&lab, backend_port, &identity);
        let response = get(port, "a.example", &[]);
        assert_eq!(response.status, 502, "{response:?}");
        wait_until(&format!("the log names {alert}"), || {
            edge.log().contains(alert)
        });
    }
    let refusal = tls_refusal(backend_port, &lab.ca.roots(), None);
    assert_eq!(refusal, AlertDescription::CertificateRequired);
}

// Requirement: a WebSocket passes from one Ferric to the other over HTTP/3 with mTLS,
// and to a backend behind them.
#[test]
fn a_websocket_passes_two_ferrics_over_http3_with_mtls() {
    let lab = Lab::new();
    let address = http1_backend(|stream| {
        let _ended = std::io::copy(&mut &stream, &mut &stream);
    });
    let backend_port = free_port();
    let directives = format!(
        "http {{\nprotocols h1 h3\nh3_enable_connect_protocol\n}}\n\
         proxy {{\nupstream \"http://{address}\"\n}}"
    );
    let config = backend_config(backend_port, &lab.server, &lab.ca, &directives);
    let _backend = Ferric::start(lab.path(), "backend", backend_port, &config);
    let (port, _edge) = http3_edge(&lab, backend_port, &lab.ca.client("edge"));

    let (head, mut stream) = websocket(port, "/chat");
    assert!(head.starts_with("http/1.1 101"), "{head}");
    for length in [1, 125, 300_000] {
        echo(&mut stream, &pattern(length));
    }
}
