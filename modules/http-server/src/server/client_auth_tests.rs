//! Whether the content of hosts with `client_auth` can be reached without the
//! certificate they ask for: on every kind of listener, and for every way in
//! which host blocks can be combined.

use std::fmt::Write as _;

use ferron_core::loader::ModuleLoader;
use ferron_core::pipeline::{PipelineError, Stage, StageOutcome};
use ferron_core::registry::{Registry, RegistryBuilder, StageConstraint};
use ferron_http::mtls::MtlsCertificates;
use ferron_http::variables::resolve_variable;
use ferron_http::{HttpRequest, HttpResponse};
use ferron_observability::CompositeEventSink;
use http_body_util::{BodyExt, Empty, Full};
use rustls::pki_types::CertificateDer;

use super::common::{HttpConnectionOptions, handle_request, normalize_host_for_lookup};
use super::native_sockets::{ConnectionAddr, HttpConnection};
use super::*;
use crate::handler::ConnectionSecurity;
use crate::loader::BasicHttpModuleLoader;

/// The address that a host block can name, and one that no block names.
const BOUND_IP: &str = "192.0.2.1";
const OTHER_IP: &str = "192.0.2.9";
/// The peer of every connection, which the configurations trust.
const PROXY_IP: &str = "192.0.2.50";

struct TlsResolver(Arc<rustls::ServerConfig>);

impl ferron_tls::TlsResolver for TlsResolver {
    fn get_tls_config(&self) -> Arc<rustls::ServerConfig> {
        Arc::clone(&self.0)
    }
}

struct TlsProvider(&'static str);

impl ferron_core::providers::Provider<TlsContext> for TlsProvider {
    fn name(&self) -> &'static str {
        self.0
    }

    fn execute(&self, ctx: &mut TlsContext) -> Result<(), Box<dyn std::error::Error>> {
        let config = ferron_tls::builder::server_config_builder()?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(common::NoCertResolver));
        ctx.resolver = Some(Arc::new(TlsResolver(Arc::new(config))));
        Ok(())
    }
}

/// Answers with the `root` value, and with whether a client certificate is
/// known.
struct Content;

#[async_trait::async_trait(?Send)]
impl Stage<HttpContext> for Content {
    fn name(&self) -> &'static str {
        "test_content"
    }

    fn constraints(&self) -> Vec<StageConstraint> {
        vec![StageConstraint::After("https_redirect".to_owned())]
    }

    async fn run(&self, ctx: &mut HttpContext) -> Result<StageOutcome, PipelineError> {
        let content = ctx
            .configuration
            .get_value("root", true)
            .and_then(ServerConfigurationValue::as_str)
            .unwrap_or_default()
            .to_owned();
        let identity = if ctx.get::<MtlsCertificates>().is_some() {
            "known"
        } else {
            assert_eq!(resolve_variable("mtls.cn", ctx).as_deref(), Some(""));
            "unknown"
        };
        let mut response =
            http::Response::new(Full::from(content).map_err(|e| match e {}).boxed_unsync());
        response
            .headers_mut()
            .insert("x-identity", http::HeaderValue::from_static(identity));
        let listener_port = format!("{:?}", ctx.listener_port).parse().unwrap();
        response.headers_mut().insert("x-port", listener_port);
        let configuration_id = format!("{:?}", ctx.configuration_id).parse().unwrap();
        response.headers_mut().insert("x-id", configuration_id);
        if let Some(host) = ctx.req.as_ref().and_then(|req| req.headers().get("host")) {
            response.headers_mut().insert("x-host", host.clone());
        }
        ctx.res = Some(HttpResponse::Custom(response));
        Ok(StageOutcome::Stop)
    }
}

/// `automatic` is whether an ACME provider can give hosts without `tls` a
/// certificate.
fn registry(automatic: bool) -> Arc<Registry> {
    let mut builder = BasicHttpModuleLoader::default().register_stages(
        RegistryBuilder::new().with_provider::<TlsContext, _>(|| Arc::new(TlsProvider("test"))),
    );
    if automatic {
        builder = builder.with_provider::<TlsContext, _>(|| Arc::new(TlsProvider("acme")));
    }
    builder
        .with_stage::<HttpContext, _>(|| Arc::new(Content))
        .build()
}

/// The configurations of all listeners, by port. Unix sockets have none.
type Listeners = Vec<(Option<u16>, Arc<HttpServerConfig>)>;

fn listeners(registry: &Arc<Registry>, config: &str) -> Listeners {
    let mut loader = BasicHttpModuleLoader::default();
    loader
        .register_modules(
            Arc::clone(registry),
            &mut Vec::new(),
            Arc::new(crate::config::testing::parse(config)),
        )
        .unwrap_or_else(|error| panic!("{error}\n{config}"));
    let tcp = loader
        .cache
        .iter()
        .map(|(port, module)| (Some(*port), module.config.load_full()));
    #[cfg(unix)]
    let tcp = tcp.chain(
        loader
            .unix_cache
            .iter()
            .map(|module| (None, module.config.load_full())),
    );
    tcp.collect()
}

/// What a client does besides naming a host.
#[derive(Clone, Copy, Debug)]
struct Client {
    /// Whether it has a certificate of the CA in `ca.pem`.
    certificate: bool,
    /// `X-Forwarded-Proto: https`.
    forwarded_https: bool,
}

/// The connections that `client` can make to a listener with one of `names`
/// as the server name, or without one.
fn connections(
    (port, config): &(Option<u16>, Arc<HttpServerConfig>),
    names: &[&str],
    client: Client,
) -> Vec<(ConnectionAddr, ConnectionSecurity)> {
    let addresses = |quic: bool| -> Vec<ConnectionAddr> {
        let Some(port) = *port else {
            return vec![ConnectionAddr::Unix {
                unix_socket_path: "/run/test.sock".into(),
            }];
        };
        let remote_address = SocketAddr::new(PROXY_IP.parse().unwrap(), 1234);
        [BOUND_IP, OTHER_IP]
            .map(|ip| {
                let local_address = SocketAddr::new(ip.parse().unwrap(), port);
                if quic {
                    ConnectionAddr::Quic {
                        remote_address,
                        local_address,
                    }
                } else {
                    ConnectionAddr::Tcp {
                        remote_address,
                        local_address,
                    }
                }
            })
            .into()
    };
    let server_names = || {
        std::iter::once(None).chain(
            names
                .iter()
                .filter(|name| name.parse::<IpAddr>().is_err())
                .map(|name| Some((*name).to_owned())),
        )
    };

    let Some(tls_resolver) = &config.tls_resolver else {
        assert!(config.quic_tls_resolver.is_none());
        return addresses(false)
            .into_iter()
            .map(|address| (address, ConnectionSecurity::Cleartext))
            .collect();
    };
    let mut connections = Vec::new();
    for address in addresses(false) {
        for server_name in server_names() {
            let Some(settings) = tls_resolver.lookup(address.local_ip(), server_name.as_deref())
            else {
                continue;
            };
            let policy = &settings.client_auth;
            let certificate = client.certificate && policy.is_enabled();
            let trusted = policy.to_string().contains("ca.pem");
            if (certificate && !trusted) || (!certificate && policy.requires_certificate()) {
                // The handshake fails.
                continue;
            }
            connections.push((
                address.clone(),
                ConnectionSecurity::Tls {
                    server_name,
                    client_auth: Arc::clone(policy),
                    peer_identity: certificate.then(|| vec![CertificateDer::from(vec![1])]),
                    params: None,
                },
            ));
        }
    }
    if config.quic_tls_resolver.is_some() && port.is_some() {
        connections.extend(addresses(true).into_iter().flat_map(|address| {
            server_names().map(move |server_name| {
                (
                    address.clone(),
                    ConnectionSecurity::Tls {
                        server_name,
                        client_auth: Arc::default(),
                        peer_identity: None,
                        params: None,
                    },
                )
            })
        }));
    }
    connections
}

#[derive(Debug, PartialEq)]
struct Answer {
    status: u16,
    content: String,
    identity: String,
    alt_svc: Option<String>,
    location: Option<String>,
    /// The `Host` header that a backend would get.
    host: Option<String>,
    listener_port: Option<String>,
    configuration_id: Option<String>,
}

/// Requests each of `hosts` over one connection, also with another host in the
/// `Host` header than in the request target, which must make no difference.
fn answers(
    config: &Arc<HttpServerConfig>,
    address: ConnectionAddr,
    security: ConnectionSecurity,
    client: Client,
    hosts: &[&str],
) -> Vec<Answer> {
    let hinted_hostname = match &security {
        ConnectionSecurity::Cleartext => None,
        ConnectionSecurity::Tls { server_name, .. } => {
            server_name.as_deref().and_then(normalize_host_for_lookup)
        }
    };
    let (state, _driver) = HttpConnection {
        conn_addr: address,
        server_config: Arc::clone(config),
        hinted_hostname,
        security,
        connection_options: HttpConnectionOptions::default(),
        connection_observability: CompositeEventSink::new(Vec::new()),
        shutdown_token: CancellationToken::new(),
        http3_alt_svc: true,
    }
    .into_parts();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let answer = |target: &str, host_header: &str| {
        let mut request = http::Request::get(target).header(http::header::HOST, host_header);
        if client.forwarded_https {
            request = request.header("x-forwarded-proto", "https");
        }
        let request = request
            .body(Empty::new().map_err(|e| match e {}).boxed_unsync())
            .unwrap();
        runtime.block_on(answer(&state, request))
    };
    hosts
        .iter()
        .map(|host| {
            let origin_form = answer("/", host);
            for other in hosts {
                let absolute_form = answer(&format!("http://{host}/"), other);
                assert_eq!(absolute_form, origin_form, "{host}, Host: {other}");
            }
            origin_form
        })
        .collect()
}

#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; the tests run on a current-thread runtime"
)]
async fn answer(state: &common::RequestHandlerState, request: HttpRequest) -> Answer {
    let response = handle_request(state, request).await.unwrap();
    let header = |name: &str| {
        let value = response.headers().get(name)?;
        Some(value.to_str().unwrap().to_owned())
    };
    let status = response.status().as_u16();
    let [identity, alt_svc, location] = ["x-identity", "alt-svc", "location"].map(header);
    let [host, listener_port, configuration_id] = ["x-host", "x-port", "x-id"].map(header);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    // Error pages differ in their trace ID.
    let content = if status == 200 { &*body } else { b"" };
    Answer {
        status,
        content: String::from_utf8_lossy(content).into_owned(),
        identity: identity.unwrap_or_default(),
        alt_svc,
        location,
        host,
        listener_port,
        configuration_id,
    }
}

/// Checks that `protected` content of `config` is served only over a
/// connection whose handshake asked for the certificate of the host, and
/// returns the hosts and ports with content that a client with a certificate
/// reached.
fn assert_protected(
    registry: &Arc<Registry>,
    config: &str,
    hosts: &[&str],
) -> std::collections::BTreeSet<(Option<u16>, String)> {
    let mut reached = std::collections::BTreeSet::new();
    for listener in listeners(registry, config) {
        for certificate in [false, true] {
            for forwarded_https in [false, true] {
                let client = Client {
                    certificate,
                    forwarded_https,
                };
                for (address, security) in connections(&listener, hosts, client) {
                    let asked = match &security {
                        ConnectionSecurity::Cleartext => None,
                        ConnectionSecurity::Tls { client_auth, .. } => Some(client_auth.clone()),
                    };
                    let has_certificate = matches!(
                        &security,
                        ConnectionSecurity::Tls {
                            peer_identity: Some(_),
                            ..
                        }
                    );
                    let context = format!("{:?} {client:?} {security:?}\n{config}", listener.0);
                    let local_ip = address.local_ip();
                    let answers = answers(&listener.1, address, security, client, hosts);
                    for (host, answer) in hosts.iter().zip(answers) {
                        if answer.content == "protected" {
                            let asked = asked.as_ref().is_some_and(|policy| policy.is_enabled());
                            let certificate_needed = config.contains("client_auth\n");
                            assert!(
                                asked && (certificate || !certificate_needed),
                                "{host} on {context}"
                            );
                            assert_eq!(answer.identity == "known", certificate, "{context}");
                        }
                        let resolver = &listener.1.config_resolver;
                        let is_private = resolver
                            .client_auth(local_ip, host)
                            .is_some_and(|policy| policy.is_enabled());
                        // Nothing is known about a client whose handshake did
                        // not verify a certificate for the host, whatever it
                        // sends.
                        let identified = answer.identity == "known";
                        let verified = has_certificate && is_private && answer.status == 200;
                        assert_eq!(identified, verified, "{host} on {context}");
                        if answer.status == 200 {
                            assert_ne!(answer.configuration_id.as_deref(), Some("None"));
                            assert_eq!(answer.listener_port, Some(format!("{:?}", listener.0)));
                            // A socket has no port to advertise.
                            let public = listener.0.is_some() && asked.is_some() && !is_private;
                            assert_eq!(answer.alt_svc.is_some(), public, "{host} on {context}");
                            reached.insert((listener.0, format!("{host} {}", answer.content)));
                        }
                    }
                }
            }
        }
    }
    reached
}

fn tls(client_auth: &str) -> String {
    format!("tls {{\n provider test\n {client_auth}\n }}")
}

const REQUIRED: &str = "client_auth\n client_auth_ca \"/ca.pem\"";
const OPTIONAL: &str = "client_auth true\n client_auth_required false\n client_auth_ca \"/ca.pem\"";

// Requirement: content of a host with `client_auth` is served only over TLS
// with the client certificate that the host asks for, on every listener, and
// hosts without it stay reachable.
#[test]
fn content_needs_the_client_certificate_of_its_host() {
    let registry = registry(true);
    let mut checked = 0;
    for (block, host) in [
        ("mtls.test", "mtls.test"),
        ("*.mtls.test", "a.mtls.test"),
        ("*", "unknown.test"),
        (BOUND_IP, BOUND_IP),
    ] {
        for port in ["", ":443", ":80", ":8443"] {
            for (policy, content) in [
                ("", "open"),
                (OPTIONAL, "protected"),
                (REQUIRED, "protected"),
            ] {
                for redirect in [true, false] {
                    for tls_on_port_80 in [false, true] {
                        for socket in [false, cfg!(unix)] {
                            let mut config = String::new();
                            if socket {
                                config.push_str("{\n unix \"/run/test.sock\"\n}\n");
                            }
                            let public = tls("");
                            write!(
                                config,
                                "public.test {{\n {public}\n root public\n}}
                                 {block}{port} {{
                                     {}
                                     root {content}
                                     https_redirect {redirect}
                                     client_ip_from_header x-forwarded-for {{
                                         trusted_proxy {PROXY_IP}
                                     }}
                                 }}\n",
                                tls(policy)
                            )
                            .unwrap();
                            if tls_on_port_80 {
                                write!(config, "tls80.test:80 {{\n {public}\n root public\n}}\n")
                                    .unwrap();
                            }
                            let hosts = [host, "public.test", "tls80.test"];
                            let reached = assert_protected(&registry, &config, &hosts);
                            let serves = |port: Option<u16>, host: &str, content: &str| {
                                reached.contains(&(port, format!("{host} {content}")))
                            };
                            let port = match (socket, port) {
                                (true, _) => None,
                                (false, ":80") => Some(80),
                                (false, ":8443") => Some(8443),
                                (false, _) => Some(443),
                            };
                            // A socket has no address that a block could name.
                            let reachable = !(socket && block == BOUND_IP);
                            assert_eq!(
                                serves(port, host, content),
                                reachable,
                                "{reached:?}\n{config}"
                            );
                            let public_port = (!socket).then_some(443);
                            assert!(
                                serves(public_port, "public.test", "public"),
                                "{reached:?}\n{config}"
                            );
                            checked += 1;
                        }
                    }
                }
            }
        }
    }
    assert!(checked >= 192, "{checked}");
}

/// Configurations where the TLS of the `protected` content comes from another
/// block than the content, with the host that has the content.
fn blocks_with_separate_tls() -> Vec<(String, &'static str)> {
    let mtls = tls(REQUIRED);
    let own_tls = tls("");
    let trust = format!("client_ip_from_header x-forwarded-for {{\n trusted_proxy {PROXY_IP}\n }}");
    vec![
        // The default HTTP port serves TLS because of another host.
        (
            format!(
                "other.test:80 {{\n {own_tls}\n}}
                 mtls.test {{\n {mtls}\n root protected\n {trust}\n}}"
            ),
            "mtls.test",
        ),
        // Only the block for the port asks for the certificate.
        (
            format!("*:443 {{\n {mtls}\n}}\n app.test {{\n root protected\n {trust}\n}}"),
            "app.test",
        ),
        (
            format!("app.test:443 {{\n {mtls}\n}}\n app.test {{\n root protected\n {trust}\n}}"),
            "app.test",
        ),
        (
            format!(
                "{BOUND_IP}:443 {{\n {mtls}\n}}\n {BOUND_IP} {{\n root protected\n {trust}\n}}"
            ),
            BOUND_IP,
        ),
        // An automatic certificate must not replace the block for all hosts.
        (
            format!("* {{\n {mtls}\n}}\n app.test {{\n root protected\n {trust}\n}}"),
            "app.test",
        ),
        // The block that names a port has no TLS of its own.
        (
            format!(
                "*.wild.test {{\n {mtls}\n}}\n a.wild.test:80 {{\n root protected\n {trust}\n}}"
            ),
            "a.wild.test",
        ),
        (
            format!("*:8443 {{\n {mtls}\n}}\n app.test:8443 {{\n root protected\n {trust}\n}}"),
            "app.test",
        ),
        // The global block asks for the certificate.
        (
            format!("{{\n {mtls}\n}}\n app.test {{\n root protected\n {trust}\n}}"),
            "app.test",
        ),
        (
            format!(
                "{{\n {mtls}\n default_https_port false\n}}
                 app.test {{\n root protected\n {trust}\n}}"
            ),
            "app.test",
        ),
    ]
}

// Requirement: the policy of a host comes from the whole configuration. It
// does not matter which block, port or automatic certificate supplies TLS.
#[test]
fn a_host_is_protected_by_the_tls_that_covers_it() {
    for (config, host) in blocks_with_separate_tls() {
        for automatic in [false, true] {
            for redirect in [true, false] {
                for socket in [false, cfg!(unix)] {
                    let mut config = config.clone();
                    if !redirect {
                        config = config
                            .replace("root protected", "root protected\n https_redirect false");
                    }
                    if socket {
                        let socket = "unix \"/run/test.sock\"";
                        config = config.strip_prefix('{').map_or_else(
                            || format!("{{\n {socket}\n}}\n{config}"),
                            |global| format!("{{\n {socket}\n{global}"),
                        );
                    }
                    assert_protected(&registry(automatic), &config, &[host, "other.test"]);
                }
            }
        }
    }
}

/// The answer to a client with a certificate that connects with `server_name`
/// and then asks for each of `hosts`.
fn answers_to(
    listeners: &Listeners,
    port: u16,
    server_name: Option<&str>,
    certificate: bool,
    hosts: &[&str],
) -> Vec<(u16, String)> {
    let listener = listeners
        .iter()
        .find(|(listener_port, _)| *listener_port == Some(port))
        .unwrap();
    let client = Client {
        certificate,
        forwarded_https: true,
    };
    let names: Vec<_> = server_name.into_iter().collect();
    let Some((address, security)) =
        connections(listener, &names, client)
            .into_iter()
            .find(|(address, security)| {
                matches!(address, ConnectionAddr::Tcp { .. })
                    && match security {
                        ConnectionSecurity::Cleartext => true,
                        ConnectionSecurity::Tls {
                            server_name: name, ..
                        } => name.as_deref() == server_name,
                    }
            })
    else {
        return Vec::new();
    };
    answers(&listener.1, address, security, client, hosts)
        .into_iter()
        .map(|answer| (answer.status, answer.content))
        .collect()
}

// Requirement: a load balancer authenticates once per connection and sends
// requests for many hosts over it. It may name the backend by its internal
// name or not at all. This works for every host with the same policy.
#[test]
fn a_load_balancer_reaches_all_hosts_with_its_policy() {
    // One authority in two files, as in configurations of several authors.
    let directory = tempfile::tempdir().unwrap();
    let mut parameters = rcgen::CertificateParams::new(vec!["ca.test".to_owned()]).unwrap();
    parameters.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let authority = parameters
        .self_signed(&rcgen::KeyPair::generate().unwrap())
        .unwrap()
        .pem();
    let [first, second] = ["a", "b"].map(|name| {
        let path = directory.path().join(format!("{name}-ca.pem"));
        std::fs::write(&path, &authority).unwrap();
        tls(&format!("client_auth\n client_auth_ca {path:?}"))
    });

    let configs = [
        format!(
            "*:443 {{\n {first}\n root default\n}}
             app.test {{\n root app\n}}
             api.test:443 {{\n root api\n}}
             own.test {{\n {second}\n root own\n}}
             backend.internal {{\n {first}\n root internal\n}}"
        ),
        format!(
            "* {{\n {first}\n root default\n}}
             app.test {{\n root app\n}}
             api.test {{\n {first}\n root api\n}}
             own.test:443 {{\n {second}\n root own\n}}
             backend.internal {{\n root internal\n}}"
        ),
    ];
    for config in configs {
        let listeners = listeners(&registry(true), &config);
        let hosts = [
            "app.test",
            "api.test",
            "own.test",
            "unknown.test",
            BOUND_IP,
            "app.test",
        ];
        let contents = ["app", "api", "own", "default", "default", "app"]
            .map(|content| (200, content.to_owned()));
        for server_name in [None, Some("backend.internal"), Some("app.test")] {
            assert_eq!(
                answers_to(&listeners, 443, server_name, true, &hosts),
                contents,
                "{server_name:?}\n{config}"
            );
            assert_eq!(
                answers_to(&listeners, 443, server_name, false, &hosts),
                [],
                "{server_name:?}\n{config}"
            );
        }
        // Without TLS there is no content, whatever the load balancer says.
        assert!(
            answers_to(&listeners, 80, None, true, &["app.test", "own.test"])
                .iter()
                .all(|(status, _)| [308, 421].contains(status)),
            "{config}"
        );
    }
}

/// The status of each of `hosts` over one connection to port 443, or nothing if
/// the handshake fails. A `+` marks those that know the client certificate.
fn statuses(
    listeners: &Listeners,
    quic: bool,
    server_name: &str,
    certificate: bool,
    hosts: &[&str],
) -> String {
    let client = Client {
        certificate,
        forwarded_https: false,
    };
    let listener = listeners
        .iter()
        .find(|(port, _)| *port == Some(443))
        .unwrap();
    let connection = connections(listener, &[server_name], client)
        .into_iter()
        .find(|(address, security)| {
            let is_quic = matches!(address, ConnectionAddr::Quic { .. });
            let has_name = matches!(
                security,
                ConnectionSecurity::Tls { server_name: Some(name), .. } if name == server_name
            );
            is_quic == quic && has_name
        });
    let answers = connection.map_or_else(Vec::new, |(address, security)| {
        answers(&listener.1, address, security, client, hosts)
    });
    let actual: Vec<_> = answers
        .iter()
        .map(|answer| {
            let mark = if answer.identity == "known" { "+" } else { "" };
            format!("{}{mark}", answer.status)
        })
        .collect();
    actual.join(" ")
}

// Requirement: a host without `client_auth` is served on every connection, so
// that a load balancer can reuse the one that it authenticated for another host.
// It does not see the certificate, which it did not ask for. A host with
// `client_auth` is served only on a connection with the same policy, and a host
// without a block on none that asked for a certificate.
#[test]
fn a_connection_serves_the_hosts_whose_policy_it_satisfies() {
    let other_ca = |client_auth: &str| tls(&client_auth.replace("/ca.pem", "/other-ca.pem"));
    let config = format!(
        "mtls.test {{\n {}\n}}
         same.test {{\n {}\n}}
         optional.test {{\n {}\n}}
         other.test {{\n {}\n}}
         other-optional.test {{\n {}\n}}
         public.test {{\n {}\n}}
         *.public.test {{\n {}\n}}
         plain.test:80 {{\n tls false\n root plain\n}}",
        tls(REQUIRED),
        tls(REQUIRED),
        tls(OPTIONAL),
        other_ca(REQUIRED),
        other_ca(OPTIONAL),
        tls(""),
        tls("")
    );
    let listeners = listeners(&registry(false), &config);
    let hosts = [
        "public.test",
        "a.public.test",
        "mtls.test",
        "same.test",
        "optional.test",
        "other.test",
        "other-optional.test",
        "unknown.test",
    ];
    let no_certificate = "200 200 421 421 421 421 421 404";
    for (transport, server_name, certificate, expected) in [
        ("tcp", "public.test", false, no_certificate),
        ("tcp", "public.test", true, no_certificate),
        ("tcp", "a.public.test", true, no_certificate),
        (
            "tcp",
            "mtls.test",
            true,
            "200 200 200+ 200+ 421 421 421 421",
        ),
        ("tcp", "mtls.test", false, ""),
        (
            "tcp",
            "optional.test",
            true,
            "200 200 421 421 200+ 421 421 421",
        ),
        (
            "tcp",
            "optional.test",
            false,
            "200 200 421 421 200 421 421 421",
        ),
        (
            "tcp",
            "other.test",
            true,
            "200 200 421 421 421 200+ 421 421",
        ),
        (
            "tcp",
            "other-optional.test",
            true,
            "200 200 421 421 421 421 200+ 421",
        ),
        // HTTP/3 never asks for a certificate, whatever the server name is.
        ("quic", "public.test", true, no_certificate),
        ("quic", "mtls.test", true, no_certificate),
        ("quic", "optional.test", true, no_certificate),
    ] {
        let quic = transport == "quic";
        assert_eq!(
            statuses(&listeners, quic, server_name, certificate, &hosts),
            expected,
            "{transport} {server_name} {certificate}"
        );
    }
    assert_eq!(
        answers_to(&listeners, 80, None, false, &["plain.test"]),
        [(200, "plain".to_owned())]
    );
}

// Requirement: a listener without TLS knows the hosts whose client
// certificates it cannot check, by the same rules as the HTTPS listener.
#[test]
fn cleartext_listeners_know_the_hosts_with_client_auth() {
    let mtls = tls(REQUIRED);
    let protected = |global: &str| {
        let config = format!(
            "{{\n {global}\n}}
             public.test {{\n {}\n}}
             mtls.test {{\n {mtls}\n}}
             *.wild.test {{\n {mtls}\n}}
             inherits.wild.test {{\n root /x\n}}
             off.wild.test {{\n tls false\n}}
             port.wild.test:80 {{\n root /x\n}}
             port-off.wild.test:80 {{\n tls false\n}}
             other.test {{\n root /x\n}}
             port.test:80 {{\n root /x\n}}",
            tls("")
        );
        let listeners = listeners(&registry(false), &config);
        let (_, http) = listeners
            .iter()
            .find(|(port, _)| *port == Some(80))
            .unwrap();
        assert!(http.tls_resolver.is_none());
        [
            "public.test",
            "mtls.test",
            "a.wild.test",
            "*.wild.test",
            "inherits.wild.test",
            "off.wild.test",
            "port.wild.test",
            "port-off.wild.test",
            "other.test",
            "port.test",
            "unknown.test",
        ]
        .into_iter()
        .filter(|host| {
            let policy = http.config_resolver.client_auth(None, host);
            policy.is_some_and(|policy| policy.is_enabled())
        })
        .collect::<Vec<_>>()
    };

    let own = [
        "mtls.test",
        "a.wild.test",
        "*.wild.test",
        "inherits.wild.test",
        "port.wild.test",
    ];
    for https in ["", "default_https_port false"] {
        assert_eq!(protected(https), own);
        assert_eq!(
            protected(&format!("{https}\n {mtls}")),
            own.iter()
                .copied()
                .chain(["other.test"])
                .collect::<Vec<_>>()
        );
    }
}

fn validation_error(config: &str) -> Option<String> {
    BasicHttpModuleLoader::default()
        .validate_configuration(&crate::config::testing::parse(config))
        .err()
        .map(|error| error.to_string())
}

// Requirement: when Ferron merges blocks of one host, only one `tls` directive
// applies to the content of all of them. If they disagree about client
// certificates, the configuration is refused with the names of both blocks.
#[test]
fn merged_blocks_that_disagree_on_client_auth_are_refused() {
    let content = "location /p {\n root protected\n }";
    let mtls = format!("{}\n {content}", tls(REQUIRED));
    let open = format!("{}\n root open", tls(""));
    let other_ca = tls("client_auth\n client_auth_ca \"/other-ca.pem\"");
    let optional = tls(OPTIONAL);
    let off = "tls false".to_owned();

    // The blocks, their directives, and whether TCP listeners and Unix sockets
    // refuse them.
    let cases = [
        (["m.test", "m.test:443"], [&mtls, &open], [true, true]),
        (["m.test:443", "m.test"], [&mtls, &open], [true, true]),
        (["m.test", "m.test:80"], [&mtls, &off], [true, true]),
        (["m.test", "M.test.:443"], [&mtls, &other_ca], [true, true]),
        (["m.test", "m.test:443"], [&mtls, &optional], [true, true]),
        (["m.test", "m.test:443"], [&mtls, &mtls], [false, false]),
        (["m.test", "m.test:443"], [&open, &off], [false, false]),
        (["m.test", "other.test:443"], [&mtls, &open], [false, false]),
        (["*.test", "m.test"], [&mtls, &open], [false, false]),
        (["[::1]:443", "127.0.0.1:443"], [&mtls, &open], [true, true]),
        // On TCP, content for different ports is not merged.
        (["m.test:443", "m.test:8443"], [&mtls, &open], [false, true]),
        (["m.test:443", "m.test:80"], [&mtls, &off], [false, true]),
        (["m.test", "m.test:8443"], [&mtls, &open], [false, true]),
    ];
    for (names, directives, refused) in cases {
        let blocks = format!(
            "{} {{\n {}\n}}\n{} {{\n {}\n}}\n",
            names[0], directives[0], names[1], directives[1]
        );
        for (global, refused) in [
            ("", refused[0]),
            ("{\n unix \"/run/x.sock\"\n}\n", refused[1]),
        ] {
            if !global.is_empty() && !cfg!(unix) {
                continue;
            }
            let config = format!("{global}{blocks}");
            let error = validation_error(&config);
            assert_eq!(error.is_some(), refused, "{error:?}\n{config}");
            for name in names {
                let name = name.to_ascii_lowercase().replace(".:", ":");
                assert!(
                    error
                        .as_ref()
                        .is_none_or(|error| error.contains(&format!("`{name}` ("))),
                    "{error:?}\n{config}"
                );
            }
        }
    }

    // A block without a port is merged with the blocks of both default ports.
    let error = validation_error(&format!(
        "m.test {{\n {content}\n}}\nm.test:443 {{\n {mtls}\n}}\nm.test:80 {{\n {off}\n}}\n"
    ));
    assert!(error.is_some());
    // Without default ports, it is merged with none.
    let error = validation_error(&format!(
        "{{\n default_https_port false\n}}\nm.test {{\n {open}\n}}\nm.test:443 {{\n {mtls}\n}}\n"
    ));
    assert_eq!(error, None);
    // Two directives in one block.
    assert!(validation_error(&format!("m.test {{\n {}\n {mtls}\n}}\n", tls(""))).is_some());
}

// Requirement: the ports in a PROXY header are those of the load balancer. They
// do not decide where Ferron redirects to, and which port it advertises.
#[test]
fn ports_of_a_proxy_header_change_no_redirect() {
    let config = format!(
        "*:8080 {{\n http {{\n protocol_proxy\n }}\n root explicit\n}}
         *:8443 {{\n http {{\n protocol_proxy\n }}\n {}\n root tls\n}}
         default.test {{\n {}\n root default\n}}
         port.test:80 {{\n root port\n}}",
        tls(""),
        tls("")
    );
    let client = Client {
        certificate: false,
        forwarded_https: false,
    };
    let listeners = listeners(&registry(false), &config);
    let answer = |port, destination_port, host| {
        let (_, config) = listeners.iter().find(|(p, _)| *p == Some(port)).unwrap();
        let security = match &config.tls_resolver {
            None => ConnectionSecurity::Cleartext,
            Some(_) => ConnectionSecurity::Tls {
                server_name: None,
                client_auth: Arc::default(),
                peer_identity: None,
                params: None,
            },
        };
        let address = ConnectionAddr::Tcp {
            // Not a trusted proxy.
            remote_address: SocketAddr::from(([198, 51, 100, 7], 5)),
            local_address: SocketAddr::from(([203, 0, 113, 1], destination_port)),
        };
        answers(config, address, security, client, &[host]).remove(0)
    };

    for destination_port in [80, 443, 8080, 8443] {
        for (port, host) in [(8080, "a.test"), (80, "port.test")] {
            let answer = answer(port, destination_port, host);
            assert_eq!(answer.status, 200, "{host}");
            assert_eq!(answer.listener_port, Some(format!("Some({port})")));
        }
        for (port, host) in [(8443, "a.test"), (443, "default.test")] {
            let answer = answer(port, destination_port, host);
            assert_eq!(answer.status, 200, "{host}");
            let advertised = answer.alt_svc.unwrap();
            assert!(advertised.contains(&format!("\":{port}\"")), "{advertised}");
        }
    }
    let redirected = answer(80, 80, "default.test");
    assert_eq!(redirected.status, 308);
    assert_eq!(redirected.location.unwrap(), "https://default.test/");
}
