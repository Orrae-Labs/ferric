//! Whether the content of hosts with `client_auth` can be reached without the
//! certificate they ask for: on every kind of listener, and for every way in
//! which host blocks can be combined.

use std::fmt::Write as _;

use ferric_core::config::ServerConfiguration;
use ferric_core::config::validator::{
    ConfigurationValidationError, ConfigurationValidator, ConfigurationValidatorContext,
    ConfigurationValidatorScopedKey,
};
use ferric_core::loader::ModuleLoader;
use ferric_core::pipeline::{PipelineError, Stage, StageOutcome};
use ferric_core::registry::{Registry, RegistryBuilder, StageConstraint};
use ferric_http::mtls::MtlsCertificates;
use ferric_http::variables::resolve_variable;
use ferric_http::{HttpRequest, HttpResponse};
use ferric_observability::CompositeEventSink;
use http_body_util::{BodyExt, Empty, Full};
use rustls::pki_types::CertificateDer;

use super::common::{HttpConnectionOptions, handle_request, normalize_host_for_lookup};
use super::native_sockets::{ConnectionAddr, HttpConnection};
use super::*;
use crate::handler::ConnectionSecurity;
use crate::loader::BasicHttpModuleLoader;
use crate::validator::HttpConfigurationValidator;

/// The address that a host block can name, and one that no block names.
const BOUND_IP: &str = "192.0.2.1";
const OTHER_IP: &str = "192.0.2.9";
/// The peer of every connection, which the configurations trust.
const PROXY_IP: &str = "192.0.2.50";

struct TlsResolver(Arc<rustls::ServerConfig>);

impl ferric_tls::TlsResolver for TlsResolver {
    fn get_tls_config(&self) -> Arc<rustls::ServerConfig> {
        Arc::clone(&self.0)
    }
}

struct TlsProvider(&'static str);

impl ferric_core::providers::Provider<TlsContext> for TlsProvider {
    fn name(&self) -> &'static str {
        self.0
    }

    fn execute(&self, ctx: &mut TlsContext) -> Result<(), Box<dyn std::error::Error>> {
        let config = ferric_tls::builder::server_config_builder()?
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
    load(registry, config).unwrap_or_else(|error| panic!("{error}\n{config}"))
}

fn load(registry: &Arc<Registry>, config: &str) -> Result<Listeners, String> {
    load_parsed(registry, &crate::config::testing::parse(config))
}

fn load_parsed(
    registry: &Arc<Registry>,
    config: &ServerConfiguration,
) -> Result<Listeners, String> {
    let listeners = BasicHttpModuleLoader::default()
        .build_listeners(registry, config)
        .map_err(|error| error.to_string())?;
    let tcp = listeners
        .tcp
        .iter()
        .map(|(port, module)| (Some(*port), module.config.load_full()));
    #[cfg(unix)]
    let tcp = tcp.chain(
        listeners
            .unix
            .iter()
            .map(|module| (None, module.config.load_full())),
    );
    Ok(tcp.collect())
}

/// What a client does besides naming a host.
#[derive(Clone, Copy, Debug)]
struct Client {
    /// Whether it has a certificate that every configured CA file verifies.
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
    let quic_tls_resolver = config.quic_tls_resolver.as_ref();
    let quic_addresses = if quic_tls_resolver.is_some() && port.is_some() {
        addresses(true)
    } else {
        Vec::new()
    };
    for address in addresses(false).into_iter().chain(quic_addresses) {
        for server_name in server_names() {
            let (local_ip, name) = (address.local_ip(), server_name.as_deref());
            let policy = match &address {
                ConnectionAddr::Quic { .. } => {
                    quic_tls_resolver.and_then(|resolver| resolver.client_auth(local_ip, name))
                }
                ConnectionAddr::Tcp { .. } | ConnectionAddr::Unix { .. } => tls_resolver
                    .lookup(local_ip, name)
                    .map(|settings| &settings.client_auth),
            };
            let Some(policy) = policy else {
                // Without a certificate, the handshake fails.
                continue;
            };
            let certificate = client.certificate && policy.is_enabled();
            if !certificate && policy.requires_certificate() {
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
    let http3 = Arc::new(quic::Http3Port::default());
    http3.serve(quic::QuicListenerHandle::default());
    let (state, _driver) = HttpConnection {
        conn_addr: address,
        server_config: Arc::clone(config),
        hinted_hostname,
        security,
        connection_options: HttpConnectionOptions::default(),
        connection_observability: CompositeEventSink::new(Vec::new()),
        http3: Some(http3),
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
    let response = handle_request(state, request, None).await.unwrap();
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
                            // A socket has no port to advertise, and a host can
                            // have its TLS on another port. A client that cannot
                            // send its certificate over HTTP/3 must notice.
                            let policy = resolver.client_auth(local_ip, host);
                            let policy = policy.as_deref().unwrap_or(&ClientAuthPolicy::Disabled);
                            let quic_tls_resolver = listener.1.quic_tls_resolver.as_ref();
                            let has_same_policy = quic_tls_resolver
                                .and_then(|resolver| resolver.client_auth(local_ip, Some(host)))
                                .is_some_and(|http3| **http3 == *policy);
                            let is_optional = policy.is_enabled() && !policy.requires_certificate();
                            let is_advertised = listener.0.is_some()
                                && asked.is_some()
                                && has_same_policy
                                && !is_optional;
                            assert_eq!(
                                answer.alt_svc.is_some(),
                                is_advertised,
                                "{host} on {context}"
                            );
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
    assert_eq!(checked, 384);
}

/// The TCP port that serves the `protected` content of a host.
#[derive(Clone, Copy)]
enum ProtectedPort {
    /// Its block names the port, or has a `tls` directive.
    Stated(u16),
    /// Its block has no port and no `tls` directive, so it is on the HTTPS port
    /// only if an ACME provider is there.
    Automatic,
    /// Its block is only for plain HTTP.
    Nowhere,
}

/// A configuration where the TLS of the `protected` content can come from
/// another block than the content.
struct SeparateTls {
    config: String,
    /// The host that has the content.
    host: &'static str,
    port: ProtectedPort,
    /// Whether a Unix socket serves the content. It has no IP address, and gets
    /// TLS only from the `tls` directive of a host block.
    is_on_socket: bool,
}

fn blocks_with_separate_tls() -> Vec<SeparateTls> {
    use ProtectedPort::{Automatic, Nowhere, Stated};

    let mtls = tls(REQUIRED);
    let own_tls = tls("");
    let trust = format!("client_ip_from_header x-forwarded-for {{\n trusted_proxy {PROXY_IP}\n }}");
    vec![
        // The default HTTP port serves TLS because of another host.
        SeparateTls {
            config: format!(
                "other.test:80 {{\n {own_tls}\n}}
                 mtls.test {{\n {mtls}\n root protected\n {trust}\n}}"
            ),
            host: "mtls.test",
            port: Stated(443),
            is_on_socket: true,
        },
        // Only the block for the port asks for the certificate.
        SeparateTls {
            config: format!("*:443 {{\n {mtls}\n}}\n app.test {{\n root protected\n {trust}\n}}"),
            host: "app.test",
            port: Automatic,
            is_on_socket: true,
        },
        SeparateTls {
            config: format!(
                "app.test:443 {{\n {mtls}\n}}\n app.test {{\n root protected\n {trust}\n}}"
            ),
            host: "app.test",
            port: Automatic,
            is_on_socket: true,
        },
        SeparateTls {
            config: format!(
                "{BOUND_IP}:443 {{\n {mtls}\n}}\n {BOUND_IP} {{\n root protected\n {trust}\n}}"
            ),
            host: BOUND_IP,
            port: Automatic,
            is_on_socket: false,
        },
        // An automatic certificate must not replace the block for all hosts.
        SeparateTls {
            config: format!("* {{\n {mtls}\n}}\n app.test {{\n root protected\n {trust}\n}}"),
            host: "app.test",
            port: Automatic,
            is_on_socket: true,
        },
        // The block that names a port has no TLS of its own.
        SeparateTls {
            config: format!(
                "*.wild.test {{\n {mtls}\n}}\n a.wild.test:80 {{\n root protected\n {trust}\n}}"
            ),
            host: "a.wild.test",
            port: Nowhere,
            is_on_socket: true,
        },
        SeparateTls {
            config: format!(
                "*:8443 {{\n {mtls}\n}}\n app.test:8443 {{\n root protected\n {trust}\n}}"
            ),
            host: "app.test",
            port: Stated(8443),
            is_on_socket: true,
        },
        // The global block asks for the certificate.
        SeparateTls {
            config: format!("{{\n {mtls}\n}}\n app.test {{\n root protected\n {trust}\n}}"),
            host: "app.test",
            port: Automatic,
            is_on_socket: false,
        },
        SeparateTls {
            config: format!(
                "{{\n {mtls}\n default_https_port false\n}}
                 app.test {{\n root protected\n {trust}\n}}"
            ),
            host: "app.test",
            port: Nowhere,
            is_on_socket: false,
        },
    ]
}

// Requirement: the policy of a host comes from the whole configuration. It
// does not matter which block, port or automatic certificate supplies TLS.
#[test]
fn a_host_is_protected_by_the_tls_that_covers_it() {
    for case in blocks_with_separate_tls() {
        let host = case.host;
        for automatic in [false, true] {
            for redirect in [true, false] {
                for socket in [false, cfg!(unix)] {
                    let mut config = case.config.clone();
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
                    let reached =
                        assert_protected(&registry(automatic), &config, &[host, "other.test"]);
                    let content = format!("{host} protected");
                    let ports: Vec<_> = reached
                        .iter()
                        .filter(|(_, reached)| *reached == content)
                        .map(|(port, _)| *port)
                        .collect();
                    let expected = if socket {
                        case.is_on_socket.then_some(None)
                    } else {
                        match case.port {
                            ProtectedPort::Stated(port) => Some(Some(port)),
                            ProtectedPort::Automatic => automatic.then_some(Some(443)),
                            ProtectedPort::Nowhere => None,
                        }
                    };
                    let details = format!("ACME: {automatic}, {reached:?}\n{config}");
                    assert_eq!(ports, Vec::from_iter(expected), "{details}");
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
        assert_eq!(
            answers_to(&listeners, 80, None, true, &["app.test", "own.test"]),
            [(308, String::new()), (308, String::new())],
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
    for (server_name, certificate, expected) in [
        ("public.test", false, no_certificate),
        ("public.test", true, no_certificate),
        ("a.public.test", true, no_certificate),
        ("mtls.test", true, "200 200 200+ 200+ 421 421 421 421"),
        ("mtls.test", false, ""),
        ("optional.test", true, "200 200 421 421 200+ 421 421 421"),
        ("optional.test", false, "200 200 421 421 200 421 421 421"),
        ("other.test", true, "200 200 421 421 421 200+ 421 421"),
        (
            "other-optional.test",
            true,
            "200 200 421 421 421 421 200+ 421",
        ),
    ] {
        for quic in [false, true] {
            assert_eq!(
                statuses(&listeners, quic, server_name, certificate, &hosts),
                expected,
                "{quic} {server_name} {certificate}"
            );
        }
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
             port.test:80 {{\n tls false\n}}",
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
    parsed_validation_error(&crate::config::testing::parse(config))
}

fn parsed_validation_error(config: &ServerConfiguration) -> Option<String> {
    BasicHttpModuleLoader::default()
        .validate_configuration(config)
        .err()
        .map(|error| error.to_string())
}

/// The warnings about a configuration that is accepted.
fn validation_warnings(config: &str) -> Vec<String> {
    BasicHttpModuleLoader::default()
        .validate_configuration(&crate::config::testing::parse(config))
        .unwrap_or_else(|error| panic!("{error}\n{config}"))
        .into_iter()
        .filter(|warning| !warning.kind.is_advisory())
        .map(|warning| {
            assert!(warning.span.is_some());
            warning.message
        })
        .collect()
}

// Requirement: when Ferric merges blocks of one host, only one `tls` directive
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
    ))
    .unwrap();
    for block in ["m.test:443", "m.test:80"] {
        assert!(error.contains(&format!("`{block}` (")), "{error}");
    }
    // Without default ports, it is merged with none.
    let error = validation_error(&format!(
        "{{\n default_https_port false\n}}\nm.test {{\n {open}\n}}\nm.test:443 {{\n {mtls}\n}}\n"
    ));
    assert_eq!(error, None);
    // Two directives in one block, or in the global block.
    for (block, reason) in [
        ("m.test", "merges the host blocks `m.test` ("),
        (
            "",
            "only the last `tls` directive of the global block applies",
        ),
    ] {
        let config = |first: &str, second: &str| {
            format!("{block} {{\n {first}\n {second}\n}}\n other.test {{\n}}")
        };
        let mtls = tls(REQUIRED);
        let open = tls("");
        for config in [config(&open, &mtls), config(&mtls, &open)] {
            let error = validation_error(&config).unwrap();
            assert!(error.contains(reason), "{error}\n{config}");
        }
        assert_eq!(validation_error(&config(&mtls, &mtls)), None);
    }
}

/// The `tls` directives of a block that can give other hosts their TLS, with
/// the client authentication that they ask for.
fn supplied_tls() -> [(String, Option<&'static str>); 4] {
    [
        (String::new(), None),
        (tls(""), None),
        (tls(REQUIRED), Some("/ca.pem")),
        (
            tls("client_auth\n client_auth_ca \"/other-ca.pem\""),
            Some("/other-ca.pem"),
        ),
    ]
}

/// Checks that `host` is served only over connections that asked for a
/// certificate of the CA that `expected` returns for their address and port, if
/// it returns one. Returns whether the host is served at all.
fn assert_asks_for(
    listeners: &Listeners,
    config: &str,
    host: &str,
    expected: impl Fn(Option<IpAddr>, Option<u16>) -> Option<&'static str>,
) -> bool {
    let mut is_served = false;
    for certificate in [false, true] {
        for forwarded_https in [false, true] {
            let client = Client {
                certificate,
                forwarded_https,
            };
            for listener in listeners {
                let other_names = [host, BOUND_IP, "other.test"];
                for (address, security) in connections(listener, &other_names, client) {
                    let context = format!("{host} {client:?} {address:?} {security:?}\n{config}");
                    let asked = match &security {
                        ConnectionSecurity::Cleartext => String::new(),
                        ConnectionSecurity::Tls { client_auth, .. } => client_auth.to_string(),
                    };
                    let ca = expected(address.local_ip(), listener.0);
                    let answer = answers(&listener.1, address, security, client, &[host]).remove(0);
                    if answer.status == 200 {
                        assert!(
                            ca.is_none_or(|ca| asked.contains(&format!("{ca:?}"))),
                            "{context}"
                        );
                        is_served = true;
                    }
                }
            }
        }
    }
    is_served
}

/// The `tls` directives of `*`, of the block for an IP address and of a wildcard
/// name, and where the blocks are.
struct Suppliers {
    default: (String, Option<&'static str>),
    address: (String, Option<&'static str>),
    wildcard: (String, Option<&'static str>),
    supplier_port: &'static str,
    host_port: &'static str,
    socket: bool,
}

impl Suppliers {
    fn config(&self) -> String {
        let global = if self.socket {
            "{\n unix \"/run/test.sock\"\n}\n"
        } else {
            ""
        };
        let port = self.supplier_port;
        let settings = format!(
            "https_redirect false
             client_ip_from_header x-forwarded-for {{\n trusted_proxy {PROXY_IP}\n }}"
        );
        format!(
            "{global}* {{\n root default\n {settings}\n}}
             *{port} {{\n {}\n}}
             {BOUND_IP}{port} {{\n {}\n}}
             *.wild.test{port} {{\n {}\n}}
             a.wild.test{host_port} {{\n root content\n {settings}\n}}
             other.test{host_port} {{\n {}\n}}\n",
            self.default.0,
            self.address.0,
            self.wildcard.0,
            tls(""),
            host_port = self.host_port,
        )
    }

    /// Whether plain HTTP on the address would serve the content of `*`, as the
    /// block for the address, which is only on the HTTPS port, changes the
    /// client authentication there.
    fn opens_default_host(&self) -> bool {
        self.default.1.is_some()
            && !self.socket
            && self.supplier_port == ":443"
            && !self.address.0.is_empty()
            && self.address.1 != self.default.1
    }

    fn check_refused(&self, error: &str) {
        let config = self.config();
        let address = if self.socket { None } else { self.address.1 };
        let authorities: std::collections::BTreeSet<_> = [self.default.1, address, self.wildcard.1]
            .into_iter()
            .flatten()
            .collect();
        assert!(!authorities.is_empty(), "{error}\n{config}");
        if self.opens_default_host() {
            return;
        }
        // Not when a wildcard, or `*` without another directive, decides for
        // every address.
        let is_agreed = authorities.len() == 1
            && (self.wildcard.1.is_some()
                || (self.wildcard.0.is_empty()
                    && self.default.1.is_some()
                    && (self.socket || self.address.0.is_empty() || address.is_some())));
        assert!(!is_agreed, "{error}\n{config}");
        // What the address asks for matters only to a host that has it there.
        // Automatic certificates are only for blocks without a port.
        let is_public = !self.wildcard.0.is_empty()
            || (self.host_port.is_empty() && self.supplier_port.is_empty());
        assert!(
            self.default.1.is_some() || self.wildcard.1.is_some() || !is_public,
            "{error}\n{config}"
        );
    }

    fn check_accepted(&self) {
        let config = self.config();
        assert!(!self.opens_default_host(), "{config}");
        let bound_ip: IpAddr = BOUND_IP.parse().unwrap();
        // Of the blocks that cover the host on every address.
        let ca = self.wildcard.1.or(self.default.1);
        assert!(self.default.1.is_none() || self.default.1 == ca, "{config}");
        let address_ca = if self.socket { None } else { self.address.1 };
        let is_unprotected = address_ca.is_some() && address_ca != ca;
        let warnings = validation_warnings(&config);
        assert_eq!(
            warnings
                .iter()
                .any(|warning| warning.contains("`a.wild.test")),
            is_unprotected,
            "{warnings:?}\n{config}"
        );
        for automatic in [false, true] {
            let listeners = match load(&registry(automatic), &config) {
                Ok(listeners) => listeners,
                // Without the provider, the address supplies TLS.
                Err(error) => {
                    assert!(!automatic && is_unprotected, "{error}\n{config}");
                    continue;
                }
            };
            assert!(
                assert_asks_for(&listeners, &config, "a.wild.test", |_, _| ca),
                "{config}"
            );
            if ca.is_none() {
                // A public host was public on every address.
                for (port, listener) in &listeners {
                    // Connections to a socket have no address.
                    for ip in [None, port.map(|_| bound_ip)] {
                        let policy = listener.config_resolver.client_auth(ip, "a.wild.test");
                        assert!(policy.is_none_or(|policy| !policy.is_enabled()), "{config}");
                    }
                }
            }
            // The block for the address decides where the listener has it.
            let default_ca = |ip: Option<IpAddr>, port: Option<u16>| {
                let has_address_block = ip == Some(bound_ip)
                    && !self.address.0.is_empty()
                    && (self.supplier_port.is_empty() || port == Some(443));
                if has_address_block {
                    self.address.1
                } else {
                    self.default.1
                }
            };
            let is_served = assert_asks_for(&listeners, &config, "unknown.test", default_ca);
            assert!(is_served || self.socket, "{config}");
        }
    }
}

// Requirement: a host without `tls` never loses the `client_auth` of a block
// that covers it, whichever of `*`, a wildcard name and an IP address supplies
// its TLS. This also holds for hosts without a block, which have the content of
// `*`, and over plain HTTP, whatever a trusted proxy says. If the blocks
// disagree, the configuration is refused.
#[test]
fn a_host_does_not_lose_the_client_auth_of_a_block_that_covers_it() {
    let mut accepted = 0;
    let mut refused = 0;
    for default in supplied_tls() {
        for address in supplied_tls() {
            for wildcard in supplied_tls() {
                for (supplier_port, host_port) in
                    [("", ""), (":443", ""), ("", ":443"), (":443", ":443")]
                {
                    for socket in [false, cfg!(unix)] {
                        let suppliers = Suppliers {
                            default: default.clone(),
                            address: address.clone(),
                            wildcard: wildcard.clone(),
                            supplier_port,
                            host_port,
                            socket,
                        };
                        if let Some(error) = validation_error(&suppliers.config()) {
                            suppliers.check_refused(&error);
                            refused += 1;
                        } else {
                            suppliers.check_accepted();
                            accepted += 1;
                        }
                    }
                }
            }
        }
    }
    assert!(accepted >= 100 && refused >= 100, "{accepted} {refused}");
    assert_eq!(accepted + refused, 512);
}

/// What clients with and without a certificate get for `host` on each listener,
/// with each of `forwarded_https`.
fn served(
    listeners: &Listeners,
    host: &str,
    names: &[&str],
    forwarded_https: &[bool],
) -> Vec<Served> {
    let mut served = Vec::new();
    let clients = [false, true].into_iter().flat_map(|certificate| {
        forwarded_https
            .iter()
            .map(move |&https| (certificate, https))
    });
    for (certificate, forwarded_https) in clients {
        let client = Client {
            certificate,
            forwarded_https,
        };
        for listener in listeners {
            for (address, security) in connections(listener, names, client) {
                let asked = match &security {
                    ConnectionSecurity::Cleartext => String::new(),
                    ConnectionSecurity::Tls { client_auth, .. } => client_auth.to_string(),
                };
                let is_http3 = matches!(address, ConnectionAddr::Quic { .. });
                let answer = answers(&listener.1, address, security, client, &[host]).remove(0);
                if answer.status == 200 {
                    served.push(Served {
                        port: listener.0,
                        content: answer.content,
                        asked,
                        is_known: answer.identity == "known",
                        certificate,
                        is_http3,
                    });
                }
            }
        }
    }
    served
}

#[derive(Debug)]
struct Served {
    port: Option<u16>,
    content: String,
    asked: String,
    is_known: bool,
    certificate: bool,
    is_http3: bool,
}

fn trusting_proxy(global: &str) -> String {
    format!(
        "{{\n {global}\n client_ip_from_header x-forwarded-for {{\n trusted_proxy {PROXY_IP}\n }}\n}}\n"
    )
}

// Requirement: a public block on the HTTPS port says nothing about the content
// of a less specific block, which answers for the same name on the default HTTP
// port. The content keeps its own client authentication, and the public block
// stays reachable.
#[test]
fn a_public_name_does_not_open_the_content_of_another_block() {
    let mtls = tls(REQUIRED);
    let open = tls("");
    let public = "public.example.test";
    let mut protected_was_served = 0;
    for content in ["*", "*.example.test"] {
        for (global, supplier) in [
            ("", format!("*:443 {{\n {mtls}\n}}")),
            ("", format!("{content}:443 {{\n {mtls}\n}}")),
            (mtls.as_str(), String::new()),
        ] {
            for redirect in [false, true] {
                for plain in ["", "public.example.test:80 {\n tls false\n root plain\n}"] {
                    for socket in [false, cfg!(unix)] {
                        let socket_directive = if socket { "unix \"/run/x.sock\"" } else { "" };
                        let config = format!(
                            "{}{supplier}\n{content} {{\n https_redirect {redirect}\n root protected\n}}
                             {public}:443 {{\n {open}\n root public\n}}\n{plain}",
                            trusting_proxy(&format!("{global}\n {socket_directive}")),
                        );
                        assert_eq!(validation_error(&config), None, "{config}");
                        for automatic in [false, true] {
                            let listeners = listeners(&registry(automatic), &config);
                            let names = [public, "x.example.test"];
                            let public_answers = served(&listeners, public, &names, &[false, true]);
                            let other_answers =
                                served(&listeners, "x.example.test", &names, &[false, true]);
                            for answer in public_answers.iter().chain(&other_answers) {
                                let is_protected = answer.content == "protected";
                                assert!(
                                    !is_protected || answer.asked.contains("/ca.pem"),
                                    "{answer:?}\n{config}"
                                );
                                let is_public = ["public", "plain"].contains(&&*answer.content);
                                assert!(!(answer.is_known && is_public), "{answer:?}\n{config}");
                                assert!(answer.is_known || !is_protected, "{answer:?}\n{config}");
                                protected_was_served += usize::from(is_protected);
                            }
                            // A socket merges both public blocks.
                            let is_reachable = |port, content| {
                                public_answers.iter().any(|answer| {
                                    !answer.certificate
                                        && answer.port == port
                                        && (socket || answer.content == content)
                                })
                            };
                            let https = (!socket).then_some(443);
                            assert!(
                                is_reachable(https, "public"),
                                "{public_answers:?}\n{config}"
                            );
                            if !plain.is_empty() && !socket {
                                assert!(
                                    is_reachable(Some(80), "plain"),
                                    "{public_answers:?}\n{config}"
                                );
                            }
                        }
                    }
                }
            }
        }
    }
    assert!(protected_was_served > 0);
}

// Requirement: content knows the client certificate only if both the requested
// host and the block that answers ask for it on the connection.
#[test]
fn a_block_that_asks_for_no_certificate_does_not_see_it() {
    let mtls = tls(REQUIRED);
    for (config, host, is_known) in [
        // `*` answers on port 80, where another host serves TLS.
        (
            format!(
                "tls80.test:80 {{\n {mtls}\n root tls80\n}}
                 mtls.test:443 {{\n {mtls}\n}}\n * {{\n root default\n}}"
            ),
            "mtls.test",
            false,
        ),
        // The block for the address supplies the TLS of the host.
        (
            format!("{BOUND_IP}:80 {{\n {mtls}\n}}\n app.test:80 {{\n root app\n}}"),
            "app.test",
            true,
        ),
    ] {
        let config = format!("{}{config}", trusting_proxy(""));
        assert_eq!(validation_error(&config), None, "{config}");
        let listeners = listeners(&registry(false), &config);
        let answers: Vec<_> = served(&listeners, host, &["tls80.test", host], &[true])
            .into_iter()
            .filter(|answer| answer.port == Some(80) && answer.asked.contains("/ca.pem"))
            .collect();
        assert!(!answers.is_empty(), "{config}");
        for answer in answers {
            assert_eq!(answer.is_known, is_known, "{answer:?}\n{config}");
        }
    }
}

/// A host block of a generated configuration, with its index as the content.
#[derive(Clone, Copy, Debug)]
struct GeneratedBlock {
    host: &'static str,
    /// Whether the block is only for the host on `BOUND_IP`.
    is_on_address: bool,
    port: Option<u16>,
    tls: GeneratedTls,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum GeneratedTls {
    None,
    Off,
    Public,
    Certificate(&'static str),
    OptionalCertificate(&'static str),
}

impl GeneratedTls {
    fn directive(self) -> String {
        match self {
            Self::None => String::new(),
            Self::Off => "tls false".to_owned(),
            Self::Public => tls(""),
            Self::Certificate(ca) => tls(&format!("client_auth\n client_auth_ca {ca:?}")),
            Self::OptionalCertificate(ca) => tls(&format!(
                "client_auth\n client_auth_required false\n client_auth_ca {ca:?}"
            )),
        }
    }

    /// What a connection must have asked for, if anything.
    fn needs(self) -> Option<String> {
        match self {
            Self::Certificate(ca) => Some(format!("a client certificate of a CA in {ca:?}")),
            Self::OptionalCertificate(ca) => {
                Some(format!("an optional client certificate of a CA in {ca:?}"))
            }
            Self::None | Self::Off | Self::Public => None,
        }
    }
}

struct Generated {
    global: GeneratedTls,
    socket: bool,
    http: Option<u16>,
    https: Option<u16>,
    blocks: Vec<GeneratedBlock>,
    /// The start and end of the blocks around a `tls` directive in the last host
    /// block, if it has one.
    nested_tls: Option<(&'static str, &'static str)>,
    /// The hosts to request.
    requested: Vec<&'static str>,
}

const NESTED_HOST: &str = "c.a.example.test";

fn is_address(host: &str) -> bool {
    host.parse::<IpAddr>().is_ok()
}

/// Whether a block of `host` covers the host `name` on every address.
fn covers(host: &str, name: &str) -> bool {
    if host == "*" {
        return true;
    }
    if name == "*" || is_address(host) || is_address(name) {
        return false;
    }
    host.strip_prefix('*').map_or(host == name, |suffix| {
        name.strip_prefix('*').unwrap_or(name).ends_with(suffix)
    })
}

fn placeholder_index(host: &str) -> Option<usize> {
    let index = host.strip_prefix("on-address-")?.strip_suffix(".test")?;
    index.parse().ok()
}

/// What a nested `tls` directive is in: the start and the end.
const NESTING: [(&str, &str); 6] = [
    ("location /x {", "}"),
    ("if any {", "}"),
    ("if_not any {", "}"),
    ("handle_error 404 {", "}"),
    ("location /x {\n if any {", "}\n }"),
    ("if_not any {\n location /x {\n handle_error {", "}\n }\n }"),
];

impl Generated {
    /// Pseudorandom, but the same for the same `seed`.
    fn new(seed: u64) -> Self {
        let mut state = seed.wrapping_add(1).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        let mut choose = |count: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            usize::try_from(state >> 33).unwrap() % count
        };
        let tls = [
            GeneratedTls::None,
            GeneratedTls::None,
            GeneratedTls::Certificate("/ca.pem"),
            GeneratedTls::Certificate("/ca.pem"),
            GeneratedTls::Public,
            GeneratedTls::Public,
            GeneratedTls::Off,
            GeneratedTls::Certificate("/other-ca.pem"),
            GeneratedTls::OptionalCertificate("/ca.pem"),
        ];
        let hosts = [
            "*",
            "*",
            "*.example.test",
            "a.example.test",
            "a.example.test",
            "*.a.example.test",
            NESTED_HOST,
            BOUND_IP,
            BOUND_IP,
            OTHER_IP,
        ];
        let default_ports = [
            (Some(80), Some(443)),
            (Some(80), Some(443)),
            (Some(80), Some(443)),
            (Some(8080), Some(8443)),
            (None, Some(443)),
            (Some(80), None),
        ];
        let ports = [
            None,
            None,
            None,
            Some(443),
            Some(443),
            Some(80),
            Some(8443),
            Some(8080),
        ];
        // Content whose TLS comes from another block, if from any.
        let content = GeneratedBlock {
            host: hosts[choose(3)],
            is_on_address: false,
            port: None,
            tls: GeneratedTls::None,
        };
        let (http, https) = default_ports[choose(default_ports.len())];
        let requested = [
            "a.example.test",
            "b.example.test",
            NESTED_HOST,
            "other.test",
            BOUND_IP,
        ];
        let first_requested = choose(requested.len());
        let mut blocks = vec![content];
        for _ in 0..2 + choose(3) {
            // Often the host of the block before it again, or only on one address.
            let previous = blocks[blocks.len() - 1];
            let has_name = previous.host != "*" && !is_address(previous.host);
            let is_on_address = has_name && choose(2) == 0;
            let host = if is_on_address || choose(3) == 0 {
                previous.host
            } else {
                hosts[choose(hosts.len())]
            };
            let port = if is_on_address {
                previous.port
            } else {
                ports[choose(ports.len())]
            };
            blocks.push(GeneratedBlock {
                host,
                is_on_address,
                port,
                tls: tls[choose(tls.len())],
            });
        }
        Self {
            global: tls[[0, 0, 0, 0, 2, 4, 4, 6, 6, 8][choose(10)]],
            socket: cfg!(unix) && choose(6) == 0,
            http,
            https,
            blocks,
            nested_tls: (choose(12) == 0).then(|| NESTING[choose(NESTING.len())]),
            requested: (0..2)
                .map(|offset| requested[(first_requested + 2 * offset) % requested.len()])
                .collect(),
        }
    }

    /// The configuration with the blocks for a hostname on one address, which
    /// only JSON configurations can have. In the text, they have another name.
    fn parse(&self, config: &str) -> ServerConfiguration {
        let mut parsed = crate::config::testing::parse(config);
        let ports = parsed.ports.get_mut("http").unwrap();
        for (filters, _) in ports.iter_mut().flat_map(|port| &mut port.hosts) {
            let placeholder = filters.host.as_deref().and_then(placeholder_index);
            if let Some(index) = placeholder {
                filters.host = Some(self.blocks[index].host.to_owned());
                filters.ip = Some(BOUND_IP.parse().unwrap());
            }
        }
        parsed
    }

    fn config(&self) -> String {
        let socket = if self.socket {
            "unix \"/run/x.sock\""
        } else {
            ""
        };
        let port = |port: Option<u16>| port.map_or_else(|| "false".to_owned(), |p| p.to_string());
        let mut config = trusting_proxy(&format!(
            "{}\n {socket}\n default_http_port {}\n default_https_port {}",
            self.global.directive(),
            port(self.http),
            port(self.https)
        ));
        config.push_str("match any {\n request.method == GET\n}\n");
        for (index, block) in self.blocks.iter().enumerate() {
            let port = block
                .port
                .map_or_else(String::new, |port| format!(":{port}"));
            let nested = self
                .nested_tls
                .filter(|_| index + 1 == self.blocks.len())
                .map_or_else(String::new, |(start, end)| {
                    format!("{start}\n {}\n {end}", tls(REQUIRED))
                });
            let host = if block.is_on_address {
                format!("on-address-{index}.test")
            } else {
                block.host.to_owned()
            };
            writeln!(
                config,
                "{host}{port} {{\n {}\n https_redirect false\n root \"{index}\"\n {nested}\n}}",
                block.tls.directive()
            )
            .unwrap();
        }
        config
    }

    /// What all `tls` directives that apply to the host of `block` need in
    /// connections on the ports that `is_port` accepts: its own, or else the
    /// global one and those of the blocks that cover it on every address.
    fn needs(&self, block: &GeneratedBlock, is_port: impl Fn(Option<u16>) -> bool) -> Vec<String> {
        let stated = || {
            self.blocks
                .iter()
                .filter(|other| is_port(other.port) && other.tls != GeneratedTls::None)
        };
        let of_host = |is_on_address: bool| -> Vec<_> {
            stated()
                .filter(|other| other.host == block.host && other.is_on_address == is_on_address)
                .map(|other| other.tls)
                .collect()
        };
        let mut applicable = of_host(block.is_on_address);
        if applicable.is_empty() {
            applicable = of_host(false);
        }
        if applicable.is_empty() {
            let covering =
                stated().filter(|other| !other.is_on_address && covers(other.host, block.host));
            applicable = covering
                .map(|other| other.tls)
                .chain([self.global])
                .collect();
        }
        applicable
            .into_iter()
            .filter_map(GeneratedTls::needs)
            .collect()
    }

    /// What the content of `block` needs wherever it is served, by the rules in
    /// the documentation and not by the code that is tested.
    fn needs_of(&self, block: &GeneratedBlock) -> Vec<String> {
        if self.socket {
            return self.needs(block, |_| true);
        }
        let is_on = |port: Option<u16>, default: Option<u16>| port.is_none() || port == default;
        let is_merged = self.blocks.iter().any(|other| {
            other.host == block.host
                && other.is_on_address == block.is_on_address
                && other.port.is_none()
        });
        let on_http = || {
            self.needs(block, |port| {
                is_on(port, self.http) || (is_merged && port == self.https)
            })
        };
        let on_https = || self.needs(block, |port| is_on(port, self.https));
        if block.port.is_some() {
            return if block.port == self.http {
                on_http()
            } else if block.port == self.https {
                on_https()
            } else {
                self.needs(block, |port| port == block.port)
            };
        }
        // No automatic certificate is for all hosts.
        let is_on_https =
            self.https.is_some() && (block.host != "*" || block.tls != GeneratedTls::None);
        let mut needs = Vec::new();
        if self.http.is_some() {
            needs.extend(on_http());
        }
        if is_on_https {
            needs.extend(on_https());
        }
        needs
    }
}

/// The answers to plain HTTP requests for `host` on `port`, one for each local
/// address, with the address.
fn plain_answers(listeners: &Listeners, port: u16, host: &str) -> Vec<(Option<IpAddr>, Answer)> {
    let client = Client {
        certificate: false,
        forwarded_https: false,
    };
    let Some(listener) = listeners.iter().find(|(other, _)| *other == Some(port)) else {
        return Vec::new();
    };
    connections(listener, &[], client)
        .into_iter()
        .filter(|(_, security)| matches!(security, ConnectionSecurity::Cleartext))
        .map(|(address, security)| {
            let ip = address.local_ip();
            let answer = answers(&listener.1, address, security, client, &[host]).remove(0);
            (ip, answer)
        })
        .collect()
}

/// Whether a handshake for `host` on `port` finds a certificate.
fn has_tls_on(listeners: &Listeners, port: u16, ip: Option<IpAddr>, host: &str) -> bool {
    listeners
        .iter()
        .filter(|(other, _)| *other == Some(port))
        .filter_map(|(_, config)| config.tls_resolver.as_ref())
        .any(|resolver| resolver.lookup(ip, Some(host)).is_some())
}

// Requirement: `tls false` turns the redirect to HTTPS off only for hosts that
// no other block serves over TLS. Otherwise, content that is served with a
// client certificate would be open on the HTTP port.
#[test]
fn a_host_that_another_block_serves_over_tls_keeps_its_redirect() {
    let mtls = tls(REQUIRED);
    let open = tls("");
    let app = "app.example.test";
    let off = "{\n tls false\n}\n";
    let own = format!("{app} {{\n root content\n}}\n");
    let own_off = format!("{app} {{\n tls false\n root content\n}}\n");
    let mut checked = 0;
    for config in [
        format!("{off}*:443 {{\n {mtls}\n}}\n{own}"),
        format!("*:443 {{\n {mtls}\n}}\n{own_off}"),
        format!("*.example.test {{\n {mtls}\n}}\n{own_off}"),
        format!("{off}*:443 {{\n {open}\n}}\n{own}"),
        format!("*.example.test {{\n {open}\n}}\n{own_off}"),
        format!("{off}* {{\n {mtls}\n}}\n{own}"),
        format!("{off}*.example.test:443 {{\n {mtls}\n}}\n*.example.test {{\n root content\n}}\n"),
        format!("{BOUND_IP} {{\n {open}\n}}\n{own_off}"),
        format!("{{\n {open}\n}}\n* {{\n root other\n}}\n{own_off}"),
    ] {
        if let Some(error) = validation_error(&config) {
            assert!(error.contains("client_auth"), "{error}\n{config}");
            continue;
        }
        for automatic in [false, true] {
            let listeners = listeners(&registry(automatic), &config);
            for (ip, answer) in plain_answers(&listeners, 80, app) {
                let expected = if has_tls_on(&listeners, 443, ip, app) {
                    checked += 1;
                    308
                } else {
                    200
                };
                assert_eq!(answer.status, expected, "{ip:?} {answer:?}\n{config}");
            }
        }
    }
    assert!(checked >= 20, "{checked}");

    // Nothing else serves these over TLS.
    for config in [
        own_off.clone(),
        format!("{off}{own}"),
        format!("other.test {{\n {mtls}\n}}\n{own_off}"),
    ] {
        assert_eq!(validation_error(&config), None, "{config}");
        let listeners = listeners(&registry(true), &config);
        let answers = plain_answers(&listeners, 80, app);
        assert_eq!(answers.len(), 2);
        for (_, answer) in answers {
            assert_eq!(answer.status, 200, "{answer:?}\n{config}");
        }
    }
}

// Requirement: on the default HTTP port, a host that has TLS on the HTTPS port
// is redirected, whatever turns TLS off. It gets neither content nor a 421.
#[test]
fn hosts_with_tls_are_redirected_in_every_configuration() {
    let mut redirected = 0;
    let mut turned_off = 0;
    for seed in 0..1200 {
        let mut generated = Generated::new(seed);
        if seed % 2 == 0 {
            generated.global = GeneratedTls::Off;
        }
        let (Some(http), Some(https)) = (generated.http, generated.https) else {
            continue;
        };
        // A block that names the HTTP port is for plain HTTP.
        if generated.socket
            || generated
                .blocks
                .iter()
                .any(|block| block.port == Some(http))
        {
            continue;
        }
        let config = generated.config().replace(" https_redirect false\n", "");
        if validation_error(&config).is_some() {
            continue;
        }
        let is_off = generated.global == GeneratedTls::Off
            || generated
                .blocks
                .iter()
                .any(|block| block.tls == GeneratedTls::Off);
        for automatic in [false, true] {
            let Ok(listeners) = load(&registry(automatic), &config) else {
                continue;
            };
            for host in &generated.requested {
                for (ip, answer) in plain_answers(&listeners, http, host) {
                    assert_ne!(answer.status, 421, "seed {seed}: {host}\n{config}");
                    if answer.status != 404 && has_tls_on(&listeners, https, ip, host) {
                        assert_eq!(
                            answer.status, 308,
                            "seed {seed}: {host} on {ip:?} {answer:?}\n{config}"
                        );
                        redirected += 1;
                        turned_off += usize::from(is_off);
                    }
                }
            }
        }
    }
    assert!(
        redirected >= 300 && turned_off >= 150,
        "{redirected} {turned_off}"
    );
}

// Requirement: no accepted configuration serves the content of a host that any
// applicable directive protects on a connection that did not ask for its
// certificate. A `tls` directive that applies to no host is refused.
#[test]
fn no_accepted_configuration_opens_protected_content() {
    let mut accepted = 0;
    let mut protected = 0;
    let mut over_http3 = 0;
    for seed in 500..1100 {
        let generated = Generated::new(seed);
        let config = generated.config();
        let parsed = generated.parse(&config);
        let error = parsed_validation_error(&parsed);
        assert!(
            generated.nested_tls.is_none() || error.is_some(),
            "seed {seed}:\n{config}"
        );
        if error.is_some() {
            continue;
        }
        for automatic in [false, true] {
            // Without ACME, a configuration can still be refused here.
            let Ok(listeners) = load_parsed(&registry(automatic), &parsed) else {
                continue;
            };
            accepted += 1;
            for host in &generated.requested {
                let names = ["a.example.test", NESTED_HOST];
                for answer in served(&listeners, host, &names, &[true]) {
                    over_http3 += usize::from(answer.is_http3);
                    let index: usize = answer.content.parse().unwrap();
                    for needed in generated.needs_of(&generated.blocks[index]) {
                        assert_eq!(
                            answer.asked, needed,
                            "seed {seed}: {host} {answer:?}\n{config}"
                        );
                        protected += 1;
                    }
                }
            }
        }
    }
    assert!(
        accepted >= 300 && protected >= 300 && over_http3 >= 300,
        "{accepted} {protected} {over_http3}"
    );
}

/// Configurations in which the TLS of a host can come from blocks that ask for
/// different certificates, with the names of the blocks in the error.
fn hosts_with_different_suppliers() -> Vec<(String, Vec<&'static str>)> {
    let mtls = tls(REQUIRED);
    let open = tls("");
    let other_ca = tls("client_auth\n client_auth_ca \"/other-ca.pem\"");
    let optional = tls(OPTIONAL);
    vec![
        // The health check of a load balancer.
        (
            format!(
                "*:443 {{\n {mtls}\n}}\n app.test {{\n root app\n}}
                 192.0.2.2:443 {{\n {open}\n location /healthz {{\n status 200\n }}\n}}"
            ),
            vec!["app.test", "*:443", "192.0.2.2:443"],
        ),
        (
            format!("* {{\n {mtls}\n}}\n 192.0.2.2 {{\n {optional}\n}}\n app.test:443 {{\n}}"),
            vec!["app.test:443", "*", "192.0.2.2"],
        ),
        // Wildcard names have hosts of their own.
        (
            format!("*:443 {{\n {mtls}\n}}\n 192.0.2.2 {{\n {open}\n}}\n *.test {{\n}}"),
            vec!["*.test", "*:443", "192.0.2.2"],
        ),
        // Two addresses.
        (
            format!(
                "192.0.2.2:443 {{\n {mtls}\n}}\n 192.0.2.3:443 {{\n {other_ca}\n}}
                 app.test:443 {{\n}}"
            ),
            vec!["app.test:443", "192.0.2.2:443", "192.0.2.3:443"],
        ),
        // Plain HTTP on the address would serve the content of `*`.
        (
            format!(
                "* {{\n https_redirect false\n root x\n}}\n *:443 {{\n {mtls}\n}}
                 192.0.2.2:443 {{\n {open}\n}}"
            ),
            vec!["*", "*:443", "192.0.2.2:443"],
        ),
        (
            format!("{{\n {mtls}\n}}\n * {{\n root x\n}}\n 192.0.2.2:443 {{\n {open}\n}}"),
            vec!["*", "tls", "192.0.2.2:443"],
        ),
        // Another host lets clients connect to the other addresses.
        (
            format!(
                "192.0.2.2:8443 {{\n {mtls}\n}}\n app.test:8443 {{\n}}
                 public.test:8443 {{\n {open}\n}}"
            ),
            vec!["app.test:8443", "192.0.2.2:8443"],
        ),
        // `tls false` states that no certificate is needed over plain HTTP.
        (
            format!("* {{\n {mtls}\n}}\n 192.0.2.2:80 {{\n tls false\n}}\n app.test:80 {{\n}}"),
            vec!["app.test:80", "*", "192.0.2.2:80"],
        ),
        // The block for the other default port.
        (
            format!("*:80 {{\n {mtls}\n}}\n *:443 {{\n {open}\n}}\n app.test {{\n}}"),
            vec!["app.test", "*:80", "*:443"],
        ),
        // The global block goes before `*` or after `*:443`.
        (
            format!("{{\n {open}\n}}\n * {{\n {mtls}\n}}\n app.test {{\n}}"),
            vec!["app.test", "*", "tls"],
        ),
        (
            format!("{{\n {mtls}\n}}\n *:443 {{\n {open}\n}}\n app.test {{\n}}"),
            vec!["app.test", "*:443", "tls"],
        ),
        (
            format!("{{\n {open}\n}}\n * {{\n {mtls}\n}}\n 192.0.2.2 {{\n}}"),
            vec!["192.0.2.2", "*", "tls"],
        ),
        // Only one of two loopback addresses, which Ferric cannot tell apart.
        (
            format!("127.0.0.1:8443 {{\n {mtls}\n}}\n [::1]:8443 {{\n}}"),
            vec!["[::1]:8443", "127.0.0.1:8443"],
        ),
        (
            format!("[::1]:8443 {{\n {mtls}\n}}\n 127.0.0.1:8443 {{\n}}"),
            vec!["127.0.0.1:8443", "[::1]:8443"],
        ),
        (
            format!("* {{\n {mtls}\n}}\n [::1] {{\n {open}\n}}\n 127.0.0.1 {{\n}}"),
            vec!["127.0.0.1", "[::1]"],
        ),
    ]
}

// Requirement: the error says which host is concerned, which blocks disagree,
// and what to do. With a `tls` directive of its own, the host is accepted.
#[test]
fn different_suppliers_of_a_host_are_named() {
    for (config, blocks) in hosts_with_different_suppliers() {
        let error = validation_error(&config).unwrap_or_else(|| panic!("accepted:\n{config}"));
        for block in &blocks {
            assert!(
                error.contains(&format!("`{block}` (")),
                "{block}: {error}\n{config}"
            );
        }
        assert!(error.contains("client_auth"), "{error}");
        assert!(error.contains("`tls` directive of"), "{error}");
        let host = blocks[0];
        // `*` is also the host of the block that asks for the certificate.
        let own_settings = tls(if host == "*" { REQUIRED } else { "" });
        let is_loopback = ["127.0.0.1", "[::1]"].iter().any(|ip| host.starts_with(ip));
        if !is_loopback {
            for advice in ["provider acme", "provider local", "... client_auth"] {
                assert!(error.contains(&format!("`tls {{ {advice} }}`")), "{error}");
            }
            let own_tls = config.replace(
                &format!("{host} {{\n"),
                &format!("{host} {{\n {own_settings}\n"),
            );
            assert_ne!(own_tls, config);
            assert_eq!(validation_error(&own_tls), None, "{own_tls}");
        }
    }
}

// Requirement: the global `client_auth` does not apply to a block with a port,
// so such a block has to say what it needs. The error names each of them.
#[test]
fn blocks_that_the_global_client_auth_does_not_cover_are_refused() {
    let mtls = tls(REQUIRED);
    let open = tls("");
    let other_ca = tls("client_auth\n client_auth_ca \"/other-ca.pem\"");
    for block in [
        "*:443",
        "app.test:443",
        "app.test:80",
        "app.test:8443",
        "192.0.2.2:443",
    ] {
        for others in [
            String::new(),
            "* {\n root x\n}".to_owned(),
            format!("other.test:443 {{\n {open}\n}}"),
            // Clients can only connect to an address with a block of its own.
            format!("192.0.2.3 {{\n {open}\n}}"),
            // A block that covers the host, but asks for something else.
            format!("*:80 {{\n {open}\n}}\n *:8443 {{\n {other_ca}\n}}"),
        ] {
            let config =
                |own: &str| format!("{{\n {mtls}\n}}\n {others}\n {block} {{\n {own}\n root y\n}}");
            if block == "app.test:80" && others.starts_with("* {") {
                // `*` covers it on this port, with the global `client_auth`.
                assert_eq!(validation_error(&config("")), None);
                let listeners = listeners(&registry(false), &config(""));
                let served = served(&listeners, "app.test", &["app.test"], &[true]);
                assert!(served.is_empty(), "{served:?}");
                continue;
            }
            let error = validation_error(&config(""))
                .unwrap_or_else(|| panic!("accepted:\n{}", config("")));
            assert!(error.contains(&format!("`{block}` (")), "{error}");
            for text in [
                "of the global block asks for",
                "does not apply to a host block with a port",
                "`tls { ... client_auth }`",
                "`tls false`",
            ] {
                assert!(error.contains(text), "{error}");
            }
            // The address must not open the content of `*`, which needs the
            // certificate of the global block.
            let is_on_address_of_default = block == "192.0.2.2:443" && others.starts_with("* {");
            for (own, supplies_other_tls) in [
                (&*mtls, false),
                (&open, true),
                (&other_ca, true),
                ("tls false", false),
            ] {
                let config = config(own);
                let error = validation_error(&config);
                if !(is_on_address_of_default && supplies_other_tls) {
                    assert_eq!(error, None, "{config}");
                    continue;
                }
                let error = error.unwrap_or_else(|| panic!("accepted:\n{config}"));
                for text in [
                    "For `*` (",
                    "of the global block asks for",
                    "`192.0.2.2:443` (",
                ] {
                    assert!(error.contains(text), "{error}");
                }
                assert!(!error.contains("with a port"), "{error}");
            }
        }
    }

    let error = validation_error(&format!(
        "{{\n {mtls}\n}}\n a.test:443 {{\n}}\n b.test:8080 {{\n}}\n c.test {{\n}}"
    ))
    .unwrap();
    assert!(error.contains("`a.test:443` ("), "{error}");
    assert!(error.contains("`b.test:8080` ("), "{error}");
    assert!(!error.contains("c.test"), "{error}");
}

// Requirement: without ACME, a host without a `tls` directive is not on the
// HTTPS port, so the block for this port does not have the global directive. This
// is only known when the configuration is loaded.
#[test]
fn blocks_without_the_global_client_auth_are_refused_on_load() {
    let config = |own: &str| {
        format!(
            "{{\n {}\n}}\n a.test {{\n {own}\n root x\n}}\n a.test:443 {{\n root y\n}}",
            tls(REQUIRED)
        )
    };
    assert_eq!(validation_error(&config("")), None);
    load(&registry(true), &config("")).unwrap();
    let error = load(&registry(false), &config("")).err().unwrap();
    assert!(error.contains("`a.test:443` ("), "{error}");
    assert!(error.contains("does not apply to a host block with a port"));
    load(&registry(false), &config(&tls(REQUIRED))).unwrap();
}

// Requirement: a block without a port is served on both default ports, so its
// content must not need a client certificate on one of them only.
#[test]
fn a_block_on_two_ports_with_different_client_auth_is_refused() {
    let mtls = tls(REQUIRED);
    let open = tls("");
    let other_ca = tls("client_auth\n client_auth_ca \"/other-ca.pem\"");
    for (on_http, others, blocks) in [
        // An automatic certificate asks for no client certificate.
        (mtls.as_str(), String::new(), vec!["b.test", "b.test:80"]),
        (
            &mtls,
            format!("*:443 {{\n {other_ca}\n}}"),
            vec!["b.test", "b.test:80", "*:443"],
        ),
        (
            "tls false",
            format!("*:443 {{\n {mtls}\n}}"),
            vec!["b.test", "b.test:80", "*:443"],
        ),
        (
            &open,
            format!("{{\n {mtls}\n}}"),
            vec!["b.test", "b.test:80", "tls"],
        ),
    ] {
        let config = |own: &str| {
            format!("{others}\n b.test:80 {{\n {on_http}\n}}\n b.test {{\n {own}\n root x\n}}")
        };
        let error = validation_error(&config("")).unwrap_or_else(|| panic!("{}", config("")));
        for block in blocks {
            assert!(error.contains(&format!("`{block}` (")), "{block}: {error}");
        }
        assert!(error.contains("on both default ports"), "{error}");
        // With a `tls` directive, the block says what its content needs.
        assert_eq!(
            validation_error(&config(on_http)),
            None,
            "{}",
            config(on_http)
        );
    }

    for config in [
        // Separate blocks, separate content.
        format!("b.test:80 {{\n {mtls}\n}}\n b.test:443 {{\n {open}\n}}\n c.test {{\n}}"),
        format!("b.test:80 {{\n tls false\n}}\n b.test:443 {{\n {mtls}\n}}"),
        format!("b.test:8443 {{\n {mtls}\n}}\n b.test {{\n}}"),
        // The settings are the same on both ports.
        format!("b.test:80 {{\n {mtls}\n}}\n b.test {{\n}}\n *:443 {{\n {mtls}\n}}"),
        format!("b.test:443 {{\n {mtls}\n}}\n b.test {{\n}}"),
        // Only one port serves it.
        format!("{{\n default_https_port false\n}}\n b.test:80 {{\n {mtls}\n}}\n b.test {{\n}}"),
        format!("*:80 {{\n {mtls}\n}}\n * {{\n root x\n}}"),
        // Public sites with an automatic certificate.
        format!(
            "a.test {{\n}}\n a.test:80 {{\n tls false\n}}\n b.test:443 {{\n}}
             *:8080 {{\n}}\n mtls.test {{\n {mtls}\n}}"
        ),
    ] {
        assert_eq!(validation_error(&config), None, "{config}");
    }
}

/// The error of the validator that `ferric validate`, a start and a reload run
/// for each block, without that of the whole configuration.
fn block_error(block: &ServerConfigurationBlock, is_global: bool) -> Option<String> {
    struct Accepting;
    impl ConfigurationValidator for Accepting {
        fn validate_block(
            &self,
            _config: &ServerConfigurationBlock,
            _ctx: &mut ConfigurationValidatorContext,
        ) -> Result<(), ConfigurationValidationError> {
            Ok(())
        }
    }
    let providers = ["test", "manual"].map(|name| {
        let key = ConfigurationValidatorScopedKey {
            namespace: "tls",
            module: name.to_owned(),
        };
        let accepting: Box<dyn ConfigurationValidator> = Box::new(Accepting);
        (key, accepting)
    });
    let mut ctx = ConfigurationValidatorContext {
        used_directives: std::collections::HashSet::new(),
        is_global,
        scoped_validators: std::rc::Rc::new(HashMap::from(providers)),
        diagnostics: Vec::new(),
        scope: None,
    };
    HttpConfigurationValidator
        .validate_block(block, &mut ctx)
        .err()
        .map(|error| error.to_string())
}

/// Checks that `directives` are refused in the global block and in a host block,
/// with all `texts` in the error, or accepted without any. Returns the errors.
fn check_directives(directives: &str, texts: &[&str]) -> Vec<String> {
    let mut errors = Vec::new();
    let matcher = "match any {\n request.method == GET\n}";
    let global = format!("{{\n {directives}\n}}\n{matcher}\n a.test {{\n}}");
    // Hosts without a port also count when nothing serves them over HTTP.
    let host =
        format!("{{\n default_http_port false\n}}\n{matcher}\n a.test {{\n {directives}\n}}");
    for (config, is_global) in [(global, true), (host, false)] {
        let parsed = crate::config::testing::parse(&config);
        let block = if is_global {
            Arc::clone(&parsed.global_config)
        } else {
            Arc::new(parsed.ports["http"][0].hosts[0].1.clone())
        };
        for error in [validation_error(&config), block_error(&block, is_global)] {
            assert_eq!(error.is_some(), !texts.is_empty(), "{error:?}\n{config}");
            for text in texts {
                let error = error.as_deref().unwrap_or_default();
                assert!(error.contains(text), "{text}: {error}\n{config}");
            }
            errors.extend(error);
        }
    }
    errors
}

// Requirement: `tls` applies to a whole host, so it is refused in a block that
// depends on the request, at any depth and with any settings.
#[test]
fn tls_in_a_nested_block_is_refused() {
    let mtls = tls(REQUIRED);
    for settings in [
        mtls.as_str(),
        &tls(""),
        "tls false",
        // Without a provider, which is not the problem here.
        "tls {\n client_auth\n}",
    ] {
        for nested in [
            "location /admin",
            "if any",
            "if_not any",
            "handle_error 404",
        ] {
            let name = format!("`{}` (", nested.split(' ').next().unwrap());
            let texts = [&*name, "has no effect", "a host block of its own"];
            let block = format!("{nested} {{\n {settings}\n}}");
            check_directives(&block, &texts);
            check_directives(&format!("{mtls}\n {block}"), &texts);
            for outer in ["location /x", "if any", "if_not any", "handle_error"] {
                check_directives(&format!("{outer} {{\n if any {{\n {block}\n}}\n}}"), &texts);
            }
        }
    }
    check_directives(
        &format!("location /a {{\n {mtls}\n}}\n if any {{\n {mtls}\n}}"),
        &["`location` (", "`if` ("],
    );
    check_directives(&format!("{mtls}\n location /a {{\n root x\n}}"), &[]);
}

// Requirement: settings for client certificates that ask for none are refused,
// unless `client_auth false` says so.
#[test]
fn client_auth_that_is_not_turned_on_is_refused() {
    let ca = "client_auth_ca \"/ca.pem\"";
    for (directives, texts) in [
        (
            tls(ca),
            ["`client_auth_ca`", "without `client_auth`"].as_slice(),
        ),
        (
            tls("client_auth_required true"),
            &["`client_auth_required`", "without `client_auth`"],
        ),
        (tls("client_auth_required"), &["without `client_auth`"]),
        (
            tls("client_auth_crl \"/crl.pem\""),
            &["`client_auth_crl`", "without `client_auth`"],
        ),
        (
            tls(&format!(
                "{OPTIONAL}\n client_auth_crl \"/a.pem\"\n client_auth_crl \"/b.pem\""
            )),
            &["`client_auth_crl`", "only one of them counts"],
        ),
        (
            tls(&format!("{OPTIONAL}\n client_auth_crl")),
            &["`client_auth_crl` takes the path"],
        ),
        (
            format!("tls false {{\n client_auth\n {ca}\n}}"),
            &["`client_auth`", "`tls false`"],
        ),
        (
            tls("client_auth false\n client_auth"),
            &["`client_auth`", "only one of them counts"],
        ),
        (
            tls("client_auth\n client_auth_required false\n client_auth_required true"),
            &["`client_auth_required`", "only one of them counts"],
        ),
        (
            tls(&format!("client_auth false\n client_auth_required\n {ca}")),
            &[],
        ),
        (tls("client_auth_required false"), &[]),
        (tls(&format!("client_auth true\n {ca}")), &[]),
        (tls(OPTIONAL), &[]),
        (format!("tls false {{\n client_auth false\n {ca}\n}}"), &[]),
        ("tls false".to_owned(), &[]),
    ] {
        check_directives(&directives, texts);
    }
}

// Requirement: a setting for client certificates that cannot be read is refused,
// and never replaced by a default. The one of `client_auth_ca` trusts every
// public CA.
#[test]
fn unusable_client_auth_values_are_refused() {
    for (value, text) in [
        ("", "has no value"),
        ("\"\"", "is empty"),
        ("true", "takes a file path"),
        ("5", "takes a file path"),
        ("1.5", "takes a file path"),
        (
            "\"{{env.FERRIC_TEST_UNSET_CA}}\"",
            "env.FERRIC_TEST_UNSET_CA",
        ),
        ("\"/etc/{{no.such.variable}}.pem\"", "no.such.variable"),
    ] {
        check_directives(
            &tls(&format!("client_auth\n client_auth_ca {value}")),
            &["`client_auth_ca", text],
        );
    }
    for name in ["client_auth", "client_auth_required"] {
        for value in ["\"false\"", "0"] {
            check_directives(
                &tls(&format!(
                    "{name} {value}\n {}",
                    if name == "client_auth" {
                        ""
                    } else {
                        "client_auth"
                    }
                )),
                &[&*format!("`{name}`"), "`true` or `false`"],
            );
        }
    }
    for source in ["system", "webpki", "\"system\"", "\"/ca.pem\""] {
        check_directives(&tls(&format!("client_auth\n client_auth_ca {source}")), &[]);
    }
    // Leftover settings of what is turned off.
    check_directives(&tls("client_auth false\n client_auth_ca"), &[]);
}

// Requirement: `client_auth` needs a CA that the operator chose. The settings
// of the block that supplies the TLS of a host count, so a host without a `tls`
// directive uses the CA of that block, and one with its own needs its own.
#[test]
fn client_auth_without_a_ca_is_refused() {
    for settings in [
        "client_auth",
        "client_auth true",
        "client_auth\n client_auth_required",
        "client_auth\n client_auth_required false",
    ] {
        check_directives(&tls(settings), &["`client_auth`", "needs `client_auth_ca`"]);
    }
    check_directives(&tls("client_auth false"), &[]);

    let with_ca = tls(REQUIRED);
    let without_ca = tls("client_auth");
    for shared in ["", "*", "*:443"] {
        let own = "own.test {\n root /own\n";
        for (config, refused) in [
            (format!("{shared} {{\n {with_ca}\n}}\n{own}}}\n"), false),
            (
                format!("{shared} {{\n {with_ca}\n}}\n{own} {with_ca}\n}}\n"),
                false,
            ),
            (
                format!("{shared} {{\n {with_ca}\n}}\n{own} {without_ca}\n}}\n"),
                true,
            ),
            (format!("{shared} {{\n {without_ca}\n}}\n{own}}}\n"), true),
        ] {
            let error = validation_error(&config);
            assert_eq!(error.is_some(), refused, "{error:?}\n{config}");
            if let Some(error) = error {
                assert!(error.contains("needs `client_auth_ca`"), "{error}");
            }
        }
    }
}

// Requirement: of a directive that takes one value, a second one that differs is
// refused, because the protection that it states would be ignored.
#[test]
fn a_second_value_that_would_be_ignored_is_refused() {
    let ca = |values: &str| tls(&format!("client_auth\n {values}"));
    for values in [
        "client_auth_ca webpki\n client_auth_ca \"/ca.pem\"",
        "client_auth_ca \"/ca.pem\"\n client_auth_ca system",
        "client_auth_ca webpki \"/ca.pem\"",
        "client_auth_ca webpki webpki \"/ca.pem\"",
        "client_auth_ca \"/ca.pem\"\n client_auth_ca \"/ca.pem\" \"/b.pem\"",
    ] {
        check_directives(
            &ca(values),
            &["`client_auth_ca`", "only one of them counts", "one file"],
        );
    }
    for values in [
        "client_auth_ca \"/ca.pem\"\n client_auth_ca \"/ca.pem\"",
        "client_auth_ca \"/ca.pem\" \"/ca.pem\"",
        "client_auth true\n client_auth_ca \"/ca.pem\"",
    ] {
        check_directives(&ca(values), &[]);
    }
    // Leftover settings of what is turned off.
    let two = "client_auth_ca webpki\n client_auth_ca \"/ca.pem\"";
    check_directives(&tls(&format!("client_auth false\n {two}")), &[]);

    for (name, first, second) in [
        ("provider", "provider test", "provider manual"),
        ("cert", "cert \"/a.pem\"", "cert \"/b.pem\""),
        ("key", "key \"/a.pem\"", "key \"/b.pem\""),
        ("client_auth", "client_auth", "client_auth false"),
        ("ocsp", "ocsp false", "ocsp"),
        (
            "no_verification",
            "no_verification",
            "no_verification false",
        ),
        ("on_demand", "on_demand", "on_demand false"),
        (
            "on_demand_ask",
            "on_demand_ask \"http://a\"",
            "on_demand_ask \"http://b\"",
        ),
        (
            "on_demand_ask_auth",
            "on_demand_ask_auth \"s3cret\"",
            "on_demand_ask_auth \"b\"",
        ),
        (
            "on_demand_ask_no_verification",
            "on_demand_ask_no_verification",
            "on_demand_ask_no_verification false",
        ),
        (
            "ticket_keys",
            "ticket_keys {\n file \"/a\"\n}",
            "ticket_keys false",
        ),
        (
            "ticket_keys",
            "ticket_keys {\n file \"/a\"\n}",
            "ticket_keys {\n file \"/a\"\n auto_rotate\n}",
        ),
    ] {
        let ca = if name == "client_auth" {
            "client_auth_ca \"/ca.pem\""
        } else {
            ""
        };
        let both = |second: &str| format!("tls {{\n {first}\n {second}\n {ca}\n provider test\n}}");
        let texts = [&*format!("`{name}`"), "only one of them counts"];
        for error in check_directives(&both(second), &texts) {
            assert!(!error.contains("s3cret"), "{error}");
        }
        check_directives(&both(first), &[]);
    }
    let keys = |settings: &str| tls(&format!("ticket_keys {{\n file \"/a\"\n {settings}\n}}"));
    check_directives(
        &keys("auto_rotate false\n auto_rotate"),
        &["`auto_rotate`", "only one of them counts"],
    );
    check_directives(&keys("auto_rotate\n auto_rotate true"), &[]);

    // The block form of `ocsp` turns stapling on, too.
    check_directives(&tls("ocsp\n ocsp {\n enabled\n}"), &[]);
    check_directives(&tls("ocsp {\n enabled true\n}\n ocsp true"), &[]);
    for different in [
        "ocsp\n ocsp {\n enabled false\n}",
        "ocsp false\n ocsp {\n enabled\n}",
    ] {
        check_directives(&tls(different), &["`ocsp`", "only one of them counts"]);
    }
}

// Requirement: only a `tls` directive of a block itself is one for its host. A
// directive of the same name in another block does not turn off automatic TLS.
#[test]
fn nested_directives_do_not_supply_tls() {
    for config in [
        "a.test {\n other {\n tls\n}\n}",
        "{\n other {\n tls\n}\n}\n a.test {\n}",
    ] {
        let listeners = listeners(&registry(true), config);
        let (_, https) = listeners
            .iter()
            .find(|(port, _)| *port == Some(443))
            .unwrap();
        assert!(https.tls_resolver.is_some(), "{config}");
    }
}

/// Turns the blocks for `placeholder` into ones for `name` on `BOUND_IP`, which
/// only JSON configurations can have.
fn put_on_address(config: &mut ServerConfiguration, placeholder: &str, name: &str) {
    let ports = config.ports.get_mut("http").unwrap();
    for (filters, _) in ports.iter_mut().flat_map(|port| &mut port.hosts) {
        if filters.host.as_deref() == Some(placeholder) {
            filters.host = Some(name.to_owned());
            filters.ip = Some(BOUND_IP.parse().unwrap());
        }
    }
}

// Requirement: a block for a hostname on one address, which JSON configurations
// can have, keeps the `client_auth` of the block for the hostname, or is refused.
#[test]
fn a_host_on_one_address_does_not_lose_its_client_auth() {
    for name in ["*.example.test", "a.example.test"] {
        for global in ["", &*tls(""), &*tls(REQUIRED)] {
            // The global directive only comes before that of a wildcard name.
            let refused = global == tls("") && name.starts_with('*');
            let mut config = crate::config::testing::parse(&format!(
                "{{\n {global}\n}}\n {name} {{\n {}\n}}\n on-address.test {{\n root x\n}}",
                tls(REQUIRED)
            ));
            put_on_address(&mut config, "on-address.test", name);
            let error = parsed_validation_error(&config);
            assert_eq!(error.is_some(), refused, "{name} {global}: {error:?}");
            if let Some(error) = error {
                assert!(
                    error.contains(&format!("`{name} on {BOUND_IP}` (")),
                    "{error}"
                );
                assert!(error.contains(&format!("`{name}` (")), "{error}");
                continue;
            }
            for automatic in [false, true] {
                let listeners = load_parsed(&registry(automatic), &config).unwrap();
                let host = "a.example.test";
                let answers = served(&listeners, host, &[host], &[false, true]);
                assert!(!automatic || answers.iter().any(|answer| answer.content == "x"));
                for answer in answers {
                    assert!(
                        answer.asked.contains("/ca.pem"),
                        "{name} {global}: {answer:?}"
                    );
                }
            }
        }
    }
}

// Requirement: public TLS of a wildcard name on an address does not open the
// content of a hostname that has `client_auth`.
#[test]
fn a_wildcard_name_on_one_address_does_not_open_a_hostname() {
    let mut config = crate::config::testing::parse(&format!(
        "a.example.test {{\n {}\n}}\n on-address.test {{\n root x\n}}
         wildcard-on-address.test:443 {{\n {}\n}}",
        tls(REQUIRED),
        tls("")
    ));
    put_on_address(&mut config, "on-address.test", "a.example.test");
    put_on_address(&mut config, "wildcard-on-address.test", "*.example.test");
    let error = parsed_validation_error(&config).unwrap();
    for block in ["a.example.test on 192.0.2.1", "a.example.test"] {
        assert!(error.contains(&format!("`{block}` (")), "{error}");
    }
}

// Requirement: a host on one address that states public TLS for the HTTPS port
// has stated it for its content, so the `client_auth` of the hostname on other
// addresses does not matter.
#[test]
fn a_host_on_one_address_can_state_that_it_is_public() {
    let mtls = tls(REQUIRED);
    let open = tls("");
    for name in ["*.example.test", "a.example.test"] {
        for name_port in ["", ":80"] {
            let parse = |address_blocks: &str| {
                let mut config = crate::config::testing::parse(&format!(
                    "{name}{name_port} {{\n {mtls}\n root name\n}}\n {address_blocks}"
                ));
                put_on_address(&mut config, "on-address.test", name);
                config
            };
            let content = "on-address.test {\n https_redirect false\n root x\n}";
            let config = parse(&format!("{content}\n on-address.test:443 {{\n {open}\n}}"));
            assert_eq!(parsed_validation_error(&config), None, "{name}{name_port}");
            let listeners = load_parsed(&registry(true), &config).unwrap();
            let host = "a.example.test";
            let answers = served(&listeners, host, &[host], &[true]);
            assert!(answers.iter().any(|answer| answer.content == "x"));
            for answer in answers.iter().filter(|answer| answer.content == "name") {
                assert!(answer.asked.contains("/ca.pem"), "{answer:?}");
            }

            // The address needs a certificate on one of the default ports.
            let config = parse(&format!(
                "{content}\n on-address.test:443 {{\n {open}\n}}\n on-address.test:80 {{\n {mtls}\n}}"
            ));
            let error = parsed_validation_error(&config).unwrap();
            for port in [80, 443] {
                let block = format!("`{name}:{port} on {BOUND_IP}` (");
                assert!(error.contains(&block), "{name}{name_port}: {error}");
            }
        }
    }
}

// Requirement: one error names every host that has to change, with the blocks
// that concern it.
#[test]
fn all_affected_hosts_are_in_one_error() {
    let mtls = tls(REQUIRED);
    let open = tls("");
    let error = validation_error(&format!(
        "*:443 {{\n {mtls}\n}}\n 192.0.2.2:443 {{\n {open}\n}}\n app.test {{\n}}\n api.test:443 {{\n}}
         own.test {{\n {open}\n}}\n * {{\n root x\n}}
         127.0.0.1:8443 {{\n {mtls}\n}}\n [::1]:8443 {{\n}}"
    ))
    .unwrap();
    for host in ["app.test", "api.test:443", "*"] {
        let count = error.matches(&format!("For `{host}` (")).count();
        assert_eq!(count, 1, "{host}: {error}");
    }
    assert!(error.contains("`[::1]:8443` ("), "{error}");
    assert!(!error.contains("own.test"), "{error}");
}

// Requirement: `client_auth` of an IP address does not make a public host next
// to it an error, but a warning says that it does not apply to the host.
#[test]
fn hosts_that_an_address_does_not_protect_are_named() {
    let mtls = tls(REQUIRED);
    let open = tls("");
    let other_ca = tls("client_auth\n client_auth_ca \"/other-ca.pem\"");
    for (config, address, hosts) in [
        (
            format!("192.0.2.2 {{\n {mtls}\n}}\n app.test {{\n}}\n api.test {{\n}}"),
            "192.0.2.2",
            vec!["app.test", "api.test"],
        ),
        (
            format!("192.0.2.2:443 {{\n {mtls}\n}}\n app.test {{\n}}"),
            "192.0.2.2:443",
            vec!["app.test"],
        ),
        (
            format!("127.0.0.1 {{\n {mtls}\n}}\n localhost {{\n}}"),
            "127.0.0.1",
            vec!["localhost"],
        ),
        (
            format!("192.0.2.2 {{\n {mtls}\n}}\n public.test:80 {{\n}}"),
            "192.0.2.2",
            vec!["public.test:80"],
        ),
        // The wildcard name decides on every address.
        (
            format!("192.0.2.2 {{\n {mtls}\n}}\n *.test {{\n {other_ca}\n}}\n app.test {{\n}}"),
            "192.0.2.2",
            vec!["app.test"],
        ),
    ] {
        let warnings = validation_warnings(&config);
        assert_eq!(warnings.len(), 1, "{warnings:?}\n{config}");
        let warning = &warnings[0];
        assert!(warning.starts_with(&format!("`{address}` (")), "{warning}");
        for host in &hosts {
            assert_eq!(
                warning.matches(&format!("`{host}` (")).count(),
                1,
                "{warning}"
            );
        }

        // The host says what it needs.
        let mut stated = config;
        for host in hosts {
            let settings = if host.ends_with(":80") {
                "tls false"
            } else {
                &open
            };
            stated = stated.replace(
                &format!("{host} {{\n"),
                &format!("{host} {{\n {settings}\n"),
            );
        }
        assert_eq!(validation_warnings(&stated), [""; 0], "{stated}");
    }
    // With other blocks of the host, plain HTTP can be a mistake.
    let config = format!("192.0.2.2 {{\n {mtls}\n}}\n app.test:80 {{\n}}\n app.test:443 {{\n}}");
    let error = validation_error(&config).unwrap();
    for block in ["For `app.test:80` (", "`192.0.2.2` ("] {
        assert!(error.contains(block), "{error}");
    }
    // An automatic certificate that the build cannot provide protects nothing.
    let config = format!("192.0.2.2 {{\n {mtls}\n}}\n app.test {{\n}}");
    assert!(load(&registry(true), &config).is_ok());
    let error = load(&registry(false), &config).err().unwrap();
    assert!(error.contains("`app.test` ("), "{error}");
}

// Requirement: a block for an IP address that lets clients in that `*` refuses
// is reported with both blocks and an alternative, if it can inherit from `*`.
#[test]
fn an_address_that_admits_more_than_the_default_host_is_reported() {
    let mtls = tls(REQUIRED);
    let optional = tls(OPTIONAL);
    let open = tls("");
    let other_ca = tls("client_auth\n client_auth_ca \"/other-ca.pem\"");
    let content = "root x";
    for (default, address, blocks) in [
        (
            format!("*:443 {{\n {mtls}\n {content}\n}}"),
            format!("192.0.2.2:443 {{\n {open}\n location /healthz {{\n status 200\n }}\n}}"),
            Some(["*:443", "192.0.2.2:443"]),
        ),
        (
            format!("* {{\n {mtls}\n {content}\n}}"),
            format!("192.0.2.2 {{\n {optional}\n}}"),
            Some(["*", "192.0.2.2"]),
        ),
        (
            format!("* {{\n {mtls}\n {content}\n}}"),
            format!("127.0.0.1:443 {{\n {other_ca}\n}}"),
            Some(["*", "127.0.0.1:443"]),
        ),
        (
            format!("* {{\n {mtls}\n {content}\n}}"),
            "192.0.2.2:80 {\n tls false\n}".to_owned(),
            Some(["*", "192.0.2.2:80"]),
        ),
        // Nothing to inherit, or for no more clients.
        (
            format!("*:443 {{\n {mtls}\n}}"),
            format!("192.0.2.2:443 {{\n {open}\n {content}\n}}"),
            None,
        ),
        (
            format!("* {{\n {optional}\n {content}\n}}"),
            format!("192.0.2.2 {{\n {mtls}\n}}"),
            None,
        ),
        (
            format!("* {{\n {content}\n}}"),
            format!("192.0.2.2:443 {{\n {mtls}\n}}"),
            None,
        ),
        (
            format!("*:443 {{\n {mtls}\n {content}\n}}"),
            format!("192.0.2.2:8443 {{\n {open}\n}}"),
            None,
        ),
    ] {
        let config = format!("{default}\n{address}");
        let warnings = validation_warnings(&config);
        let Some(blocks) = blocks else {
            assert_eq!(warnings, [""; 0], "{config}");
            continue;
        };
        assert_eq!(warnings.len(), 1, "{warnings:?}\n{config}");
        for text in blocks.map(|block| format!("`{block}` (")) {
            assert!(warnings[0].contains(&text), "{warnings:?}\n{config}");
        }
        assert!(warnings[0].contains("own hostname"), "{warnings:?}");
    }
}

// Requirement: a configuration in which no host loses its `client_auth` is
// accepted.
#[test]
fn suppliers_that_protect_every_host_are_accepted() {
    let mtls = tls(REQUIRED);
    let open = tls("");
    let health = "location /healthz {\n status 200\n }";
    for config in [
        // No named host is served on the address.
        format!("*:443 {{\n {mtls}\n}}\n 192.0.2.2:443 {{\n {open}\n {health}\n}}"),
        // All named hosts say what they need.
        format!(
            "*:443 {{\n {mtls}\n}}\n 192.0.2.2:443 {{\n {open}\n {health}\n}}
             app.test {{\n {mtls}\n}}\n public.test {{\n {open}\n}}"
        ),
        format!("192.0.2.2 {{\n {mtls}\n}}\n public.test {{\n {open}\n}}"),
        // The address has the same settings, or none of its own.
        format!("* {{\n {mtls}\n}}\n 192.0.2.2 {{\n {mtls}\n}}\n app.test {{\n}}"),
        format!("* {{\n {mtls}\n}}\n 192.0.2.2 {{\n {health}\n}}\n app.test {{\n}}"),
        // The address is for another port.
        format!("*:443 {{\n {mtls}\n}}\n 192.0.2.2:8443 {{\n {open}\n}}\n app.test {{\n}}"),
        format!("192.0.2.2:443 {{\n {mtls}\n}}\n app.test:80 {{\n}}"),
        // Clients can connect to no other address.
        format!("192.0.2.2:8443 {{\n {mtls}\n}}\n app.test:8443 {{\n}}"),
        // The global certificate provider, with one policy for all hosts.
        format!("{{\n {open}\n}}\n *:443 {{\n {mtls}\n}}\n app.test {{\n}}"),
        // HTTPS and plain HTTP are separate.
        format!("*:443 {{\n {mtls}\n}}\n app.test {{\n}}\n *:80 {{\n tls false\n}}"),
        format!("127.0.0.1:8443 {{\n {mtls}\n}}\n [::1]:8443 {{\n {mtls}\n}}"),
        format!("* {{\n {mtls}\n}}\n 127.0.0.1 {{\n {health}\n}}\n [::1] {{\n {health}\n}}"),
        format!("192.0.2.2 {{\n {open}\n}}\n [::1] {{\n {open}\n}}\n app.test {{\n}}"),
        format!("{{\n {mtls}\n}}\n * {{\n root x\n}}"),
        // The content of `*` is public, and only the address asks.
        format!("* {{\n root x\n}}\n 192.0.2.2:443 {{\n {mtls}\n}}"),
        format!("* {{\n root x\n}}\n 192.0.2.2 {{\n {mtls}\n}}\n [::1] {{\n {mtls}\n}}"),
    ] {
        assert_eq!(validation_error(&config), None, "{config}");
    }
    for SeparateTls { config, .. } in blocks_with_separate_tls() {
        assert_eq!(validation_error(&config), None, "{config}");
    }
}

// Requirement: a host advertises HTTP/3 only if it has it, whatever the other
// hosts of the port and the first host of the connection have.
#[test]
fn only_hosts_with_http3_advertise_it() {
    let config = format!(
        "with.test {{\n {0}\n root a\n}}
         without.test {{\n {0}\n http {{\n protocols h1 h2\n }}\n root b\n}}",
        tls("")
    );
    let listeners = listeners(&registry(false), &config);
    let (_, config) = listeners
        .iter()
        .find(|(port, _)| *port == Some(443))
        .unwrap();
    for server_name in ["with.test", "without.test"] {
        let address = ConnectionAddr::Tcp {
            remote_address: SocketAddr::from(([198, 51, 100, 7], 5)),
            local_address: SocketAddr::from(([203, 0, 113, 1], 443)),
        };
        let security = ConnectionSecurity::Tls {
            server_name: Some(server_name.to_owned()),
            client_auth: Arc::default(),
            peer_identity: None,
            params: None,
        };
        let client = Client {
            certificate: false,
            forwarded_https: false,
        };
        let hosts = ["with.test", "without.test"];
        let advertised: Vec<_> = answers(config, address, security, client, &hosts)
            .into_iter()
            .map(|answer| (answer.status, answer.alt_svc.is_some()))
            .collect();
        assert_eq!(advertised, [(200, true), (200, false)], "{server_name}");
    }
}

// Requirement: the ports in a PROXY header are those of the load balancer. They
// do not decide where Ferric redirects to, and which port it advertises.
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
