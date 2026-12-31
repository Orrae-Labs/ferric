//! Requests through the whole stage to backends on this machine.

use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use ferric_core::config::{
    ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationValue,
};
use ferric_core::pipeline::Stage as _;
use ferric_http::{HttpContext, HttpResponse};
use http::Request;
use http_body_util::BodyExt as _;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use zincio_http::HttpProtocol as _;

use crate::ProxyState;
use crate::stage::ReverseProxyStage;

fn block(
    directives: impl IntoIterator<Item = (&'static str, ServerConfigurationDirectiveEntry)>,
) -> ServerConfigurationBlock {
    let mut entries = rustc_hash::FxHashMap::<_, Vec<_>>::default();
    for (name, entry) in directives {
        entries.entry(name.to_owned()).or_default().push(entry);
    }
    ServerConfigurationBlock {
        directives: Arc::new(entries),
        ..ServerConfigurationBlock::default()
    }
}

/// A `proxy` block with one upstream.
struct Proxy {
    stage: ReverseProxyStage,
    configuration: Arc<ServerConfigurationBlock>,
}

impl Proxy {
    /// Each directive has its arguments after its name.
    fn new(upstream: &str, directives: &[&[&'static str]]) -> Self {
        let entry = |arguments: &[&str]| ServerConfigurationDirectiveEntry {
            args: arguments
                .iter()
                .map(|&argument| ServerConfigurationValue::String(argument.to_owned(), None))
                .collect(),
            ..ServerConfigurationDirectiveEntry::default()
        };
        let children = directives
            .iter()
            .map(|line| (line[0], entry(&line[1..])))
            .collect::<Vec<_>>();
        let mut proxy = entry(&[upstream]);
        proxy.children = Some(block(children));
        Self {
            stage: ReverseProxyStage {
                state: Arc::new(ProxyState::new(Arc::default())),
                configuration: Arc::default(),
            },
            configuration: Arc::new(block([("proxy", proxy)])),
        }
    }

    fn context(&self, request: Request<&'static str>) -> HttpContext {
        let mut ctx = HttpContext::default();
        ctx.req = Some(request.map(|body| {
            http_body_util::Full::new(Bytes::from_static(body.as_bytes()))
                .map_err(|never| match never {})
                .boxed_unsync()
        }));
        ctx.configuration.add_layer(Arc::clone(&self.configuration));
        ctx
    }

    /// Returns the status, the header fields and the body of the response.
    #[expect(
        clippy::future_not_send,
        reason = "the pool belongs to one thread, and `block_on` stays on it"
    )]
    async fn send(&self, mut ctx: HttpContext) -> (u16, http::HeaderMap, String) {
        self.stage.run(&mut ctx).await.unwrap();
        match ctx.res.unwrap() {
            HttpResponse::Custom(response) => {
                let (parts, body) = response.into_parts();
                let body = body.collect().await.unwrap().to_bytes();
                let body = String::from_utf8(body.into()).unwrap();
                (parts.status.as_u16(), parts.headers, body)
            }
            HttpResponse::BuiltinError(status, headers) => {
                (status, headers.unwrap_or_default(), String::new())
            }
            HttpResponse::Abort => panic!("the stage aborted the connection"),
        }
    }
}

fn run<F>(future: F) -> F::Output
where
    F: Future<Output: 'static> + 'static,
{
    zincio::RuntimeBuilder::new()
        .enable_timer(true)
        .build()
        .unwrap()
        .block_on(future)
}

/// Starts a backend that gives each connection to `serve` in a thread of its own.
fn backend(serve: impl Fn(TcpStream) + Send + Sync + 'static) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let serve = Arc::new(serve);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let serve = Arc::clone(&serve);
            std::thread::spawn(move || serve(stream.unwrap()));
        }
    });
    address
}

/// Reads up to and with `end`. Returns `None` if the connection ends before.
fn read_until(stream: &mut TcpStream, end: &str) -> Option<String> {
    let mut text = Vec::new();
    let mut byte = [0];
    while !text.ends_with(end.as_bytes()) {
        stream.read_exact(&mut byte).ok()?;
        text.push(byte[0]);
    }
    Some(String::from_utf8(text).unwrap())
}

/// Serves HTTP/2 on `stream`, and answers each request with what `answer` returns.
fn serve_http2(stream: TcpStream, answer: impl Fn(Request<()>) -> String) {
    serve_http2_over(stream, async |stream| stream, answer);
}

/// Like [`serve_http2`], on what `accept` makes of `stream`.
fn serve_http2_over<S>(
    stream: TcpStream,
    accept: impl AsyncFnOnce(tokio::net::TcpStream) -> S,
    answer: impl Fn(Request<()>) -> String,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    stream.set_nonblocking(true).unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async move {
        let stream = accept(tokio::net::TcpStream::from_std(stream).unwrap()).await;
        let mut connection = h2::server::handshake(stream).await.unwrap();
        while let Some(Ok((request, mut respond))) = connection.accept().await {
            let body = answer(request.map(drop));
            let mut stream = respond
                .send_response(http::Response::new(()), false)
                .unwrap();
            stream.send_data(body.into(), true).unwrap();
        }
    });
}

// Requirement: a backend takes the addresses in the PROXY header for those of every request on the
// connection (PROXY protocol, section 3), so a connection only carries requests with these
// addresses.
#[test]
fn a_connection_only_carries_requests_of_the_client_in_its_proxy_header() {
    let http1 = backend(|mut stream| {
        let header = read_until(&mut stream, "\r\n").unwrap();
        while read_until(&mut stream, "\r\n\r\n").is_some() {
            let length = header.len();
            let response = format!("HTTP/1.1 200 OK\r\ncontent-length: {length}\r\n\r\n{header}");
            stream.write_all(response.as_bytes()).unwrap();
        }
    });
    let http2 = backend(|mut stream| {
        let header = read_until(&mut stream, "\r\n").unwrap();
        serve_http2(stream, |_| header.clone());
    });
    for (address, protocol) in [(http1, "keepalive"), (http2, "http2_only")] {
        let proxy = Proxy::new(
            &format!("http://{address}"),
            &[&["proxy_header", "v1"], &[protocol]],
        );
        run(async move {
            for (client, local) in [
                ("192.0.2.1:1000", "192.0.2.9:80"),
                ("192.0.2.1:1000", "192.0.2.9:80"),
                ("192.0.2.1:1001", "192.0.2.9:80"),
                ("192.0.2.1:1000", "192.0.2.9:443"),
                ("192.0.2.1:1000", "192.0.2.8:80"),
                ("192.0.2.2:1000", "192.0.2.9:80"),
                ("192.0.2.1:1000", "192.0.2.9:80"),
            ] {
                let mut ctx = proxy.context(Request::new(""));
                let (client, local): (SocketAddr, SocketAddr) =
                    (client.parse().unwrap(), local.parse().unwrap());
                ctx.remote_address = Some(client);
                ctx.local_address = Some(local);
                let (status, _, header) = proxy.send(ctx).await;
                assert_eq!(status, 200, "{protocol} {client} {local}");
                assert_eq!(
                    header,
                    format!(
                        "PROXY TCP4 {} {} {} {}\r\n",
                        client.ip(),
                        local.ip(),
                        client.port(),
                        local.port()
                    ),
                    "{protocol}"
                );
            }
        });
    }
}

/// The TLS of a backend that only speaks HTTP/2.
fn tls_acceptor() -> tokio_rustls::TlsAcceptor {
    let certified = rcgen::generate_simple_self_signed(["localhost".to_owned()]).unwrap();
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![certified.cert.der().clone()],
        rustls::pki_types::PrivateKeyDer::try_from(certified.signing_key.serialize_der()).unwrap(),
    )
    .unwrap();
    tls.alpn_protocols = vec![b"h2".to_vec()];
    tokio_rustls::TlsAcceptor::from(Arc::new(tls))
}

// Requirement: a backend over HTTP/2 gets `:authority` and `:scheme` (RFC 9113 section 8.3.1), and
// no `Host` beside it, which nginx before 1.28 refuses.
#[test]
fn an_http2_backend_gets_the_authority_and_the_scheme_of_its_connection() {
    let answer = |request: Request<()>| {
        let uri = request.uri();
        format!(
            "{} {} {} {}",
            uri.scheme_str().unwrap_or("-"),
            uri.authority().map_or("-", |authority| authority.as_str()),
            uri.path(),
            request
                .headers()
                .get("host")
                .map_or("-", |host| host.to_str().unwrap())
        )
    };
    let acceptor = tls_acceptor();
    let plain = backend(move |stream| serve_http2(stream, answer));
    let secured = backend(move |stream| {
        let acceptor = acceptor.clone();
        serve_http2_over(
            stream,
            async move |stream| acceptor.accept(stream).await.unwrap(),
            answer,
        );
    });
    for (scheme, address) in [("http", plain), ("https", secured)] {
        let proxy = Proxy::new(
            &format!("{scheme}://localhost:{}", address.port()),
            &[&["http2_only"], &["no_verification"]],
        );
        run(async move {
            let request = Request::get("/a").header("host", "[2001:db8::1]:8443");
            let ctx = proxy.context(request.body("").unwrap());
            assert_eq!(
                proxy.send(ctx).await.2,
                format!("{scheme} [2001:db8::1]:8443 /a -")
            );
        });
    }
}

/// Reads the first request on an HTTP/2 connection as it was sent.
async fn first_http2_request<S>(mut stream: S) -> Vec<(String, String)>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    const HEADERS: u8 = 1;
    const EMPTY_SETTINGS: [u8; 9] = [0, 0, 0, 4, 0, 0, 0, 0, 0];

    stream.write_all(&EMPTY_SETTINGS).await.unwrap();
    let mut preface = [0; 24];
    stream.read_exact(&mut preface).await.unwrap();
    loop {
        let mut head = [0; 9];
        stream.read_exact(&mut head).await.unwrap();
        let length = u32::from_be_bytes([0, head[0], head[1], head[2]]);
        let mut payload = vec![0; usize::try_from(length).unwrap()];
        stream.read_exact(&mut payload).await.unwrap();
        if head[3] == HEADERS {
            let mut decoder = zincio_http::hpack::Decoder::new(4096);
            let text = |octets: &[u8]| String::from_utf8(octets.to_vec()).unwrap();
            let fields = decoder.decode(&payload, &mut 0).unwrap();
            return fields
                .iter()
                .map(|field| (text(field.name()), text(field.value())))
                .collect();
        }
    }
}

// Requirement: `OPTIONS *` has no authority to convey (RFC 9113 section 8.3.1), and a name that is no
// valid authority for the `http` crate goes on as `Host`. `h2` then sends the scheme `http` over any
// connection.
#[test]
fn an_http2_request_without_an_authority_has_the_scheme_http() {
    let (seen, requests) = std::sync::mpsc::channel();
    let serve = move |stream: TcpStream, acceptor: Option<tokio_rustls::TlsAcceptor>| {
        stream.set_nonblocking(true).unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let request = runtime.block_on(async move {
            let stream = tokio::net::TcpStream::from_std(stream).unwrap();
            match acceptor {
                Some(acceptor) => first_http2_request(acceptor.accept(stream).await.unwrap()).await,
                None => first_http2_request(stream).await,
            }
        });
        seen.send(request).unwrap();
    };
    let serve_secured = serve.clone();
    let acceptor = tls_acceptor();
    let plain = backend(move |stream| serve(stream, None));
    let secured = backend(move |stream| serve_secured(stream, Some(acceptor.clone())));

    for (scheme, address) in [("http", plain), ("https", secured)] {
        for (method, target, host) in [("OPTIONS", "*", "app.example"), ("GET", "/a", "a%20b")] {
            let proxy = Proxy::new(
                &format!("{scheme}://localhost:{}", address.port()),
                &[&["http2_only"], &["no_verification"]],
            );
            run(async move {
                let request = Request::builder().method(method).uri(target);
                let ctx = proxy.context(request.header("host", host).body("").unwrap());
                assert_eq!(proxy.send(ctx).await.0, 502);
            });
            // Ferric can have tried the request before this one again.
            let request =
                std::iter::from_fn(|| requests.recv_timeout(Duration::from_secs(10)).ok())
                    .find(|fields| fields.contains(&(":path".to_owned(), target.to_owned())))
                    .unwrap();
            let sent = |name: &str| {
                let mut fields = request.iter().filter(|(field, _)| field == name);
                fields.next().map(|(_, value)| value.as_str())
            };
            assert_eq!(sent(":scheme"), Some("http"), "{scheme}");
            assert_eq!(sent(":authority"), None);
            assert_eq!(sent("host"), Some(host));
        }
    }
}

// Requirement: an upgrade that a backend offers for its own connection does not reach the client
// (RFC 9110 section 7.6.1). A 426 is about the request, and keeps it (section 15.5.22).
#[test]
fn only_a_426_keeps_the_upgrade_of_a_backend() {
    for (status, forwarded) in [(200, None), (404, None), (426, Some("websocket"))] {
        let address = backend(move |mut stream| {
            while read_until(&mut stream, "\r\n\r\n").is_some() {
                let response = format!(
                    "HTTP/1.1 {status} Status\r\nupgrade: websocket\r\ncontent-length: 0\r\n\r\n"
                );
                stream.write_all(response.as_bytes()).unwrap();
            }
        });
        let proxy = Proxy::new(&format!("http://{address}"), &[]);
        run(async move {
            let ctx = proxy.context(Request::new(""));
            let (received, headers, _) = proxy.send(ctx).await;
            assert_eq!(received, status);
            let upgrade = headers.get("upgrade").map(|value| value.to_str().unwrap());
            assert_eq!(upgrade, forwarded, "{status}");
        });
    }
}

// Requirement: the backend gets no `TRACE` or `OPTIONS` request with `Max-Forwards: 0`, and one
// less of any other number (RFC 9110 section 7.6.2).
#[test]
fn max_forwards_limits_how_far_a_request_goes() {
    let address = backend(|mut stream| {
        while let Some(head) = read_until(&mut stream, "\r\n\r\n") {
            let field = head.lines().find(|line| line.starts_with("max-forwards"));
            let field = field.unwrap_or("none");
            let length = field.len();
            let response = format!("HTTP/1.1 200 OK\r\ncontent-length: {length}\r\n\r\n{field}");
            stream.write_all(response.as_bytes()).unwrap();
        }
    });
    let proxy = Proxy::new(&format!("http://{address}"), &[]);
    run(async move {
        for (method, value, status, body) in [
            ("OPTIONS", "0", 200, ""),
            ("TRACE", "0", 501, ""),
            ("OPTIONS", "3", 200, "max-forwards: 2"),
            ("TRACE", "1", 200, "max-forwards: 0"),
            ("GET", "0", 200, "max-forwards: 0"),
        ] {
            let request = Request::builder().method(method).header("host", "a");
            let request = request.header("max-forwards", value).body("").unwrap();
            let (received, _, content) = proxy.send(proxy.context(request)).await;
            assert_eq!(
                (received, content.as_str()),
                (status, body),
                "{method} {value}"
            );
        }
    });
}

// Requirement: a request that is given up says whether it waited for a backend, which the status
// depends on (RFC 9110 section 15.6.5).
#[test]
fn a_request_that_is_given_up_waited_for_a_backend() {
    let silent = backend(|mut stream| {
        // The next request, which never comes.
        while read_until(&mut stream, "\r\n\r\n").is_some() {}
    });
    let answering = backend(|mut stream| {
        read_until(&mut stream, "\r\n\r\n");
        stream
            .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
            .unwrap();
    });
    run(async move {
        for (address, waited) in [(silent, true), (answering, false)] {
            let proxy = Proxy::new(&format!("http://{address}"), &[]);
            let mut ctx = proxy.context(Request::get("/").header("host", "a").body("").unwrap());
            let time = Duration::from_millis(if waited { 50 } else { 5000 });
            let result = zincio::time::timeout(time, proxy.stage.run(&mut ctx)).await;
            assert_eq!(result.is_err(), waited);
            assert_eq!(ctx.waits_for_backend, waited);
        }
    });
}

/// Sends a request over a connection to Ferric with a `Proxy` for `upstream`,
/// and returns all that the client gets.
#[expect(
    clippy::future_not_send,
    reason = "the pool belongs to one thread, and `block_on` stays on it"
)]
async fn through_a_server(upstream: String, options: &[&[&'static str]], version: &str) -> String {
    let proxy = std::rc::Rc::new(Proxy::new(&upstream, options));
    let (mut client, server) = tokio::io::duplex(1 << 16);
    let options = zincio_http::Http1Options::new().send_date_header(false);
    let connection = zincio_http::Http1::new(server, options).handle(
        move |request: Request<zincio_http::Incoming>| {
            let proxy = std::rc::Rc::clone(&proxy);
            async move {
                let mut ctx = proxy.context(Request::new(""));
                ctx.req = Some(request.map(http_body_util::BodyExt::boxed_unsync));
                proxy.stage.run(&mut ctx).await.unwrap();
                let Some(HttpResponse::Custom(response)) = ctx.res else {
                    return Err(std::io::Error::other("no response"));
                };
                Ok(response)
            }
        },
    );
    let client = async {
        let head = format!("GET / HTTP/{version}\r\nhost: a\r\nconnection: close\r\n\r\n");
        client.write_all(head.as_bytes()).await.unwrap();
        let mut received = String::new();
        client.read_to_string(&mut received).await.unwrap();
        received
    };
    let (received, ended) = tokio::join!(client, connection);
    ended.unwrap();
    received
}

// Requirement: a proxy passes the interim responses of a backend on, but not the 100 that it did not
// ask for on behalf of the client, and none to HTTP/1.0 (RFC 9110 section 15.2). Fields for the
// connection to the backend stay there (section 7.6.1).
#[test]
fn interim_responses_of_a_backend_reach_the_client() {
    let address = backend(|mut stream| {
        read_until(&mut stream, "\r\n\r\n");
        let interim = "HTTP/1.1 100 Continue\r\n\r\n\
             HTTP/1.1 102 Processing\r\n\r\n\
             HTTP/1.1 103 Early Hints\r\nlink: </a.css>\r\nkeep-alive: timeout=5\r\n\
             connection: x-hop\r\nx-hop: 1\r\n\r\n";
        stream.write_all(interim.as_bytes()).unwrap();
        std::thread::sleep(Duration::from_millis(50));
        let rest = "HTTP/1.1 104 \r\nx: y\r\n\r\nHTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\ndone";
        stream.write_all(rest.as_bytes()).unwrap();
    });
    run(async move {
        let last = "200 OK\r\ncontent-length: 4\r\nconnection: close\r\n\r\ndone";
        assert_eq!(
            through_a_server(format!("http://{address}"), &[], "1.1").await,
            format!(
                "HTTP/1.1 102 Processing\r\n\r\nHTTP/1.1 103 Early Hints\r\nlink: </a.css>\r\n\r\n\
                 HTTP/1.1 104 \r\nx: y\r\n\r\nHTTP/1.1 {last}"
            )
        );
        assert_eq!(
            through_a_server(format!("http://{address}"), &[], "1.0").await,
            format!("HTTP/1.0 {last}")
        );
    });
}

// Requirement: the interim responses of an HTTP/2 backend reach the client too (RFC 9110 section
// 15.2), without the 100 that the client did not ask for.
#[test]
fn interim_responses_of_an_http2_backend_reach_the_client() {
    let address = backend(|stream| {
        stream.set_nonblocking(true).unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async move {
            let stream = tokio::net::TcpStream::from_std(stream).unwrap();
            let mut connection = h2::server::handshake(stream).await.unwrap();
            while let Some(Ok((_request, mut respond))) = connection.accept().await {
                tokio::spawn(async move {
                    for status in [100, 102, 103] {
                        let mut interim = http::Response::builder().status(status);
                        if status == 103 {
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            interim = interim.header("link", "</a.css>");
                        }
                        let interim = interim.body(()).unwrap();
                        respond.send_informational(interim).unwrap();
                    }
                    let response = http::Response::builder().header("content-length", "4");
                    let response = response.body(()).unwrap();
                    let mut stream = respond.send_response(response, false).unwrap();
                    stream.send_data("done".into(), true).unwrap();
                });
            }
        });
    });
    run(async move {
        assert_eq!(
            through_a_server(format!("http://{address}"), &[&["http2_only"]], "1.1").await,
            "HTTP/1.1 102 Processing\r\n\r\nHTTP/1.1 103 Early Hints\r\nlink: </a.css>\r\n\r\n\
             HTTP/1.1 200 OK\r\ncontent-length: 4\r\nconnection: close\r\n\r\ndone"
        );
    });
}

/// Opens a tunnel over HTTP/2 through Ferric to a backend that takes any upgrade to `test`. The
/// tunnel sends "part" and then the reason of a reset, or `None` for a regular end.
#[expect(
    clippy::future_not_send,
    reason = "the pool belongs to one thread, and `block_on` stays on it"
)]
async fn end_of_an_http2_tunnel(address: SocketAddr) -> Option<h2::Reason> {
    let proxy = std::rc::Rc::new(Proxy::new(
        &format!("http://{address}"),
        &[&["tunnel_timeout", "1s"]],
    ));
    let (client, server) = tokio::io::duplex(1 << 16);
    zincio::spawn_detached(async move {
        let options = zincio_http::Http2Options::default().enable_connect_protocol(true);
        let _ended = zincio_http::Http2::new(server, options)
            .handle(move |mut request: Request<zincio_http::Incoming>| {
                // The HTTP server gives an extended CONNECT to the stages in this form.
                *request.method_mut() = http::Method::GET;
                let fields = [("connection", "upgrade"), ("upgrade", "test")];
                for (name, value) in fields {
                    let value = http::HeaderValue::from_static(value);
                    request.headers_mut().insert(name, value);
                }
                let proxy = std::rc::Rc::clone(&proxy);
                async move {
                    let mut ctx = proxy.context(Request::new(""));
                    ctx.req = Some(request.map(http_body_util::BodyExt::boxed_unsync));
                    proxy.stage.run(&mut ctx).await.unwrap();
                    match ctx.res {
                        Some(HttpResponse::Custom(response)) => Ok(response),
                        _ => Err(std::io::Error::other("no response")),
                    }
                }
            })
            .await;
    });
    let (client, connection) = h2::client::handshake(client).await.unwrap();
    zincio::spawn_detached(async move {
        let _ended = connection.await;
    });
    let mut client = client.ready().await.unwrap();
    while !client.is_extended_connect_protocol_enabled() {
        zincio::time::sleep(Duration::from_millis(10)).await;
    }
    let mut request = Request::connect("http://a.test/").body(()).unwrap();
    let protocol = h2::ext::Protocol::from_static("test");
    request.extensions_mut().insert(protocol);
    let (response, mut up) = client.send_request(request, false).unwrap();
    let mut down = response.await.unwrap().into_body();
    assert_eq!(down.data().await.unwrap().unwrap(), "part");
    up.send_data("x".into(), true).unwrap();
    let end = async {
        // The regular end can come with an empty piece of data.
        while let Some(data) = down.data().await {
            match data {
                Ok(data) => assert_eq!(data, ""),
                Err(error) => return error.reason(),
            }
        }
        None
    };
    let end = zincio::time::timeout(Duration::from_secs(10), end).await;
    end.unwrap()
}

// Requirement: a tunnel that breaks off or is given up ends with a reset of type CANCEL for a client
// over HTTP/2, and one that the backend ends with END_STREAM (RFC 8441 section 5).
#[test]
fn only_a_tunnel_that_the_backend_ends_looks_complete() {
    #[derive(Clone, Copy, Debug)]
    enum Backend {
        Ends,
        BreaksOff,
        IsSilent,
    }
    for (behaviour, reason) in [
        (Backend::Ends, None),
        (Backend::BreaksOff, Some(h2::Reason::CANCEL)),
        (Backend::IsSilent, Some(h2::Reason::CANCEL)),
    ] {
        let (arrived, arrivals) = std::sync::mpsc::channel();
        let address = backend(move |mut stream| {
            read_until(&mut stream, "\r\n\r\n").unwrap();
            let switch = "HTTP/1.1 101 Switching Protocols\r\nconnection: upgrade\r\n\
                 upgrade: test\r\n\r\npart";
            stream.write_all(switch.as_bytes()).unwrap();
            match behaviour {
                Backend::Ends => arrived.send(stream.read(&mut [0; 2]).unwrap()).unwrap(),
                // A byte that is never read makes the close a reset.
                Backend::BreaksOff => arrived.send(stream.peek(&mut [0]).unwrap()).unwrap(),
                Backend::IsSilent => std::thread::sleep(Duration::from_secs(20)),
            }
        });
        let end = run(end_of_an_http2_tunnel(address));
        assert_eq!(end, reason, "{behaviour:?}");
        match behaviour {
            // The byte of the client has reached the backend.
            Backend::Ends | Backend::BreaksOff => {
                let arrived = arrivals.recv_timeout(Duration::from_secs(10));
                assert_eq!(arrived, Ok(1), "{behaviour:?}");
            }
            Backend::IsSilent => {}
        }
    }
}
