//! Requests of clients through the stage to targets on this machine.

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
use ferric_observability::{
    CompositeEventSink, Event, EventSink, LogAttributeValue, MetricAttributeValue,
};
use http::{Request, Response};
use http_body_util::BodyExt as _;
use http_body_util::combinators::UnsyncBoxBody;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream};
use zincio_http::HttpProtocol as _;

use crate::ForwardProxyStage;

fn block<'a>(
    directives: impl IntoIterator<Item = (&'a str, ServerConfigurationDirectiveEntry)>,
) -> ServerConfigurationBlock {
    ServerConfigurationBlock {
        directives: Arc::new(
            directives
                .into_iter()
                .map(|(name, entry)| (name.to_owned(), vec![entry]))
                .collect(),
        ),
        ..ServerConfigurationBlock::default()
    }
}

/// A `forward_proxy` that allows targets on this machine with one of `ports`.
fn configuration(ports: &[u16]) -> Arc<ServerConfigurationBlock> {
    configuration_with(ports, "tunnel_timeout", "1h")
}

fn configuration_with_tunnel_timeout(
    ports: &[u16],
    tunnel_timeout: &str,
) -> Arc<ServerConfigurationBlock> {
    configuration_with(ports, "tunnel_timeout", tunnel_timeout)
}

fn configuration_with(
    ports: &[u16],
    directive: &str,
    value: &str,
) -> Arc<ServerConfigurationBlock> {
    let entry = |args| ServerConfigurationDirectiveEntry {
        args,
        ..ServerConfigurationDirectiveEntry::default()
    };
    let text = |text: &str| vec![ServerConfigurationValue::String(text.to_owned(), None)];
    let ports = ports
        .iter()
        .map(|&port| ServerConfigurationValue::Number(i64::from(port), None))
        .collect();
    let forward_proxy = ServerConfigurationDirectiveEntry {
        children: Some(block([
            ("allow_domains", entry(text("*"))),
            ("allow_ports", entry(ports)),
            ("deny_ips", entry(text("192.0.2.1"))),
            (directive, entry(text(value))),
        ])),
        ..ServerConfigurationDirectiveEntry::default()
    };
    Arc::new(block([("forward_proxy", forward_proxy)]))
}

fn context<B>(configuration: &Arc<ServerConfigurationBlock>, request: Request<B>) -> HttpContext
where
    B: hyper::body::Body<Data = Bytes, Error = std::io::Error> + Send + 'static,
{
    let mut ctx = HttpContext::default();
    ctx.req = Some(request.map(http_body_util::BodyExt::boxed_unsync));
    ctx.configuration.add_layer(Arc::clone(configuration));
    ctx
}

/// Runs the stage as the HTTP server does.
#[expect(
    clippy::future_not_send,
    reason = "the stage belongs to one thread, and `block_on` stays on it"
)]
async fn respond(
    configuration: Arc<ServerConfigurationBlock>,
    request: Request<zincio_http::Incoming>,
) -> std::io::Result<Response<UnsyncBoxBody<Bytes, std::io::Error>>> {
    let mut ctx = context(&configuration, request);
    ForwardProxyStage.run(&mut ctx).await.unwrap();
    match ctx.res.unwrap() {
        HttpResponse::Custom(response) => Ok(response),
        HttpResponse::BuiltinError(status, headers) => {
            let empty = http_body_util::Empty::new().map_err(|never| match never {});
            let mut response = Response::new(empty.boxed_unsync());
            *response.status_mut() = http::StatusCode::from_u16(status).unwrap();
            *response.headers_mut() = headers.unwrap_or_default();
            Ok(response)
        }
        HttpResponse::Abort => Err(std::io::Error::other("aborted")),
    }
}

/// Opens a tunnel to `address` on an HTTP/2 connection to a proxy.
#[expect(
    clippy::future_not_send,
    reason = "zincio timers belong to one thread, and `block_on` stays on it"
)]
async fn open_h2_tunnel(
    configuration: Arc<ServerConfigurationBlock>,
    address: SocketAddr,
) -> (h2::SendStream<Bytes>, h2::RecvStream) {
    let (client, server) = tokio::io::duplex(1 << 16);
    zincio::spawn_detached(async move {
        let _ended = zincio_http::Http2::new(server, zincio_http::Http2Options::default())
            .handle(move |request| respond(Arc::clone(&configuration), request))
            .await;
    });
    let (client, connection) = h2::client::handshake(client).await.unwrap();
    zincio::spawn_detached(async move {
        let _ended = connection.await;
    });
    let request = Request::connect(address.to_string()).body(()).unwrap();
    let mut client = client.ready().await.unwrap();
    let (response, up) = client.send_request(request, false).unwrap();
    let response = within("a response", response).await.unwrap();
    assert_eq!(response.status(), http::StatusCode::OK);
    (up, response.into_body())
}

/// Opens an HTTP/1 connection to a proxy, and returns the side of the client.
fn connection(configuration: Arc<ServerConfigurationBlock>) -> DuplexStream {
    let (client, server) = tokio::io::duplex(1 << 16);
    zincio::spawn_detached(async move {
        let options = zincio_http::Http1Options::new().send_date_header(false);
        let _ended = zincio_http::Http1::new(server, options)
            .handle(move |request| respond(Arc::clone(&configuration), request))
            .await;
    });
    client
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

#[expect(
    clippy::future_not_send,
    reason = "zincio timers belong to one thread, and `block_on` stays on it"
)]
async fn within<T>(what: &str, future: impl Future<Output = T>) -> T {
    zincio::time::timeout(Duration::from_secs(10), future)
        .await
        .unwrap_or_else(|_| panic!("{what} takes too long"))
}

/// Starts a target that gives its connections to `serve`, one after the other.
fn target(serve: impl Fn(TcpStream) + Send + 'static) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            serve(stream.unwrap());
        }
    });
    address
}

/// Reads a message up to the end of its header section.
#[expect(
    clippy::future_not_send,
    reason = "zincio timers belong to one thread, and `block_on` stays on it"
)]
async fn read_head(client: &mut DuplexStream) -> String {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(within("a response", client.read_u8()).await.unwrap());
    }
    String::from_utf8(head).unwrap()
}

// Requirement: a CONNECT only succeeds once the target is connected (RFC 9110 section 9.3.6). A
// target that refuses gives 502, and a denied one 403.
#[test]
fn a_connect_succeeds_only_with_a_connection() {
    let open = target(|mut stream| {
        let mut word = [0; 4];
        stream.read_exact(&mut word).unwrap();
        stream.write_all(&word).unwrap();
    });
    let closed = {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap()
    };
    run(async move {
        let configuration = configuration(&[open.port(), closed.port()]);
        for (address, status) in [
            (open.to_string(), "200 OK"),
            (closed.to_string(), "502 Bad Gateway"),
            (format!("192.0.2.1:{}", open.port()), "403 Forbidden"),
            ("127.0.0.1:1".to_owned(), "403 Forbidden"),
        ] {
            let mut client = connection(Arc::clone(&configuration));
            let request = format!("CONNECT {address} HTTP/1.1\r\nhost: {address}\r\n\r\nping");
            client.write_all(request.as_bytes()).await.unwrap();
            let head = read_head(&mut client).await;
            assert!(
                head.starts_with(&format!("HTTP/1.1 {status}\r\n")),
                "{address}: {head}"
            );
            let mut rest = Vec::new();
            within("the end", client.read_to_end(&mut rest))
                .await
                .unwrap();
            let expected = if status == "200 OK" { "ping" } else { "" };
            assert_eq!(rest, expected.as_bytes(), "{address}");
        }
    });
}

// Requirement: a request that the pipeline timeout drops while it waits for the target gets 504 (RFC
// 9110 section 15.6.5), and a later timeout has nothing to do with the target.
#[test]
fn a_request_that_is_given_up_waited_for_the_target() {
    let silent = target(|mut stream| {
        let _until_it_ends = stream.read_to_end(&mut Vec::new());
    });
    let prompt = target(|mut stream| {
        assert!(stream.read(&mut [0; 1024]).unwrap() > 0);
        let response = b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n";
        stream.write_all(response).unwrap();
    });
    run(async move {
        let configuration = configuration(&[silent.port(), prompt.port()]);
        for (address, waited) in [(silent, true), (prompt, false)] {
            let body = http_body_util::Empty::new().map_err(|never| match never {});
            let request = Request::get(format!("http://{address}/"));
            let mut ctx = context(&configuration, request.body(body).unwrap());
            let limit = Duration::from_millis(if waited { 200 } else { 10_000 });
            let ended = zincio::time::timeout(limit, ForwardProxyStage.run(&mut ctx)).await;
            assert_eq!(ended.is_err(), waited);
            assert_eq!(ctx.waits_for_backend, waited);
        }
    });
}

// Requirement: a CONNECT with an empty or invalid port is rejected, and there is no default port (RFC
// 9110 section 9.3.6).
#[test]
fn a_connect_needs_a_valid_port() {
    run(async {
        for (target, status) in [
            ("127.0.0.1", "400"),
            ("127.0.0.1:", "400"),
            ("127.0.0.1:0", "400"),
            ("127.0.0.1:65536", "400"),
            ("[::1]", "400"),
            ("192.0.2.1:443", "403"),
            ("[::ffff:192.0.2.1]:443", "403"),
        ] {
            let mut client = connection(configuration(&[0, 443]));
            let request = format!("CONNECT {target} HTTP/1.1\r\nhost: {target}\r\n\r\n");
            client.write_all(request.as_bytes()).await.unwrap();
            let head = read_head(&mut client).await;
            assert_eq!(head.split(' ').nth(1), Some(status), "{target}");
        }
    });
}

/// Opens a tunnel to `address`.
#[expect(
    clippy::future_not_send,
    reason = "zincio timers belong to one thread, and `block_on` stays on it"
)]
async fn open_tunnel(
    configuration: Arc<ServerConfigurationBlock>,
    address: SocketAddr,
) -> DuplexStream {
    let mut client = connection(configuration);
    let request = format!("CONNECT {address} HTTP/1.1\r\nhost: {address}\r\n\r\n");
    client.write_all(request.as_bytes()).await.unwrap();
    let head = read_head(&mut client).await;
    assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
    client
}

// Requirement: the end of one side reaches the other, which can still send, and a tunnel ends when
// nothing comes for too long (RFC 9110 section 9.3.6).
#[test]
fn a_tunnel_ends_with_its_sides_or_when_it_is_silent() {
    let (seen, ends) = std::sync::mpsc::channel();
    let address = target(move |mut stream| {
        let mut received = Vec::new();
        // A reset ends the silent tunnel whose client has not ended its side.
        let _end = stream.read_to_end(&mut received);
        // This side stays open, unless there is something to say.
        if received == b"question" {
            stream.write_all(b"answer").unwrap();
        } else {
            seen.send(stream).unwrap();
        }
    });
    run(async move {
        let mut client = open_tunnel(configuration(&[address.port()]), address).await;
        client.write_all(b"question").await.unwrap();
        client.shutdown().await.unwrap();
        let mut answer = Vec::new();
        within("the answer", client.read_to_end(&mut answer))
            .await
            .unwrap();
        assert_eq!(answer, b"answer");

        for is_ended in [false, true] {
            let configuration = configuration_with_tunnel_timeout(&[address.port()], "1s");
            let mut client = open_tunnel(configuration, address).await;
            if is_ended {
                client.shutdown().await.unwrap();
            }
            let mut rest = Vec::new();
            within("the end of a silent tunnel", client.read_to_end(&mut rest))
                .await
                .unwrap();
            assert_eq!(rest, b"");
            drop(ends.recv_timeout(Duration::from_secs(10)).unwrap());
        }
    });
}

// Requirement: a proxy treats a failed connection to the target as a stream error of type
// CONNECT_ERROR, while the end of the data of the target is END_STREAM (RFC 9113 section 8.5).
#[test]
fn an_http2_client_learns_that_the_target_broke_off() {
    let address = target(|mut stream| {
        let mut word = [0; 5];
        stream.read_exact(&mut word).unwrap();
        stream.write_all(b"part").unwrap();
        if &word == b"reset" {
            // A byte that is never read makes the close a reset.
            assert_eq!(stream.peek(&mut [0]).unwrap(), 1);
        }
    });
    run(async move {
        for (word, reason) in [("close", None), ("reset!", Some(h2::Reason::CONNECT_ERROR))] {
            let configuration = configuration(&[address.port()]);
            let (mut up, mut down) = open_h2_tunnel(configuration, address).await;
            up.send_data(word.into(), false).unwrap();
            // The end can be an empty DATA frame of its own (RFC 9113 section 6.1).
            let mut received = Vec::new();
            let end = async {
                loop {
                    match down.data().await {
                        Some(Ok(data)) => received.extend_from_slice(&data),
                        Some(Err(error)) => return error.reason(),
                        None => return None,
                    }
                }
            };
            assert_eq!(within("the end", end).await, reason, "{word}");
            // The reset can overtake the data.
            assert!(received == b"part" || reason.is_some() && received.is_empty());
        }
    });
}

// Requirement: a proxy that finds the connection of the client broken sends the target a TCP segment
// with the RST bit set (RFC 9113 section 8.5), unless the client had ended its data.
#[cfg(target_os = "linux")]
#[test]
fn the_target_learns_that_the_client_broke_off() {
    let (seen, mut resets) = tokio::sync::mpsc::unbounded_channel();
    let address = target(move |mut stream| {
        stream.read_exact(&mut [0; 4]).unwrap();
        stream.write_all(b"more?").unwrap();
        let error = stream.read_to_end(&mut Vec::new()).unwrap_err();
        seen.send(error.kind()).unwrap();
    });
    run(async move {
        let (mut up, mut down) = open_h2_tunnel(configuration(&[address.port()]), address).await;
        up.send_data("part".into(), false).unwrap();
        let answer = within("an answer", down.data()).await;
        assert_eq!(answer.unwrap().unwrap(), "more?");
        up.send_reset(h2::Reason::CANCEL);
        drop(down);
        assert_eq!(
            within("a reset", resets.recv()).await,
            Some(std::io::ErrorKind::ConnectionReset)
        );
    });
}

// Requirement: a proxy attempts to send what is outstanding from a side that has closed (RFC 9110
// section 9.3.6), also if that side does not take the answer.
#[test]
fn a_complete_upload_arrives_although_the_client_is_gone() {
    // The target cannot take all of it before it reads.
    const SIZE: usize = 1 << 20;
    let (gone, is_gone) = std::sync::mpsc::channel();
    let (seen, mut uploads) = tokio::sync::mpsc::unbounded_channel();
    let address = target(move |mut stream| {
        is_gone.recv().unwrap();
        stream.write_all(b"answer").unwrap();
        std::thread::sleep(Duration::from_millis(300));
        let mut upload = Vec::new();
        let result = stream
            .read_to_end(&mut upload)
            .map_err(|error| error.kind());
        seen.send(result).unwrap();
    });
    run(async move {
        let mut client = open_tunnel(configuration(&[address.port()]), address).await;
        within("the upload", client.write_all(&vec![0; SIZE]))
            .await
            .unwrap();
        drop(client);
        // The proxy passes the rest and the end on.
        zincio::time::sleep(Duration::from_millis(300)).await;
        gone.send(()).unwrap();
        assert_eq!(within("the upload", uploads.recv()).await, Some(Ok(SIZE)));
    });
}

// Requirement: a proxy that closes a tunnel although a side is still open does not let that look like
// the end of the data (RFC 9113 section 8.5). The target still gets a regular end of an upload that
// was complete.
#[test]
fn a_silent_tunnel_is_reset() {
    let (seen, mut ends) = tokio::sync::mpsc::unbounded_channel();
    let address = target(move |mut stream| {
        stream.write_all(b"part").unwrap();
        let mut upload = Vec::new();
        let end = stream
            .read_to_end(&mut upload)
            .map_err(|error| error.kind());
        // This side stays open.
        seen.send((end, upload, stream)).unwrap();
    });
    run(async move {
        for is_client_ended in [false, true] {
            let configuration = configuration_with_tunnel_timeout(&[address.port()], "1s");
            let (mut up, mut down) = open_h2_tunnel(configuration, address).await;
            up.send_data("upload".into(), is_client_ended).unwrap();
            let data = within("the data", down.data()).await;
            assert_eq!(data.unwrap().unwrap(), "part");
            let end = within("the end", down.data()).await;
            let reason = end.and_then(|end| end.unwrap_err().reason());
            assert_eq!(reason, Some(h2::Reason::CONNECT_ERROR), "{is_client_ended}");

            let (end, upload, _open) = within("the end", ends.recv()).await.unwrap();
            assert_eq!(upload, b"upload");
            let expected = if is_client_ended {
                Ok(upload.len())
            } else {
                Err(std::io::ErrorKind::ConnectionReset)
            };
            assert_eq!(end, expected);
        }
    });
}

/// Sends `request` through a proxy to a target that answers with `response`. `{target}` stands for
/// its address, and the request has to end the connection. Returns what the target got, if it did,
/// and what the client got.
#[expect(
    clippy::future_not_send,
    reason = "zincio timers belong to one thread, and `block_on` stays on it"
)]
async fn forward(request: &str, response: &'static str) -> (Option<String>, String) {
    let (seen, requests) = std::sync::mpsc::channel();
    let address = target(move |mut stream| {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            let mut octet = [0];
            stream.read_exact(&mut octet).unwrap();
            head.extend(octet);
        }
        seen.send(String::from_utf8(head).unwrap()).unwrap();
        stream.write_all(response.as_bytes()).unwrap();
    });
    let request = request.replace("{target}", &address.to_string());
    let mut client = connection(configuration(&[address.port()]));
    client.write_all(request.as_bytes()).await.unwrap();
    let mut received = String::new();
    within("the response", client.read_to_string(&mut received))
        .await
        .unwrap();
    (requests.try_recv().ok(), received)
}

// Requirement: a proxy does not pass on the fields that belong to the connection of the target (RFC
// 9110 section 7.6.1), and a 101 without an offer of the client is no answer (section 7.8).
#[test]
fn the_fields_of_the_connection_of_the_target_stay_there() {
    run(async {
        let request = "GET http://{target}/ HTTP/1.1\r\nhost: {target}\r\nconnection: close, \
                       upgrade\r\nupgrade: websocket\r\n\r\n";
        let (_, response) = forward(
            request,
            "HTTP/1.1 200 OK\r\nconnection: x-hop\r\nx-hop: 1\r\nkeep-alive: timeout=5\r\n\
             proxy-connection: keep-alive\r\nupgrade: h2c\r\nx-end: 1\r\n\
             transfer-encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\n",
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
        assert!(response.contains("\r\nx-end: 1\r\n"), "{response}");
        assert!(response.contains("hi"), "{response}");
        for name in ["x-hop", "keep-alive", "proxy-connection", "upgrade"] {
            assert!(!response.contains(name), "{name} in {response}");
        }
        assert_eq!(response.matches("transfer-encoding").count(), 1);

        for (response, status) in [
            (
                "HTTP/1.1 426 Upgrade Required\r\nconnection: upgrade\r\nupgrade: h2c\r\n\
                 content-length: 0\r\n\r\n",
                "426",
            ),
            (
                "HTTP/1.1 101 Switching Protocols\r\nconnection: upgrade\r\nupgrade: websocket\r\n\
                 \r\n",
                "502",
            ),
        ] {
            let (_, response) = forward(request, response).await;
            assert_eq!(response.split(' ').nth(1), Some(status), "{response}");
            let has_upgrade = response.contains("\r\nupgrade: h2c\r\n");
            assert_eq!(has_upgrade, status == "426", "{response}");
        }
    });
}

// Requirement: a proxy passes on the interim responses of the target, except those that it asked for
// itself (RFC 9110 section 15.2).
#[test]
fn interim_responses_of_the_target_reach_the_client() {
    run(async {
        let (_, response) = forward(
            "GET http://{target}/ HTTP/1.1\r\nhost: {target}\r\nconnection: close\r\n\r\n",
            "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nconnection: x-hop\r\n\
             x-hop: 1\r\nlink: </a.css>\r\n\r\nHTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n",
        )
        .await;
        let (interim, last) = response.split_once("\r\n\r\n").unwrap();
        assert!(interim.starts_with("HTTP/1.1 103 "), "{response}");
        assert!(interim.contains("\r\nlink: </a.css>"), "{response}");
        assert!(!interim.contains("x-hop"), "{response}");
        assert!(last.starts_with("HTTP/1.1 200 "), "{response}");
    });
}

// Requirement: a proxy adds itself to the `Via` of each message that it passes on, with the version
// that it received, after those before it (RFC 9110 section 7.6.3).
#[test]
fn every_message_names_the_proxy() {
    run(async {
        let (seen, response) = forward(
            "GET http://{target}/ HTTP/1.1\r\nhost: {target}\r\nvia: 1.0 first\r\n\
             connection: close\r\n\r\n",
            "HTTP/1.1 103 Early Hints\r\nlink: </a.css>\r\n\r\n\
             HTTP/1.0 200 OK\r\nvia: 1.1 last\r\ncontent-length: 0\r\n\r\n",
        )
        .await;
        let seen = seen.unwrap();
        assert!(
            seen.contains("\r\nvia: 1.0 first, 1.1 ferric\r\n"),
            "{seen}"
        );
        let (interim, last) = response.split_once("\r\n\r\n").unwrap();
        assert!(interim.contains("\r\nvia: 1.1 ferric"), "{response}");
        assert!(
            last.contains("\r\nvia: 1.1 last, 1.0 ferric\r\n"),
            "{response}"
        );
    });
}

// Requirement: a proxy counts `Max-Forwards` of an OPTIONS or TRACE request down, and answers itself
// at 0 (RFC 9110 section 7.6.2).
#[test]
fn a_request_goes_through_no_more_proxies_than_it_allows() {
    run(async {
        for (method, limit, status, forwarded) in [
            ("OPTIONS", 1, "204", Some("0")),
            ("TRACE", 5, "204", Some("4")),
            ("OPTIONS", 0, "200", None),
            ("TRACE", 0, "501", None),
            ("GET", 0, "204", Some("0")),
        ] {
            let request = format!(
                "{method} http://{{target}}/ HTTP/1.1\r\nhost: {{target}}\r\nconnection: close\r\n\
                 max-forwards: {limit}\r\n\r\n"
            );
            let (seen, response) = forward(&request, "HTTP/1.1 204 No Content\r\n\r\n").await;
            assert_eq!(response.split(' ').nth(1), Some(status), "{method} {limit}");
            let left = seen.as_deref().map(|seen| {
                let (_, field) = seen.split_once("\r\nmax-forwards: ").unwrap();
                field.lines().next().unwrap()
            });
            assert_eq!(left, forwarded, "{method} {limit}");
        }
    });
}

struct Recorder(std::sync::mpsc::Sender<Event>);

impl EventSink for Recorder {
    fn emit(&self, event: Event) {
        self.0.send(event).unwrap();
    }
}

// Requirement: `ferric.forward_proxy.requests` counts every request, also one that Ferric answers
// itself because of `Max-Forwards`.
#[test]
fn a_request_that_may_not_go_on_is_counted() {
    run(async {
        for (method, status) in [("OPTIONS", 200), ("TRACE", 501)] {
            let body = http_body_util::Empty::new().map_err(|never| match never {});
            let request = Request::builder()
                .method(method)
                .uri("http://127.0.0.1/")
                .header("max-forwards", "0");
            let mut ctx = context(&configuration(&[80]), request.body(body).unwrap());
            let (events, recorded) = std::sync::mpsc::channel();
            ctx.events = CompositeEventSink::new(vec![Arc::new(Recorder(events))]);
            ForwardProxyStage.run(&mut ctx).await.unwrap();
            let counted: Vec<_> = recorded
                .try_iter()
                .filter_map(|event| match event {
                    Event::Metric(metric) => Some((metric.name, metric.attributes)),
                    Event::Access(_) | Event::Log(_) | Event::Trace(_) => None,
                })
                .collect();
            let attributes = vec![
                (
                    "ferric.forward_proxy.mode",
                    MetricAttributeValue::StaticStr("request"),
                ),
                (
                    "ferric.forward_proxy.result",
                    MetricAttributeValue::StaticStr("max_forwards"),
                ),
                (
                    "http.response.status_code",
                    MetricAttributeValue::I64(status),
                ),
            ];
            assert_eq!(counted, [("ferric.forward_proxy.requests", attributes)]);
        }
    });
}

// Requirement: the content of a request reaches the target with its framing, whatever the method (RFC
// 9110 section 9.3.1, RFC 9112 section 6). HTTP/1.0 has no framing for content without a length, so
// that such a request gets 411 (RFC 9110 section 15.5.12).
#[test]
fn the_content_of_a_request_reaches_the_target() {
    const CHUNKED: &str = "transfer-encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\n";
    const NO_CONTENT: &str = "transfer-encoding: chunked\r\n\r\n0\r\n\r\n";
    let (seen, requests) = std::sync::mpsc::channel();
    let address = target(move |mut stream| {
        stream
            .set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        let mut request = Vec::new();
        // The proxy waits for the response.
        let error = stream.read_to_end(&mut request).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
        seen.send(String::from_utf8(request).unwrap()).unwrap();
        stream
            .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
            .unwrap();
    });
    run(async move {
        for (method, version, body, status, sent) in [
            ("GET", "1.1", CHUNKED, "204", Some(CHUNKED)),
            ("HEAD", "1.1", CHUNKED, "204", Some(CHUNKED)),
            ("POST", "1.1", CHUNKED, "204", Some(CHUNKED)),
            ("GET", "1.1", NO_CONTENT, "204", Some("\r\n\r\n")),
            ("GET", "1.1", "\r\n", "204", Some("\r\n\r\n")),
            (
                "GET",
                "1.1",
                "content-length: 2\r\n\r\nhi",
                "204",
                Some("content-length: 2\r\n\r\nhi"),
            ),
            (
                "GET",
                "1.0",
                "content-length: 2\r\n\r\nhi",
                "204",
                Some("content-length: 2\r\n\r\nhi"),
            ),
            ("GET", "1.0", NO_CONTENT, "204", Some("\r\n\r\n")),
            ("GET", "1.0", CHUNKED, "411", None),
            ("POST", "1.0", CHUNKED, "411", None),
        ] {
            let request = format!(
                "{method} http://{address}/ HTTP/1.1\r\nhost: {address}\r\nconnection: close\r\n\
                 {body}"
            );
            let configuration = configuration_with(&[address.port()], "http_version", version);
            let mut client = connection(configuration);
            client.write_all(request.as_bytes()).await.unwrap();
            let head = read_head(&mut client).await;
            assert_eq!(head.split(' ').nth(1), Some(status), "{request}");
            let received = requests.try_recv().ok();
            assert_eq!(received.is_some(), sent.is_some(), "{request}");
            if let (Some(received), Some(sent)) = (received, sent) {
                assert!(
                    received.starts_with(&format!("{method} / HTTP/{version}\r\n")),
                    "{received}"
                );
                let has_framing = received.contains("content-length: ")
                    || received.contains("transfer-encoding: ");
                assert_eq!(has_framing, sent.contains(':'), "{received}");
                let content = received.split_once("\r\n\r\n").unwrap().1;
                let sent_content = sent.split_once("\r\n\r\n").unwrap().1;
                assert_eq!(content, sent_content, "{request}");
            }
        }
    });
}

// Requirement: the forward proxy counts each request once, with the kind of the error as the result
// and as `error.type`, and logs each failure once, with what it is about.
#[test]
fn a_failure_is_counted_and_logged_once() {
    let closed = {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap()
    };
    let silent = target(drop);
    let switching = target(|mut stream| {
        assert!(stream.read(&mut [0; 1024]).unwrap() > 0);
        let response = b"HTTP/1.1 101 Switching Protocols\r\nconnection: upgrade\r\n\
                         upgrade: websocket\r\n\r\n";
        stream.write_all(response).unwrap();
    });
    let ports = [closed.port(), silent.port(), switching.port(), 80];
    let configuration = configuration(&ports);
    run(async move {
        for (target, status, error_type, attribute) in [
            (
                "http://127.0.0.1:1/".to_owned(),
                403,
                "acl_denied",
                Some(("network.destination.port", LogAttributeValue::I64(1))),
            ),
            (
                "http://192.0.2.1/".to_owned(),
                403,
                "dns_denied_ip",
                Some((
                    "dns.name",
                    LogAttributeValue::String("192.0.2.1".to_owned()),
                )),
            ),
            (
                format!("http://{closed}/"),
                503,
                "backend_connect_error",
                Some((
                    "upstream.address",
                    LogAttributeValue::String(closed.to_string()),
                )),
            ),
            (
                format!("http://{silent}/"),
                502,
                "send_request_failed",
                Some((
                    "upstream.address",
                    LogAttributeValue::String(silent.to_string()),
                )),
            ),
            (
                format!("http://{switching}/"),
                502,
                "send_request_failed",
                Some((
                    "upstream.address",
                    LogAttributeValue::String(switching.to_string()),
                )),
            ),
        ] {
            let body = http_body_util::Empty::new().map_err(|never| match never {});
            let request = Request::get(&target).body(body).unwrap();
            let mut ctx = context(&configuration, request);
            let (events, recorded) = std::sync::mpsc::channel();
            ctx.events = CompositeEventSink::new(vec![Arc::new(Recorder(events))]);
            ForwardProxyStage.run(&mut ctx).await.unwrap();
            assert!(
                matches!(ctx.res, Some(HttpResponse::BuiltinError(sent, _)) if i64::from(sent) == status),
                "{target}"
            );
            let (mut metrics, mut logs) = (Vec::new(), Vec::new());
            for event in recorded.try_iter() {
                match event {
                    Event::Metric(metric) => metrics.push(metric.attributes),
                    Event::Log(log) => logs.push(log.attributes),
                    Event::Access(_) | Event::Trace(_) => {}
                }
            }
            let expected = vec![
                (
                    "ferric.forward_proxy.mode",
                    MetricAttributeValue::StaticStr("request"),
                ),
                (
                    "ferric.forward_proxy.result",
                    MetricAttributeValue::StaticStr(error_type),
                ),
                (
                    "http.response.status_code",
                    MetricAttributeValue::I64(status),
                ),
                ("error.type", MetricAttributeValue::StaticStr(error_type)),
            ];
            assert_eq!(metrics, [expected], "{target}");
            assert_eq!(logs.len(), 1, "{target}");
            assert_eq!(logs[0].last().cloned(), attribute, "{target}");
        }
    });
}

// Requirement: `ferric.forward_proxy.requests` counts a CONNECT once, when it is answered.
#[test]
fn a_tunnel_is_counted_once() {
    let address = target(drop);
    run(async move {
        let (events, recorded) = std::sync::mpsc::channel();
        let sink = CompositeEventSink::new(vec![Arc::new(Recorder(events))]);
        let configuration = configuration(&[address.port()]);
        let (mut client, server) = tokio::io::duplex(1 << 16);
        let ended = zincio::spawn(async move {
            zincio_http::Http1::new(server, zincio_http::Http1Options::new())
                .handle(move |request| {
                    let mut ctx = context(&configuration, request);
                    ctx.events = sink.clone();
                    async move {
                        ForwardProxyStage.run(&mut ctx).await.unwrap();
                        match ctx.res.unwrap() {
                            HttpResponse::Custom(response) => Ok(response),
                            HttpResponse::BuiltinError(..) | HttpResponse::Abort => {
                                Err(std::io::Error::other("no tunnel"))
                            }
                        }
                    }
                })
                .await
        });
        let request = format!("CONNECT {address} HTTP/1.1\r\nhost: {address}\r\n\r\n");
        client.write_all(request.as_bytes()).await.unwrap();
        client.shutdown().await.unwrap();
        let mut received = String::new();
        within("the end", client.read_to_string(&mut received))
            .await
            .unwrap();
        assert!(received.starts_with("HTTP/1.1 200 "), "{received}");
        let _ended = within("the end of the server", ended).await;
        // The tunnel drops its event sink after its last event.
        let metrics = std::iter::from_fn(|| recorded.recv_timeout(Duration::from_millis(500)).ok())
            .filter(|event| matches!(event, Event::Metric(_)));
        assert_eq!(metrics.count(), 1);
    });
}

// Requirement: the last proxy sends `*` for an OPTIONS request whose target has neither a path nor a
// query (RFC 9112 section 3.2.4).
#[test]
fn options_for_a_whole_server_stay_that() {
    run(async {
        for (method, suffix, target) in [
            ("OPTIONS", "", "*"),
            ("OPTIONS", "/", "/"),
            ("OPTIONS", "?a", "/?a"),
            ("OPTIONS", "/?a", "/?a"),
            ("OPTIONS", "/a", "/a"),
            ("GET", "", "/"),
        ] {
            let request = format!(
                "{method} http://{{target}}{suffix} HTTP/1.1\r\nhost: {{target}}\r\n\
                 connection: close\r\n\r\n"
            );
            let (seen, _) = forward(&request, "HTTP/1.1 204 No Content\r\n\r\n").await;
            let seen = seen.unwrap();
            assert_eq!(seen.split(' ').nth(1), Some(target), "{method} {suffix}");
        }
    });
}
