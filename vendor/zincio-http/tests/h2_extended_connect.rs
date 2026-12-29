//! Extended CONNECT over HTTP/2 (RFC 8441), against the `h2` crate's client: the
//! request reaches the handler with its path and `:protocol`, and the stream carries
//! the tunnel both ways (the request body up, the response body down).

#![cfg(feature = "h2")]
#![expect(clippy::unwrap_used, reason = "a failed step must fail the test")]

use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use zincio_http::{Http2, Http2Options, HttpProtocol, Incoming, Protocol};

#[test]
fn websocket_over_h2_reaches_the_handler_and_tunnels_both_ways() {
    zincio::RuntimeBuilder::new()
        .enable_timer(true)
        .build()
        .unwrap()
        .block_on(async {
            let (client_io, server_io) = tokio::io::duplex(1 << 16);
            let server = zincio::spawn(async move {
                Http2::new(
                    server_io,
                    Http2Options::default().enable_connect_protocol(true),
                )
                .handle(|mut request: Request<Incoming>| async move {
                    let protocol = request.extensions().get::<Protocol>().cloned();
                    let target = (request.method().clone(), request.uri().clone());
                    let valid = protocol.as_ref().map(Protocol::as_str) == Some("websocket")
                        && target.0 == Method::CONNECT
                        && target.1.path() == "/chat"
                        && target.1.query() == Some("room=1")
                        && target.1.host() == Some("example.com");
                    // An echo: what the client sends comes back as it arrives.
                    if !valid {
                        return Ok::<_, std::io::Error>(
                            Response::builder()
                                .status(StatusCode::BAD_REQUEST)
                                .body(http_body_util::Empty::new())
                                .unwrap(),
                        );
                    }

                    let upgrade = zincio_http::prepare_upgrade(&mut request);
                    zincio::spawn(async move {
                        let upgraded = upgrade.unwrap().await.unwrap();
                        let (mut reader, mut writer) = tokio::io::split(upgraded);
                        let _copied = tokio::io::copy(&mut reader, &mut writer).await;
                    });

                    Ok::<_, std::io::Error>(
                        Response::builder()
                            .status(StatusCode::SWITCHING_PROTOCOLS)
                            .body(http_body_util::Empty::new())
                            .unwrap(),
                    )
                })
                .await
            });

            let (client, connection) = h2::client::handshake(client_io).await.unwrap();
            zincio::spawn(async move {
                let _ended = connection.await;
            });
            let mut client = client.ready().await.unwrap();
            // The server's SETTINGS (with ENABLE_CONNECT_PROTOCOL) arrive after the
            // handshake future resolves.
            for _ in 0..100 {
                if client.is_extended_connect_protocol_enabled() {
                    break;
                }
                zincio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(client.is_extended_connect_protocol_enabled());

            let mut request = Request::builder()
                .method(Method::CONNECT)
                .uri("https://example.com/chat?room=1")
                .body(())
                .unwrap();
            request
                .extensions_mut()
                .insert(h2::ext::Protocol::from_static("websocket"));
            let (response, mut up) = client.send_request(request, false).unwrap();
            let response = zincio::time::timeout(Duration::from_secs(5), response)
                .await
                .expect("the response head comes before any tunnel data")
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let mut down = response.into_body();

            // Interactive: each message comes back before the next is sent, with the
            // stream still open both ways.
            for message in [&b"ping"[..], b"pong", b"bye"] {
                up.send_data(Bytes::copy_from_slice(message), false)
                    .unwrap();
                let mut echoed = Vec::new();
                while echoed.len() < message.len() {
                    let chunk = zincio::time::timeout(Duration::from_secs(5), down.data())
                        .await
                        .expect("the echo arrives")
                        .expect("the stream is open")
                        .unwrap();
                    let _released = down.flow_control().release_capacity(chunk.len());
                    echoed.extend_from_slice(&chunk);
                }
                assert_eq!(echoed, message);
            }
            // The client ends its side: so does the echo.
            up.send_data(Bytes::new(), true).unwrap();
            // (The empty frame that carried the end may come back as one.)
            loop {
                match zincio::time::timeout(Duration::from_secs(5), down.data())
                    .await
                    .expect("the stream ends")
                {
                    None => break,
                    Some(chunk) => assert!(chunk.unwrap().is_empty(), "nothing after the end"),
                }
            }
            drop((client, server));
        });
}

/// What the client sends is more than the window of a stream and of the
/// connection, and its owner reads all of it, also what arrived with the end.
#[test]
fn a_tunnel_carries_more_than_the_windows() {
    zincio::RuntimeBuilder::new()
        .enable_timer(true)
        .build()
        .unwrap()
        .block_on(async {
            const TOTAL: usize = 3 << 20;
            let (client_io, server_io) = tokio::io::duplex(1 << 16);
            let options = Http2Options::default().enable_connect_protocol(true);
            let _server = zincio::spawn(Http2::new(server_io, options).handle(
                |mut request: Request<Incoming>| {
                    let upgrade = zincio_http::prepare_upgrade(&mut request);
                    zincio::spawn_detached(async move {
                        let mut upgraded = upgrade.unwrap().await.unwrap();
                        let mut received = Vec::new();
                        tokio::io::AsyncReadExt::read_to_end(&mut upgraded, &mut received)
                            .await
                            .unwrap();
                        let whole = received
                            .iter()
                            .enumerate()
                            .all(|(i, b)| usize::from(*b) == i % 251);
                        let answer = format!("{} {whole}", received.len());
                        tokio::io::AsyncWriteExt::write_all(&mut upgraded, answer.as_bytes())
                            .await
                            .unwrap();
                    });
                    std::future::ready(Ok::<_, std::io::Error>(Response::new(
                        http_body_util::Empty::new(),
                    )))
                },
            ));
            let (client, connection) = h2::client::handshake(client_io).await.unwrap();
            zincio::spawn_detached(async move {
                let _ended = connection.await;
            });
            let mut client = client.ready().await.unwrap();
            while !client.is_extended_connect_protocol_enabled() {
                zincio::time::sleep(Duration::from_millis(10)).await;
            }
            let mut request = Request::builder()
                .method(Method::CONNECT)
                .uri("https://example.com/")
                .body(())
                .unwrap();
            request
                .extensions_mut()
                .insert(h2::ext::Protocol::from_static("websocket"));
            let (response, mut up) = client.send_request(request, false).unwrap();
            let mut down = response.await.unwrap().into_body();

            let mut data: Bytes = (0..TOTAL)
                .map(|i| u8::try_from(i % 251).unwrap())
                .collect::<Vec<_>>()
                .into();
            let sent = zincio::time::timeout(Duration::from_secs(20), async {
                while !data.is_empty() {
                    up.reserve_capacity(data.len());
                    let capacity = std::future::poll_fn(|cx| up.poll_capacity(cx)).await;
                    let chunk = data.split_to(capacity.unwrap().unwrap().min(data.len()));
                    up.send_data(chunk, data.is_empty()).unwrap();
                }
            });
            sent.await.expect("the tunnel takes all of it");
            let mut answer = Vec::new();
            while let Some(chunk) = zincio::time::timeout(Duration::from_secs(20), down.data())
                .await
                .expect("the answer arrives")
            {
                answer.extend_from_slice(&chunk.unwrap());
            }
            assert_eq!(answer, format!("{TOTAL} true").into_bytes());
        });
}

/// Opens a tunnel, and returns the client's side and the server's.
#[expect(
    clippy::future_not_send,
    reason = "no test sends these futures to another thread"
)]
async fn open_tunnel(
    client_io: tokio::io::DuplexStream,
    server_io: tokio::io::DuplexStream,
) -> (h2::SendStream<Bytes>, h2::RecvStream, zincio_http::Upgraded) {
    let (upgraded_tx, upgraded_rx) = oneshot::async_channel();
    let upgraded_tx = std::cell::Cell::new(Some(upgraded_tx));
    let options = Http2Options::default().enable_connect_protocol(true);
    zincio::spawn_detached(async move {
        let _ended = Http2::new(server_io, options)
            .handle(move |mut request: Request<Incoming>| {
                let upgrade = zincio_http::prepare_upgrade(&mut request).unwrap();
                let upgraded_tx = upgraded_tx.take().unwrap();
                zincio::spawn_detached(async move {
                    assert!(upgraded_tx.send(upgrade.await.unwrap()).is_ok());
                });
                std::future::ready(Ok::<_, std::io::Error>(Response::new(
                    http_body_util::Empty::new(),
                )))
            })
            .await;
    });
    let (client, connection) = h2::client::handshake(client_io).await.unwrap();
    zincio::spawn_detached(async move {
        let _ended = connection.await;
    });
    let mut client = client.ready().await.unwrap();
    while !client.is_extended_connect_protocol_enabled() {
        zincio::time::sleep(Duration::from_millis(10)).await;
    }
    let mut request = Request::builder()
        .method(Method::CONNECT)
        .uri("https://example.com/")
        .body(())
        .unwrap();
    request
        .extensions_mut()
        .insert(h2::ext::Protocol::from_static("websocket"));
    let (response, up) = client.send_request(request, false).unwrap();
    let down = response.await.unwrap().into_body();
    (up, down, upgraded_rx.await.unwrap())
}

/// How a client can end its side of a tunnel.
#[derive(Clone, Copy, Debug)]
enum End {
    Finish,
    Reset,
}

// Requirement: the owner of a tunnel can tell a complete transfer from one that was cut off.
#[test]
fn a_reset_tunnel_is_not_a_clean_end() {
    use tokio::io::AsyncReadExt as _;
    for end in [End::Finish, End::Reset] {
        zincio::RuntimeBuilder::new()
            .enable_timer(true)
            .build()
            .unwrap()
            .block_on(async move {
                let (client_io, server_io) = tokio::io::duplex(1 << 14);
                let (mut up, _down, mut tunnel) = open_tunnel(client_io, server_io).await;
                up.send_data(Bytes::from_static(b"data"), false).unwrap();
                let mut data = [0; 4];
                tunnel.read_exact(&mut data).await.unwrap();
                match end {
                    End::Finish => up.send_data(Bytes::new(), true).unwrap(),
                    End::Reset => up.send_reset(h2::Reason::CANCEL),
                }
                let read = zincio::time::timeout(Duration::from_secs(5), tunnel.read(&mut data))
                    .await
                    .expect("the read ends");
                match end {
                    End::Finish => {
                        assert_eq!(read.unwrap(), 0);
                        assert_eq!(tunnel.read(&mut data).await.unwrap(), 0, "it stays so");
                    }
                    End::Reset => {
                        assert_eq!(
                            read.unwrap_err().kind(),
                            std::io::ErrorKind::ConnectionReset
                        );
                    }
                }
            });
    }
}

/// Reads the tunnel to its end as the client sees it.
async fn receive_to_end(down: &mut h2::RecvStream) -> Result<Vec<u8>, h2::Error> {
    let mut received = Vec::new();
    while let Some(chunk) = down.data().await {
        received.extend(chunk?);
    }
    Ok(received)
}

// Requirement: the two directions of a tunnel end on their own (RFC 9113 Section 8.5). After its
// own end the owner still gets what the client sends, and its end or its reset.
#[test]
fn a_tunnel_can_read_after_its_shutdown() {
    use tokio::io::AsyncReadExt as _;
    for end in [End::Finish, End::Reset] {
        zincio::RuntimeBuilder::new()
            .enable_timer(true)
            .build()
            .unwrap()
            .block_on(async move {
                let (client_io, server_io) = tokio::io::duplex(1 << 14);
                let (mut up, mut down, mut tunnel) = open_tunnel(client_io, server_io).await;
                let script = async {
                    tunnel.write_all(b"bye").await.unwrap();
                    tunnel.shutdown().await.unwrap();
                    assert_eq!(receive_to_end(&mut down).await.unwrap(), b"bye");
                    // More than the windows and buffers hold.
                    let sent = vec![b'x'; 300_000];
                    let mut received = vec![0; sent.len()];
                    let (_sent, read) = tokio::join!(
                        async {
                            for chunk in sent.chunks(10_000) {
                                up.reserve_capacity(chunk.len());
                                while up.capacity() < chunk.len() {
                                    std::future::poll_fn(|cx| up.poll_capacity(cx))
                                        .await
                                        .unwrap()
                                        .unwrap();
                                }
                                up.send_data(Bytes::copy_from_slice(chunk), false).unwrap();
                            }
                        },
                        tunnel.read_exact(&mut received)
                    );
                    read.unwrap();
                    assert!(received == sent);
                    match end {
                        End::Finish => up.send_data(Bytes::new(), true).unwrap(),
                        End::Reset => up.send_reset(h2::Reason::CANCEL),
                    }
                    let read = tunnel.read(&mut received).await;
                    match end {
                        End::Finish => assert_eq!(read.unwrap(), 0),
                        End::Reset => assert_eq!(
                            read.unwrap_err().kind(),
                            std::io::ErrorKind::ConnectionReset
                        ),
                    }
                };
                zincio::time::timeout(Duration::from_secs(20), script)
                    .await
                    .expect("nothing waits forever");
            });
    }
}

// Requirement: a client whose tunnel is dropped before its own end learns that its data is lost.
#[test]
fn dropping_a_tunnel_cancels_the_stream() {
    zincio::RuntimeBuilder::new()
        .enable_timer(true)
        .build()
        .unwrap()
        .block_on(async {
            let (client_io, server_io) = tokio::io::duplex(1 << 14);
            let (mut up, mut down, mut tunnel) = open_tunnel(client_io, server_io).await;
            tunnel.shutdown().await.unwrap();
            assert_eq!(receive_to_end(&mut down).await.unwrap(), b"");
            drop(tunnel);
            let reset = std::future::poll_fn(|cx| up.poll_reset(cx));
            let reason = zincio::time::timeout(Duration::from_secs(5), reset).await;
            assert_eq!(reason.expect("a reset comes").unwrap(), h2::Reason::CANCEL);
        });
}

// Requirement: a proxy tells the client of an extended CONNECT with a reset of type CANCEL that the
// connection to the target broke off, whichever sides had ended before (RFC 8441 section 5). The
// data before it arrives.
#[test]
fn an_aborted_tunnel_resets_the_stream() {
    for (client_ended, target_ended) in [(false, false), (true, false), (false, true)] {
        zincio::RuntimeBuilder::new()
            .enable_timer(true)
            .build()
            .unwrap()
            .block_on(async move {
                let (client_io, server_io) = tokio::io::duplex(1 << 14);
                let (mut up, mut down, mut tunnel) = open_tunnel(client_io, server_io).await;
                if client_ended {
                    up.send_data(Bytes::new(), true).unwrap();
                    assert_eq!(tunnel.read(&mut [0]).await.unwrap(), 0);
                }
                tunnel.write_all(b"part").await.unwrap();
                if target_ended {
                    tunnel.shutdown().await.unwrap();
                }
                tunnel.abort();
                let data = zincio::time::timeout(Duration::from_secs(5), down.data()).await;
                assert_eq!(data.expect("the data comes").unwrap().unwrap(), "part");
                let reset = async {
                    if client_ended {
                        down.data().await.unwrap().unwrap_err().reason()
                    } else {
                        std::future::poll_fn(|cx| up.poll_reset(cx)).await.ok()
                    }
                };
                let reason = zincio::time::timeout(Duration::from_secs(5), reset).await;
                assert_eq!(
                    reason.expect("a reset comes"),
                    Some(h2::Reason::CANCEL),
                    "{client_ended} {target_ended}"
                );
            });
    }
}

// Requirement: a tunnel delivers all that was written to it before its end, also if a write has
// to wait for the client and nothing else happens on the connection.
#[test]
fn a_tunnel_delivers_everything_before_its_end() {
    use tokio::io::AsyncReadExt as _;
    for writes in [1, 2, 40] {
        zincio::RuntimeBuilder::new()
            .enable_timer(true)
            .build()
            .unwrap()
            .block_on(async move {
                let (client_io, server_io) = tokio::io::duplex(1 << 10);
                let server = zincio::spawn(async move {
                    Http2::new(
                        server_io,
                        Http2Options::default().enable_connect_protocol(true),
                    )
                    .handle(move |mut request: Request<Incoming>| async move {
                        let upgrade = zincio_http::prepare_upgrade(&mut request).unwrap();
                        zincio::spawn(async move {
                            let mut upgraded = upgrade.await.unwrap();
                            for _ in 0..writes {
                                upgraded.write_all(&[b'x'; 5000]).await.unwrap();
                            }
                            upgraded.shutdown().await.unwrap();
                            // Keeps the stream until the client is done with it.
                            let _ended = upgraded.read_u8().await;
                        });
                        Ok::<_, std::io::Error>(
                            Response::new(http_body_util::Empty::<Bytes>::new()),
                        )
                    })
                    .await
                });

                let (client, connection) = h2::client::handshake(client_io).await.unwrap();
                zincio::spawn(async move {
                    let _ended = connection.await;
                });
                let mut client = client.ready().await.unwrap();
                for _ in 0..100 {
                    if client.is_extended_connect_protocol_enabled() {
                        break;
                    }
                    zincio::time::sleep(Duration::from_millis(10)).await;
                }
                let mut request = Request::builder()
                    .method(Method::CONNECT)
                    .uri("https://example.com/")
                    .body(())
                    .unwrap();
                request
                    .extensions_mut()
                    .insert(h2::ext::Protocol::from_static("websocket"));
                let (response, _up) = client.send_request(request, false).unwrap();
                let received = zincio::time::timeout(Duration::from_secs(5), async {
                    let mut down = response.await.unwrap().into_body();
                    let mut received = 0;
                    while let Some(chunk) = down.data().await {
                        let chunk = chunk.unwrap();
                        received += chunk.len();
                        down.flow_control().release_capacity(chunk.len()).unwrap();
                    }
                    received
                })
                .await;
                assert_eq!(received, Ok(writes * 5000));
                drop((client, server));
            });
    }
}

/// Sends a CONNECT to a handler that takes the tunnel and answers with `status`. Returns the status
/// and the content that the client got.
#[expect(
    clippy::future_not_send,
    reason = "no test sends these futures to another thread"
)]
async fn take_tunnel_and_answer(status: StatusCode) -> (StatusCode, Vec<u8>) {
    let (client_io, server_io) = tokio::io::duplex(1 << 16);
    let _server = zincio::spawn(Http2::new(server_io, Http2Options::default()).handle(
        move |mut request: Request<Incoming>| {
            let upgrade = zincio_http::prepare_upgrade(&mut request).unwrap();
            zincio::spawn_detached(async move {
                if let Some(mut tunnel) = upgrade.await {
                    tunnel.write_all(b"tunnel").await.unwrap();
                    tunnel.shutdown().await.unwrap();
                }
            });
            let page = if status.is_success() { "" } else { "page" };
            let body = http_body_util::Full::new(Bytes::from_static(page.as_bytes()));
            let length = page.len();
            let response = Response::builder().header("content-length", length);
            std::future::ready(response.status(status).body(body))
        },
    ));
    let (client, connection) = h2::client::handshake(client_io).await.unwrap();
    zincio::spawn_detached(async move {
        let _ended = connection.await;
    });
    let mut client = client.ready().await.unwrap();
    let request = Request::builder()
        .method(Method::CONNECT)
        .uri("example.com:443")
        .body(())
        .unwrap();
    let (response, _up) = client.send_request(request, false).unwrap();
    let response = response.await.unwrap();
    let status = response.status();
    let has_length = response.headers().contains_key("content-length");
    // RFC 9110 section 9.3.6.
    assert_eq!(has_length, !status.is_success(), "{status}");
    let mut down = response.into_body();
    let mut content = Vec::new();
    while let Some(chunk) = down.data().await {
        content.extend_from_slice(&chunk.unwrap());
    }
    (status, content)
}

// Requirement: RFC 9110 section 9.3.6. Only a 2xx starts the tunnel, also when the handler has
// taken it before another part of the server replaced its response.
#[test]
fn a_refused_connect_has_no_tunnel() {
    zincio::RuntimeBuilder::new()
        .enable_timer(true)
        .build()
        .unwrap()
        .block_on(async {
            for (status, content) in [
                (StatusCode::FORBIDDEN, &b"page"[..]),
                (StatusCode::BAD_GATEWAY, b"page"),
                (StatusCode::OK, b"tunnel"),
            ] {
                let answer =
                    zincio::time::timeout(Duration::from_secs(5), take_tunnel_and_answer(status));
                assert_eq!(answer.await.unwrap(), (status, content.to_vec()));
            }
        });
}
