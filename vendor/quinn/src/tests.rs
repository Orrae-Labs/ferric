use std::{
    convert::TryInto,
    future::Future,
    io::{self, IoSliceMut},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
    pin::{Pin, pin},
    str,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
};

use crate::endpoint::{EndpointDriver, EndpointRef};
use crate::runtime::TokioRuntime;
use crate::{Duration, Instant};
use bytes::Bytes;
use proto::RandomConnectionIdGenerator;
use rand::{Rng, SeedableRng, rngs::StdRng};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::time::{sleep, timeout};
use tokio::{
    join,
    runtime::{Builder, Runtime},
};
use tracing::Instrument as _;
use tracing::{error_span, info};
use tracing_subscriber::EnvFilter;

use udp::{RecvMeta, Transmit};

use super::{
    AsyncUdpSocket, Connection, ConnectionError, Endpoint, EndpointConfig, ReadError, RecvStream,
    Runtime as _, SendStream, TransportConfig, UdpPoller, tls,
};

#[test]
fn handshake_timeout() {
    const IDLE_TIMEOUT: Duration = Duration::from_millis(500);

    let _guard = subscribe();
    let runtime = rt_threaded();
    let client = {
        let _guard = runtime.enter();
        Endpoint::client(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap()
    };

    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();

    let mut client_config = tls::client_config(cert.cert.into());
    let mut transport_config = crate::TransportConfig::default();
    transport_config
        .max_idle_timeout(Some(IDLE_TIMEOUT.try_into().unwrap()))
        .initial_rtt(Duration::from_millis(10));
    client_config.transport_config(Arc::new(transport_config));

    let start = Instant::now();
    runtime.block_on(async move {
        match client
            .connect_with(
                client_config,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1),
                "localhost",
            )
            .unwrap()
            .await
        {
            Err(crate::ConnectionError::TimedOut) => {}
            Err(e) => panic!("unexpected error: {e:?}"),
            Ok(_) => panic!("unexpected success"),
        }
    });
    let dt = start.elapsed();
    assert!(dt > IDLE_TIMEOUT && dt < 2 * IDLE_TIMEOUT);
}

#[tokio::test]
async fn close_endpoint() {
    let _guard = subscribe();

    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();

    let mut endpoint =
        Endpoint::client(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
    endpoint.set_default_client_config(tls::client_config(cert.cert.into()));

    let conn = endpoint
        .connect(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1234),
            "localhost",
        )
        .unwrap();

    tokio::spawn(async move {
        drop(conn.await);
    });

    let conn = endpoint
        .connect(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1234),
            "localhost",
        )
        .unwrap();
    endpoint.close(0u32.into(), &[]);
    match conn.await {
        Err(crate::ConnectionError::LocallyClosed) => (),
        Err(e) => panic!("unexpected error: {e}"),
        Ok(_) => {
            panic!("unexpected success");
        }
    }
}

#[test]
fn local_addr() {
    let socket = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).unwrap();
    let addr = socket.local_addr().unwrap();
    let runtime = rt_basic();
    let ep = {
        let _guard = runtime.enter();
        Endpoint::new(
            EndpointConfig::default(),
            None,
            socket,
            Arc::new(TokioRuntime),
        )
        .unwrap()
    };
    assert_eq!(
        addr,
        ep.local_addr()
            .expect("Could not obtain our local endpoint")
    );
}

#[test]
fn read_after_close() {
    const MSG: &[u8] = b"goodbye!";

    let _guard = subscribe();
    let runtime = rt_basic();
    let endpoint = {
        let _guard = runtime.enter();
        endpoint()
    };

    let endpoint2 = endpoint.clone();
    runtime.spawn(async move {
        let new_conn = endpoint2
            .accept()
            .await
            .expect("endpoint")
            .await
            .expect("connection");
        let mut s = new_conn.open_uni().await.unwrap();
        s.write_all(MSG).await.unwrap();
        s.finish().unwrap();
        // Wait for the stream to be closed, one way or another.
        _ = s.stopped().await;
    });
    runtime.block_on(async move {
        let new_conn = endpoint
            .connect(endpoint.local_addr().unwrap(), "localhost")
            .unwrap()
            .await
            .expect("connect");
        sleep(Duration::from_millis(100)).await;
        let mut stream = new_conn.accept_uni().await.expect("incoming streams");
        let msg = stream.read_to_end(usize::MAX).await.expect("read_to_end");
        assert_eq!(msg, MSG);
    });
}

#[test]
fn export_keying_material() {
    let _guard = subscribe();
    let runtime = rt_basic();
    let endpoint = {
        let _guard = runtime.enter();
        endpoint()
    };

    runtime.block_on(async move {
        let outgoing_conn_fut = tokio::spawn({
            let endpoint = endpoint.clone();
            async move {
                endpoint
                    .connect(endpoint.local_addr().unwrap(), "localhost")
                    .unwrap()
                    .await
                    .expect("connect")
            }
        });
        let incoming_conn_fut = tokio::spawn({
            let endpoint = endpoint.clone();
            async move {
                endpoint
                    .accept()
                    .await
                    .expect("endpoint")
                    .await
                    .expect("connection")
            }
        });
        let outgoing_conn = outgoing_conn_fut.await.unwrap();
        let incoming_conn = incoming_conn_fut.await.unwrap();
        let mut i_buf = [0u8; 64];
        incoming_conn
            .export_keying_material(&mut i_buf, b"asdf", b"qwer")
            .unwrap();
        let mut o_buf = [0u8; 64];
        outgoing_conn
            .export_keying_material(&mut o_buf, b"asdf", b"qwer")
            .unwrap();
        assert_eq!(&i_buf[..], &o_buf[..]);
    });
}

#[tokio::test]
async fn ip_blocking() {
    let _guard = subscribe();
    let endpoint_factory = EndpointFactory::new();
    let client_1 = endpoint_factory.endpoint();
    let client_1_addr = client_1.local_addr().unwrap();
    let client_2 = endpoint_factory.endpoint();
    let server = endpoint_factory.endpoint();
    let server_addr = server.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        loop {
            let accepting = server.accept().await.unwrap();
            if accepting.remote_address() == client_1_addr {
                accepting.refuse();
            } else if accepting.remote_address_validated() {
                accepting.await.expect("connection");
            } else {
                accepting.retry().unwrap();
            }
        }
    });
    tokio::join!(
        async move {
            let e = client_1
                .connect(server_addr, "localhost")
                .unwrap()
                .await
                .expect_err("server should have blocked this");
            assert!(
                matches!(e, crate::ConnectionError::ConnectionClosed(_)),
                "wrong error"
            );
        },
        async move {
            client_2
                .connect(server_addr, "localhost")
                .unwrap()
                .await
                .expect("connect");
        }
    );
    server_task.abort();
}

/// Construct an endpoint suitable for connecting to itself
fn endpoint() -> Endpoint {
    EndpointFactory::new().endpoint()
}

fn endpoint_with_config(transport_config: TransportConfig) -> Endpoint {
    EndpointFactory::new().endpoint_with_config(transport_config)
}

/// Constructs endpoints suitable for connecting to themselves and each other
struct EndpointFactory {
    cert: rcgen::CertifiedKey<rcgen::KeyPair>,
    endpoint_config: EndpointConfig,
}

impl EndpointFactory {
    fn new() -> Self {
        Self {
            cert: rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap(),
            endpoint_config: EndpointConfig::default(),
        }
    }

    fn endpoint(&self) -> Endpoint {
        self.endpoint_with_config(TransportConfig::default())
    }

    fn endpoint_with_config(&self, transport_config: TransportConfig) -> Endpoint {
        let key = PrivateKeyDer::Pkcs8(self.cert.signing_key.serialize_der().into());
        let transport_config = Arc::new(transport_config);
        let mut server_config = tls::server_config(self.cert.cert.der().clone(), key);
        server_config.transport_config(transport_config.clone());

        let mut endpoint = Endpoint::new(
            self.endpoint_config.clone(),
            Some(server_config),
            UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap(),
            Arc::new(TokioRuntime),
        )
        .unwrap();
        let mut client_config = tls::client_config(self.cert.cert.der().clone());
        client_config.transport_config(transport_config);
        endpoint.set_default_client_config(client_config);

        endpoint
    }
}

#[tokio::test]
async fn zero_rtt() {
    const MSG0: &[u8] = b"zero";
    const MSG1: &[u8] = b"one";

    let _guard = subscribe();
    let endpoint = endpoint();

    let endpoint2 = endpoint.clone();
    tokio::spawn(async move {
        for _ in 0..2 {
            let incoming = endpoint2.accept().await.unwrap().accept().unwrap();
            let (connection, established) = incoming.into_0rtt().unwrap();
            let c = connection.clone();
            tokio::spawn(async move {
                while let Ok(mut x) = c.accept_uni().await {
                    let msg = x.read_to_end(usize::MAX).await.unwrap();
                    assert_eq!(msg, MSG0);
                }
            });
            info!("sending 0.5-RTT");
            let mut s = connection.open_uni().await.expect("open_uni");
            s.write_all(MSG0).await.expect("write");
            s.finish().unwrap();
            established.await;
            info!("sending 1-RTT");
            let mut s = connection.open_uni().await.expect("open_uni");
            s.write_all(MSG1).await.expect("write");
            // The peer might close the connection before ACKing
            drop(s.finish());
        }
    });

    let connection = endpoint
        .connect(endpoint.local_addr().unwrap(), "localhost")
        .unwrap()
        .into_0rtt()
        .err()
        .expect("0-RTT succeeded without keys")
        .await
        .expect("connect");

    {
        let mut stream = connection.accept_uni().await.expect("incoming streams");
        let msg = stream.read_to_end(usize::MAX).await.expect("read_to_end");
        assert_eq!(msg, MSG0);
        // Read a 1-RTT message to ensure the handshake completes fully, allowing the server's
        // NewSessionTicket frame to be received.
        let mut stream = connection.accept_uni().await.expect("incoming streams");
        let msg = stream.read_to_end(usize::MAX).await.expect("read_to_end");
        assert_eq!(msg, MSG1);
        drop(connection);
    }

    info!("initial connection complete");

    let (connection, zero_rtt) = endpoint
        .connect(endpoint.local_addr().unwrap(), "localhost")
        .unwrap()
        .into_0rtt()
        .unwrap_or_else(|_| panic!("missing 0-RTT keys"));
    // Send something ASAP to use 0-RTT
    let c = connection.clone();
    tokio::spawn(async move {
        let mut s = c.open_uni().await.expect("0-RTT open uni");
        info!("sending 0-RTT");
        s.write_all(MSG0).await.expect("0-RTT write");
        s.finish().unwrap();
    });

    let mut stream = connection.accept_uni().await.expect("incoming streams");
    let msg = stream.read_to_end(usize::MAX).await.expect("read_to_end");
    assert_eq!(msg, MSG0);
    assert!(zero_rtt.await);

    drop((stream, connection));

    endpoint.wait_idle().await;
}

#[test]
fn echo_v6() {
    run_echo(&EchoArgs {
        client_addr: SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        server_addr: SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
        nr_streams: 1,
        stream_size: 10 * 1024,
        receive_window: None,
        stream_receive_window: None,
    });
}

#[test]
fn echo_v4() {
    run_echo(&EchoArgs {
        client_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        server_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        nr_streams: 1,
        stream_size: 10 * 1024,
        receive_window: None,
        stream_receive_window: None,
    });
}

#[test]
fn echo_dualstack() {
    run_echo(&EchoArgs {
        client_addr: SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        server_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        nr_streams: 1,
        stream_size: 10 * 1024,
        receive_window: None,
        stream_receive_window: None,
    });
}

#[test]
#[ignore = "takes long"]
fn stress_receive_window() {
    run_echo(&EchoArgs {
        client_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        server_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        nr_streams: 50,
        stream_size: 25 * 1024 + 11,
        receive_window: Some(37),
        stream_receive_window: Some(100 * 1024 * 1024),
    });
}

#[test]
#[ignore = "takes long"]
fn stress_stream_receive_window() {
    // Note that there is no point in running this with too many streams,
    // since the window is only active within a stream.
    run_echo(&EchoArgs {
        client_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        server_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        nr_streams: 2,
        stream_size: 250 * 1024 + 11,
        receive_window: Some(100 * 1024 * 1024),
        stream_receive_window: Some(37),
    });
}

#[test]
#[ignore = "takes long"]
fn stress_both_windows() {
    run_echo(&EchoArgs {
        client_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        server_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        nr_streams: 50,
        stream_size: 25 * 1024 + 11,
        receive_window: Some(37),
        stream_receive_window: Some(37),
    });
}

fn run_echo(args: &EchoArgs) {
    /// This is just an arbitrary number to generate deterministic test data
    const SEED: u64 = 0x1234_5678;

    let _guard = subscribe();
    let runtime = rt_basic();
    let handle = {
        // Use small receive windows
        let mut transport_config = TransportConfig::default();
        if let Some(receive_window) = args.receive_window {
            transport_config.receive_window(receive_window.try_into().unwrap());
        }
        if let Some(stream_receive_window) = args.stream_receive_window {
            transport_config.stream_receive_window(stream_receive_window.try_into().unwrap());
        }
        transport_config.max_concurrent_bidi_streams(1_u8.into());
        transport_config.max_concurrent_uni_streams(1_u8.into());
        let transport_config = Arc::new(transport_config);

        // We don't use the `endpoint` helper here because we want two different endpoints with
        // different addresses.
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let key = PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
        let cert = CertificateDer::from(cert.cert);
        let mut server_config = tls::server_config(cert.clone(), key.into());

        server_config.transport = transport_config.clone();
        let server_sock = UdpSocket::bind(args.server_addr).unwrap();
        let server_addr = server_sock.local_addr().unwrap();
        let server = {
            let _guard = runtime.enter();
            let _guard = error_span!("server").entered();
            Endpoint::new(
                EndpointConfig::default(),
                Some(server_config),
                server_sock,
                Arc::new(TokioRuntime),
            )
            .unwrap()
        };

        let mut client = {
            let _guard = runtime.enter();
            let _guard = error_span!("client").entered();
            Endpoint::client(args.client_addr).unwrap()
        };
        let mut client_config = tls::client_config(cert);
        client_config.transport_config(transport_config);
        client.set_default_client_config(client_config);

        let handle = runtime.spawn(async move {
            let incoming = server.accept().await.unwrap();

            // Note for anyone modifying the platform support in this test:
            // If `local_ip` gets available on additional platforms - which
            // requires modifying this test - please update the list of supported
            // platforms in the doc comment of `quinn_udp::RecvMeta::dst_ip`.
            if cfg!(target_os = "linux")
                || cfg!(target_os = "freebsd")
                || cfg!(target_os = "macos")
                || cfg!(target_os = "windows")
            {
                let local_ip = incoming.local_ip().expect("Local IP must be available");
                assert!(local_ip.is_loopback());
            } else {
                assert_eq!(None, incoming.local_ip());
            }

            let new_conn = incoming.await.unwrap();
            tokio::spawn(async move {
                while let Ok(stream) = new_conn.accept_bi().await {
                    tokio::spawn(echo(stream));
                }
            });
            server.wait_idle().await;
        });

        info!("connecting from {} to {}", args.client_addr, server_addr);
        runtime.block_on(
            async move {
                let new_conn = client
                    .connect(server_addr, "localhost")
                    .unwrap()
                    .await
                    .expect("connect");

                for i in 0..args.nr_streams {
                    println!("Opening stream {i}");
                    let (mut send, mut recv) = new_conn.open_bi().await.expect("stream open");
                    let msg = gen_data(args.stream_size, SEED);

                    let send_task = async {
                        send.write_all(&msg).await.expect("write");
                        send.finish().unwrap();
                    };
                    let recv_task = async { recv.read_to_end(usize::MAX).await.expect("read") };

                    let ((), data) = tokio::join!(send_task, recv_task);

                    assert_eq!(data[..], msg[..], "Data mismatch");
                }
                new_conn.close(0u32.into(), b"done");
                client.wait_idle().await;
            }
            .instrument(error_span!("client")),
        );
        handle
    };
    runtime.block_on(handle).unwrap();
}

struct EchoArgs {
    client_addr: SocketAddr,
    server_addr: SocketAddr,
    nr_streams: usize,
    stream_size: usize,
    receive_window: Option<u64>,
    stream_receive_window: Option<u64>,
}

async fn echo((mut send, mut recv): (SendStream, RecvStream)) {
    loop {
        // These are 32 buffers, for reading approximately 32kB at once
        #[rustfmt::skip]
        let mut bufs = [
            Bytes::new(), Bytes::new(), Bytes::new(), Bytes::new(),
            Bytes::new(), Bytes::new(), Bytes::new(), Bytes::new(),
            Bytes::new(), Bytes::new(), Bytes::new(), Bytes::new(),
            Bytes::new(), Bytes::new(), Bytes::new(), Bytes::new(),
            Bytes::new(), Bytes::new(), Bytes::new(), Bytes::new(),
            Bytes::new(), Bytes::new(), Bytes::new(), Bytes::new(),
            Bytes::new(), Bytes::new(), Bytes::new(), Bytes::new(),
            Bytes::new(), Bytes::new(), Bytes::new(), Bytes::new(),
        ];

        match recv.read_chunks(&mut bufs).await.expect("read chunks") {
            Some(n) => {
                send.write_all_chunks(&mut bufs[..n])
                    .await
                    .expect("write chunks");
            }
            None => break,
        }
    }

    drop(send.finish());
}

fn gen_data(size: usize, seed: u64) -> Vec<u8> {
    let mut rng: StdRng = SeedableRng::seed_from_u64(seed);
    let mut buf = vec![0; size];
    rng.fill_bytes(&mut buf);
    buf
}

fn subscribe() -> tracing::subscriber::DefaultGuard {
    let sub = tracing_subscriber::FmtSubscriber::builder()
        .with_env_filter(EnvFilter::from_default_env())
        .with_writer(|| TestWriter)
        .finish();
    tracing::subscriber::set_default(sub)
}

struct TestWriter;

impl std::io::Write for TestWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        print!(
            "{}",
            str::from_utf8(buf).expect("tried to log invalid UTF-8")
        );
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        io::stdout().flush()
    }
}

fn rt_basic() -> Runtime {
    Builder::new_current_thread().enable_all().build().unwrap()
}

fn rt_threaded() -> Runtime {
    Builder::new_multi_thread().enable_all().build().unwrap()
}

/// A call of `handshake_data` that was cancelled must not spoil the next one.
#[tokio::test]
async fn handshake_data_after_cancelled_call() {
    let _guard = subscribe();
    let endpoint = endpoint();
    let mut connecting = endpoint
        .connect(endpoint.local_addr().unwrap(), "localhost")
        .unwrap();
    {
        // No task ran since `connect`, so there is no data yet
        let first = pin!(connecting.handshake_data());
        assert!(
            first
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
    }

    let accept = async { endpoint.accept().await.unwrap().await.unwrap() };
    let (data, _server) = join!(connecting.handshake_data(), accept);
    assert!(data.is_ok());
    connecting.await.unwrap();
}

#[tokio::test]
async fn rebind_recv() {
    const MSG: &[u8; 5] = b"hello";

    let _guard = subscribe();

    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let key = PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
    let cert = CertificateDer::from(cert.cert);

    let mut client = Endpoint::client(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
    let mut client_config = tls::client_config(cert.clone());
    client_config.transport_config(Arc::new({
        let mut cfg = TransportConfig::default();
        cfg.max_concurrent_uni_streams(1u32.into());
        cfg
    }));
    client.set_default_client_config(client_config);

    let server_config = tls::server_config(cert.clone(), key.into());
    let server = {
        let _guard = tracing::error_span!("server").entered();
        Endpoint::server(
            server_config,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        )
        .unwrap()
    };
    let server_addr = server.local_addr().unwrap();

    let write_send = Arc::new(tokio::sync::Notify::new());
    let write_recv = write_send.clone();
    let connected_send = Arc::new(tokio::sync::Notify::new());
    let connected_recv = connected_send.clone();
    let server = tokio::spawn(async move {
        let connection = server.accept().await.unwrap().await.unwrap();
        info!("got conn");
        connected_send.notify_one();
        write_recv.notified().await;
        let mut stream = connection.open_uni().await.unwrap();
        stream.write_all(MSG).await.unwrap();
        stream.finish().unwrap();
        // Wait for the stream to be closed, one way or another.
        _ = stream.stopped().await;
    });

    let connection = {
        let _guard = tracing::error_span!("client").entered();
        client
            .connect(server_addr, "localhost")
            .unwrap()
            .await
            .unwrap()
    };
    info!("connected");
    connected_recv.notified().await;
    client
        .rebind(UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap())
        .unwrap();
    info!("rebound");
    write_send.notify_one();
    let mut stream = connection.accept_uni().await.unwrap();
    assert_eq!(stream.read_to_end(MSG.len()).await.unwrap(), MSG);
    server.await.unwrap();
}

#[tokio::test]
async fn stream_id_flow_control() {
    let _guard = subscribe();
    let mut cfg = TransportConfig::default();
    cfg.max_concurrent_uni_streams(1u32.into());
    let endpoint = endpoint_with_config(cfg);

    let (client, server) = tokio::join!(
        endpoint
            .connect(endpoint.local_addr().unwrap(), "localhost")
            .unwrap(),
        async { endpoint.accept().await.unwrap().await }
    );
    let client = client.unwrap();
    let server = server.unwrap();

    // If `open_uni` doesn't get unblocked when the previous stream is dropped, this will time out.
    tokio::join!(
        async {
            client.open_uni().await.unwrap();
        },
        async {
            client.open_uni().await.unwrap();
        },
        async {
            client.open_uni().await.unwrap();
        },
        async {
            server.accept_uni().await.unwrap();
            server.accept_uni().await.unwrap();
        }
    );
}

#[tokio::test]
async fn two_datagram_readers() {
    let _guard = subscribe();
    let endpoint = endpoint();

    let (client, server) = tokio::join!(
        endpoint
            .connect(endpoint.local_addr().unwrap(), "localhost")
            .unwrap(),
        async { endpoint.accept().await.unwrap().await }
    );
    let client = client.unwrap();
    let server = server.unwrap();

    let done = tokio::sync::Notify::new();
    let (a, b, ()) = tokio::join!(
        async {
            let x = client.read_datagram().await.unwrap();
            done.notify_waiters();
            x
        },
        async {
            let x = client.read_datagram().await.unwrap();
            done.notify_waiters();
            x
        },
        async {
            server.send_datagram(b"one"[..].into()).unwrap();
            done.notified().await;
            server.send_datagram_wait(b"two"[..].into()).await.unwrap();
        }
    );
    assert!(*a == *b"one" || *b == *b"one");
    assert!(*a == *b"two" || *b == *b"two");
}

#[tokio::test]
async fn multiple_conns_with_zero_length_cids() {
    let _guard = subscribe();
    let mut factory = EndpointFactory::new();
    factory
        .endpoint_config
        .cid_generator(|| Box::new(RandomConnectionIdGenerator::new(0)));
    let server = {
        let _guard = error_span!("server").entered();
        factory.endpoint()
    };
    let server_addr = server.local_addr().unwrap();

    let client1 = {
        let _guard = error_span!("client1").entered();
        factory.endpoint()
    };
    let client2 = {
        let _guard = error_span!("client2").entered();
        factory.endpoint()
    };

    let client1 = async move {
        let conn = client1
            .connect(server_addr, "localhost")
            .unwrap()
            .await
            .unwrap();
        conn.closed().await;
    }
    .instrument(error_span!("client1"));
    let client2 = async move {
        let conn = client2
            .connect(server_addr, "localhost")
            .unwrap()
            .await
            .unwrap();
        conn.closed().await;
    }
    .instrument(error_span!("client2"));
    let server = async move {
        let client1 = server.accept().await.unwrap().await.unwrap();
        let client2 = server.accept().await.unwrap().await.unwrap();
        // Both connections are now concurrently live.
        client1.close(42u32.into(), &[]);
        client2.close(42u32.into(), &[]);
    }
    .instrument(error_span!("server"));
    tokio::join!(client1, client2, server);
}

#[tokio::test]
async fn stream_stopped() {
    let _guard = subscribe();
    let factory = EndpointFactory::new();
    let server = {
        let _guard = error_span!("server").entered();
        factory.endpoint()
    };
    let server_addr = server.local_addr().unwrap();

    let client = {
        let _guard = error_span!("client1").entered();
        factory.endpoint()
    };

    let client = async move {
        let conn = client
            .connect(server_addr, "localhost")
            .unwrap()
            .await
            .unwrap();
        let mut stream = conn.open_uni().await.unwrap();
        let stopped1 = stream.stopped();
        let stopped2 = stream.stopped();
        let stopped3 = stream.stopped();

        stream.write_all(b"hi").await.unwrap();
        // spawn one of the futures into a task
        let stopped1 = tokio::task::spawn(stopped1);
        // verify that both futures resolved
        let (stopped1, stopped2) = tokio::join!(stopped1, stopped2);
        assert!(matches!(stopped1, Ok(Ok(Some(val))) if val == 42u32.into()));
        assert!(matches!(stopped2, Ok(Some(val)) if val == 42u32.into()));
        // drop the stream
        drop(stream);
        // verify that a future also resolves after dropping the stream
        let stopped3 = stopped3.await;
        assert_eq!(stopped3, Ok(Some(42u32.into())));
    };
    let client = timeout(Duration::from_millis(100), client).instrument(error_span!("client"));
    let server = async move {
        let conn = server.accept().await.unwrap().await.unwrap();
        let mut stream = conn.accept_uni().await.unwrap();
        let mut buf = [0u8; 2];
        stream.read_exact(&mut buf).await.unwrap();
        stream.stop(42u32.into()).unwrap();
        conn
    }
    .instrument(error_span!("server"));
    let (client, conn) = tokio::join!(client, server);
    client.expect("timeout");
    drop(conn);
}

#[tokio::test]
async fn stream_stopped_2() {
    let _guard = subscribe();
    let endpoint = endpoint();

    let (conn, _server_conn) = tokio::try_join!(
        endpoint
            .connect(endpoint.local_addr().unwrap(), "localhost")
            .unwrap(),
        async { endpoint.accept().await.unwrap().await }
    )
    .unwrap();
    let send_stream = conn.open_uni().await.unwrap();
    let stopped = timeout(Duration::from_millis(100), send_stream.stopped())
        .instrument(error_span!("stopped"));
    tokio::pin!(stopped);
    // poll the future once so that the waker is registered.
    tokio::select! {
        biased;
        _x = &mut stopped => {},
        _x = std::future::ready(()) => {}
    }
    // drop the send stream
    drop(send_stream);
    // make sure the stopped future still resolves
    let res = stopped.await;
    assert_eq!(res, Ok(Ok(None)));
}

#[tokio::test]
async fn stream_drop_removes_blocked_reader() {
    let _guard = subscribe();

    for drop_stream in [false, true] {
        let endpoint_factory = EndpointFactory::new();
        let server = endpoint_factory.endpoint();
        let server_address = server.local_addr().unwrap();
        let client = endpoint_factory.endpoint();

        let server_task = tokio::spawn(async move {
            let conn = server.accept().await.unwrap().await.unwrap();
            let mut stream = conn.accept_uni().await.unwrap();

            // read "hello"
            let mut buf = [0u8; 5];
            stream.read_exact(&mut buf).await.unwrap();

            let (waker, wake_counter) = new_count_waker();
            let mut cx = Context::from_waker(&waker);
            // do a blocking read which will add the stream in conn.blocked_readers
            {
                let mut buf = [0u8; 64];
                let read_fut = stream.read(&mut buf);
                tokio::pin!(read_fut);
                assert!(matches!(read_fut.as_mut().poll(&mut cx), Poll::Pending));
            }

            if drop_stream {
                // dropping the stream should remove it from conn.blocked_readers, so we don't
                // expect any wakeups
                drop(stream);
                assert_eq!(wake_counter.wakes(), 0, "no wakeups should have occurred");
                conn.close(0u32.into(), b"done");
                assert_eq!(wake_counter.wakes(), 0, "no wakeups should have occurred");
            } else {
                assert_eq!(wake_counter.wakes(), 0);
                // We have a blocked reader, closing the connection should wake it. We use this as
                // a proxy to assert that the stream is in conn.blocked_readers.
                conn.close(0u32.into(), b"done");
                assert_eq!(wake_counter.wakes(), 1);
            }
        });

        let conn = client
            .connect(server_address, "localhost")
            .unwrap()
            .await
            .unwrap();
        let mut stream = conn.open_uni().await.unwrap();
        // need to send some data to actually start the stream
        stream.write_all(b"hello").await.unwrap();

        server_task.await.unwrap();
    }
}

/// Test that dropping a `RecvStream` after cancelling a read and then
/// explicitly `stop`ing it doesn't panic.
#[tokio::test]
async fn recv_stream_cancel_stop_drop() {
    let _guard = subscribe();
    let factory = EndpointFactory::new();
    let server = {
        let _guard = error_span!("server").entered();
        factory.endpoint()
    };
    let server_addr = server.local_addr().unwrap();

    let client = {
        let _guard = error_span!("client").entered();
        factory.endpoint()
    };
    let recv_dropped = tokio::sync::SetOnce::new();
    join!(
        async {
            let conn = server.accept().await.unwrap().await.unwrap();
            let mut recv = conn.accept_uni().await.unwrap();
            // Create a future to read from the stream, poll it once, then immediately drop it
            {
                let fut = pin!(recv.read_to_end(usize::MAX));
                let mut cx = Context::from_waker(Waker::noop());
                assert!(fut.poll(&mut cx).is_pending());
            }
            recv_dropped.set(()).unwrap();
            recv.stop(0u32.into()).unwrap();
        },
        async {
            let conn = client
                .connect(server_addr, "localhost")
                .unwrap()
                .await
                .unwrap();
            let mut send = conn.open_uni().await.unwrap();
            _ = send.write_all(b"hello").await;
            // Don't drop (finish) the send stream until the read has been
            // cancelled by the server, ensuring that read_to_end can't complete
            // immediately.
            recv_dropped.wait().await;
        },
    );
}

#[derive(Default)]
struct WakeCounter {
    wakes: AtomicUsize,
}

impl WakeCounter {
    fn wakes(&self) -> usize {
        self.wakes.load(Ordering::SeqCst)
    }
}

impl Wake for WakeCounter {
    fn wake(self: Arc<Self>) {
        self.wakes.fetch_add(1, Ordering::SeqCst);
    }
}

fn new_count_waker() -> (Waker, Arc<WakeCounter>) {
    let counter = Arc::new(WakeCounter::default());
    (Waker::from(counter.clone()), counter)
}

/// How a [`FaultySocket`] deals with its next calls
#[derive(Debug, Default)]
struct Faults {
    /// Calls to receive that fail before one can succeed
    failing_receives: AtomicUsize,
    /// Whether each datagram is received with a stride of 0
    without_stride: AtomicBool,
    /// Whether each call to send fails
    failing_sends: AtomicBool,
    /// Whether the next datagrams arrive only after [`Faults::DELAY`]
    late: AtomicBool,
    /// Whether that has happened
    was_late: AtomicBool,
}

impl Faults {
    const DELAY: Duration = Duration::from_secs(10);
}

/// A socket of the Tokio runtime that fails when it is told to
#[derive(Debug)]
struct FaultySocket {
    inner: Arc<dyn AsyncUdpSocket>,
    faults: Arc<Faults>,
}

impl AsyncUdpSocket for FaultySocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        if self.faults.failing_sends.load(Ordering::SeqCst) {
            return Err(io::Error::other("cannot send"));
        }
        self.inner.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if self
            .faults
            .failing_receives
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                left.checked_sub(1)
            })
            .is_ok()
        {
            return Poll::Ready(Err(io::Error::other("cannot receive")));
        }
        let count = std::task::ready!(self.inner.poll_recv(cx, bufs, meta))?;
        if self.faults.late.swap(false, Ordering::SeqCst) {
            self.faults.was_late.store(true, Ordering::SeqCst);
        }
        if self.faults.without_stride.load(Ordering::SeqCst) {
            for meta in meta.iter_mut().take(count) {
                meta.stride = 0;
            }
        }
        Poll::Ready(Ok(count))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }
}

/// An endpoint that can connect to itself, and what decides about the faults of its socket
fn faulty_endpoint() -> (Endpoint, Arc<Faults>) {
    let factory = EndpointFactory::new();
    let endpoint = factory.endpoint();
    let faults = Arc::<Faults>::default();
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    endpoint
        .rebind_abstract(Arc::new(FaultySocket {
            inner: TokioRuntime.wrap_udp_socket(socket).unwrap(),
            faults: faults.clone(),
        }))
        .unwrap();
    (endpoint, faults)
}

/// Connects `endpoint` to itself, and returns the side of the client and that of the server
async fn connect_to_itself(endpoint: &Endpoint) -> (Connection, Connection) {
    let connecting = endpoint
        .connect(endpoint.local_addr().unwrap(), "localhost")
        .unwrap();
    let (client, server) = join!(connecting, async {
        endpoint.accept().await.unwrap().await.unwrap()
    });
    (client.unwrap(), server)
}

/// Waits for something that must not take long
async fn soon<T>(future: impl Future<Output = T>) -> T {
    timeout(Duration::from_secs(5), future)
        .await
        .expect("it must not wait forever")
}

// Requirement: an error of a call to receive, such as a lack of memory, costs no more than the
// datagrams of that call. The endpoint and its connections go on.
#[tokio::test]
async fn an_endpoint_survives_errors_of_its_socket() {
    let _guard = subscribe();
    let (endpoint, faults) = faulty_endpoint();
    let (client, server) = soon(connect_to_itself(&endpoint)).await;
    faults.failing_receives.store(2, Ordering::SeqCst);
    for _ in 0..3 {
        let mut stream = client.open_uni().await.unwrap();
        stream.write_all(b"hello").await.unwrap();
        stream.finish().unwrap();
        let mut stream = soon(server.accept_uni()).await.unwrap();
        assert_eq!(soon(stream.read_to_end(5)).await.unwrap(), b"hello");
    }
    assert_eq!(faults.failing_receives.load(Ordering::SeqCst), 0);
}

// Requirement: metadata of a socket cannot make an endpoint loop forever. Without the size of the
// datagrams in a buffer, there is one.
#[tokio::test(flavor = "multi_thread")]
async fn datagrams_without_a_stride_arrive() {
    let _guard = subscribe();
    let (endpoint, faults) = faulty_endpoint();
    faults.without_stride.store(true, Ordering::SeqCst);
    let (_client, _server) = soon(connect_to_itself(&endpoint)).await;
}

// Requirement: if a connection cannot send any more, everything that waits for it learns that.
#[tokio::test]
async fn a_connection_that_cannot_send_ends() {
    let _guard = subscribe();
    let (endpoint, faults) = faulty_endpoint();
    let (client, _server) = soon(connect_to_itself(&endpoint)).await;
    let accepting = client.clone();
    let accepting = tokio::spawn(async move { accepting.accept_uni().await.unwrap_err() });
    faults.failing_sends.store(true, Ordering::SeqCst);
    client
        .open_uni()
        .await
        .unwrap()
        .write_all(b"hello")
        .await
        .unwrap();
    std::assert_matches!(
        soon(accepting).await.unwrap(),
        ConnectionError::TransportError(_)
    );
    std::assert_matches!(
        soon(client.closed()).await,
        ConnectionError::TransportError(_)
    );
}

// Requirement: after an endpoint gave up its socket, nobody waits for its connections forever.
#[tokio::test]
async fn an_endpoint_that_ends_is_idle() {
    let _guard = subscribe();
    let (endpoint, faults) = faulty_endpoint();
    let (_client, _server) = soon(connect_to_itself(&endpoint)).await;
    faults.failing_receives.store(usize::MAX, Ordering::SeqCst);
    // The driver of the endpoint runs only when there is something to receive.
    let address = endpoint.local_addr().unwrap();
    UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .send_to(b"datagram", address)
        .unwrap();
    soon(endpoint.wait_idle()).await;
}

// Requirement: after a server refused 0-RTT, the client starts its streams again with the same
// identities (RFC 9001 Section 4.6.2). What is left of the old ones must not affect the new ones.
#[tokio::test]
async fn streams_of_refused_0rtt_leave_the_new_ones_alone() {
    let _guard = subscribe();
    let factory = EndpointFactory::new();
    let client = factory.endpoint();
    let (first, server) = soon(connect_to_itself(&client)).await;
    // The ticket for 0-RTT arrives before what is sent after it.
    server
        .open_uni()
        .await
        .unwrap()
        .write_all(b"hello")
        .await
        .unwrap();
    soon(first.accept_uni()).await.unwrap();

    // Another server does not know the ticket.
    let server = factory.endpoint();
    let (connection, accepted) = client
        .connect(server.local_addr().unwrap(), "localhost")
        .unwrap()
        .into_0rtt()
        .unwrap_or_else(|_| panic!("missing 0-RTT keys"));
    let (mut old_send, old_recv) = connection.open_bi().await.unwrap();
    old_send.write_all(b"old").await.unwrap();
    let server_connection = soon(server.accept()).await.unwrap();
    let (server_connection, is_accepted) = join!(server_connection, accepted);
    let server_connection = server_connection.unwrap();
    assert!(!is_accepted);

    let (mut send, mut recv) = connection.open_bi().await.unwrap();
    assert_eq!(send.id(), old_send.id());
    old_send.finish().unwrap_err();
    old_send.set_priority(1).unwrap_err();
    old_send.priority().unwrap_err();
    assert_eq!(send.priority(), Ok(0));
    send.write_all(b"new").await.unwrap();
    let (waker, wake_counter) = new_count_waker();
    let mut buffer = [0; 5];
    {
        let reading = pin!(recv.read(&mut buffer));
        assert!(reading.poll(&mut Context::from_waker(&waker)).is_pending());
    }
    drop((old_send, old_recv));
    send.write_all(b" data").await.unwrap();
    send.finish().unwrap();

    let (mut answer, mut request) = soon(server_connection.accept_bi()).await.unwrap();
    assert_eq!(soon(request.read_to_end(100)).await.unwrap(), b"new data");
    answer.write_all(b"hello").await.unwrap();
    soon(async {
        while wake_counter.wakes() == 0 {
            sleep(Duration::from_millis(1)).await;
        }
    })
    .await;
    soon(recv.read_exact(&mut buffer)).await.unwrap();
    assert_eq!(&buffer, b"hello");
}

// Requirement: a stream that is over keeps no waker, even if a wait for a reset was canceled.
#[tokio::test]
async fn a_stream_that_was_read_to_its_end_keeps_no_waker() {
    let _guard = subscribe();
    let endpoint = endpoint();
    let (client, server) = soon(connect_to_itself(&endpoint)).await;
    let mut send = client.open_uni().await.unwrap();
    send.write_all(b"hello").await.unwrap();
    send.finish().unwrap();
    // The whole stream has arrived once the peer has acknowledged it.
    assert_eq!(soon(send.stopped()).await, Ok(None));
    let mut recv = soon(server.accept_uni()).await.unwrap();
    let (waker, wake_counter) = new_count_waker();
    {
        let waiting = pin!(recv.received_reset());
        assert!(waiting.poll(&mut Context::from_waker(&waker)).is_pending());
    }
    drop(waker);
    assert_eq!(recv.read_to_end(5).await.unwrap(), b"hello");
    assert_eq!(Arc::strong_count(&wake_counter), 1);
}

// Requirement: a stream that the peer has reset is not a complete one, however often and in whatever
// way the application asks (RFC 9000 Section 3.2).
#[tokio::test]
async fn a_reset_is_told_each_time() {
    let _guard = subscribe();
    let endpoint = endpoint();
    let (client, server) = soon(connect_to_itself(&endpoint)).await;
    for waits_for_reset in [false, true] {
        let mut send = client.open_uni().await.unwrap();
        send.write_all(b"hello").await.unwrap();
        let mut recv = soon(server.accept_uni()).await.unwrap();
        let mut buffer = [0; 8];
        assert_eq!(soon(recv.read(&mut buffer)).await, Ok(Some(5)));
        let code = 7u32.into();
        send.reset(code).unwrap();
        if waits_for_reset {
            assert_eq!(soon(recv.received_reset()).await, Ok(Some(code)));
        }
        for _ in 0..2 {
            let read = soon(recv.read(&mut buffer)).await;
            assert_eq!(read, Err(ReadError::Reset(code)));
            assert_eq!(soon(recv.received_reset()).await, Ok(Some(code)));
        }
    }
}

// Requirement: whoever waits for a stream to be stopped learns that this side has reset it.
#[tokio::test]
async fn a_reset_ends_the_wait_for_a_stop() {
    let _guard = subscribe();
    let endpoint = endpoint();
    let (client, _server) = soon(connect_to_itself(&endpoint)).await;
    let mut send = client.open_uni().await.unwrap();
    send.write_all(b"hello").await.unwrap();
    let stopped = tokio::spawn(send.stopped());
    tokio::task::yield_now().await;
    send.reset(1u32.into()).unwrap();
    assert_eq!(soon(stopped).await.unwrap(), Ok(None));
    assert_eq!(soon(send.stopped()).await, Ok(None));
}

// Requirement: a closed endpoint returns no more attempts to connect, and tells the clients of
// those that wait for `accept`, so that they need not run into a timeout.
#[tokio::test]
async fn close_refuses_waiting_attempts() {
    let _guard = subscribe();
    let factory = EndpointFactory::new();
    let server = factory.endpoint();
    // The endpoint would also refuse an attempt that is sent again.
    let mut transport = TransportConfig::default();
    transport.initial_rtt(Duration::from_mins(1));
    let client = factory.endpoint_with_config(transport);
    let attempts = [(); 2].map(|()| {
        client
            .connect(server.local_addr().unwrap(), "localhost")
            .unwrap()
    });
    soon(async {
        while server.inner.state.lock().waiting_attempts() < attempts.len() {
            sleep(Duration::from_millis(1)).await;
        }
    })
    .await;

    server.close(0u32.into(), b"");
    assert!(soon(server.accept()).await.is_none());
    for attempt in attempts {
        std::assert_matches!(
            soon(attempt).await.unwrap_err(),
            ConnectionError::ConnectionClosed(close)
                if close.error_code == proto::TransportErrorCode::CONNECTION_REFUSED
        );
    }
    assert_eq!(server.stats().refused_handshakes, 2);
}

// Requirement: an attempt that is accepted after the endpoint gave up its socket fails at once, as
// nothing passes on what arrives for it.
#[tokio::test]
async fn accepting_on_an_endpoint_that_ended_fails() {
    let _guard = subscribe();
    let (server, faults) = faulty_endpoint();
    let address = server.local_addr().unwrap();
    let client = endpoint();
    let _connecting = client.connect(address, "localhost").unwrap();
    let incoming = soon(server.accept()).await.unwrap();
    faults.failing_receives.store(usize::MAX, Ordering::SeqCst);
    UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .send_to(b"datagram", address)
        .unwrap();
    assert!(soon(server.accept()).await.is_none());

    std::assert_matches!(
        soon(incoming.accept().unwrap()).await.unwrap_err(),
        ConnectionError::TransportError(_)
    );
    soon(server.wait_idle()).await;
}

// Requirement: a handle to a connection that has ended does not keep the socket of its endpoint.
#[tokio::test]
async fn an_ended_connection_releases_the_socket() {
    let _guard = subscribe();
    let endpoint = endpoint();
    let address = endpoint.local_addr().unwrap();
    let (client, server) = soon(connect_to_itself(&endpoint)).await;
    let _stream = client.open_uni().await.unwrap();
    endpoint.close(0u32.into(), b"");
    soon(endpoint.wait_idle()).await;
    drop(endpoint);
    soon(async {
        while UdpSocket::bind(address).is_err() {
            sleep(Duration::from_millis(1)).await;
        }
    })
    .await;
    drop((client, server));
}

// Requirement: whoever gives up the wait for the end of a stream leaves nothing behind, and takes
// nothing away from others who wait.
#[tokio::test]
async fn a_canceled_wait_for_a_stop_leaves_nothing() {
    let _guard = subscribe();
    let endpoint = endpoint();
    let (client, server) = soon(connect_to_itself(&endpoint)).await;
    let mut send = client.open_uni().await.unwrap();
    send.write_all(b"hello").await.unwrap();
    let mut recv = soon(server.accept_uni()).await.unwrap();
    let mut cx = Context::from_waker(Waker::noop());
    let [mut first, mut second, mut third] = [(); 3].map(|()| Box::pin(send.stopped()));
    for waiter in [&mut first, &mut second] {
        assert!(waiter.as_mut().poll(&mut cx).is_pending());
    }
    drop(first);
    assert_eq!(send.awaited_stops(), 1);
    drop(second);
    assert_eq!(send.awaited_stops(), 0);

    assert!(third.as_mut().poll(&mut cx).is_pending());
    let fourth = tokio::spawn(send.stopped());
    tokio::task::yield_now().await;
    drop(third);
    recv.stop(1u32.into()).unwrap();
    assert_eq!(soon(fourth).await.unwrap(), Ok(Some(1u32.into())));
    assert_eq!(send.awaited_stops(), 0);
}

/// The Tokio runtime with a clock that jumps when datagrams were late
#[derive(Debug)]
struct JumpingClock(Arc<Faults>);

impl crate::Runtime for JumpingClock {
    fn new_timer(&self, i: Instant) -> Pin<Box<dyn crate::AsyncTimer>> {
        TokioRuntime.new_timer(i)
    }

    fn spawn(&self, future: Pin<Box<dyn Future<Output = ()> + Send>>) {
        TokioRuntime.spawn(future);
    }

    fn wrap_udp_socket(&self, socket: UdpSocket) -> io::Result<Arc<dyn AsyncUdpSocket>> {
        Ok(Arc::new(FaultySocket {
            inner: TokioRuntime.wrap_udp_socket(socket)?,
            faults: self.0.clone(),
        }))
    }

    fn now(&self) -> Instant {
        let is_late = self.0.was_late.load(Ordering::SeqCst);
        Instant::now()
            + if is_late {
                Faults::DELAY
            } else {
                Duration::ZERO
            }
    }
}

// Requirement: a datagram has the time at which it was received, not that at which the endpoint
// began to look for datagrams. Here, the attempt to connect would be too old to be accepted.
#[tokio::test]
async fn datagrams_have_the_time_of_their_arrival() {
    let _guard = subscribe();
    let factory = EndpointFactory::new();
    let mut transport = TransportConfig::default();
    transport.max_idle_timeout(Some((Faults::DELAY / 2).try_into().unwrap()));
    let key = PrivateKeyDer::Pkcs8(factory.cert.signing_key.serialize_der().into());
    let mut config = tls::server_config(factory.cert.cert.der().clone(), key);
    config.transport_config(Arc::new(transport));
    let faults = Arc::new(Faults {
        late: true.into(),
        ..Faults::default()
    });
    let server = Endpoint::new(
        EndpointConfig::default(),
        Some(config),
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap(),
        Arc::new(JumpingClock(faults)),
    )
    .unwrap();
    let client = factory.endpoint();
    let _connecting = client
        .connect(server.local_addr().unwrap(), "localhost")
        .unwrap();
    soon(server.accept()).await.unwrap().accept().unwrap();
}

// Requirement: an endpoint wakes the task that polled its driver last, as each future does.
#[tokio::test]
async fn an_endpoint_wakes_the_last_task_that_polled() {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let handle = EndpointRef::new(
        TokioRuntime.wrap_udp_socket(socket).unwrap(),
        proto::Endpoint::new(Arc::new(EndpointConfig::default()), None, true, None),
        false,
        Arc::new(TokioRuntime),
    );
    let mut driver = EndpointDriver(handle.clone());
    let [(old, _), (new, new_wakes)] = [(); 2].map(|()| new_count_waker());
    for waker in [&old, &new] {
        let driver = Pin::new(&mut driver);
        assert!(driver.poll(&mut Context::from_waker(waker)).is_pending());
    }
    drop(handle);
    assert_eq!(new_wakes.wakes(), 1);
}
