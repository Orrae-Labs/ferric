use std::{
    future::Future,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
    pin::Pin,
    sync::{Arc, atomic::Ordering},
    task::Context,
    time::{Duration, Instant},
};

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::time::sleep;
use tracing::info;

use super::{
    EndpointFactory, connect_to_itself, endpoint,
    faulty_socket::{Faults, FaultySocket, faulty_endpoint},
    new_count_waker, rt_basic, soon, subscribe,
};
use crate::{
    AsyncUdpSocket, ConnectionError, Endpoint, EndpointConfig, Runtime as _, TokioRuntime,
    TransportConfig,
    endpoint::{EndpointDriver, EndpointRef},
    tls,
};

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
    std::assert_matches!(conn.await, Err(ConnectionError::LocallyClosed));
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

/// The Tokio runtime with a clock that jumps when datagrams were late
#[derive(Debug)]
struct JumpingClock(Arc<Faults>);

impl crate::Runtime for JumpingClock {
    fn new_timer(&self, deadline: Instant) -> Pin<Box<dyn crate::AsyncTimer>> {
        TokioRuntime.new_timer(deadline)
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
