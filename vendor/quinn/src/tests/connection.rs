use std::{
    future::Future,
    net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket},
    pin::pin,
    sync::{Arc, atomic::Ordering},
    task::{Context, Waker},
    time::{Duration, Instant},
};

use proto::RandomConnectionIdGenerator;
use tokio::{join, time::sleep};
use tracing::{Instrument as _, error_span};

use super::{
    EndpointFactory, connect_to_itself, endpoint, faulty_socket::faulty_endpoint, rt_basic,
    rt_threaded, soon, subscribe,
};
use crate::{ConnectionError, Endpoint, tls};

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
        let connecting = client
            .connect_with(
                client_config,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1),
                "localhost",
            )
            .unwrap();
        std::assert_matches!(connecting.await, Err(ConnectionError::TimedOut));
    });
    let elapsed = start.elapsed();
    assert!(elapsed > IDLE_TIMEOUT && elapsed < 2 * IDLE_TIMEOUT);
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
            std::assert_matches!(e, ConnectionError::ConnectionClosed(_));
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
async fn two_datagram_readers() {
    let _guard = subscribe();
    let endpoint = endpoint();

    let (client, server) = connect_to_itself(&endpoint).await;

    let done = tokio::sync::Notify::new();
    let read = async || {
        let datagram = client.read_datagram().await.unwrap();
        done.notify_waiters();
        datagram
    };
    let (first, second, ()) = tokio::join!(read(), read(), async {
        server.send_datagram(b"one"[..].into()).unwrap();
        done.notified().await;
        server.send_datagram_wait(b"two"[..].into()).await.unwrap();
    });
    let mut received = [first, second];
    received.sort();
    assert_eq!(received, [&b"one"[..], b"two"]);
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
