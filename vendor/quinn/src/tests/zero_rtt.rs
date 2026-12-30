use std::{future::Future, pin::pin, task::Context, time::Duration};

use tokio::{join, time::sleep};
use tracing::info;

use super::{EndpointFactory, connect_to_itself, endpoint, new_count_waker, soon, subscribe};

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
    // Its data does not matter any more, as for `reset`.
    old_send.reset_at(1u32.into(), 3).unwrap();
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
