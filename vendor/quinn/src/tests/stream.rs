use std::{
    future::Future,
    pin::pin,
    sync::Arc,
    task::{Context, Waker},
    time::Duration,
};

use tokio::{join, time::timeout};
use tracing::{Instrument as _, error_span};

use super::{
    EndpointFactory, connect_to_itself, echo::gen_data, endpoint, endpoint_with_config,
    new_count_waker, soon, subscribe,
};
use crate::{ReadError, ReadToEndError, TransportConfig};

#[tokio::test]
async fn a_stream_that_ends_makes_room_for_another() {
    let _guard = subscribe();
    let mut cfg = TransportConfig::default();
    cfg.max_concurrent_uni_streams(1u32.into());
    let endpoint = endpoint_with_config(cfg);

    let (client, server) = connect_to_itself(&endpoint).await;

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
async fn a_stop_reaches_all_who_wait_for_it() {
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
        assert_eq!(stopped1.unwrap(), Ok(Some(42u32.into())));
        assert_eq!(stopped2, Ok(Some(42u32.into())));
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
async fn a_dropped_stream_ends_the_wait_for_a_stop() {
    let _guard = subscribe();
    let endpoint = endpoint();

    let (conn, _server_conn) = connect_to_itself(&endpoint).await;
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
    assert_eq!(stopped.await, Ok(Ok(None)));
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
                assert!(read_fut.as_mut().poll(&mut cx).is_pending());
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

/// Data is read in order and up to a limit, which what was read before does not count for.
#[tokio::test]
async fn read_to_end_within_limit() {
    let _guard = subscribe();
    let endpoint = endpoint();
    let (client, server) = connect_to_itself(&endpoint).await;
    let data = gen_data(100_000, 7);
    let rest = data.len() - 10;
    for (limit, expected) in [
        (rest, Ok(data[10..].to_vec())),
        (rest - 1, Err(ReadToEndError::TooLong)),
    ] {
        let mut send = client.open_uni().await.unwrap();
        send.write_all(&data).await.unwrap();
        send.finish().unwrap();
        let mut recv = server.accept_uni().await.unwrap();
        recv.read_exact(&mut [0; 10]).await.unwrap();
        let unordered = recv.read_chunk(usize::MAX, false).await;
        assert_eq!(unordered, Err(ReadError::IllegalOrderedRead));
        assert_eq!(recv.read_to_end(limit).await, expected);
    }
}
