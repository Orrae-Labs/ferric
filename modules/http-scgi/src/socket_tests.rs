//! Exchanges with an application on a real socket.

use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use ferric_core::config::{
    ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationValue,
};
use ferric_core::pipeline::{PipelineError, Stage, StageOutcome};
use ferric_http::{HttpContext, HttpResponse};
use ferric_observability::{CompositeEventSink, Event, EventSink, MetricAttributeValue};
use futures_util::stream::{self, StreamExt};
use http_body::Frame;
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, StreamBody};

use crate::stage::ScgiStage;

type ProxyBody = UnsyncBoxBody<Bytes, std::io::Error>;

fn accept(listener: &TcpListener) -> TcpStream {
    let (socket, _) = listener.accept().unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    socket
}

/// Reads the variables, which are one netstring.
fn read_variables(socket: &mut TcpStream) -> Vec<u8> {
    let mut length = 0;
    loop {
        let mut byte = [0];
        socket.read_exact(&mut byte).unwrap();
        match byte[0] {
            b':' => break,
            digit => length = length * 10 + usize::from(digit - b'0'),
        }
    }
    let mut variables = vec![0; length + 1];
    socket.read_exact(&mut variables).unwrap();
    variables
}

/// The context of `request` for the application at `address`.
fn context(address: std::net::SocketAddr, request: http::Request<ProxyBody>) -> HttpContext {
    context_for(format!("tcp://{address}"), request)
}

/// The context of `request` for the application with the URL `backend`.
fn context_for(backend: String, request: http::Request<ProxyBody>) -> HttpContext {
    let backend = ServerConfigurationValue::String(backend, None);
    let entry = ServerConfigurationDirectiveEntry {
        args: vec![backend],
        children: None,
        span: None,
    };
    let mut ctx = HttpContext::default();
    ctx.req = Some(request);
    ctx.configuration
        .add_layer(Arc::new(ServerConfigurationBlock {
            directives: Arc::new(std::iter::once(("scgi".to_string(), vec![entry])).collect()),
            ..Default::default()
        }));
    ctx
}

/// Sends `request` to the application at `address`.
#[expect(
    clippy::future_not_send,
    reason = "zincio futures belong to one thread-per-core runtime and never move between threads"
)]
async fn answer(
    address: std::net::SocketAddr,
    request: http::Request<ProxyBody>,
) -> Result<http::Response<ProxyBody>, PipelineError> {
    let mut ctx = context(address, request);
    ScgiStage.run(&mut ctx).await?;
    assert!(!ctx.waits_for_backend);
    match ctx.res.take() {
        Some(HttpResponse::Custom(response)) => Ok(response),
        Some(HttpResponse::BuiltinError(status, None)) => {
            Err(PipelineError::custom(format!("answered with a {status}")))
        }
        _ => panic!("the stage did not answer"),
    }
}

// Requirement: the timeout of a request can tell that Ferric waits for the application.
#[test]
fn a_silent_application_is_waited_for() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    run(async move {
        let request = http::Request::new(
            http_body_util::Empty::new()
                .map_err(|e| match e {})
                .boxed_unsync(),
        );
        let mut ctx = context(address, request);
        let time = Duration::from_millis(200);
        assert!(
            zincio::time::timeout(time, ScgiStage.run(&mut ctx))
                .await
                .is_err()
        );
        assert!(ctx.waits_for_backend);
    });
    drop(listener);
}

fn run<T: 'static>(future: impl Future<Output = T> + 'static) -> T {
    zincio::RuntimeBuilder::new()
        .enable_timer(true)
        .build()
        .unwrap()
        .block_on(async move {
            tokio::select! {
                output = future => output,
                () = zincio::time::sleep(Duration::from_secs(20)) => panic!("it takes too long"),
            }
        })
}

// Requirement: an application can tell an upload that breaks off from a complete one, before
// and after it has started to answer.
#[test]
fn an_upload_that_breaks_off_resets_the_connection() {
    for output in [None, Some("Status: 200\n\nfirst")] {
        for breaks_off in [true, false] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let application = std::thread::spawn(move || {
                let mut socket = accept(&listener);
                read_variables(&mut socket);
                let mut body = [0; 4];
                socket.read_exact(&mut body).unwrap();
                assert_eq!(&body, b"part");
                if let Some(output) = output {
                    socket.write_all(output.as_bytes()).unwrap();
                }
                if !breaks_off {
                    return None;
                }
                Some(socket.read(&mut body).map_err(|error| error.kind()))
            });
            let end = stream::once(async move {
                zincio::time::sleep(Duration::from_millis(300)).await;
                if breaks_off {
                    Err(std::io::Error::other("the client is gone"))
                } else {
                    Ok(Frame::data(Bytes::new()))
                }
            });
            let parts = stream::once(async { Ok(Frame::data(Bytes::from_static(b"part"))) });
            let parts = send_wrapper::SendWrapper::new(Box::pin(parts.chain(end)));
            let mut request = http::Request::new(StreamBody::new(parts).boxed_unsync());
            request
                .headers_mut()
                .insert(http::header::CONTENT_LENGTH, 100.into());
            let error = run(async move {
                match answer(address, request).await {
                    Ok(response) => response
                        .into_body()
                        .collect()
                        .await
                        .err()
                        .map(|error| error.to_string()),
                    Err(error) => Some(error.to_string()),
                }
            });
            let seen = application.join().unwrap();
            if breaks_off {
                let expected = if output.is_some() {
                    "the client is gone"
                } else {
                    "answered with a 400"
                };
                assert!(error.unwrap().contains(expected));
                assert_eq!(seen, Some(Err(ErrorKind::ConnectionReset)));
            } else {
                assert_eq!(error.is_none(), output.is_some(), "{error:?}");
            }
        }
    }
}

// Requirement: an application can also tell when the server gives a request up during its upload,
// before and after the application has started to answer. After the whole upload, the application
// gets the normal end.
#[test]
fn a_request_that_is_given_up_resets_the_connection_during_the_upload() {
    for output in [None, Some("Status: 200\n\nfirst")] {
        for is_complete in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let (started, has_started) = tokio::sync::oneshot::channel();
            let application = std::thread::spawn(move || {
                let mut socket = accept(&listener);
                read_variables(&mut socket);
                let mut body = [0; 4];
                socket.read_exact(&mut body).unwrap();
                if let Some(output) = output {
                    socket.write_all(output.as_bytes()).unwrap();
                }
                started.send(()).unwrap();
                socket.read(&mut body).map_err(|error| error.kind())
            });
            let start = stream::once(async { Ok(Frame::data(Bytes::from_static(b"part"))) });
            let (length, body) = if is_complete {
                (4, StreamBody::new(start).boxed_unsync())
            } else {
                let body = StreamBody::new(start.chain(stream::pending()));
                (100, body.boxed_unsync())
            };
            let mut request = http::Request::new(body);
            request
                .headers_mut()
                .insert(http::header::CONTENT_LENGTH, length.into());
            run(async move {
                let mut exchange = std::pin::pin!(async {
                    let mut body = answer(address, request).await.unwrap().into_body();
                    body.frame().await.unwrap().unwrap();
                    body.frame().await
                });
                tokio::select! {
                    _ = &mut exchange => panic!("the response does not end"),
                    started = has_started => started.unwrap(),
                }
                let pause = std::pin::pin!(zincio::time::sleep(Duration::from_millis(200)));
                tokio::select! {
                    _ = &mut exchange => panic!("the response does not end"),
                    () = pause => {}
                }
            });
            let expected = if is_complete {
                Ok(0)
            } else {
                Err(ErrorKind::ConnectionReset)
            };
            assert_eq!(application.join().unwrap(), expected, "{output:?}");
        }
    }
}

// Requirement: an application that does not read slows the client down, and gets everything
// once it reads.
#[test]
fn an_upload_waits_for_the_application() {
    const PART: usize = 64 * 1024;
    const PARTS: usize = 2048;
    /// More than the buffers of the sockets hold.
    const MAX_WAITING: usize = 32 * 1024 * 1024;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let taken = Arc::new(AtomicUsize::new(0));
    let application = std::thread::spawn({
        let taken = Arc::clone(&taken);
        move || {
            let mut socket = accept(&listener);
            read_variables(&mut socket);
            std::thread::sleep(Duration::from_secs(1));
            let waiting = taken.load(Ordering::Relaxed) * PART;
            let mut body = vec![0; PART * PARTS];
            socket.read_exact(&mut body).unwrap();
            socket.write_all(b"Status: 200\n\ncomplete").unwrap();
            waiting
        }
    });
    let parts = stream::iter(0..PARTS).map(move |_| {
        taken.fetch_add(1, Ordering::Relaxed);
        Ok(Frame::data(Bytes::from(vec![0; PART])))
    });
    let mut request = http::Request::new(StreamBody::new(parts).boxed_unsync());
    request
        .headers_mut()
        .insert(http::header::CONTENT_LENGTH, (PART * PARTS).into());
    let body = run(async move {
        let response = answer(address, request).await.unwrap();
        response.into_body().collect().await.unwrap().to_bytes()
    });
    assert_eq!(body, "complete");
    let waiting = application.join().unwrap();
    assert!(waiting < MAX_WAITING, "{waiting} bytes");
}

// Requirement: an application can answer without reading the upload.
#[test]
fn an_early_answer_arrives() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let application = std::thread::spawn(move || {
        let mut socket = accept(&listener);
        read_variables(&mut socket);
        socket
            .write_all(b"Status: 413\nContent-Length: 9\n\ntoo large")
            .unwrap();
        // Until the server closes the connection.
        while socket.read(&mut [0; 1000]).is_ok_and(|length| length > 0) {}
    });
    let parts = stream::iter(0..1000).then(|_| async {
        zincio::time::sleep(Duration::from_millis(10)).await;
        Ok(Frame::data(Bytes::from_static(&[0; 1000])))
    });
    let parts = send_wrapper::SendWrapper::new(Box::pin(parts));
    let mut request = http::Request::new(StreamBody::new(parts).boxed_unsync());
    request
        .headers_mut()
        .insert(http::header::CONTENT_LENGTH, 1_000_000.into());
    run(async move {
        let response = answer(address, request).await.unwrap();
        assert_eq!(response.status(), 413);
        let mut body = response.into_body();
        let frame = body.frame().await.unwrap().unwrap();
        assert_eq!(frame.into_data().unwrap(), "too large");
    });
    application.join().unwrap();
}

// Requirement: RFC 3875 section 4.1.2. The application gets the length of a body that the client
// sent without one.
#[test]
fn a_body_without_a_length_is_measured() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let application = std::thread::spawn(move || {
        let mut socket = accept(&listener);
        let variables = read_variables(&mut socket);
        let mut body = [0; 8];
        socket.read_exact(&mut body).unwrap();
        socket.write_all(b"Status: 200\n\n").unwrap();
        (variables, body)
    });
    let parts = [&b"1234"[..], b"5678"].map(|part| Ok(Frame::data(Bytes::from_static(part))));
    let request = http::Request::new(StreamBody::new(stream::iter(parts)).boxed_unsync());
    run(async move { answer(address, request).await.map(|_response| ()) }).unwrap();
    let (variables, body) = application.join().unwrap();
    assert!(variables.starts_with(b"CONTENT_LENGTH\x008\x00"));
    assert_eq!(&body, b"12345678");
}

/// The names and error types of the failures.
#[derive(Default)]
struct Failures(parking_lot::Mutex<Vec<String>>);

impl EventSink for Failures {
    fn emit(&self, event: Event) {
        if let Event::Metric(metric) = event
            && metric.name == "ferric.scgi.failures"
        {
            let is_type = |(name, _): &(&str, _)| *name == "error.type";
            let error_type = metric.attributes.into_iter().find(is_type);
            let Some((_, MetricAttributeValue::StaticStr(error_type))) = error_type else {
                panic!("the failure has no type");
            };
            self.0.lock().push(error_type.to_owned());
        }
    }
}

/// The status of the answer to a request for `backend`, and the counted failures.
fn outcome(backend: String) -> (u16, Vec<String>) {
    let failures = Arc::new(Failures::default());
    let sink = Arc::clone(&failures);
    let status = run(async move {
        let body = http_body_util::Empty::new().map_err(|never| match never {});
        let mut ctx = context_for(backend, http::Request::new(body.boxed_unsync()));
        ctx.events = CompositeEventSink::new(vec![sink as Arc<dyn EventSink>]);
        assert_eq!(ScgiStage.run(&mut ctx).await.unwrap(), StageOutcome::Stop);
        assert!(!ctx.waits_for_backend);
        match ctx.res.take() {
            Some(HttpResponse::BuiltinError(status, None)) => status,
            Some(HttpResponse::Custom(response)) => response.status().as_u16(),
            _ => panic!("the stage did not answer"),
        }
    });
    let failures = std::mem::take(&mut *failures.0.lock());
    (status, failures)
}

// Requirement: RFC 9110 section 15.6.3, a response that is not valid is a 502, and so is none at
// all.
#[test]
fn an_invalid_response_is_a_bad_gateway() {
    for (output, expected) in [
        ("Status: Not Found\n\nbody", 502),
        ("Status: 100\n\nbody", 502),
        ("Content-Length: x\n\nbody", 502),
        ("Content-Type: text/plain\n", 502),
        ("", 502),
        ("Status: 404 Not Found\n\nbody", 404),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let application = std::thread::spawn(move || {
            let mut socket = accept(&listener);
            read_variables(&mut socket);
            socket.write_all(output.as_bytes()).unwrap();
        });
        let (status, failures) = outcome(format!("tcp://{address}"));
        application.join().unwrap();
        assert_eq!(status, expected, "{output:?}");
        assert_eq!(failures.len(), usize::from(expected == 502), "{output:?}");
    }
}

// Requirement: each request that gets no response of the application is counted with the reason.
#[test]
fn every_failure_is_counted() {
    let closed = TcpListener::bind("127.0.0.1:0").unwrap();
    let refused = format!("tcp://{}", closed.local_addr().unwrap());
    drop(closed);

    let resetting = TcpListener::bind("127.0.0.1:0").unwrap();
    let resets = format!("tcp://{}", resetting.local_addr().unwrap());
    let application = std::thread::spawn(move || {
        // Unread data turns the end of the connection into a reset.
        let mut socket = accept(&resetting);
        socket.read_exact(&mut [0]).unwrap();
    });

    for (backend, status, error_type) in [
        (refused, 503, "service_unavailable"),
        (resets, 502, "no_response"),
        ("tcp://no-port".to_owned(), 500, "invalid_url"),
        ("http://127.0.0.1:1".to_owned(), 500, "invalid_url"),
    ] {
        let answer = outcome(backend.clone());
        assert_eq!(answer, (status, vec![error_type.to_owned()]), "{backend}");
    }
    application.join().unwrap();
}
