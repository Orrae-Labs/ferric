//! Exchanges with an application on a real socket.

use std::collections::HashMap;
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
use ferric_http::credentials::AcceptedCredentials;
use ferric_http::{HttpContext, HttpFileContext, HttpResponse};
use ferric_observability::{CompositeEventSink, Event, EventSink};
use futures_util::stream::{self, StreamExt};
use http_body::Frame;
use http_body_util::{BodyExt, StreamBody};

use super::{FcgiFileStage, FcgiPassStage};
use crate::ProxyBody;
use crate::client::FcgiClient;

const BEGIN_REQUEST: u8 = 1;
const ABORT_REQUEST: u8 = 2;
const END_REQUEST: u8 = 3;
const PARAMS: u8 = 4;
const STDIN: u8 = 5;
const STDOUT: u8 = 6;
const STDERR: u8 = 7;

/// An application's side of a connection.
struct Application {
    socket: TcpStream,
    /// The ID of the last request that has begun.
    request_id: [u8; 2],
}

impl Application {
    fn accept(listener: &TcpListener) -> Self {
        let (socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        Self {
            socket,
            request_id: [0; 2],
        }
    }

    /// Reads a record, or returns `None` at the end of the connection.
    fn read(&mut self) -> Option<(u8, Vec<u8>)> {
        let mut header = [0; 8];
        match self.socket.read_exact(&mut header) {
            Ok(()) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset
                ) =>
            {
                return None;
            }
            Err(error) => panic!("{error}"),
        }
        let length = usize::from(u16::from_be_bytes([header[4], header[5]]));
        let mut content = vec![0; length + usize::from(header[6])];
        self.socket.read_exact(&mut content).unwrap();
        content.truncate(length);
        if header[1] == BEGIN_REQUEST {
            self.request_id = [header[2], header[3]];
        }
        Some((header[1], content))
    }

    /// Reads the variables of the next request, or returns `None` at the end of the connection.
    fn read_params(&mut self) -> Option<Vec<u8>> {
        assert_eq!(self.read()?.0, BEGIN_REQUEST);
        let mut params = Vec::new();
        loop {
            let (kind, content) = self.read().unwrap();
            assert_eq!(kind, PARAMS);
            if content.is_empty() {
                return Some(params);
            }
            params.extend(content);
        }
    }

    /// Reads the body to its end.
    fn read_body(&mut self) -> Vec<u8> {
        let mut body = Vec::new();
        loop {
            let (kind, content) = self.read().unwrap();
            assert_eq!(kind, STDIN);
            if content.is_empty() {
                return body;
            }
            body.extend(content);
        }
    }

    fn send(&mut self, kind: u8, content: &[u8]) {
        self.send_for(self.request_id, kind, content);
    }

    fn send_for(&mut self, request_id: [u8; 2], kind: u8, content: &[u8]) {
        let record = record(request_id, kind, content);
        self.socket.write_all(&record).unwrap();
    }

    fn end_request(&mut self) {
        self.socket.write_all(&self.end_of_request()).unwrap();
    }

    /// Sends the whole response in one write, which works even if the server closes the connection
    /// when it has seen the start.
    fn respond(&mut self, output: &[u8]) {
        let mut records = record(self.request_id, STDOUT, output);
        records.extend(self.end_of_request());
        self.socket.write_all(&records).unwrap();
    }

    /// The records after the output. They are sent in one write, because a server that has only
    /// got the first can take the connection for busy.
    fn end_of_request(&self) -> Vec<u8> {
        let mut records = record(self.request_id, STDOUT, &[]);
        records.extend(record(self.request_id, END_REQUEST, &[0; 8]));
        records
    }
}

fn record(request_id: [u8; 2], kind: u8, content: &[u8]) -> Vec<u8> {
    let [high, low] = u16::try_from(content.len()).unwrap().to_be_bytes();
    let [id_1, id_0] = request_id;
    [&[1, kind, id_1, id_0, high, low, 0, 0], content].concat()
}

fn block(
    name: &str,
    args: Vec<ServerConfigurationValue>,
    children: Option<ServerConfigurationBlock>,
) -> ServerConfigurationBlock {
    let entry = ServerConfigurationDirectiveEntry {
        args,
        children,
        span: None,
    };
    ServerConfigurationBlock {
        directives: Arc::new(std::iter::once((name.to_string(), vec![entry])).collect()),
        ..Default::default()
    }
}

/// The server, with the application at the address of `listener`.
struct Server {
    stage: FcgiPassStage,
    configuration: Arc<ServerConfigurationBlock>,
}

impl Server {
    fn new(listener: &TcpListener) -> Self {
        let backend = format!("tcp://{}", listener.local_addr().unwrap());
        let keepalive = block("keepalive", Vec::new(), None);
        let backend = ServerConfigurationValue::String(backend, None);
        Self {
            stage: FcgiPassStage::new(Arc::new(FcgiClient::new(None))),
            configuration: Arc::new(block("fcgi", vec![backend], Some(keepalive))),
        }
    }

    #[expect(
        clippy::future_not_send,
        reason = "zincio futures belong to one thread-per-core runtime and never move between threads"
    )]
    async fn answer(
        &self,
        request: http::Request<ProxyBody>,
    ) -> Result<http::Response<ProxyBody>, PipelineError> {
        let mut ctx = HttpContext::default();
        ctx.req = Some(request);
        ctx.configuration.add_layer(Arc::clone(&self.configuration));
        self.stage.run(&mut ctx).await?;
        assert!(!ctx.waits_for_backend);
        match ctx.res.take() {
            Some(HttpResponse::Custom(response)) => Ok(response),
            Some(HttpResponse::BuiltinError(status, None)) => {
                Err(PipelineError::custom(format!("answered with a {status}")))
            }
            _ => panic!("the stage did not answer"),
        }
    }
}

fn application_response(ctx: &mut HttpContext) -> http::Response<ProxyBody> {
    let Some(HttpResponse::Custom(response)) = ctx.res.take() else {
        panic!("the application did not answer");
    };
    response
}

/// Reads the response to its end. Before that, the application can still be sending, and fails if
/// the server closes the connection.
async fn finish_response(ctx: &mut HttpContext) {
    let body = application_response(ctx).into_body();
    body.collect().await.unwrap();
}

// Requirement: the timeout of a request can tell that Ferric waits for the application.
#[test]
fn a_silent_application_is_waited_for() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let server = Server::new(&listener);
    run(async move {
        let mut ctx = HttpContext::default();
        ctx.req = Some(upload(Vec::new()));
        ctx.configuration
            .add_layer(Arc::clone(&server.configuration));
        let time = Duration::from_millis(200);
        let result = zincio::time::timeout(time, server.stage.run(&mut ctx)).await;
        assert!(result.is_err());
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

/// A request that announces a body of `length` bytes.
fn request(length: usize, body: ProxyBody) -> http::Request<ProxyBody> {
    let mut request = http::Request::new(body);
    request
        .headers_mut()
        .insert(http::header::CONTENT_LENGTH, length.into());
    request
}

fn upload(parts: Vec<Result<&'static [u8], std::io::Error>>) -> http::Request<ProxyBody> {
    let length = parts.iter().flatten().map(|part| part.len()).sum();
    let frames = parts
        .into_iter()
        .map(|part| part.map(|data| Frame::data(Bytes::from_static(data))));
    request(length, StreamBody::new(stream::iter(frames)).boxed_unsync())
}

// Requirement: an application that does not read slows the client down, and does not make the
// server keep the upload in memory.
#[test]
fn an_upload_waits_for_the_application() {
    const PART: usize = 64 * 1024;
    const PARTS: usize = 2048;
    /// More than the buffers of the sockets hold.
    const MAX_WAITING: usize = 32 * 1024 * 1024;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let server = Server::new(&listener);
    let taken = Arc::new(AtomicUsize::new(0));
    let application = std::thread::spawn({
        let taken = Arc::clone(&taken);
        move || {
            let mut application = Application::accept(&listener);
            application.read_params().unwrap();
            std::thread::sleep(Duration::from_secs(1));
            let waiting = taken.load(Ordering::Relaxed) * PART;
            let received = application.read_body().len();
            application.send(STDOUT, b"Status: 200\n\n");
            application.end_request();
            (waiting, received)
        }
    });
    let parts = stream::iter(0..PARTS).map(move |_| {
        taken.fetch_add(1, Ordering::Relaxed);
        Ok(Frame::data(Bytes::from(vec![0; PART])))
    });
    let request = request(PART * PARTS, StreamBody::new(parts).boxed_unsync());
    run(async move {
        let response = server.answer(request).await.unwrap();
        response.into_body().collect().await.unwrap();
    });
    let (waiting, received) = application.join().unwrap();
    assert_eq!(received, PART * PARTS);
    assert!(waiting < MAX_WAITING, "{waiting} bytes");
}

// Requirement: a slow client gets the whole response.
#[test]
fn a_response_waits_for_the_client() {
    const PARTS: usize = 1000;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let server = Server::new(&listener);
    let application = std::thread::spawn(move || {
        let mut application = Application::accept(&listener);
        application.read_params().unwrap();
        application.read_body();
        application.send(STDOUT, b"Status: 200\n\n");
        for _ in 0..PARTS {
            application.send(STDOUT, &vec![b'x'; 60_000]);
        }
        application.end_request();
    });
    let length = run(async move {
        let mut body = server.answer(upload(Vec::new())).await.unwrap().into_body();
        zincio::time::sleep(Duration::from_millis(500)).await;
        let mut length = 0;
        while let Some(frame) = body.frame().await {
            length += frame.unwrap().into_data().unwrap().len();
        }
        length
    });
    application.join().unwrap();
    assert_eq!(length, PARTS * 60_000);
}

// Requirement: when the application dies, the request fails at once, and a response that has
// started is cut off visibly.
#[test]
fn an_application_that_dies_ends_the_request() {
    for output in [None, Some("Status: 200\n\nfirst")] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server = Server::new(&listener);
        let application = std::thread::spawn(move || {
            let mut application = Application::accept(&listener);
            application.read_params().unwrap();
            application.read_body();
            if let Some(output) = output {
                application.send(STDOUT, output.as_bytes());
            }
        });
        let result = run(async move {
            let response = server.answer(upload(Vec::new())).await;
            match response {
                Ok(response) => Ok(response.into_body().collect().await.is_err()),
                Err(error) => Err(error),
            }
        });
        application.join().unwrap();
        match (output, result) {
            (None, Err(_)) | (Some(_), Ok(true)) => {}
            (_, result) => panic!("{output:?}: {result:?}"),
        }
    }
}

// Requirement: an application can answer and leave without reading the upload.
#[test]
fn an_early_answer_arrives() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let server = Server::new(&listener);
    let application = std::thread::spawn(move || {
        let mut application = Application::accept(&listener);
        application.read_params().unwrap();
        application.send(STDOUT, b"Status: 413\n\ntoo large");
        application.end_request();
        // Until the server closes the connection, which can't take another request.
        while application.read().is_some() {}
    });
    let parts = stream::iter(0..1000).then(|_| async {
        zincio::time::sleep(Duration::from_millis(10)).await;
        Ok(Frame::data(Bytes::from_static(&[0; 1000])))
    });
    let parts = send_wrapper::SendWrapper::new(Box::pin(parts));
    let request = request(1_000_000, StreamBody::new(parts).boxed_unsync());
    let body = run(async move {
        let response = server.answer(request).await.unwrap();
        assert_eq!(response.status(), 413);
        response.into_body().collect().await.unwrap().to_bytes()
    });
    assert_eq!(body, "too large");
    application.join().unwrap();
}

/// Collects the messages of the log.
#[derive(Default)]
struct Log {
    messages: parking_lot::Mutex<Vec<String>>,
}

impl Log {
    fn count(&self, text: &str) -> usize {
        let messages = self.messages.lock();
        messages
            .iter()
            .map(|message| message.matches(text).count())
            .sum()
    }
}

impl EventSink for Log {
    fn emit(&self, event: Event) {
        if let Event::Log(log) = event {
            self.messages.lock().push(log.message);
        }
    }
}

// Requirement: an application can write to stderr as much as it likes before it answers, and the
// log has it even if no answer comes.
#[test]
fn error_output_does_not_wait_for_an_answer() {
    const RECORDS: usize = 200;

    for output in [Some("Status: 200\n\nbody"), None] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server = Server::new(&listener);
        let application = std::thread::spawn(move || {
            let mut application = Application::accept(&listener);
            application.read_params().unwrap();
            application.read_body();
            for _ in 0..RECORDS {
                application.send(STDERR, b"warning");
            }
            if let Some(output) = output {
                application.send(STDOUT, output.as_bytes());
                application.end_request();
            }
        });
        let log = Arc::new(Log::default());
        let mut ctx = HttpContext::default();
        ctx.events = CompositeEventSink::new(vec![Arc::clone(&log) as Arc<dyn EventSink>]);
        ctx.req = Some(upload(Vec::new()));
        ctx.configuration
            .add_layer(Arc::clone(&server.configuration));
        let output_log = Arc::clone(&log);
        let is_answered = run(async move {
            let result = server.stage.run(&mut ctx).await;
            // The log gets the output in the background.
            while output_log.count("warning") < RECORDS {
                zincio::time::sleep(Duration::from_millis(10)).await;
            }
            result.unwrap();
            if matches!(ctx.res, Some(HttpResponse::BuiltinError(502, None))) {
                return false;
            }
            finish_response(&mut ctx).await;
            true
        });
        application.join().unwrap();
        assert_eq!(is_answered, output.is_some());
        assert_eq!(log.count("warning"), RECORDS, "{output:?}");
    }
}

// Requirement: an application can tell an upload that breaks off from a complete one, before
// and after it has started to answer, and the connection takes no other request.
#[test]
fn an_upload_that_breaks_off_is_aborted() {
    for output in [None, Some("Status: 200\n\nfirst")] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server = Server::new(&listener);
        let application = std::thread::spawn(move || {
            let mut application = Application::accept(&listener);
            application.read_params().unwrap();
            assert_eq!(application.read(), Some((STDIN, b"part".to_vec())));
            if let Some(output) = output {
                application.send(STDOUT, output.as_bytes());
            }
            assert_eq!(application.read(), Some((ABORT_REQUEST, Vec::new())));
            assert_eq!(application.read(), None);

            let mut application = Application::accept(&listener);
            application.read_params().unwrap();
            assert_eq!(application.read_body(), b"complete");
            application.send(STDOUT, b"Status: 200\n\nsecond");
            application.end_request();
        });
        let parts = stream::once(async { Ok(Frame::data(Bytes::from_static(b"part"))) }).chain(
            stream::once(async {
                zincio::time::sleep(Duration::from_millis(300)).await;
                Err(std::io::Error::other("the client is gone"))
            }),
        );
        let parts = send_wrapper::SendWrapper::new(Box::pin(parts));
        let request = request(100, StreamBody::new(parts).boxed_unsync());
        run(async move {
            match server.answer(request).await {
                Ok(response) => assert!(response.into_body().collect().await.is_err()),
                Err(error) => assert!(error.to_string().contains("answered with a 400"), "{error}"),
            }
            let response = server.answer(upload(vec![Ok(b"complete")])).await.unwrap();
            let body = response.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(body, "second");
        });
        application.join().unwrap();
    }
}

// Requirement: `keepalive` uses a connection again once the application is done with a request,
// also when the server does not read the response to its end.
#[test]
fn a_connection_is_used_again_after_a_complete_response() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let server = Server::new(&listener);
    let application = std::thread::spawn(move || {
        let mut application = Application::accept(&listener);
        for head in ["Status: 200", "Content-Length: 4", "Status: 204"] {
            application.read_params().unwrap();
            application.read_body();
            application.send(STDOUT, format!("{head}\n\n").as_bytes());
            if head != "Status: 204" {
                application.send(STDOUT, b"body");
            }
            application.end_request();
        }
        application.read_params().is_some()
    });
    run(async move {
        for reads_to_end in [true, false, false] {
            let response = server.answer(upload(Vec::new())).await.unwrap();
            let status = response.status();
            let mut body = response.into_body();
            if reads_to_end {
                assert_eq!(body.collect().await.unwrap().to_bytes(), "body");
            } else if status == 200 {
                let frame = body.frame().await.unwrap().unwrap();
                assert_eq!(frame.into_data().unwrap(), "body");
            }
            // The application needs a moment to end the request.
            zincio::time::sleep(Duration::from_millis(200)).await;
        }
    });
    assert!(!application.join().unwrap());
}

// Requirement: whatever an application sends between two requests belongs to neither of them, so
// the connection is not used again. This also applies to a part of a record.
#[test]
fn output_between_requests_closes_the_connection() {
    let record = [&[1, STDOUT, 0, 1, 0, 5, 0, 0], &b"stray"[..]].concat();
    for stray in [&record[..], &record[..10], &record[..1]] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server = Server::new(&listener);
        let stray = stray.to_vec();
        let application = std::thread::spawn(move || {
            let mut application = Application::accept(&listener);
            for (body, stray) in [(b"first", &stray[..]), (b"other", &[])] {
                application.read_params().unwrap();
                application.read_body();
                application.send(STDOUT, &[b"Status: 200\n\n", &body[..]].concat());
                application.end_request();
                if stray.is_empty() {
                    continue;
                }
                application.socket.write_all(stray).unwrap();
                assert_eq!(application.read(), None);
                application = Application::accept(&listener);
            }
        });
        run(async move {
            for expected in ["first", "other"] {
                let response = server.answer(upload(Vec::new())).await.unwrap();
                let body = response.into_body().collect().await.unwrap().to_bytes();
                assert_eq!(body, expected);
                zincio::time::sleep(Duration::from_millis(200)).await;
            }
        });
        application.join().unwrap();
    }
}

// Requirement: output for the previous request that arrives during the next one is not a part of
// the response. FastCGI section 3.3: records belong to the request with their ID.
#[test]
fn late_output_does_not_reach_the_next_request() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let server = Server::new(&listener);
    let application = std::thread::spawn(move || {
        let mut application = Application::accept(&listener);
        for body in ["first", "second", "third"] {
            let previous = application.request_id;
            application.read_params().unwrap();
            application.read_body();
            if previous != [0; 2] {
                application.send_for(previous, STDOUT, b"Status: 200\n\nlate");
            }
            application.send(STDOUT, format!("Status: 200\n\n{body}").as_bytes());
            application.end_request();
        }
    });
    run(async move {
        for expected in ["first", "second", "third"] {
            let response = server.answer(upload(Vec::new())).await.unwrap();
            let body = response.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(body, expected);
            zincio::time::sleep(Duration::from_millis(200)).await;
        }
    });
    application.join().unwrap();
}

// Requirement: an application that does not answer with the ID of the request gets a clear error
// instead of a request that never ends.
#[test]
fn an_answer_with_a_wrong_id_is_an_error() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let server = Server::new(&listener);
    let application = std::thread::spawn(move || {
        let mut application = Application::accept(&listener);
        for _ in 0..2 {
            application.read_params().unwrap();
            application.read_body();
            application.request_id = [0, 1];
            application.send(STDOUT, b"Status: 200\n\n");
            application.end_request();
        }
        assert_eq!(application.read(), None);
    });
    run(async move {
        let response = server.answer(upload(Vec::new())).await.unwrap();
        response.into_body().collect().await.unwrap();
        zincio::time::sleep(Duration::from_millis(200)).await;
        let error = server.answer(upload(Vec::new())).await.unwrap_err();
        assert!(error.to_string().contains("answered with a 502"), "{error}");
    });
    application.join().unwrap();
}

/// What an application does with the second request on a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Closes {
    /// Closes the connection before it gets the request.
    WhileIdle,
    /// Closes the connection after it has read the variables.
    Unanswered,
    /// Closes the connection after a part of a response.
    Answering,
}

// Requirement: RFC 9110 section 9.2.2. A request goes to a new connection if the application
// closed the idle one before the request arrived. A request that the application may have seen is
// sent again only if its method is idempotent, and never after a part of a response or the body.
#[test]
fn a_request_survives_a_closed_idle_connection() {
    for (closes, method, content, is_repeated) in [
        (Closes::WhileIdle, http::Method::GET, "", true),
        (Closes::WhileIdle, http::Method::POST, "body", true),
        (Closes::Unanswered, http::Method::GET, "", true),
        (Closes::Unanswered, http::Method::PUT, "", true),
        (Closes::Unanswered, http::Method::PUT, "body", false),
        (Closes::Unanswered, http::Method::POST, "", false),
        (Closes::Answering, http::Method::GET, "", false),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server = Server::new(&listener);
        let application = std::thread::spawn(move || {
            let mut application = Application::accept(&listener);
            application.read_params().unwrap();
            application.read_body();
            application.send(STDOUT, b"Status: 200\n\nfirst");
            application.end_request();
            if closes != Closes::WhileIdle {
                application.read_params().unwrap();
                application.read_body();
            }
            if closes == Closes::Answering {
                application.send(STDOUT, b"Status");
            }
            drop(application);

            listener.set_nonblocking(!is_repeated).unwrap();
            if !is_repeated {
                std::thread::sleep(Duration::from_millis(500));
                assert_eq!(listener.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
                return;
            }
            let mut application = Application::accept(&listener);
            application.read_params().unwrap();
            assert_eq!(application.read_body(), content.as_bytes());
            application.send(STDOUT, b"Status: 200\n\nsecond");
            application.end_request();
        });
        let mut second = upload(if content.is_empty() {
            Vec::new()
        } else {
            vec![Ok(content.as_bytes())]
        });
        *second.method_mut() = method.clone();
        let result = run(async move {
            let response = server.answer(upload(Vec::new())).await.unwrap();
            response.into_body().collect().await.unwrap();
            // The runtime does not get to see that the application closes the connection.
            std::thread::sleep(Duration::from_millis(200));
            let response = server.answer(second).await.ok()?;
            Some(response.into_body().collect().await.unwrap().to_bytes())
        });
        application.join().unwrap();
        let expected = is_repeated.then(|| Bytes::from_static(b"second"));
        assert_eq!(result, expected, "{closes:?} {method} {content:?}");
    }
}

// Requirement: a request is repeated only once.
#[test]
fn an_application_that_always_closes_gets_a_request_twice() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let server = Server::new(&listener);
    let application = std::thread::spawn(move || {
        let mut application = Application::accept(&listener);
        application.read_params().unwrap();
        application.read_body();
        application.send(STDOUT, b"Status: 200\n\n");
        application.end_request();
        application.read_params().unwrap();
        drop(application);
        Application::accept(&listener).read_params().unwrap();
        std::thread::sleep(Duration::from_millis(500));
        listener.set_nonblocking(true).unwrap();
        listener.accept().unwrap_err().kind()
    });
    run(async move {
        let response = server.answer(upload(Vec::new())).await.unwrap();
        response.into_body().collect().await.unwrap();
        zincio::time::sleep(Duration::from_millis(200)).await;
        let error = server.answer(upload(Vec::new())).await.unwrap_err();
        assert!(error.to_string().contains("answered with a 502"), "{error}");
    });
    assert_eq!(application.join().unwrap(), ErrorKind::WouldBlock);
}

// Requirement: when the client is gone, the application is told to stop, and what it still
// sends is never the answer to another request.
#[test]
fn an_abandoned_request_closes_its_connection() {
    for output in [None, Some("Status: 200\n\nfirst")] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server = Server::new(&listener);
        let (started, has_started) = tokio::sync::oneshot::channel();
        let application = std::thread::spawn(move || {
            let mut application = Application::accept(&listener);
            application.read_params().unwrap();
            application.read_body();
            if let Some(output) = output {
                application.send(STDOUT, output.as_bytes());
            }
            started.send(()).unwrap();
            assert_eq!(application.read(), None);

            let mut application = Application::accept(&listener);
            application.read_params().unwrap();
            application.read_body();
            application.send(STDOUT, b"Status: 200\n\nsecond");
            application.end_request();
        });
        run(async move {
            if output.is_some() {
                let response = server.answer(upload(Vec::new())).await.unwrap();
                let mut body = response.into_body();
                let frame = body.frame().await.unwrap().unwrap();
                assert_eq!(frame.into_data().unwrap(), "first");
            } else {
                tokio::select! {
                    _ = server.answer(upload(Vec::new())) => panic!("there is no answer"),
                    started = has_started => started.unwrap(),
                }
            }
            let response = server.answer(upload(Vec::new())).await.unwrap();
            let body = response.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(body, "second");
        });
        application.join().unwrap();
    }
}

// Requirement: RFC 3875 section 4.1.2. The application gets the length of a body, and no length if
// there is no body. A body that is too long to find that out, or that breaks off, never reaches it.
#[test]
fn a_body_without_a_length_is_measured() {
    let too_long = || vec![Ok(&b"12345"[..]), Ok(&b"6789"[..])];
    for (parts, expected) in [
        (vec![Ok(&b"1234"[..]), Ok(&b"5678"[..])], Ok("12345678")),
        (vec![], Ok("")),
        (too_long(), Err(411)),
        (
            vec![Ok(&b"1234"[..]), Err(std::io::Error::other("broken"))],
            Err(400),
        ),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut server = Server::new(&listener);
        let backend = format!("tcp://{}", listener.local_addr().unwrap());
        let limit = block(
            "request_buffer",
            vec![ServerConfigurationValue::Number(8, None)],
            None,
        );
        let backend = ServerConfigurationValue::String(backend, None);
        server.configuration = Arc::new(block("fcgi", vec![backend], Some(limit)));

        let mut request = upload(parts);
        request.headers_mut().remove(http::header::CONTENT_LENGTH);
        request.headers_mut().insert(
            http::header::TRANSFER_ENCODING,
            http::HeaderValue::from_static("chunked"),
        );
        let mut ctx = HttpContext::default();
        ctx.req = Some(request);
        ctx.configuration
            .add_layer(Arc::clone(&server.configuration));
        let Ok(content) = expected else {
            let response = run(async move {
                server.stage.run(&mut ctx).await.unwrap();
                ctx.res.take()
            });
            let Some(HttpResponse::BuiltinError(status, None)) = response else {
                panic!("the server did not refuse the request");
            };
            assert_eq!(Err(status), expected);
            listener.set_nonblocking(true).unwrap();
            assert_eq!(listener.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
            continue;
        };
        let application = std::thread::spawn(move || {
            let mut application = Application::accept(&listener);
            let params = application.read_params().unwrap();
            let body = application.read_body();
            application.send(STDOUT, b"Status: 200\n\n");
            application.end_request();
            (decode_variables(&params), body)
        });
        run(async move {
            server.stage.run(&mut ctx).await.unwrap();
            finish_response(&mut ctx).await;
        });
        let (variables, body) = application.join().unwrap();
        assert_eq!(body, content.as_bytes());
        let length = variables.get("CONTENT_LENGTH").map(String::as_str);
        assert_eq!(length, (!content.is_empty()).then_some("8"));
        let has_encoding = variables
            .keys()
            .any(|name| name.contains("TRANSFER_ENCODING"));
        assert!(!has_encoding, "{variables:?}");
    }
}

/// Takes a length of the `FastCGI` parameters, which has four bytes if the first bit is set.
fn take_length(params: &mut &[u8]) -> usize {
    let (length, rest) = match **params {
        [short @ 0..=127, ref rest @ ..] => (u32::from(short), rest),
        [a, b, c, d, ref rest @ ..] => (u32::from_be_bytes([a & 127, b, c, d]), rest),
        _ => panic!("the parameters end in a length"),
    };
    *params = rest;
    usize::try_from(length).unwrap()
}

fn decode_variables(mut params: &[u8]) -> HashMap<String, String> {
    let mut variables = HashMap::new();
    while !params.is_empty() {
        let lengths = [take_length(&mut params), take_length(&mut params)];
        let [name, value] = lengths.map(|length| {
            let (text, rest) = params.split_at(length);
            params = rest;
            String::from_utf8(text.to_vec()).unwrap()
        });
        assert_eq!(variables.insert(name, value), None);
    }
    variables
}

/// How the application gets a request.
#[derive(Clone, Copy, Debug)]
enum Sent {
    /// `pass true`, for a request with this path.
    Pass(&'static str),
    /// `pass false`, for the file `/srv/app/index.php` with this path info.
    Script(Option<&'static str>),
}

/// Runs the stage for a request that `prepare` has changed, and returns the variables that the
/// application received.
fn variables_sent(
    sent: Sent,
    nested: (&str, Vec<ServerConfigurationValue>),
    prepare: impl FnOnce(&mut HttpContext),
) -> HashMap<String, String> {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let backend = format!("tcp://{}", listener.local_addr().unwrap());
    let application = std::thread::spawn(move || {
        let mut application = Application::accept(&listener);
        let params = application.read_params().unwrap();
        application.read_body();
        application.send(STDOUT, b"Status: 200\n\n");
        application.end_request();
        params
    });

    let (name, args) = nested;
    let mut nested = block(name, args, None);
    let directives = Arc::make_mut(&mut nested.directives);
    if let Sent::Script(_) = sent {
        for (name, value) in [
            ("pass", ServerConfigurationValue::Boolean(false, None)),
            (
                "extension",
                ServerConfigurationValue::String(".php".to_owned(), None),
            ),
        ] {
            directives.extend(Arc::unwrap_or_clone(
                block(name, vec![value], None).directives,
            ));
        }
    }
    let backend = ServerConfigurationValue::String(backend, None);
    let mut http = HttpContext::default();
    let mut request = upload(Vec::new());
    if let Sent::Pass(path) = sent {
        *request.uri_mut() = path.parse().unwrap();
    }
    http.req = Some(request);
    http.configuration
        .add_layer(Arc::new(block("fcgi", vec![backend], Some(nested))));
    prepare(&mut http);

    let client = Arc::new(FcgiClient::new(None));
    run(async move {
        match sent {
            Sent::Pass(_) => {
                FcgiPassStage::new(client).run(&mut http).await.unwrap();
                finish_response(&mut http).await;
            }
            Sent::Script(path_info) => {
                let mut ctx = HttpFileContext::default();
                ctx.http = http;
                ctx.file_root = "/srv/app".into();
                ctx.file_path = "/srv/app/index.php".into();
                ctx.path_info = path_info.map(str::to_owned);
                FcgiFileStage::new(client).run(&mut ctx).await.unwrap();
                finish_response(&mut ctx.http).await;
            }
        }
    });

    decode_variables(&application.join().unwrap())
}

// Requirement: RFC 3875 section 4.1.18, the application does not get the password that Ferric
// checked itself, unless `pass_authorization` asks for it. `AUTH_TYPE` and `REMOTE_USER` name the
// user.
#[test]
fn a_checked_password_does_not_reach_the_application() {
    let password = "Basic YTpi";
    for sent in [Sent::Pass("/"), Sent::Script(None)] {
        for (is_checked, passes, expected) in [
            (true, false, None),
            (true, true, Some(password)),
            (false, false, Some(password)),
        ] {
            let passes = vec![ServerConfigurationValue::Boolean(passes, None)];
            let variables = variables_sent(sent, ("pass_authorization", passes), |ctx| {
                for name in ["authorization", "proxy-authorization"] {
                    let headers = ctx.req.as_mut().unwrap().headers_mut();
                    headers.insert(name, password.parse().unwrap());
                }
                if is_checked {
                    ctx.auth_user = Some("alice".to_owned());
                    ctx.insert::<AcceptedCredentials>(http::header::AUTHORIZATION);
                }
            });
            let value = |name: &str| variables.get(name).map(String::as_str);
            assert_eq!(value("HTTP_AUTHORIZATION"), expected, "{sent:?}");
            assert_eq!(value("HTTP_PROXY_AUTHORIZATION"), None, "{sent:?}");
            assert_eq!(value("AUTH_TYPE"), is_checked.then_some("Basic"));
            assert_eq!(value("REMOTE_USER"), is_checked.then_some("alice"));
        }
    }
}

// Requirement: RFC 9110 section 7.6.1, the headers for the connection between the client and Ferric
// go no further. A header with a similar name is not one of them.
#[test]
fn connection_headers_do_not_reach_the_application() {
    for sent in [Sent::Pass("/"), Sent::Script(None)] {
        let mut names: Vec<String> = variables_sent(sent, ("keepalive", Vec::new()), |ctx| {
            for (name, value) in [
                ("connection", "keep-alive, upgrade"),
                ("keep-alive", "timeout=5"),
                ("proxy-connection", "keep-alive"),
                ("te", "trailers"),
                ("trailer", "x-digest"),
                ("upgrade", "websocket"),
                ("upgrade-insecure-requests", "1"),
            ] {
                let headers = ctx.req.as_mut().unwrap().headers_mut();
                headers.insert(name, value.parse().unwrap());
            }
        })
        .into_keys()
        .filter(|name| name.starts_with("HTTP_"))
        .collect();
        names.sort_unstable();
        assert_eq!(names, ["HTTP_UPGRADE_INSECURE_REQUESTS"], "{sent:?}");
    }
}

// Requirement: RFC 3875 sections 4.1.5 and 4.1.13. An application that gets every path has an empty
// `SCRIPT_NAME` and the whole decoded path in `PATH_INFO`. A script has its own name, and only what
// follows it in `PATH_INFO`. The configuration can set another `SCRIPT_NAME`, as front controllers
// need it.
#[test]
fn the_application_gets_the_path() {
    let front_controller = ["SCRIPT_NAME", "/index.php"]
        .map(|arg| ServerConfigurationValue::String(arg.to_owned(), None))
        .to_vec();
    let keepalive = || ("keepalive", Vec::new());
    for (sent, nested, script_name, path_info) in [
        (Sent::Pass("/a%20b/c?d=e"), keepalive(), "", "/a b/c"),
        (
            Sent::Pass("/users"),
            ("environment", front_controller),
            "/index.php",
            "/users",
        ),
        (Sent::Script(None), keepalive(), "/index.php", ""),
        (
            Sent::Script(Some("/b/c")),
            keepalive(),
            "/index.php",
            "/b/c",
        ),
    ] {
        let variables = variables_sent(sent, nested, |_ctx| {});
        assert_eq!(variables["SCRIPT_NAME"], script_name, "{sent:?}");
        assert_eq!(variables["PATH_INFO"], path_info, "{sent:?}");
    }
}

// Requirement: RFC 9110 section 15.6.3, a response that is not valid is a 502.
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
        let server = Server::new(&listener);
        let application = std::thread::spawn(move || {
            let mut application = Application::accept(&listener);
            application.read_params().unwrap();
            application.read_body();
            application.respond(output.as_bytes());
        });
        let status = run(async move {
            let mut ctx = HttpContext::default();
            ctx.req = Some(upload(Vec::new()));
            ctx.configuration
                .add_layer(Arc::clone(&server.configuration));
            assert_eq!(
                server.stage.run(&mut ctx).await.unwrap(),
                StageOutcome::Stop
            );
            assert!(!ctx.waits_for_backend);
            match ctx.res.take() {
                Some(HttpResponse::BuiltinError(status, None)) => status,
                Some(HttpResponse::Custom(response)) => response.status().as_u16(),
                _ => panic!("the stage did not answer"),
            }
        });
        application.join().unwrap();
        assert_eq!(status, expected, "{output:?}");
    }
}
