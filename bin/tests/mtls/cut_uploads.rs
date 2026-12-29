//! Uploads that end too early never look complete to an application or a backend.

use std::io::{Read as _, Write as _};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::sync::mpsc;
use std::time::Duration;

use super::support::{
    Ferric, block_on, connect, exchange, free_port, http2_frame, http3_client, wait_until,
};
use super::{GLOBAL, Lab};

const BODY: &[u8] = b"0123456789";
const CHUNKED: &[u8] = b"\r\ntransfer-encoding: chunked\r\n";
const PART: &[u8] = b"01234";
const LIMIT: Duration = Duration::from_secs(20);
/// How long nothing may happen after a cut.
const QUIET: Duration = Duration::from_millis(500);

#[derive(Clone, Copy, Debug)]
enum Protocol {
    Fcgi,
    Scgi,
    Http,
}

impl Protocol {
    /// Whether the application takes what it got for a whole request.
    fn is_whole(self, received: &[u8]) -> bool {
        match self {
            // An empty record ends the standard input (FastCGI section 3.3).
            Self::Fcgi => {
                let mut records = received;
                while let Some((header, rest)) = records.split_first_chunk::<8>() {
                    let content = usize::from(u16::from_be_bytes([header[4], header[5]]));
                    if (header[1], content) == (5, 0) {
                        return true;
                    }
                    records = rest
                        .get(content + usize::from(header[6])..)
                        .unwrap_or_default();
                }
                false
            }
            Self::Scgi => received.ends_with(BODY),
            Self::Http => {
                received.ends_with(b"\r\n0\r\n\r\n")
                    || (received.ends_with(BODY)
                        && !received
                            .windows(CHUNKED.len())
                            .any(|bytes| bytes.eq_ignore_ascii_case(CHUNKED)))
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Event {
    Part,
    Whole,
    Cut,
}

/// An application that tells what it gets of each request, and does not answer.
#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
fn start_application(protocol: Protocol) -> (SocketAddr, mpsc::Receiver<Event>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let (event_tx, event_rx) = mpsc::channel();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let stream = stream.unwrap();
            let event_tx = event_tx.clone();
            std::thread::spawn(move || record(stream, protocol, &event_tx));
        }
    });
    (address, event_rx)
}

#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "a failed step must fail the test"
)]
fn record(mut stream: TcpStream, protocol: Protocol, events: &mpsc::Sender<Event>) {
    let mut received = Vec::new();
    let mut chunk = [0; 4096];
    let mut has_part = false;
    loop {
        let end = match stream.read(&mut chunk) {
            Ok(0) => {
                // Only SCGI takes the end of the connection for the end of the request.
                Some(match protocol {
                    Protocol::Scgi => Event::Whole,
                    Protocol::Fcgi | Protocol::Http => Event::Cut,
                })
            }
            Ok(length) => {
                received.extend_from_slice(&chunk[..length]);
                protocol.is_whole(&received).then_some(Event::Whole)
            }
            Err(_reset) => Some(Event::Cut),
        };
        if !has_part && received.windows(PART.len()).any(|bytes| bytes == PART) {
            has_part = true;
            events.send(Event::Part).unwrap();
        }
        if let Some(end) = end {
            // The test may be over.
            let _test_is_over = events.send(end);
            return;
        }
    }
}

/// How a client ends an upload after [`PART`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    /// Sends the rest first.
    Whole,
    /// Cancels the request.
    Reset,
    /// Closes the connection.
    Close,
    /// Says that it ends the connection, and closes it.
    GoAway,
    /// Ends the body although a part of the announced length is missing.
    TooEarly,
}

/// Whether the client announces the length of the body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Length {
    Announced,
    Unknown,
}

/// Uploads with HTTP/2. `wait` returns once the part has arrived.
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "a failed step must fail the test"
)]
fn upload_http2(port: u16, path: &str, length: Length, end: End, wait: impl FnOnce()) {
    const DATA: u8 = 0;
    const HEADERS: u8 = 1;
    const RST_STREAM: u8 = 3;
    const SETTINGS: u8 = 4;
    const GOAWAY: u8 = 7;
    const END_STREAM: u8 = 1;
    const END_HEADERS: u8 = 4;
    const CANCEL: [u8; 4] = [0, 0, 0, 8];

    // POST, http, then `:path`, `:authority` and `content-length` as literals.
    let mut fields = vec![0x83, 0x86, 0x04, u8::try_from(path.len()).unwrap()];
    fields.extend(path.as_bytes());
    fields.extend([0x01, 1, b'a']);
    if length == Length::Announced {
        fields.extend([0x0f, 0x0d, 2]);
        fields.extend(b"10");
    }
    let mut stream = connect(port).unwrap();
    stream
        .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
        .unwrap();
    let mut send = |kind, flags, id, payload: &[u8]| {
        stream
            .write_all(&http2_frame(kind, flags, id, payload))
            .unwrap();
    };
    send(SETTINGS, 0, 0, &[]);
    send(HEADERS, END_HEADERS, 1, &fields);
    send(DATA, 0, 1, PART);
    wait();
    match end {
        End::Whole => send(DATA, END_STREAM, 1, &BODY[PART.len()..]),
        End::Reset => send(RST_STREAM, 0, 1, &CANCEL),
        End::Close => return,
        End::GoAway => send(GOAWAY, 0, 0, &[0; 8]),
        End::TooEarly => send(DATA, END_STREAM, 1, &[]),
    }
    // Before the connection ends, too.
    std::thread::sleep(Duration::from_millis(200));
}

/// Like [`upload_http2`], with HTTP/3.
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "a failed step must fail the test"
)]
fn upload_http3(lab: &Lab, port: u16, path: &str, length: Length, end: End, wait: impl FnOnce()) {
    block_on(async {
        let mut client = http3_client(lab.ca.roots(), port).await;
        let mut request = http::Request::post(format!("https://localhost:{port}{path}"));
        if length == Length::Announced {
            request = request.header("content-length", BODY.len());
        }
        let mut stream = client
            .send_request(request.body(()).unwrap())
            .await
            .unwrap();
        stream
            .send_data(bytes::Bytes::from_static(PART))
            .await
            .unwrap();
        // Lets the client send, while the test waits for the application.
        tokio::time::sleep(Duration::from_millis(100)).await;
        wait();
        match end {
            End::Whole => {
                let rest = bytes::Bytes::from_static(&BODY[PART.len()..]);
                stream.send_data(rest).await.unwrap();
                stream.finish().await.unwrap();
            }
            End::Reset => stream.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED),
            End::Close | End::GoAway => drop(client),
            End::TooEarly => stream.finish().await.unwrap(),
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    });
}

/// Ferric in front of one application or backend of each kind.
struct Edge {
    /// Stops before the directory of `lab` goes away.
    ferric: Ferric,
    lab: Lab,
    http1: u16,
    http2: u16,
    http3: u16,
    applications: [(&'static str, mpsc::Receiver<Event>); 3],
    cgi_dir: PathBuf,
}

const CGI_PATH: &str = "/cgi-bin/up.cgi";

impl Edge {
    #[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
    fn new() -> Self {
        let lab = Lab::new();
        let cgi_dir = lab.path().join("cgi-bin");
        std::fs::create_dir(&cgi_dir).unwrap();
        let script = lab.path().join(&CGI_PATH[1..]);
        std::fs::write(
            &script,
            "#!/bin/sh\n: > started\ncat > got\n: > whole\nprintf 'Status: 204\\n\\n'\n",
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let (fcgi, fcgi_events) = start_application(Protocol::Fcgi);
        let (scgi, scgi_events) = start_application(Protocol::Scgi);
        let (http, http_events) = start_application(Protocol::Http);
        let (http1, http2, http3) = (free_port(), free_port(), free_port());
        let handlers = format!(
            "console_log\nroot \"{}\"\ncgi\n\
             location /fcgi {{\nfcgi \"tcp://{fcgi}/\"\n}}\n\
             location /scgi {{\nscgi \"tcp://{scgi}/\"\n}}\n\
             location /http {{\nproxy \"http://{http}\"\n}}\n",
            lab.path().display()
        );
        let config = format!(
            "{GLOBAL}\n*:{http1} {{\n{handlers}\n}}\n\
             *:{http2} {{\nhttp {{\nprotocols h2c\n}}\n{handlers}\n}}\n\
             *:{http3} {{\ntls \"{}\" \"{}\"\nhttp {{\nprotocols h1 h3\n}}\n{handlers}\n}}\n",
            lab.server.cert.display(),
            lab.server.key.display(),
        );
        let ferric = Ferric::start(lab.path(), "edge", http1, &config);
        Self {
            ferric,
            lab,
            http1,
            http2,
            http3,
            applications: [
                ("/fcgi", fcgi_events),
                ("/scgi", scgi_events),
                ("/http", http_events),
            ],
            cgi_dir,
        }
    }

    /// Makes sure that `upload` never looks whole unless it is.
    fn check(&self, case: &str, length: Length, end: End, upload: impl Fn(&str, &dyn Fn())) {
        let expected = match end {
            End::Whole => Event::Whole,
            End::Reset | End::Close | End::GoAway | End::TooEarly => Event::Cut,
        };
        for (path, events) in &self.applications {
            let case = format!("{case} {path} {length:?} {end:?}");
            // Ferric finds out the length of a body for a CGI-like program before it starts one.
            let is_measured = length == Length::Unknown && *path != "/http";
            upload(path, &|| {
                if !is_measured {
                    assert_eq!(events.recv_timeout(LIMIT), Ok(Event::Part), "{case}");
                }
            });
            if is_measured && end == End::Whole {
                assert_eq!(events.recv_timeout(LIMIT), Ok(Event::Part), "{case}");
            }
            if is_measured && end != End::Whole {
                assert_eq!(
                    events.recv_timeout(QUIET),
                    Err(mpsc::RecvTimeoutError::Timeout),
                    "{case}"
                );
            } else {
                assert_eq!(events.recv_timeout(LIMIT).as_ref(), Ok(&expected), "{case}");
            }
        }

        let case = format!("{case} {CGI_PATH} {length:?} {end:?}");
        for name in ["started", "whole", "got"] {
            let _not_there = std::fs::remove_file(self.cgi_dir.join(name));
        }
        let exists = |name| self.cgi_dir.join(name).exists();
        upload(CGI_PATH, &|| {
            if length == Length::Announced {
                wait_until("the program runs", || exists("started"));
            }
        });
        if end == End::Whole {
            wait_until("the program has everything", || exists("whole"));
        } else {
            std::thread::sleep(QUIET);
        }
        assert_eq!(exists("whole"), end == End::Whole, "{case}");
        assert_eq!(
            exists("started"),
            length == Length::Announced || end == End::Whole,
            "{case}"
        );
    }
}

// Requirement: RFC 9113 section 8.1.1 and RFC 9114 section 4.1.2. A request that ends before its
// announced length is malformed, and one whose stream or connection breaks off is incomplete.
// Nothing behind Ferric may take either for a complete one.
#[test]
fn a_cut_upload_never_looks_whole_over_http2() {
    let edge = Edge::new();
    for (length, end) in [
        (Length::Announced, End::Whole),
        (Length::Announced, End::Reset),
        (Length::Announced, End::Close),
        (Length::Announced, End::GoAway),
        (Length::Announced, End::TooEarly),
        (Length::Unknown, End::Whole),
        (Length::Unknown, End::Reset),
        (Length::Unknown, End::Close),
        (Length::Unknown, End::GoAway),
    ] {
        edge.check("HTTP/2", length, end, |path, wait| {
            upload_http2(edge.http2, path, length, end, wait);
        });
    }
}

#[test]
fn a_cut_upload_never_looks_whole_over_http3() {
    let edge = Edge::new();
    for (length, end) in [
        (Length::Announced, End::Whole),
        (Length::Announced, End::Reset),
        (Length::Announced, End::Close),
        (Length::Announced, End::TooEarly),
        (Length::Unknown, End::Whole),
        (Length::Unknown, End::Reset),
        (Length::Unknown, End::Close),
    ] {
        edge.check("HTTP/3", length, end, |path, wait| {
            upload_http3(&edge.lab, edge.http3, path, length, end, wait);
        });
    }
}

// Requirement: RFC 9112 section 8. A server that gets an incomplete request answers with an error
// if the client can still read it.
#[test]
fn a_cut_chunked_upload_gets_a_400() {
    let edge = Edge::new();
    for path in ["/fcgi", "/scgi", "/http", CGI_PATH] {
        for rest in ["", "5\r\n01234\r\n", "a\r\n01234"] {
            let mut stream = connect(edge.http1).unwrap();
            write!(
                stream,
                "POST {path} HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n{rest}"
            )
            .unwrap();
            stream.shutdown(Shutdown::Write).unwrap();
            let response = exchange(stream, "").unwrap();
            assert_eq!(response.status, 400, "{path} {rest:?}");
        }
    }
}

// Requirement: a CGI script does not get the end of its input when Ferric is stopped during an
// upload, because it would take the part for the whole.
#[test]
fn the_end_of_ferric_does_not_complete_a_cgi_upload() {
    let mut edge = Edge::new();
    let exists = |name| edge.cgi_dir.join(name).exists();
    let mut stream = connect(edge.http1).unwrap();
    let head = format!("POST {CGI_PATH} HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\n01234");
    stream.write_all(head.as_bytes()).unwrap();
    wait_until("the program has the part", || {
        std::fs::read(edge.cgi_dir.join("got")).is_ok_and(|got| got == PART)
    });
    edge.ferric.signal("-TERM");
    wait_until("Ferric has ended", || edge.ferric.has_ended());
    std::thread::sleep(QUIET);
    assert!(exists("started"));
    assert!(!exists("whole"));
}

// Requirement: an SCGI application sees an error when Ferric ends during an upload, however it
// ends. With the normal end, it could take the part for the whole.
#[test]
fn the_end_of_ferric_does_not_complete_an_scgi_upload() {
    for signal in ["TERM", "KILL"] {
        let mut edge = Edge::new();
        let mut stream = connect(edge.http1).unwrap();
        stream
            .write_all(b"POST /scgi HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\n01234")
            .unwrap();
        let (_, events) = &edge.applications[1];
        assert_eq!(events.recv_timeout(LIMIT), Ok(Event::Part));
        edge.ferric.signal(&format!("-{signal}"));
        assert_eq!(events.recv_timeout(LIMIT), Ok(Event::Cut), "{signal}");
        wait_until("Ferric has ended", || edge.ferric.has_ended());
    }
}
