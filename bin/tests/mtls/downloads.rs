//! Overlapping downloads of one file, which share its open handle or its page cache.

use std::io::{Read, Write};
use std::path::Path;
use std::sync::mpsc;
use std::time::Duration;

use super::support::{Ferric, connect, free_port, tls_client};
use super::{GLOBAL, Lab};

/// Much more than the buffers of a socket.
const SIZE: usize = 24 << 20;
const CLIENTS: usize = 12;

/// Every eight bytes differ from all others in the file.
fn content() -> Vec<u8> {
    (0..SIZE / 8)
        .flat_map(|index| (index as u64).to_le_bytes())
        .collect()
}

/// Sends `request` and reads the response slowly. Returns its header section and its body.
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "a failed step must fail the test"
)]
fn download(mut stream: impl Read + Write, request: &str) -> (String, Vec<u8>) {
    stream.write_all(request.as_bytes()).unwrap();
    let mut response = Vec::new();
    let mut part = vec![0; 1 << 18];
    loop {
        // A connection that breaks off gives a response that is too short.
        let read = stream.read(&mut part).unwrap_or(0);
        if read == 0 {
            break;
        }
        response.extend_from_slice(&part[..read]);
        std::thread::sleep(Duration::from_millis(2));
    }
    let end = response
        .windows(4)
        .position(|end| end == b"\r\n\r\n")
        .unwrap();
    let body = response.split_off(end + 4);
    (String::from_utf8(response).unwrap(), body)
}

fn config(root: &Path, port: u16, tls: &str) -> String {
    let root = root.display();
    format!(
        "{GLOBAL}\n*:{port} {{\n{tls}\nroot \"{root}\"\nerror_page 404 \"{root}/file.bin\"\n}}\n"
    )
}

// Requirement: every client gets the bytes of the file, whatever the others do.
#[test]
fn overlapping_downloads_of_one_file_are_whole() {
    let lab = Lab::new();
    let content = content();
    let root = lab.path().join("www");
    std::fs::create_dir(&root).unwrap();
    std::fs::write(root.join("file.bin"), &content).unwrap();
    let plain_port = free_port();
    let tls_port = free_port();
    let tls = format!(
        "tls \"{}\" \"{}\"",
        lab.server.cert.display(),
        lab.server.key.display()
    );
    let config = format!(
        "{}{}",
        config(&root, plain_port, ""),
        config(&root, tls_port, &tls).replace(GLOBAL, "")
    );
    let _server = Ferric::start(lab.path(), "downloads", plain_port, &config);

    let range = 1_000_003..SIZE - 1_000_003;
    for is_tls in [false, true] {
        let (failure_tx, failures) = mpsc::channel();
        std::thread::scope(|scope| {
            for client in 0..CLIENTS {
                let failure_tx = failure_tx.clone();
                let roots = lab.ca.roots();
                let (path, field, status, expected) = match client % 4 {
                    0 | 1 => ("/file.bin", String::new(), "200", &content[..]),
                    2 => (
                        "/file.bin",
                        format!("Range: bytes={}-{}\r\n", range.start, range.end - 1),
                        "206",
                        &content[range.clone()],
                    ),
                    _ => ("/missing", String::new(), "404", &content[..]),
                };
                scope.spawn(move || {
                    let request = format!(
                        "GET {path} HTTP/1.1\r\nHost: localhost\r\n{field}Connection: close\r\n\r\n"
                    );
                    let (head, body) = if is_tls {
                        let stream = connect(tls_port).unwrap();
                        download(tls_client(stream, &roots, None), &request)
                    } else {
                        download(connect(plain_port).unwrap(), &request)
                    };
                    let is_status_right = head.starts_with(&format!("HTTP/1.1 {status} "));
                    let wrong = body
                        .iter()
                        .zip(expected)
                        .position(|(got, want)| got != want);
                    if !is_status_right || body.len() != expected.len() || wrong.is_some() {
                        let sizes = format!("{} of {} bytes", body.len(), expected.len());
                        failure_tx
                            .send(format!("{path}: {sizes}, first wrong at {wrong:?}: {head}"))
                            .unwrap();
                    }
                });
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        drop(failure_tx);
        let failures: Vec<String> = failures.iter().collect();
        assert!(failures.is_empty(), "TLS: {is_tls}: {failures:#?}");
    }
}

// Requirement: of several error pages for a status code, the last one counts, also after a
// snippet, and the one of a `location` counts before the one of its host.
#[test]
fn the_last_error_page_counts() {
    let lab = Lab::new();
    for name in ["a", "b", "c"] {
        std::fs::write(lab.path().join(name), name).unwrap();
    }
    let page = |name: &str| format!("error_page 404 \"{}\"\n", lab.path().join(name).display());
    let port = free_port();
    let config = format!(
        "{GLOBAL}\nsnippet pages {{\n{}}}\n*:{port} {{\nuse pages\n{}{}\
         location /inner {{\n{}{}}}\nstatus 404\n}}\n",
        page("a"),
        page("b"),
        page("missing"),
        page("a"),
        page("c"),
    );
    let _server = Ferric::start(lab.path(), "error-pages", port, &config);
    for (path, body) in [("/", "b"), ("/inner", "c")] {
        let response = super::support::get_path(port, path).unwrap();
        assert_eq!(response.status, 404);
        let (_, page) = response.text.split_once("\r\n\r\n").unwrap();
        assert_eq!(page, body, "{path}");
    }
}
