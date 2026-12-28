//! Overlapping downloads of one file, which share its open handle or its page cache.

use std::io::{Read, Write};
use std::path::Path;
use std::time::Duration;

use super::support::{Ferron, connect, free_port, tls_client};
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
    let _server = Ferron::start(lab.path(), "downloads", plain_port, &config);

    let range = 1_000_003..SIZE - 1_000_003;
    for is_tls in [false, true] {
        let failures: Vec<String> =
            std::thread::scope(|scope| {
                let clients: Vec<_> = (0..CLIENTS)
                .map(|client| {
                    std::thread::sleep(Duration::from_millis(20));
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
                    let request = format!(
                        "GET {path} HTTP/1.1\r\nHost: localhost\r\n{field}Connection: close\r\n\r\n"
                    );
                    let roots = lab.ca.roots();
                    scope.spawn(move || {
                        let (head, body) = if is_tls {
                            let stream = connect(tls_port).unwrap();
                            download(tls_client(stream, &roots, None), &request)
                        } else {
                            download(connect(plain_port).unwrap(), &request)
                        };
                        assert!(
                            head.starts_with(&format!("HTTP/1.1 {status} ")),
                            "{path}: {head}"
                        );
                        let wrong = body.iter().zip(expected).position(|(got, want)| got != want);
                        (body.len() != expected.len() || wrong.is_some()).then(|| {
                            format!(
                                "{path} {status}: {} of {} bytes, first wrong at {wrong:?}",
                                body.len(),
                                expected.len()
                            )
                        })
                    })
                })
                .collect();
                clients
                    .into_iter()
                    .filter_map(|client| client.join().unwrap())
                    .collect()
            });
        assert!(failures.is_empty(), "TLS: {is_tls}: {failures:#?}");
    }
}
