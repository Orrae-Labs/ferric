use std::fmt::Write as _;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

mod abuseban;
mod client_ip;
mod fproxy;
mod http;
mod ip_access;
mod limit;
mod limit_valkey;
mod limit_zones;
mod routing;

async fn send_raw(stream: &mut tokio::net::TcpStream, request: &str) -> String {
    stream.write_all(request.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();
    read_head(stream).await
}

/// Read until `\r\n\r\n` (end of response head) or EOF, with a timeout so a
/// hung connection fails the test instead of hanging it.
async fn read_head(stream: &mut tokio::net::TcpStream) -> String {
    let mut buf = Vec::new();
    let mut chunk = vec![0u8; 4096];
    let read = async {
        loop {
            let n = stream.read(&mut chunk).await.unwrap();
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(10), read)
        .await
        .expect("timed out waiting for Ferric response");
    String::from_utf8_lossy(&buf).into_owned()
}

fn status_code(response: &str) -> u16 {
    response
        .strip_prefix("HTTP/1.")
        .and_then(|rest| rest.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .unwrap_or_else(|| panic!("no HTTP/1.x status line in {response:?}"))
}

async fn raw_http_send(port: u16, request: &str) -> String {
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("Failed to connect");
    send_raw(&mut stream, request).await
}

/// `path` goes on the wire as it is, unlike with `reqwest`, which normalizes it.
async fn raw_http_get(port: u16, path: &str, extra_headers: &[(&str, &str)]) -> u16 {
    let mut request =
        format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n");
    for (name, value) in extra_headers {
        write!(request, "{name}: {value}\r\n").unwrap();
    }
    request.push_str("\r\n");
    status_code(&raw_http_send(port, &request).await)
}
