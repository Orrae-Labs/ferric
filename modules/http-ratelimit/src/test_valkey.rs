//! Fixtures shared by the Valkey client, backend and stage tests.
//!
//! Tests that need a live server are `#[ignore]`d and run only with
//! `cargo test -- --ignored` against a Valkey server at [`TEST_VALKEY_URL`].

use std::hash::BuildHasher;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use crate::config::ValkeyConfig;
use crate::valkey::{Reply, Server, TlsFiles, call_once};

/// The server the ignored Valkey tests run against.
pub(crate) const TEST_VALKEY_URL: &str = "valkey://127.0.0.1:6379/0";

/// The answer of the script when a request has a token.
pub(crate) const ALLOWED: &str = "*3\r\n:1\r\n:0\r\n:0\r\n";

/// The name that the servers of the tests give each script.
pub(crate) const SCRIPT_HASH: &str = "6b1bf486c81ceb7edf3c093f4c48582e38c0e791";

/// The answer to a command that opens a connection.
pub(crate) fn answer_setup(args: &[String]) -> String {
    match args {
        [command, ..] if command == "SCRIPT" => format!("$40\r\n{SCRIPT_HASH}\r\n"),
        [command, ..] if command == "PING" => "+PONG\r\n".to_string(),
        _ => "+OK\r\n".to_string(),
    }
}

/// Runs one command on the server at [`TEST_VALKEY_URL`].
pub(crate) async fn call(args: &[&str]) -> Reply {
    let server = Server::from_url(TEST_VALKEY_URL).unwrap();
    let args: Vec<&[u8]> = args.iter().map(|arg| arg.as_bytes()).collect();
    call_once(&server, &args).await.unwrap()
}

/// A configuration without TLS files, which lets requests pass on errors.
pub(crate) fn config(url: &str, key_prefix: &str, timeout: std::time::Duration) -> ValkeyConfig {
    ValkeyConfig {
        url: url.to_string(),
        tls: TlsFiles::default(),
        key_prefix: key_prefix.to_string(),
        timeout,
        fail_open: true,
    }
}

/// A random value that keeps keys from different test runs apart.
pub(crate) fn unique_suffix() -> u64 {
    std::hash::RandomState::new().hash_one("ferric-http-ratelimit-test")
}

/// A Valkey URL for a local port that was just bound and released, so nothing listens on it.
pub(crate) fn closed_port_url() -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    format!("valkey://127.0.0.1:{port}/0")
}

/// Reads one command (an array of bulk strings) and returns its arguments.
pub(crate) async fn read_command(
    reader: &mut (impl tokio::io::AsyncBufRead + Unpin),
) -> Option<Vec<String>> {
    use tokio::io::AsyncReadExt;

    let count = read_length(reader, '*').await?;
    let mut args = Vec::new();
    for _ in 0..count {
        let length = read_length(reader, '$').await?;
        let mut arg = vec![0; length + "\r\n".len()];
        reader.read_exact(&mut arg).await.ok()?;
        arg.truncate(length);
        args.push(String::from_utf8(arg).ok()?);
    }
    Some(args)
}

/// Reads a line with a length after `kind`.
async fn read_length(
    reader: &mut (impl tokio::io::AsyncBufRead + Unpin),
    kind: char,
) -> Option<usize> {
    use tokio::io::AsyncBufReadExt;

    let mut line = String::new();
    reader.read_line(&mut line).await.ok()?;
    line.strip_prefix(kind)?.trim_end().parse().ok()
}

/// A server for one test, which counts its connections.
pub(crate) struct FakeServer {
    pub(crate) url: String,
    pub(crate) connections: Arc<AtomicUsize>,
    /// While this is set, the first connection gets no answers.
    pub(crate) is_first_dead: Arc<AtomicBool>,
}

/// Starts a server that answers each check after `delay`, and refuses the ones of
/// a rule with the capacity `refused`.
pub(crate) async fn slow_server(delay: std::time::Duration, refused: u64) -> FakeServer {
    use tokio::io::AsyncWriteExt;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = FakeServer {
        url: format!("valkey://{}/0", listener.local_addr().unwrap()),
        connections: Arc::default(),
        is_first_dead: Arc::default(),
    };
    let connections = Arc::clone(&server.connections);
    let is_first_dead = Arc::clone(&server.is_first_dead);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let is_first = connections.fetch_add(1, Ordering::Relaxed) == 0;
            let is_first_dead = Arc::clone(&is_first_dead);
            tokio::spawn(async move {
                let (reader, mut writer) = stream.into_split();
                let mut reader = tokio::io::BufReader::new(reader);
                while let Some(args) = read_command(&mut reader).await {
                    if is_first && is_first_dead.load(Ordering::Relaxed) {
                        continue;
                    }
                    let answer = if args.first().is_some_and(|name| name == "EVALSHA") {
                        tokio::time::sleep(delay).await;
                        if args.get(4) == Some(&refused.to_string()) {
                            "*3\r\n:0\r\n:1000\r\n:1\r\n".to_string()
                        } else {
                            ALLOWED.to_string()
                        }
                    } else {
                        answer_setup(&args)
                    };
                    if writer.write_all(answer.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    server
}
