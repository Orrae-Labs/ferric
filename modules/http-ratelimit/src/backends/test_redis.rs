//! Fixtures shared by the Redis backend and stage tests.
//!
//! Tests that need a live server are `#[ignore]`d and run only with
//! `cargo test -- --ignored` against a Redis/Valkey server at [`TEST_REDIS_URL`].

use std::hash::BuildHasher;

/// The server the ignored Redis tests run against.
pub(crate) const TEST_REDIS_URL: &str = "redis://127.0.0.1:6379/0";

/// A random value that keeps keys from different test runs apart.
pub(crate) fn unique_suffix() -> u64 {
    std::hash::RandomState::new().hash_one("ferron-http-ratelimit-test")
}

/// A Redis URL for a local port that was just bound and released, so nothing listens on it.
pub(crate) fn closed_port_url() -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    format!("redis://127.0.0.1:{port}/0")
}

/// Reads one command (an array of bulk strings) and returns its arguments.
pub(crate) async fn read_command(
    reader: &mut (impl tokio::io::AsyncBufRead + Unpin),
) -> Option<Vec<String>> {
    use tokio::io::AsyncBufReadExt;

    let mut lines = reader.lines();
    let count: usize = lines
        .next_line()
        .await
        .ok()??
        .strip_prefix('*')?
        .parse()
        .ok()?;
    let mut args = Vec::new();
    for _ in 0..count {
        lines.next_line().await.ok()??;
        args.push(lines.next_line().await.ok()??);
    }
    Some(args)
}

/// Starts a server that answers each check after `delay`, and refuses the ones of
/// a rule with the capacity `refused`. Returns its URL.
pub(crate) async fn slow_server(delay: std::time::Duration, refused: u64) -> String {
    use tokio::io::AsyncWriteExt;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("redis://{}/0", listener.local_addr().unwrap());
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (reader, mut writer) = stream.into_split();
                let mut reader = tokio::io::BufReader::new(reader);
                while let Some(args) = read_command(&mut reader).await {
                    let answer = if args.first().is_some_and(|name| name == "EVALSHA") {
                        tokio::time::sleep(delay).await;
                        if args.get(4) == Some(&refused.to_string()) {
                            "*4\r\n:0\r\n:1000\r\n:1\r\n:0\r\n"
                        } else {
                            "*4\r\n:1\r\n:0\r\n:0\r\n:0\r\n"
                        }
                    } else {
                        "+OK\r\n"
                    };
                    if writer.write_all(answer.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    url
}
