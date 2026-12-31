use std::sync::atomic::AtomicUsize;

use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

use super::*;
use crate::test_valkey::{ALLOWED, answer_setup, read_command};

/// A server that answers each command after `delay` and closes each connection after
/// `calls` runs of a script. It refuses the password `wrong`.
async fn server(delay: Duration, calls: usize) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let connections = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&connections);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::Relaxed);
            tokio::spawn(async move {
                let (reader, mut writer) = stream.into_split();
                let mut reader = BufReader::new(reader);
                let mut left = calls;
                while let Some(args) = read_command(&mut reader).await {
                    tokio::time::sleep(delay).await;
                    let answer = match args[0].as_str() {
                        "EVALSHA" => {
                            left -= 1;
                            ALLOWED.to_string()
                        }
                        "AUTH" if args[1] == "wrong" => "-WRONGPASS no\r\n".to_string(),
                        _ => answer_setup(&args),
                    };
                    writer.write_all(answer.as_bytes()).await.unwrap();
                    if left == 0 {
                        return;
                    }
                }
            });
        }
    });
    (address, connections)
}

fn client(url: &str) -> Arc<ScriptClient> {
    let server = Server::from_url(url).unwrap();
    Arc::new(ScriptClient::new(server, &TlsFiles::default(), "return 0").unwrap())
}

// Requirement: a connection that takes longer to open than callers wait still opens,
// and once for all of them.
#[tokio::test]
async fn a_slow_connection_opens_although_callers_give_up() {
    let (address, connections) = server(Duration::from_millis(100), 1000).await;
    let client = client(&format!("valkey://:right@{address}/1"));
    let run = || tokio::time::timeout(Duration::from_millis(150), client.run(&[], &[]));
    let (first, second) = tokio::join!(run(), run());
    assert!(first.is_err() && second.is_err());
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(run().await.unwrap().is_ok());
    assert_eq!(connections.load(Ordering::Relaxed), 1);
}

// Requirement: after the server closed a connection, for example because it was
// restarted, calls work on a new one.
#[tokio::test]
async fn a_closed_connection_is_opened_again() {
    let (address, connections) = server(Duration::ZERO, 1).await;
    let client = client(&format!("valkey://{address}"));
    for expected in 1..4 {
        assert!(client.run(&[], &[]).await.is_ok());
        assert_eq!(connections.load(Ordering::Relaxed), expected);
        while client.open_session().is_some() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}

// Requirement: a server that refuses the password isn't asked again for each call.
#[tokio::test]
async fn a_failed_attempt_is_not_repeated_at_once() {
    let (address, connections) = server(Duration::ZERO, 1).await;
    let client = client(&format!("valkey://:wrong@{address}"));
    for _ in 0..5 {
        let error = client.run(&[], &[]).await.unwrap_err();
        assert_eq!(
            error.to_string(),
            "the server refused a command: WRONGPASS no"
        );
    }
    assert_eq!(connections.load(Ordering::Relaxed), 1);
    tokio::time::sleep(RETRY_PAUSE).await;
    client.run(&[], &[]).await.unwrap_err();
    assert_eq!(connections.load(Ordering::Relaxed), 2);
}
