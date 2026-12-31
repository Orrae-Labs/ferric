//! One connection to a Valkey server, which many callers use at the same time.

use std::io;
use std::sync::{Arc, OnceLock};

use bytes::{Buf, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};

use super::ValkeyError;
use super::resp::{Reply, encode, parse};

/// Most commands that wait to be sent, and most that wait for their answer.
const MAX_WAITING: usize = 1024;

/// Most commands in one write. It has to be below [`MAX_WAITING`]: a write waits until
/// all of its commands have a place among those that wait for an answer.
const MAX_BATCH: usize = 64;

/// A connection that sends the commands of all callers without waiting for the answers
/// to earlier ones. The clones share it, and it closes when the last one is gone.
#[derive(Clone)]
pub(super) struct Connection {
    commands: mpsc::Sender<Command>,
    /// Why the connection broke.
    failure: Arc<OnceLock<Arc<io::Error>>>,
}

struct Command {
    encoded: Vec<u8>,
    answer: oneshot::Sender<Reply>,
}

impl Connection {
    /// Has to be called on a Tokio runtime, where a task then serves the connection.
    pub(super) fn start(stream: impl AsyncRead + AsyncWrite + Send + 'static) -> Self {
        let (commands, waiting) = mpsc::channel(MAX_WAITING);
        let failure = Arc::new(OnceLock::new());
        tokio::spawn(serve(stream, waiting, Arc::clone(&failure)));
        Self { commands, failure }
    }

    pub(super) fn is_closed(&self) -> bool {
        self.commands.is_closed()
    }

    /// Runs a command and waits for the answer, without a time limit.
    ///
    /// # Errors
    ///
    /// Returns an error if the connection breaks, or if the server refuses the command.
    pub(super) async fn call(&self, args: &[&[u8]]) -> Result<Reply, ValkeyError> {
        let (answer, answered) = oneshot::channel();
        let command = Command {
            encoded: encode(args),
            answer,
        };
        self.commands
            .send(command)
            .await
            .map_err(|_unsent| self.broken())?;
        match answered.await.map_err(|_closed| self.broken())? {
            Reply::Error(message) => Err(ValkeyError::Refused(message)),
            reply @ (Reply::Status(_)
            | Reply::Integer(_)
            | Reply::Bulk(_)
            | Reply::Array(_)
            | Reply::Nil) => Ok(reply),
        }
    }

    fn broken(&self) -> ValkeyError {
        ValkeyError::Broken(self.failure.get().map(Arc::clone))
    }
}

/// Moves commands and answers until the connection breaks or has no users any more.
async fn serve(
    stream: impl AsyncRead + AsyncWrite + Send + 'static,
    mut commands: mpsc::Receiver<Command>,
    failure: Arc<OnceLock<Arc<io::Error>>>,
) {
    let (reader, writer) = tokio::io::split(stream);
    let (waiting, mut answers) = mpsc::channel(MAX_WAITING);
    // Both run at once, so a server that sends before it reads on can't block them.
    let result = tokio::select! {
        result = send_commands(writer, &mut commands, &waiting) => result,
        result = receive_answers(reader, &mut answers) => result,
    };
    // The callers get to know that it broke when the channels close, after this.
    if let Err(error) = result {
        failure.get_or_init(|| Arc::new(error));
    }
}

async fn send_commands(
    mut writer: impl AsyncWrite + Unpin,
    commands: &mut mpsc::Receiver<Command>,
    waiting: &mpsc::Sender<oneshot::Sender<Reply>>,
) -> io::Result<()> {
    let mut batch = Vec::new();
    while commands.recv_many(&mut batch, MAX_BATCH).await > 0 {
        let mut encoded = Vec::new();
        for command in std::mem::take(&mut batch) {
            // Nobody waits for it any more.
            if command.answer.is_closed() {
                continue;
            }
            encoded.extend_from_slice(&command.encoded);
            if waiting.send(command.answer).await.is_err() {
                return Ok(());
            }
        }
        writer.write_all(&encoded).await?;
        writer.flush().await?;
    }
    writer.shutdown().await
}

async fn receive_answers(
    mut reader: impl AsyncRead + Unpin,
    waiting: &mut mpsc::Receiver<oneshot::Sender<Reply>>,
) -> io::Result<()> {
    let mut received = BytesMut::new();
    loop {
        while let Some((reply, length)) = parse(&received).map_err(invalid_data)? {
            received.advance(length);
            // A command is in this queue before it is sent.
            let answer = waiting
                .try_recv()
                .map_err(|_empty| invalid_data("the server sent an answer without a command"))?;
            // The caller can have given up.
            drop(answer.send(reply));
        }
        if reader.read_buf(&mut received).await? == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "the server closed the connection",
            ));
        }
    }
}

fn invalid_data(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Requirement: answers reach their callers in order, also when one of them gave up.
    #[tokio::test]
    async fn each_caller_gets_its_own_answer() {
        let (client, mut server) = tokio::io::duplex(1024);
        let connection = Connection::start(client);
        let mut calls = Vec::new();
        for index in 0..4 {
            let connection = connection.clone();
            calls.push(tokio::spawn(async move {
                connection.call(&[b"GET", &[b'0' + index]]).await
            }));
            let mut command = [0; 21];
            let length = b"*2\r\n$3\r\nGET\r\n$1\r\n0\r\n".len();
            server.read_exact(&mut command[..length]).await.unwrap();
        }
        calls[1].abort();
        assert!((&mut calls[1]).await.is_err());
        server
            .write_all(b":0\r\n:1\r\n-ERR 2\r\n:3\r\n")
            .await
            .unwrap();
        let mut answers = Vec::new();
        for call in [0, 2, 3] {
            answers.push((&mut calls[call]).await.unwrap());
        }
        std::assert_matches!(
            answers.as_slice(),
            [
                Ok(Reply::Integer(0)),
                Err(ValkeyError::Refused(message)),
                Ok(Reply::Integer(3)),
            ] if message == "ERR 2"
        );
    }

    #[tokio::test]
    async fn a_broken_connection_tells_why() {
        for (sent, expected) in [
            (&b""[..], "the server closed the connection"),
            (b"HTTP/1.1 400\r\n", "not valid in the Valkey protocol"),
            (b"+OK\r\n+OK\r\n", "an answer without a command"),
        ] {
            let (client, mut server) = tokio::io::duplex(1024);
            let connection = Connection::start(client);
            let call = connection.call(&[b"PING"]);
            let serve = async move {
                server.read_exact(&mut [0; 14]).await.unwrap();
                server.write_all(sent).await.unwrap();
            };
            let (first, ()) = tokio::join!(call, serve);
            let error = match first {
                Err(error) => error,
                Ok(_) => connection.call(&[b"PING"]).await.unwrap_err(),
            };
            assert!(error.to_string().contains(expected), "{error}");
            assert!(connection.is_closed());
        }
    }

    #[tokio::test]
    async fn a_connection_without_users_closes() {
        let (client, mut server) = tokio::io::duplex(1024);
        drop(Connection::start(client));
        assert_eq!(server.read(&mut [0; 1]).await.unwrap(), 0);
    }
}
