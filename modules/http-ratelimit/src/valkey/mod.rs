//! A client for one Valkey server, which runs one Lua script.
//!
//! It is small because rate limiting needs no more than that. All callers share one
//! connection, which belongs to a Tokio runtime: the threads of the zincio runtime
//! would each need their own.

mod connection;
mod resp;
mod server;
mod tls;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use std::{fmt, io};

use parking_lot::Mutex;
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio_rustls::TlsConnector;

use connection::Connection;
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) use resp::Reply;
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) use server::{InvalidUrl, Server};
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) use tls::{IdentityFiles, TlsFiles, TlsFilesError, TlsSettings};

/// Most time for opening a connection, with the sign-in.
const MAX_CONNECT_TIME: Duration = Duration::from_secs(5);

/// How long callers get the error of a failed attempt to connect before the next one,
/// so that a server that is down or refuses the password isn't asked for each request.
const RETRY_PAUSE: Duration = Duration::from_millis(500);

/// How long a connection may give no answer, after a caller gave up on one, before it
/// is replaced. A server that is only slow answers within this time.
const MAX_SILENCE: Duration = Duration::from_secs(3);

/// Why a script did not run.
#[derive(Debug, Clone)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum ValkeyError {
    /// The connection could not be opened.
    Connect(Arc<io::Error>),
    /// The server took too long to open the connection.
    ConnectTimeout,
    /// The connection broke, for this reason if it is known.
    Broken(Option<Arc<io::Error>>),
    /// The server refused a command, with this message.
    Refused(String),
    /// The answer is not one that the command has.
    UnexpectedReply,
}

impl fmt::Display for ValkeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Connect(error) | Self::Broken(Some(error)) => error.fmt(f),
            Self::ConnectTimeout => f.write_str("timeout while connecting"),
            Self::Broken(None) => f.write_str("the connection is closed"),
            Self::Refused(message) => write!(f, "the server refused a command: {message}"),
            Self::UnexpectedReply => f.write_str("the server gave an unexpected answer"),
        }
    }
}

impl std::error::Error for ValkeyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            // `Display` already prints these errors.
            Self::Connect(error) | Self::Broken(Some(error)) => error.source(),
            Self::ConnectTimeout
            | Self::Broken(None)
            | Self::Refused(_)
            | Self::UnexpectedReply => None,
        }
    }
}

/// Runs one script on one server.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ScriptClient {
    server: Server,
    /// `None` without TLS.
    tls: Option<TlsSettings>,
    script: &'static str,
    /// The latest attempt to connect, `None` before the first one.
    attempt: Mutex<Option<watch::Receiver<Attempt>>>,
    /// Whether a task checks the connection now.
    is_checking: AtomicBool,
}

/// The result of an attempt to connect, `None` while it runs.
type Attempt = Option<Result<Session, FailedAttempt>>;

/// A connection that is signed in, on a server that has the script.
#[derive(Clone)]
struct Session {
    connection: Connection,
    /// The name that the server gave the script.
    script_hash: Arc<[u8]>,
}

struct FailedAttempt {
    error: ValkeyError,
    at: Instant,
}

impl ScriptClient {
    /// Connects with the first call of [`ScriptClient::run`]. This reads `files` if the
    /// server has TLS.
    ///
    /// # Errors
    ///
    /// Returns an error if one of `files` can't be used.
    pub(crate) fn new(
        server: Server,
        files: &TlsFiles,
        script: &'static str,
    ) -> Result<Self, TlsFilesError> {
        let tls = server
            .tls_name
            .clone()
            .map(|name| TlsSettings::read(name, files))
            .transpose()?;
        Ok(Self {
            server,
            tls,
            script,
            attempt: Mutex::new(None),
            is_checking: AtomicBool::new(false),
        })
    }

    pub(crate) const fn tls(&self) -> Option<&TlsSettings> {
        self.tls.as_ref()
    }

    /// The host and the port of the server, for the log.
    pub(crate) fn address(&self) -> &str {
        self.server.address()
    }

    /// Runs the script. Has to be called on a Tokio runtime.
    ///
    /// The caller sets the time limit. An attempt to connect goes on if the caller gives
    /// up, so that a connection that takes longer to open is there for later calls.
    ///
    /// # Errors
    ///
    /// Returns an error if there is no connection, or if the server refuses the script.
    pub(crate) async fn run(
        self: &Arc<Self>,
        keys: &[String],
        args: &[String],
    ) -> Result<Reply, ValkeyError> {
        let session = self.session().await?;
        let key_count = keys.len().to_string();
        let mut command: Vec<&[u8]> = vec![b"EVALSHA", &session.script_hash, key_count.as_bytes()];
        command.extend(keys.iter().chain(args).map(String::as_bytes));
        match session.connection.call(&command).await {
            // `SCRIPT FLUSH` removes it. Its name only depends on its text.
            Err(ValkeyError::Refused(message)) if message.starts_with("NOSCRIPT") => {
                load_script(&session.connection, self.script).await?;
                session.connection.call(&command).await
            }
            result => result,
        }
    }

    /// Replaces the connection if the server gives no answer on it, but does on a new
    /// one. Call this after a timeout. When the server or a firewall goes away without
    /// closing the connection, the system reports an error after up to 15 minutes, and
    /// every call would time out until then.
    ///
    /// This returns at once, and only one task checks the connection at a time.
    pub(crate) fn check_connection(self: &Arc<Self>) {
        if self.is_checking.swap(true, Ordering::Acquire) {
            return;
        }
        let client = Arc::clone(self);
        tokio::spawn(async move {
            client.replace_silent_connection().await;
            client.is_checking.store(false, Ordering::Release);
        });
    }

    async fn replace_silent_connection(&self) {
        // Without a connection, the next call opens one, or an attempt still runs.
        let Some(session) = self.open_session() else {
            return;
        };
        // An error is an answer too, or ends the connection.
        let answer = tokio::time::timeout(MAX_SILENCE, session.connection.call(&[b"PING"])).await;
        if answer.is_ok() {
            return;
        }
        // If this fails, the next timeout leads here again.
        if let Ok(session) = self.connect().await {
            let (_, attempt) = watch::channel(Some(Ok(session)));
            *self.attempt.lock() = Some(attempt);
            ferric_core::log_warn!(
                "The Valkey server at {} gave rate limiting no answer on its connection, so a new one is used",
                self.address()
            );
        }
    }

    fn open_session(&self) -> Option<Session> {
        let attempt = self.attempt.lock();
        match &*attempt.as_ref()?.borrow() {
            Some(Ok(session)) if !session.connection.is_closed() => Some(session.clone()),
            Some(Ok(_) | Err(_)) | None => None,
        }
    }

    /// The connection for all callers, opened if there is none.
    async fn session(self: &Arc<Self>) -> Result<Session, ValkeyError> {
        let mut attempt = self.current_attempt();
        let result = attempt
            .wait_for(Option::is_some)
            .await
            // The runtime ends.
            .map_err(|_closed| ValkeyError::Broken(None))?;
        match &*result {
            Some(Ok(session)) => Ok(session.clone()),
            Some(Err(failed)) => Err(failed.error.clone()),
            None => Err(ValkeyError::Broken(None)),
        }
    }

    /// The latest attempt to connect, or a new one if that is of no use any more.
    fn current_attempt(self: &Arc<Self>) -> watch::Receiver<Attempt> {
        let mut current = self.attempt.lock();
        if let Some(attempt) = &*current
            && is_useful(attempt)
        {
            return attempt.clone();
        }
        let (result, attempt) = watch::channel(None);
        *current = Some(attempt.clone());
        drop(current);

        let client = Arc::clone(self);
        tokio::spawn(async move {
            let session = client.connect().await.map_err(|error| FailedAttempt {
                error,
                at: Instant::now(),
            });
            result.send_replace(Some(session));
        });
        attempt
    }

    async fn connect(&self) -> Result<Session, ValkeyError> {
        tokio::time::timeout(MAX_CONNECT_TIME, self.open())
            .await
            .map_err(|_elapsed| ValkeyError::ConnectTimeout)?
    }

    async fn open(&self) -> Result<Session, ValkeyError> {
        let connection = self
            .open_connection()
            .await
            .map_err(|error| ValkeyError::Connect(Arc::new(error)))?;
        if let Some(credentials) = &self.server.credentials {
            let mut command: Vec<&[u8]> = vec![b"AUTH"];
            command.extend(credentials.user.as_deref());
            command.push(&credentials.password);
            connection.call(&command).await?;
        }
        if self.server.database != 0 {
            let database = self.server.database.to_string();
            connection.call(&[b"SELECT", database.as_bytes()]).await?;
        }
        let script_hash = load_script(&connection, self.script).await?;
        Ok(Session {
            connection,
            script_hash,
        })
    }

    async fn open_connection(&self) -> io::Result<Connection> {
        let stream = TcpStream::connect(&self.server.address).await?;
        // The commands are small, and callers wait for each of them.
        stream.set_nodelay(true)?;
        let Some(tls) = &self.tls else {
            return Ok(Connection::start(stream));
        };
        let connector = TlsConnector::from(Arc::clone(&tls.config));
        let stream = connector.connect(tls.server_name.clone(), stream).await?;
        Ok(Connection::start(stream))
    }
}

/// Whether callers should wait for `attempt` or use its result.
fn is_useful(attempt: &watch::Receiver<Attempt>) -> bool {
    match &*attempt.borrow() {
        Some(Ok(session)) => !session.connection.is_closed(),
        Some(Err(failed)) => failed.at.elapsed() < RETRY_PAUSE,
        // It is an error if the task of the attempt is gone.
        None => attempt.has_changed().is_ok(),
    }
}

async fn load_script(connection: &Connection, script: &str) -> Result<Arc<[u8]>, ValkeyError> {
    match connection
        .call(&[b"SCRIPT", b"LOAD", script.as_bytes()])
        .await?
    {
        Reply::Bulk(hash) => Ok(hash.into()),
        Reply::Status(_) | Reply::Error(_) | Reply::Integer(_) | Reply::Array(_) | Reply::Nil => {
            Err(ValkeyError::UnexpectedReply)
        }
    }
}

/// Runs one command on a connection of its own.
#[cfg(test)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) async fn call_once(server: &Server, args: &[&[u8]]) -> Result<Reply, ValkeyError> {
    let client = ScriptClient::new(server.clone(), &TlsFiles::default(), "return 0").unwrap();
    client.connect().await?.connection.call(args).await
}

#[cfg(test)]
mod tests;
