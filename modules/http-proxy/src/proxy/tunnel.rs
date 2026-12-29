//! What can go wrong with a tunnel between a client and a backend.

use ferric_http::tunnel::TunnelFailure;

/// Why there is no tunnel, or no longer.
#[derive(Debug)]
pub(super) enum TunnelError {
    /// The connection to the backend could not be taken over.
    Backend(hyper::Error),
    /// The connection to the client could not be taken over.
    Client,
    /// One of the two streams failed.
    Copy(TunnelFailure),
}

impl TunnelError {
    pub(super) const fn summary(&self) -> &'static str {
        match self {
            Self::Backend(_) => "Reverse proxy: backend HTTP upgrade failed",
            Self::Client => "Reverse proxy: frontend HTTP upgrade failed",
            Self::Copy(_) => "Reverse proxy: HTTP upgrade tunneling failed",
        }
    }

    pub(super) fn detail(&self) -> Option<String> {
        match self {
            Self::Backend(error) => Some(error.to_string()),
            Self::Client => None,
            Self::Copy(error) => Some(error.to_string()),
        }
    }
}
