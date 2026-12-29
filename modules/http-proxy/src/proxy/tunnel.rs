use ferric_http::tunnel::TunnelFailure;

#[derive(Debug)]
pub(super) enum TunnelError {
    BackendUpgrade(hyper::Error),
    ClientUpgrade,
    Copy(TunnelFailure),
}

impl TunnelError {
    pub(super) const fn summary(&self) -> &'static str {
        match self {
            Self::BackendUpgrade(_) => "Reverse proxy: backend HTTP upgrade failed",
            Self::ClientUpgrade => "Reverse proxy: frontend HTTP upgrade failed",
            Self::Copy(_) => "Reverse proxy: HTTP upgrade tunneling failed",
        }
    }

    pub(super) fn detail(&self) -> Option<String> {
        match self {
            Self::BackendUpgrade(error) => Some(error.to_string()),
            Self::ClientUpgrade => None,
            Self::Copy(error) => Some(error.to_string()),
        }
    }
}
