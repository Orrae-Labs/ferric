//! What a backend sends, and how that fails, whichever client gets it: that of
//! `hyper` for HTTP/1, or our own ones for HTTP/2 and HTTP/3.

use std::fmt;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use ferric_observability::log_output::with_causes;
use hyper::body::{Body, Frame, SizeHint};
use quinn::ConnectionError;
use zincio_http::{Http3ClientError, Http3ResponseBody};

use crate::http2::Http2ResponseBody;
use crate::http3::describe;

/// Why a request to a backend, or its response, failed.
#[derive(Clone, Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum BackendError {
    /// The task that drives the connection can hold the same error.
    Hyper(Arc<hyper::Error>),
    Http2(Arc<h2::Error>),
    Http3 {
        error: Http3ClientError,
        /// Why the connection ended, if it is why the request failed. The stream of
        /// the request does not know.
        end_of_connection: Option<ConnectionError>,
    },
}

impl BackendError {
    pub(crate) fn http3(error: Http3ClientError, conn: &quinn::Connection) -> Self {
        let end_of_connection = conn
            .close_reason()
            // The error of the request is why Ferric closed it.
            .filter(|reason| {
                error.is_connection_failure() && !matches!(reason, ConnectionError::LocallyClosed)
            });
        Self::Http3 {
            error,
            end_of_connection,
        }
    }
}

impl From<hyper::Error> for BackendError {
    fn from(error: hyper::Error) -> Self {
        Self::Hyper(Arc::new(error))
    }
}

impl From<h2::Error> for BackendError {
    fn from(error: h2::Error) -> Self {
        Self::Http2(Arc::new(error))
    }
}

impl fmt::Display for BackendError {
    /// With the causes, because `source` has none.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Hyper(error) => write!(f, "{}", with_causes(&**error)),
            Self::Http2(error) => write!(f, "{}", with_causes(&**error)),
            Self::Http3 {
                end_of_connection: Some(reason),
                ..
            } => f.write_str(&describe(reason)),
            Self::Http3 { error, .. } => error.fmt(f),
        }
    }
}

impl std::error::Error for BackendError {}

/// The body of a response.
#[derive(Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum BackendBody {
    Hyper(hyper::body::Incoming),
    Http2(Box<Http2ResponseBody>),
    Http3 {
        body: Box<Http3ResponseBody>,
        conn: quinn::Connection,
    },
}

impl Body for BackendBody {
    type Data = Bytes;
    type Error = BackendError;

    #[inline]
    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BackendError>>> {
        match self.get_mut() {
            Self::Hyper(body) => Pin::new(body).poll_frame(cx).map_err(BackendError::from),
            Self::Http2(body) => Pin::new(&mut **body)
                .poll_frame(cx)
                .map_err(BackendError::from),
            Self::Http3 { body, conn } => Pin::new(&mut **body)
                .poll_frame(cx)
                .map_err(|error| BackendError::http3(error, conn)),
        }
    }

    #[inline]
    fn is_end_stream(&self) -> bool {
        match self {
            Self::Hyper(body) => body.is_end_stream(),
            Self::Http2(body) => body.is_end_stream(),
            Self::Http3 { body, .. } => body.is_end_stream(),
        }
    }

    #[inline]
    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Hyper(body) => body.size_hint(),
            Self::Http2(body) => body.size_hint(),
            Self::Http3 { body, .. } => body.size_hint(),
        }
    }
}
