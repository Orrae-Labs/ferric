//! A low-level parsing library for CGI (and CGI-like protocols)

use std::{
    pin::Pin,
    task::{Context, Poll},
};

use bytes::Bytes;
use futures_util::Stream;
use http_body::Body;
use tokio_util::io::ReaderStream;

pub mod client;

/// A CGI-like incoming body
#[derive(Debug)]
pub struct CgiIncoming<R> {
    pub(crate) inner: Pin<Box<ReaderStream<R>>>,
}

impl<R> CgiIncoming<R>
where
    R: tokio::io::AsyncRead,
{
    /// Creates a new instance of `CgiIncoming`
    pub(crate) fn new(inner: R) -> Self {
        Self {
            inner: Box::pin(ReaderStream::new(inner)),
        }
    }
}

impl<R> Body for CgiIncoming<R>
where
    R: tokio::io::AsyncRead,
{
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        match Pin::new(&mut self.inner).poll_next(cx) {
            Poll::Ready(Some(Ok(data))) => Poll::Ready(Some(Ok(http_body::Frame::data(data)))),
            Poll::Ready(Some(Err(err))) => Poll::Ready(Some(Err(err))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

/// A map of CGI environment variables.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CgiEnvironment {
    pub(crate) inner: hashlink::LinkedHashMap<String, String>,
}

impl CgiEnvironment {
    /// Obtains an iterator over the environment variables.
    pub fn iter<'a>(&'a self) -> hashlink::linked_hash_map::Iter<'a, String, String> {
        self.inner.iter()
    }
}

impl IntoIterator for CgiEnvironment {
    type Item = (String, String);
    type IntoIter = hashlink::linked_hash_map::IntoIter<String, String>;

    fn into_iter(self) -> Self::IntoIter {
        self.inner.into_iter()
    }
}

impl<'a> IntoIterator for &'a CgiEnvironment {
    type Item = (&'a String, &'a String);
    type IntoIter = hashlink::linked_hash_map::Iter<'a, String, String>;

    fn into_iter(self) -> Self::IntoIter {
        self.inner.iter()
    }
}
