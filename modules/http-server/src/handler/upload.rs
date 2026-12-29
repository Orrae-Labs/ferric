//! Whether a request waits for the rest of its body.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};

use bytes::Bytes;
use ferric_http::HttpRequest;
use http_body::{Body, Frame, SizeHint};
use http_body_util::BodyExt;

/// Whether somebody reads the body of a request and the client has not sent the
/// next part.
///
/// Such a request ends with 408 at the timeout, and others do not, because a
/// client may repeat a request after 408 (RFC 9110 section 15.5.9).
#[derive(Clone, Default)]
#[cfg_attr(
    not(feature = "fuzz"),
    expect(
        unreachable_pub,
        reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
    )
)]
pub struct Upload(Arc<AtomicBool>);

impl Upload {
    pub(super) fn waits_for_client(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }

    /// Puts the body of a request into a box, and watches it if there is one.
    pub(crate) fn watch<B>(request: http::Request<B>) -> (HttpRequest, Option<Self>)
    where
        B: Body<Data = Bytes, Error = io::Error> + Send + Unpin + 'static,
    {
        if request.body().is_end_stream() {
            return (request.map(BodyExt::boxed_unsync), None);
        }
        let upload = Self::default();
        let request = request.map(|body| {
            let watched = WatchedBody {
                body,
                upload: upload.clone(),
            };
            watched.boxed_unsync()
        });
        (request, Some(upload))
    }
}

struct WatchedBody<B> {
    body: B,
    upload: Upload,
}

impl<B: Body + Unpin> Body for WatchedBody<B> {
    type Data = B::Data;
    type Error = B::Error;

    #[inline]
    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        let frame = Pin::new(&mut this.body).poll_frame(cx);
        this.upload.0.store(frame.is_pending(), Ordering::Relaxed);
        frame
    }

    #[inline]
    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    #[inline]
    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}
