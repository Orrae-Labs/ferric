use std::{
    collections::VecDeque,
    sync::{Arc, atomic::AtomicBool},
    task::{Context, Poll, Waker},
};

use http::{HeaderMap, Request, StatusCode, header};
use http_body::Body;
use parking_lot::Mutex;

/// How many interim responses one request can get through [`InterimResponses`].
const MAX_INTERIM_RESPONSES: u8 = 32;

type EarlyHintsResult = Result<(), std::io::Error>;

/// An interim response to write.
pub(super) struct Interim {
    pub(super) status: StatusCode,
    pub(super) headers: HeaderMap,
    /// Whoever waits until it is written.
    sender: Option<tokio::sync::Mutex<oneshot::Sender<EarlyHintsResult>>>,
}

impl Interim {
    /// Tells whoever waits, who can also be gone.
    #[inline]
    pub(super) fn finish(self, result: EarlyHintsResult) {
        if let Some(sender) = self.sender {
            let _handler_gone = sender.into_inner().send(result);
        }
    }
}

/// What the connection and the extensions of a request share.
#[derive(Default)]
pub(super) struct RequestLink {
    /// Set by the application when it takes the offer of an upgrade.
    pub(super) upgraded: AtomicBool,
    interim: Mutex<InterimState>,
}

#[derive(Default)]
struct InterimState {
    closed: bool,
    /// How many came through [`InterimResponses`].
    relayed: u8,
    queue: VecDeque<Interim>,
    receiver_waker: Option<Waker>,
}

impl RequestLink {
    /// The end of the connection. There can only be one.
    #[inline]
    pub(super) fn receiver(self: &Arc<Self>) -> InterimReceiver {
        InterimReceiver { link: self.clone() }
    }

    fn close(&self) {
        let receiver_waker = {
            let mut state = self.interim.lock();
            state.closed = true;
            state.queue.clear();
            state.receiver_waker.take()
        };
        if let Some(receiver_waker) = receiver_waker {
            receiver_waker.wake();
        }
    }
}

impl InterimState {
    fn push(&mut self, interim: Interim) -> Option<Waker> {
        self.queue.push_back(interim);
        self.receiver_waker.take()
    }
}

/// Extension of a request that can get early hints from [`send_early_hints`].
#[derive(Clone)]
pub(super) struct EarlyHints(pub(super) Arc<RequestLink>);

impl EarlyHints {
    #[inline]
    async fn send(&self, headers: HeaderMap) -> EarlyHintsResult {
        let (tx, rx) = oneshot::async_channel();
        let receiver_waker = {
            let mut state = self.0.interim.lock();
            if state.closed {
                return Err(std::io::Error::other("early hints receiver closed"));
            }
            state.push(Interim {
                status: StatusCode::EARLY_HINTS,
                headers,
                sender: Some(tokio::sync::Mutex::new(tx)),
            })
        };
        if let Some(receiver_waker) = receiver_waker {
            receiver_waker.wake();
        }
        rx.await.map_err(std::io::Error::other)?
    }
}

/// Sends interim (1xx) responses to the client of a request, such as those that a
/// proxy gets from a backend (RFC 9110 section 15.2).
///
/// [`interim_responses`] gives it. It can go to another thread, and does not keep
/// the request.
#[derive(Clone)]
pub struct InterimResponses(Arc<RequestLink>);

impl InterimResponses {
    /// Sends an interim response before the final one, without waiting for it.
    /// Fields that describe a connection or content are removed, because an
    /// interim response has neither.
    ///
    /// This does nothing
    /// - for 100, which the connection sends itself when the body is read, for 101,
    ///   which is a final response here, and for any status that is not 1xx;
    /// - for an HTTP/1.0 client, which does not know interim responses;
    /// - after the final response, and after 32 of them for one request.
    pub fn send(&self, status: StatusCode, mut headers: HeaderMap) {
        if !status.is_informational()
            || matches!(
                status,
                StatusCode::CONTINUE | StatusCode::SWITCHING_PROTOCOLS
            )
        {
            return;
        }
        for name in [
            header::CONNECTION,
            header::CONTENT_LENGTH,
            header::TE,
            header::TRAILER,
            header::TRANSFER_ENCODING,
            header::UPGRADE,
        ] {
            headers.remove(name);
        }
        headers.remove("keep-alive");
        headers.remove("proxy-connection");
        let receiver_waker = {
            let mut state = self.0.interim.lock();
            if state.closed || state.relayed >= MAX_INTERIM_RESPONSES {
                return;
            }
            state.relayed = state.relayed.saturating_add(1);
            state.push(Interim {
                status,
                headers,
                sender: None,
            })
        };
        if let Some(receiver_waker) = receiver_waker {
            receiver_waker.wake();
        }
    }
}

/// A way to send interim responses to the client of `request`. `None` if the request did not come from
/// a connection of this crate, or if [`prepare_upgrade`](crate::prepare_upgrade) took it.
#[must_use]
pub fn interim_responses<B>(request: &Request<B>) -> Option<InterimResponses> {
    let extensions = request.extensions();
    let link = extensions.get::<EarlyHints>().map(|hints| &hints.0);
    link.or_else(|| Some(&extensions.get::<crate::upgrade::Upgrade>()?.link))
        .map(|link| InterimResponses(link.clone()))
}

/// Gives the interim responses of one request to its connection, until it is
/// dropped.
pub(super) struct InterimReceiver {
    link: Arc<RequestLink>,
}

impl InterimReceiver {
    #[expect(
        clippy::needless_pass_by_ref_mut,
        reason = "one task at a time may poll, as only the last waker is kept; `cx` has the type that every `poll` function takes"
    )]
    #[inline]
    pub(super) fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<Interim> {
        let mut state = self.link.interim.lock();
        if let Some(interim) = state.queue.pop_front() {
            return Poll::Ready(interim);
        }
        match &mut state.receiver_waker {
            Some(waker) => waker.clone_from(cx.waker()),
            waker @ None => *waker = Some(cx.waker().clone()),
        }
        Poll::Pending
    }

    /// The next one that is there already.
    #[inline]
    pub(super) fn try_recv(&self) -> Option<Interim> {
        self.link.interim.lock().queue.pop_front()
    }
}

impl Drop for InterimReceiver {
    #[inline]
    fn drop(&mut self) {
        self.link.close();
    }
}

/// Sends a `103 Early Hints` response for the given request.
///
/// Early hints allow the server to push `Link` (or other) headers to the
/// client before the final response is ready, enabling the browser to begin
/// preloading resources (stylesheets, scripts, fonts, etc.) while the handler
/// is still computing the response.
///
/// # Requirements
///
/// The connection must be HTTP/2 or HTTP/3, or if HTTP/1.1, the server must
/// have been created with
/// [`Http1Options::enable_early_hints`](crate::h1::Http1Options::enable_early_hints)
/// set to `true`. When that option is enabled the handler inserts an
/// `EarlyHints` token into each request's extensions. If the token is absent
/// (i.e. early hints were not enabled) this function returns an error.
///
/// # Errors
///
/// Returns `Err` if:
/// - Early hints are not enabled on the connection (`"early hints not supported"`).
/// - The connection handler has already shut down and can no longer accept
///   interim responses.
/// - Writing the `103` response to the underlying I/O stream fails.
///
/// # Example
///
/// ```rust,ignore
/// use http::HeaderMap;
///
/// let mut link_headers = HeaderMap::new();
/// link_headers.insert(
///     http::header::LINK,
///     "</style.css>; rel=preload; as=style".parse().unwrap(),
/// );
/// send_early_hints(&mut request, link_headers).await?;
/// ```
#[inline]
pub async fn send_early_hints(
    req: &mut Request<impl Body>,
    headers: HeaderMap,
) -> Result<(), std::io::Error> {
    req.extensions()
        .get::<EarlyHints>()
        .ok_or_else(|| std::io::Error::other("early hints not supported"))?
        .send(headers)
        .await
}
