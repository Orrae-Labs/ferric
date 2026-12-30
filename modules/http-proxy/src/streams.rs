//! The requests that are open on a connection to a backend, and what is left of their
//! bodies after the response.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use ferric_core::shutdown::shutdown_requested;
use futures_util::StreamExt as _;
use futures_util::stream::FuturesUnordered;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::send_request::LATE_UPLOAD_LIMIT;

/// How often a connection with an abandoned upload looks whether its other requests
/// have ended.
const ABANDONED_CHECK: Duration = Duration::from_secs(1);

/// How many requests are open on a connection, tunnels included, and how many the
/// backend allows.
#[derive(Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct Streams {
    open: AtomicUsize,
    max: AtomicUsize,
    has_abandoned: AtomicBool,
    late: mpsc::UnboundedSender<Weak<OpenStream>>,
}

impl Streams {
    /// The second value has to go to [`LateUploads::limit`].
    pub(crate) fn new(max: usize) -> (Arc<Self>, LateUploads) {
        let (late, uploads) = mpsc::unbounded_channel();
        let streams = Arc::new(Self {
            open: AtomicUsize::new(0),
            max: AtomicUsize::new(max),
            has_abandoned: AtomicBool::new(false),
            late,
        });
        let uploads = LateUploads {
            streams: Arc::downgrade(&streams),
            uploads,
        };
        (streams, uploads)
    }

    pub(crate) fn set_max(&self, max: usize) {
        self.max.store(max, Ordering::Relaxed);
    }

    pub(crate) fn is_full(&self) -> bool {
        self.open.load(Ordering::Relaxed) >= self.max.load(Ordering::Relaxed)
    }

    /// Whether the connection is to close, because of an upload that the backend
    /// does not take.
    pub(crate) fn is_closing(&self) -> bool {
        self.has_abandoned.load(Ordering::Relaxed)
    }
}

/// One of the requests that are open on a connection.
///
/// The request body and the [`ResponseStream`] share it, because the request is open
/// until each of them has ended.
#[derive(Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct OpenStream {
    streams: Arc<Streams>,
}

impl Drop for OpenStream {
    fn drop(&mut self) {
        self.streams.open.fetch_sub(1, Ordering::Relaxed);
    }
}

/// The side of the response or the tunnel. Keep it for as long as that is open.
#[derive(Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ResponseStream(Arc<OpenStream>);

impl ResponseStream {
    pub(crate) fn open(streams: &Arc<Streams>) -> Self {
        streams.open.fetch_add(1, Ordering::Relaxed);
        Self(Arc::new(OpenStream {
            streams: Arc::clone(streams),
        }))
    }

    /// The side of the request body.
    pub(crate) fn upload(&self) -> Arc<OpenStream> {
        Arc::clone(&self.0)
    }
}

impl Drop for ResponseStream {
    fn drop(&mut self) {
        if Arc::strong_count(&self.0) > 1 {
            // Without the receiver, the connection has ended.
            let _ended = self.0.streams.late.send(Arc::downgrade(&self.0));
        }
    }
}

/// The request bodies that go on after their response.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct LateUploads {
    streams: Weak<Streams>,
    uploads: mpsc::UnboundedReceiver<Weak<OpenStream>>,
}

impl LateUploads {
    /// Cancels `connection` if uploads are left on it that the backend does not take in
    /// time, once nothing else is. `hyper` can end no single one of them.
    #[expect(
        clippy::future_not_send,
        reason = "zincio timers belong to one thread-per-core runtime and never move between threads"
    )]
    pub(crate) async fn limit(mut self, connection: CancellationToken) {
        let mut limits = FuturesUnordered::new();
        let mut abandoned: Vec<Weak<OpenStream>> = Vec::new();
        loop {
            tokio::select! {
                Some(upload) = self.uploads.recv() => limits.push(async {
                    tokio::select! {
                        () = zincio::time::sleep(LATE_UPLOAD_LIMIT) => {}
                        // It is no work for a client any more.
                        () = shutdown_requested() => {}
                    }
                    upload
                }),
                Some(upload) = limits.next() => abandoned.push(upload),
                () = zincio::time::sleep(ABANDONED_CHECK), if !abandoned.is_empty() => {}
                // Nobody can send a request any more, and none is open.
                else => return,
            }
            abandoned.retain(|upload| upload.strong_count() > 0);
            if abandoned.is_empty() {
                continue;
            }
            let Some(streams) = self.streams.upgrade() else {
                return;
            };
            streams.has_abandoned.store(true, Ordering::Relaxed);
            if streams.open.load(Ordering::Relaxed) <= abandoned.len() {
                connection.cancel();
                return;
            }
        }
    }
}
