use std::task::ready;

use super::{
    Arc, AtomicBool, Body, BodyEvent, BodyReader, Bytes, Context, Future, HeaderMap, Interim,
    InterimReceiver, Ordering, Pin, Poll, RequestLink, Response, SendSlot, StatusCode, StreamMsg,
    ToConnection, VecDeque, pin_project,
};
use crate::content::is_without_content;
use crate::h2::error::Reason;

/// What the stream task has to know about the request.
pub(in crate::h2) struct Exchange {
    /// Set once the handler reads the body. `None` when the request does not
    /// wait for a `100 Continue` response.
    pub(in crate::h2) continue_wanted: Option<Arc<AtomicBool>>,
    pub(in crate::h2) interim: InterimReceiver,
    /// A CONNECT request, plain or extended.
    pub(in crate::h2) is_connect: bool,
    pub(in crate::h2) is_head: bool,
    pub(in crate::h2) tunnel_offer: Option<TunnelOffer>,
}

/// The offer to take the stream of a CONNECT request over as a tunnel.
pub(in crate::h2) struct TunnelOffer {
    pub(in crate::h2) sender: oneshot::Sender<crate::Upgraded>,
    /// Set by the application when it takes the offer.
    pub(in crate::h2) link: Arc<RequestLink>,
    pub(in crate::h2) body: BodyReader,
    /// How the stream is reset if the tunnel breaks off.
    pub(in crate::h2) abort_reason: Reason,
}

/// What a poll of the response body leads to.
enum BodyStep {
    Send(StreamMsg),
    /// The frame has nothing to send.
    Skip,
    /// The body has nothing yet.
    Wait,
    /// The body gave a frame that HTTP/2 cannot carry.
    Stop,
}

enum ServicePoll<ResB> {
    /// The stream task is done (response fully handed over).
    Done,
    /// The handler failed: nothing answers the stream, so it is reset.
    Failed,
    /// Waiting on a response or early hints.
    Pending,
    /// The final response is ready to be piped to the connection. The
    /// headers are left out if they are on their way already.
    Body {
        headers: Option<http::response::Parts>,
        body: ResB,
    },
    /// The stream is upgraded
    Upgrade(Box<Tunnel>),
}

pin_project! {
    /// Drives one stream task: runs the user's `request_fn`, forwards
    /// interim and final responses to the connection, and pipes the
    /// response body as chunks.
    ///
    /// The task stops when the response is fully handed over, and enqueues
    /// [`StreamMsg::Closed`] first, so that the connection can drop its
    /// per-stream state. When the peer resets the stream, or when the
    /// connection goes away, the connection drops the task.
    pub(in crate::h2) struct StreamDriver<Fut, ResB> {
        #[pin]
        outbound: SendSlot<StreamMsg>,
        connection: ToConnection,
        queue: VecDeque<StreamMsg>,
        // Set once the terminal StreamMsg::Closed lands in the queue;
        // the task only drains from then on.
        done: bool,
        #[pin]
        state: StreamDriverState<Fut, ResB>,
    }
}

pin_project! {
    #[project = StreamDriverProj]
    enum StreamDriverState<Fut, ResB> {
        Service {
            #[pin]
            response_fut: Fut,
            exchange: Exchange,
            continue_sent: bool,
        },
        Body {
            headers: Option<http::response::Parts>,
            #[pin]
            body: ResB,
            body_end: bool,
            first_frame: Option<http_body::Frame<Bytes>>,
        },
        Upgrade {
            #[pin]
            tunnel: Pin<Box<Tunnel>>,
        },
    }
}

/// What a tunnel still gets from the client.
enum TunnelBody {
    Open(BodyReader),
    Ended,
    /// The stream was reset or lost before its end.
    Broken,
}

pin_project! {
    /// Moves the data of an upgraded stream in both directions, until both have
    /// ended or its owner has dropped it. Each direction ends on its own (RFC
    /// 9113 Section 8.5).
    struct Tunnel {
        #[pin]
        outgoing: super::super::upgrade::UpgradedSendStreamTask,
        outgoing_done: bool,
        // Room for one message: a chunk counts as read once the owner has taken
        // the one before it.
        #[pin]
        incoming: SendSlot<super::BodyMsg>,
        body: TunnelBody,
        // Resolves by the drop of its sender, when the owner drops the stream.
        #[pin]
        closed: oneshot::AsyncReceiver<()>,
        // Final once the owner has dropped the stream.
        is_aborted: Arc<AtomicBool>,
        abort_reason: Reason,
        // Resets arrive by dropping this, so nothing is sent here. A closed
        // channel would mean a reset.
        _reset_tx: kanal::AsyncSender<u32>,
    }
}

impl Tunnel {
    fn new(
        body: BodyReader,
        abort_reason: Reason,
        connection: ToConnection,
    ) -> (crate::Upgraded, Self) {
        let is_aborted = Arc::new(AtomicBool::new(false));
        let (incoming_tx, incoming_rx) = kanal::bounded_async(1);
        let (reset_tx, reset_rx) = kanal::bounded_async(1);
        let (io, outgoing, closed) =
            super::super::upgrade::pair(incoming_rx, connection, reset_rx, Arc::clone(&is_aborted));
        let tunnel = Self {
            outgoing,
            outgoing_done: false,
            incoming: SendSlot::new(incoming_tx),
            body: TunnelBody::Open(body),
            closed,
            is_aborted: Arc::clone(&is_aborted),
            abort_reason,
            _reset_tx: reset_tx,
        };
        (crate::Upgraded::of_stream(io, is_aborted), tunnel)
    }

    /// Passes on what has arrived. `Pending` while the owner has a message to
    /// take, `Ready` when there is none.
    fn poll_incoming(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let mut this = self.project();
        loop {
            if let Some(Err(_)) = ready!(this.incoming.as_mut().poll_sent(cx)) {
                // The owner is gone.
                *this.body = TunnelBody::Ended;
            }
            let TunnelBody::Open(body) = &*this.body else {
                return Poll::Ready(());
            };
            let message = match body.poll_next(cx) {
                Poll::Ready(BodyEvent::Data(data)) => super::BodyMsg::Data(data),
                Poll::Ready(BodyEvent::Trailers(_)) => super::BodyMsg::Trailers,
                Poll::Ready(BodyEvent::End) => {
                    *this.body = TunnelBody::Ended;
                    super::BodyMsg::EndStream
                }
                Poll::Ready(BodyEvent::Broken) => {
                    *this.body = TunnelBody::Broken;
                    return Poll::Ready(());
                }
                Poll::Pending => return Poll::Ready(()),
            };
            this.incoming.as_mut().start_send(message);
        }
    }
}

/// How the owner of a tunnel ended it.
enum TunnelEnd {
    Closed,
    Aborted(Reason),
}

impl Future for Tunnel {
    type Output = TunnelEnd;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let incoming = self.as_mut().poll_incoming(cx);
        let this = self.project();
        if matches!(this.body, TunnelBody::Broken) {
            return Poll::Ready(TunnelEnd::Closed);
        }
        if !*this.outgoing_done {
            ready!(this.outgoing.poll(cx));
            *this.outgoing_done = true;
        }
        if this.closed.poll(cx).is_ready() {
            let is_aborted = this.is_aborted.load(Ordering::Acquire);
            return Poll::Ready(if is_aborted {
                TunnelEnd::Aborted(*this.abort_reason)
            } else {
                TunnelEnd::Closed
            });
        }
        ready!(incoming);
        // The owner can go on reading after its own end.
        match this.body {
            TunnelBody::Open(_) => Poll::Pending,
            TunnelBody::Ended | TunnelBody::Broken => Poll::Ready(TunnelEnd::Closed),
        }
    }
}

impl<Fut, ResB> StreamDriver<Fut, ResB> {
    #[inline]
    pub(in crate::h2) fn new(
        response_fut: Fut,
        connection: ToConnection,
        exchange: Exchange,
    ) -> Self {
        Self {
            outbound: SendSlot::new(connection.messages.clone()),
            connection,
            // Grows on demand; steady state holds only a few messages.
            queue: VecDeque::new(),
            done: false,
            state: StreamDriverState::Service {
                response_fut,
                exchange,
                continue_sent: false,
            },
        }
    }
}

impl<Fut, ResB, ResBE, ResE> Future for StreamDriver<Fut, ResB>
where
    Fut: Future<Output = Result<Response<ResB>, ResE>>,
    ResB: Body<Data = Bytes, Error = ResBE> + Unpin,
    ResBE: std::error::Error + 'static,
    ResE: std::error::Error + 'static,
{
    type Output = ();

    #[inline]
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut this = self.project();
        loop {
            match this.outbound.as_mut().poll_sent(cx) {
                Poll::Ready(Some(Ok(()))) => {
                    this.connection.wake();
                }
                Poll::Ready(Some(Err(_))) => return Poll::Ready(()),
                Poll::Ready(None) => {}
                Poll::Pending => return Poll::Pending,
            }
            // Drain the outbound queue first: the states are only
            // driven again once the queue is empty, so a completed
            // response or body frame is never re-read.
            if let Some(msg) = this.queue.pop_front() {
                this.outbound.as_mut().start_send(msg);
                continue;
            }
            if *this.done {
                return Poll::Ready(());
            }
            match this.state.as_mut().project() {
                StreamDriverProj::Service {
                    response_fut,
                    exchange,
                    continue_sent,
                } => {
                    match Self::poll_service(
                        this.connection,
                        this.queue,
                        response_fut,
                        exchange,
                        continue_sent,
                        cx,
                    ) {
                        ServicePoll::Done => {}
                        // Queued, so the connection sees it before the terminal
                        // `Closed` and drops the stream.
                        ServicePoll::Failed => this.queue.push_back(StreamMsg::Reset {
                            error_code: crate::h2::error::Reason::InternalError.code(),
                        }),
                        // What it has to say goes out before it is polled again.
                        ServicePoll::Pending if !this.queue.is_empty() => continue,
                        ServicePoll::Pending => return Poll::Pending,
                        ServicePoll::Body { headers, body } => {
                            this.state.set(StreamDriverState::Body {
                                headers,
                                body,
                                body_end: false,
                                first_frame: None,
                            });
                            continue;
                        }
                        ServicePoll::Upgrade(tunnel) => {
                            this.state.set(StreamDriverState::Upgrade {
                                tunnel: Box::into_pin(tunnel),
                            });
                            continue;
                        }
                    }
                }
                StreamDriverProj::Body {
                    headers,
                    body,
                    body_end,
                    first_frame,
                } => {
                    match Self::poll_body(
                        this.outbound.as_mut(),
                        this.connection,
                        headers,
                        first_frame,
                        body,
                        body_end,
                        cx,
                    ) {
                        Poll::Ready(()) => {}
                        Poll::Pending => return Poll::Pending,
                    }
                }
                StreamDriverProj::Upgrade { tunnel } => match tunnel.poll(cx) {
                    Poll::Ready(TunnelEnd::Closed) => {}
                    // Queued like that of a failed handler.
                    Poll::Ready(TunnelEnd::Aborted(reason)) => {
                        this.queue.push_back(StreamMsg::Reset {
                            error_code: reason.code(),
                        });
                    }
                    Poll::Pending => return Poll::Pending,
                },
            }
            // Terminal message: the outer drain loop delivers it before
            // the task exits, so the connection always sees Closed.
            this.queue.push_back(StreamMsg::Closed);
            *this.done = true;
        }
    }
}

impl<Fut, ResB, ResBE, ResE> StreamDriver<Fut, ResB>
where
    Fut: Future<Output = Result<Response<ResB>, ResE>>,
    ResB: Body<Data = Bytes, Error = ResBE> + Unpin,
    ResBE: std::error::Error + 'static,
    ResE: std::error::Error + 'static,
{
    /// Polls the service state: the response future, the
    /// `100 Continue` trigger and other interim responses. Messages go into `queue`,
    /// never straight into the channel: that can be full, and the response
    /// future must not be polled again to find out.
    #[inline]
    fn poll_service(
        connection: &ToConnection,
        queue: &mut VecDeque<StreamMsg>,
        mut response_fut: Pin<&mut Fut>,
        exchange: &mut Exchange,
        continue_sent: &mut bool,
        cx: &mut Context<'_>,
    ) -> ServicePoll<ResB> {
        loop {
            if let Poll::Ready(result) = response_fut.as_mut().poll(cx) {
                let Ok(response) = result else {
                    // Handler error: no reply, so the stream is reset (as hyper
                    // does); left alone, the client would wait on it and the
                    // connection keep it for good.
                    return ServicePoll::Failed;
                };
                // What came before the final response goes out before it.
                while let Some(interim) = exchange.interim.try_recv() {
                    queue_interim(queue, interim);
                }
                if exchange.continue_wanted.is_some()
                    && !*continue_sent
                    && !response.status().is_client_error()
                    && !response.status().is_server_error()
                {
                    queue.push_back(interim_response(StatusCode::CONTINUE, HeaderMap::new()));
                }
                return Self::start_response(connection, queue, exchange, response);
            }
            if !*continue_sent
                && exchange
                    .continue_wanted
                    .as_ref()
                    .is_some_and(|wanted| wanted.load(Ordering::Relaxed))
            {
                queue.push_back(interim_response(StatusCode::CONTINUE, HeaderMap::new()));
                *continue_sent = true;
                continue;
            }
            if let Poll::Ready(interim) = exchange.interim.poll_recv(cx) {
                queue_interim(queue, interim);
                continue;
            }
            return ServicePoll::Pending;
        }
    }

    /// Decides how the stream goes on after the handler has responded.
    #[inline]
    fn start_response(
        connection: &ToConnection,
        queue: &mut VecDeque<StreamMsg>,
        exchange: &mut Exchange,
        response: Response<ResB>,
    ) -> ServicePoll<ResB> {
        let is_connect = exchange.is_connect;
        let (mut parts, body) = response.into_parts();
        if is_connect && parts.status == StatusCode::SWITCHING_PROTOCOLS {
            // HTTP/2 upgrades use 200 OK, not 101 Switching Protocols
            parts.status = StatusCode::OK;
        }
        // Another part of the server can have replaced the response after the handler has taken the
        // offer, and only a 2xx opens a tunnel (RFC 9110 section 9.3.6).
        let offer = exchange.tunnel_offer.take().filter(|offer| {
            parts.status.is_success() && offer.link.upgraded.load(Ordering::Relaxed)
        });
        let head_only = offer.is_none() && (exchange.is_head || is_without_content(parts.status));
        let end_stream = head_only || (body.is_end_stream() && !is_connect);
        // Other headers wait for the first frame of the body.
        let headers = if end_stream || is_connect {
            queue.push_back(StreamMsg::Headers { parts, end_stream });
            None
        } else {
            Some(parts)
        };

        if let Some(offer) = offer {
            let (io, tunnel) = Tunnel::new(offer.body, offer.abort_reason, connection.clone());
            let _application_gone = offer.sender.send(io);
            return ServicePoll::Upgrade(Box::new(tunnel));
        }
        if head_only {
            return ServicePoll::Done;
        }
        ServicePoll::Body { headers, body }
    }

    /// Pipes the response body to the connection: DATA frames, then an
    /// `END_STREAM` (empty DATA when the body yields nothing more, or a
    /// HEADERS block carrying trailers).
    #[inline]
    fn poll_body(
        mut outbound: Pin<&mut SendSlot<StreamMsg>>,
        connection: &ToConnection,
        headers: &mut Option<http::response::Parts>,
        first_frame: &mut Option<http_body::Frame<Bytes>>,
        mut body: Pin<&mut ResB>,
        end: &mut bool,
        cx: &mut Context<'_>,
    ) -> Poll<()> {
        let mut flush = false;
        loop {
            match outbound.as_mut().poll_sent(cx) {
                Poll::Ready(Some(Ok(()))) => {
                    if !*end {
                        flush = true;
                    }
                }
                Poll::Ready(Some(Err(_))) => return Poll::Ready(()),
                Poll::Ready(None) => {}
                Poll::Pending => {
                    if flush {
                        connection.wake();
                    }
                    return Poll::Pending;
                }
            }

            if *end {
                return Poll::Ready(());
            }
            if connection.queue.poll_room(cx).is_pending() {
                if flush {
                    connection.wake();
                }
                return Poll::Pending;
            }

            let polled = first_frame.take().map_or_else(
                || body.as_mut().poll_frame(cx),
                |frame| Poll::Ready(Some(Ok(frame))),
            );
            match Self::body_step(connection, headers, first_frame, &body, end, polled) {
                BodyStep::Send(message) => outbound.as_mut().start_send(message),
                BodyStep::Skip => {}
                BodyStep::Stop => return Poll::Ready(()),
                BodyStep::Wait => {
                    if flush {
                        connection.wake();
                    }
                    return Poll::Pending;
                }
            }
        }
    }

    /// Turns what the response body gave into a message. The headers go before
    /// the first frame, which waits in `first_frame` for the next step. `end`
    /// is set with the last message.
    #[inline]
    fn body_step(
        connection: &ToConnection,
        headers: &mut Option<http::response::Parts>,
        first_frame: &mut Option<http_body::Frame<Bytes>>,
        body: &ResB,
        end: &mut bool,
        polled: Poll<Option<Result<http_body::Frame<Bytes>, ResBE>>>,
    ) -> BodyStep {
        match polled {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(parts) = headers.take() {
                    *first_frame = Some(frame);
                    return BodyStep::Send(StreamMsg::Headers {
                        parts,
                        end_stream: false,
                    });
                }
                let frame = match frame.into_data() {
                    Ok(data) => {
                        let end_stream = body.is_end_stream();
                        if data.is_empty() && !end_stream {
                            // Reduce unnecessary data transfers
                            return BodyStep::Skip;
                        }
                        return BodyStep::Send(connection.data(data, end_stream));
                    }
                    Err(frame) => frame,
                };
                let Ok(trailers) = frame.into_trailers() else {
                    return BodyStep::Stop;
                };
                *end = true;
                BodyStep::Send(StreamMsg::Trailers { trailers })
            }
            Poll::Ready(Some(Err(_))) => {
                *end = true;
                BodyStep::Send(StreamMsg::Reset {
                    error_code: crate::h2::error::Reason::InternalError.code(),
                })
            }
            Poll::Ready(None) => {
                *end = true;
                // Without headers to carry it, an empty DATA frame ends the stream.
                let last = StreamMsg::Data {
                    data: Bytes::new(),
                    end_stream: true,
                };
                BodyStep::Send(headers.take().map_or(last, |parts| StreamMsg::Headers {
                    parts,
                    end_stream: true,
                }))
            }
            // The body has nothing yet, but the client can use the head: an event
            // stream is open then, and a gRPC client may send its first message.
            Poll::Pending => headers.take().map_or(BodyStep::Wait, |parts| {
                BodyStep::Send(StreamMsg::Headers {
                    parts,
                    end_stream: false,
                })
            }),
        }
    }
}

/// Queues an interim response that somebody asked for.
fn queue_interim(queue: &mut VecDeque<StreamMsg>, mut interim: Interim) {
    let headers = std::mem::take(&mut interim.headers);
    queue.push_back(interim_response(interim.status, headers));
    // The write itself happens later on the connection task; enqueueing is the
    // failure surface that matters here.
    interim.finish(Ok(()));
}

/// An interim response, which goes out before the final one.
fn interim_response(status: StatusCode, headers: HeaderMap) -> StreamMsg {
    let mut response = Response::new(());
    *response.status_mut() = status;
    *response.headers_mut() = headers;
    let (parts, ()) = response.into_parts();
    StreamMsg::Informational { parts }
}
