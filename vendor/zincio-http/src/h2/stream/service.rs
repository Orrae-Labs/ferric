use super::*;

enum ServicePoll<ResB> {
    /// The stream task is done (response fully handed over).
    Done,
    /// The handler failed: nothing answers the stream, so it is reset.
    Failed,
    /// Waiting on a response or early hints.
    Pending,
    /// The final response is ready to be piped to the connection.
    Body(ResB),
    /// The stream is upgraded
    Upgrade(
        super::super::upgrade::UpgradedSendStreamTask,
        kanal::AsyncSender<u32>,
    ),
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
    pub(crate) struct StreamDriver<Fut, ResB> {
        #[pin]
        outbound: SendSlot<StreamMsg>,
        // Pokes the connection's drive loop when a message lands in
        // the channel, so responses are delivered even while the peer
        // idles.
        wake_tx: kanal::AsyncSender<()>,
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
            #[pin]
            early_hints_rx: EarlyHintsReceiver,
            response_done: bool,
            headers: Option<http::response::Parts>,
            body: Option<ResB>,
            send_continue: bool,
            send_continue_body: Option<Arc<AtomicBool>>,
            continue_sent: bool,
            early_hints_open: bool,
            extended_connect: bool,
            is_head: bool,
            upgrade: Option<(
                oneshot::Sender<crate::Upgraded>,
                Arc<AtomicBool>,
                kanal::AsyncReceiver<super::BodyMsg>,
            )>,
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
            task: super::super::upgrade::UpgradedSendStreamTask,
            _reset_tx: kanal::AsyncSender<u32>,
        },
    }
}

impl<Fut, ResB> StreamDriver<Fut, ResB> {
    #[allow(clippy::too_many_arguments)]
    #[inline]
    pub(crate) fn new(
        response_fut: Fut,
        msg_tx: kanal::AsyncSender<StreamMsg>,
        wake_tx: kanal::AsyncSender<()>,
        early_hints_rx: EarlyHintsReceiver,
        send_continue: bool,
        send_continue_body: Option<Arc<AtomicBool>>,
        extended_connect: bool,
        is_head: bool,
        upgrade: Option<(
            oneshot::Sender<crate::Upgraded>,
            Arc<AtomicBool>,
            kanal::AsyncReceiver<super::BodyMsg>,
        )>,
    ) -> Self {
        Self {
            outbound: SendSlot::new(msg_tx),
            wake_tx,
            // Grows on demand; steady state holds only a few messages.
            queue: VecDeque::new(),
            done: false,
            state: StreamDriverState::Service {
                response_fut,
                early_hints_rx,
                response_done: false,
                headers: None,
                body: None,
                send_continue,
                send_continue_body,
                continue_sent: false,
                early_hints_open: true,
                extended_connect,
                is_head,
                upgrade,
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
                    let _ = this.wake_tx.try_send(());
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
                    early_hints_rx,
                    response_done,
                    headers,
                    body,
                    send_continue,
                    send_continue_body,
                    continue_sent,
                    early_hints_open,
                    extended_connect,
                    is_head,
                    upgrade,
                } => {
                    match Self::poll_service(
                        this.outbound.as_mut(),
                        this.wake_tx,
                        response_fut,
                        early_hints_rx,
                        response_done,
                        headers,
                        body,
                        send_continue,
                        send_continue_body,
                        continue_sent,
                        early_hints_open,
                        *extended_connect,
                        *is_head,
                        upgrade,
                        cx,
                    ) {
                        ServicePoll::Done => {}
                        // Queued, so the connection sees it before the terminal
                        // `Closed` and drops the stream.
                        ServicePoll::Failed => this.queue.push_back(StreamMsg::Reset {
                            error_code: crate::h2::error::Reason::InternalError.code(),
                        }),
                        ServicePoll::Pending => return Poll::Pending,
                        ServicePoll::Body(body) => {
                            let headers = headers.take();
                            this.state.set(StreamDriverState::Body {
                                headers,
                                body,
                                body_end: false,
                                first_frame: None,
                            });
                            continue;
                        }
                        ServicePoll::Upgrade(task, reset_tx) => {
                            this.state.set(StreamDriverState::Upgrade {
                                task,
                                _reset_tx: reset_tx,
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
                        this.wake_tx,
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
                StreamDriverProj::Upgrade { task, .. } => match task.poll(cx) {
                    Poll::Ready(()) => {}
                    Poll::Pending => return Poll::Pending,
                },
            }
            // Terminal message: the outer drain loop delivers it before
            // the task exits, so the connection always sees Closed.
            this.queue.push_back(StreamMsg::Closed);
            *this.done = true;
            continue;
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
    /// `100 Continue` trigger and early hints. Returns only with the
    /// outbound channel drained.
    #[allow(clippy::too_many_arguments)]
    #[inline]
    fn poll_service(
        mut outbound: Pin<&mut SendSlot<StreamMsg>>,
        wake_tx: &kanal::AsyncSender<()>,
        mut response_fut: Pin<&mut Fut>,
        mut early_hints_rx: Pin<&mut EarlyHintsReceiver>,
        response_done: &mut bool,
        headers: &mut Option<http::response::Parts>,
        body: &mut Option<ResB>,
        send_continue: &bool,
        send_continue_body: &Option<Arc<AtomicBool>>,
        continue_sent: &mut bool,
        early_hints_open: &mut bool,
        extended_connect: bool,
        is_head: bool,
        upgrade: &mut Option<(
            oneshot::Sender<crate::Upgraded>,
            Arc<AtomicBool>,
            kanal::AsyncReceiver<super::BodyMsg>,
        )>,
        cx: &mut Context<'_>,
    ) -> ServicePoll<ResB> {
        loop {
            if *response_done {
                if let Some((upgrade_tx, upgraded, recv_stream)) = upgrade.take() {
                    if upgraded.load(Ordering::Relaxed) {
                        // Resets arrive by dropping this driver, so nothing is
                        // sent here. A closed channel would mean a reset.
                        let (reset_tx, reset_rx) = kanal::bounded_async(1);
                        let (upgraded, task) = super::super::upgrade::pair(
                            recv_stream,
                            outbound.sender().clone(),
                            reset_rx,
                            wake_tx.clone(),
                        );
                        let _ = upgrade_tx.send(crate::Upgraded::new(upgraded, None));
                        return ServicePoll::Upgrade(task, reset_tx);
                    }
                }

                match body.take() {
                    Some(body) => return ServicePoll::Body(body),
                    None => return ServicePoll::Done,
                }
            }
            if let Poll::Ready(result) = response_fut.as_mut().poll(cx) {
                let Ok(response) = result else {
                    // Handler error: no reply, so the stream is reset (as hyper
                    // does); left alone, the client would wait on it and the
                    // connection keep it for good.
                    *response_done = true;
                    return ServicePoll::Failed;
                };
                if *send_continue && !*continue_sent {
                    if !response.status().is_client_error() && !response.status().is_server_error()
                    {
                        let mut interim = Response::new(());
                        *interim.status_mut() = StatusCode::CONTINUE;
                        let (parts, _) = interim.into_parts();

                        match Self::send(
                            outbound.as_mut(),
                            wake_tx,
                            StreamMsg::Informational { parts },
                            cx,
                        ) {
                            Poll::Ready(()) => {}
                            Poll::Pending => return ServicePoll::Pending,
                        }
                    }
                    *continue_sent = true;
                }
                let (response_is_end_stream, mut parts, response_body) = if !is_head {
                    let response_is_end_stream =
                        response.body().is_end_stream() && !extended_connect;
                    let (parts, response_body) = response.into_parts();
                    (response_is_end_stream, parts, Some(response_body))
                } else {
                    let (parts, _) = response.into_parts();
                    (true, parts, None)
                };

                if extended_connect && parts.status == StatusCode::SWITCHING_PROTOCOLS {
                    // HTTP/2 upgrades use 200 OK, not 101 Switching Protocols
                    parts.status = StatusCode::OK;
                }
                if response_is_end_stream || extended_connect {
                    match Self::send(
                        outbound.as_mut(),
                        wake_tx,
                        StreamMsg::Headers {
                            parts,
                            end_stream: response_is_end_stream,
                        },
                        cx,
                    ) {
                        Poll::Ready(()) => {}
                        Poll::Pending => return ServicePoll::Pending,
                    }
                } else {
                    *headers = Some(parts);
                }
                *body = response_body;
                *response_done = true;
                continue;
            }
            if *send_continue
                && !*continue_sent
                && send_continue_body
                    .as_ref()
                    .is_some_and(|flag| flag.load(Ordering::Relaxed))
            {
                let mut interim = Response::new(());
                *interim.status_mut() = StatusCode::CONTINUE;
                let (parts, _) = interim.into_parts();
                match Self::send(
                    outbound.as_mut(),
                    wake_tx,
                    StreamMsg::Informational { parts },
                    cx,
                ) {
                    Poll::Ready(()) => {}
                    Poll::Pending => return ServicePoll::Pending,
                }
                *continue_sent = true;
                continue;
            }
            if *early_hints_open {
                match early_hints_rx.poll_recv(cx) {
                    Poll::Ready(Some((headers, sender))) => {
                        let mut interim = Response::new(());
                        *interim.status_mut() = StatusCode::EARLY_HINTS;
                        *interim.headers_mut() = headers;
                        let (parts, _) = interim.into_parts();
                        match Self::send(
                            outbound.as_mut(),
                            wake_tx,
                            StreamMsg::Informational { parts },
                            cx,
                        ) {
                            Poll::Ready(()) => {}
                            Poll::Pending => return ServicePoll::Pending,
                        }
                        // The write itself happens later on the
                        // connection task; enqueueing is the failure
                        // surface that matters here.
                        sender.into_inner().send(Ok(())).ok();
                        continue;
                    }
                    Poll::Ready(None) => {
                        *early_hints_open = false;
                        continue;
                    }
                    Poll::Pending => {}
                }
            }
            return ServicePoll::Pending;
        }
    }

    /// Enqueues one outbound message, parking until the channel has
    /// room. `Pending` means the sender is parked (by `poll_ready` it
    /// will be woken when the connection task drains); `Ready(())`
    /// means the message was delivered or the connection is gone.
    #[inline]
    fn send(
        mut outbound: Pin<&mut SendSlot<StreamMsg>>,
        wake_tx: &kanal::AsyncSender<()>,
        msg: StreamMsg,
        cx: &mut Context<'_>,
    ) -> Poll<()> {
        match outbound.as_mut().poll_sent(cx) {
            Poll::Ready(Some(Ok(()))) => {
                let _ = wake_tx.try_send(());
            }
            Poll::Ready(Some(Err(_))) => return Poll::Ready(()),
            Poll::Ready(None) => {}
            Poll::Pending => return Poll::Pending,
        }

        outbound.as_mut().start_send(msg);
        match outbound.poll_sent(cx) {
            Poll::Ready(Some(Ok(()))) => {
                let _ = wake_tx.try_send(());
                Poll::Ready(())
            }
            Poll::Ready(Some(Err(_)) | None) => Poll::Ready(()),
            Poll::Pending => Poll::Pending,
        }
    }

    /// Pipes the response body to the connection: DATA frames, then an
    /// END_STREAM (empty DATA when the body yields nothing more, or a
    /// HEADERS block carrying trailers).
    #[allow(clippy::too_many_arguments)]
    #[inline]
    fn poll_body(
        mut outbound: Pin<&mut SendSlot<StreamMsg>>,
        wake_tx: &kanal::AsyncSender<()>,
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
                        let _ = wake_tx.try_send(());
                    }
                    return Poll::Pending;
                }
            }

            if *end {
                return Poll::Ready(());
            }

            let poll_frame = if let Some(frame) = first_frame.take() {
                Poll::Ready(Some(Ok(frame)))
            } else {
                body.as_mut().poll_frame(cx)
            };
            match poll_frame {
                Poll::Ready(Some(Ok(frame))) => {
                    if let Some(headers) = headers.take() {
                        *first_frame = Some(frame);
                        let msg = StreamMsg::Headers {
                            parts: headers,
                            end_stream: false,
                        };

                        outbound.as_mut().start_send(msg);

                        continue;
                    }

                    match frame.into_data() {
                        Ok(data) => {
                            let end_stream = body.is_end_stream();

                            if data.is_empty() && !end_stream {
                                // Reduce unnecessary data transfers
                                continue;
                            }

                            let msg = StreamMsg::Data { data, end_stream };

                            outbound.as_mut().start_send(msg);
                        }
                        Err(frame) => match frame.into_trailers() {
                            Ok(trailers) => {
                                outbound
                                    .as_mut()
                                    .start_send(StreamMsg::Trailers { trailers });
                                *end = true;
                            }
                            Err(_) => return Poll::Ready(()),
                        },
                    }
                }
                Poll::Ready(Some(Err(_))) => {
                    let msg = StreamMsg::Reset {
                        error_code: crate::h2::error::Reason::InternalError.code(),
                    };
                    outbound.as_mut().start_send(msg);
                    *end = true;
                }
                Poll::Ready(None) => {
                    if let Some(headers) = headers.take() {
                        let msg = StreamMsg::Headers {
                            parts: headers,
                            end_stream: true,
                        };

                        outbound.as_mut().start_send(msg);
                        *end = true;

                        continue;
                    }

                    // The body has no more frames: close with an empty
                    // END_STREAM DATA frame.
                    let msg = StreamMsg::Data {
                        data: Bytes::new(),
                        end_stream: true,
                    };
                    outbound.as_mut().start_send(msg);
                    *end = true;
                }
                // The body has nothing yet, but the client can use the head: an event
                // stream is open then, and a gRPC client may send its first message.
                Poll::Pending if headers.is_some() => {
                    if let Some(parts) = headers.take() {
                        outbound.as_mut().start_send(StreamMsg::Headers {
                            parts,
                            end_stream: false,
                        });
                    }
                }
                Poll::Pending => {
                    if flush {
                        let _ = wake_tx.try_send(());
                    }
                    return Poll::Pending;
                }
            }
        }
    }
}
