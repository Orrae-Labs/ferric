use std::{collections::VecDeque, mem};

use rustc_hash::FxHashMap;

use super::{
    Recv, Send, ShouldTransmit, StreamEvent, StreamHalf, WINDOW_UPDATE_FRACTION,
    pending::PendingStreamsQueue,
};
use crate::{
    Dir, Side, StreamId, TransportConfig, VarInt, per::PerDir,
    transport_parameters::TransportParameters,
};

mod receive;
#[cfg(test)]
mod tests;
mod write;

/// Wrapper around `Recv` that facilitates reusing `Recv` instances
#[derive(Debug)]
pub(super) enum StreamRecv {
    /// A `Recv` that is ready to be opened
    Free(Box<Recv>),
    /// A `Recv` that has been opened
    Open(Box<Recv>),
}

impl StreamRecv {
    /// Returns a reference to the inner `Recv` if the stream is open
    pub(super) fn as_open_recv(&self) -> Option<&Recv> {
        match self {
            Self::Open(r) => Some(r),
            Self::Free(_) => None,
        }
    }

    // Returns a mutable reference to the inner `Recv` if the stream is open
    pub(super) fn as_open_recv_mut(&mut self) -> Option<&mut Recv> {
        match self {
            Self::Open(r) => Some(r),
            Self::Free(_) => None,
        }
    }

    // Returns the inner `Recv`
    #[expect(
        clippy::unnecessary_box_returns,
        reason = "the stream stays where it is allocated"
    )]
    pub(super) fn into_inner(self) -> Box<Recv> {
        match self {
            Self::Free(r) | Self::Open(r) => r,
        }
    }

    // Reinitialize the stream so the inner `Recv` can be reused
    pub(super) fn free(self, initial_max_data: u64) -> Self {
        match self {
            Self::Free(recv) => Self::Free(recv),
            Self::Open(mut recv) => {
                recv.reinit(initial_max_data);
                Self::Free(recv)
            }
        }
    }
}

pub(in crate::connection) struct StreamsState {
    pub(super) side: Side,
    // Set of streams that are currently open, or could be immediately opened by the peer
    pub(super) send: FxHashMap<StreamId, Option<Box<Send>>>,
    pub(super) recv: FxHashMap<StreamId, Option<StreamRecv>>,
    pub(super) free_recv: Vec<StreamRecv>,
    pub(super) next: PerDir<u64>,
    /// Maximum number of locally-initiated streams that may be opened over the lifetime of the
    /// connection so far, per direction
    pub(super) max: PerDir<u64>,
    /// Maximum number of remotely-initiated streams that may be opened over the lifetime of the
    /// connection so far, per direction
    pub(super) max_remote: PerDir<u64>,
    /// Value of `max_remote` most recently transmitted to the peer in a `MAX_STREAMS` frame
    sent_max_remote: PerDir<u64>,
    /// Number of streams that we've given the peer permission to open and which aren't fully closed
    pub(super) allocated_remote_count: PerDir<u64>,
    /// Size of the desired stream flow control window. May be smaller than `allocated_remote_count`
    /// due to `set_max_concurrent` calls.
    max_concurrent_remote_count: PerDir<u64>,
    /// Whether `max_concurrent_remote_count` has ever changed
    flow_control_adjusted: bool,
    /// Lowest remotely-initiated stream index that the peer has not opened yet
    pub(super) next_remote: PerDir<u64>,
    /// Whether the remote endpoint has opened any streams the application doesn't know about yet,
    /// per directionality
    opened: PerDir<bool>,
    // Next to report to the application, once opened
    pub(super) next_reported_remote: PerDir<u64>,
    /// Number of outbound streams
    ///
    /// This differs from `self.send.len()` in that it does not include streams that the peer is
    /// permitted to open but which have not yet been opened.
    pub(super) send_streams: usize,
    /// Streams with outgoing data queued, sorted by priority
    pub(super) pending: PendingStreamsQueue,

    events: VecDeque<StreamEvent>,
    /// Streams blocked on connection-level flow control or stream window space
    ///
    /// Streams are only added to this list when a write fails.
    pub(super) connection_blocked: Vec<StreamId>,
    /// Connection-level flow control budget dictated by the peer
    pub(super) max_data: u64,
    /// The initial receive window
    receive_window: u64,
    /// Limit on incoming data, which is transmitted through `MAX_DATA` frames
    local_max_data: u64,
    /// The last value of `MAX_DATA` which had been queued for transmission in
    /// an outgoing `MAX_DATA` frame
    sent_max_data: VarInt,
    /// Sum of current offsets of all send streams.
    pub(super) data_sent: u64,
    /// Sum of end offsets of all receive streams. Includes gaps, so it's an upper bound.
    data_recvd: u64,
    /// Total quantity of outgoing data retained in send buffers, including acknowledged data
    pub(super) buffered_data: u64,
    /// Configured upper bound for `buffered_data`.
    ///
    /// Note this may be less than `buffered_data` if the user has set a new value.
    pub(super) send_window: u64,
    /// Configured upper bound for the data of one stream that was never sent
    pub(super) stream_unsent_window: u64,
    /// Configured upper bound for how much unacked data the peer can send us per stream
    pub(super) stream_receive_window: u64,

    // Pertinent state from the TransportParameters supplied by the peer
    initial_max_stream_data_uni: VarInt,
    initial_max_stream_data_bidi_local: VarInt,
    initial_max_stream_data_bidi_remote: VarInt,
    /// Whether the peer understands `RESET_STREAM_AT` frames
    pub(super) peer_supports_reset_at: bool,

    /// The shrink to be applied to `local_max_data` when `receive_window` is shrunk
    receive_window_shrink_debt: u64,
    /// Whether the peer's stream limit keeps us from opening streams
    pub(super) streams_blocked: PerDir<StreamsBlocked>,
    /// Value of `max_data` for which a `DATA_BLOCKED` frame was most recently queued
    ///
    /// A new frame is only queued once the peer has raised the limit.
    pub(super) data_blocked_limit: Option<u64>,
}

impl StreamsState {
    pub(crate) fn with_config(side: Side, config: &TransportConfig) -> Self {
        Self {
            stream_unsent_window: config.stream_unsent_window,
            ..Self::new(
                side,
                config.max_concurrent_uni_streams,
                config.max_concurrent_bidi_streams,
                config.send_window,
                config.receive_window,
                config.stream_receive_window,
            )
        }
    }

    pub(super) fn new(
        side: Side,
        max_remote_uni: VarInt,
        max_remote_bi: VarInt,
        send_window: u64,
        receive_window: VarInt,
        stream_receive_window: VarInt,
    ) -> Self {
        let max_remote = PerDir {
            bi: u64::from(max_remote_bi),
            uni: u64::from(max_remote_uni),
        };
        let mut this = Self {
            side,
            send: FxHashMap::default(),
            recv: FxHashMap::default(),
            free_recv: Vec::new(),
            next: PerDir::default(),
            max: PerDir::default(),
            max_remote,
            sent_max_remote: max_remote,
            allocated_remote_count: max_remote,
            max_concurrent_remote_count: max_remote,
            flow_control_adjusted: false,
            next_remote: PerDir::default(),
            opened: PerDir::default(),
            next_reported_remote: PerDir::default(),
            send_streams: 0,
            pending: PendingStreamsQueue::new(),
            events: VecDeque::new(),
            connection_blocked: Vec::new(),
            max_data: 0,
            receive_window: receive_window.into(),
            local_max_data: receive_window.into(),
            sent_max_data: receive_window,
            data_sent: 0,
            data_recvd: 0,
            buffered_data: 0,
            send_window,
            stream_unsent_window: u64::MAX,
            stream_receive_window: stream_receive_window.into(),
            initial_max_stream_data_uni: 0u32.into(),
            initial_max_stream_data_bidi_local: 0u32.into(),
            initial_max_stream_data_bidi_remote: 0u32.into(),
            peer_supports_reset_at: false,
            receive_window_shrink_debt: 0,
            streams_blocked: PerDir::default(),
            data_blocked_limit: None,
        };

        for dir in Dir::iter() {
            for i in 0..this.max_remote[dir] {
                this.insert(StreamId::new(!side, dir, i));
            }
        }

        this
    }

    pub(crate) fn set_params(&mut self, params: &TransportParameters) {
        self.initial_max_stream_data_uni = params.initial_max_stream_data_uni;
        self.initial_max_stream_data_bidi_local = params.initial_max_stream_data_bidi_local;
        self.initial_max_stream_data_bidi_remote = params.initial_max_stream_data_bidi_remote;
        self.peer_supports_reset_at = params.reset_stream_at;
        self.max[Dir::Bi] = params.initial_max_streams_bidi.into();
        self.max[Dir::Uni] = params.initial_max_streams_uni.into();
        // A server can try to open a stream before the parameters of the client arrive
        for dir in Dir::iter() {
            if self.can_send_streams_blocked(dir) && self.next[dir] < self.max[dir] {
                self.unblock_streams(dir);
            }
        }
        self.received_max_data(params.initial_max_data);
        for i in 0..self.max_remote[Dir::Bi] {
            let id = StreamId::new(!self.side, Dir::Bi, i);
            if let Some(s) = self.send.get_mut(&id).and_then(|s| s.as_mut()) {
                s.max_data = params.initial_max_stream_data_bidi_local.into();
            }
        }
    }

    /// Ensure we have space for at least a full flow control window of remotely-initiated streams
    /// to be open, and notify the peer if the window has moved
    fn ensure_remote_streams(&mut self, dir: Dir) {
        let new_count =
            self.max_concurrent_remote_count[dir].saturating_sub(self.allocated_remote_count[dir]);
        for i in 0..new_count {
            let id = StreamId::new(!self.side, dir, self.max_remote[dir] + i);
            self.insert(id);
        }
        self.allocated_remote_count[dir] += new_count;
        self.max_remote[dir] += new_count;
    }

    pub(crate) fn zero_rtt_rejected(&mut self) {
        // Revert to initial state for outgoing streams
        for dir in Dir::iter() {
            for i in 0..self.next[dir] {
                // We don't bother calling `stream_freed` here because we explicitly reset affected
                // counters below.
                let id = StreamId::new(self.side, dir, i);
                self.send.remove(&id);
                if dir == Dir::Bi {
                    self.recv.remove(&id);
                }
            }
            self.next[dir] = 0;

            // If 0-RTT was rejected, any flow control frames we sent were lost.
            if self.flow_control_adjusted {
                // Conservative approximation of whatever we sent in transport parameters
                self.sent_max_remote[dir] = 0;
            }
        }

        self.pending.clear();
        self.max_data = 0;
        self.send_streams = 0;
        self.data_sent = 0;
        self.buffered_data = 0;
        self.connection_blocked.clear();
        self.data_blocked_limit = None;
    }

    /// Returns the maximum amount of data this is allowed to be written on the connection
    pub(crate) fn write_limit(&self) -> u64 {
        (self.max_data - self.data_sent)
            // `send_window` can be set after construction to something *less* than `buffered_data`
            .min(self.send_window.saturating_sub(self.buffered_data))
    }

    /// How much received data still lacks its flow control credit, and how much is held to be sent
    #[cfg(test)]
    pub(in crate::connection) const fn unsettled(&self) -> (u64, u64) {
        let returned = self.local_max_data - self.receive_window;
        (self.data_recvd - returned, self.buffered_data)
    }

    /// Yield stream events
    pub(crate) fn poll(&mut self) -> Option<StreamEvent> {
        if let Some(dir) = Dir::iter().find(|&i| mem::replace(&mut self.opened[i], false)) {
            return Some(StreamEvent::Opened { dir });
        }

        if self.write_limit() > 0 && !self.connection_blocked.is_empty() {
            // The first one to hear of it has the best chance to write.
            let send = &self.send;
            self.connection_blocked.sort_by_key(|id| {
                send.get(id)
                    .and_then(|stream| stream.as_ref())
                    .map(|stream| stream.priority)
            });
            while let Some(id) = self.connection_blocked.pop() {
                let Some(stream) = self.send.get_mut(&id).and_then(|s| s.as_mut()) else {
                    continue;
                };

                debug_assert!(stream.connection_blocked);
                stream.connection_blocked = false;

                // If it's no longer sensible to write to a stream (even to detect an error) then don't
                // report it.
                if stream.is_writable() && stream.max_data > stream.offset() {
                    return Some(StreamEvent::Writable { id });
                }
            }
        }

        self.events.pop_front()
    }

    pub(crate) fn set_max_concurrent(&mut self, dir: Dir, count: VarInt) {
        self.flow_control_adjusted = true;
        self.max_concurrent_remote_count[dir] = count.into();
        self.ensure_remote_streams(dir);
    }

    pub(crate) fn max_concurrent(&self, dir: Dir) -> u64 {
        self.allocated_remote_count[dir]
    }

    pub(crate) const fn set_send_window(&mut self, send_window: u64) {
        self.send_window = send_window;
    }

    /// Set the `receive_window` and returns whether the `receive_window` has been
    /// expanded or shrunk: true if expanded, false if shrunk.
    pub(crate) fn set_receive_window(&mut self, receive_window: VarInt) -> bool {
        let receive_window = receive_window.into();
        let expanded = receive_window > self.receive_window;
        if expanded {
            self.local_max_data = self
                .local_max_data
                .saturating_add(receive_window - self.receive_window);
        } else {
            let diff = self.receive_window - receive_window;
            self.receive_window_shrink_debt = self.receive_window_shrink_debt.saturating_add(diff);
        }
        self.receive_window = receive_window;
        expanded
    }

    pub(super) fn insert(&mut self, id: StreamId) {
        let bi = id.dir() == Dir::Bi;
        let remote = id.initiator() != self.side;
        if bi || !remote {
            assert!(self.send.insert(id, None).is_none());
        }
        if bi || remote {
            let recv = self.free_recv.pop();
            assert!(self.recv.insert(id, recv).is_none());
        }
    }

    /// Adds credits to the connection flow control window
    ///
    /// Returns whether a `MAX_DATA` frame should be enqueued as soon as possible.
    /// This will only be the case if the window update is significant
    /// enough. As soon as a window update with a `MAX_DATA` frame has been
    /// queued, the [`Recv::record_sent_max_stream_data`] function should be called to
    /// suppress sending further updates until the window increases significantly
    /// again.
    pub(super) const fn add_read_credits(&mut self, credits: u64) -> ShouldTransmit {
        if credits > self.receive_window_shrink_debt {
            let net_credits = credits - self.receive_window_shrink_debt;
            self.local_max_data = self.local_max_data.saturating_add(net_credits);
            self.receive_window_shrink_debt = 0;
        } else {
            self.receive_window_shrink_debt -= credits;
        }

        if self.local_max_data > VarInt::MAX.into_inner() {
            return ShouldTransmit(false);
        }

        let diff = self.local_max_data - self.sent_max_data.into_inner();
        ShouldTransmit(diff >= self.receive_window / WINDOW_UPDATE_FRACTION)
    }

    /// Update counters for removal of a stream
    pub(super) fn stream_freed(&mut self, id: StreamId, half: StreamHalf) {
        if id.initiator() != self.side {
            let fully_free = id.dir() == Dir::Uni
                || match half {
                    StreamHalf::Send => !self.recv.contains_key(&id),
                    StreamHalf::Recv => !self.send.contains_key(&id),
                };
            if fully_free {
                self.allocated_remote_count[id.dir()] -= 1;
                self.ensure_remote_streams(id.dir());
            }
        }
        if half == StreamHalf::Send {
            self.send_streams -= 1;
        }
    }

    pub(super) fn stream_recv_freed(&mut self, id: StreamId, recv: StreamRecv) {
        self.free_recv.push(recv.free(self.stream_receive_window));
        self.stream_freed(id, StreamHalf::Recv);
    }

    pub(super) fn max_send_data(&self, id: StreamId) -> VarInt {
        let remote = self.side != id.initiator();
        match id.dir() {
            Dir::Uni => self.initial_max_stream_data_uni,
            // Remote/local appear reversed here because the transport parameters are named from
            // the perspective of the peer.
            Dir::Bi if remote => self.initial_max_stream_data_bidi_local,
            Dir::Bi => self.initial_max_stream_data_bidi_remote,
        }
    }
}

#[inline]
pub(super) fn get_or_insert_send(
    max_data: VarInt,
) -> impl Fn(&mut Option<Box<Send>>) -> &mut Box<Send> {
    move |opt| opt.get_or_insert_with(|| Send::new(max_data))
}

/// Whether the peer's limit keeps us from opening streams of a direction
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) enum StreamsBlocked {
    /// No stream was refused since the limit rose
    #[default]
    No,
    /// A stream was refused, and no `STREAMS_BLOCKED` frame is queued yet
    Unreported,
    /// A stream was refused, and a `STREAMS_BLOCKED` frame was queued
    Reported,
}

#[inline]
pub(super) fn get_or_insert_recv(
    initial_max_data: u64,
) -> impl FnMut(&mut Option<StreamRecv>) -> &mut Recv {
    move |opt| {
        let recv = opt
            .take()
            .map_or_else(|| Recv::new(initial_max_data), StreamRecv::into_inner);
        match opt.insert(StreamRecv::Open(recv)) {
            StreamRecv::Free(recv) | StreamRecv::Open(recv) => recv,
        }
    }
}
