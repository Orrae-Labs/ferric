//! Streams that are reset with a reliable size (draft-ietf-quic-reliable-stream-reset)

use rand::{RngExt, SeedableRng, rngs::StdRng};

use super::{ConnState, Retransmits, Streams, StreamsState, make};
use crate::{
    Dir, FinishError, FrameStats, ReadError, RecvStream, ResetAtError, SendStream, Side, StreamId,
    TransportError, TransportErrorCode, VarInt, WriteError,
    cast::{from_usize, to_usize},
    connection::{spaces::ThinRetransmits, streams::StreamEvent},
    frame::{self, Frame},
    transport_parameters::TransportParameters,
};

const CODE: VarInt = VarInt(7);

/// The bytes at `offsets` of every stream here
fn content(offsets: std::ops::Range<u64>) -> Vec<u8> {
    offsets
        .map(|offset| u8::try_from(offset % 251).unwrap())
        .collect()
}

/// How far an application that reads a stream has got
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Progress {
    Blocked,
    Finished,
    Reset(VarInt),
    /// The stream was closed before
    Closed,
}

/// A client that gets frames of a stream that the server opened
struct Receiver {
    streams: StreamsState,
    pending: Retransmits,
    id: StreamId,
    initial_max_data: u64,
}

impl Receiver {
    fn new() -> Self {
        let streams = make(Side::Client);
        Self {
            initial_max_data: streams.local_max_data,
            streams,
            pending: Retransmits::default(),
            id: StreamId::new(Side::Server, Dir::Uni, 0),
        }
    }

    fn data(&mut self, offsets: std::ops::Range<u64>, fin: bool) -> Result<(), TransportError> {
        let frame = frame::Stream {
            id: self.id,
            offset: offsets.start,
            fin,
            data: content(offsets).into(),
        };
        self.streams.received(frame, 1200).map(drop)
    }

    fn reset(&mut self, final_offset: u64, reliable_size: u64) -> Result<(), TransportError> {
        self.reset_with(CODE, final_offset, reliable_size)
    }

    fn reset_with(
        &mut self,
        error_code: VarInt,
        final_offset: u64,
        reliable_size: u64,
    ) -> Result<(), TransportError> {
        let frame = frame::ResetStreamAt {
            id: self.id,
            error_code,
            final_offset: VarInt(final_offset),
            reliable_size: VarInt(reliable_size),
        };
        self.streams.received_reset(frame).map(drop)
    }

    fn recv(&mut self) -> RecvStream<'_> {
        RecvStream {
            id: self.id,
            state: &mut self.streams,
            pending: &mut self.pending,
        }
    }

    /// Reads at most `max` bytes
    fn read_some(&mut self, max: usize) -> (Vec<u8>, Progress) {
        let mut bytes = Vec::new();
        let mut recv = self.recv();
        let Ok(mut chunks) = recv.read() else {
            return (bytes, Progress::Closed);
        };
        let progress = loop {
            if bytes.len() == max {
                break Progress::Blocked;
            }
            match chunks.next(max - bytes.len()) {
                Ok(Some(chunk)) => bytes.extend_from_slice(&chunk.bytes),
                Ok(None) => break Progress::Finished,
                Err(ReadError::Blocked) => break Progress::Blocked,
                Err(ReadError::Reset(code)) => break Progress::Reset(code),
            }
        };
        (bytes, progress)
    }

    fn read(&mut self) -> (Vec<u8>, Progress) {
        self.read_some(usize::MAX)
    }

    /// The bytes that count for the limit of the connection, and the credit that was returned
    fn flow_control(&self) -> (u64, u64) {
        let returned = self.streams.local_max_data - self.initial_max_data;
        (self.streams.data_recvd, returned)
    }

    /// How many streams of the server are closed for good
    fn closed_streams(&self) -> u64 {
        assert_eq!(self.streams.allocated_remote_count[Dir::Uni], 128);
        self.streams.max_remote[Dir::Uni] - 128
    }

    fn is_woken(&mut self) -> bool {
        let readable = StreamEvent::Readable { id: self.id };
        std::iter::from_fn(|| self.streams.poll()).any(|event| event == readable)
    }
}

/// Calls `visit` with each order of `items`
fn for_each_order<T: Copy>(items: &mut Vec<T>, start: usize, visit: &mut impl FnMut(&[T])) {
    if start == items.len() {
        visit(items);
    }
    for i in start..items.len() {
        items.swap(start, i);
        for_each_order(items, start + 1, visit);
        items.swap(start, i);
    }
}

#[derive(Debug, Clone, Copy)]
enum Incoming {
    Data { start: u64, end: u64, fin: bool },
    Reset { reliable_size: u64 },
}

/// Draft section 5.2: the network can deliver the frames of a stream in any order. The
/// application gets the same bytes and the same error, and the peer all of its credit, once.
#[test]
fn frames_in_every_order() {
    const FINAL: u64 = 10;
    let data = [
        Incoming::Data {
            start: 0,
            end: 4,
            fin: false,
        },
        Incoming::Data {
            start: 4,
            end: 8,
            fin: false,
        },
        Incoming::Data {
            start: 7,
            end: FINAL,
            fin: true,
        },
    ];
    for reliable_sizes in [&[6][..], &[6, 5], &[FINAL], &[9, 6, 0], &[0]] {
        let expected = reliable_sizes.iter().copied().min().unwrap();
        let mut frames = data.to_vec();
        frames.extend(
            reliable_sizes
                .iter()
                .map(|&reliable_size| Incoming::Reset { reliable_size }),
        );
        for_each_order(&mut frames, 0, &mut |order| {
            for reads_early in [false, true] {
                let mut receiver = Receiver::new();
                let mut bytes = Vec::new();
                let mut end = Progress::Blocked;
                let mut read = |receiver: &mut Receiver| {
                    let (more, progress) = receiver.read();
                    bytes.extend(more);
                    if progress != Progress::Closed {
                        end = progress;
                    }
                };
                // Each frame arrives twice
                for incoming in order.iter().chain(order) {
                    match *incoming {
                        Incoming::Data { start, end, fin } => receiver.data(start..end, fin),
                        Incoming::Reset { reliable_size } => receiver.reset(FINAL, reliable_size),
                    }
                    .unwrap();
                    if reads_early {
                        read(&mut receiver);
                    }
                }
                read(&mut receiver);
                assert_eq!(receiver.flow_control(), (FINAL, FINAL), "{order:?}");
                assert_eq!(receiver.closed_streams(), 1, "{order:?}");
                assert_eq!(bytes, content(0..from_usize(bytes.len())), "{order:?}");
                if reads_early {
                    // The application can get everything before the reset arrives
                    assert!(from_usize(bytes.len()) >= expected, "{order:?}");
                    assert!(end == Progress::Reset(CODE) || end == Progress::Finished);
                } else {
                    assert_eq!(from_usize(bytes.len()), expected, "{order:?}");
                    assert_eq!(end, Progress::Reset(CODE), "{order:?}");
                }
            }
        });
    }
}

/// Draft section 5: the application learns of the reset after the data that comes before it,
/// and a lower size ends its wait for the rest.
#[test]
fn reader_waits_for_the_reliable_data() {
    let mut receiver = Receiver::new();
    receiver.data(0..3, false).unwrap();
    receiver.reset(100, 10).unwrap();
    assert_eq!(receiver.recv().received_reset(), Ok(None));
    assert_eq!(receiver.read(), (content(0..3), Progress::Blocked));
    assert_eq!(receiver.recv().received_reset(), Ok(None));
    assert_eq!(receiver.flow_control(), (100, 93));
    while receiver.is_woken() {}

    receiver.data(3..5, false).unwrap();
    assert!(receiver.is_woken());
    receiver.reset(100, 10).unwrap();
    assert!(!receiver.is_woken(), "nothing changed");
    receiver.reset(100, 4).unwrap();
    assert!(receiver.is_woken());
    assert_eq!(receiver.recv().received_reset(), Ok(None));
    assert_eq!(receiver.read(), (content(3..4), Progress::Reset(CODE)));
    assert_eq!(receiver.flow_control(), (100, 100));
    assert_eq!(receiver.closed_streams(), 1);
}

/// `received_reset` closes the stream, so it needs that all data was read.
#[test]
fn received_reset_after_the_reliable_data() {
    let mut receiver = Receiver::new();
    receiver.data(0..5, false).unwrap();
    receiver.reset(8, 5).unwrap();
    assert_eq!(receiver.recv().received_reset(), Ok(None));
    assert_eq!(receiver.read_some(5), (content(0..5), Progress::Blocked));
    assert_eq!(receiver.recv().received_reset(), Ok(Some(CODE)));
    assert!(receiver.recv().received_reset().is_err());
    assert_eq!(receiver.flow_control(), (8, 8));
    assert_eq!(receiver.closed_streams(), 1);
}

/// Draft section 5.2: a reliable size below what the application has read, or 0, takes nothing
/// back. If it is the final size, the stream still does not end cleanly.
#[test]
fn reliable_size_at_its_limits() {
    for reliable_size in 0..=6 {
        let mut receiver = Receiver::new();
        receiver.data(0..6, true).unwrap();
        assert_eq!(receiver.read_some(3), (content(0..3), Progress::Blocked));
        receiver.reset(6, reliable_size).unwrap();
        let rest = content(3..reliable_size.max(3));
        assert_eq!(receiver.read(), (rest, Progress::Reset(CODE)));
        assert_eq!(receiver.flow_control(), (6, 6));
    }
}

/// Draft section 5.2: an increase is ignored, another code is a `STREAM_STATE_ERROR` and another
/// final size a `FINAL_SIZE_ERROR`, for both kinds of reset and in both orders.
#[test]
fn contradictory_resets() {
    let mut receiver = Receiver::new();
    receiver.reset(10, 4).unwrap();
    receiver.reset(10, 6).unwrap();
    receiver.data(0..10, true).unwrap();
    assert_eq!(receiver.read(), (content(0..4), Progress::Reset(CODE)));
    assert_eq!(receiver.flow_control(), (10, 10));

    for (first, second) in [(4, 4), (4, 0), (0, 4), (0, 0), (4, 6)] {
        for (code, final_offset, expected) in [
            (VarInt(8), 10, TransportErrorCode::STREAM_STATE_ERROR),
            (CODE, 11, TransportErrorCode::FINAL_SIZE_ERROR),
            (CODE, 9, TransportErrorCode::FINAL_SIZE_ERROR),
        ] {
            let mut receiver = Receiver::new();
            receiver.reset(10, first).unwrap();
            let before = receiver.flow_control();
            let error = receiver.reset_with(code, final_offset, second).unwrap_err();
            assert_eq!(error.code, expected, "{first} {second}");
            assert_eq!(receiver.flow_control(), before);
        }
    }
}

/// Draft section 4: the final size counts for flow control, not the reliable size.
#[test]
fn final_size_beyond_the_flow_control_limits() {
    let window = 1024 * 1024;
    let mut receiver = Receiver::new();
    let error = receiver.reset(window + 1, 0).unwrap_err();
    assert_eq!(error.code, TransportErrorCode::FLOW_CONTROL_ERROR);
    receiver.reset(window, 1).unwrap();
    assert_eq!(receiver.flow_control(), (window, window - 1));

    // The first stream still holds one byte of the window of the connection
    receiver.id = StreamId::new(Side::Server, Dir::Uni, 1);
    receiver.streams.local_max_data = window + 5;
    let error = receiver.reset(6, 1).unwrap_err();
    assert_eq!(error.code, TransportErrorCode::FLOW_CONTROL_ERROR);
    receiver.reset(5, 1).unwrap();
}

/// Draft section 5: data beyond the reliable size is of no use and takes no memory, and beyond
/// the final size it is an error.
#[test]
fn late_data_beyond_the_reliable_size() {
    let mut receiver = Receiver::new();
    receiver.reset(10_000, 100).unwrap();
    receiver.data(5000..6000, false).unwrap();
    receiver.data(9000..10_000, true).unwrap();
    let recv = receiver.streams.recv[&receiver.id].as_ref().unwrap();
    assert_eq!(recv.as_open_recv().unwrap().assembler.allocated(), 0);
    receiver.data(50..5000, false).unwrap();
    assert_eq!(receiver.read(), (vec![], Progress::Blocked));
    receiver.data(0..50, false).unwrap();
    assert_eq!(receiver.read(), (content(0..100), Progress::Reset(CODE)));
    assert_eq!(receiver.flow_control(), (10_000, 10_000));

    let mut receiver = Receiver::new();
    receiver.reset(10, 5).unwrap();
    let error = receiver.data(9..11, false).unwrap_err();
    assert_eq!(error.code, TransportErrorCode::FINAL_SIZE_ERROR);
    let error = receiver.data(5..9, true).unwrap_err();
    assert_eq!(error.code, TransportErrorCode::FINAL_SIZE_ERROR);
}

/// The credit for what the application does not want comes back when it stops the stream, and
/// the peer is told to stop only if reliable data is missing.
#[test]
fn stop_after_a_reset() {
    for (received, reliable_size, tells_peer) in [(3, 5, true), (3, 2, false), (3, 3, false)] {
        for read in 0..=3 {
            let mut receiver = Receiver::new();
            receiver.data(0..received, false).unwrap();
            receiver.reset(10, reliable_size).unwrap();
            let (bytes, progress) = receiver.read_some(read);
            if progress != Progress::Blocked {
                continue;
            }
            receiver.recv().stop(VarInt(1)).unwrap();
            assert_eq!(receiver.flow_control(), (10, 10));
            assert_eq!(receiver.closed_streams(), 1);
            let has_all = from_usize(bytes.len()) == reliable_size;
            assert_eq!(receiver.pending.stop_sending.is_empty(), has_all);
            assert!(tells_peer || from_usize(bytes.len()) <= reliable_size);

            receiver.reset(10, 0).unwrap();
            receiver.data(0..10, true).unwrap();
            assert_eq!(receiver.flow_control(), (10, 10));
        }
    }

    let mut receiver = Receiver::new();
    receiver.data(0..3, false).unwrap();
    receiver.recv().stop(VarInt(1)).unwrap();
    receiver.reset(10, 5).unwrap();
    assert_eq!(receiver.flow_control(), (10, 10));
    assert_eq!(receiver.closed_streams(), 1);
}

/// What a [`Receiver`] has to do, in the simplest form
#[derive(Default, Debug)]
struct ReceiverModel {
    has: Vec<bool>,
    read: u64,
    end: u64,
    final_size: Option<u64>,
    /// What the smallest reset promised, but at least what was read before
    limit: Option<u64>,
    is_stopped: bool,
    is_closed: bool,
}

impl ReceiverModel {
    /// What the application can read now
    fn available(&self) -> u64 {
        let limit = self.limit.unwrap_or(self.end);
        let missing = (self.read..limit).find(|&offset| !self.has[to_usize(offset)]);
        missing.unwrap_or(limit) - self.read
    }

    fn progress(&self) -> Progress {
        match (self.limit, self.final_size) {
            (Some(limit), _) if self.read == limit => Progress::Reset(CODE),
            (None, Some(size)) if self.read == size => Progress::Finished,
            _ => Progress::Blocked,
        }
    }

    fn returned_credit(&self) -> u64 {
        if self.is_stopped {
            return self.end;
        }
        self.limit
            .map_or(self.read, |limit| self.read + self.end - limit)
    }
}

/// Draft section 5: whatever the order of the frames and of the calls of the application, it
/// gets what the model says, and flow control and the stream limit stay exact over many streams.
#[test]
fn random_frames_match_the_model() {
    for seed in 0..256 {
        let mut rng = StdRng::seed_from_u64(seed);
        let mut receiver = Receiver::new();
        let (mut total, mut closed) = (0, 0);
        for index in 0..20 {
            receiver.id = StreamId::new(Side::Server, Dir::Uni, index);
            let size = rng.random_range(0..200_u64);
            let mut model = ReceiverModel {
                has: vec![false; to_usize(size)],
                ..ReceiverModel::default()
            };
            for step in 0..60 {
                let context = format!("seed {seed}, stream {index}, step {step}: {model:?}");
                match rng.random_range(0..10) {
                    0..5 => {
                        let start = rng.random_range(0..=size);
                        let end = rng.random_range(start..=size.min(start + 60));
                        let fin = end == size && rng.random_bool(0.5);
                        receiver.data(start..end, fin).expect(&context);
                        if !model.is_closed {
                            model.has[to_usize(start)..to_usize(end)].fill(true);
                            model.end = model.end.max(end);
                            if fin {
                                model.final_size = Some(size);
                                model.is_closed = model.is_stopped;
                            }
                        }
                    }
                    5 => {
                        let reliable_size = rng.random_range(0..=size);
                        receiver.reset(size, reliable_size).expect(&context);
                        if !model.is_closed {
                            let limit = reliable_size.max(model.read);
                            model.limit = Some(model.limit.map_or(limit, |old| old.min(limit)));
                            model.end = size;
                            model.final_size = Some(size);
                            model.is_closed = model.is_stopped;
                        }
                    }
                    6..9 => {
                        let max = rng.random_range(1..80);
                        let (bytes, progress) = receiver.read_some(max);
                        if model.is_closed || model.is_stopped {
                            assert_eq!(progress, Progress::Closed, "{context}");
                            continue;
                        }
                        let expected = model.available().min(from_usize(max));
                        let start = model.read;
                        assert_eq!(bytes, content(start..start + expected), "{context}");
                        model.read += expected;
                        if expected < from_usize(max) {
                            assert_eq!(progress, model.progress(), "{context}");
                            model.is_closed = progress != Progress::Blocked;
                        }
                    }
                    _ if rng.random_bool(0.2) => {
                        let result = receiver.recv().stop(VarInt(1));
                        let is_open = !model.is_closed && !model.is_stopped;
                        assert_eq!(result.is_ok(), is_open, "{context}");
                        if is_open {
                            model.is_stopped = true;
                            model.is_closed = model.final_size.is_some();
                        }
                    }
                    _ => {}
                }
                let (data_recvd, returned) = receiver.flow_control();
                assert_eq!(data_recvd, total + model.end, "{context}");
                assert_eq!(returned, total + model.returned_credit(), "{context}");
                let closed = closed + u64::from(model.is_closed);
                assert_eq!(receiver.closed_streams(), closed, "{context}");
            }
            // Ends the stream, so that the totals are known
            receiver.reset(size, 0).unwrap();
            receiver.read();
            total += size;
            closed += 1;
            assert_eq!(receiver.flow_control(), (total, total));
            assert_eq!(receiver.closed_streams(), closed);
        }
    }
}

/// A peer can lower the reliable size byte by byte while many pieces of the data wait for the
/// gaps between them. What is held stays in proportion to what is still wanted.
#[test]
fn falling_reliable_sizes_release_memory() {
    const PIECES: u64 = 1000;
    let mut receiver = Receiver::new();
    for piece in 0..PIECES {
        let start = piece * 1000 + 1;
        receiver.data(start..start + 900, false).unwrap();
    }
    let size = PIECES * 1000;
    for reliable_size in (0..size).rev().step_by(7) {
        receiver.reset(size, reliable_size).unwrap();
        let recv = receiver.streams.recv[&receiver.id].as_ref().unwrap();
        let held = from_usize(recv.as_open_recv().unwrap().assembler.allocated());
        let allowed = reliable_size + (32 * 1024).max(reliable_size * 3 / 2);
        assert!(held <= allowed, "{held} bytes for {reliable_size}");
    }
    assert_eq!(receiver.read(), (vec![], Progress::Reset(CODE)));
    assert_eq!(receiver.flow_control(), (size, size));
}

/// What a [`Sender`] sent in one packet
struct Sent {
    retransmits: ThinRetransmits,
    stream_frames: Vec<frame::StreamMeta>,
    frames: Vec<Frame>,
}

/// A client that sends on streams that it opened
struct Sender {
    streams: StreamsState,
    pending: Retransmits,
    id: StreamId,
}

impl Sender {
    /// A sender with one open stream that has `length` bytes
    fn new(length: u64) -> Self {
        let mut streams = make(Side::Client);
        streams.set_params(&TransportParameters {
            initial_max_streams_uni: 1000_u32.into(),
            initial_max_data: 1_000_000_u32.into(),
            initial_max_stream_data_uni: 100_000_u32.into(),
            reset_stream_at: true,
            ..TransportParameters::default()
        });
        let mut sender = Self {
            streams,
            pending: Retransmits::default(),
            id: StreamId::new(Side::Client, Dir::Uni, 0),
        };
        sender.open();
        sender.write(length);
        sender
    }

    fn open(&mut self) {
        let mut streams = Streams {
            state: &mut self.streams,
            conn_state: &ConnState::Established,
        };
        self.id = streams.open(Dir::Uni).unwrap();
    }

    fn send(&mut self) -> SendStream<'_> {
        SendStream {
            id: self.id,
            state: &mut self.streams,
            pending: &mut self.pending,
            conn_state: &ConnState::Established,
        }
    }

    /// Writes up to the offset `end`
    fn write(&mut self, end: u64) {
        let start = self.streams.send[&self.id]
            .as_ref()
            .map_or(0, |stream| stream.offset());
        let data = content(start..end);
        if !data.is_empty() {
            assert_eq!(self.send().write(&data), Ok(data.len()));
        }
    }

    /// Sends one packet of at most `size` bytes, or nothing if nothing is queued
    fn transmit(&mut self, size: usize) -> Option<Sent> {
        if self.pending.is_empty(&self.streams) && !self.streams.can_send_stream_data() {
            return None;
        }
        let mut buf = Vec::new();
        let mut retransmits = ThinRetransmits::default();
        self.streams.write_control_frames(
            &mut buf,
            &mut self.pending,
            &mut retransmits,
            &mut FrameStats::default(),
            size,
        );
        let stream_frames = self.streams.write_stream_frames(&mut buf, size, true);
        assert_ne!(buf, [] as [u8; 0], "a packet with nothing in it");
        let frames = frame::Iter::new(buf.into())
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        Some(Sent {
            retransmits,
            stream_frames: stream_frames.into_iter().collect(),
            frames,
        })
    }

    fn acked(&mut self, packet: Sent) {
        if let Some(retransmits) = packet.retransmits.get() {
            for (id, _) in &retransmits.reset_stream {
                self.streams.reset_acked(*id);
            }
            for (&id, &size) in &retransmits.reset_stream_at {
                self.streams.reset_at_acked(id, size);
            }
        }
        for frame in packet.stream_frames {
            self.streams.received_ack_of(frame);
        }
    }

    fn lost(&mut self, packet: Sent) {
        self.pending |= packet.retransmits;
        for frame in packet.stream_frames {
            self.streams.retransmit(frame);
        }
    }

    fn stopped(&mut self, code: VarInt) {
        let reset = self.streams.received_stop_sending(self.id, code).unwrap();
        self.pending.reset_stream.extend(reset);
    }

    fn is_open(&self) -> bool {
        self.streams.send.contains_key(&self.id)
    }

    fn events(&mut self) -> Vec<StreamEvent> {
        std::iter::from_fn(|| self.streams.poll())
            .filter(|event| !matches!(event, StreamEvent::Available { .. }))
            .collect()
    }

    /// Checks that the peer has everything, and that nothing is held any more
    fn assert_finished(&mut self) {
        let finished = StreamEvent::Finished { id: self.id };
        assert_eq!(self.events(), [finished]);
        assert!(!self.is_open());
        assert_eq!(self.streams.buffered_data, 0);
        assert_eq!(self.streams.send_streams, 0);
        assert!(self.transmit(1200).is_none());
    }
}

/// The parts of a packet, with offsets and FIN for data, and code, final and reliable size for
/// resets
#[derive(Debug, PartialEq, Eq)]
enum Part {
    Data(std::ops::Range<u64>, bool),
    ResetAt(VarInt, u64, u64),
    Reset(VarInt, u64),
}

impl Part {
    /// Whether a stream can send this that has so many bytes, of which a reset left some
    fn is_allowed(&self, written: u64, reliable_size: Option<u64>) -> bool {
        match self {
            Self::Data(offsets, fin) => {
                offsets.end <= reliable_size.unwrap_or(written)
                    && !(*fin && reliable_size.is_some())
            }
            Self::ResetAt(code, final_size, size) => {
                (*code, *final_size, Some(*size)) == (CODE, written, reliable_size)
            }
            Self::Reset(code, final_size) => {
                (*code, *final_size, reliable_size) == (CODE, written, Some(0))
            }
        }
    }
}

#[expect(
    clippy::wildcard_enum_match_arm,
    reason = "the test has to fail for every other frame"
)]
fn parts(sent: Option<&Sent>) -> Vec<Part> {
    let Some(sent) = sent else {
        return Vec::new();
    };
    sent.frames
        .iter()
        .map(|frame| match frame {
            Frame::Stream(frame) => {
                let end = frame.offset + from_usize(frame.data.len());
                assert_eq!(frame.data, content(frame.offset..end));
                assert!(!frame.data.is_empty() || frame.fin, "an empty frame");
                Part::Data(frame.offset..end, frame.fin)
            }
            Frame::ResetStreamAt(frame) => Part::ResetAt(
                frame.error_code,
                frame.final_offset.into_inner(),
                frame.reliable_size.into_inner(),
            ),
            Frame::ResetStream(frame) => {
                Part::Reset(frame.error_code, frame.final_offset.into_inner())
            }
            other => panic!("{other:?}"),
        })
        .collect()
}

/// Draft section 5: unsent data is sent up to the reliable size, and nothing beyond it.
#[test]
fn unsent_data_is_cut() {
    let mut sender = Sender::new(1000);
    sender.send().reset_at(CODE, 300).unwrap();
    assert_eq!(sender.streams.buffered_data, 300);
    assert_eq!(sender.send().write(b"x"), Err(WriteError::ClosedStream));
    assert_eq!(sender.send().finish(), Err(FinishError::ClosedStream));
    let sent = sender.transmit(1200).unwrap();
    let expected = [Part::ResetAt(CODE, 1000, 300), Part::Data(0..300, false)];
    assert_eq!(parts(Some(&sent)), expected);
    assert!(sender.transmit(1200).is_none());
    sender.acked(sent);
    sender.assert_finished();
}

/// A stream that a reset left with nothing to send does not cause an empty packet, also if the
/// packet with the reset had no space to look at its data.
#[test]
fn stream_with_nothing_left_to_send() {
    let mut sender = Sender::new(1000);
    let first = sender.transmit(300).unwrap();
    let sent = first.stream_frames[0].offsets.end;
    sender.send().reset_at(VarInt::MAX, sent).unwrap();
    let reset = sender.transmit(36).unwrap();
    let expected = [Part::ResetAt(VarInt::MAX, 1000, sent)];
    assert_eq!(parts(Some(&reset)), expected);
    assert_eq!(sender.streams.pending.len(), 1);
    assert!(sender.transmit(1200).is_none());
    sender.acked(first);
    sender.acked(reset);
    sender.assert_finished();
}

/// Draft sections 5 and 5.2: what is lost is sent again, the frame and the data below the
/// reliable size, but no data beyond it.
#[test]
fn lost_packets_after_a_reliable_reset() {
    for order in 0..2 {
        let mut sender = Sender::new(250);
        let first = sender.transmit(100).unwrap();
        let second = sender.transmit(300).unwrap();
        let split = first.stream_frames[0].offsets.end;
        assert_eq!(parts(Some(&second)), [Part::Data(split..250, false)]);
        sender.send().reset_at(CODE, 150).unwrap();
        let reset = sender.transmit(1200).unwrap();
        assert_eq!(parts(Some(&reset)), [Part::ResetAt(CODE, 250, 150)]);
        sender.lost(second);
        sender.lost(reset);
        let again = sender.transmit(1200).unwrap();
        let expected = [Part::ResetAt(CODE, 250, 150), Part::Data(split..150, false)];
        assert_eq!(parts(Some(&again)), expected);
        assert!(sender.transmit(1200).is_none());
        let mut acknowledged = [first, again];
        acknowledged.rotate_left(order);
        for packet in acknowledged {
            assert_eq!(sender.events(), []);
            assert!(sender.is_open());
            sender.acked(packet);
        }
        sender.assert_finished();
    }
}

/// The reliable size can be anywhere in what was written, sent and acknowledged with gaps.
#[test]
fn every_reliable_size() {
    for size in 1..=90 {
        let mut sender = Sender::new(0);
        for end in [30, 60, 90] {
            sender.write(end);
        }
        let id = sender.id;
        let stream = sender.streams.send.get_mut(&id).unwrap();
        let pending = &mut stream.as_mut().unwrap().pending;
        let [first, lost, third, in_flight] = [20, 21, 17, 17].map(|max| frame::StreamMeta {
            id,
            offsets: pending.poll_transmit(max).0,
            fin: false,
        });
        assert_eq!([&lost.offsets, &in_flight.offsets], [&(20..40), &(56..72)]);
        sender.streams.received_ack_of(first);
        sender.streams.received_ack_of(third);
        sender.streams.retransmit(lost);

        sender.send().reset_at(CODE, size).unwrap();
        let sent = sender.transmit(1200).unwrap();
        let mut expected = vec![Part::ResetAt(CODE, 90, size)];
        for range in [20..40, 72..90] {
            if size > range.start {
                expected.push(Part::Data(range.start..size.min(range.end), false));
            }
        }
        assert_eq!(parts(Some(&sent)), expected, "{size}");
        sender.acked(sent);
        assert_eq!(sender.is_open(), size > 56, "{size}");
        sender.streams.received_ack_of(in_flight);
        sender.assert_finished();
    }
}

/// Draft section 5.2: a sender can lower the size, but not raise it, and the peer must know the
/// current one. The error code stays that of the first reset.
#[test]
fn lower_reliable_size() {
    let mut sender = Sender::new(100);
    let too_large = |limit| Err(ResetAtError::TooLarge { limit });
    assert_eq!(sender.send().reset_at(CODE, 101), too_large(100));
    assert_eq!(sender.send().write(b""), Ok(0), "nothing changed");
    sender.send().reset_at(CODE, 100).unwrap();
    let larger = sender.transmit(1200).unwrap();
    sender.send().reset_at(CODE, 100).unwrap();
    assert!(sender.transmit(1200).is_none(), "the size is the same");

    sender.send().reset_at(VarInt(8), 60).unwrap();
    assert_eq!(sender.send().reset_at(CODE, 61), too_large(60));
    let smaller = sender.transmit(1200).unwrap();
    assert_eq!(parts(Some(&smaller)), [Part::ResetAt(CODE, 100, 60)]);
    sender.acked(larger);
    assert!(sender.is_open());
    assert_eq!(sender.events(), []);
    sender.lost(smaller);
    let smaller = sender.transmit(1200).unwrap();
    assert_eq!(parts(Some(&smaller)), [Part::ResetAt(CODE, 100, 60)]);
    sender.acked(smaller);
    sender.assert_finished();
    let closed = Err(ResetAtError::ClosedStream);
    assert_eq!(sender.send().reset_at(CODE, 1), closed);
}

/// Draft section 5.2: `RESET_STREAM` is a reliable size of 0, with the same code and final size.
#[test]
fn reset_after_a_reliable_reset() {
    for with_size in [false, true] {
        let mut sender = Sender::new(100);
        sender.send().reset_at(CODE, 60).unwrap();
        let first = sender.transmit(1200).unwrap();
        if with_size {
            sender.send().reset_at(VarInt(8), 0).unwrap();
        } else {
            sender.send().reset(VarInt(8)).unwrap();
        }
        assert_eq!(sender.streams.buffered_data, 0);
        let closed = Err(ResetAtError::ClosedStream);
        assert_eq!(sender.send().reset_at(CODE, 1), closed);
        assert!(sender.send().reset(CODE).is_err());
        let reset = sender.transmit(1200).unwrap();
        assert_eq!(parts(Some(&reset)), [Part::Reset(CODE, 100)]);
        if with_size {
            sender.acked(first);
        } else {
            sender.lost(first);
        }
        assert!(sender.transmit(1200).is_none());
        assert!(sender.is_open());
        sender.acked(reset);
        assert!(!sender.is_open());
        assert_eq!(sender.events(), [], "as for every reset");
    }
}

/// RFC 9000 section 3.1: a stream that was finished can be reset. Its FIN is then not sent again.
#[test]
fn reliable_reset_after_finish() {
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Fin {
        Unsent,
        InFlight,
        Acked,
        Lost,
        LostLater,
    }
    for fin in [
        Fin::Unsent,
        Fin::InFlight,
        Fin::Acked,
        Fin::Lost,
        Fin::LostLater,
    ] {
        let mut sender = Sender::new(100);
        let data = sender.transmit(1200).unwrap();
        sender.send().finish().unwrap();
        let mut end = None;
        if fin != Fin::Unsent {
            end = sender.transmit(1200);
            assert_eq!(parts(end.as_ref()), [Part::Data(100..100, true)]);
        }
        if fin == Fin::Acked {
            sender.acked(end.take().unwrap());
        } else if fin == Fin::Lost {
            sender.lost(end.take().unwrap());
        }
        sender.send().reset_at(CODE, 40).unwrap();
        let reset = sender.transmit(1200).unwrap();
        assert_eq!(
            parts(Some(&reset)),
            [Part::ResetAt(CODE, 100, 40)],
            "{fin:?}"
        );
        if fin == Fin::LostLater {
            sender.lost(end.take().unwrap());
        }
        assert!(sender.transmit(1200).is_none(), "{fin:?}");
        if let Some(end) = end {
            sender.acked(end);
        }
        sender.acked(data);
        assert!(sender.is_open());
        sender.acked(reset);
        sender.assert_finished();
    }
}

/// Draft section 5.4: a peer that stops the stream wants none of it, so it gets a `RESET_STREAM`
/// frame. This does not need the application, which can have dropped the stream.
#[test]
fn stopped_by_the_peer() {
    let (stop, id) = (VarInt(9), StreamId::new(Side::Client, Dir::Uni, 0));
    let stopped = StreamEvent::Stopped {
        id,
        error_code: stop,
    };
    // Before the reset
    let mut sender = Sender::new(100);
    sender.stopped(stop);
    assert!(
        sender.pending.reset_stream.is_empty(),
        "the application decides"
    );
    sender.send().reset_at(CODE, 60).unwrap();
    let sent = sender.transmit(1200).unwrap();
    assert_eq!(parts(Some(&sent)), [Part::Reset(CODE, 100)]);
    sender.acked(sent);
    assert!(!sender.is_open());
    assert_eq!(sender.events(), [stopped]);

    // After it, with the frame queued, in flight or acknowledged
    for progress in 0..3 {
        let mut sender = Sender::new(100);
        let data = sender.transmit(1200).unwrap();
        sender.send().reset_at(CODE, 60).unwrap();
        let mut frame = (progress > 0).then(|| sender.transmit(1200)).flatten();
        if progress == 2 {
            sender.acked(frame.take().unwrap());
        }
        sender.stopped(stop);
        sender.stopped(stop);
        assert_eq!(sender.send().stopped(), Ok(Some(stop)));
        assert_eq!(sender.streams.buffered_data, 0);
        let sent = sender.transmit(1200).unwrap();
        assert_eq!(parts(Some(&sent)), [Part::Reset(CODE, 100)]);
        sender.acked(data);
        if let Some(frame) = frame {
            sender.lost(frame);
        }
        assert!(sender.transmit(1200).is_none());
        sender.acked(sent);
        assert!(!sender.is_open());
        let id = sender.id;
        let error_code = stop;
        assert_eq!(sender.events(), [StreamEvent::Stopped { id, error_code }]);
    }
}

/// Draft section 3: without support of the peer there is an error and no change, never a reset
/// that delivers less. A size of 0 needs no support.
#[test]
fn peer_without_support() {
    let mut sender = Sender::new(100);
    sender.streams.peer_supports_reset_at = false;
    let unsupported = Err(ResetAtError::Unsupported);
    assert_eq!(sender.send().reset_at(CODE, 60), unsupported);
    assert_eq!(sender.send().reset_at(CODE, 100), unsupported);
    sender.write(110);
    let sent = sender.transmit(1200).unwrap();
    assert_eq!(parts(Some(&sent)), [Part::Data(0..110, false)]);
    sender.send().reset_at(CODE, 0).unwrap();
    let sent = sender.transmit(1200).unwrap();
    assert_eq!(parts(Some(&sent)), [Part::Reset(CODE, 110)]);
}

/// The send window gets back what a reset cut off, so a writer of another stream goes on.
#[test]
fn reliable_reset_unblocks_other_writers() {
    let mut sender = Sender::new(100);
    sender.streams.send_window = 100;
    let first = sender.id;
    sender.open();
    let second = sender.id;
    assert_eq!(sender.send().write(b"x"), Err(WriteError::Blocked));
    assert_eq!(sender.events(), []);
    sender.id = first;
    sender.send().reset_at(CODE, 30).unwrap();
    assert_eq!(sender.events(), [StreamEvent::Writable { id: second }]);
    sender.id = second;
    assert_eq!(sender.send().write(&[0; 100]), Ok(70));
}

/// Draft section 5: whatever the application does and the network loses, only data that is still
/// promised is sent, the last frame is right, and the stream ends once when the peer has all.
#[test]
fn random_losses_match_the_model() {
    for seed in 0..256 {
        let mut rng = StdRng::seed_from_u64(seed);
        let mut sender = Sender::new(0);
        for index in 0..5 {
            if index > 0 {
                sender.open();
            }
            let (mut written, mut is_finished) = (0, false);
            // The size and whether the peer stopped the stream
            let (mut reliable_size, mut is_stopped) = (None, false);
            let mut delivered = [false; 1000];
            let mut in_flight = Vec::new();
            let mut finished_events = 0;
            for step in 0..400 {
                let context = format!("seed {seed}, stream {index}, step {step}");
                let action = if step < 60 {
                    rng.random_range(0..12)
                } else {
                    rng.random_range(8..12)
                };
                match action {
                    0..3 if !is_finished && !is_stopped && reliable_size.is_none() => {
                        written += rng.random_range(1..100_u64);
                        written = written.min(1000);
                        sender.write(written);
                    }
                    3 if rng.random_bool(0.2) => {
                        is_finished |= sender.send().finish().is_ok();
                    }
                    4 => {
                        let size = rng.random_range(0..=written);
                        if sender.send().reset_at(CODE, size).is_ok() {
                            assert!(reliable_size.is_none_or(|old| size <= old), "{context}");
                            reliable_size = Some(if is_stopped { 0 } else { size });
                        }
                    }
                    5 if rng.random_bool(0.1) => {
                        if sender.send().reset(CODE).is_ok() {
                            reliable_size = Some(0);
                        }
                    }
                    6 if rng.random_bool(0.1) && sender.is_open() => {
                        sender.stopped(VarInt(9));
                        is_stopped = true;
                        reliable_size = reliable_size.map(|_| 0);
                    }
                    8 if !in_flight.is_empty() => {
                        let packet: Sent =
                            in_flight.swap_remove(rng.random_range(0..in_flight.len()));
                        for frame in &packet.stream_frames {
                            let (start, end) = (frame.offsets.start, frame.offsets.end);
                            delivered[to_usize(start)..to_usize(end)].fill(true);
                        }
                        sender.acked(packet);
                    }
                    9 if !in_flight.is_empty() && step < 300 => {
                        let packet = in_flight.swap_remove(rng.random_range(0..in_flight.len()));
                        sender.lost(packet);
                    }
                    10 | 11 => {
                        let sent = sender.transmit(rng.random_range(60..400));
                        for part in parts(sent.as_ref()) {
                            assert!(
                                part.is_allowed(written, reliable_size),
                                "{context}: {part:?} with {reliable_size:?}"
                            );
                        }
                        in_flight.extend(sent);
                    }
                    _ => {}
                }
                for event in sender.events() {
                    if event == (StreamEvent::Finished { id: sender.id }) {
                        finished_events += 1;
                        let end = to_usize(reliable_size.unwrap_or(written));
                        assert!(delivered[..end].iter().all(|&byte| byte), "{context}");
                    }
                }
            }
            // The first steps can leave a stream that the application did not end
            if sender.is_open() && reliable_size.is_none() {
                sender.send().reset(CODE).unwrap();
                reliable_size = Some(0);
            }
            while let Some(sent) = sender.transmit(1200) {
                in_flight.push(sent);
            }
            for packet in in_flight {
                sender.acked(packet);
            }
            finished_events += sender
                .events()
                .iter()
                .filter(|&event| *event == StreamEvent::Finished { id: sender.id })
                .count();
            assert!(!sender.is_open(), "seed {seed}, stream {index}");
            assert_eq!(sender.streams.buffered_data, 0);
            assert_eq!(sender.streams.send_streams, 0);
            let is_delivered = reliable_size != Some(0);
            assert_eq!(finished_events, usize::from(is_delivered), "seed {seed}");
        }
    }
}
