//! Streams that are reset with a reliable size (draft-ietf-quic-reliable-stream-reset)

use rand::{RngExt, SeedableRng, rngs::StdRng};

use super::{Retransmits, StreamsState, make};
use crate::{
    Dir, ReadError, RecvStream, Side, StreamId, TransportError, TransportErrorCode, VarInt,
    cast::{from_usize, to_usize},
    connection::streams::StreamEvent,
    frame,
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
