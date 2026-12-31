use std::{collections::VecDeque, ops::Range};

use bytes::{Buf, Bytes};

use crate::{VarInt, cast::to_usize, range_set::RangeSet};

/// Buffer of outgoing retransmittable stream data
#[derive(Default, Debug)]
pub(super) struct SendBuffer {
    /// Data queued by the application but not yet acknowledged. May or may not have been sent.
    unacked_segments: VecDeque<Bytes>,
    /// Total size of `unacked_segments`
    unacked_len: usize,
    /// Acknowledged bytes removed from the first segment's view but still held by its allocation
    front_trimmed: usize,
    /// The first offset that hasn't been written by the application, i.e. the offset past the end of `unacked`
    offset: u64,
    /// The first offset that hasn't been sent
    ///
    /// Always lies in (offset - unacked.len())..offset
    unsent: u64,
    /// Acknowledged ranges which couldn't be discarded yet as they don't include the earliest
    /// offset in `unacked`
    // TODO: Recover storage from these by compacting
    acks: RangeSet,
    /// Previously transmitted ranges deemed lost
    retransmits: RangeSet,
    /// Segment that `get` found last
    ///
    /// Data is mostly sent in order, so the next search starts there. Its offset is never below
    /// the first unacknowledged one.
    cursor: Cursor,
}

/// Position of a segment in `SendBuffer::unacked_segments`
#[derive(Default, Debug, Clone, Copy)]
struct Cursor {
    index: usize,
    /// Stream offset of the segment's first byte
    offset: u64,
}

impl SendBuffer {
    /// Construct an empty buffer at the initial offset
    pub(super) fn new() -> Self {
        Self::default()
    }

    /// Append application data to the end of the stream
    pub(super) fn write(&mut self, data: Bytes) {
        self.unacked_len += data.len();
        self.offset += data.len() as u64;
        self.unacked_segments.push_back(data);
    }

    /// Discard a range of acknowledged stream data
    pub(super) fn ack(&mut self, range: Range<u64>) {
        let range = self.tracked_part(&range);
        let base_offset = self.base_offset();

        if range.start == base_offset && self.acks.is_empty() {
            // The usual case, in which the set of ranges is not needed
            self.advance(to_usize(range.end - range.start));
            return;
        }

        self.acks.insert(range);

        while self.acks.min() == Some(self.base_offset())
            && let Some(prefix) = self.acks.pop_min()
        {
            self.advance(to_usize(prefix.end - prefix.start));
        }
    }

    /// The part of `range` that is neither acknowledged nor cut off
    ///
    /// Packets in flight can have data that `truncate` has removed since.
    fn tracked_part(&self, range: &Range<u64>) -> Range<u64> {
        let (base, end) = (self.base_offset(), self.offset);
        range.start.clamp(base, end)..range.end.clamp(base, end)
    }

    /// Drops the data at `limit` and beyond, which is not wanted any more
    ///
    /// What is acknowledged stays so, also beyond `limit`. Nothing can be written afterwards.
    pub(super) fn truncate(&mut self, limit: u64) {
        let base = self.base_offset();
        let end = limit.max(base);
        let mut excess = to_usize(self.offset.saturating_sub(end));
        if excess == 0 {
            return;
        }
        while excess > 0
            && let Some(last) = self.unacked_segments.pop_back()
        {
            let kept = last.len().saturating_sub(excess);
            excess -= last.len() - kept;
            if kept == 0 {
                continue;
            }
            let is_front = self.unacked_segments.is_empty();
            let trimmed = if is_front { self.front_trimmed } else { 0 };
            let segment = if kept < usize::midpoint(last.len(), trimmed) {
                // The allocation would be held for a small part of it
                if is_front {
                    self.front_trimmed = 0;
                }
                Bytes::copy_from_slice(last.get(..kept).unwrap_or_default())
            } else {
                last.slice(..kept)
            };
            self.unacked_segments.push_back(segment);
        }
        if self.unacked_segments.is_empty() {
            self.front_trimmed = 0;
        }
        self.offset = end;
        self.unacked_len = to_usize(end - base);
        self.unsent = self.unsent.min(end);
        self.acks.remove(end..u64::MAX);
        self.retransmits.remove(end..u64::MAX);
        // If the segment at `cursor` is gone, its offset is beyond all data, and `get` starts over
    }

    /// The first offset that is not acknowledged
    const fn base_offset(&self) -> u64 {
        self.offset - self.unacked_len as u64
    }

    /// Drops `to_advance` bytes from the front of the unacknowledged data
    fn advance(&mut self, mut to_advance: usize) {
        self.unacked_len -= to_advance;
        while to_advance > 0 {
            let Some(front) = self.unacked_segments.front_mut() else {
                debug_assert_eq!(to_advance, 0, "expected buffered data");
                break;
            };

            if front.len() <= to_advance {
                to_advance -= front.len();
                self.unacked_segments.pop_front();
                self.front_trimmed = 0;
                self.cursor.index = self.cursor.index.saturating_sub(1);

                if self.unacked_segments.len() * 4 < self.unacked_segments.capacity() {
                    self.unacked_segments.shrink_to_fit();
                }
            } else {
                front.advance(to_advance);
                self.front_trimmed += to_advance;
                to_advance = 0;
            }
        }
        if self.cursor.index == 0 {
            self.cursor.offset = self.base_offset();
        }
    }

    /// Compute the next range to transmit on this stream and update state to account for that
    /// transmission.
    ///
    /// `max_len` here includes the space which is available to transmit the
    /// offset and length of the data to send. The caller has to guarantee that
    /// there is at least enough space available to write maximum-sized metadata
    /// (8 byte offset + 8 byte length).
    ///
    /// The method returns a tuple:
    /// - The first return value indicates the range of data to send
    /// - The second return value indicates whether the length needs to be encoded
    ///   in the STREAM frames metadata (`true`), or whether it can be omitted
    ///   since the selected range will fill the whole packet.
    pub(super) fn poll_transmit(&mut self, mut max_len: usize) -> (Range<u64>, bool) {
        debug_assert!(max_len >= 2 * VarInt::MAX_SIZE);
        let mut encode_length = false;

        if let Some(range) = self.retransmits.pop_min() {
            // Retransmit sent data

            // When the offset is known, we know how many bytes are required to encode it.
            // Offset 0 requires no space
            if range.start != 0 {
                max_len -= VarInt(range.start).size();
            }
            if range.end - range.start < max_len as u64 {
                encode_length = true;
                max_len -= VarInt::MAX_SIZE;
            }

            let end = range.end.min((max_len as u64).saturating_add(range.start));
            if end != range.end {
                self.retransmits.insert(end..range.end);
            }
            return (range.start..end, encode_length);
        }

        // Transmit new data

        // When the offset is known, we know how many bytes are required to encode it.
        // Offset 0 requires no space
        if self.unsent != 0 {
            max_len -= VarInt(self.unsent).size();
        }
        if self.offset - self.unsent < max_len as u64 {
            encode_length = true;
            max_len -= VarInt::MAX_SIZE;
        }

        let end = self
            .offset
            .min((max_len as u64).saturating_add(self.unsent));
        let result = self.unsent..end;
        self.unsent = end;
        (result, encode_length)
    }

    /// Returns data which is associated with a range
    ///
    /// This function can return a subset of the range, if the data is stored
    /// in noncontiguous fashion in the send buffer. In this case callers
    /// should call the function again with an incremented start offset to
    /// retrieve more data.
    pub(super) fn get(&mut self, offsets: Range<u64>) -> &[u8] {
        // New data follows the segment found last, and lost data can be before it
        let mut cursor = if self.cursor.offset <= offsets.start {
            self.cursor
        } else {
            Cursor {
                index: 0,
                offset: self.base_offset(),
            }
        };
        while let Some(segment) = self.unacked_segments.get(cursor.index) {
            let Some(start) = offsets.start.checked_sub(cursor.offset) else {
                break;
            };
            if start < segment.len() as u64 {
                self.cursor = cursor;
                let data = segment.get(to_usize(start)..).unwrap_or_default();
                let wanted = to_usize(offsets.end - offsets.start);
                return data.get(..wanted).unwrap_or(data);
            }
            cursor.offset += segment.len() as u64;
            cursor.index += 1;
        }

        &[]
    }

    /// Queue a range of sent but unacknowledged data to be retransmitted
    pub(super) fn retransmit(&mut self, range: Range<u64>) {
        let range = self.tracked_part(&range);
        debug_assert!(range.end <= self.unsent, "unsent data can't be lost");
        self.retransmits.insert(range);
    }

    pub(super) fn retransmit_all_for_0rtt(&mut self) {
        debug_assert_eq!(self.offset, self.unacked_len as u64);
        self.unsent = 0;
    }

    /// How much data was never sent
    pub(super) const fn never_sent(&self) -> u64 {
        self.offset - self.unsent
    }

    /// First stream offset unwritten by the application, i.e. the offset that the next write will
    /// begin at
    pub(super) const fn offset(&self) -> u64 {
        self.offset
    }

    /// Whether all sent data has been acknowledged
    pub(super) const fn is_fully_acked(&self) -> bool {
        self.unacked_len == 0
    }

    /// Whether there's data to send
    ///
    /// There may be sent unacknowledged data even when this is false.
    pub(super) fn has_unsent_data(&self) -> bool {
        self.unsent != self.offset || !self.retransmits.is_empty()
    }

    /// Bytes still retained from application writes, including acknowledged data
    pub(super) const fn buffered(&self) -> u64 {
        (self.unacked_len + self.front_trimmed) as u64
    }
}

#[cfg(test)]
mod tests {
    use rand::{RngExt, SeedableRng, rngs::StdRng};

    use super::*;

    #[test]
    fn fragment_with_length() {
        const MSG: &[u8] = b"Hello, world!";

        let mut buf = SendBuffer::new();
        buf.write(MSG.into());
        // 0 byte offset => 19 bytes left => 13 byte data isn't enough
        // with 8 bytes reserved for length 11 payload bytes will fit
        assert_eq!(buf.poll_transmit(19), (0..11, true));
        assert_eq!(
            buf.poll_transmit(MSG.len() + 16 - 11),
            (11..MSG.len() as u64, true)
        );
        assert_eq!(
            buf.poll_transmit(58),
            (MSG.len() as u64..MSG.len() as u64, true)
        );
    }

    #[test]
    fn fragment_without_length() {
        const MSG: &[u8] = b"Hello, world with some extra data!";

        let mut buf = SendBuffer::new();
        buf.write(MSG.into());
        // 0 byte offset => 19 bytes left => can be filled by 34 bytes payload
        assert_eq!(buf.poll_transmit(19), (0..19, false));
        assert_eq!(
            buf.poll_transmit(MSG.len() - 19 + 1),
            (19..MSG.len() as u64, false)
        );
        assert_eq!(
            buf.poll_transmit(58),
            (MSG.len() as u64..MSG.len() as u64, true)
        );
    }

    #[test]
    fn reserves_encoded_offset() {
        const SIZE1: u64 = 64;
        const SIZE2: u64 = 16 * 1024;
        const SIZE3: u64 = 1024 * 1024 * 1024;

        let mut buf = SendBuffer::new();

        // Pretend we have more than 1 GB of data in the buffer
        let chunk: Bytes = Bytes::from(vec![0; 1024 * 1024]);
        for _ in 0..1025 {
            buf.write(chunk.clone());
        }

        // Offset 0 requires no space
        assert_eq!(buf.poll_transmit(16), (0..16, false));
        buf.retransmit(0..16);
        assert_eq!(buf.poll_transmit(16), (0..16, false));
        let mut transmitted = 16u64;

        // Offset 16 requires 1 byte
        assert_eq!(
            buf.poll_transmit(to_usize(SIZE1 - transmitted + 1)),
            (transmitted..SIZE1, false)
        );
        buf.retransmit(transmitted..SIZE1);
        assert_eq!(
            buf.poll_transmit(to_usize(SIZE1 - transmitted + 1)),
            (transmitted..SIZE1, false)
        );
        transmitted = SIZE1;

        // Offset 64 requires 2 bytes
        assert_eq!(
            buf.poll_transmit(to_usize(SIZE2 - transmitted + 2)),
            (transmitted..SIZE2, false)
        );
        buf.retransmit(transmitted..SIZE2);
        assert_eq!(
            buf.poll_transmit(to_usize(SIZE2 - transmitted + 2)),
            (transmitted..SIZE2, false)
        );
        transmitted = SIZE2;

        // Offset 16384 requires requires 4 bytes
        assert_eq!(
            buf.poll_transmit(to_usize(SIZE3 - transmitted + 4)),
            (transmitted..SIZE3, false)
        );
        buf.retransmit(transmitted..SIZE3);
        assert_eq!(
            buf.poll_transmit(to_usize(SIZE3 - transmitted + 4)),
            (transmitted..SIZE3, false)
        );
        transmitted = SIZE3;

        // Offset 1GB requires 8 bytes
        assert_eq!(
            buf.poll_transmit(chunk.len() + 8),
            (transmitted..transmitted + chunk.len() as u64, false)
        );
        buf.retransmit(transmitted..transmitted + chunk.len() as u64);
        assert_eq!(
            buf.poll_transmit(chunk.len() + 8),
            (transmitted..transmitted + chunk.len() as u64, false)
        );
    }

    #[test]
    fn multiple_segments() {
        const MSG: &[u8] = b"Hello, world!";
        const MSG_LEN: u64 = MSG.len() as u64;
        const SEG1: &[u8] = b"He";
        const SEG2: &[u8] = b"llo,";
        const SEG3: &[u8] = b" w";
        const SEG4: &[u8] = b"o";
        const SEG5: &[u8] = b"rld!";

        let mut buf = SendBuffer::new();

        buf.write(SEG1.into());
        buf.write(SEG2.into());
        buf.write(SEG3.into());
        buf.write(SEG4.into());
        buf.write(SEG5.into());

        assert_eq!(aggregate_unacked(&buf), MSG);

        assert_eq!(buf.poll_transmit(16), (0..8, true));
        assert_eq!(buf.get(0..5), SEG1);
        assert_eq!(buf.get(2..8), SEG2);
        assert_eq!(buf.get(6..8), SEG3);

        assert_eq!(buf.poll_transmit(16), (8..MSG_LEN, true));
        assert_eq!(buf.get(8..MSG_LEN), SEG4);
        assert_eq!(buf.get(9..MSG_LEN), SEG5);

        assert_eq!(buf.poll_transmit(42), (MSG_LEN..MSG_LEN, true));

        // Now drain the segments
        buf.ack(0..1);
        assert_eq!(aggregate_unacked(&buf), &MSG[1..]);
        buf.ack(0..3);
        assert_eq!(aggregate_unacked(&buf), &MSG[3..]);
        buf.ack(3..5);
        assert_eq!(aggregate_unacked(&buf), &MSG[5..]);
        buf.ack(7..9);
        assert_eq!(aggregate_unacked(&buf), &MSG[5..]);
        buf.ack(4..7);
        assert_eq!(aggregate_unacked(&buf), &MSG[9..]);
        buf.ack(0..MSG_LEN);
        assert_eq!(aggregate_unacked(&buf), &[] as &[u8]);
    }

    #[test]
    fn retransmit() {
        const MSG: &[u8] = b"Hello, world with extra data!";

        let mut buf = SendBuffer::new();
        buf.write(MSG.into());
        // Transmit two frames
        assert_eq!(buf.poll_transmit(16), (0..16, false));
        assert_eq!(buf.poll_transmit(16), (16..23, true));
        // Lose the first, but not the second
        buf.retransmit(0..16);
        // Ensure we only retransmit the lost frame, then continue sending fresh data
        assert_eq!(buf.poll_transmit(16), (0..16, false));
        assert_eq!(buf.poll_transmit(16), (23..MSG.len() as u64, true));
        // Lose the second frame
        buf.retransmit(16..23);
        assert_eq!(buf.poll_transmit(16), (16..23, true));
    }

    #[test]
    fn acknowledged_data_is_dropped() {
        const MSG: &[u8] = b"Hello, world!";

        let mut buf = SendBuffer::new();
        buf.write(MSG.into());
        assert_eq!(buf.poll_transmit(16), (0..8, true));
        buf.ack(0..8);
        assert_eq!(aggregate_unacked(&buf), &MSG[8..]);
    }

    #[test]
    fn reordered_ack() {
        const MSG: &[u8] = b"Hello, world with extra data!";

        let mut buf = SendBuffer::new();
        buf.write(MSG.into());
        assert_eq!(buf.poll_transmit(16), (0..16, false));
        assert_eq!(buf.poll_transmit(16), (16..23, true));
        buf.ack(16..23);
        assert_eq!(aggregate_unacked(&buf), MSG);
        buf.ack(0..16);
        assert_eq!(aggregate_unacked(&buf), &MSG[23..]);
        assert!(buf.acks.is_empty());
    }

    fn aggregate_unacked(buf: &SendBuffer) -> Vec<u8> {
        let mut result = Vec::new();
        for segment in &buf.unacked_segments {
            result.extend_from_slice(&segment[..]);
        }
        result
    }

    #[test]
    fn ack_in_and_out_of_order() {
        let mut buf = SendBuffer::new();
        let data: Vec<u8> = (0..20_000u32).map(|n| (n * 7 % 251) as u8).collect();
        let mut written = 0;
        let mut acked = 0;
        for round in 0..400usize {
            let len = 1 + round * 13 % 97;
            if written + len <= data.len() {
                buf.write(Bytes::copy_from_slice(&data[written..written + len]));
                written += len;
            }
            let read = |buf: &mut SendBuffer, range: Range<u64>| {
                let mut start = range.start;
                let mut out = Vec::new();
                while start < range.end {
                    let piece = buf.get(start..range.end).to_vec();
                    assert!(!piece.is_empty(), "round {round}: nothing at {start}");
                    start += piece.len() as u64;
                    out.extend_from_slice(&piece);
                }
                out
            };
            let ahead = (acked + round * 31 % 150).min(written);
            assert_eq!(
                read(&mut buf, acked as u64..ahead as u64),
                &data[acked..ahead],
                "round {round}: from the front"
            );
            let back = acked + (ahead - acked) / 3;
            assert_eq!(
                read(&mut buf, back as u64..ahead as u64),
                &data[back..ahead],
                "round {round}: behind the last lookup"
            );
            if round % 3 == 0 {
                let skip = (acked + 5).min(written);
                let end = (skip + 40).min(written);
                buf.ack(skip as u64..end as u64);
                buf.ack(acked as u64..skip as u64);
                acked = end;
            } else {
                let end = (acked + round % 50).min(written);
                buf.ack(acked as u64..end as u64);
                acked = end;
            }
            assert_eq!(
                aggregate_unacked(&buf),
                &data[acked..written],
                "round {round}"
            );
        }
    }

    #[test]
    fn get_across_acks_and_retransmits() {
        let mut buf = SendBuffer::new();
        for segment in [&b"abc"[..], b"def", b"ghi", b"jkl"] {
            buf.write(segment.into());
        }
        assert_eq!(buf.poll_transmit(64), (0..12, true));

        assert_eq!(buf.get(7..12), b"hi");
        assert_eq!(buf.get(1..12), b"bc");
        assert_eq!(buf.get(10..12), b"kl");

        buf.ack(0..4);
        assert_eq!(buf.get(10..12), b"kl");
        assert_eq!(buf.get(4..12), b"ef");

        buf.ack(4..10);
        assert_eq!(buf.get(10..12), b"kl");
        buf.ack(10..11);
        assert_eq!(buf.get(11..12), b"l");
    }

    /// What a byte of the stream waits for
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum Byte {
        ToSend,
        InFlight,
        Acked,
    }

    /// Whatever was sent, lost and acknowledged before and after a cut, the buffer sends each byte
    /// below it until it is acknowledged, no other one, and then holds nothing
    #[test]
    fn truncated_data_matches_the_model() {
        for seed in 0..256 {
            let mut rng = StdRng::seed_from_u64(seed);
            let mut buf = SendBuffer::new();
            let mut model = Vec::new();
            let mut in_flight: Vec<Range<u64>> = Vec::new();
            let mut is_cut = false;
            for step in 0..150 {
                let context = format!("seed {seed}, step {step}");
                let is_last_part = step >= 100;
                match rng.random_range(0..7) {
                    0 | 1 if !is_cut && !is_last_part => {
                        let start = model.len();
                        let end = start + rng.random_range(1..50);
                        model.resize(end, Byte::ToSend);
                        let bytes: Vec<u8> = (start..end)
                            .map(|offset| u8::try_from(offset % 251).unwrap())
                            .collect();
                        buf.write(bytes.into());
                    }
                    2 if !is_last_part => {
                        let limit = rng.random_range(0..=model.len());
                        let base = model.iter().position(|&byte| byte != Byte::Acked);
                        model.truncate(limit.max(base.unwrap_or(model.len())));
                        buf.truncate(limit as u64);
                        is_cut = true;
                    }
                    3 if !in_flight.is_empty() => {
                        let range = in_flight.swap_remove(rng.random_range(0..in_flight.len()));
                        set(&mut model, &range, Byte::Acked);
                        buf.ack(range);
                    }
                    4 if !in_flight.is_empty() && !is_last_part => {
                        let range = in_flight.swap_remove(rng.random_range(0..in_flight.len()));
                        set(&mut model, &range, Byte::ToSend);
                        buf.retransmit(range);
                    }
                    _ if buf.has_unsent_data() => {
                        let (range, _) = buf.poll_transmit(rng.random_range(16..80));
                        assert!(!range.is_empty(), "{context}");
                        let mut offset = range.start;
                        while offset < range.end {
                            let bytes = buf.get(offset..range.end);
                            assert_ne!(bytes, [] as [u8; 0], "{context}");
                            for &byte in bytes {
                                assert_eq!(u64::from(byte), offset % 251, "{context}");
                                assert_eq!(model[to_usize(offset)], Byte::ToSend, "{context}");
                                offset += 1;
                            }
                        }
                        set(&mut model, &range, Byte::InFlight);
                        in_flight.push(range);
                    }
                    _ => {}
                }
                let is_acked = model.iter().all(|&byte| byte == Byte::Acked);
                assert_eq!(buf.is_fully_acked(), is_acked, "{context}");
                assert_eq!(
                    buf.has_unsent_data(),
                    model.contains(&Byte::ToSend),
                    "{context}"
                );
                assert_eq!(buf.offset(), model.len() as u64, "{context}");
                let base = model.iter().position(|&byte| byte != Byte::Acked);
                let held = model.len() - base.unwrap_or(model.len());
                assert!(buf.buffered() >= held as u64, "{context}");
                assert!(!is_acked || buf.buffered() == 0, "{context}");
            }
        }
    }

    fn set(model: &mut [Byte], range: &Range<u64>, state: Byte) {
        let end = to_usize(range.end).min(model.len());
        let start = to_usize(range.start).min(end);
        model[start..end].fill(state);
    }

    /// A small rest of a large write does not keep the memory of all of it
    #[test]
    fn small_rest_is_copied() {
        for (acked, limit, is_copied) in [(0, 400, true), (0, 600, false), (500, 700, true)] {
            let data = Bytes::from(vec![7; 1000]);
            let mut buf = SendBuffer::new();
            buf.write(data.clone());
            buf.poll_transmit(2000);
            buf.ack(0..acked);
            buf.truncate(limit);
            assert_eq!(data.is_unique(), is_copied, "{acked} {limit}");
            let held = limit - if is_copied { acked } else { 0 };
            assert_eq!(buf.buffered(), held);
            assert_eq!(buf.get(acked..limit).len() as u64, limit - acked);
        }
    }
}
