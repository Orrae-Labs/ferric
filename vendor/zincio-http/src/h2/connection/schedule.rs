//! Which response sends the next DATA frame (RFC 9218 Section 10).

use rustc_hash::FxHashMap;

use crate::priority::Priority;

/// One in this many frames goes to the response that has waited the longest,
/// whatever its priority. So each of them goes on, and neither its client nor its
/// backend takes it for dead (RFC 9218 Section 10.1). `quinn` does the same for
/// HTTP/3.
const FAIR_TURN: u64 = 8;

/// What the client has said about priorities.
#[derive(Debug, Default)]
pub(super) struct ClientPriorities {
    /// The client has sent a priority on this connection.
    pub(super) are_used: bool,
    /// Those of requests that have not come yet (RFC 9218 Section 7).
    pub(super) early: FxHashMap<u32, Priority>,
}

/// The order of the DATA frames of a connection.
#[derive(Debug, Default)]
pub(super) struct Schedule {
    pub(super) turns: Turns,
    /// Scratch buffer of `Connection::send_queued`, which keeps its capacity.
    pub(super) candidates: Vec<Candidate>,
    /// There is more to send than was written.
    pub(super) has_more: bool,
    /// The turn at the last look for stalled streams.
    pub(super) turn_of_stall_check: Option<u64>,
}

/// A stream that has something to send.
#[derive(Clone, Copy, Debug)]
pub(super) struct Candidate {
    pub(super) stream_id: u32,
    pub(super) priority: Priority,
    /// When it sent its last frame.
    pub(super) last_turn: u64,
}

/// Counts the frames of a connection, and gives each to a stream.
#[derive(Debug, Default)]
pub(super) struct Turns(u64);

impl Turns {
    pub(super) const fn now(&self) -> u64 {
        self.0
    }

    /// The candidate sends a frame. Only frames count: attempts that send nothing could
    /// use up all the turns of those that wait.
    pub(super) const fn advance(&mut self) {
        self.0 += 1;
    }

    /// The index of the candidate whose turn is next.
    ///
    /// The most urgent go first: those that are not incremental one after the other,
    /// in the order of their requests, and then the incremental ones by turns.
    pub(super) fn next(&self, candidates: &[Candidate]) -> Option<usize> {
        let is_fair = (self.0 + 1).is_multiple_of(FAIR_TURN);
        let (index, _) = candidates.iter().enumerate().min_by_key(|(_, candidate)| {
            let Candidate {
                stream_id,
                priority,
                last_turn,
            } = **candidate;
            if is_fair {
                (0, false, last_turn, stream_id)
            } else if priority.incremental {
                (priority.urgency, true, last_turn, stream_id)
            } else {
                (priority.urgency, false, 0, stream_id)
            }
        })?;
        Some(index)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The streams that get the next `count` turns.
    fn order(streams: &[(u32, u8, bool)], count: usize) -> Vec<u32> {
        let mut turns = Turns::default();
        let mut candidates: Vec<Candidate> = streams
            .iter()
            .map(|&(stream_id, urgency, incremental)| Candidate {
                stream_id,
                priority: Priority {
                    urgency,
                    incremental,
                },
                last_turn: 0,
            })
            .collect();
        (0..count)
            .map(|_| {
                let index = turns.next(&candidates).unwrap();
                turns.advance();
                candidates[index].last_turn = turns.now();
                candidates[index].stream_id
            })
            .collect()
    }

    #[test]
    fn the_most_urgent_goes_first() {
        assert_eq!(order(&[(1, 3, false), (3, 0, false)], 7), [3; 7]);
        assert_eq!(order(&[(1, 3, true), (3, 0, true)], 7), [3; 7]);
    }

    #[test]
    fn equal_ones_go_by_request_or_by_turns() {
        assert_eq!(order(&[(5, 3, false), (3, 3, false)], 7), [3; 7]);
        assert_eq!(
            order(&[(5, 3, true), (3, 3, true), (7, 3, true)], 7),
            [3, 5, 7, 3, 5, 7, 3]
        );
        assert_eq!(order(&[(1, 3, true), (3, 3, false)], 7), [3; 7]);
    }

    // Requirement: no response stands still, however many more urgent ones there are
    // (RFC 9218 Section 10.1).
    #[test]
    fn every_stream_goes_on() {
        let order = order(&[(1, 0, false), (3, 7, false), (5, 7, true)], 48);
        let turns = |stream| order.iter().filter(|id| **id == stream).count();
        assert_eq!((turns(3), turns(5)), (3, 3), "{order:?}");
    }
}
