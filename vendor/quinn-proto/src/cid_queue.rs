use std::ops::Range;

use crate::{ConnectionId, ResetToken, cast::to_usize, frame::NewConnectionId};

/// A connection ID that came with a `NEW_CONNECTION_ID` frame
type IssuedId = (ConnectionId, ResetToken);

/// Sliding window of active Connection IDs
///
/// May contain gaps due to packet loss or reordering
#[derive(Debug)]
pub(crate) struct CidQueue {
    /// The active connection ID; the one with the smallest sequence number
    active: ConnectionId,
    /// Sequence number of `active`
    offset: u64,
    /// The connection IDs with the sequence numbers after `offset`, where known
    following: [Option<IssuedId>; Self::LEN - 1],
}

impl CidQueue {
    pub(crate) const fn new(cid: ConnectionId) -> Self {
        Self {
            active: cid,
            offset: 0,
            following: [None; Self::LEN - 1],
        }
    }

    /// Handle a `NEW_CONNECTION_ID` frame
    ///
    /// Returns a non-empty range of retired sequence numbers and the reset token of the new active
    /// CID iff any CIDs were retired.
    pub(crate) fn insert(
        &mut self,
        cid: NewConnectionId,
    ) -> Result<Option<(Range<u64>, ResetToken)>, InsertError> {
        // Position of new CID wrt. the current active CID
        let Some(index) = cid.sequence.checked_sub(self.offset) else {
            return Err(InsertError::Retired);
        };

        if self.has_conflict(&cid) {
            return Err(InsertError::Conflict);
        }

        let retired_count = cid.retire_prior_to.saturating_sub(self.offset);
        if index >= Self::LEN as u64 + retired_count {
            return Err(InsertError::ExceedsLimit);
        }

        let Some(retired_following) = retired_count.checked_sub(1) else {
            // Nothing was retired, so just record the new CID
            if let Some(slot) = index
                .checked_sub(1)
                .and_then(|i| self.following.get_mut(to_usize(i)))
            {
                *slot = Some((cid.id, cid.reset_token));
            }
            return Ok(None);
        };

        // The active CID was retired. Find the first known CID with sequence number of at least
        // retire_prior_to, and inform the caller that all prior CIDs have been retired, and of
        // the new CID's reset token.
        let mut remaining = [None; Self::LEN];
        let known = self.following.iter().skip(to_usize(retired_following));
        for (slot, cid) in remaining.iter_mut().zip(known) {
            *slot = *cid;
        }
        // A frame that retires its own CID does not get here, see `frame::Iter`
        if let Some(slot) = index
            .checked_sub(retired_count)
            .and_then(|i| remaining.get_mut(to_usize(i)))
        {
            *slot = Some((cid.id, cid.reset_token));
        }
        let orig_offset = self.offset;
        let Some(token) = self.activate_first(&remaining, cid.retire_prior_to) else {
            return Err(InsertError::Retired);
        };
        // We don't immediately retire CIDs in the range (orig_offset +
        // Self::LEN)..self.offset. These are CIDs that we haven't yet received from a
        // NEW_CONNECTION_ID frame, since having previously received them would violate the
        // connection ID limit we specified based on Self::LEN. If we do receive a such a frame
        // in the future, e.g. due to reordering, we'll retire it then. This ensures we can't be
        // made to buffer an arbitrarily large number of RETIRE_CONNECTION_ID frames.
        Ok(Some((
            orig_offset..self.offset.min(orig_offset + Self::LEN as u64),
            token,
        )))
    }

    /// Whether the peer used the sequence number of `new` for something else, or its CID with another
    /// sequence number
    fn has_conflict(&self, new: &NewConnectionId) -> bool {
        if (new.sequence == self.offset) != (new.id == self.active) {
            return true;
        }
        self.following
            .iter()
            .zip(self.offset + 1..)
            .filter_map(|(slot, sequence)| Some((sequence, (*slot)?)))
            .any(|(sequence, (id, token))| {
                if sequence == new.sequence {
                    id != new.id || token != new.reset_token
                } else {
                    id == new.id
                }
            })
    }

    /// Switch to next active CID if possible, return
    /// 1) the corresponding `ResetToken` and 2) a non-empty range preceding it to retire
    pub(crate) fn next(&mut self) -> Option<(ResetToken, Range<u64>)> {
        let orig_offset = self.offset;
        let following = self.following;
        let token = self.activate_first(&following, orig_offset + 1)?;
        Some((token, orig_offset..self.offset))
    }

    /// Makes the first known one of `cids` the active CID, and those after it the following ones
    ///
    /// The sequence numbers of `cids` start at `first_sequence`. Returns the reset token of the
    /// active CID, or `None` if none is known.
    fn activate_first(
        &mut self,
        cids: &[Option<IssuedId>],
        first_sequence: u64,
    ) -> Option<ResetToken> {
        let (gap, (id, token)) = cids
            .iter()
            .enumerate()
            .find_map(|(i, cid)| Some((i, (*cid)?)))?;
        self.active = id;
        self.offset = first_sequence + gap as u64;
        self.following = [None; Self::LEN - 1];
        for (slot, cid) in self.following.iter_mut().zip(cids.iter().skip(gap + 1)) {
            *slot = *cid;
        }
        Some(token)
    }

    /// Replace the initial CID
    pub(crate) fn update_initial_cid(&mut self, cid: ConnectionId) {
        debug_assert_eq!(self.offset, 0);
        self.active = cid;
    }

    /// Return active remote CID itself
    pub(crate) const fn active(&self) -> ConnectionId {
        self.active
    }

    /// Return the sequence number of active remote CID
    pub(crate) const fn active_seq(&self) -> u64 {
        self.offset
    }

    pub(crate) const LEN: usize = 5;
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) enum InsertError {
    /// CID was already retired
    Retired,
    /// Sequence number violates the leading edge of the window
    ExceedsLimit,
    /// The peer already used the sequence number or the connection ID otherwise
    Conflict,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cid(sequence: u64, retire_prior_to: u64) -> NewConnectionId {
        NewConnectionId {
            sequence,
            id: ConnectionId::new(&sequence.to_be_bytes()),
            reset_token: ResetToken::from([0xCD; crate::RESET_TOKEN_SIZE]),
            retire_prior_to,
        }
    }

    fn initial_cid() -> ConnectionId {
        cid(0, 0).id
    }

    #[test]
    fn next_dense() {
        let mut q = CidQueue::new(initial_cid());
        assert!(q.next().is_none());
        assert!(q.next().is_none());

        for i in 1..CidQueue::LEN as u64 {
            q.insert(cid(i, 0)).unwrap();
        }
        for i in 1..CidQueue::LEN as u64 {
            let (_, retire) = q.next().unwrap();
            assert_eq!(q.active_seq(), i);
            assert_eq!(retire.end - retire.start, 1);
        }
        assert!(q.next().is_none());
    }
    #[test]
    fn next_sparse() {
        let mut q = CidQueue::new(initial_cid());
        let seqs = (1..CidQueue::LEN as u64).filter(|x| x % 2 == 0);
        for i in seqs.clone() {
            q.insert(cid(i, 0)).unwrap();
        }
        for i in seqs {
            let (_, retire) = q.next().unwrap();
            dbg!(&retire);
            assert_eq!(q.active_seq(), i);
            assert_eq!(retire, (q.active_seq().saturating_sub(2))..q.active_seq());
        }
        assert!(q.next().is_none());
    }

    #[test]
    fn ids_stay_in_order_when_the_ring_wraps() {
        let mut q = CidQueue::new(initial_cid());

        for i in 1..CidQueue::LEN as u64 {
            q.insert(cid(i, 0)).unwrap();
        }
        for _ in 1..(CidQueue::LEN as u64 - 1) {
            q.next().unwrap();
        }
        for i in CidQueue::LEN as u64..(CidQueue::LEN as u64 + 3) {
            q.insert(cid(i, 0)).unwrap();
        }
        for i in (CidQueue::LEN as u64 - 1)..(CidQueue::LEN as u64 + 3) {
            q.next().unwrap();
            assert_eq!(q.active_seq(), i);
        }
        assert!(q.next().is_none());
    }

    #[test]
    fn retire_dense() {
        let mut q = CidQueue::new(initial_cid());

        for i in 1..CidQueue::LEN as u64 {
            q.insert(cid(i, 0)).unwrap();
        }
        assert_eq!(q.active_seq(), 0);

        assert_eq!(q.insert(cid(4, 2)).unwrap().unwrap().0, 0..2);
        assert_eq!(q.active_seq(), 2);
        assert_eq!(q.insert(cid(4, 2)), Ok(None));

        for i in 2..(CidQueue::LEN as u64 - 1) {
            let _ = q.next().unwrap();
            assert_eq!(q.active_seq(), i + 1);
            assert_eq!(q.insert(cid(i + 1, i + 1)), Ok(None));
        }

        assert!(q.next().is_none());
    }

    #[test]
    fn retire_sparse() {
        // Retiring CID 0 when CID 1 is not known should retire CID 1 as we move to CID 2
        let mut q = CidQueue::new(initial_cid());
        q.insert(cid(2, 0)).unwrap();
        assert_eq!(q.insert(cid(3, 1)).unwrap().unwrap().0, 0..2,);
        assert_eq!(q.active_seq(), 2);
    }

    #[test]
    fn retire_many() {
        let mut q = CidQueue::new(initial_cid());
        q.insert(cid(2, 0)).unwrap();
        assert_eq!(
            q.insert(cid(1_000_000, 1_000_000)).unwrap().unwrap().0,
            0..CidQueue::LEN as u64,
        );
        assert_eq!(q.active_seq(), 1_000_000);
    }

    #[test]
    fn insert_limit() {
        let mut q = CidQueue::new(initial_cid());
        assert_eq!(q.insert(cid(CidQueue::LEN as u64 - 1, 0)), Ok(None));
        assert_eq!(
            q.insert(cid(CidQueue::LEN as u64, 0)),
            Err(InsertError::ExceedsLimit)
        );
    }

    #[test]
    fn insert_duplicate() {
        let mut q = CidQueue::new(initial_cid());
        q.insert(cid(0, 0)).unwrap();
        q.insert(cid(0, 0)).unwrap();
    }

    #[test]
    fn insert_retired() {
        let mut q = CidQueue::new(initial_cid());
        assert_eq!(
            q.insert(cid(0, 0)),
            Ok(None),
            "reinserting active CID succeeds"
        );
        assert!(q.next().is_none(), "active CID isn't requeued");
        q.insert(cid(1, 0)).unwrap();
        q.next().unwrap();
        assert_eq!(
            q.insert(cid(0, 0)),
            Err(InsertError::Retired),
            "previous active CID is already retired"
        );
    }

    #[test]
    fn retire_then_insert_next() {
        let mut q = CidQueue::new(initial_cid());
        for i in 1..CidQueue::LEN as u64 {
            q.insert(cid(i, 0)).unwrap();
        }
        q.next().unwrap();
        q.insert(cid(CidQueue::LEN as u64, 0)).unwrap();
        assert_eq!(
            q.insert(cid(CidQueue::LEN as u64 + 1, 0)),
            Err(InsertError::ExceedsLimit)
        );
    }

    #[test]
    fn the_last_id_is_not_given_up() {
        let mut q = CidQueue::new(initial_cid());
        assert!(q.next().is_none());
        assert_eq!(q.active(), initial_cid());
        assert_eq!(q.active_seq(), 0);
    }
}
