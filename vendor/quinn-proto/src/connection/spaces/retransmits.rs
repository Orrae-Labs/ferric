//! What a lost packet had that is to be sent again

use std::{collections::VecDeque, ops::Range};

use rustc_hash::{FxHashMap, FxHashSet};

use crate::{
    Dir, SocketAddr, StreamId, TransportError, VarInt, cid_queue::CidQueue,
    connection::StreamsState, frame, per::PerDir, shared::IssuedCid,
};

/// Retransmittable data queue
#[derive(Debug, Default, Clone)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each one stands for a frame of its own to send"
)]
pub(in crate::connection) struct Retransmits {
    pub(in crate::connection) max_data: bool,
    pub(in crate::connection) data_blocked: bool,
    pub(in crate::connection) max_stream_id: PerDir<bool>,
    pub(in crate::connection) streams_blocked: PerDir<bool>,
    pub(in crate::connection) reset_stream: Vec<(StreamId, VarInt)>,
    /// `RESET_STREAM_AT` frames with the reliable size of each
    ///
    /// The size matters only for a packet that was sent. A frame that is still to be sent gets the
    /// current one.
    pub(in crate::connection) reset_stream_at: FxHashMap<StreamId, u64>,
    pub(in crate::connection) stop_sending: Vec<frame::StopSending>,
    pub(in crate::connection) max_stream_data: FxHashSet<StreamId>,
    pub(in crate::connection) stream_data_blocked: FxHashSet<StreamId>,
    pub(in crate::connection) crypto: VecDeque<frame::Crypto>,
    pub(in crate::connection) new_cids: Vec<IssuedCid>,
    pub(in crate::connection) retire_cids: Vec<u64>,
    pub(in crate::connection) ack_frequency: bool,
    pub(in crate::connection) handshake_done: bool,
    /// For each enqueued `NEW_TOKEN` frame, a copy of the path's remote address
    ///
    /// There are 2 reasons this is unusual:
    ///
    /// - If the path changes, `NEW_TOKEN` frames bound for the old path are not retransmitted on the
    ///   new path. That is why this field stores the remote address: so that ones for old paths
    ///   can be filtered out.
    /// - If a token is lost, a new randomly generated token is re-transmitted, rather than the
    ///   original. This is so that if both transmissions are received, the client won't risk
    ///   sending the same token twice. That is why this field does _not_ store any actual token.
    ///
    /// It is true that a QUIC endpoint will only want to effectively have `NEW_TOKEN` frames
    /// enqueued for its current path at a given point in time. Based on that, we could conceivably
    /// change this from a vector to an `Option<(SocketAddr, usize)>` or just a `usize` or
    /// something. However, it is considerably simpler to not do that; consider what such a change would mean for implementing `BitOrAssign` on Self.
    pub(in crate::connection) new_tokens: Vec<SocketAddr>,
}

impl Retransmits {
    pub(in crate::connection) fn retire_cids(
        &mut self,
        cids: Range<u64>,
    ) -> Result<(), TransportError> {
        // We don't bother counting in-flight frames because those are bounded by congestion control.
        let num = cids.end.saturating_sub(cids.start);
        if (self.retire_cids.len() as u64).saturating_add(num) > Self::MAX_PENDING_RETIRED_CIDS {
            return Err(TransportError::CONNECTION_ID_LIMIT_ERROR(
                "queued too many retired CIDs",
            ));
        }

        for sequence in cids {
            // The peer repeats its frame when the acknowledgment for it is lost
            if !self.retire_cids.contains(&sequence) {
                self.retire_cids.push(sequence);
            }
        }
        Ok(())
    }

    pub(in crate::connection) fn is_empty(&self, streams: &StreamsState) -> bool {
        !self.max_data
            && (!self.data_blocked || !streams.can_send_data_blocked())
            && !self.max_stream_id.bi
            && !self.max_stream_id.uni
            && (!self.streams_blocked.bi || !streams.can_send_streams_blocked(Dir::Bi))
            && (!self.streams_blocked.uni || !streams.can_send_streams_blocked(Dir::Uni))
            && self.reset_stream.is_empty()
            && self
                .reset_stream_at
                .keys()
                .all(|&id| !streams.can_send_reset_at(id))
            && self.stop_sending.is_empty()
            && self
                .max_stream_data
                .iter()
                .all(|&id| !streams.can_send_flow_control(id))
            && self
                .stream_data_blocked
                .iter()
                .all(|&id| streams.stream_data_blocked_limit(id).is_none())
            && self.crypto.is_empty()
            && self.new_cids.is_empty()
            && self.retire_cids.is_empty()
            && !self.ack_frequency
            && !self.handshake_done
            && self.new_tokens.is_empty()
    }

    /// Ensure `pending_retired` cannot grow without bound
    ///
    /// Limit is somewhat arbitrary but very permissive.
    const MAX_PENDING_RETIRED_CIDS: u64 = CidQueue::LEN as u64 * 10;
}

impl ::std::ops::BitOrAssign for Retransmits {
    fn bitor_assign(&mut self, rhs: Self) {
        // We reduce in-stream head-of-line blocking by queueing retransmits before other data for
        // STREAM and CRYPTO frames.
        self.max_data |= rhs.max_data;
        self.data_blocked |= rhs.data_blocked;
        for dir in Dir::iter() {
            self.max_stream_id[dir] |= rhs.max_stream_id[dir];
            self.streams_blocked[dir] |= rhs.streams_blocked[dir];
        }
        self.reset_stream.extend_from_slice(&rhs.reset_stream);
        self.reset_stream_at.extend(rhs.reset_stream_at);
        self.stop_sending.extend_from_slice(&rhs.stop_sending);
        self.max_stream_data.extend(&rhs.max_stream_data);
        self.stream_data_blocked.extend(&rhs.stream_data_blocked);
        for crypto in rhs.crypto.into_iter().rev() {
            self.crypto.push_front(crypto);
        }
        self.new_cids.extend(&rhs.new_cids);
        self.retire_cids.extend(rhs.retire_cids);
        self.ack_frequency |= rhs.ack_frequency;
        self.handshake_done |= rhs.handshake_done;
        self.new_tokens.extend_from_slice(&rhs.new_tokens);
    }
}

impl ::std::ops::BitOrAssign<ThinRetransmits> for Retransmits {
    fn bitor_assign(&mut self, rhs: ThinRetransmits) {
        if let Some(retransmits) = rhs.retransmits {
            self.bitor_assign(*retransmits);
        }
    }
}

impl ::std::iter::FromIterator<Self> for Retransmits {
    fn from_iter<T>(iter: T) -> Self
    where
        T: IntoIterator<Item = Self>,
    {
        let mut result = Self::default();
        for packet in iter {
            result |= packet;
        }
        result
    }
}

/// A variant of `Retransmits` which only allocates storage when required
#[derive(Debug, Default, Clone)]
pub(in crate::connection) struct ThinRetransmits {
    retransmits: Option<Box<Retransmits>>,
}

impl ThinRetransmits {
    /// Returns `true` if no retransmits are necessary
    pub(in crate::connection) fn is_empty(&self, streams: &StreamsState) -> bool {
        self.retransmits
            .as_ref()
            .is_none_or(|retransmits| retransmits.is_empty(streams))
    }

    /// Returns a reference to the retransmits stored in this box
    pub(in crate::connection) fn get(&self) -> Option<&Retransmits> {
        self.retransmits.as_deref()
    }

    /// Returns a mutable reference to the stored retransmits
    ///
    /// This function will allocate a backing storage if required.
    pub(in crate::connection) fn get_or_create(&mut self) -> &mut Retransmits {
        self.retransmits.get_or_insert_default()
    }
}
