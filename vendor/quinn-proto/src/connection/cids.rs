//! Connection IDs: those that the peer issued, and those issued to it (RFC 9000 section 5.1)

use tracing::trace;

use super::{Connection, side::ConnectionSide, timer::Timer};
use crate::{
    Instant, TransportError, cid_queue::InsertError, frame::NewConnectionId, packet::SpaceId,
    shared::EndpointEventInner, token::ResetToken,
};

impl Connection {
    /// The peer no longer uses one of our connection IDs
    pub(super) fn process_retire_connection_id(
        &mut self,
        now: Instant,
        sequence: u64,
    ) -> Result<(), TransportError> {
        let allow_more_cids = self
            .local_cid_state
            .on_cid_retirement(sequence, self.peer_params.issue_cids_limit())?;
        // The peer may not have got it yet
        self.spaces[SpaceId::Data]
            .pending
            .new_cids
            .retain(|cid| cid.sequence != sequence);
        self.endpoint_events
            .push_back(EndpointEventInner::RetireConnectionId {
                now,
                sequence,
                allow_more_cids,
            });
        Ok(())
    }

    /// The peer offers another connection ID
    pub(super) fn process_new_connection_id(
        &mut self,
        frame: NewConnectionId,
    ) -> Result<(), TransportError> {
        trace!(
            sequence = frame.sequence,
            id = %frame.id,
            retire_prior_to = frame.retire_prior_to,
        );
        if self.rem_cids.active().is_empty() {
            return Err(TransportError::PROTOCOL_VIOLATION(
                "NEW_CONNECTION_ID when CIDs aren't in use",
            ));
        }
        if frame.retire_prior_to > frame.sequence {
            return Err(TransportError::PROTOCOL_VIOLATION(
                "NEW_CONNECTION_ID retiring unissued CIDs",
            ));
        }

        match self.rem_cids.insert(frame) {
            Ok(None) => {}
            Ok(Some((retired, reset_token))) => {
                self.spaces[SpaceId::Data].pending.retire_cids(retired)?;
                self.set_reset_token(reset_token);
            }
            Err(InsertError::ExceedsLimit) => {
                return Err(TransportError::CONNECTION_ID_LIMIT_ERROR(""));
            }
            Err(InsertError::Conflict) => {
                return Err(TransportError::PROTOCOL_VIOLATION(
                    "NEW_CONNECTION_ID contradicts an earlier one",
                ));
            }
            Err(InsertError::Retired) => {
                trace!("discarding already-retired");
                // RETIRE_CONNECTION_ID might not have been previously sent if e.g. a
                // range of connection IDs larger than the active connection ID limit
                // was retired all at once via retire_prior_to.
                self.spaces[SpaceId::Data]
                    .pending
                    .retire_cids(frame.sequence..frame.sequence.saturating_add(1))?;
                return Ok(());
            }
        }

        if self.side.is_server() && self.rem_cids.active_seq() == 0 {
            // We're a server still using the initial remote CID for the client, so
            // let's switch immediately to enable clientside stateless resets.
            self.update_rem_cid();
        }
        Ok(())
    }

    /// Switch to a previously unused remote connection ID, if possible
    pub(super) fn update_rem_cid(&mut self) {
        let Some((reset_token, retired)) = self.rem_cids.next() else {
            return;
        };

        // Retire the current remote CID and any CIDs we had to skip.
        self.spaces[SpaceId::Data]
            .pending
            .retire_cids
            .extend(retired);
        self.set_reset_token(reset_token);
    }

    /// Tells the endpoint that a stateless reset now comes from the address of the current path
    pub(super) fn refresh_reset_token(&mut self) {
        if let Some(reset_token) = self.peer_params.stateless_reset_token {
            self.set_reset_token(reset_token);
        }
    }

    fn set_reset_token(&mut self, reset_token: ResetToken) {
        self.endpoint_events
            .push_back(EndpointEventInner::ResetToken(
                self.path.remote,
                reset_token,
            ));
        self.peer_params.stateless_reset_token = Some(reset_token);
    }

    /// Issue an initial set of connection IDs to the peer upon connection
    pub(super) fn issue_first_cids(&mut self, now: Instant) {
        if self.local_cid_state.cid_len() == 0 {
            return;
        }

        // Subtract 1 to account for the CID we supplied while handshaking
        let mut count = self.peer_params.issue_cids_limit() - 1;
        if let ConnectionSide::Server { server_config } = &self.side
            && server_config.has_preferred_address()
        {
            // We also sent a CID in the transport parameters
            count -= 1;
        }
        self.endpoint_events
            .push_back(EndpointEventInner::NeedIdentifiers { now, count });
    }

    pub(super) fn reset_cid_retirement(&mut self) {
        if let Some(time) = self.local_cid_state.next_timeout() {
            self.timers.set(Timer::PushNewCid, time);
        }
    }
}
