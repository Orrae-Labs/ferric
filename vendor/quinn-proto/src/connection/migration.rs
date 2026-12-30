//! Changes of the network path, and what proves that a path works (RFC 9000 sections 8.2 and 9)

use std::{cmp, mem, net::SocketAddr};

use rand::RngExt;
use tracing::{debug, trace};

use super::{
    Connection,
    packet_builder::{PacketBuilder, PacketStart},
    paths::{Challenge, PathData, PathResponse},
    side::ConnectionSide,
    timer::Timer,
    write_frames::SentFrames,
};
use crate::{Instant, MIN_INITIAL_SIZE, Transmit, coding::BufMutExt, frame, packet::SpaceId};

impl Connection {
    /// Resets path-specific settings.
    ///
    /// This will force-reset several subsystems related to a specific network path.
    /// Currently this is the congestion controller, round-trip estimator, pacer, and MTU
    /// discovery.
    ///
    /// This is useful when it is known the underlying network path has changed and the old
    /// state of these subsystems is no longer valid or optimal. In this case it might be
    /// faster or reduce loss to settle on optimal values by restarting from the initial
    /// configuration in the [`TransportConfig`](crate::TransportConfig).
    pub fn path_changed(&mut self, now: Instant) {
        self.path.reset(now, &self.config);
        self.datagrams().drop_oversized();
    }

    /// The peer wants to know whether a path works
    pub(super) fn process_path_challenge(
        &mut self,
        number: u64,
        payload_len: usize,
        token: u64,
        remote: SocketAddr,
    ) {
        self.path_responses.push(PathResponse {
            packet: number,
            token,
            remote,
            // The datagram was at least as long as the payload of this packet
            is_expandable: payload_len.saturating_mul(3) >= usize::from(MIN_INITIAL_SIZE),
        });
        if remote == self.path.remote {
            // PATH_CHALLENGE on active path, possible off-path packet forwarding
            // attack. Send a non-probing packet to recover the active path.
            if self.peer_supports_ack_frequency() {
                self.immediate_ack();
            } else {
                self.ping();
            }
        }
    }

    /// The peer answers our `PATH_CHALLENGE`
    pub(super) fn process_path_response(&mut self, now: Instant, token: u64, remote: SocketAddr) {
        if let Some(challenge) = self.path.challenge
            && challenge.token == token
            && remote == self.path.remote
        {
            self.path.validated = true;
            if challenge.is_small {
                trace!("validating whether the new path takes datagrams of full size");
                self.path.challenge = Some(Challenge::new(self.rng.random()));
                self.timers
                    .set(Timer::PathValidation, now + 3 * self.pto(SpaceId::Data));
                return;
            }
            trace!("new path validated");
            self.timers.stop(Timer::PathValidation);
            self.timers.stop(Timer::PathChallenge);
            self.path.challenge = None;
            if let Some((_, ref mut prev_path)) = self.prev_path {
                prev_path.challenge = None;
            }
        } else {
            debug!(token, "ignoring invalid PATH_RESPONSE");
        }
    }

    pub(super) fn migrate(&mut self, now: Instant, remote: SocketAddr) {
        trace!(%remote, "migration initiated");
        self.path_counter = self.path_counter.wrapping_add(1);
        // Reset rtt/congestion state for new path unless it looks like a NAT rebinding.
        // Note that the congestion window will not grow until validation terminates. Helps mitigate
        // amplification attacks performed by spoofing source addresses.
        let mut new_path = if remote.is_ipv4() && remote.ip() == self.path.remote.ip() {
            PathData::from_previous(remote, &self.path, self.path_counter, now)
        } else {
            let peer_max_udp_payload_size =
                u16::try_from(self.peer_params.max_udp_payload_size.into_inner())
                    .unwrap_or(u16::MAX);
            PathData::new(
                remote,
                self.allow_mtud,
                Some(peer_max_udp_payload_size),
                self.path_counter,
                now,
                &self.config,
            )
        };
        new_path.challenge = Some(Challenge::new(self.rng.random()));
        let prev_pto = self.pto(SpaceId::Data);

        let mut prev = mem::replace(&mut self.path, new_path);
        self.datagrams().drop_oversized();
        // Don't clobber the original path if the previous one hasn't been validated yet
        if prev.challenge.is_none() {
            prev.challenge = Some(Challenge::new(self.rng.random()));
            // We haven't updated the remote CID yet, this captures the remote CID we were using on
            // the previous path.
            self.prev_path = Some((self.rem_cids.active(), prev));
        }

        self.timers.set(
            Timer::PathValidation,
            now + 3 * cmp::max(self.pto(SpaceId::Data), prev_pto),
        );
        self.refresh_reset_token();
    }

    /// Handle a change in the local address, i.e. an active migration
    pub fn local_address_changed(&mut self) {
        self.update_rem_cid();
        self.ping();
    }

    /// Mark the path as validated, and enqueue `NEW_TOKEN` frames to be sent as appropriate
    pub(super) fn on_path_validated(&mut self) {
        self.path.validated = true;
        let ConnectionSide::Server { server_config } = &self.side else {
            return;
        };
        let new_tokens = &mut self.spaces[SpaceId::Data].pending.new_tokens;
        new_tokens.clear();
        for _ in 0..server_config.validation_token.sent {
            new_tokens.push(self.path.remote);
        }
    }

    /// Finishes a packet with the answer to a `PATH_CHALLENGE` that came from another path
    pub(super) fn send_path_response(
        &mut self,
        now: Instant,
        mut builder: PacketBuilder,
        response: PathResponse,
        buf: &mut Vec<u8>,
    ) -> Transmit {
        let PathResponse {
            token,
            remote: destination,
            is_expandable,
            ..
        } = response;
        trace!("PATH_RESPONSE {:08x} (off-path)", token);
        buf.write(frame::FrameType::PATH_RESPONSE);
        buf.write(token);
        self.stats.frame_tx.path_response += 1;
        if is_expandable {
            builder.pad_to(MIN_INITIAL_SIZE);
        }
        builder.finish_and_track(
            now,
            self,
            Some(SentFrames {
                non_retransmits: true,
                is_off_path: true,
                ..SentFrames::default()
            }),
            buf,
        );
        self.stats.udp_tx.on_sent(1, buf.len());
        Transmit {
            destination,
            size: buf.len(),
            ecn: None,
            segment_size: None,
            src_ip: self.local_ip,
        }
    }

    /// Send `PATH_CHALLENGE` for a previous path if necessary
    pub(super) fn send_path_challenge(
        &mut self,
        now: Instant,
        buf: &mut Vec<u8>,
    ) -> Option<Transmit> {
        let (prev_cid, prev_path) = self.prev_path.as_mut()?;
        let challenge = prev_path.challenge.as_mut()?;
        if !mem::take(&mut challenge.is_pending) {
            return None;
        }
        let token = challenge.token;
        let destination = prev_path.remote;
        let dst_cid = *prev_cid;
        debug_assert_eq!(
            self.highest_space,
            SpaceId::Data,
            "PATH_CHALLENGE queued without 1-RTT keys"
        );
        buf.reserve(MIN_INITIAL_SIZE as usize);

        let buf_capacity = buf.capacity();

        // Use the previous CID to avoid linking the new path with the previous path. We
        // don't bother accounting for possible retirement of that prev_cid because this is
        // sent once, immediately after migration, when the CID is known to be valid. Even
        // if a post-migration packet caused the CID to be retired, it's fair to pretend
        // this is sent first.
        let mut builder = PacketBuilder::new(
            &PacketStart {
                now,
                space_id: SpaceId::Data,
                dst_cid,
                buffer_capacity: buf_capacity,
                datagram_start: 0,
                ack_eliciting: false,
            },
            buf,
            self,
        )?;
        trace!("validating previous path with PATH_CHALLENGE {:08x}", token);
        buf.write(frame::FrameType::PATH_CHALLENGE);
        buf.write(token);
        self.stats.frame_tx.path_challenge += 1;

        // An endpoint MUST expand datagrams that contain a PATH_CHALLENGE frame
        // to at least the smallest allowed maximum datagram size of 1200 bytes,
        // unless the anti-amplification limit for the path does not permit
        // sending a datagram of this size
        builder.pad_to(MIN_INITIAL_SIZE);

        builder.finish(self, buf);
        self.stats.udp_tx.on_sent(1, buf.len());

        Some(Transmit {
            destination,
            size: buf.len(),
            ecn: None,
            segment_size: None,
            src_ip: self.local_ip,
        })
    }
}
