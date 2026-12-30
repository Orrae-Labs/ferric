//! Decryption with the keys of a connection, and their updates (RFC 9001 section 6)

use std::mem;

use bytes::Bytes;
use tracing::{debug, error, trace};

use super::{
    Connection,
    packet_crypto::{self, DecryptError, DecryptedBody, KeyUpdate, PrevCrypto},
    side::ConnectionSide,
    timer::Timer,
    transmit::TAG_LEN,
};
use crate::{
    Instant,
    crypto::{HeaderKey, Keys, PacketKey},
    packet::{Packet, SpaceId},
};

impl Connection {
    /// The keys that protect the packets we send in `space`
    #[expect(
        clippy::expect_used,
        reason = "`space_can_send` keeps spaces without keys from sending, and a packet must never go out without protection"
    )]
    pub(super) fn local_keys(&self, space: SpaceId) -> (&dyn HeaderKey, &dyn PacketKey) {
        self.spaces[space]
            .crypto
            .as_ref()
            .map(|keys| (&*keys.header.local, &*keys.packet.local))
            .or_else(|| {
                let keys = self.zero_rtt_crypto.as_ref()?;
                (space == SpaceId::Data).then_some((&*keys.header, &*keys.packet))
            })
            .expect("nothing is sent in a space without keys")
    }

    /// Update traffic keys spontaneously
    ///
    /// This can be useful for testing key updates, as they otherwise only happen infrequently.
    pub fn force_key_update(&mut self) {
        if !self.is_handshake_confirmed() {
            debug!("ignoring forced key update in illegal state");
            return;
        }
        if self.prev_crypto.is_some() {
            // We already just updated, or are currently updating, the keys. Concurrent key updates
            // are illegal.
            debug!("ignoring redundant forced key update");
            return;
        }
        self.update_keys(None);
    }

    pub(super) fn decrypt_packet(
        &mut self,
        now: Instant,
        packet: &mut Packet,
    ) -> Result<Option<u64>, DecryptError> {
        let body = packet_crypto::decrypt_packet_body(
            packet,
            &self.spaces,
            self.zero_rtt_crypto.as_ref(),
            self.key_phase,
            self.prev_crypto.as_ref(),
            self.next_crypto.as_ref(),
        )?;

        let Some(DecryptedBody { number, key_update }) = body else {
            return Ok(None);
        };

        if let Some(key_update) = key_update {
            match key_update {
                KeyUpdate::LocalAcked => {
                    if let Some(prev) = self.prev_crypto.as_mut() {
                        prev.end_packet = Some((number, now));
                    }
                }
                KeyUpdate::Remote => {
                    trace!("key update authenticated");
                    self.update_keys(Some((number, now)));
                }
            }
            self.set_key_discard_timer(now, packet.header.space());
        }

        Ok(Some(number))
    }

    /// Switches to the next keys, because the peer did so with `end_packet` or, if that is `None`,
    /// on our own initiative
    fn update_keys(&mut self, end_packet: Option<(u64, Instant)>) {
        trace!("executing key update");
        // Generate keys for the key phase after the one we're switching to, store them in
        // `next_crypto`, make the contents of `next_crypto` current, and move the current keys into
        // `prev_crypto`.
        let (Some(new), Some(current), Some(next)) = (
            self.crypto.next_1rtt_keys(),
            self.spaces[SpaceId::Data].crypto.as_mut(),
            self.next_crypto.as_mut(),
        ) else {
            error!("no keys to update before the end of the handshake");
            return;
        };
        self.key_phase_size = new
            .local
            .confidentiality_limit()
            .saturating_sub(KEY_UPDATE_MARGIN);
        let old = mem::replace(&mut current.packet, mem::replace(next, new));
        self.spaces[SpaceId::Data].sent_with_keys = 0;
        self.prev_crypto = Some(PrevCrypto {
            crypto: old,
            end_packet,
            update_unacked: end_packet.is_some(),
        });
        self.key_phase = !self.key_phase;
    }

    /// Drops the previous keys, or those for 0-RTT, when packets that need them are no longer
    /// expected
    pub(super) fn set_key_discard_timer(&mut self, now: Instant, space: SpaceId) {
        self.timers
            .set(Timer::KeyDiscard, now + self.pto(space) * 3);
    }

    /// Switch to stronger cryptography during handshake
    pub(super) fn upgrade_crypto(&mut self, space: SpaceId, crypto: Keys) {
        debug_assert!(
            self.spaces[space].crypto.is_none(),
            "already reached packet space {space:?}"
        );
        trace!("{:?} keys ready", space);
        if space == SpaceId::Data {
            // Precompute the first key update
            self.next_crypto = self.crypto.next_1rtt_keys();
        }

        self.spaces[space].crypto = Some(crypto);
        debug_assert!(space as usize > self.highest_space as usize);
        self.highest_space = space;
        if space == SpaceId::Data && self.side.is_client() {
            // Discard 0-RTT keys because 1-RTT keys are available.
            self.zero_rtt_crypto = None;
        }
    }

    pub(super) fn discard_space(&mut self, now: Instant, space_id: SpaceId) {
        debug_assert_ne!(space_id, SpaceId::Data);
        trace!("discarding {:?} keys", space_id);
        if space_id == SpaceId::Initial {
            // No longer needed
            if let ConnectionSide::Client { token, .. } = &mut self.side {
                *token = Bytes::new();
            }
        }
        self.pto_count = 0;
        let space = &mut self.spaces[space_id];
        space.crypto = None;
        space.time_of_last_ack_eliciting_packet = None;
        space.loss_time = None;
        let sent_packets = mem::take(&mut space.sent_packets);
        for packet in sent_packets.into_values() {
            self.remove_in_flight(&packet);
        }
        self.set_loss_detection_timer(now);
    }

    pub(super) fn tag_len_1rtt(&self) -> usize {
        let key = self.spaces[SpaceId::Data]
            .crypto
            .as_ref()
            .map(|crypto| &*crypto.packet.local)
            .or_else(|| self.zero_rtt_crypto.as_ref().map(|keys| &*keys.packet));
        // `None` in place of a guess would needlessly prevent sending datagrams during 0-RTT
        key.map_or(TAG_LEN, crate::crypto::PacketKey::tag_len)
    }
}

/// Perform key updates this many packets before the AEAD confidentiality limit.
///
/// Chosen arbitrarily, intended to be large enough to prevent spurious connection loss.
const KEY_UPDATE_MARGIN: u64 = 10_000;
