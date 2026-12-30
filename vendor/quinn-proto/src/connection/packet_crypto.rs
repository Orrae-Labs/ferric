use tracing::{debug, trace};

use crate::Instant;
use crate::connection::spaces::PacketSpace;
use crate::crypto::{HeaderKey, KeyPair, PacketKey};
use crate::packet::{Packet, PartialDecode, SpaceId};
use crate::per::PerSpace;
use crate::token::ResetToken;
use crate::{RESET_MIN_UNPREDICTABLE_LEN, RESET_TOKEN_SIZE, TransportError};

/// Removes header protection of a packet, or returns `None` if the packet was dropped
pub(super) fn unprotect_header(
    partial_decode: PartialDecode,
    spaces: &PerSpace<PacketSpace>,
    zero_rtt_crypto: Option<&ZeroRttCrypto>,
    stateless_reset_token: Option<ResetToken>,
) -> Option<Unprotected> {
    let header_crypto = if partial_decode.is_0rtt() {
        if let Some(crypto) = zero_rtt_crypto {
            Some(&*crypto.header)
        } else {
            debug!("dropping unexpected 0-RTT packet");
            return None;
        }
    } else if let Some(space) = partial_decode.space() {
        if let Some(ref crypto) = spaces[space].crypto {
            Some(&*crypto.header.remote)
        } else {
            debug!(
                "discarding unexpected {:?} packet ({} bytes)",
                space,
                partial_decode.len(),
            );
            return None;
        }
    } else {
        // Unprotected packet
        None
    };

    let packet = partial_decode.data();
    let stateless_reset = packet.len() >= RESET_MIN_UNPREDICTABLE_LEN + RESET_TOKEN_SIZE
        && stateless_reset_token.is_some_and(|expected| {
            packet
                .last_chunk::<RESET_TOKEN_SIZE>()
                .is_some_and(|token| expected == ResetToken::from(*token))
        });

    if stateless_reset {
        return Some(Unprotected::StatelessReset);
    }

    match partial_decode.finish(header_crypto) {
        Ok(packet) => Some(Unprotected::Packet(packet)),
        Err(e) => {
            trace!("unable to complete packet decoding: {}", e);
            None
        }
    }
}

/// What a packet turns out to be without its header protection
pub(super) enum Unprotected {
    Packet(Packet),
    StatelessReset,
}

/// Why a packet is not processed
pub(super) enum DecryptError {
    /// Its protection is wrong or there are no keys for it, so it says nothing about the peer
    Unauthentic,
    /// The peer sent it and broke the protocol
    Illegal(TransportError),
}

/// Decrypts a packet's body in-place
pub(super) fn decrypt_packet_body(
    packet: &mut Packet,
    spaces: &PerSpace<PacketSpace>,
    zero_rtt_crypto: Option<&ZeroRttCrypto>,
    conn_key_phase: bool,
    prev_crypto: Option<&PrevCrypto>,
    next_crypto: Option<&KeyPair<Box<dyn PacketKey>>>,
) -> Result<Option<DecryptedBody>, DecryptError> {
    if !packet.header.is_protected() {
        // Unprotected packets also don't have packet numbers
        return Ok(None);
    }
    let space = packet.header.space();
    let rx_packet = spaces[space].rx_packet;
    let number = packet
        .header
        .number()
        .ok_or(DecryptError::Unauthentic)?
        .expand(rx_packet + 1);
    let packet_key_phase = packet.header.key_phase();

    let mut starts_key_phase = false;
    let crypto = if packet.header.is_0rtt() {
        &zero_rtt_crypto.ok_or(DecryptError::Unauthentic)?.packet
    } else if packet_key_phase == conn_key_phase || space != SpaceId::Data {
        &spaces[space]
            .crypto
            .as_ref()
            .ok_or(DecryptError::Unauthentic)?
            .packet
            .remote
    } else if let Some(prev) = prev_crypto.filter(|&crypto|
        // Use the previous keys if this packet comes prior to acknowledgment of the
        // key update by the peer; otherwise, this must be a remotely-initiated key
        // update, so fall through to the final case.
        crypto.end_packet.is_none_or(|(pn, _)| number < pn))
    {
        &prev.crypto.remote
    } else {
        // We're in the Data space with a key phase mismatch and either there is no locally
        // initiated key update or the locally initiated key update was acknowledged by a
        // lower-numbered packet. The key phase mismatch must therefore represent a new
        // remotely-initiated key update.
        starts_key_phase = true;
        &next_crypto.ok_or(DecryptError::Unauthentic)?.remote
    };

    crypto
        .decrypt(number, &packet.header_data, &mut packet.payload)
        .map_err(|_| {
            trace!("decryption failed with packet number {}", number);
            DecryptError::Unauthentic
        })?;

    if !packet.reserved_bits_valid() {
        return Err(DecryptError::Illegal(TransportError::PROTOCOL_VIOLATION(
            "reserved bits set",
        )));
    }

    let key_update = if starts_key_phase {
        if number <= rx_packet || prev_crypto.is_some_and(|keys| keys.update_unacked) {
            return Err(DecryptError::Illegal(TransportError::KEY_UPDATE_ERROR("")));
        }
        Some(KeyUpdate::Remote)
    } else if packet_key_phase == conn_key_phase
        && prev_crypto.is_some_and(|prev| prev.end_packet.is_none())
    {
        Some(KeyUpdate::LocalAcked)
    } else {
        None
    };

    Ok(Some(DecryptedBody { number, key_update }))
}

pub(super) struct DecryptedBody {
    pub(super) number: u64,
    /// What the packet says about an update of the keys
    pub(super) key_update: Option<KeyUpdate>,
}

pub(super) enum KeyUpdate {
    /// The peer has switched to the keys that we updated to
    LocalAcked,
    /// The peer has updated its keys
    Remote,
}

pub(super) struct PrevCrypto {
    /// The keys used for the previous key phase, temporarily retained to decrypt packets sent by
    /// the peer prior to its own key update.
    pub(super) crypto: KeyPair<Box<dyn PacketKey>>,
    /// The incoming packet that ends the interval for which these keys are applicable, and the time
    /// of its receipt.
    ///
    /// Incoming packets should be decrypted using these keys iff this is `None` or their packet
    /// number is lower. `None` indicates that we have not yet received a packet using newer keys,
    /// which implies that the update was locally initiated.
    pub(super) end_packet: Option<(u64, Instant)>,
    /// Whether the following key phase is from a remotely initiated update that we haven't acked
    pub(super) update_unacked: bool,
}

pub(super) struct ZeroRttCrypto {
    pub(super) header: Box<dyn HeaderKey>,
    pub(super) packet: Box<dyn PacketKey>,
}
