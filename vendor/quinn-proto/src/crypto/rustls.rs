use std::{any::Any, str, sync::Arc};

use aws_lc_rs::aead;
use bytes::BytesMut;
pub use rustls::Error;
use rustls::{
    self, CipherSuite, HandshakeKind, NamedGroup,
    client::EchStatus,
    pki_types::{CertificateDer, ServerName},
    quic::{Connection, HeaderProtectionKey, KeyChange, PacketKey, Secrets, Space, Suite, Version},
};

use crate::{
    ConnectError, ConnectionId, QUIC_V1, Side, SpaceId, TransportError, TransportErrorCode,
    crypto::{
        self, CryptoError, ExportKeyingMaterialError, HeaderKey, KeyPair, Keys, RETRY_TAG_LEN,
        UnsupportedVersion,
    },
    packet::MAX_PACKET_NUMBER_LEN,
    transport_parameters::TransportParameters,
};

impl From<Side> for rustls::Side {
    fn from(side: Side) -> Self {
        match side {
            Side::Client => Self::Client,
            Side::Server => Self::Server,
        }
    }
}

/// A rustls TLS session
pub struct TlsSession {
    got_handshake_data: bool,
    next_secrets: Option<Secrets>,
    inner: Connection,
    suite: Suite,
}

impl TlsSession {
    const fn side(&self) -> Side {
        match self.inner {
            Connection::Client(_) => Side::Client,
            Connection::Server(_) => Side::Server,
        }
    }
}

impl crypto::Session for TlsSession {
    fn initial_keys(&self, dst_cid: &ConnectionId, side: Side) -> Keys {
        initial_keys(*dst_cid, side, &self.suite)
    }

    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        if !self.got_handshake_data {
            return None;
        }
        Some(Box::new(HandshakeData {
            protocol: self.inner.alpn_protocol().map(Into::into),
            server_name: match self.inner {
                Connection::Client(_) => None,
                Connection::Server(ref session) => session.server_name().map(Into::into),
            },
            negotiated_key_exchange_group: self
                .inner
                .negotiated_key_exchange_group()
                .map(rustls::crypto::SupportedKxGroup::name),
        }))
    }

    /// For the rustls `TlsSession`, the `Any` type is `Vec<rustls::pki_types::CertificateDer>`
    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        self.inner
            .peer_certificates()
            .map(|certificates| -> Box<dyn Any> {
                Box::new(
                    certificates
                        .iter()
                        .map(|certificate| certificate.clone().into_owned())
                        .collect::<Vec<CertificateDer<'static>>>(),
                )
            })
    }

    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn crypto::PacketKey>)> {
        let keys = self.inner.zero_rtt_keys()?;
        Some((Box::new(keys.header), Box::new(keys.packet)))
    }

    fn early_data_accepted(&self) -> Option<bool> {
        match self.inner {
            Connection::Client(ref session) => Some(session.is_early_data_accepted()),
            Connection::Server(_) => None,
        }
    }

    fn is_handshaking(&self) -> bool {
        self.inner.is_handshaking()
    }

    fn is_server_name_hidden(&self) -> bool {
        match &self.inner {
            Connection::Client(_) => false,
            Connection::Server(session) => session.ech_status() == EchStatus::Accepted,
        }
    }

    fn read_handshake(&mut self, space: SpaceId, buf: &[u8]) -> Result<bool, TransportError> {
        let space = match space {
            SpaceId::Initial => Space::Initial,
            SpaceId::Handshake => Space::Handshake,
            SpaceId::Data => Space::ApplicationData,
        };
        self.inner.read_hs_in_space(buf, space).map_err(|e| {
            self.inner.alert().map_or_else(
                || TransportError::PROTOCOL_VIOLATION(format!("TLS error: {e}")),
                |alert| TransportError {
                    code: TransportErrorCode::crypto(alert.into()),
                    frame: None,
                    reason: e.to_string(),
                },
            )
        })?;
        if !self.got_handshake_data {
            // Make up for the lack of an explicit signal from rustls to reflect ClientHello being
            // ready on incoming connections, or ALPN negotiation completing on outgoing
            // connections.
            //
            // After a HelloRetryRequest, a server knows the name, but it picks the protocol only
            // from the second ClientHello.
            let have_server_name = match self.inner {
                Connection::Client(_) => false,
                Connection::Server(ref session) => {
                    session.server_name().is_some()
                        && session.handshake_kind()
                            != Some(HandshakeKind::FullWithHelloRetryRequest)
                }
            };
            if self.inner.alpn_protocol().is_some() || have_server_name || !self.is_handshaking() {
                self.got_handshake_data = true;
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        self.inner
            .quic_transport_parameters()
            .map(|mut buf| Ok(TransportParameters::read(self.side(), &mut buf)?))
            .transpose()
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        let keys = match self.inner.write_hs(buf)? {
            KeyChange::Handshake { keys } => keys,
            KeyChange::OneRtt { keys, next } => {
                self.next_secrets = Some(next);
                keys
            }
        };

        Some(Keys {
            header: KeyPair {
                local: Box::new(keys.local.header),
                remote: Box::new(keys.remote.header),
            },
            packet: KeyPair {
                local: Box::new(keys.local.packet),
                remote: Box::new(keys.remote.packet),
            },
        })
    }

    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn crypto::PacketKey>>> {
        let secrets = self.next_secrets.as_mut()?;
        let keys = secrets.next_packet_keys();
        Some(KeyPair {
            local: Box::new(keys.local),
            remote: Box::new(keys.remote),
        })
    }

    fn is_valid_retry(&self, orig_dst_cid: &ConnectionId, header: &[u8], payload: &[u8]) -> bool {
        let Some(tag_start) = payload.len().checked_sub(RETRY_TAG_LEN) else {
            return false;
        };

        let mut pseudo_packet =
            Vec::with_capacity(header.len() + payload.len() + orig_dst_cid.len() + 1);
        orig_dst_cid.encode_long(&mut pseudo_packet);
        pseudo_packet.extend_from_slice(header);
        let tag_start = tag_start + pseudo_packet.len();
        pseudo_packet.extend_from_slice(payload);

        let (nonce, key) = retry_integrity_key();

        let (aad, tag) = pseudo_packet.split_at_mut(tag_start);
        key.open_in_place(nonce, aead::Aad::from(aad), tag).is_ok()
    }

    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), ExportKeyingMaterialError> {
        self.inner
            .export_keying_material(output, label, Some(context))
            .map_err(|_| ExportKeyingMaterialError)?;
        Ok(())
    }
}

// The key and the nonce of RFC 9001 section 5.8
const RETRY_INTEGRITY_KEY_V1: [u8; 16] = [
    0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e,
];
const RETRY_INTEGRITY_NONCE_V1: [u8; 12] = [
    0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
];

#[expect(
    clippy::expect_used,
    reason = "the length of a constant key is right or wrong for every call"
)]
fn retry_integrity_key() -> (aead::Nonce, aead::LessSafeKey) {
    let nonce = aead::Nonce::assume_unique_for_key(RETRY_INTEGRITY_NONCE_V1);
    let key = aead::UnboundKey::new(&aead::AES_128_GCM, &RETRY_INTEGRITY_KEY_V1)
        .expect("a key of 16 bytes for AES-128");
    (nonce, aead::LessSafeKey::new(key))
}

/// The parts of a packet that header protection works on
struct HeaderParts<'a> {
    first: &'a mut u8,
    packet_number: &'a mut [u8],
    sample: &'a [u8],
}

impl<'a> HeaderParts<'a> {
    /// Finds the parts, or returns `None` for a packet that is too short
    fn new(pn_offset: usize, sample_size: usize, packet: &'a mut [u8]) -> Option<Self> {
        // The sample starts where the packet number would end if it had its full length
        let (header, sample) =
            packet.split_at_mut_checked(pn_offset.checked_add(MAX_PACKET_NUMBER_LEN)?)?;
        let (first, rest) = header.split_first_mut()?;
        let pn_start = pn_offset.checked_sub(1)?;
        Some(Self {
            first,
            packet_number: rest.get_mut(pn_start..)?,
            sample: sample.get(..sample_size)?,
        })
    }
}

impl crypto::HeaderKey for Box<dyn HeaderProtectionKey> {
    fn decrypt(&self, pn_offset: usize, packet: &mut [u8]) -> Result<(), CryptoError> {
        let HeaderParts {
            first,
            packet_number,
            sample,
        } = HeaderParts::new(pn_offset, self.sample_size(), packet).ok_or(CryptoError)?;
        self.decrypt_in_place(sample, first, packet_number)
            .map_err(|_| CryptoError)
    }

    #[expect(
        clippy::expect_used,
        reason = "`PacketBuilder` pads packets to the length for this, and a packet must never go out without protection"
    )]
    fn encrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        let HeaderParts {
            first,
            packet_number,
            sample,
        } = HeaderParts::new(pn_offset, self.sample_size(), packet)
            .expect("the packet has room for the sample");
        self.encrypt_in_place(sample, first, packet_number)
            .expect("the sample has the size that the key asked for");
    }

    fn sample_size(&self) -> usize {
        self.sample_len()
    }
}

/// Authentication data for (rustls) TLS session
pub struct HandshakeData {
    /// The negotiated application protocol, if ALPN is in use
    ///
    /// Guaranteed to be set if a nonempty list of protocols was specified for this connection.
    pub protocol: Option<Vec<u8>>,
    /// The server name specified by the client, if any
    ///
    /// Always `None` for outgoing connections
    pub server_name: Option<String>,
    /// The key exchange group negotiated with the peer
    ///
    /// `None` while the server waits for the second hello of the client.
    pub negotiated_key_exchange_group: Option<NamedGroup>,
}

/// A QUIC-compatible TLS client configuration
///
/// Wraps a [`rustls::ClientConfig`] through [`TryFrom`]. Care should be taken around certain points:
///
/// - If `enable_early_data` is not set to true, then sending 0-RTT data will not be possible on
///   outgoing connections.
/// - The [`rustls::ClientConfig`] must have TLS 1.3 support enabled for conversion to succeed.
///
/// The object in the `resumption` field of the inner [`rustls::ClientConfig`] determines whether
/// calling `into_0rtt` on outgoing connections returns `Ok` or `Err`. It typically allows
/// `into_0rtt` to proceed if it recognizes the server name, and defaults to an in-memory cache of
/// 256 server names.
pub struct QuicClientConfig {
    pub(crate) inner: Arc<rustls::ClientConfig>,
    initial: Suite,
}

impl QuicClientConfig {
    /// Initialize a QUIC-compatible TLS client configuration with a separate initial cipher suite
    ///
    /// This is useful if you want to avoid the initial cipher suite for traffic encryption.
    ///
    /// # Errors
    ///
    /// If `initial` is not `TLS13_AES_128_GCM_SHA256`.
    pub fn with_initial(
        inner: Arc<rustls::ClientConfig>,
        initial: Suite,
    ) -> Result<Self, NoInitialCipherSuite> {
        if initial.suite.common.suite != CipherSuite::TLS13_AES_128_GCM_SHA256 {
            return Err(NoInitialCipherSuite { specific: true });
        }
        Ok(Self { inner, initial })
    }
}

impl crypto::ClientConfig for QuicClientConfig {
    #[expect(
        clippy::expect_used,
        reason = "rustls refuses only a configuration without TLS 1.3, which the type asks for"
    )]
    fn start_session(
        self: Arc<Self>,
        version: u32,
        server_name: &str,
        params: &TransportParameters,
    ) -> Result<Box<dyn crypto::Session>, ConnectError> {
        check_version(version)?;
        Ok(Box::new(TlsSession {
            got_handshake_data: false,
            next_secrets: None,
            inner: rustls::quic::Connection::Client(
                rustls::quic::ClientConnection::new(
                    self.inner.clone(),
                    Version::V1,
                    ServerName::try_from(server_name)
                        .map_err(|_| ConnectError::InvalidServerName(server_name.into()))?
                        .to_owned(),
                    to_vec(params),
                )
                .expect("a configuration for QUIC"),
            ),
            suite: self.initial,
        }))
    }
}

impl TryFrom<rustls::ClientConfig> for QuicClientConfig {
    type Error = NoInitialCipherSuite;

    fn try_from(inner: rustls::ClientConfig) -> Result<Self, Self::Error> {
        Arc::new(inner).try_into()
    }
}

impl TryFrom<Arc<rustls::ClientConfig>> for QuicClientConfig {
    type Error = NoInitialCipherSuite;

    fn try_from(inner: Arc<rustls::ClientConfig>) -> Result<Self, Self::Error> {
        Ok(Self {
            initial: initial_suite_from_provider(inner.crypto_provider())
                .ok_or(NoInitialCipherSuite { specific: false })?,
            inner,
        })
    }
}

/// The initial cipher suite (AES-128-GCM-SHA256) is not available
///
/// When the cipher suite is supplied `with_initial()`, it must be
/// [`CipherSuite::TLS13_AES_128_GCM_SHA256`]. When the cipher suite is derived from a config's
/// [`CryptoProvider`][provider], that provider must reference a cipher suite with the same ID.
///
/// [provider]: rustls::crypto::CryptoProvider
#[derive(Clone, Debug)]
pub struct NoInitialCipherSuite {
    /// Whether the initial cipher suite was supplied by the caller
    specific: bool,
}

impl std::fmt::Display for NoInitialCipherSuite {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(if self.specific {
            "invalid cipher suite specified"
        } else {
            "no initial cipher suite found"
        })
    }
}

impl std::error::Error for NoInitialCipherSuite {}

/// A QUIC-compatible TLS server configuration
///
/// Wraps a [`rustls::ServerConfig`] through [`TryFrom`]. Care should be taken around certain points:
///
/// - If `max_early_data_size` is not set to `u32::MAX`, the server will not be able to accept
///   incoming 0-RTT data. QUIC prohibits `max_early_data_size` values other than 0 or `u32::MAX`.
/// - The `rustls::ServerConfig` must have TLS 1.3 support enabled for conversion to succeed.
pub struct QuicServerConfig {
    inner: Arc<rustls::ServerConfig>,
    initial: Suite,
}

impl QuicServerConfig {
    /// Initialize a QUIC-compatible TLS server configuration with a separate initial cipher suite
    ///
    /// This is useful if you want to avoid the initial cipher suite for traffic encryption.
    ///
    /// # Errors
    ///
    /// If `initial` is not `TLS13_AES_128_GCM_SHA256`.
    pub fn with_initial(
        inner: Arc<rustls::ServerConfig>,
        initial: Suite,
    ) -> Result<Self, NoInitialCipherSuite> {
        if initial.suite.common.suite != CipherSuite::TLS13_AES_128_GCM_SHA256 {
            return Err(NoInitialCipherSuite { specific: true });
        }
        Ok(Self { inner, initial })
    }
}

impl TryFrom<rustls::ServerConfig> for QuicServerConfig {
    type Error = NoInitialCipherSuite;

    fn try_from(inner: rustls::ServerConfig) -> Result<Self, Self::Error> {
        Arc::new(inner).try_into()
    }
}

impl TryFrom<Arc<rustls::ServerConfig>> for QuicServerConfig {
    type Error = NoInitialCipherSuite;

    fn try_from(inner: Arc<rustls::ServerConfig>) -> Result<Self, Self::Error> {
        Ok(Self {
            initial: initial_suite_from_provider(inner.crypto_provider())
                .ok_or(NoInitialCipherSuite { specific: false })?,
            inner,
        })
    }
}

impl crypto::ServerConfig for QuicServerConfig {
    #[expect(
        clippy::expect_used,
        reason = "rustls refuses only a configuration without TLS 1.3 or with a wrong `max_early_data_size`, which the type asks for"
    )]
    fn start_session(self: Arc<Self>, params: &TransportParameters) -> Box<dyn crypto::Session> {
        Box::new(TlsSession {
            got_handshake_data: false,
            next_secrets: None,
            inner: rustls::quic::Connection::Server(
                rustls::quic::ServerConnection::new(
                    self.inner.clone(),
                    Version::V1,
                    to_vec(params),
                )
                .expect("a configuration for QUIC"),
            ),
            suite: self.initial,
        })
    }

    fn initial_keys(
        &self,
        version: u32,
        dst_cid: &ConnectionId,
    ) -> Result<Keys, UnsupportedVersion> {
        check_version(version)?;
        Ok(initial_keys(*dst_cid, Side::Server, &self.initial))
    }

    #[expect(
        clippy::expect_used,
        reason = "AES-GCM fails only for input of many gigabytes, and a packet has at most 64 KiB"
    )]
    fn retry_tag(&self, orig_dst_cid: &ConnectionId, packet: &[u8]) -> [u8; RETRY_TAG_LEN] {
        let mut pseudo_packet = Vec::with_capacity(packet.len() + orig_dst_cid.len() + 1);
        orig_dst_cid.encode_long(&mut pseudo_packet);
        pseudo_packet.extend_from_slice(packet);

        let (nonce, key) = retry_integrity_key();
        let tag = key
            .seal_in_place_separate_tag(nonce, aead::Aad::from(pseudo_packet), &mut [])
            .expect("the packet is not too long");
        let mut result = [0; RETRY_TAG_LEN];
        result.copy_from_slice(tag.as_ref());
        result
    }
}

pub(crate) fn initial_suite_from_provider(
    provider: &Arc<rustls::crypto::CryptoProvider>,
) -> Option<Suite> {
    provider
        .cipher_suites
        .iter()
        .find_map(|cs| match (cs.suite(), cs.tls13()) {
            (rustls::CipherSuite::TLS13_AES_128_GCM_SHA256, Some(suite)) => {
                Some(suite.quic_suite())
            }
            _ => None,
        })
        .flatten()
}

fn to_vec(params: &TransportParameters) -> Vec<u8> {
    let mut bytes = Vec::new();
    params.write(&mut bytes);
    bytes
}

pub(crate) fn initial_keys(dst_cid: ConnectionId, side: Side, suite: &Suite) -> Keys {
    let keys = suite.keys(&dst_cid, side.into(), Version::V1);
    Keys {
        header: KeyPair {
            local: Box::new(keys.local.header),
            remote: Box::new(keys.remote.header),
        },
        packet: KeyPair {
            local: Box::new(keys.local.packet),
            remote: Box::new(keys.remote.packet),
        },
    }
}

impl crypto::PacketKey for Box<dyn PacketKey> {
    #[expect(
        clippy::expect_used,
        reason = "AES-GCM fails only for input of many gigabytes, and a packet must never go out without protection"
    )]
    fn encrypt(&self, packet: u64, buf: &mut [u8], header_len: usize) {
        let (header, payload_tag) = buf.split_at_mut(header_len);
        let (payload, tag_storage) = payload_tag.split_at_mut(payload_tag.len() - self.tag_len());
        let tag = self
            .encrypt_in_place(packet, &*header, payload)
            .expect("the packet is not too long");
        tag_storage.copy_from_slice(tag.as_ref());
    }

    fn decrypt(
        &self,
        packet: u64,
        header: &[u8],
        payload: &mut BytesMut,
    ) -> Result<(), CryptoError> {
        let plain = self
            .decrypt_in_place(packet, header, payload.as_mut())
            .map_err(|_| CryptoError)?;
        let plain_len = plain.len();
        payload.truncate(plain_len);
        Ok(())
    }

    fn tag_len(&self) -> usize {
        (**self).tag_len()
    }

    fn confidentiality_limit(&self) -> u64 {
        (**self).confidentiality_limit()
    }

    fn integrity_limit(&self) -> u64 {
        (**self).integrity_limit()
    }
}

const fn check_version(version: u32) -> Result<(), UnsupportedVersion> {
    if version == QUIC_V1 {
        Ok(())
    } else {
        Err(UnsupportedVersion)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{ClientConfig, ServerConfig};
    use crate::tests::util::{client_crypto, server_crypto};

    fn params(side: Side) -> TransportParameters {
        TransportParameters {
            initial_src_cid: Some(ConnectionId::new(&[1; 8])),
            original_dst_cid: side.is_server().then(|| ConnectionId::new(&[2; 8])),
            ..TransportParameters::default()
        }
    }

    /// The rest of a client hello, sent in `rest_space` after a first part in Initial packets
    fn receive_split_hello(rest_space: SpaceId) -> Result<bool, TransportError> {
        let mut client = Arc::new(client_crypto())
            .start_session(1, "localhost", &params(Side::Client))
            .unwrap();
        let mut hello = Vec::new();
        assert!(client.write_handshake(&mut hello).is_none());
        let (first, rest) = hello.split_at(100);

        let mut server = Arc::new(server_crypto()).start_session(&params(Side::Server));
        assert_eq!(server.read_handshake(SpaceId::Initial, first), Ok(false));
        server.read_handshake(rest_space, rest)
    }

    #[test]
    fn handshake_message_in_two_packets() {
        assert_eq!(receive_split_hello(SpaceId::Initial), Ok(true));
    }

    /// RFC 9001, section 4.1.3
    #[test]
    fn handshake_message_across_encryption_levels() {
        let error = receive_split_hello(SpaceId::Handshake).unwrap_err();
        // unexpected_message
        assert_eq!(error.code, TransportErrorCode::crypto(10));
    }
}
