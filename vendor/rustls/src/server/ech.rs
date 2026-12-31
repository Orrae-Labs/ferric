//! The server side of Encrypted Client Hello, [RFC 9849].
//!
//! The server is always both the client-facing and the backend server ("shared mode").
//!
//! [RFC 9849]: https://www.rfc-editor.org/rfc/rfc9849

use core::fmt;
use std::sync::Arc;

use log::{debug, trace};
use pki_types::{DnsName, EchConfigListBytes};

use crate::client::EchStatus;
use crate::crypto::hpke::{EncapsulatedSecret, Hpke, HpkeOpener, HpkePrivateKey, HpkePublicKey};
use crate::enums::{AlertDescription, HandshakeType, ProtocolVersion};
use crate::error::{EncryptedClientHelloError, Error, InvalidMessage, PeerMisbehaved};
use crate::msgs::base::{Payload, PayloadU16};
use crate::msgs::codec::{Codec, Reader, u24};
use crate::msgs::enums::ExtensionType;
use crate::msgs::handshake::{
    ClientHelloPayload, EchConfigContents, EchConfigPayload, EncryptedClientHello,
    EncryptedClientHelloOuter, HandshakeMessagePayload, HandshakePayload, HpkeKeyConfig,
    HpkeSymmetricCipherSuite, ServerEncryptedClientHello,
};
use crate::msgs::message::{Message, MessagePayload};

#[cfg(test)]
mod tests;

/// Gives a [`ServerConfig`](super::ServerConfig) the current keys for Encrypted Client Hello.
pub trait ProvidesEchKeys: fmt::Debug + Send + Sync {
    /// The keys for a new connection, or `None` to not support ECH in it.
    fn ech_keys(&self) -> Option<Arc<EchKeys>>;
}

/// The keys that a server accepts Encrypted Client Hello with.
#[derive(Debug)]
pub struct EchKeys {
    current: Vec<EchKey>,
    previous: Vec<EchKey>,
}

impl EchKeys {
    /// `current` are the keys to give to clients, the preferred one first. `previous` are keys
    /// that some clients could still use, because they were published before.
    ///
    /// # Errors
    ///
    /// [`EncryptedClientHelloError::NoCompatibleConfig`] if `current` is empty.
    pub fn new(current: Vec<EchKey>, previous: Vec<EchKey>) -> Result<Self, Error> {
        if current.is_empty() {
            return Err(EncryptedClientHelloError::NoCompatibleConfig.into());
        }
        Ok(Self { current, previous })
    }

    /// The `ECHConfigList` of the current keys, which is what the `ech` parameter of an HTTPS
    /// record holds.
    #[must_use]
    pub fn config_list(&self) -> EchConfigListBytes<'static> {
        EchConfigListBytes::from(self.retry_configs().get_encoding())
    }

    fn retry_configs(&self) -> Vec<EchConfigPayload> {
        self.current
            .iter()
            .map(|key| EchConfigPayload::V18(key.contents.clone()))
            .collect()
    }

    /// Decrypts `offer` with the first key that can. RFC 9849 section 7.1.
    fn open(&self, offer: &EncryptedClientHelloOuter, aad: &[u8]) -> Option<(Acceptance, Vec<u8>)> {
        self.current
            .iter()
            .chain(&self.previous)
            .filter(|key| key.contents.key_config.config_id == offer.config_id)
            .find_map(|key| {
                let suite = key
                    .suites
                    .iter()
                    .find(|suite| suite.suite().sym == offer.cipher_suite)?;
                let mut opener = suite
                    .setup_opener(
                        &EncapsulatedSecret(offer.enc.0.clone()),
                        &key.info(),
                        &key.private_key,
                    )
                    .ok()?;
                let inner = opener.open(aad, &offer.payload.0).ok()?;
                Some((
                    Acceptance {
                        cipher_suite: offer.cipher_suite,
                        config_id: offer.config_id,
                        opener,
                    },
                    inner,
                ))
            })
    }
}

/// An `ECHConfig` with its private key.
pub struct EchKey {
    contents: EchConfigContents,
    private_key: Arc<HpkePrivateKey>,
    /// One for every symmetric cipher suite in `contents`.
    suites: Vec<&'static dyn Hpke>,
}

impl EchKey {
    /// Makes a new key pair.
    ///
    /// Clients can use any of `suites`, which all have to be of the same KEM. `config_id` is
    /// what tells the keys of a server apart, and clients send it in the clear. They also send
    /// `public_name` in the clear, in place of the real name. They pad the real name to
    /// `maximum_name_length`, so this should be the length of the longest one.
    ///
    /// # Errors
    ///
    /// [`EncryptedClientHelloError::NoCompatibleConfig`] if `suites` is empty or has several
    /// KEMs, and the errors of [`Hpke::generate_key_pair`].
    pub fn generate(
        config_id: u8,
        public_name: DnsName<'static>,
        maximum_name_length: u8,
        suites: &[&'static dyn Hpke],
    ) -> Result<Self, Error> {
        let first = suites
            .first()
            .ok_or(EncryptedClientHelloError::NoCompatibleConfig)?;
        let kem_id = first.suite().kem;
        if suites.iter().any(|suite| suite.suite().kem != kem_id) {
            return Err(EncryptedClientHelloError::NoCompatibleConfig.into());
        }

        let (public_key, private_key) = first.generate_key_pair()?;
        Ok(Self {
            contents: EchConfigContents {
                key_config: HpkeKeyConfig {
                    config_id,
                    kem_id,
                    public_key: PayloadU16::new(public_key.0),
                    symmetric_cipher_suites: suites.iter().map(|suite| suite.suite().sym).collect(),
                },
                maximum_name_length,
                public_name,
                extensions: Vec::new(),
            },
            private_key: Arc::new(private_key),
            suites: suites.to_vec(),
        })
    }

    /// The configs of `config_list` that `private_key` belongs to.
    ///
    /// `suites` are the HPKE suites that can be used.
    ///
    /// # Errors
    ///
    /// - [`EncryptedClientHelloError::InvalidConfigList`] if `config_list` does not decode.
    /// - [`EncryptedClientHelloError::NoCompatibleConfig`] if a config of `private_key` has an
    ///   extension that is mandatory or repeated, or a cipher suite that is not in `suites`.
    ///   Clients would ignore the config, or use it in vain.
    /// - [`EncryptedClientHelloError::NoConfigForKey`] if `private_key` belongs to no config.
    pub fn from_config_list(
        config_list: &EchConfigListBytes<'_>,
        private_key: HpkePrivateKey,
        suites: &[&'static dyn Hpke],
    ) -> Result<Vec<Self>, Error> {
        let configs = Vec::<EchConfigPayload>::read_bytes(config_list)
            .map_err(|_| EncryptedClientHelloError::InvalidConfigList)?;
        // The keys of a connection depend on the exact bytes of the config, so a config with
        // something in it that was not understood can not be used.
        if configs.get_encoding() != config_list.as_ref() {
            return Err(EncryptedClientHelloError::InvalidConfigList.into());
        }
        let private_key = Arc::new(private_key);

        let mut keys = Vec::new();
        for config in configs {
            let EchConfigPayload::V18(contents) = config else {
                continue;
            };
            if !belongs_to(&private_key, &contents.key_config, suites) {
                continue;
            }
            if contents.has_unknown_mandatory_extension() || contents.has_duplicate_extension() {
                return Err(EncryptedClientHelloError::NoCompatibleConfig.into());
            }
            let suites = contents
                .key_config
                .symmetric_cipher_suites
                .iter()
                .map(|sym| {
                    suites
                        .iter()
                        .copied()
                        .find(|hpke| {
                            let suite = hpke.suite();
                            suite.kem == contents.key_config.kem_id && suite.sym == *sym
                        })
                        .ok_or(EncryptedClientHelloError::NoCompatibleConfig)
                })
                .collect::<Result<_, _>>()?;
            keys.push(Self {
                contents,
                private_key: Arc::clone(&private_key),
                suites,
            });
        }

        if keys.is_empty() {
            return Err(EncryptedClientHelloError::NoConfigForKey.into());
        }
        Ok(keys)
    }

    /// The identifier of this key, which clients send in the clear.
    #[must_use]
    pub const fn config_id(&self) -> u8 {
        self.contents.key_config.config_id
    }

    /// The name that clients send in the clear in place of the real one.
    #[must_use]
    pub const fn public_name(&self) -> &DnsName<'static> {
        &self.contents.public_name
    }

    /// The `ECHConfigList` with the config of this key only.
    #[must_use]
    pub fn config_list(&self) -> EchConfigListBytes<'static> {
        let config = EchConfigPayload::V18(self.contents.clone());
        EchConfigListBytes::from(vec![config].get_encoding())
    }

    /// The private key, in the format of its [`Hpke`] suite.
    #[must_use]
    pub fn private_key(&self) -> &HpkePrivateKey {
        &self.private_key
    }

    /// The `info` of the HPKE context.
    fn info(&self) -> Vec<u8> {
        let mut info = b"tls ech\0".to_vec();
        EchConfigPayload::V18(self.contents.clone()).encode(&mut info);
        info
    }
}

impl fmt::Debug for EchKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EchKey")
            .field("contents", &self.contents)
            .finish_non_exhaustive()
    }
}

/// Whether `private_key` opens what is sealed to the public key of `config`.
fn belongs_to(
    private_key: &HpkePrivateKey,
    config: &HpkeKeyConfig,
    suites: &[&'static dyn Hpke],
) -> bool {
    let public_key = HpkePublicKey(config.public_key.0.clone());
    suites
        .iter()
        .find(|suite| suite.suite().kem == config.kem_id)
        .is_some_and(|suite| {
            suite
                .seal(&[], &[], &[], &public_key)
                .and_then(|(enc, sealed)| suite.open(&enc, &[], &[], &sealed, private_key))
                .is_ok()
        })
}

/// How far a connection is with ECH.
#[derive(Debug, Default)]
pub(super) enum EchState {
    /// The server does not support ECH.
    #[default]
    NotConfigured,
    /// No `ClientHello` has been received.
    Waiting(Arc<EchKeys>),
    /// The first `ClientHello` did not offer ECH.
    NotOffered(Arc<EchKeys>),
    /// The offer could not be decrypted. It could also have been GREASE.
    Rejected(Arc<EchKeys>),
    /// The handshake uses the inner `ClientHello`.
    Accepted(Acceptance),
}

/// What the second `ClientHello` is decrypted with, if there is one.
#[derive(Debug)]
pub(super) struct Acceptance {
    cipher_suite: HpkeSymmetricCipherSuite,
    config_id: u8,
    opener: Box<dyn HpkeOpener>,
}

/// An error, with the alert to send for it.
type Refusal = (AlertDescription, Error);

const fn illegal(reason: PeerMisbehaved) -> Refusal {
    (
        AlertDescription::IllegalParameter,
        Error::PeerMisbehaved(reason),
    )
}

impl From<Option<Arc<EchKeys>>> for EchState {
    fn from(keys: Option<Arc<EchKeys>>) -> Self {
        keys.map_or(Self::NotConfigured, Self::Waiting)
    }
}

impl EchState {
    pub(super) const fn status(&self) -> EchStatus {
        match self {
            Self::NotConfigured | Self::Waiting(_) | Self::NotOffered(_) => EchStatus::NotOffered,
            Self::Rejected(_) => EchStatus::Rejected,
            Self::Accepted(_) => EchStatus::Accepted,
        }
    }

    /// Takes in the first or second `ClientHello`.
    ///
    /// Returns the inner `ClientHello` that is to be used in place of `message`, if ECH is
    /// accepted.
    pub(super) fn receive_client_hello(
        &mut self,
        message: &Message<'_>,
    ) -> Result<Option<Message<'static>>, Refusal> {
        let MessagePayload::Handshake {
            parsed: HandshakeMessagePayload(HandshakePayload::ClientHello(hello)),
            encoded,
        } = &message.payload
        else {
            return Ok(None);
        };
        if matches!(self, Self::NotConfigured) {
            return Ok(None);
        }

        if hello.encrypted_client_hello_outer.is_some() {
            return Err(illegal(PeerMisbehaved::UnexpectedInnerEchExtension));
        }
        let offer = match &hello.encrypted_client_hello {
            Some(EncryptedClientHello::Outer(offer)) => Some(offer),
            Some(EncryptedClientHello::Inner) => {
                return Err(illegal(PeerMisbehaved::UnexpectedInnerEchExtension));
            }
            None => None,
        };

        let inner = match self {
            Self::NotConfigured | Self::NotOffered(_) | Self::Rejected(_) => return Ok(None),
            Self::Waiting(keys) => {
                let Some(offer) = offer else {
                    *self = Self::NotOffered(Arc::clone(keys));
                    return Ok(None);
                };
                let outer = OuterHello::read(encoded.bytes(), offer)?;
                let Some((acceptance, inner)) = keys.open(offer, &outer.aad) else {
                    debug!("ECH offer for config {} rejected", offer.config_id);
                    *self = Self::Rejected(Arc::clone(keys));
                    return Ok(None);
                };
                *self = Self::Accepted(acceptance);
                outer.inner_message(message.version, &inner)?
            }
            Self::Accepted(acceptance) => {
                let offer = offer.ok_or_else(|| {
                    (
                        AlertDescription::MissingExtension,
                        PeerMisbehaved::MissingEchAfterRetry.into(),
                    )
                })?;
                if offer.cipher_suite != acceptance.cipher_suite
                    || offer.config_id != acceptance.config_id
                    || !offer.enc.0.is_empty()
                {
                    return Err(illegal(PeerMisbehaved::EchOfferVariedAfterRetry));
                }
                let outer = OuterHello::read(encoded.bytes(), offer)?;
                let inner = acceptance
                    .opener
                    .open(&outer.aad, &offer.payload.0)
                    .map_err(|_| {
                        (
                            AlertDescription::DecryptError,
                            PeerMisbehaved::UndecryptableEchAfterRetry.into(),
                        )
                    })?;
                outer.inner_message(message.version, &inner)?
            }
        };
        trace!("ECH accepted, the inner hello is {inner:?}");
        Ok(Some(inner))
    }

    /// The extension for the `EncryptedExtensions` that answer `hello`.
    pub(super) fn encrypted_extension(
        &self,
        hello: &ClientHelloPayload,
    ) -> Option<ServerEncryptedClientHello> {
        match self {
            // Also after a first hello without an offer, see RFC 9849 section 7.1.1.
            Self::NotOffered(keys) | Self::Rejected(keys) => hello
                .encrypted_client_hello
                .is_some()
                .then(|| ServerEncryptedClientHello {
                    retry_configs: keys.retry_configs(),
                }),
            Self::NotConfigured | Self::Waiting(_) | Self::Accepted(_) => None,
        }
    }
}

/// A `ClientHelloOuter`.
struct OuterHello<'a> {
    hello: RawClientHello<'a>,
    /// `ClientHelloOuterAAD`: the hello with zeros for the encrypted payload.
    aad: Vec<u8>,
}

impl<'a> OuterHello<'a> {
    /// `message` is the handshake message that carried `offer`.
    fn read(message: &'a [u8], offer: &EncryptedClientHelloOuter) -> Result<Self, Refusal> {
        Self::try_read(message, offer).map_err(|err| (AlertDescription::from(err), err.into()))
    }

    fn try_read(
        message: &'a [u8],
        offer: &EncryptedClientHelloOuter,
    ) -> Result<Self, InvalidMessage> {
        let mut reader = Reader::init(message);
        HandshakeType::read(&mut reader)?;
        u24::read(&mut reader)?;
        let body = reader.rest();
        let mut aad = body.to_vec();

        let mut reader = Reader::init(body);
        let hello = RawClientHello::read(&mut reader)?;
        let extensions_start = reader.used() - hello.extensions.len();

        let mut extensions = Reader::init(hello.extensions);
        loop {
            if !extensions.any_left() {
                return Err(InvalidMessage::MissingData("encrypted_client_hello"));
            }
            if RawExtension::read(&mut extensions)?.is(ExtensionType::EncryptedClientHello) {
                break;
            }
        }

        // The payload is the last field of the extension.
        let payload_end = extensions_start + extensions.used();
        payload_end
            .checked_sub(offer.payload.0.len())
            .and_then(|payload_start| aad.get_mut(payload_start..payload_end))
            .ok_or(InvalidMessage::MessageTooShort)?
            .fill(0);

        Ok(Self { hello, aad })
    }

    /// The message with the `ClientHelloInner` that `encoded` stands for.
    fn inner_message(
        &self,
        version: ProtocolVersion,
        encoded: &[u8],
    ) -> Result<Message<'static>, Refusal> {
        let inner = self
            .decode_inner(encoded)
            .ok_or_else(|| illegal(PeerMisbehaved::InvalidEchInnerHello))?;

        let parsed = HandshakeMessagePayload::read_version(
            &mut Reader::init(&inner),
            ProtocolVersion::TLSv1_3,
        )
        .map_err(|err| (AlertDescription::IllegalParameter, err.into()))?;
        let has_inner_extension = matches!(
            &parsed.0,
            HandshakePayload::ClientHello(hello)
                if matches!(hello.encrypted_client_hello, Some(EncryptedClientHello::Inner))
        );
        if !has_inner_extension {
            return Err(illegal(PeerMisbehaved::InvalidEchInnerHello));
        }

        let parsed = parsed.into_owned();
        Ok(Message {
            version,
            payload: MessagePayload::Handshake {
                parsed,
                encoded: Payload::Owned(inner),
            },
        })
    }

    /// Turns an `EncodedClientHelloInner` into the handshake message of the
    /// `ClientHelloInner`. RFC 9849 section 5.1.
    ///
    /// Both lists of extensions are gone through once only, so a client can not make this take
    /// long, or make the result larger than both hellos together.
    fn decode_inner(&self, encoded: &[u8]) -> Option<Vec<u8>> {
        let mut reader = Reader::init(encoded);
        let inner = RawClientHello::read(&mut reader).ok()?;
        let padding = reader.rest();
        if !inner.session_id.is_empty() || padding.iter().any(|&byte| byte != 0) {
            return None;
        }

        let mut extensions = Vec::with_capacity(inner.extensions.len());
        let mut outer_extensions = Some(Reader::init(self.hello.extensions));
        let mut inner_extensions = Reader::init(inner.extensions);
        while inner_extensions.any_left() {
            let extension = RawExtension::read(&mut inner_extensions).ok()?;
            if extension.is(ExtensionType::EncryptedClientHelloOuterExtensions) {
                // It must not be there twice.
                let outer_extensions = outer_extensions.take()?;
                copy_outer_extensions(extension.body, outer_extensions, &mut extensions)?;
            } else {
                extension.encode(&mut extensions)?;
            }
        }
        if offers_old_version(&extensions) {
            return None;
        }

        let mut body = inner.version_and_random.to_vec();
        body.push(u8::try_from(self.hello.session_id.len()).ok()?);
        body.extend_from_slice(self.hello.session_id);
        encode_u16_prefixed(inner.cipher_suites, &mut body)?;
        body.push(u8::try_from(inner.compression_methods.len()).ok()?);
        body.extend_from_slice(inner.compression_methods);
        encode_u16_prefixed(&extensions, &mut body)?;

        let mut message = Vec::with_capacity(4 + body.len());
        HandshakeType::ClientHello.encode(&mut message);
        // at most 34 + 1 + 255 + 2 * (2 + 65535) + 1 + 255 bytes, which 24 bits can hold
        u24(u32::try_from(body.len()).ok()?).encode(&mut message);
        message.append(&mut body);
        Some(message)
    }
}

/// Copies the extensions that `references`, an `OuterExtensions`, names.
///
/// They have to be in the same order in `outer`, which also means that none is named twice.
fn copy_outer_extensions(
    references: &[u8],
    mut outer: Reader<'_>,
    extensions: &mut Vec<u8>,
) -> Option<()> {
    let mut reader = Reader::init(references);
    let length = u8::read(&mut reader).ok()?;
    let mut types = reader.sub(usize::from(length)).ok()?;
    if reader.any_left() || !types.any_left() {
        return None;
    }

    while types.any_left() {
        let wanted = ExtensionType::read(&mut types).ok()?;
        if wanted == ExtensionType::EncryptedClientHello {
            return None;
        }
        loop {
            // This fails at the end of the list.
            let extension = RawExtension::read(&mut outer).ok()?;
            if extension.is(wanted) {
                extension.encode(extensions)?;
                break;
            }
        }
    }
    Some(())
}

/// Whether a hello with `extensions` offers TLS 1.2 or older, or is malformed.
fn offers_old_version(extensions: &[u8]) -> bool {
    let mut reader = Reader::init(extensions);
    while reader.any_left() {
        let Ok(extension) = RawExtension::read(&mut reader) else {
            return true;
        };
        if extension.is(ExtensionType::SupportedVersions) {
            let mut versions = Reader::init(extension.body);
            return u8::read(&mut versions).is_err()
                || versions
                    .rest()
                    .chunks(2)
                    .any(|version| matches!(version, [0x03, 0x00..=0x03] | [0x02, _] | [_]));
        }
    }
    // Without the extension, the hello is one of TLS 1.2.
    true
}

fn encode_u16_prefixed(bytes: &[u8], out: &mut Vec<u8>) -> Option<()> {
    u16::try_from(bytes.len()).ok()?.encode(out);
    out.extend_from_slice(bytes);
    Some(())
}

/// The fields of a `ClientHello` without their length prefixes, as they were sent.
///
/// The parsed form does not keep the order of the extensions, nor the ones it does not know,
/// and the transcript needs both.
struct RawClientHello<'a> {
    version_and_random: &'a [u8],
    session_id: &'a [u8],
    cipher_suites: &'a [u8],
    compression_methods: &'a [u8],
    extensions: &'a [u8],
}

impl<'a> RawClientHello<'a> {
    fn read(reader: &mut Reader<'a>) -> Result<Self, InvalidMessage> {
        Ok(Self {
            version_and_random: take(reader, 2 + 32)?,
            session_id: take_u8_prefixed(reader)?,
            cipher_suites: take_u16_prefixed(reader)?,
            compression_methods: take_u8_prefixed(reader)?,
            extensions: take_u16_prefixed(reader)?,
        })
    }
}

struct RawExtension<'a> {
    extension_type: ExtensionType,
    body: &'a [u8],
}

impl<'a> RawExtension<'a> {
    fn read(reader: &mut Reader<'a>) -> Result<Self, InvalidMessage> {
        Ok(Self {
            extension_type: ExtensionType::read(reader)?,
            body: take_u16_prefixed(reader)?,
        })
    }

    fn is(&self, extension_type: ExtensionType) -> bool {
        self.extension_type == extension_type
    }

    fn encode(&self, out: &mut Vec<u8>) -> Option<()> {
        self.extension_type.encode(out);
        encode_u16_prefixed(self.body, out)
    }
}

fn take<'a>(reader: &mut Reader<'a>, length: usize) -> Result<&'a [u8], InvalidMessage> {
    reader.take(length).ok_or(InvalidMessage::MessageTooShort)
}

fn take_u8_prefixed<'a>(reader: &mut Reader<'a>) -> Result<&'a [u8], InvalidMessage> {
    let length = u8::read(reader)?;
    take(reader, usize::from(length))
}

fn take_u16_prefixed<'a>(reader: &mut Reader<'a>) -> Result<&'a [u8], InvalidMessage> {
    let length = u16::read(reader)?;
    take(reader, usize::from(length))
}
