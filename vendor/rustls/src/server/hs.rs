use std::sync::Arc;

use log::{debug, trace};
use pki_types::DnsName;

use super::server_conn::ServerConnectionData;
use crate::SupportedCipherSuite;
use crate::common_state::{KxState, Protocol, State};
use crate::conn::ConnectionRandoms;
use crate::crypto::SupportedKxGroup;
use crate::enums::{
    AlertDescription, CertificateType, CipherSuite, HandshakeType, ProtocolVersion, SignatureScheme,
};
use crate::error::{Error, PeerIncompatible, PeerMisbehaved};
use crate::hash_hs::{HandshakeHash, HandshakeHashBuffer};
use crate::msgs::enums::{Compression, NamedGroup};
use crate::msgs::handshake::{
    ClientHelloPayload, HandshakePayload, ProtocolName, Random, ServerExtensions,
    ServerExtensionsInput, ServerNamePayload, SingleProtocolName, TransportParameters,
};
use crate::msgs::message::{Message, MessagePayload};
use crate::msgs::persist;
use crate::server::common::ActiveCertifiedKey;
use crate::server::{ClientHello, ServerConfig, tls13};

pub(super) type NextState<'a> = Box<dyn State<ServerConnectionData> + 'a>;
pub(super) type NextStateOrError<'a> = Result<NextState<'a>, Error>;
pub(super) type ServerContext<'a> = crate::common_state::Context<'a, ServerConnectionData>;

pub(super) fn can_resume(
    suite: SupportedCipherSuite,
    sni: Option<&DnsName<'_>>,
    resumedata: &persist::ServerSessionValue,
) -> bool {
    // The RFCs underspecify what happens if we try to resume to
    // an unoffered/varying suite.  We merely don't resume in weird cases.
    //
    // RFC 6066 says "A server that implements this extension MUST NOT accept
    // the request to resume the session if the server_name extension contains
    // a different name. Instead, it proceeds with a full handshake to
    // establish a new session."
    //
    // RFC 8446: "The server MUST ensure that it selects
    // a compatible PSK (if any) and cipher suite."
    resumedata.cipher_suite == suite.suite() && resumedata.sni.as_ref() == sni
}

#[derive(Default)]
pub(super) struct ExtensionProcessing {
    // extensions to reply with
    pub(super) extensions: Box<ServerExtensions<'static>>,
}

impl ExtensionProcessing {
    pub(super) fn new(extra_exts: ServerExtensionsInput<'static>) -> Self {
        let ServerExtensionsInput {
            transport_parameters,
        } = extra_exts;

        let mut extensions = Box::new(ServerExtensions::default());
        match transport_parameters {
            Some(TransportParameters::Quic(v)) => extensions.transport_parameters = Some(v),
            Some(TransportParameters::QuicDraft(v)) => {
                extensions.transport_parameters_draft = Some(v);
            }
            None => {}
        }

        Self { extensions }
    }

    pub(super) fn process_common(
        &mut self,
        config: &ServerConfig,
        cx: &mut ServerContext<'_>,
        ocsp_response: &mut Option<&[u8]>,
        hello: &ClientHelloPayload,
        resumedata: Option<&persist::ServerSessionValue>,
    ) -> Result<(), Error> {
        // ALPN
        let our_protocols = &config.alpn_protocols;
        if let Some(their_protocols) = &hello.protocols {
            cx.common.alpn_protocol = our_protocols
                .iter()
                .find(|ours| {
                    their_protocols
                        .iter()
                        .any(|theirs| theirs.as_ref() == ours.as_slice())
                })
                .map(|bytes| ProtocolName::from(bytes.clone()));
            if let Some(selected_protocol) = &cx.common.alpn_protocol {
                debug!("Chosen ALPN protocol {selected_protocol:?}");

                self.extensions.selected_protocol =
                    Some(SingleProtocolName::new(selected_protocol.clone()));
            } else if !our_protocols.is_empty() {
                return Err(cx.common.send_fatal_alert(
                    AlertDescription::NoApplicationProtocol,
                    Error::NoApplicationProtocol,
                ));
            }
        }

        if cx.common.is_quic() {
            // QUIC has strict ALPN, unlike TLS's more backwards-compatible behavior. RFC 9001
            // says: "The server MUST treat the inability to select a compatible application
            // protocol as a connection error of type 0x0178". We judge that ALPN was desired
            // (rather than some out-of-band protocol negotiation mechanism) if and only if any ALPN
            // protocols were configured locally or offered by the client. This helps prevent
            // successful establishment of connections between peers that can't understand
            // each other.
            if cx.common.alpn_protocol.is_none()
                && (!our_protocols.is_empty() || hello.protocols.is_some())
            {
                return Err(cx.common.send_fatal_alert(
                    AlertDescription::NoApplicationProtocol,
                    Error::NoApplicationProtocol,
                ));
            }

            let transport_params = hello
                .transport_parameters
                .as_ref()
                .or(hello.transport_parameters_draft.as_ref());
            match transport_params {
                Some(params) => cx.common.quic.params = Some(params.to_owned().into_vec()),
                None => {
                    return Err(cx
                        .common
                        .missing_extension(PeerMisbehaved::MissingQuicTransportParameters));
                }
            }
        }

        let for_resume = resumedata.is_some();
        // SNI
        if let (false, Some(ServerNamePayload::SingleDnsName(_))) = (for_resume, &hello.server_name)
        {
            self.extensions.server_name_ack = Some(());
        }

        // The OCSP response is not allowed if we're resuming.
        if for_resume || hello.certificate_status_request.is_none() {
            // Throw away any OCSP response so we don't try to send it later.
            ocsp_response.take();
        }

        self.extensions.server_certificate_type = negotiate_cert_type(
            hello
                .server_certificate_types
                .as_deref()
                .unwrap_or_default(),
            config.cert_resolver.only_raw_public_keys(),
            cx,
        )?;
        self.extensions.client_certificate_type = negotiate_cert_type(
            hello
                .client_certificate_types
                .as_deref()
                .unwrap_or_default(),
            config.verifier.requires_raw_public_keys(),
            cx,
        )?;

        Ok(())
    }
}

/// The certificate type to reply with in one of the certificate type extensions, if any.
fn negotiate_cert_type(
    client_supports: &[CertificateType],
    requires_raw_keys: bool,
    cx: &mut ServerContext<'_>,
) -> Result<Option<CertificateType>, Error> {
    match (
        requires_raw_keys,
        client_supports.contains(&CertificateType::RawPublicKey),
        client_supports.contains(&CertificateType::X509),
    ) {
        (true, true, _) => Ok(Some(CertificateType::RawPublicKey)),
        (false, _, true) => Ok(Some(CertificateType::X509)),
        (false, true, false) | (true, false, _) => Err(cx.common.send_fatal_alert(
            AlertDescription::HandshakeFailure,
            PeerIncompatible::IncorrectCertificateTypeExtension,
        )),
        (false, false, false) => Ok(None),
    }
}

pub(super) struct ExpectClientHello {
    pub(super) config: Arc<ServerConfig>,
    pub(super) extra_exts: ServerExtensionsInput<'static>,
    pub(super) transcript: HandshakeHashOrBuffer,
    pub(super) previous_hello: Option<PreviousClientHello>,
    pub(super) send_tickets: usize,
}

impl ExpectClientHello {
    pub(super) const fn new(
        config: Arc<ServerConfig>,
        extra_exts: ServerExtensionsInput<'static>,
    ) -> Self {
        Self {
            config,
            extra_exts,
            transcript: HandshakeHashOrBuffer::Buffer(HandshakeHashBuffer::new()),
            previous_hello: None,
            send_tickets: 0,
        }
    }

    /// Continues handling of a `ClientHello` message once config and certificate are available.
    pub(super) fn with_certified_key(
        self,
        mut sig_schemes: Vec<SignatureScheme>,
        client_hello: &ClientHelloPayload,
        m: &Message<'_>,
        cx: &mut ServerContext<'_>,
    ) -> NextStateOrError<'static> {
        require_tls13(client_hello, cx)?;

        cx.common.negotiated_version = Some(ProtocolVersion::TLSv1_3);

        // We communicate to the upper layer what kind of key they should choose
        // via the sigschemes value.  If there is no ciphersuite in common, no key
        // is suitable.
        if !self
            .config
            .provider
            .cipher_suites
            .iter()
            .any(|scs| client_hello.cipher_suites.contains(&scs.suite()))
        {
            sig_schemes.clear();
        }

        // Choose a certificate.
        let certkey = {
            let client_hello = ClientHello {
                server_name: &cx.data.sni,
                signature_schemes: &sig_schemes,
                alpn: client_hello.protocols.as_ref(),
                client_cert_types: client_hello.client_certificate_types.as_deref(),
                server_cert_types: client_hello.server_certificate_types.as_deref(),
                cipher_suites: &client_hello.cipher_suites,
                certificate_authorities: client_hello.certificate_authority_names.as_deref(),
                named_groups: client_hello.named_groups.as_deref(),
                trust_anchors: client_hello.trust_anchors.as_deref(),
            };
            trace!("Resolving server certificate: {client_hello:#?}");

            let certkey = self.config.cert_resolver.resolve_path(client_hello);

            certkey.ok_or_else(|| {
                cx.common.send_fatal_alert(
                    AlertDescription::AccessDenied,
                    Error::General("no server certificate chain resolved".to_owned()),
                )
            })?
        };
        let certkey = ActiveCertifiedKey::from_resolved(&certkey);

        let (suite, skxg) = self
            .choose_suite_and_kx_group(
                cx.common.protocol,
                client_hello.named_groups.as_deref().unwrap_or_default(),
                &client_hello.cipher_suites,
            )
            .map_err(|incompat| {
                cx.common
                    .send_fatal_alert(AlertDescription::HandshakeFailure, incompat)
            })?;

        // RFC 9846 section 4.2.4: the server must negotiate the same cipher suite it
        // named in its HelloRetryRequest
        if let Some(PreviousClientHello {
            suite: before_retry,
            ..
        }) = self.previous_hello
            && before_retry != suite.suite()
        {
            return Err(cx.common.send_fatal_alert(
                AlertDescription::IllegalParameter,
                PeerMisbehaved::CipherSuiteDifferedOnRetry,
            ));
        }

        debug!("decided upon suite {suite:?}");
        cx.common.suite = Some(suite);
        cx.common.kx_state = KxState::Start(skxg);

        // Start handshake hash.
        let starting_hash = suite.hash_provider();
        let transcript = match self.transcript {
            HandshakeHashOrBuffer::Buffer(inner) => inner.start_hash(starting_hash),
            HandshakeHashOrBuffer::Hash(inner)
                if inner.algorithm() == starting_hash.algorithm() =>
            {
                inner
            }
            HandshakeHashOrBuffer::Hash(_) => {
                return Err(cx.common.send_fatal_alert(
                    AlertDescription::IllegalParameter,
                    PeerMisbehaved::HandshakeHashVariedAfterRetry,
                ));
            }
        };

        // Save their Random.
        let randoms = ConnectionRandoms::new(
            client_hello.random,
            Random::new(self.config.provider.secure_random)?,
        );
        let SupportedCipherSuite::Tls13(suite) = suite;
        tls13::CompleteClientHelloHandling {
            config: self.config,
            transcript,
            suite,
            randoms,
            previous_hello: self.previous_hello,
            send_tickets: self.send_tickets,
            extra_exts: self.extra_exts,
        }
        .handle_client_hello(cx, &certkey, m, client_hello, skxg, sig_schemes)
    }

    fn choose_suite_and_kx_group(
        &self,
        protocol: Protocol,
        client_groups: &[NamedGroup],
        client_suites: &[CipherSuite],
    ) -> Result<(SupportedCipherSuite, &'static dyn SupportedKxGroup), PeerIncompatible> {
        // Choose the best group that both sides support.  For equal `rank()`s, that is the
        // one the client prefers.  Lower `rank()` means better.
        let skxg = client_groups
            .iter()
            .filter_map(|offered_group| {
                self.config
                    .provider
                    .kx_groups
                    .iter()
                    .copied()
                    .find(|skxg| skxg.name() == *offered_group)
            })
            .min_by_key(|skxg| skxg.name().rank())
            .ok_or(PeerIncompatible::NoKxGroupsInCommon)?;

        let mut suitable_suites_iter = self
            .config
            .provider
            .cipher_suites
            .iter()
            .filter(|suite| suite.usable_for_protocol(protocol));

        let suite = if self.config.ignore_client_order {
            suitable_suites_iter.find(|suite| client_suites.contains(&suite.suite()))
        } else {
            let suitable_suites = suitable_suites_iter.collect::<Vec<_>>();
            client_suites
                .iter()
                .find_map(|client_suite| {
                    suitable_suites.iter().find(|x| *client_suite == x.suite())
                })
                .copied()
        }
        .ok_or(PeerIncompatible::NoCipherSuitesInCommon)?;

        Ok((*suite, skxg))
    }
}

/// Refuse a `ClientHello` that does not offer TLS 1.3, the only supported version.
fn require_tls13(
    client_hello: &ClientHelloPayload,
    cx: &mut ServerContext<'_>,
) -> Result<(), Error> {
    let reason = match &client_hello.supported_versions {
        Some(versions) if versions.tls13 => return Ok(()),
        Some(_) => PeerIncompatible::Tls12NotOfferedOrEnabled,
        None if u16::from(client_hello.client_version) < u16::from(ProtocolVersion::TLSv1_2) => {
            PeerIncompatible::Tls12NotOffered
        }
        None if cx.common.is_quic() => PeerIncompatible::Tls13RequiredForQuic,
        None => PeerIncompatible::SupportedVersionsExtensionRequired,
    };
    Err(cx
        .common
        .send_fatal_alert(AlertDescription::ProtocolVersion, reason))
}

pub(super) struct PreviousClientHello {
    pub(super) suite: CipherSuite,
}

impl State<ServerConnectionData> for ExpectClientHello {
    fn handle<'m>(
        self: Box<Self>,
        cx: &mut ServerContext<'_>,
        m: Message<'m>,
    ) -> NextStateOrError<'m>
    where
        Self: 'm,
    {
        let m = decrypt_client_hello(m, cx)?;
        let (client_hello, sig_schemes) =
            process_client_hello(&m, self.previous_hello.is_some(), cx)?;
        self.with_certified_key(sig_schemes, client_hello, &m, cx)
    }

    fn into_owned(self: Box<Self>) -> NextState<'static> {
        self
    }
}

/// Replaces a `ClientHello` that offers Encrypted Client Hello with the encrypted one, if the
/// offer is accepted.
pub(super) fn decrypt_client_hello<'m>(
    m: Message<'m>,
    cx: &mut ServerContext<'_>,
) -> Result<Message<'m>, Error> {
    match cx.data.ech.receive_client_hello(&m) {
        Ok(inner) => Ok(inner.unwrap_or(m)),
        Err((alert, err)) => Err(cx.common.send_fatal_alert(alert, err)),
    }
}

/// Configuration-independent validation of a `ClientHello` message.
///
/// This represents the first part of the `ClientHello` handling, where we do all validation that
/// doesn't depend on a `ServerConfig` being available and extract everything needed to build a
/// [`ClientHello`] value for a [`ResolvesServerCert`].
///
/// Note that this will modify `data.sni` even if config or certificate resolution fail.
///
/// [`ResolvesServerCert`]: crate::server::ResolvesServerCert
pub(super) fn process_client_hello<'m>(
    m: &'m Message<'m>,
    done_retry: bool,
    cx: &mut ServerContext<'_>,
) -> Result<(&'m ClientHelloPayload, Vec<SignatureScheme>), Error> {
    let client_hello =
        require_handshake_msg!(m, HandshakeType::ClientHello, HandshakePayload::ClientHello)?;
    trace!("we got a clienthello {client_hello:?}");

    if !client_hello
        .compression_methods
        .contains(&Compression::Null)
    {
        return Err(cx.common.send_fatal_alert(
            AlertDescription::IllegalParameter,
            PeerIncompatible::NullCompressionRequired,
        ));
    }

    // No handshake messages should follow this one in this flight.
    cx.common.check_aligned_handshake()?;

    // Extract and validate the SNI DNS name, if any, before giving it to
    // the cert resolver. In particular, if it is invalid then we should
    // send an Illegal Parameter alert instead of the Internal Error alert
    // (or whatever) that we'd send if this were checked later or in a
    // different way.
    //
    // [RFC6066][] specifies that literal IP addresses are illegal in
    // `ServerName`s with a `name_type` of `host_name`.
    //
    // Some clients incorrectly send such extensions: we choose to
    // successfully parse these (into `ServerNamePayload::IpAddress`)
    // but then act like the client sent no `server_name` extension.
    //
    // [RFC6066]: https://datatracker.ietf.org/doc/html/rfc6066#section-3
    let sni = match &client_hello.server_name {
        Some(ServerNamePayload::SingleDnsName(dns_name)) => Some(dns_name.to_lowercase_owned()),
        Some(ServerNamePayload::IpAddress) | None => None,
        Some(ServerNamePayload::Invalid) => {
            return Err(cx.common.send_fatal_alert(
                AlertDescription::IllegalParameter,
                PeerMisbehaved::ServerNameMustContainOneHostName,
            ));
        }
    };

    // save only the first SNI
    if let (Some(sni), false) = (&sni, done_retry) {
        // Save the SNI into the session.
        // The SNI hostname is immutable once set.
        assert!(cx.data.sni.is_none());
        cx.data.sni = Some(sni.clone());
    } else if cx.data.sni != sni {
        return Err(PeerMisbehaved::ServerNameDifferedOnRetry.into());
    }

    let sig_schemes = client_hello.signature_schemes.as_ref().ok_or_else(|| {
        cx.common.send_fatal_alert(
            AlertDescription::HandshakeFailure,
            PeerIncompatible::SignatureAlgorithmsExtensionRequired,
        )
    })?;

    Ok((client_hello, sig_schemes.to_owned()))
}

pub(super) enum HandshakeHashOrBuffer {
    Buffer(HandshakeHashBuffer),
    Hash(HandshakeHash),
}
