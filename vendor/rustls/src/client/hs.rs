use std::sync::Arc;

use log::{debug, trace};
use pki_types::ServerName;

use crate::SupportedCipherSuite;
use crate::bs_debug;
use crate::check::inappropriate_handshake_message;
use crate::client::client_conn::ClientConnectionData;
use crate::client::common::ClientHelloDetails;
use crate::client::ech::EchState;
use crate::client::{ClientConfig, EchMode, EchStatus, tls13};
use crate::common_state::{CommonState, HandshakeKind, State};
use crate::conn::ConnectionRandoms;
use crate::enums::{
    AlertDescription, CertificateType, ContentType, HandshakeType, ProtocolVersion,
};
use crate::error::{Error, PeerIncompatible, PeerMisbehaved};
use crate::hash_hs::HandshakeHashBuffer;
use crate::msgs::enums::{Compression, ExtensionType};
use crate::msgs::handshake::{
    CertificateStatusRequest, ClientExtensions, ClientExtensionsInput, ClientHelloPayload,
    ClientTicketRequest, EncryptedClientHello, HandshakeMessagePayload, HandshakePayload,
    HelloRetryRequest, ProtocolName, PskKeyExchangeModes, Random, ServerNamePayload, SessionId,
    SupportedEcPointFormats, SupportedProtocolVersions, TransportParameters,
};
use crate::msgs::message::{Message, MessagePayload};
use crate::msgs::persist;
use crate::tls13::Tls13CipherSuite;
use crate::tls13::key_schedule::KeyScheduleEarly;

/// The longest cookie that we send back.
///
/// The extensions of a `ClientHello` have at most 65535 bytes. With Encrypted Client Hello, the
/// cookie and the session ticket can be in there twice, next to large key shares. RFC 8446
/// section 4.2.2 only sets the limit of the extension itself.
pub(super) const MAX_COOKIE_LEN: usize = 8 * 1024;

pub(super) type NextState<'a> = Box<dyn State<ClientConnectionData> + 'a>;
pub(super) type NextStateOrError<'a> = Result<NextState<'a>, Error>;
pub(super) type ClientContext<'a> = crate::common_state::Context<'a, ClientConnectionData>;

struct ExpectServerHello {
    input: ClientHelloInput,
    transcript_buffer: HandshakeHashBuffer,
    // The key schedule for sending early data.
    //
    // If the server accepts the PSK used for early data then
    // this is used to compute the rest of the key schedule.
    // Otherwise, it is thrown away.
    //
    // If this is `None` then we do not support early data.
    early_data_key_schedule: Option<KeyScheduleEarly>,
    key_shares: tls13::KeyShares,
    suite: Option<SupportedCipherSuite>,
    ech_state: Option<EchState>,
}

struct ExpectServerHelloOrHelloRetryRequest {
    next: ExpectServerHello,
    extra_exts: ClientExtensionsInput<'static>,
}

pub(super) struct ClientHelloInput {
    pub(super) config: Arc<ClientConfig>,
    pub(super) resuming: Option<persist::Retrieved<persist::Tls13ClientSessionValue>>,
    pub(super) random: Random,
    pub(super) sent_tls13_fake_ccs: bool,
    pub(super) hello: ClientHelloDetails,
    pub(super) session_id: SessionId,
    pub(super) server_name: ServerName<'static>,
    pub(super) prev_ech_ext: Option<EncryptedClientHello>,
}

impl ClientHelloInput {
    pub(super) fn new(
        server_name: ServerName<'static>,
        extra_exts: &ClientExtensionsInput<'_>,
        cx: &mut ClientContext<'_>,
        config: Arc<ClientConfig>,
    ) -> Result<Self, Error> {
        let resuming = retrieve_session(&server_name, &config, cx);
        if resuming.is_some() {
            debug!("Resuming session");
        } else {
            debug!("Not resuming any session");
        }

        // https://tools.ietf.org/html/rfc8446#appendix-D.4
        // https://tools.ietf.org/html/draft-ietf-quic-tls-34#section-8.4
        let session_id = if cx.common.is_quic() {
            SessionId::empty()
        } else {
            SessionId::random(config.provider.secure_random)?
        };

        let hello = ClientHelloDetails::new(
            extra_exts.protocols.clone().unwrap_or_default(),
            crate::rand::random_u16(config.provider.secure_random)?,
        );

        Ok(Self {
            resuming,
            random: Random::new(config.provider.secure_random)?,
            sent_tls13_fake_ccs: false,
            hello,
            session_id,
            server_name,
            prev_ech_ext: None,
            config,
        })
    }

    pub(super) fn start_handshake(
        self,
        extra_exts: ClientExtensionsInput<'static>,
        cx: &mut ClientContext<'_>,
    ) -> NextStateOrError<'static> {
        let transcript_buffer = HandshakeHashBuffer::new();
        let key_shares = tls13::KeyShares::initial(&self.server_name, &self.config)?;

        let ech_state = match self.config.ech_mode.as_ref() {
            Some(EchMode::Enable(ech_config)) => {
                Some(ech_config.state(self.server_name.clone(), &self.config)?)
            }
            Some(EchMode::Grease(_)) | None => None,
        };

        emit_client_hello_for_retry(
            transcript_buffer,
            None,
            key_shares,
            extra_exts,
            None,
            self,
            cx,
            ech_state,
        )
    }
}

/// Emits the initial `ClientHello` or a `ClientHello` in response to
/// a `HelloRetryRequest`.
///
/// `retryreq` and `suite` are `None` if this is the initial
/// `ClientHello`.
#[expect(
    clippy::too_many_arguments,
    reason = "the arguments are the state that this step needs"
)]
fn emit_client_hello_for_retry(
    mut transcript_buffer: HandshakeHashBuffer,
    retryreq: Option<&HelloRetryRequest>,
    key_shares: tls13::KeyShares,
    extra_exts: ClientExtensionsInput<'static>,
    suite: Option<SupportedCipherSuite>,
    mut input: ClientHelloInput,
    cx: &mut ClientContext<'_>,
    mut ech_state: Option<EchState>,
) -> NextStateOrError<'static> {
    let mut exts = client_extensions(
        &mut input,
        cx.data.ech_status,
        ech_state.as_ref(),
        retryreq,
        &key_shares,
        &extra_exts,
    );
    let config = &input.config;

    // Do we have a SessionID or ticket cached for this host?
    let tls13_session = prepare_resumption(input.resuming.as_ref(), &mut exts, suite, cx, config);

    let cipher_suites = config
        .provider
        .cipher_suites
        .iter()
        .filter(|cs| cs.usable_for_protocol(cx.common.protocol))
        .map(SupportedCipherSuite::suite)
        .collect();

    let mut chp_payload = ClientHelloPayload {
        client_version: ProtocolVersion::TLSv1_2,
        random: input.random,
        session_id: input.session_id,
        cipher_suites,
        compression_methods: vec![Compression::Null],
        extensions: exts,
    };

    let ech_grease_ext = config.ech_mode.as_ref().and_then(|mode| match mode {
        EchMode::Grease(cfg) => Some(cfg.grease_ext(
            config.provider.secure_random,
            input.server_name.clone(),
            &chp_payload,
        )),
        EchMode::Enable(_) => None,
    });

    chp_payload = offer_ech(
        chp_payload,
        ech_state.as_mut(),
        ech_grease_ext,
        retryreq,
        tls13_session.as_ref(),
        &mut cx.data.ech_status,
        &mut input.prev_ech_ext,
    )?;

    // Note what extensions we sent.
    input.hello.sent_extensions = chp_payload.collect_used();
    input
        .hello
        .offered_cipher_suites
        .clone_from(&chp_payload.cipher_suites);

    let mut chp = HandshakeMessagePayload(HandshakePayload::ClientHello(chp_payload));

    let tls13_early_data_key_schedule = bind_psk(
        ech_state.as_mut(),
        tls13_session,
        &transcript_buffer,
        &mut chp,
    );

    send_client_hello(
        chp,
        retryreq,
        &mut transcript_buffer,
        &mut input.sent_tls13_fake_ccs,
        cx.common,
    );

    // Calculate the hash of ClientHello and use it to derive EarlyTrafficSecret
    let early_data_key_schedule =
        tls13_early_data_key_schedule.map(|(resuming_suite, schedule)| {
            if !cx.data.early_data.is_enabled() {
                return schedule;
            }

            let (transcript_buffer, random) = match &ech_state {
                // When using ECH the early data key schedule is derived based on the inner
                // hello transcript and random.
                Some(ech_state) => (
                    &ech_state.inner_hello_transcript,
                    &ech_state.inner_hello_random.0,
                ),
                None => (&transcript_buffer, &input.random.0),
            };

            tls13::derive_early_traffic_secret(
                &*config.key_log,
                cx,
                resuming_suite.common.hash_provider,
                &schedule,
                &mut input.sent_tls13_fake_ccs,
                transcript_buffer,
                random,
            );
            schedule
        });

    let next = ExpectServerHello {
        input,
        transcript_buffer,
        early_data_key_schedule,
        key_shares,
        suite,
        ech_state,
    };

    Ok(if retryreq.is_none() {
        Box::new(ExpectServerHelloOrHelloRetryRequest {
            next,
            extra_exts: extra_exts.into_owned(),
        })
    } else {
        Box::new(next)
    })
}

/// Fills in the PSK binder of `chp` if we resume `session`, and returns the key schedule for
/// early data with the suite of the session.
fn bind_psk(
    ech_state: Option<&mut EchState>,
    session: Option<persist::Retrieved<&persist::Tls13ClientSessionValue>>,
    transcript_buffer: &HandshakeHashBuffer,
    chp: &mut HandshakeMessagePayload<'_>,
) -> Option<(&'static Tls13CipherSuite, KeyScheduleEarly)> {
    match (ech_state, session) {
        // If we're performing ECH and resuming, then the PSK binder will have been dealt with
        // separately, and we need to take the early_data_key_schedule computed for the inner hello.
        (Some(ech_state), Some(tls13_session)) => ech_state
            .early_data_key_schedule
            .take()
            .map(|schedule| (tls13_session.suite(), schedule)),

        // When we're not doing ECH and resuming, then the PSK binder need to be filled in as
        // normal.
        (_, Some(tls13_session)) => Some((
            tls13_session.suite(),
            tls13::fill_in_psk_binder(&tls13_session, transcript_buffer, chp),
        )),

        // No early key schedule in other cases.
        _ => None,
    }
}

/// Sends the `ClientHello` and adds it to the transcript.
fn send_client_hello(
    chp: HandshakeMessagePayload<'static>,
    retryreq: Option<&HelloRetryRequest>,
    transcript_buffer: &mut HandshakeHashBuffer,
    sent_tls13_fake_ccs: &mut bool,
    common: &mut CommonState,
) {
    let ch = Message {
        version: match retryreq {
            // <https://datatracker.ietf.org/doc/html/rfc8446#section-5.1>:
            // "This value MUST be set to 0x0303 for all records generated
            //  by a TLS 1.3 implementation ..."
            Some(_) => ProtocolVersion::TLSv1_2,
            // "... other than an initial ClientHello (i.e., one not
            // generated after a HelloRetryRequest), where it MAY also be
            // 0x0301 for compatibility purposes"
            //
            // (retryreq == None means we're in the "initial ClientHello" case)
            None => ProtocolVersion::TLSv1_0,
        },
        payload: MessagePayload::handshake(chp),
    };

    if retryreq.is_some() {
        // send dummy CCS to fool middleboxes prior
        // to second client hello
        tls13::emit_fake_ccs(sent_tls13_fake_ccs, common);
    }

    trace!("Sending ClientHello {ch:#?}");

    transcript_buffer.add_message(&ch);
    common.send_msg(ch, false);
}

/// The extensions of a `ClientHello`, without those of session resumption and of ECH.
///
/// Records in `input` whether certificate compression is offered.
fn client_extensions(
    input: &mut ClientHelloInput,
    ech_status: EchStatus,
    ech_state: Option<&EchState>,
    retryreq: Option<&HelloRetryRequest>,
    key_shares: &tls13::KeyShares,
    extra_exts: &ClientExtensionsInput<'static>,
) -> Box<ClientExtensions<'static>> {
    let config = &input.config;
    let mut exts = Box::new(ClientExtensions {
        named_groups: Some(
            config
                .provider
                .kx_groups
                .iter()
                .map(|skxg| skxg.name())
                .collect(),
        ),
        supported_versions: Some(SupportedProtocolVersions { tls13: true }),
        signature_schemes: Some(config.verifier.supported_verify_schemes()),
        extended_master_secret_request: Some(()),
        certificate_status_request: Some(CertificateStatusRequest::build_ocsp()),
        protocols: extra_exts.protocols.clone(),
        ..Default::default()
    });

    match extra_exts.transport_parameters.clone() {
        Some(TransportParameters::Quic(v)) => exts.transport_parameters = Some(v),
        Some(TransportParameters::QuicDraft(v)) => exts.transport_parameters_draft = Some(v),
        None => {}
    }

    if let Some(cas_extension) = config.verifier.root_hint_subjects() {
        exts.certificate_authority_names = Some(cas_extension.to_owned());
    }
    exts.trust_anchors.clone_from(&config.trust_anchors);

    exts.ec_point_formats = Some(SupportedEcPointFormats::default());

    exts.server_name = match (ech_state, config.enable_sni) {
        // If we have ECH state we have a "cover name" to send in the outer hello
        // as the SNI domain name. This happens unconditionally so we ignore the
        // `enable_sni` value. That will be used later to decide what to do for
        // the protected inner hello's SNI.
        (Some(ech_state), _) => Some(ServerNamePayload::from(&ech_state.outer_name)),

        // If we have no ECH state, and SNI is enabled, try to use the input server_name
        // for the SNI domain name.
        (None, true) => {
            if let ServerName::DnsName(dns_name) = &input.server_name {
                Some(ServerNamePayload::from(dns_name))
            } else {
                None
            }
        }

        // If we have no ECH state, and SNI is not enabled, there's nothing to do.
        (None, false) => None,
    };

    exts.key_shares = Some(key_shares.entries(&config.provider.kx_groups));

    if let Some(cookie) = retryreq.and_then(|hrr| hrr.cookie.as_ref()) {
        exts.cookie = Some(cookie.clone());
    }

    // We could support PSK_KE here too. Such connections don't
    // have forward secrecy, and are similar to TLS1.2 resumption.
    exts.preshared_key_modes = Some(PskKeyExchangeModes {
        psk: false,
        psk_dhe: true,
    });

    if let Some(ticket_req) = &config.send_ticket_request {
        exts.ticket_request = Some(ClientTicketRequest {
            new_session_count: ticket_req.new_session_count,
            resumption_count: ticket_req.resumption_count,
        });
    }

    input.hello.offered_cert_compression = !config.cert_decompressors.is_empty();
    if input.hello.offered_cert_compression {
        exts.certificate_compression_algorithms = Some(
            config
                .cert_decompressors
                .iter()
                .map(|dec| dec.algorithm())
                .collect(),
        );
    }

    if config.client_auth_cert_resolver.only_raw_public_keys() {
        exts.client_certificate_types = Some(vec![CertificateType::RawPublicKey]);
    }

    if config.verifier.requires_raw_public_keys() {
        exts.server_certificate_types = Some(vec![CertificateType::RawPublicKey]);
    }

    // If this is a second client hello we're constructing in response to an HRR, and
    // we've rejected ECH or sent GREASE ECH, then we need to carry forward the
    // exact same ECH extension we used in the first hello.
    if matches!(ech_status, EchStatus::Rejected | EchStatus::Grease) & retryreq.is_some()
        && let Some(prev_ech_ext) = input.prev_ech_ext.take()
    {
        exts.encrypted_client_hello = Some(prev_ech_ext);
    }

    // Extensions MAY be randomized
    // but they also need to keep the same order as the previous ClientHello
    exts.order_seed = input.hello.extension_order_seed;

    exts
}

/// Turns `chp_payload` into an ECH offer, or adds the GREASE extension to it, as the
/// configuration and the state of ECH ask for.
fn offer_ech(
    mut chp_payload: ClientHelloPayload,
    ech_state: Option<&mut EchState>,
    ech_grease_ext: Option<Result<EncryptedClientHello, Error>>,
    retryreq: Option<&HelloRetryRequest>,
    session: Option<&persist::Retrieved<&persist::Tls13ClientSessionValue>>,
    ech_status: &mut EchStatus,
    prev_ech_ext: &mut Option<EncryptedClientHello>,
) -> Result<ClientHelloPayload, Error> {
    match (*ech_status, ech_state) {
        // If we haven't offered ECH, or have offered ECH but got a non-rejecting HRR, then
        // we need to replace the client hello payload with an ECH client hello payload.
        (EchStatus::NotOffered | EchStatus::Offered, Some(ech_state)) => {
            // Replace the client hello payload with an ECH client hello payload.
            chp_payload = ech_state.ech_hello(chp_payload, retryreq, session)?;
            *ech_status = EchStatus::Offered;
            // Store the ECH extension in case we need to carry it forward in a subsequent hello.
            prev_ech_ext.clone_from(&chp_payload.encrypted_client_hello);
        }
        // If we haven't offered ECH, and have no ECH state, then consider whether to use GREASE
        // ECH.
        (EchStatus::NotOffered, None) => {
            if let Some(grease_ext) = ech_grease_ext {
                // Add the GREASE ECH extension.
                let grease_ext = grease_ext?;
                chp_payload.encrypted_client_hello = Some(grease_ext.clone());
                *ech_status = EchStatus::Grease;
                // Store the GREASE ECH extension in case we need to carry it forward in a
                // subsequent hello.
                *prev_ech_ext = Some(grease_ext);
            }
        }
        (EchStatus::Offered, None)
        | (EchStatus::Grease | EchStatus::Accepted | EchStatus::Rejected, _) => {}
    }

    Ok(chp_payload)
}

/// Prepares `exts` and `cx` with TLS 1.3 session resumption.
///
/// - `suite` is `None` if this is the initial `ClientHello`, or
///   `Some` if we're retrying in response to
///   a `HelloRetryRequest`.
///
/// This function will push onto `exts` to
///
/// (a) send a request for 1.3 early data if allowed and
/// (b) send a 1.3 preshared key if we have one.
///
/// It returns the TLS 1.3 PSKs, if any, for further processing.
fn prepare_resumption<'a>(
    resuming: Option<&'a persist::Retrieved<persist::Tls13ClientSessionValue>>,
    exts: &mut ClientExtensions<'_>,
    suite: Option<SupportedCipherSuite>,
    cx: &mut ClientContext<'_>,
    config: &ClientConfig,
) -> Option<persist::Retrieved<&'a persist::Tls13ClientSessionValue>> {
    // Check whether we're resuming with a non-empty ticket.
    let tls13 = resuming
        .filter(|resuming| !resuming.ticket().is_empty())?
        .as_ref();

    let suite = suite.map(|SupportedCipherSuite::Tls13(suite)| suite);

    // If the selected cipher suite can't select from the session's, we can't resume.
    if let Some(suite) = suite {
        suite.can_resume_from(tls13.suite())?;
    }

    tls13::prepare_resumption(config, cx, &tls13, exts, suite.is_some());
    Some(tls13)
}

pub(super) fn process_alpn_protocol(
    common: &mut CommonState,
    offered_protocols: &[ProtocolName],
    selected: Option<&ProtocolName>,
    check_selected_offered: bool,
) -> Result<(), Error> {
    common.alpn_protocol = selected.map(ToOwned::to_owned);

    if let Some(alpn_protocol) = &common.alpn_protocol
        && check_selected_offered
        && !offered_protocols.contains(alpn_protocol)
    {
        return Err(common.send_fatal_alert(
            AlertDescription::IllegalParameter,
            PeerMisbehaved::SelectedUnofferedApplicationProtocol,
        ));
    }

    // RFC 9001 says: "While ALPN only specifies that servers use this alert, QUIC clients MUST
    // use error 0x0178 to terminate a connection when ALPN negotiation fails." We judge that
    // the user intended to use ALPN (rather than some out-of-band protocol negotiation
    // mechanism) if and only if any ALPN protocols were configured. This defends against badly-behaved
    // servers which accept a connection that requires an application-layer protocol they do not
    // understand.
    if common.is_quic() && common.alpn_protocol.is_none() && !offered_protocols.is_empty() {
        return Err(common.send_fatal_alert(
            AlertDescription::NoApplicationProtocol,
            Error::NoApplicationProtocol,
        ));
    }

    debug!(
        "ALPN protocol is {:?}",
        common
            .alpn_protocol
            .as_ref()
            .map(|v| bs_debug::BsDebug(v.as_ref()))
    );
    Ok(())
}

pub(super) fn process_server_cert_type_extension(
    common: &mut CommonState,
    config: &ClientConfig,
    server_cert_extension: Option<&CertificateType>,
) -> Result<Option<(ExtensionType, CertificateType)>, Error> {
    process_cert_type_extension(
        common,
        config.verifier.requires_raw_public_keys(),
        server_cert_extension.copied(),
        ExtensionType::ServerCertificateType,
    )
}

pub(super) fn process_client_cert_type_extension(
    common: &mut CommonState,
    config: &ClientConfig,
    client_cert_extension: Option<&CertificateType>,
) -> Result<Option<(ExtensionType, CertificateType)>, Error> {
    process_cert_type_extension(
        common,
        config.client_auth_cert_resolver.only_raw_public_keys(),
        client_cert_extension.copied(),
        ExtensionType::ClientCertificateType,
    )
}

/// Why a server that selected `version`, which is not TLS 1.3, is refused.
#[expect(
    clippy::wildcard_enum_match_arm,
    reason = "every version other than TLS 1.2 gets the same answer, unknown ones too"
)]
const fn refused_version(version: ProtocolVersion) -> PeerIncompatible {
    match version {
        ProtocolVersion::TLSv1_2 => PeerIncompatible::ServerTlsVersionIsDisabledByOurConfig,
        _ => PeerIncompatible::ServerDoesNotSupportTls12Or13,
    }
}

impl State<ClientConnectionData> for ExpectServerHello {
    fn handle<'m>(
        mut self: Box<Self>,
        cx: &mut ClientContext<'_>,
        m: Message<'m>,
    ) -> NextStateOrError<'m>
    where
        Self: 'm,
    {
        let server_hello =
            require_handshake_msg!(m, HandshakeType::ServerHello, HandshakePayload::ServerHello)?;
        trace!("We got ServerHello {server_hello:#?}");

        let config = &self.input.config;

        // A version we did not offer is refused.  That makes it unnecessary to look for the
        // downgrade sentinels of RFC 8446 section 4.1.3 in the random.
        match server_hello.selected_version {
            // RFC 8446 section 4.2.1: with this extension, the client ignores `legacy_version`.
            Some(ProtocolVersion::TLSv1_3) => {}
            Some(version) => {
                return Err(cx.common.send_fatal_alert(
                    AlertDescription::IllegalParameter,
                    refused_version(version),
                ));
            }
            // RFC 8446 section 4.2.1: a server that selects TLS 1.3 sends the extension.
            None => {
                return Err(cx.common.send_fatal_alert(
                    AlertDescription::ProtocolVersion,
                    refused_version(server_hello.legacy_version),
                ));
            }
        }

        // RFC 8446 section 4.1.3: the server echoes the session ID of the ClientHello.
        if server_hello.session_id != self.input.session_id {
            return Err(cx.common.send_fatal_alert(
                AlertDescription::IllegalParameter,
                PeerMisbehaved::ServerHelloWithWrongSessionId,
            ));
        }

        if server_hello.compression_method != Compression::Null {
            return Err({
                cx.common.send_fatal_alert(
                    AlertDescription::IllegalParameter,
                    PeerMisbehaved::SelectedUnofferedCompression,
                )
            });
        }

        if self
            .input
            .hello
            .server_sent_unsolicited_extensions(server_hello, &[])
        {
            return Err(cx.common.send_fatal_alert(
                AlertDescription::UnsupportedExtension,
                PeerMisbehaved::UnsolicitedServerHelloExtension,
            ));
        }

        cx.common.negotiated_version = Some(ProtocolVersion::TLSv1_3);

        let Some(Some(suite)) = self
            .input
            .hello
            .offered_cipher_suites
            .contains(&server_hello.cipher_suite)
            .then(|| config.find_cipher_suite(server_hello.cipher_suite, cx.common.protocol))
        else {
            return Err(cx.common.send_fatal_alert(
                AlertDescription::IllegalParameter,
                PeerMisbehaved::SelectedUnofferedCipherSuite,
            ));
        };

        match self.suite {
            Some(prev_suite) if prev_suite != suite => {
                return Err({
                    cx.common.send_fatal_alert(
                        AlertDescription::IllegalParameter,
                        PeerMisbehaved::SelectedDifferentCipherSuiteAfterRetry,
                    )
                });
            }
            _ => {
                debug!("Using ciphersuite {suite:?}");
                self.suite = Some(suite);
                cx.common.suite = Some(suite);
            }
        }

        // Start our handshake hash, and input the server-hello.
        let mut transcript = self.transcript_buffer.start_hash(suite.hash_provider());
        transcript.add_message(&m);

        let randoms = ConnectionRandoms::new(self.input.random, server_hello.random);
        // For TLS1.3, start message encryption using
        // handshake_traffic_secret.
        let SupportedCipherSuite::Tls13(suite) = suite;
        tls13::handle_server_hello(
            cx,
            server_hello,
            randoms,
            suite,
            transcript,
            self.early_data_key_schedule,
            self.key_shares,
            &m,
            self.ech_state,
            self.input,
        )
    }

    fn into_owned(self: Box<Self>) -> NextState<'static> {
        self
    }
}

impl ExpectServerHelloOrHelloRetryRequest {
    fn into_expect_server_hello(self) -> NextState<'static> {
        Box::new(self.next)
    }

    /// Refuses a `HelloRetryRequest` that does not fit our `ClientHello`, and returns the
    /// cipher suite that it selects.
    fn check_hello_retry_request(
        &self,
        cx: &mut ClientContext<'_>,
        hrr: &HelloRetryRequest,
    ) -> Result<SupportedCipherSuite, Error> {
        // A retry request is illegal if it contains no cookie and asks for
        // retry of a group we already sent.
        let config = &self.next.input.config;

        if let (None, Some(req_group)) = (&hrr.cookie, hrr.key_share)
            && self.next.key_shares.offers(req_group)
        {
            return Err({
                cx.common.send_fatal_alert(
                    AlertDescription::IllegalParameter,
                    PeerMisbehaved::IllegalHelloRetryRequestWithOfferedGroup,
                )
            });
        }

        // Or has an empty cookie.
        if let Some(cookie) = &hrr.cookie
            && cookie.0.is_empty()
        {
            return Err({
                cx.common.send_fatal_alert(
                    AlertDescription::IllegalParameter,
                    PeerMisbehaved::IllegalHelloRetryRequestWithEmptyCookie,
                )
            });
        }

        // Or has a cookie that takes too much of the second `ClientHello`.
        if hrr
            .cookie
            .as_ref()
            .is_some_and(|cookie| cookie.0.len() > MAX_COOKIE_LEN)
        {
            return Err(cx.common.send_fatal_alert(
                AlertDescription::HandshakeFailure,
                Error::General("the cookie of the retry request is too long".into()),
            ));
        }

        // Or asks us to change nothing.
        if hrr.cookie.is_none() && hrr.key_share.is_none() {
            return Err({
                cx.common.send_fatal_alert(
                    AlertDescription::IllegalParameter,
                    PeerMisbehaved::IllegalHelloRetryRequestWithNoChanges,
                )
            });
        }

        // Or does not echo the session_id from our ClientHello:
        //
        // > the HelloRetryRequest has the same format as a ServerHello message,
        // > and the legacy_version, legacy_session_id_echo, cipher_suite, and
        // > legacy_compression_method fields have the same meaning
        // <https://www.rfc-editor.org/rfc/rfc8446#section-4.1.4>
        //
        // and
        //
        // > A client which receives a legacy_session_id_echo field that does not
        // > match what it sent in the ClientHello MUST abort the handshake with an
        // > "illegal_parameter" alert.
        // <https://www.rfc-editor.org/rfc/rfc8446#section-4.1.3>
        if hrr.session_id != self.next.input.session_id {
            return Err({
                cx.common.send_fatal_alert(
                    AlertDescription::IllegalParameter,
                    PeerMisbehaved::IllegalHelloRetryRequestWithWrongSessionId,
                )
            });
        }

        // Or asks us to talk a protocol we didn't offer, or doesn't support HRR at all.
        match hrr.supported_versions {
            Some(ProtocolVersion::TLSv1_3) => {
                cx.common.negotiated_version = Some(ProtocolVersion::TLSv1_3);
            }
            _ => {
                return Err({
                    cx.common.send_fatal_alert(
                        AlertDescription::IllegalParameter,
                        PeerMisbehaved::IllegalHelloRetryRequestWithUnsupportedVersion,
                    )
                });
            }
        }

        // Or asks us to use a ciphersuite we didn't offer.
        let Some(cs) = config.find_cipher_suite(hrr.cipher_suite, cx.common.protocol) else {
            return Err({
                cx.common.send_fatal_alert(
                    AlertDescription::IllegalParameter,
                    PeerMisbehaved::IllegalHelloRetryRequestWithUnofferedCipherSuite,
                )
            });
        };

        // Or offers ECH related extensions when we didn't offer ECH.
        if cx.data.ech_status == EchStatus::NotOffered && hrr.encrypted_client_hello.is_some() {
            return Err({
                cx.common.send_fatal_alert(
                    AlertDescription::UnsupportedExtension,
                    PeerMisbehaved::IllegalHelloRetryRequestWithInvalidEch,
                )
            });
        }

        Ok(cs)
    }

    fn handle_hello_retry_request(
        mut self,
        cx: &mut ClientContext<'_>,
        m: &Message<'_>,
    ) -> NextStateOrError<'static> {
        let hrr = require_handshake_msg!(
            m,
            HandshakeType::HelloRetryRequest,
            HandshakePayload::HelloRetryRequest
        )?;
        trace!("Got HRR {hrr:?}");

        cx.common.check_aligned_handshake()?;

        let cs = self.check_hello_retry_request(cx, hrr)?;
        let config = &self.next.input.config;

        // HRR selects the ciphersuite.
        cx.common.suite = Some(cs);
        cx.common.handshake_kind = Some(HandshakeKind::FullWithHelloRetryRequest);

        // If we offered ECH, we need to confirm that the server accepted it.
        if let Some(ech_state) = self.next.ech_state.as_mut() {
            let SupportedCipherSuite::Tls13(tls13_cs) = cs;

            if !ech_state.confirm_hrr_acceptance(hrr, tls13_cs, cx.common)? {
                // If the server did not confirm, then note the new ECH status but
                // continue the handshake. We will abort with an ECH required error
                // at the end.
                cx.data.ech_status = EchStatus::Rejected;
            }
        }

        // This is the draft19 change where the transcript became a tree
        let transcript = self.next.transcript_buffer.start_hash(cs.hash_provider());
        let mut transcript_buffer = transcript.into_hrr_buffer();
        transcript_buffer.add_message(m);

        // If we offered ECH and the server accepted, we also need to update the separate
        // ECH transcript with the hello retry request message.
        if let Some(ech_state) = self.next.ech_state.as_mut() {
            ech_state.transcript_hrr_update(cs.hash_provider(), m);
        }

        // Early data is not allowed after HelloRetryrequest
        if cx.data.early_data.is_enabled() {
            cx.data.early_data.rejected();
            // The handshake keys come next. Otherwise, the end of early traffic would install
            // them a second time, with the sequence number 0.
            cx.common.early_traffic = false;
        }

        let key_shares = match hrr.key_share {
            Some(group) => {
                let Some(skxg) = config.find_kx_group(group) else {
                    return Err(cx.common.send_fatal_alert(
                        AlertDescription::IllegalParameter,
                        PeerMisbehaved::IllegalHelloRetryRequestWithUnofferedNamedGroup,
                    ));
                };

                tls13::KeyShares::single(skxg)?
            }
            None => self.next.key_shares,
        };

        emit_client_hello_for_retry(
            transcript_buffer,
            Some(hrr),
            key_shares,
            self.extra_exts,
            Some(cs),
            self.next.input,
            cx,
            self.next.ech_state,
        )
    }
}

impl State<ClientConnectionData> for ExpectServerHelloOrHelloRetryRequest {
    #[expect(
        clippy::wildcard_enum_match_arm,
        reason = "every other message is refused, whatever its type"
    )]
    fn handle<'m>(
        self: Box<Self>,
        cx: &mut ClientContext<'_>,
        m: Message<'m>,
    ) -> NextStateOrError<'m>
    where
        Self: 'm,
    {
        match m.payload {
            MessagePayload::Handshake {
                parsed: HandshakeMessagePayload(HandshakePayload::ServerHello(..)),
                ..
            } => self.into_expect_server_hello().handle(cx, m),
            MessagePayload::Handshake {
                parsed: HandshakeMessagePayload(HandshakePayload::HelloRetryRequest(..)),
                ..
            } => self.handle_hello_retry_request(cx, &m),
            payload => Err(inappropriate_handshake_message(
                &payload,
                &[ContentType::Handshake],
                &[HandshakeType::ServerHello, HandshakeType::HelloRetryRequest],
            )),
        }
    }

    fn into_owned(self: Box<Self>) -> NextState<'static> {
        self
    }
}

fn process_cert_type_extension(
    common: &mut CommonState,
    client_expects: bool,
    server_negotiated: Option<CertificateType>,
    extension_type: ExtensionType,
) -> Result<Option<(ExtensionType, CertificateType)>, Error> {
    match (client_expects, server_negotiated) {
        (true, Some(CertificateType::RawPublicKey)) => {
            Ok(Some((extension_type, CertificateType::RawPublicKey)))
        }
        (true, _) => Err(common.send_fatal_alert(
            AlertDescription::HandshakeFailure,
            Error::PeerIncompatible(PeerIncompatible::IncorrectCertificateTypeExtension),
        )),
        // `PeerMisbehaved::UnsolicitedEncryptedExtension` catches this first.
        (_, Some(CertificateType::RawPublicKey)) => Err(Error::General(
            "server chose a certificate type that was not offered".into(),
        )),
        (_, _) => Ok(None),
    }
}

/// Takes a session for `server_name` which `config` can still use.
fn retrieve_session(
    server_name: &ServerName<'static>,
    config: &ClientConfig,
    cx: &mut ClientContext<'_>,
) -> Option<persist::Retrieved<persist::Tls13ClientSessionValue>> {
    let found = config
        .resumption
        .store
        .take_tls13_ticket(server_name)
        .filter(|resuming| {
            resuming.compatible_config(&config.verifier, &config.client_auth_cert_resolver)
        })
        .and_then(|resuming| {
            let now = config
                .current_time()
                .map_err(|err| debug!("Could not get current time: {err}"))
                .ok()?;

            let retrieved = persist::Retrieved::new(resuming, now);
            if retrieved.has_expired() {
                None
            } else {
                Some(retrieved)
            }
        });

    match &found {
        Some(resuming) if cx.common.is_quic() => {
            cx.common.quic.params = Some(resuming.quic_params());
        }
        Some(_) => {}
        None => debug!("No cached session for {server_name:?}"),
    }

    found
}
