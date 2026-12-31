pub(super) use client_hello::CompleteClientHelloHandling;
use std::sync::Arc;

use log::{debug, trace, warn};
use pki_types::UnixTime;
use subtle::ConstantTimeEq;

use super::hs::{self, ServerContext};
use super::server_conn::ServerConnectionData;
use crate::check::{inappropriate_handshake_message, inappropriate_message};
use crate::common_state::{CommonState, HandshakeFlight, Protocol, State};
use crate::enums::{AlertDescription, ContentType, HandshakeType, ProtocolVersion};
use crate::error::{Error, InvalidMessage, PeerMisbehaved};
use crate::handover::EncryptionKeys;
use crate::hash_hs::HandshakeHash;
use crate::msgs::codec::{Codec, Reader};
use crate::msgs::enums::KeyUpdateRequest;
use crate::msgs::handshake::{
    CERTIFICATE_MAX_SIZE_LIMIT, CertificateChain, CertificatePayloadTls13, HandshakeMessagePayload,
    HandshakePayload, NewSessionTicketPayloadTls13,
};
use crate::msgs::message::{Message, MessagePayload};
use crate::msgs::persist;
use crate::server::ServerConfig;
use crate::tls13::key_schedule::{
    KeyScheduleResumption, KeyScheduleTraffic, KeyScheduleTrafficWithClientFinishedPending,
};
use crate::tls13::{Tls13CipherSuite, construct_client_verify_message};
use crate::{compress, rand, verify};

mod client_hello {
    use std::sync::Arc;

    use log::{debug, trace};
    use subtle::ConstantTimeEq;

    use super::{
        ExpectAndSkipRejectedEarlyData, ExpectCertificate,
        ExpectCertificateOrCompressedCertificate, ExpectEarlyData, ExpectFinished,
    };
    use crate::client::EchStatus;
    use crate::common_state::{CommonState, HandshakeFlight, HandshakeKind};
    use crate::compress::CertCompressor;
    use crate::conn::ConnectionRandoms;
    use crate::crypto::{SecureRandom, SupportedKxGroup};
    use crate::enums::SignatureScheme;
    use crate::enums::{AlertDescription, ProtocolVersion};
    use crate::error::{Error, PeerIncompatible, PeerMisbehaved};
    use crate::hash_hs::HandshakeHash;
    use crate::msgs::base::{Payload, PayloadU8};
    use crate::msgs::ccs::ChangeCipherSpecPayload;
    use crate::msgs::codec::Codec;
    use crate::msgs::enums::{Compression, NamedGroup};
    use crate::msgs::handshake::{
        CertificatePayloadTls13, CertificateRequestExtensions, CertificateRequestPayloadTls13,
        ClientHelloPayload, HelloRetryRequest, HelloRetryRequestExtensions, KeyShareEntry, Random,
        ServerExtensions, ServerExtensionsInput, ServerHelloPayload, ServerTicketRequestHint,
        SessionId, TrustAnchorId,
    };
    use crate::msgs::handshake::{HandshakeMessagePayload, HandshakePayload};
    use crate::msgs::message::{Message, MessagePayload};
    use crate::msgs::persist;
    use crate::server::ServerConfig;
    use crate::server::common::ActiveCertifiedKey;
    use crate::server::hs::PreviousClientHello;
    use crate::server::hs::{self, HandshakeHashOrBuffer, ServerContext};
    use crate::sign;
    use crate::tls13::key_schedule::KeyScheduleTrafficWithClientFinishedPending;
    use crate::tls13::key_schedule::{
        KeyScheduleEarly, KeyScheduleHandshake, KeySchedulePreHandshake,
        server_ech_confirmation_secret, server_ech_hrr_confirmation_secret,
    };
    use crate::tls13::{Tls13CipherSuite, construct_server_verify_message};
    use crate::verify::DigitallySignedStruct;

    #[derive(PartialEq)]
    pub(super) enum EarlyDataDecision {
        Disabled,
        RequestedButRejected,
        Accepted,
    }

    pub(in crate::server) struct CompleteClientHelloHandling {
        pub(in crate::server) config: Arc<ServerConfig>,
        pub(in crate::server) transcript: HandshakeHash,
        pub(in crate::server) suite: &'static Tls13CipherSuite,
        pub(in crate::server) randoms: ConnectionRandoms,
        pub(in crate::server) previous_hello: Option<PreviousClientHello>,
        pub(in crate::server) send_tickets: usize,
        pub(in crate::server) extra_exts: ServerExtensionsInput<'static>,
    }

    const fn max_early_data_size(configured: u32) -> usize {
        if configured != 0 {
            configured as usize
        } else {
            // The relevant max_early_data_size may in fact be unknowable: if
            // we (the server) have turned off early_data but the client has
            // a stale ticket from when we allowed early_data: we'll naturally
            // reject early_data but need an upper bound on the amount of data
            // to drop.
            //
            // Use a single maximum-sized message.
            16384
        }
    }

    impl CompleteClientHelloHandling {
        fn check_binder(
            &self,
            suite: &'static Tls13CipherSuite,
            client_hello: &Message<'_>,
            psk: &[u8],
            binder: &[u8],
        ) -> bool {
            #[expect(
                clippy::unreachable,
                reason = "`client_hello` is the message that carried the `ClientHello`"
            )]
            let MessagePayload::Handshake { parsed, encoded } = &client_hello.payload else {
                unreachable!();
            };
            let length = encoded
                .bytes()
                .len()
                .saturating_sub(parsed.total_binder_length());
            #[expect(
                clippy::indexing_slicing,
                reason = "`length` is at most the length of the slice"
            )]
            let binder_plaintext = &encoded.bytes()[..length];

            let handshake_hash = self.transcript.hash_given(binder_plaintext);

            let key_schedule = KeyScheduleEarly::new(suite, psk);
            let real_binder =
                key_schedule.resumption_psk_binder_key_and_sign_verify_data(&handshake_hash);

            ConstantTimeEq::ct_eq(real_binder.as_ref(), binder).into()
        }

        fn attempt_tls13_ticket_decryption(
            &self,
            ticket: &[u8],
        ) -> Option<persist::ServerSessionValue> {
            if self.config.ticketer.enabled() {
                self.config
                    .ticketer
                    .decrypt(ticket)
                    .and_then(|plain| persist::ServerSessionValue::read_bytes(&plain).ok())
            } else {
                self.config
                    .session_storage
                    .take(ticket)
                    .and_then(|plain| persist::ServerSessionValue::read_bytes(&plain).ok())
            }
        }

        pub(in crate::server) fn handle_client_hello(
            mut self,
            cx: &mut ServerContext<'_>,
            server_key: &ActiveCertifiedKey<'_>,
            chm: &Message<'_>,
            client_hello: &ClientHelloPayload,
            selected_kxg: &'static dyn SupportedKxGroup,
            mut sigschemes_ext: Vec<SignatureScheme>,
        ) -> hs::NextStateOrError<'static> {
            let shares_ext = self.check_client_hello(cx, client_hello)?;
            sigschemes_ext.retain(|scheme| scheme.supported_in_tls13());

            // See if there is a KeyShare for the selected kx group.
            let Some(share) = shares_ext
                .iter()
                .find(|share| share.group == selected_kxg.name())
            else {
                // We don't have a suitable key share.  Send a HelloRetryRequest
                // for the mutually_preferred_group.
                return self.request_retry(cx, chm, client_hello, selected_kxg.name());
            };

            let mut resuming = self.select_psk(cx, chm, client_hello)?;

            if client_hello
                .preshared_key_modes
                .as_ref()
                .is_some_and(|offer| offer.psk_dhe)
            {
                self.send_tickets = self.ticket_count(client_hello, resuming.is_some());
            } else {
                debug!("Client unwilling to resume, PSK_DHE_KE not offered");
                self.send_tickets = 0;
                resuming = None;
            }

            if let Some((_, resume)) = &resuming {
                cx.data.received_resumption_data = Some(resume.application_data.0.clone());
                cx.common
                    .peer_certificates
                    .clone_from(&resume.client_cert_chain);
            }

            let full_handshake = resuming.is_none();
            self.transcript.add_message(chm);
            let key_schedule = emit_server_hello(
                &mut self.transcript,
                &self.randoms,
                self.suite,
                cx,
                &client_hello.session_id,
                (share, selected_kxg),
                resuming.as_ref().map(|(index, _)| *index),
                resuming
                    .as_ref()
                    .map(|(_, resume)| &resume.master_secret.0[..]),
                &self.config,
            )?;
            if self.previous_hello.is_none() {
                emit_fake_ccs(cx.common);
            }

            if full_handshake {
                cx.common.handshake_kind.get_or_insert(HandshakeKind::Full);
            } else {
                cx.common.handshake_kind = Some(HandshakeKind::Resumed);
            }

            let mut ocsp_response = server_key.get_ocsp();
            let mut flight = HandshakeFlight::new(&mut self.transcript);
            let doing_early_data = emit_encrypted_extensions(
                &mut flight,
                self.suite,
                cx,
                &mut ocsp_response,
                server_key.available_trust_anchors(),
                client_hello,
                resuming.as_ref().map(|(index, resume)| (*index, resume)),
                self.extra_exts,
                &self.config,
                self.send_tickets,
            )?;

            let doing_client_auth = full_handshake
                && emit_server_authentication(
                    &mut flight,
                    cx.common,
                    &self.config,
                    server_key,
                    ocsp_response,
                    client_hello,
                    &sigschemes_ext,
                )?;

            apply_early_data_decision(
                &doing_early_data,
                &key_schedule,
                cx,
                self.config.max_early_data_size,
            );

            cx.common.check_aligned_handshake()?;
            let key_schedule_traffic =
                emit_finished_tls13(flight, &self.randoms, cx, key_schedule, &self.config);

            if !doing_client_auth && self.config.send_half_rtt_data {
                // Application data can be sent immediately after Finished, in one
                // flight.  However, if client auth is enabled, we don't want to send
                // application data to an unauthenticated peer.
                cx.common.start_outgoing_traffic(&mut cx.sendable_plaintext);
            }

            // Not used for QUIC: RFC 9001 §8.3: Clients MUST NOT send the EndOfEarlyData
            // message. A server MUST treat receipt of a CRYPTO frame in a 0-RTT packet as a
            // connection error of type PROTOCOL_VIOLATION.
            let expect_early_data =
                doing_early_data == EarlyDataDecision::Accepted && !cx.common.is_quic();
            Ok(state_after_server_flight(
                self.config,
                self.transcript,
                self.suite,
                self.send_tickets,
                key_schedule_traffic,
                doing_client_auth,
                expect_early_data,
            ))
        }

        /// Refuse a `ClientHello` that breaks a rule whatever is negotiated, and return its
        /// key shares.
        fn check_client_hello<'a>(
            &self,
            cx: &mut ServerContext<'_>,
            client_hello: &'a ClientHelloPayload,
        ) -> Result<&'a [KeyShareEntry], Error> {
            if client_hello.compression_methods.len() != 1 {
                return Err(cx.common.send_fatal_alert(
                    AlertDescription::IllegalParameter,
                    PeerMisbehaved::OfferedIncorrectCompressions,
                ));
            }

            let shares_ext = client_hello.key_shares.as_ref().ok_or_else(|| {
                cx.common.send_fatal_alert(
                    AlertDescription::HandshakeFailure,
                    PeerIncompatible::KeyShareExtensionRequired,
                )
            })?;

            if client_hello.has_keyshare_extension_with_duplicates() {
                return Err(cx.common.send_fatal_alert(
                    AlertDescription::IllegalParameter,
                    PeerMisbehaved::OfferedDuplicateKeyShares,
                ));
            }

            if client_hello.has_certificate_compression_extension_with_duplicates() {
                return Err(cx.common.send_fatal_alert(
                    AlertDescription::IllegalParameter,
                    PeerMisbehaved::OfferedDuplicateCertificateCompressions,
                ));
            }

            // EarlyData extension is illegal in second ClientHello
            if self.previous_hello.is_some() && client_hello.early_data_request.is_some() {
                return Err(cx.common.send_fatal_alert(
                    AlertDescription::IllegalParameter,
                    PeerMisbehaved::EarlyDataAttemptedInSecondClientHello,
                ));
            }

            Ok(shares_ext)
        }

        /// Send a `HelloRetryRequest` for `group`, and wait for the second `ClientHello`.
        fn request_retry(
            mut self,
            cx: &mut ServerContext<'_>,
            chm: &Message<'_>,
            client_hello: &ClientHelloPayload,
            group: NamedGroup,
        ) -> hs::NextStateOrError<'static> {
            self.transcript.add_message(chm);

            if self.previous_hello.is_some() {
                return Err(cx.common.send_fatal_alert(
                    AlertDescription::IllegalParameter,
                    PeerMisbehaved::RefusedToFollowHelloRetryRequest,
                ));
            }

            emit_hello_retry_request(
                &mut self.transcript,
                self.suite,
                client_hello,
                cx,
                group,
                self.config.provider.secure_random,
            )?;
            emit_fake_ccs(cx.common);

            let skip_early_data = max_early_data_size(self.config.max_early_data_size);

            let next = Box::new(hs::ExpectClientHello {
                config: self.config,
                transcript: HandshakeHashOrBuffer::Hash(self.transcript),
                previous_hello: Some(PreviousClientHello {
                    suite: self.suite.common.suite,
                }),
                send_tickets: self.send_tickets,
                extra_exts: self.extra_exts,
            });

            if client_hello.early_data_request.is_some() {
                Ok(Box::new(ExpectAndSkipRejectedEarlyData {
                    skip_data_left: skip_early_data,
                    next,
                }))
            } else {
                Ok(next)
            }
        }

        /// The first offered PSK that can resume a session, with its index in the offer.
        fn select_psk(
            &self,
            cx: &mut ServerContext<'_>,
            chm: &Message<'_>,
            client_hello: &ClientHelloPayload,
        ) -> Result<Option<(u16, persist::ServerSessionValue)>, Error> {
            let Some(psk_offer) = &client_hello.preshared_key_offer else {
                return Ok(None);
            };

            // "A client MUST provide a "psk_key_exchange_modes" extension if it
            //  offers a "pre_shared_key" extension. If clients offer
            //  "pre_shared_key" without a "psk_key_exchange_modes" extension,
            //  servers MUST abort the handshake." - RFC8446 4.2.9
            if client_hello.preshared_key_modes.is_none() {
                return Err(cx.common.send_fatal_alert(
                    AlertDescription::MissingExtension,
                    PeerMisbehaved::MissingPskModesExtension,
                ));
            }

            if psk_offer.binders.is_empty() {
                return Err(cx.common.send_fatal_alert(
                    AlertDescription::DecodeError,
                    PeerMisbehaved::MissingBinderInPskExtension,
                ));
            }

            if psk_offer.binders.len() != psk_offer.identities.len() {
                return Err(cx.common.send_fatal_alert(
                    AlertDescription::IllegalParameter,
                    PeerMisbehaved::PskExtensionWithMismatchedIdsAndBinders,
                ));
            }

            let now = self.config.current_time()?;

            // the numbers of identities and binders are equal, checked above
            for (index, (psk_id, binder)) in
                (0u16..).zip(psk_offer.identities.iter().zip(&psk_offer.binders))
            {
                let maybe_resume_data = self
                    .attempt_tls13_ticket_decryption(&psk_id.identity.0)
                    .map(|resumedata| resumedata.set_freshness(psk_id.obfuscated_ticket_age, now))
                    .filter(|resumedata| {
                        hs::can_resume(self.suite.into(), cx.data.sni.as_ref(), resumedata)
                    });

                let Some(resume) = maybe_resume_data else {
                    continue;
                };

                if !self.check_binder(self.suite, chm, &resume.master_secret.0, binder.as_ref()) {
                    return Err(cx.common.send_fatal_alert(
                        AlertDescription::DecryptError,
                        PeerMisbehaved::IncorrectBinder,
                    ));
                }

                return Ok(Some((index, resume)));
            }

            Ok(None)
        }

        /// How many tickets to send to a client that can resume.
        fn ticket_count(&self, client_hello: &ClientHelloPayload, resumed: bool) -> usize {
            // RFC 9149: if the client sent a ticket_request extension and the
            // server has configured a max, honor the client's request.
            match &client_hello.ticket_request {
                Some(request) if self.config.max_tls13_tickets > 0 => {
                    let requested = usize::from(if resumed {
                        request.resumption_count
                    } else {
                        request.new_session_count
                    });
                    Ord::min(requested, self.config.max_tls13_tickets)
                }
                _ => self.config.send_tls13_tickets,
            }
        }
    }

    fn apply_early_data_decision(
        decision: &EarlyDataDecision,
        key_schedule: &KeyScheduleHandshake,
        cx: &mut ServerContext<'_>,
        max_early_data: u32,
    ) {
        // If we're not doing early data, then the next messages we receive
        // are encrypted with the handshake keys.
        match decision {
            EarlyDataDecision::Disabled => {
                key_schedule.set_handshake_decrypter(None, cx.common);
                cx.data.early_data.reject();
            }
            EarlyDataDecision::RequestedButRejected => {
                debug!(
                    "Client requested early_data, but not accepted: switching to handshake keys with trial decryption"
                );
                key_schedule
                    .set_handshake_decrypter(Some(max_early_data_size(max_early_data)), cx.common);
                cx.data.early_data.reject();
            }
            EarlyDataDecision::Accepted => {
                cx.data.early_data.accept(max_early_data as usize);
            }
        }
    }

    /// The state that expects the client's next flight.
    fn state_after_server_flight(
        config: Arc<ServerConfig>,
        transcript: HandshakeHash,
        suite: &'static Tls13CipherSuite,
        send_tickets: usize,
        key_schedule: KeyScheduleTrafficWithClientFinishedPending,
        doing_client_auth: bool,
        expect_early_data: bool,
    ) -> hs::NextState<'static> {
        if doing_client_auth {
            if config.cert_decompressors.is_empty() {
                Box::new(ExpectCertificate {
                    config,
                    transcript,
                    suite,
                    key_schedule,
                    send_tickets,
                    message_already_in_transcript: false,
                })
            } else {
                Box::new(ExpectCertificateOrCompressedCertificate {
                    config,
                    transcript,
                    suite,
                    key_schedule,
                    send_tickets,
                })
            }
        } else if expect_early_data {
            Box::new(ExpectEarlyData {
                config,
                transcript,
                suite,
                key_schedule,
                send_tickets,
            })
        } else {
            Box::new(ExpectFinished {
                config,
                transcript,
                suite,
                key_schedule,
                send_tickets,
            })
        }
    }

    /// Add the messages that authenticate the server to `flight`, for a full handshake.
    ///
    /// Returns whether a client certificate was requested.
    fn emit_server_authentication(
        flight: &mut HandshakeFlight<'_>,
        common: &mut CommonState,
        config: &ServerConfig,
        server_key: &ActiveCertifiedKey<'_>,
        ocsp_response: Option<&[u8]>,
        client_hello: &ClientHelloPayload,
        schemes: &[SignatureScheme],
    ) -> Result<bool, Error> {
        let client_auth = emit_certificate_req_tls13(flight, config);

        let cert_compressor = client_hello
            .certificate_compression_algorithms
            .as_ref()
            .and_then(|offered|
                // prefer server order when choosing a compression: the client's
                // extension here does not denote any preference.
                config
                    .cert_compressors
                    .iter()
                    .find(|compressor| offered.contains(&compressor.algorithm()))
                    .copied());

        let mut payload = CertificatePayloadTls13::new(server_key.get_cert().iter(), ocsp_response);
        // A resolver can only claim a match with a list that the client sent.
        if client_hello.trust_anchors.is_some() && server_key.matches_trust_anchor() {
            payload.set_matches_trust_anchor();
        }
        if let Some(compressor) = cert_compressor {
            emit_compressed_certificate_tls13(flight, config, payload, compressor);
        } else {
            emit_certificate_tls13(flight, payload);
        }
        emit_certificate_verify_tls13(flight, common, server_key.get_key(), schemes)?;
        Ok(client_auth)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "the arguments are the state that this step needs"
    )]
    fn emit_server_hello(
        transcript: &mut HandshakeHash,
        randoms: &ConnectionRandoms,
        suite: &'static Tls13CipherSuite,
        cx: &mut ServerContext<'_>,
        session_id: &SessionId,
        share_and_kxgroup: (&KeyShareEntry, &'static dyn SupportedKxGroup),
        chosen_psk_idx: Option<u16>,
        resuming_psk: Option<&[u8]>,
        config: &ServerConfig,
    ) -> Result<KeyScheduleHandshake, Error> {
        // Prepare key exchange; the caller already found the matching SupportedKxGroup
        let (share, kxgroup) = share_and_kxgroup;
        debug_assert_eq!(kxgroup.name(), share.group);
        let ckx = kxgroup
            .start_and_complete(&share.payload.0)
            .map_err(|err| {
                cx.common
                    .send_fatal_alert(AlertDescription::IllegalParameter, err)
            })?;
        cx.common.kx_state.complete();

        let extensions = Box::new(ServerExtensions {
            key_share: Some(KeyShareEntry::new(ckx.group, ckx.pub_key)),
            selected_version: Some(ProtocolVersion::TLSv1_3),
            preshared_key: chosen_psk_idx,
            ..Default::default()
        });

        let mut sh = ServerHelloPayload {
            legacy_version: ProtocolVersion::TLSv1_2,
            random: Random::from(randoms.server),
            session_id: *session_id,
            cipher_suite: suite.common.suite,
            compression_method: Compression::Null,
            extensions,
        };
        if cx.data.ech_status() == EchStatus::Accepted {
            confirm_ech(&mut sh, transcript, &randoms.client, suite);
        }
        let sh = Message {
            version: ProtocolVersion::TLSv1_2,
            payload: MessagePayload::handshake(HandshakeMessagePayload(
                HandshakePayload::ServerHello(sh),
            )),
        };

        cx.common.check_aligned_handshake()?;

        let client_hello_hash = transcript.hash_given(&[]);

        trace!("sending server hello {sh:?}");
        transcript.add_message(&sh);
        cx.common.send_msg(sh, false);

        // Start key schedule
        let key_schedule_pre_handshake = if let Some(psk) = resuming_psk {
            let early_key_schedule = KeyScheduleEarly::new(suite, psk);
            early_key_schedule.client_early_traffic_secret(
                &client_hello_hash,
                &*config.key_log,
                &randoms.client,
                cx.common,
            );

            KeySchedulePreHandshake::from(early_key_schedule)
        } else {
            KeySchedulePreHandshake::new(suite)
        };

        // Do key exchange
        let key_schedule = key_schedule_pre_handshake.into_handshake(ckx.secret);

        let handshake_hash = transcript.current_hash();
        let key_schedule = key_schedule.derive_server_handshake_secrets(
            &handshake_hash,
            &*config.key_log,
            &randoms.client,
            cx.common,
        );

        Ok(key_schedule)
    }

    /// Tells the client that ECH was accepted. RFC 9849 section 7.2.
    fn confirm_ech(
        server_hello: &mut ServerHelloPayload,
        transcript: &HandshakeHash,
        client_random: &[u8; 32],
        suite: &'static Tls13CipherSuite,
    ) {
        set_confirmation(&mut server_hello.random, [0; 8]);
        let without_confirmation =
            HandshakeMessagePayload(HandshakePayload::ServerHello(server_hello.clone()))
                .get_encoding();
        let confirmation = server_ech_confirmation_secret(
            suite.hkdf_provider,
            client_random,
            &transcript.hash_given(&without_confirmation),
        );
        set_confirmation(&mut server_hello.random, confirmation);
    }

    /// Replaces the last 8 bytes of `random`.
    fn set_confirmation(random: &mut Random, confirmation: [u8; 8]) {
        for (byte, new) in random.0.iter_mut().skip(32 - 8).zip(confirmation) {
            *byte = new;
        }
    }

    fn emit_fake_ccs(common: &mut CommonState) {
        if common.is_quic() {
            return;
        }
        let m = Message {
            version: ProtocolVersion::TLSv1_2,
            payload: MessagePayload::ChangeCipherSpec(ChangeCipherSpecPayload {}),
        };
        common.send_msg(m, false);
    }

    fn emit_hello_retry_request(
        transcript: &mut HandshakeHash,
        suite: &'static Tls13CipherSuite,
        client_hello: &ClientHelloPayload,
        cx: &mut ServerContext<'_>,
        group: NamedGroup,
        secure_random: &'static dyn SecureRandom,
    ) -> Result<(), Error> {
        transcript.rollup_for_hrr();

        let mut req = HelloRetryRequest {
            legacy_version: ProtocolVersion::TLSv1_2,
            session_id: client_hello.session_id,
            cipher_suite: suite.common.suite,
            extensions: HelloRetryRequestExtensions {
                key_share: Some(group),
                supported_versions: Some(ProtocolVersion::TLSv1_3),
                ..Default::default()
            },
        };

        // RFC 9849 sections 7.2.1 and 7.1: a confirmation, or something that looks like one.
        let ech_payload = match cx.data.ech_status() {
            EchStatus::Accepted => {
                req.extensions.encrypted_client_hello = Some(Payload::new(vec![0; 8]));
                let without_confirmation =
                    HandshakeMessagePayload(HandshakePayload::HelloRetryRequest(req.clone()))
                        .get_encoding();
                Some(server_ech_hrr_confirmation_secret(
                    suite.hkdf_provider,
                    &client_hello.random.0,
                    &transcript.hash_given(&without_confirmation),
                ))
            }
            EchStatus::Rejected => {
                let mut random = [0; 8];
                secure_random.fill(&mut random)?;
                Some(random)
            }
            EchStatus::NotOffered | EchStatus::Grease | EchStatus::Offered => None,
        };
        req.extensions.encrypted_client_hello = ech_payload.map(Payload::new);

        let m = Message {
            version: ProtocolVersion::TLSv1_2,
            payload: MessagePayload::handshake(HandshakeMessagePayload(
                HandshakePayload::HelloRetryRequest(req),
            )),
        };

        trace!("Requesting retry {m:?}");
        transcript.add_message(&m);
        cx.common.send_msg(m, false);
        cx.common.handshake_kind = Some(HandshakeKind::FullWithHelloRetryRequest);
        Ok(())
    }

    fn decide_if_early_data_allowed(
        cx: &mut ServerContext<'_>,
        client_hello: &ClientHelloPayload,
        resuming: Option<(u16, &persist::ServerSessionValue)>,
        suite: &'static Tls13CipherSuite,
        config: &ServerConfig,
    ) -> EarlyDataDecision {
        let early_data_requested = client_hello.early_data_request.is_some();
        let rejected_or_disabled = if early_data_requested {
            EarlyDataDecision::RequestedButRejected
        } else {
            EarlyDataDecision::Disabled
        };

        let Some((psk_index, resume)) = resuming else {
            // never any early data if not resuming.
            return rejected_or_disabled;
        };

        /* Non-zero max_early_data_size controls whether early_data is allowed at all.
         * We also require stateful resumption. */
        let early_data_configured = config.max_early_data_size > 0 && !config.ticketer.enabled();

        /* "For PSKs provisioned via NewSessionTicket, a server MUST validate
         *  that the ticket age for the selected PSK identity (computed by
         *  subtracting ticket_age_add from PskIdentity.obfuscated_ticket_age
         *  modulo 2^32) is within a small tolerance of the time since the ticket
         *  was issued (see Section 8)." -- this is implemented in ServerSessionValue::set_freshness()
         *  and related.
         *
         * "In order to accept early data, the server [...] MUST verify that the
         *  following values are the same as those associated with the
         *  selected PSK:
         *
         *  - The TLS version number
         *  - The selected cipher suite
         *  - The selected ALPN [RFC7301] protocol, if any"
         *
         * "In order to accept early data, the server MUST have accepted a PSK
         *  cipher suite and selected the first key offered in the client's
         *  "pre_shared_key" extension."
         *
         * (RFC8446, 4.2.10) */
        let early_data_possible = early_data_requested
            && psk_index == 0
            && resume.is_fresh()
            && Some(resume.version) == cx.common.negotiated_version
            && resume.cipher_suite == suite.common.suite
            && resume.alpn.as_ref().map(|p| &p.0[..]) == cx.common.alpn_protocol.as_deref();

        if early_data_configured && early_data_possible && !cx.data.early_data.was_rejected() {
            EarlyDataDecision::Accepted
        } else {
            if cx.common.is_quic() {
                // Clobber value set in tls13::emit_server_hello
                cx.common.quic.early_secret = None;
            }

            rejected_or_disabled
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "the arguments are the state that this step needs"
    )]
    fn emit_encrypted_extensions(
        flight: &mut HandshakeFlight<'_>,
        suite: &'static Tls13CipherSuite,
        cx: &mut ServerContext<'_>,
        ocsp_response: &mut Option<&[u8]>,
        available_trust_anchors: &[TrustAnchorId],
        hello: &ClientHelloPayload,
        resuming: Option<(u16, &persist::ServerSessionValue)>,
        extra_exts: ServerExtensionsInput<'static>,
        config: &ServerConfig,
        send_tickets: usize,
    ) -> Result<EarlyDataDecision, Error> {
        let mut ep = hs::ExtensionProcessing::new(extra_exts);
        ep.process_common(
            config,
            cx,
            ocsp_response,
            hello,
            resuming.map(|(_, session)| session),
        )?;

        // RFC 9149: echo the expected ticket count if the client sent the extension.
        if hello.ticket_request.is_some() && config.max_tls13_tickets > 0 {
            ep.extensions.ticket_request = Some(ServerTicketRequestHint {
                expected_count: u8::try_from(send_tickets).unwrap_or(u8::MAX),
            });
        }

        if hello.trust_anchors.is_some() && !available_trust_anchors.is_empty() {
            ep.extensions.available_trust_anchors = Some(available_trust_anchors.to_vec());
        }

        ep.extensions.encrypted_client_hello_ack = cx.data.ech.encrypted_extension(hello);

        let early_data = decide_if_early_data_allowed(cx, hello, resuming, suite, config);
        if early_data == EarlyDataDecision::Accepted {
            ep.extensions.early_data_ack = Some(());
        }

        let ee = HandshakeMessagePayload(HandshakePayload::EncryptedExtensions(ep.extensions));

        trace!("sending encrypted extensions {ee:?}");
        flight.add(&ee);
        Ok(early_data)
    }

    fn emit_certificate_req_tls13(flight: &mut HandshakeFlight<'_>, config: &ServerConfig) -> bool {
        if !config.verifier.offer_client_auth() {
            return false;
        }

        let cr = CertificateRequestPayloadTls13 {
            context: PayloadU8::empty(),
            extensions: CertificateRequestExtensions {
                signature_algorithms: Some(config.verifier.supported_verify_schemes()),
                certificate_compression_algorithms: match config.cert_decompressors.as_slice() {
                    &[] => None,
                    decomps => Some(decomps.iter().map(|decomp| decomp.algorithm()).collect()),
                },
                authority_names: match config.verifier.root_hint_subjects() {
                    &[] => None,
                    authorities => Some(authorities.to_vec()),
                },
            },
        };

        let creq = HandshakeMessagePayload(HandshakePayload::CertificateRequestTls13(cr));

        trace!("Sending CertificateRequest {creq:?}");
        flight.add(&creq);
        true
    }

    fn emit_certificate_tls13(
        flight: &mut HandshakeFlight<'_>,
        payload: CertificatePayloadTls13<'_>,
    ) {
        let cert = HandshakeMessagePayload(HandshakePayload::CertificateTls13(payload));

        trace!("sending certificate {cert:?}");
        flight.add(&cert);
    }

    fn emit_compressed_certificate_tls13(
        flight: &mut HandshakeFlight<'_>,
        config: &ServerConfig,
        payload: CertificatePayloadTls13<'_>,
        cert_compressor: &'static dyn CertCompressor,
    ) {
        let Ok(entry) = config
            .cert_compression_cache
            .compression_for(cert_compressor, &payload)
        else {
            return emit_certificate_tls13(flight, payload);
        };

        let c = HandshakeMessagePayload(HandshakePayload::CompressedCertificate(
            entry.compressed_cert_payload(),
        ));

        trace!("sending compressed certificate {c:?}");
        flight.add(&c);
    }

    fn emit_certificate_verify_tls13(
        flight: &mut HandshakeFlight<'_>,
        common: &mut CommonState,
        signing_key: &dyn sign::SigningKey,
        schemes: &[SignatureScheme],
    ) -> Result<(), Error> {
        let message = construct_server_verify_message(&flight.transcript.current_hash());

        let signer = signing_key.choose_scheme(schemes).ok_or_else(|| {
            common.send_fatal_alert(
                AlertDescription::HandshakeFailure,
                PeerIncompatible::NoSignatureSchemesInCommon,
            )
        })?;

        let scheme = signer.scheme();
        let sig = signer.sign(message.as_ref())?;

        let cv = DigitallySignedStruct::new(scheme, sig);

        let cv = HandshakeMessagePayload(HandshakePayload::CertificateVerify(cv));

        trace!("sending certificate-verify {cv:?}");
        flight.add(&cv);
        Ok(())
    }

    fn emit_finished_tls13(
        mut flight: HandshakeFlight<'_>,
        randoms: &ConnectionRandoms,
        cx: &mut ServerContext<'_>,
        key_schedule: KeyScheduleHandshake,
        config: &ServerConfig,
    ) -> KeyScheduleTrafficWithClientFinishedPending {
        let handshake_hash = flight.transcript.current_hash();
        let verify_data = key_schedule.sign_server_finish(&handshake_hash);
        let verify_data_payload = Payload::new(verify_data.as_ref());

        let fin = HandshakeMessagePayload(HandshakePayload::Finished(verify_data_payload));

        trace!("sending finished {fin:?}");
        flight.add(&fin);
        let hash_at_server_fin = flight.transcript.current_hash();
        if cx.data.ech_status() == EchStatus::Accepted {
            // RFC 9849 section 6.1.3: the length of the certificate can tell the name.
            flight.finish_padded(cx.common);
        } else {
            flight.finish(cx.common);
        }

        // Now move to application data keys.  Read key change is deferred until
        // the Finish message is received & validated.
        key_schedule.into_traffic_with_client_finished_pending(
            &hash_at_server_fin,
            &*config.key_log,
            &randoms.client,
            cx.common,
        )
    }
}

struct ExpectAndSkipRejectedEarlyData {
    skip_data_left: usize,
    next: Box<hs::ExpectClientHello>,
}

impl State<ServerConnectionData> for ExpectAndSkipRejectedEarlyData {
    fn handle<'m>(
        mut self: Box<Self>,
        cx: &mut ServerContext<'_>,
        m: Message<'m>,
    ) -> hs::NextStateOrError<'m>
    where
        Self: 'm,
    {
        /* "The server then ignores early data by skipping all records with an external
         *  content type of "application_data" (indicating that they are encrypted),
         *  up to the configured max_early_data_size."
         * (RFC8446, 14.2.10) */
        if let MessagePayload::ApplicationData(skip_data) = &m.payload
            && skip_data.bytes().len() <= self.skip_data_left
        {
            self.skip_data_left -= skip_data.bytes().len();
            return Ok(self);
        }

        self.next.handle(cx, m)
    }

    fn into_owned(self: Box<Self>) -> hs::NextState<'static> {
        self
    }
}

struct ExpectCertificateOrCompressedCertificate {
    config: Arc<ServerConfig>,
    transcript: HandshakeHash,
    suite: &'static Tls13CipherSuite,
    key_schedule: KeyScheduleTrafficWithClientFinishedPending,
    send_tickets: usize,
}

impl State<ServerConnectionData> for ExpectCertificateOrCompressedCertificate {
    fn handle<'m>(
        self: Box<Self>,
        cx: &mut ServerContext<'_>,
        m: Message<'m>,
    ) -> hs::NextStateOrError<'m>
    where
        Self: 'm,
    {
        #[expect(
            clippy::wildcard_enum_match_arm,
            reason = "every other message is inappropriate in this state"
        )]
        match m.payload {
            MessagePayload::Handshake {
                parsed: HandshakeMessagePayload(HandshakePayload::CertificateTls13(..)),
                ..
            } => Box::new(ExpectCertificate {
                config: self.config,
                transcript: self.transcript,
                suite: self.suite,
                key_schedule: self.key_schedule,
                send_tickets: self.send_tickets,
                message_already_in_transcript: false,
            })
            .handle(cx, m),

            MessagePayload::Handshake {
                parsed: HandshakeMessagePayload(HandshakePayload::CompressedCertificate(..)),
                ..
            } => Box::new(ExpectCompressedCertificate {
                config: self.config,
                transcript: self.transcript,
                suite: self.suite,
                key_schedule: self.key_schedule,
                send_tickets: self.send_tickets,
            })
            .handle(cx, m),

            payload => Err(inappropriate_handshake_message(
                &payload,
                &[ContentType::Handshake],
                &[
                    HandshakeType::Certificate,
                    HandshakeType::CompressedCertificate,
                ],
            )),
        }
    }

    fn into_owned(self: Box<Self>) -> hs::NextState<'static> {
        self
    }
}

struct ExpectCompressedCertificate {
    config: Arc<ServerConfig>,
    transcript: HandshakeHash,
    suite: &'static Tls13CipherSuite,
    key_schedule: KeyScheduleTrafficWithClientFinishedPending,
    send_tickets: usize,
}

impl State<ServerConnectionData> for ExpectCompressedCertificate {
    fn handle<'m>(
        mut self: Box<Self>,
        cx: &mut ServerContext<'_>,
        m: Message<'m>,
    ) -> hs::NextStateOrError<'m>
    where
        Self: 'm,
    {
        self.transcript.add_message(&m);
        let compressed_cert = require_handshake_msg_move!(
            m,
            HandshakeType::CompressedCertificate,
            HandshakePayload::CompressedCertificate
        )?;

        let selected_decompressor = self
            .config
            .cert_decompressors
            .iter()
            .find(|item| item.algorithm() == compressed_cert.alg);

        let Some(decompressor) = selected_decompressor else {
            return Err(cx.common.send_fatal_alert(
                AlertDescription::BadCertificate,
                PeerMisbehaved::SelectedUnofferedCertCompression,
            ));
        };

        if compressed_cert.uncompressed_len as usize > CERTIFICATE_MAX_SIZE_LIMIT {
            return Err(cx.common.send_fatal_alert(
                AlertDescription::BadCertificate,
                InvalidMessage::MessageTooLarge,
            ));
        }

        let mut decompress_buffer = vec![0u8; compressed_cert.uncompressed_len as usize];
        if matches!(
            decompressor.decompress(compressed_cert.compressed.0.bytes(), &mut decompress_buffer),
            Err(compress::DecompressionFailed)
        ) {
            return Err(cx.common.send_fatal_alert(
                AlertDescription::BadCertificate,
                PeerMisbehaved::InvalidCertCompression,
            ));
        }

        let cert_payload =
            match CertificatePayloadTls13::read(&mut Reader::init(&decompress_buffer)) {
                Ok(cm) => cm,
                Err(err) => {
                    return Err(cx
                        .common
                        .send_fatal_alert(AlertDescription::BadCertificate, err));
                }
            };
        trace!(
            "Client certificate decompressed using {:?} ({} bytes -> {})",
            compressed_cert.alg,
            compressed_cert.compressed.0.bytes().len(),
            compressed_cert.uncompressed_len,
        );

        let m = Message {
            version: ProtocolVersion::TLSv1_3,
            payload: MessagePayload::handshake(HandshakeMessagePayload(
                HandshakePayload::CertificateTls13(cert_payload.into_owned()),
            )),
        };

        Box::new(ExpectCertificate {
            config: self.config,
            transcript: self.transcript,
            suite: self.suite,
            key_schedule: self.key_schedule,
            send_tickets: self.send_tickets,
            message_already_in_transcript: true,
        })
        .handle(cx, m)
    }

    fn into_owned(self: Box<Self>) -> hs::NextState<'static> {
        self
    }
}

struct ExpectCertificate {
    config: Arc<ServerConfig>,
    transcript: HandshakeHash,
    suite: &'static Tls13CipherSuite,
    key_schedule: KeyScheduleTrafficWithClientFinishedPending,
    send_tickets: usize,
    message_already_in_transcript: bool,
}

impl State<ServerConnectionData> for ExpectCertificate {
    fn handle<'m>(
        mut self: Box<Self>,
        cx: &mut ServerContext<'_>,
        m: Message<'m>,
    ) -> hs::NextStateOrError<'m>
    where
        Self: 'm,
    {
        if !self.message_already_in_transcript {
            self.transcript.add_message(&m);
        }
        let certp = require_handshake_msg_move!(
            m,
            HandshakeType::Certificate,
            HandshakePayload::CertificateTls13
        )?;

        // RFC 8446: the certificate_request_context in the client's Certificate
        // must match the one in our CertificateRequest, which we always send
        // empty.  The client applies the mirror-image check to the server's
        // Certificate.
        if !certp.context.0.is_empty() {
            return Err(cx.common.send_fatal_alert(
                AlertDescription::DecodeError,
                InvalidMessage::InvalidCertRequest,
            ));
        }

        // We don't send any CertificateRequest extensions, so any extensions
        // here are illegal.
        if certp
            .entries
            .iter()
            .any(|e| !e.extensions.only_contains(&[]))
        {
            return Err(PeerMisbehaved::UnsolicitedCertExtension.into());
        }

        let client_cert = certp.into_certificate_chain();

        let mandatory = self.config.verifier.client_auth_mandatory();

        let Some((end_entity, intermediates)) = client_cert.split_first() else {
            if !mandatory {
                debug!("client auth requested but no certificate supplied");
                return Ok(Box::new(ExpectFinished {
                    config: self.config,
                    suite: self.suite,
                    key_schedule: self.key_schedule,
                    transcript: self.transcript,
                    send_tickets: self.send_tickets,
                }));
            }

            return Err(cx.common.send_fatal_alert(
                AlertDescription::CertificateRequired,
                Error::NoCertificatesPresented,
            ));
        };

        let now = self.config.current_time()?;

        self.config
            .verifier
            .verify_client_cert(end_entity, intermediates, now)
            .map_err(|err| cx.common.send_cert_verify_error_alert(err))?;

        Ok(Box::new(ExpectCertificateVerify {
            config: self.config,
            suite: self.suite,
            transcript: self.transcript,
            key_schedule: self.key_schedule,
            client_cert: client_cert.into_owned(),
            send_tickets: self.send_tickets,
        }))
    }

    fn into_owned(self: Box<Self>) -> hs::NextState<'static> {
        self
    }
}

struct ExpectCertificateVerify {
    config: Arc<ServerConfig>,
    transcript: HandshakeHash,
    suite: &'static Tls13CipherSuite,
    key_schedule: KeyScheduleTrafficWithClientFinishedPending,
    client_cert: CertificateChain<'static>,
    send_tickets: usize,
}

impl State<ServerConnectionData> for ExpectCertificateVerify {
    fn handle<'m>(
        mut self: Box<Self>,
        cx: &mut ServerContext<'_>,
        m: Message<'m>,
    ) -> hs::NextStateOrError<'m>
    where
        Self: 'm,
    {
        let rc = {
            let sig = require_handshake_msg!(
                m,
                HandshakeType::CertificateVerify,
                HandshakePayload::CertificateVerify
            )?;
            let handshake_hash = self.transcript.current_hash();
            // `ExpectCertificate` only continues here with a non-empty chain
            let Some(end_entity) = self.client_cert.first() else {
                return Err(Error::NoCertificatesPresented);
            };
            let msg = construct_client_verify_message(&handshake_hash);

            self.config
                .verifier
                .verify_tls13_signature(msg.as_ref(), end_entity, sig)
        };

        if let Err(e) = rc {
            return Err(cx.common.send_cert_verify_error_alert(e));
        }

        trace!("client CertificateVerify OK");
        cx.common.peer_certificates = Some(self.client_cert);

        self.transcript.add_message(&m);
        Ok(Box::new(ExpectFinished {
            config: self.config,
            suite: self.suite,
            key_schedule: self.key_schedule,
            transcript: self.transcript,
            send_tickets: self.send_tickets,
        }))
    }

    fn into_owned(self: Box<Self>) -> hs::NextState<'static> {
        self
    }
}

// --- Process (any number of) early ApplicationData messages,
//     followed by a terminating handshake EndOfEarlyData message ---

struct ExpectEarlyData {
    config: Arc<ServerConfig>,
    transcript: HandshakeHash,
    suite: &'static Tls13CipherSuite,
    key_schedule: KeyScheduleTrafficWithClientFinishedPending,
    send_tickets: usize,
}

impl State<ServerConnectionData> for ExpectEarlyData {
    fn handle<'m>(
        mut self: Box<Self>,
        cx: &mut ServerContext<'_>,
        m: Message<'m>,
    ) -> hs::NextStateOrError<'m>
    where
        Self: 'm,
    {
        #[expect(
            clippy::wildcard_enum_match_arm,
            reason = "every other message is inappropriate in this state"
        )]
        match m.payload {
            MessagePayload::ApplicationData(payload) => {
                if cx.data.early_data.take_received_plaintext(payload) {
                    Ok(self)
                } else {
                    Err(cx.common.send_fatal_alert(
                        AlertDescription::UnexpectedMessage,
                        PeerMisbehaved::TooMuchEarlyDataReceived,
                    ))
                }
            }
            MessagePayload::Handshake {
                parsed: HandshakeMessagePayload(HandshakePayload::EndOfEarlyData),
                ..
            } => {
                cx.common.check_aligned_handshake()?;
                self.key_schedule.update_decrypter(cx.common);
                self.transcript.add_message(&m);
                Ok(Box::new(ExpectFinished {
                    config: self.config,
                    suite: self.suite,
                    key_schedule: self.key_schedule,
                    transcript: self.transcript,
                    send_tickets: self.send_tickets,
                }))
            }
            payload => Err(inappropriate_handshake_message(
                &payload,
                &[ContentType::ApplicationData, ContentType::Handshake],
                &[HandshakeType::EndOfEarlyData],
            )),
        }
    }

    fn into_owned(self: Box<Self>) -> hs::NextState<'static> {
        self
    }
}

// --- Process client's Finished ---
fn get_server_session_value(
    suite: &'static Tls13CipherSuite,
    resumption: &KeyScheduleResumption,
    cx: &ServerContext<'_>,
    nonce: &[u8],
    time_now: UnixTime,
    age_obfuscation_offset: u32,
) -> persist::ServerSessionValue {
    let version = ProtocolVersion::TLSv1_3;

    let secret = resumption.derive_ticket_psk(nonce);

    persist::ServerSessionValue::new(
        cx.data.sni.as_ref(),
        version,
        suite.common.suite,
        secret.as_ref(),
        cx.common.peer_certificates.clone(),
        cx.common.alpn_protocol.clone(),
        cx.data.resumption_data.clone(),
        time_now,
        age_obfuscation_offset,
    )
}

struct ExpectFinished {
    config: Arc<ServerConfig>,
    transcript: HandshakeHash,
    suite: &'static Tls13CipherSuite,
    key_schedule: KeyScheduleTrafficWithClientFinishedPending,
    send_tickets: usize,
}

impl ExpectFinished {
    fn emit_ticket(
        flight: &mut HandshakeFlight<'_>,
        suite: &'static Tls13CipherSuite,
        cx: &ServerContext<'_>,
        resumption: &KeyScheduleResumption,
        config: &ServerConfig,
    ) -> Result<(), Error> {
        let secure_random = config.provider.secure_random;
        let nonce = rand::random_vec(secure_random, 32)?;
        let age_add = rand::random_u32(secure_random)?;

        let now = config.current_time()?;

        let plain =
            get_server_session_value(suite, resumption, cx, &nonce, now, age_add).get_encoding();

        let stateless = config.ticketer.enabled();
        let (ticket, lifetime) = if stateless {
            // The length of a ticket has two bytes. The state has the certificates of the client,
            // so it can be longer.
            let Some(ticket) = config
                .ticketer
                .encrypt(&plain)
                .filter(|ticket| u16::try_from(ticket.len()).is_ok())
            else {
                return Ok(());
            };
            (ticket, config.ticketer.lifetime())
        } else {
            let id = rand::random_vec(secure_random, 32)?;
            let stored = config.session_storage.put(id.clone(), plain);
            if !stored {
                trace!("resumption not available; not issuing ticket");
                return Ok(());
            }
            let stateful_lifetime = 24 * 60 * 60; // this is a bit of a punt
            (id, stateful_lifetime)
        };

        let mut payload = NewSessionTicketPayloadTls13::new(lifetime, age_add, nonce, ticket);

        if config.max_early_data_size > 0 {
            if stateless {
                // We implement RFC8446 section 8.1: by enforcing that 0-RTT is
                // only possible if using stateful resumption
                warn!("early_data with stateless resumption is not allowed");
            } else {
                payload.extensions.max_early_data_size = Some(config.max_early_data_size);
            }
        }

        let t = HandshakeMessagePayload(HandshakePayload::NewSessionTicketTls13(payload));
        trace!("sending new ticket {t:?} (stateless: {stateless})");
        flight.add(&t);

        Ok(())
    }
}

impl State<ServerConnectionData> for ExpectFinished {
    fn handle<'m>(
        mut self: Box<Self>,
        cx: &mut ServerContext<'_>,
        m: Message<'m>,
    ) -> hs::NextStateOrError<'m>
    where
        Self: 'm,
    {
        let finished =
            require_handshake_msg!(m, HandshakeType::Finished, HandshakePayload::Finished)?;

        let handshake_hash = self.transcript.current_hash();
        let (key_schedule_before_finished, expect_verify_data) = self
            .key_schedule
            .sign_client_finish(&handshake_hash, cx.common);

        let fin = if ConstantTimeEq::ct_eq(expect_verify_data.as_ref(), finished.bytes()).into() {
            verify::FinishedMessageVerified::assertion()
        } else {
            return Err(cx
                .common
                .send_fatal_alert(AlertDescription::DecryptError, Error::DecryptError));
        };

        // Note: future derivations include Client Finished, but not the
        // main application data keying.
        self.transcript.add_message(&m);

        cx.common.check_aligned_handshake()?;

        let (key_schedule_traffic, resumption) =
            key_schedule_before_finished.into_traffic(&self.transcript.current_hash());

        let mut flight = HandshakeFlight::new(&mut self.transcript);
        for _ in 0..self.send_tickets {
            Self::emit_ticket(&mut flight, self.suite, cx, &resumption, &self.config)?;
        }
        flight.finish(cx.common);

        // Application data may now flow, even if we have client auth enabled.
        cx.common.start_traffic(&mut cx.sendable_plaintext);

        Ok(if cx.common.is_quic() {
            Box::new(ExpectQuicTraffic {
                key_schedule: key_schedule_traffic,
                _fin_verified: fin,
            })
        } else {
            Box::new(ExpectTraffic {
                key_schedule: key_schedule_traffic,
                _fin_verified: fin,
            })
        })
    }

    fn into_owned(self: Box<Self>) -> hs::NextState<'static> {
        self
    }
}

// --- Process traffic ---
struct ExpectTraffic {
    key_schedule: KeyScheduleTraffic,
    _fin_verified: verify::FinishedMessageVerified,
}

impl ExpectTraffic {
    fn handle_key_update(
        &mut self,
        common: &mut CommonState,
        key_update_request: KeyUpdateRequest,
    ) -> Result<(), Error> {
        if common.protocol == Protocol::Quic {
            return Err(common.send_fatal_alert(
                AlertDescription::UnexpectedMessage,
                PeerMisbehaved::KeyUpdateReceivedInQuicConnection,
            ));
        }

        common.check_aligned_handshake()?;

        if common.should_update_key(key_update_request)? {
            self.key_schedule.update_encrypter_and_notify(common);
        }

        // Update our read-side keys.
        self.key_schedule.update_decrypter(common);
        Ok(())
    }
}

impl State<ServerConnectionData> for ExpectTraffic {
    fn handle<'m>(
        mut self: Box<Self>,
        cx: &mut ServerContext<'_>,
        m: Message<'m>,
    ) -> hs::NextStateOrError<'m>
    where
        Self: 'm,
    {
        #[expect(
            clippy::wildcard_enum_match_arm,
            reason = "every other message is inappropriate in this state"
        )]
        match m.payload {
            MessagePayload::ApplicationData(payload) => cx.common.take_received_plaintext(payload),
            MessagePayload::Handshake {
                parsed: HandshakeMessagePayload(HandshakePayload::KeyUpdate(key_update)),
                ..
            } => self.handle_key_update(cx.common, key_update)?,
            payload => {
                return Err(inappropriate_handshake_message(
                    &payload,
                    &[ContentType::ApplicationData, ContentType::Handshake],
                    &[HandshakeType::KeyUpdate],
                ));
            }
        }

        Ok(self)
    }

    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: Option<&[u8]>,
    ) -> Result<(), Error> {
        self.key_schedule
            .export_keying_material(output, label, context)
    }

    fn send_key_update_request(&mut self, common: &mut CommonState) -> Result<(), Error> {
        self.key_schedule
            .request_key_update_and_update_encrypter(common)
    }

    fn encryption_keys(&self, common: &CommonState) -> Result<EncryptionKeys, Error> {
        Ok(self.key_schedule.encryption_keys(common))
    }

    fn into_owned(self: Box<Self>) -> hs::NextState<'static> {
        self
    }
}

struct ExpectQuicTraffic {
    key_schedule: KeyScheduleTraffic,
    _fin_verified: verify::FinishedMessageVerified,
}

impl State<ServerConnectionData> for ExpectQuicTraffic {
    fn handle<'m>(
        self: Box<Self>,
        _cx: &mut ServerContext<'_>,
        m: Message<'m>,
    ) -> hs::NextStateOrError<'m>
    where
        Self: 'm,
    {
        // reject all messages
        Err(inappropriate_message(&m.payload, &[]))
    }

    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: Option<&[u8]>,
    ) -> Result<(), Error> {
        self.key_schedule
            .export_keying_material(output, label, context)
    }

    fn into_owned(self: Box<Self>) -> hs::NextState<'static> {
        self
    }
}
