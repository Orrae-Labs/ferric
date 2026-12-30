//! From the first packet of a client to its connection, or to the refusal of it

use std::sync::Arc;

use bytes::{BufMut, Bytes};
use tracing::{debug, trace};

use super::{
    ConnectionHandle, DatagramEvent, Endpoint,
    error::{AcceptError, RetryError},
    incoming::{Incoming, IncomingImproperDropWarner},
};
use crate::{
    Duration, INITIAL_MTU, Instant, MIN_INITIAL_DST_CID_LEN, MIN_INITIAL_SIZE, ResetToken,
    Transmit, TransportError,
    config::ServerConfig,
    connection::{Connection, ConnectionError, NewConnection, SideArgs},
    crypto::Keys,
    frame,
    packet::{Header, InitialHeader, InitialPacket, PacketNumber, ProtectedInitialHeader},
    shared::{
        Arrival, ConnectionEvent, ConnectionEventInner, ConnectionId, DatagramConnectionEvent,
        EndpointEvent, EndpointEventInner, FourTuple,
    },
    token::{IncomingToken, Token, TokenPayload},
    transport_parameters::{PreferredAddress, TransportParameters},
};

impl Endpoint {
    pub(super) fn handle_first_packet(
        &mut self,
        datagram_len: usize,
        event: DatagramConnectionEvent,
        addresses: FourTuple,
        buf: &mut Vec<u8>,
    ) -> Option<DatagramEvent> {
        let dst_cid = event.first_decode.dst_cid();
        let header = event.first_decode.initial_header()?;

        let Some(server_config) = self.server_config.clone() else {
            debug!("packet for unrecognized connection {}", dst_cid);
            return self
                .stateless_reset(event.now, datagram_len, addresses, *dst_cid, buf)
                .map(DatagramEvent::Response);
        };

        if datagram_len < MIN_INITIAL_SIZE as usize {
            debug!("ignoring short initial for connection {}", dst_cid);
            return None;
        }

        // Saturation only happens under heavy load, where deriving initial keys per Initial just to
        // reply with CONNECTION_REFUSED would starve packet processing for existing connections.
        if self.cids_exhausted() || self.incoming_buffers.len() >= server_config.max_incoming {
            debug!(
                "ignoring initial for connection {} due to saturation",
                dst_cid
            );
            return None;
        }

        let Ok(crypto) = server_config.crypto.initial_keys(header.version, dst_cid) else {
            // This probably indicates that the user set supported_versions incorrectly in
            // `EndpointConfig`.
            debug!(
                "ignoring initial packet version {:#x} unsupported by cryptographic layer",
                header.version
            );
            return None;
        };

        if let Err(reason) = self.early_validate_first_packet(header) {
            return Some(DatagramEvent::Response(self.initial_close(
                header.version,
                addresses,
                &crypto,
                &header.src_cid,
                reason,
                buf,
            )));
        }

        let packet = match event.first_decode.finish(Some(&*crypto.header.remote)) {
            Ok(packet) => packet,
            Err(e) => {
                trace!("unable to decode initial packet: {}", e);
                return None;
            }
        };

        if !packet.reserved_bits_valid() {
            debug!("dropping connection attempt with invalid reserved bits");
            return None;
        }

        let Header::Initial(header) = packet.header else {
            debug!("ignoring packet that is not an initial one");
            return None;
        };

        let Ok(token) = IncomingToken::from_header(&header, &server_config, addresses.remote)
        else {
            debug!("rejecting invalid retry token");
            return Some(DatagramEvent::Response(self.initial_close(
                header.version,
                addresses,
                &crypto,
                &header.src_cid,
                TransportError::INVALID_TOKEN(""),
                buf,
            )));
        };

        let incoming_idx = self.incoming_buffers.insert(IncomingBuffer {
            server_config,
            datagrams: Vec::new(),
            total_bytes: 0,
        });
        self.index
            .insert_initial_incoming(header.dst_cid, incoming_idx);

        Some(DatagramEvent::NewConnection(Incoming {
            received_at: event.now,
            addresses,
            ecn: event.ecn,
            datagram_len,
            packet: InitialPacket {
                header,
                header_data: packet.header_data,
                payload: packet.payload,
            },
            rest: event.remaining,
            crypto,
            token,
            buffer_idx: incoming_idx,
            improper_drop_warner: IncomingImproperDropWarner { armed: true },
        }))
    }

    /// Attempt to accept this incoming connection (an error may still occur)
    ///
    /// # Errors
    ///
    /// If the first packet or the start of its handshake is not valid, or if the endpoint has no
    /// room for the connection. The error may hold a packet for the client.
    #[expect(
        clippy::result_large_err,
        reason = "an error is rare, and callers match on the parts of `AcceptError`"
    )]
    pub fn accept(
        &mut self,
        mut incoming: Incoming,
        now: Instant,
        buf: &mut Vec<u8>,
        server_config: Option<Arc<ServerConfig>>,
    ) -> Result<(ConnectionHandle, Connection), AcceptError> {
        let remote_address_validated = incoming.remote_address_validated();
        incoming.improper_drop_warner.dismiss();
        let incoming_buffer = self.incoming_buffers.remove(incoming.buffer_idx);
        self.all_incoming_buffers_total_bytes -= incoming_buffer.total_bytes;

        let packet_number = incoming.packet.header.number.expand(0);
        let InitialHeader {
            src_cid,
            dst_cid,
            version,
            ..
        } = incoming.packet.header;
        let server_config = server_config.unwrap_or_else(|| incoming_buffer.server_config.clone());

        if let Err(error) =
            self.check_incoming(&mut incoming, now, packet_number, &server_config, buf)
        {
            self.index.remove_initial(dst_cid);
            return Err(error);
        }

        let handle = ConnectionHandle(self.connections.vacant_key());
        let loc_cid = self.new_cid(handle);
        let mut params = TransportParameters::new(
            &server_config.transport,
            &self.config,
            self.local_cid_generator.as_ref(),
            loc_cid,
            Some(&server_config),
            &mut self.rng,
        );
        params.stateless_reset_token = Some(ResetToken::new(&*self.config.reset_key, loc_cid));
        params.original_dst_cid = Some(incoming.token.orig_dst_cid);
        params.retry_src_cid = incoming.token.retry_src_cid;
        let mut pref_addr_cid = None;
        if server_config.has_preferred_address() {
            let cid = self.new_cid(handle);
            pref_addr_cid = Some(cid);
            params.preferred_address = Some(PreferredAddress {
                address_v4: server_config.preferred_address_v4,
                address_v6: server_config.preferred_address_v6,
                connection_id: cid,
                stateless_reset_token: ResetToken::new(&*self.config.reset_key, cid),
            });
        }

        let tls = server_config.crypto.clone().start_session(&params);
        let transport_config = server_config.transport.clone();
        let mut conn = self.add_connection(
            handle,
            NewConnection {
                version,
                init_cid: dst_cid,
                loc_cid,
                rem_cid: src_cid,
                addresses: incoming.addresses,
                now: incoming.received_at,
                crypto: tls,
                config: transport_config,
                side_args: SideArgs::Server {
                    server_config,
                    pref_addr_cid,
                    path_validated: remote_address_validated,
                },
            },
        );
        self.index.insert_initial(dst_cid, handle);

        match conn.handle_first_packet(
            Arrival {
                now: incoming.received_at,
                remote: incoming.addresses.remote,
                ecn: incoming.ecn,
                datagram_len: incoming.datagram_len,
            },
            packet_number,
            incoming.packet,
            incoming.rest,
        ) {
            Ok(()) => {
                trace!(id = handle.0, icid = %dst_cid, "new connection");

                for event in incoming_buffer.datagrams {
                    conn.handle_event(ConnectionEvent(ConnectionEventInner::Datagram(event)));
                }

                Ok((handle, conn))
            }
            Err(e) => {
                debug!("handshake failed: {}", e);
                self.handle_event(handle, EndpointEvent(EndpointEventInner::Drained));
                let response = if let ConnectionError::TransportError(e) = &e {
                    Some(self.initial_close(
                        version,
                        incoming.addresses,
                        &incoming.crypto,
                        &src_cid,
                        e.clone(),
                        buf,
                    ))
                } else {
                    None
                };
                Err(AcceptError { cause: e, response })
            }
        }
    }

    /// Check that `incoming` is authentic, and that there is time and room for it
    #[expect(
        clippy::result_large_err,
        reason = "an error is rare, and callers match on the parts of `AcceptError`"
    )]
    fn check_incoming(
        &mut self,
        incoming: &mut Incoming,
        now: Instant,
        packet_number: u64,
        server_config: &ServerConfig,
        buf: &mut Vec<u8>,
    ) -> Result<(), AcceptError> {
        if server_config
            .transport
            .max_idle_timeout
            .is_some_and(|timeout| {
                incoming.received_at + Duration::from_millis(timeout.into()) <= now
            })
        {
            debug!("abandoning accept of stale initial");
            return Err(AcceptError {
                cause: ConnectionError::TimedOut,
                response: None,
            });
        }

        if self.cids_exhausted() {
            debug!("refusing connection");
            return Err(AcceptError {
                cause: ConnectionError::CidsExhausted,
                response: Some(self.initial_close(
                    incoming.packet.header.version,
                    incoming.addresses,
                    &incoming.crypto,
                    &incoming.packet.header.src_cid,
                    TransportError::CONNECTION_REFUSED(""),
                    buf,
                )),
            });
        }

        if incoming
            .crypto
            .packet
            .remote
            .decrypt(
                packet_number,
                &incoming.packet.header_data,
                &mut incoming.packet.payload,
            )
            .is_err()
        {
            debug!(packet_number, "failed to authenticate initial packet");
            return Err(AcceptError {
                cause: TransportError::PROTOCOL_VIOLATION("authentication failed").into(),
                response: None,
            });
        }

        Ok(())
    }

    /// Check if we should refuse a connection attempt regardless of the packet's contents
    fn early_validate_first_packet(
        &self,
        header: &ProtectedInitialHeader,
    ) -> Result<(), TransportError> {
        // The client chose this ID itself, unless it comes from us. If this is a Retry packet, then
        // the length must instead match our usual CID length. If we ever issue non-Retry address
        // validation tokens via `NEW_TOKEN`, then we'll also need to validate CID length for those
        // after decoding the token.
        if header.dst_cid.len() < MIN_INITIAL_DST_CID_LEN
            && (header.token_pos.is_empty()
                || header.dst_cid.len() != self.local_cid_generator.cid_len())
        {
            debug!(
                "rejecting connection due to invalid DCID length {}",
                header.dst_cid.len()
            );
            return Err(TransportError::PROTOCOL_VIOLATION(
                "invalid destination CID length",
            ));
        }

        Ok(())
    }

    /// Reject this incoming connection attempt
    pub fn refuse(&mut self, mut incoming: Incoming, buf: &mut Vec<u8>) -> Transmit {
        self.clean_up_incoming(&incoming);
        incoming.improper_drop_warner.dismiss();

        self.initial_close(
            incoming.packet.header.version,
            incoming.addresses,
            &incoming.crypto,
            &incoming.packet.header.src_cid,
            TransportError::CONNECTION_REFUSED(""),
            buf,
        )
    }

    /// Respond with a retry packet, requiring the client to retry with address validation
    ///
    /// # Errors
    ///
    /// If `incoming.may_retry()` is false, or if the `token_key` of the configuration cannot
    /// encrypt a token.
    pub fn retry(
        &mut self,
        mut incoming: Incoming,
        buf: &mut Vec<u8>,
    ) -> Result<Transmit, RetryError> {
        if !incoming.may_retry() {
            return Err(RetryError(Box::new(incoming)));
        }

        let Some(buffer) = self.incoming_buffers.get(incoming.buffer_idx) else {
            return Err(RetryError(Box::new(incoming)));
        };
        let server_config = buffer.server_config.clone();
        let payload = TokenPayload::Retry {
            address: incoming.addresses.remote,
            orig_dst_cid: incoming.packet.header.dst_cid,
            issued: server_config.time_source.now(),
        };
        let Ok(token) = Token::new(payload, &mut self.rng).encode(&*server_config.token_key) else {
            return Err(RetryError(Box::new(incoming)));
        };
        self.clean_up_incoming(&incoming);
        incoming.improper_drop_warner.dismiss();

        // The peer will use this as the DCID of its following Initials. Initial DCIDs are
        // looked up separately from Handshake/Data DCIDs, so there is no risk of collision
        // with established connections. In the unlikely event that a collision occurs
        // between two connections in the initial phase, both will fail fast and may be
        // retried by the application layer.
        let loc_cid = self.local_cid_generator.generate_cid();

        let header = Header::Retry {
            src_cid: loc_cid,
            dst_cid: incoming.packet.header.src_cid,
            version: incoming.packet.header.version,
        };

        let encode = header.encode(buf);
        buf.put_slice(&token);
        buf.extend_from_slice(
            &server_config
                .crypto
                .retry_tag(&incoming.packet.header.dst_cid, buf),
        );
        encode.finish(buf, &*incoming.crypto.header.local, None);

        Ok(Transmit {
            destination: incoming.addresses.remote,
            ecn: None,
            size: buf.len(),
            segment_size: None,
            src_ip: incoming.addresses.local_ip,
        })
    }

    /// Ignore this incoming connection attempt, not sending any packet in response
    ///
    /// Doing this actively, rather than merely dropping the [`Incoming`], is necessary to prevent
    /// memory leaks due to state within [`Endpoint`] tracking the incoming connection.
    pub fn ignore(&mut self, mut incoming: Incoming) {
        self.clean_up_incoming(&incoming);
        incoming.improper_drop_warner.dismiss();
    }

    /// Clean up endpoint data structures associated with an `Incoming`.
    fn clean_up_incoming(&mut self, incoming: &Incoming) {
        self.index.remove_initial(incoming.packet.header.dst_cid);
        let incoming_buffer = self.incoming_buffers.remove(incoming.buffer_idx);
        self.all_incoming_buffers_total_bytes -= incoming_buffer.total_bytes;
    }

    fn initial_close(
        &mut self,
        version: u32,
        addresses: FourTuple,
        crypto: &Keys,
        remote_id: &ConnectionId,
        reason: TransportError,
        buf: &mut Vec<u8>,
    ) -> Transmit {
        // We don't need to worry about CID collisions in initial closes because the peer
        // shouldn't respond, and if it does, and the CID collides, we'll just drop the
        // unexpected response.
        let local_id = self.local_cid_generator.generate_cid();
        let number = PacketNumber::U8(0);
        let header = Header::Initial(InitialHeader {
            dst_cid: *remote_id,
            src_cid: local_id,
            number,
            token: Bytes::new(),
            version,
        });

        let partial_encode = header.encode(buf);
        let max_len =
            INITIAL_MTU as usize - partial_encode.header_len - crypto.packet.local.tag_len();
        frame::Close::from(reason).encode(buf, max_len);
        buf.resize(buf.len() + crypto.packet.local.tag_len(), 0);
        partial_encode.finish(buf, &*crypto.header.local, Some((0, &*crypto.packet.local)));
        Transmit {
            destination: addresses.remote,
            ecn: None,
            size: buf.len(),
            segment_size: None,
            src_ip: addresses.local_ip,
        }
    }
}

/// Buffered Initial and 0-RTT messages for a pending incoming connection
pub(super) struct IncomingBuffer {
    pub(super) server_config: Arc<ServerConfig>,
    pub(super) datagrams: Vec<DatagramConnectionEvent>,
    pub(super) total_bytes: u64,
}
