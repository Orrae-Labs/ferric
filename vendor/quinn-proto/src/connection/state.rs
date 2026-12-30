//! The states from the handshake to the end of a connection

use bytes::Bytes;
use tracing::debug;

use super::error::ConnectionError;
use crate::{TransportError, TransportErrorCode, frame::Close};

#[derive(Clone)]
pub(super) enum State {
    Handshake(Handshake),
    Established,
    Closed(Closed),
    Draining,
    /// Waiting for application to call close so we can dispose of the resources
    Drained,
}

#[derive(Clone)]
pub(super) struct Handshake {
    /// Whether the remote CID has been set by the peer yet
    ///
    /// Always set for servers
    pub(super) rem_cid_set: bool,
    /// Stateless retry token received in the first Initial by a server.
    ///
    /// Must be present in every Initial. Always empty for clients.
    pub(super) expected_token: Bytes,
    /// First cryptographic message
    ///
    /// Only set for clients
    pub(super) client_hello: Option<Bytes>,
}

#[derive(Clone)]
pub(super) struct Closed {
    pub(super) reason: Close,
}

impl State {
    pub(super) const fn handshake(rem_cid_set: bool) -> Self {
        Self::Handshake(Handshake {
            rem_cid_set,
            expected_token: Bytes::new(),
            client_hello: None,
        })
    }

    fn closed<R: Into<Close>>(reason: R) -> Self {
        Self::Closed(Closed {
            reason: reason.into(),
        })
    }

    /// The state of a connection in which a packet of the peer caused `error`
    pub(super) fn after_error(error: ConnectionError) -> Self {
        match error {
            ConnectionError::ApplicationClosed(reason) => Self::closed(reason),
            ConnectionError::ConnectionClosed(reason) => Self::closed(reason),
            ConnectionError::Reset
            | ConnectionError::TransportError(TransportError {
                code: TransportErrorCode::AEAD_LIMIT_REACHED,
                ..
            })
            // Not caused by packets, and in each of these the peer is not told
            | ConnectionError::TimedOut
            | ConnectionError::LocallyClosed
            | ConnectionError::CidsExhausted => Self::Drained,
            ConnectionError::TransportError(err) => {
                debug!("closing connection due to transport error: {}", err);
                Self::closed(err)
            }
            ConnectionError::VersionMismatch => Self::Draining,
        }
    }

    pub(super) const fn is_handshake(&self) -> bool {
        matches!(*self, Self::Handshake(_))
    }

    pub(super) const fn is_established(&self) -> bool {
        matches!(*self, Self::Established)
    }

    pub(super) const fn is_closed(&self) -> bool {
        matches!(*self, Self::Closed(_) | Self::Draining | Self::Drained)
    }

    pub(super) const fn is_drained(&self) -> bool {
        matches!(*self, Self::Drained)
    }
}

/// How far a connection was closed before it got a packet
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StateBefore {
    Open,
    Closed,
    Drained,
}

impl StateBefore {
    pub(super) const fn of(state: &State) -> Self {
        match state {
            State::Handshake(_) | State::Established => Self::Open,
            State::Closed(_) | State::Draining => Self::Closed,
            State::Drained => Self::Drained,
        }
    }
}
