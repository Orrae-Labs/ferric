//! HTTP/3 connection settings (RFC 9114 Section 7.2.4).
//!
//! Each endpoint advertises its own limits in the SETTINGS frame that
//! opens its control stream; the driver interprets the peer's values from
//! here. The values that shape our own codecs (the QPACK decoder's
//! capacity and blocked-stream budget ([`LocalSettings`]) and the QPACK
//! encoder's bound on the peer's dynamic table ([`PeerSettings`])) are
//! the two settings each side understands.
//!
//! Validation of the SETTINGS *frame* (reserved identifiers, duplicates)
//! is the frame codec's job; this module only extracts values and tracks
//! which identifiers the peer sent.

use crate::h3::frame::{
    SETTINGS_ENABLE_CONNECT_PROTOCOL, SETTINGS_ENABLE_WEBTRANSPORT, SETTINGS_H3_DATAGRAM,
    SETTINGS_MAX_FIELD_SECTION_SIZE, SETTINGS_QPACK_BLOCKED_STREAMS,
    SETTINGS_QPACK_MAX_TABLE_CAPACITY, SETTINGS_WT_ENABLED, Settings as FrameSettings,
};

/// The peer's settings as negotiated by its SETTINGS frame, with the
/// RFC-default values for everything it did not send.
///
/// The default for `max_field_section_size` is unlimited (RFC 9114
/// Section 7.2.4.1); the QPACK settings default to 0 (RFC 9204 Section 5).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(super) struct PeerSettings {
    qpack_max_table_capacity: u64,
    max_field_section_size: Option<u64>,
    qpack_blocked_streams: u64,
    enable_connect_protocol: bool,
    datagrams: bool,
    webtransport: WebTransportVersions,
}

/// Versions of WebTransport that a side supports.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub(super) struct WebTransportVersions {
    /// draft-ietf-webtrans-http3-17
    pub draft17: bool,
    /// draft-ietf-webtrans-http3-02
    pub draft02: bool,
}

impl PeerSettings {
    /// The peer's `SETTINGS_QPACK_MAX_TABLE_CAPACITY`: the dynamic table
    /// capacity our encoder may use on its encoder stream (RFC 9204
    /// Section 5).
    #[inline]
    pub(super) const fn qpack_max_table_capacity(&self) -> u64 {
        self.qpack_max_table_capacity
    }

    /// The peer's `SETTINGS_MAX_FIELD_SECTION_SIZE`: the largest field
    /// section it will accept, or `None` when unlimited.
    #[inline]
    pub(super) const fn max_field_section_size(&self) -> Option<u64> {
        self.max_field_section_size
    }

    /// The peer's `SETTINGS_QPACK_BLOCKED_STREAMS`: how many of its field
    /// sections may block waiting for dynamic table entries.
    #[inline]
    pub(super) const fn qpack_blocked_streams(&self) -> u64 {
        self.qpack_blocked_streams
    }

    /// Whether the peer takes extended CONNECT requests (RFC 9220 Section 3).
    #[inline]
    pub(super) const fn enable_connect_protocol(&self) -> bool {
        self.enable_connect_protocol
    }

    /// Whether the peer takes HTTP datagrams (RFC 9297 Section 2.1.1).
    pub(super) const fn datagrams(&self) -> bool {
        self.datagrams
    }

    /// What the peer supports of WebTransport (Section 3.1 of each draft).
    pub(super) const fn webtransport(&self) -> WebTransportVersions {
        self.webtransport
    }

    /// Whether a switch has a value that it cannot have (RFC 9297 Section 2.1.1, and
    /// Section 3.1 of draft-ietf-webtrans-http3-17 and draft-ietf-webtrans-http3-02).
    /// Without WebTransport, its settings are unknown ones, whose value does not matter.
    pub(super) fn has_invalid_switch(settings: &FrameSettings, webtransport: bool) -> bool {
        let is_invalid = |id| settings.get(id).is_some_and(|value| value > 1);
        is_invalid(SETTINGS_H3_DATAGRAM)
            || webtransport
                && (is_invalid(SETTINGS_WT_ENABLED) || is_invalid(SETTINGS_ENABLE_WEBTRANSPORT))
    }

    /// Overlays the values of a received SETTINGS frame onto these
    /// settings. Unknown identifiers are ignored (their grease handling is
    /// the frame codec's); known ones replace the previous values.
    #[inline]
    pub(super) fn apply(&mut self, settings: &FrameSettings) {
        for (id, value) in settings.iter() {
            match id {
                SETTINGS_QPACK_MAX_TABLE_CAPACITY => self.qpack_max_table_capacity = value,
                SETTINGS_MAX_FIELD_SECTION_SIZE => self.max_field_section_size = Some(value),
                SETTINGS_QPACK_BLOCKED_STREAMS => self.qpack_blocked_streams = value,
                SETTINGS_ENABLE_CONNECT_PROTOCOL => self.enable_connect_protocol = value != 0,
                SETTINGS_H3_DATAGRAM => self.datagrams = value == 1,
                SETTINGS_WT_ENABLED => self.webtransport.draft17 = value == 1,
                SETTINGS_ENABLE_WEBTRANSPORT => self.webtransport.draft02 = value == 1,
                _ => {}
            }
        }
    }
}

/// The settings this endpoint advertises in its SETTINGS frame.
///
/// The values bound this endpoint's own codecs: the decoder's table
/// capacity and blocked-stream budget come from `qpack_max_table_capacity`
/// and `qpack_blocked_streams`; the peer's encoder is limited by them in
/// turn. `max_field_section_size` bounds how large a field section this
/// endpoint will accept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct LocalSettings {
    /// `SETTINGS_QPACK_MAX_TABLE_CAPACITY`; must not exceed 2^30 - 1
    /// (RFC 9204 Section 5).
    pub qpack_max_table_capacity: u64,
    /// `SETTINGS_QPACK_BLOCKED_STREAMS`.
    pub qpack_blocked_streams: u64,
    /// `SETTINGS_MAX_FIELD_SECTION_SIZE`; `None` means unlimited (the
    /// RFC default).
    pub max_field_section_size: Option<u64>,
    /// `SETTINGS_ENABLE_CONNECT_PROTOCOL`.
    pub enable_connect_protocol: bool,
    /// `SETTINGS_WT_ENABLED`, `SETTINGS_ENABLE_WEBTRANSPORT` and `SETTINGS_H3_DATAGRAM`. While WebTransport is a draft,
    /// clients send the former, too (draft-ietf-webtrans-http3-17 Section 7.1).
    pub webtransport: bool,
}

impl Default for LocalSettings {
    #[inline]
    fn default() -> Self {
        Self {
            qpack_max_table_capacity: 0,
            qpack_blocked_streams: 0,
            max_field_section_size: Some(65_536),
            enable_connect_protocol: false,
            webtransport: false,
        }
    }
}

impl LocalSettings {
    /// The SETTINGS frame payload this endpoint sends as the first frame
    /// of its control stream.
    ///
    /// Includes a reserved (grease) identifier, as RFC 9114 Section
    /// 7.2.4.1 recommends; receivers must ignore it.
    #[inline]
    pub(super) fn to_frame(&self) -> FrameSettings {
        debug_assert!(
            self.qpack_max_table_capacity < (1 << 30),
            "SETTINGS_QPACK_MAX_TABLE_CAPACITY above 2^30-1 (RFC 9204 Section 5)"
        );
        let mut frame = FrameSettings::new();
        frame.insert(
            SETTINGS_QPACK_MAX_TABLE_CAPACITY,
            self.qpack_max_table_capacity,
        );
        frame.insert(SETTINGS_QPACK_BLOCKED_STREAMS, self.qpack_blocked_streams);
        if let Some(size) = self.max_field_section_size {
            frame.insert(SETTINGS_MAX_FIELD_SECTION_SIZE, size);
        }
        if self.enable_connect_protocol {
            frame.insert(SETTINGS_ENABLE_CONNECT_PROTOCOL, 1);
        }
        if self.webtransport {
            frame.insert(SETTINGS_H3_DATAGRAM, 1);
            frame.insert(SETTINGS_WT_ENABLED, 1);
            frame.insert(SETTINGS_ENABLE_WEBTRANSPORT, 1);
        }
        frame.insert(0x21, 0); // reserved identifier (0x1f * 0 + 0x21)
        frame
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_settings_defaults_match_rfc() {
        let peer = PeerSettings::default();
        assert_eq!(peer.qpack_max_table_capacity(), 0);
        assert_eq!(peer.max_field_section_size(), None);
        assert_eq!(peer.qpack_blocked_streams(), 0);
        assert!(!peer.enable_connect_protocol);
    }

    #[test]
    fn apply_overlays_received_values() {
        let mut peer = PeerSettings::default();
        let mut frame = FrameSettings::new();
        frame.insert(SETTINGS_QPACK_MAX_TABLE_CAPACITY, 4096);
        frame.insert(SETTINGS_MAX_FIELD_SECTION_SIZE, 16384);
        frame.insert(SETTINGS_QPACK_BLOCKED_STREAMS, 16);
        frame.insert(SETTINGS_ENABLE_CONNECT_PROTOCOL, 1);
        peer.apply(&frame);

        assert_eq!(peer.qpack_max_table_capacity(), 4096);
        assert_eq!(peer.max_field_section_size(), Some(16384));
        assert_eq!(peer.qpack_blocked_streams(), 16);
        assert!(peer.enable_connect_protocol);

        // Partial frames only overlay what they carry.
        let mut partial = FrameSettings::new();
        partial.insert(SETTINGS_MAX_FIELD_SECTION_SIZE, 0);
        peer.apply(&partial);
        assert_eq!(peer.qpack_max_table_capacity(), 4096);
        assert_eq!(peer.max_field_section_size(), Some(0));
        assert_eq!(peer.qpack_blocked_streams(), 16);
    }

    // Requirement: a switch other than 0 or 1 is an error (RFC 9297 Section 2.1.1), but unknown
    // settings are ignored (RFC 9114 Section 7.2.4), such as those of a feature that is off.
    #[test]
    fn webtransport_settings_only_matter_with_webtransport() {
        for (id, without) in [
            (SETTINGS_H3_DATAGRAM, true),
            (SETTINGS_WT_ENABLED, false),
            (SETTINGS_ENABLE_WEBTRANSPORT, false),
        ] {
            let mut frame = FrameSettings::new();
            frame.insert(id, 2);
            assert!(PeerSettings::has_invalid_switch(&frame, true));
            assert_eq!(PeerSettings::has_invalid_switch(&frame, false), without);
        }
    }

    #[test]
    fn local_settings_round_trip_through_frame() {
        let local = LocalSettings {
            qpack_max_table_capacity: 4096,
            qpack_blocked_streams: 16,
            max_field_section_size: Some(100),
            enable_connect_protocol: true,
            webtransport: true,
        };
        let mut peer = PeerSettings::default();
        peer.apply(&local.to_frame());

        assert_eq!(peer.qpack_max_table_capacity(), 4096);
        assert_eq!(peer.qpack_blocked_streams(), 16);
        assert_eq!(peer.max_field_section_size(), Some(100));
        assert!(peer.enable_connect_protocol);
        assert!(peer.datagrams);
        let both = WebTransportVersions {
            draft17: true,
            draft02: true,
        };
        assert_eq!(peer.webtransport, both);
    }

    #[test]
    fn local_settings_frame_always_carries_grease() {
        let frame = LocalSettings::default().to_frame();
        // The reserved identifier must be present; its value is ignored.
        assert_eq!(frame.get(0x21), Some(0));
        // Defaults need not be re-announced, but sending them is legal.
        assert_eq!(frame.get(SETTINGS_QPACK_MAX_TABLE_CAPACITY), Some(0));
    }
}
