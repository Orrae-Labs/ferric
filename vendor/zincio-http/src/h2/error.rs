//! HTTP/2 error types (RFC 9113 Section 7).

/// HTTP/2 error codes (RFC 9113 Section 7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum Reason {
    NoError = 0x00,
    ProtocolError = 0x01,
    InternalError = 0x02,
    FlowControlError = 0x03,
    SettingsTimeout = 0x04,
    StreamClosed = 0x05,
    FrameSizeError = 0x06,
    RefusedStream = 0x07,
    Cancel = 0x08,
    CompressionError = 0x09,
    ConnectError = 0x0a,
    EnhanceYourCalm = 0x0b,
    InadequateSecurity = 0x0c,
    Http11Required = 0x0d,
}

impl Reason {
    /// The numeric wire value of this error code.
    #[must_use]
    pub const fn code(self) -> u32 {
        self as u32
    }

    /// Looks up a wire value; unknown codes are `None` (they are
    /// forwarded as opaque numbers by `GOAWAY/RST_STREAM`).
    #[must_use]
    pub const fn from_code(code: u32) -> Option<Self> {
        match code {
            0x00 => Some(Self::NoError),
            0x01 => Some(Self::ProtocolError),
            0x02 => Some(Self::InternalError),
            0x03 => Some(Self::FlowControlError),
            0x04 => Some(Self::SettingsTimeout),
            0x05 => Some(Self::StreamClosed),
            0x06 => Some(Self::FrameSizeError),
            0x07 => Some(Self::RefusedStream),
            0x08 => Some(Self::Cancel),
            0x09 => Some(Self::CompressionError),
            0x0a => Some(Self::ConnectError),
            0x0b => Some(Self::EnhanceYourCalm),
            0x0c => Some(Self::InadequateSecurity),
            0x0d => Some(Self::Http11Required),
            _ => None,
        }
    }
}

/// An HTTP/2 protocol error: a rule violation with the connection or
/// stream error code to report, and a human-readable description.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct H2Error {
    pub reason: Reason,
    pub message: &'static str,
}

impl H2Error {
    /// Creates a protocol error with the given connection/stream error
    /// code.
    #[must_use]
    pub const fn new(reason: Reason, message: &'static str) -> Self {
        Self { reason, message }
    }

    /// A generic protocol violation.
    #[must_use]
    pub const fn protocol(message: &'static str) -> Self {
        Self::new(Reason::ProtocolError, message)
    }

    /// A framing violation (oversized or malformed frame).
    #[must_use]
    pub const fn frame_size(message: &'static str) -> Self {
        Self::new(Reason::FrameSizeError, message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_round_trip() {
        for reason in [
            Reason::NoError,
            Reason::ProtocolError,
            Reason::InternalError,
            Reason::FlowControlError,
            Reason::SettingsTimeout,
            Reason::StreamClosed,
            Reason::FrameSizeError,
            Reason::RefusedStream,
            Reason::Cancel,
            Reason::CompressionError,
            Reason::ConnectError,
            Reason::EnhanceYourCalm,
            Reason::InadequateSecurity,
            Reason::Http11Required,
        ] {
            assert_eq!(Reason::from_code(reason.code()), Some(reason));
        }
        assert_eq!(Reason::from_code(0x0e), None);
        assert_eq!(Reason::from_code(u32::MAX), None);
    }
}
