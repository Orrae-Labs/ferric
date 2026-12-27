//! Identity of the configuration that applies to a request.

/// Identifies the blocks that the configuration of a request comes from: the
/// host blocks, `location` blocks, and `if` and `if_not` branches that matched,
/// and the `handle_error` blocks when an error is handled.
///
/// Two requests have the same value exactly when the same blocks matched. It is
/// made from the hostnames, IP addresses, paths and conditions of the blocks,
/// so it stays the same after a reload or a restart. It does not depend on the
/// directives in the blocks, nor on the values that interpolated strings have
/// for a request.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ConfigurationId([u8; 16]);

impl ConfigurationId {
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}
