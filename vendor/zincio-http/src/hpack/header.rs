//! The header field that both codecs take and return.

use bytes::Bytes;

/// What a field costs besides its name and value, in a table (RFC 7541 Section
/// 4.1, RFC 9204 Section 3.2.1) and in a field section (RFC 9113 Section 6.5.2,
/// RFC 9114 Section 4.2.2). Without it, a section within its size limit could
/// hold any number of empty fields.
const ENTRY_OVERHEAD: usize = 32;

/// A header field name/value pair stored in or fetched from a table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    name: Bytes,
    value: Bytes,
    /// Cached RFC 7541 Section 4.1 size (overhead + name + value), so
    /// eviction and accounting never recompute it.
    size: usize,
}

impl Header {
    /// Creates a header field from raw name/value bytes. Names are used
    /// verbatim (no case normalization), which allows HTTP/2 pseudo
    /// headers (`:method`, `:status`, ...).
    #[inline]
    pub fn new(name: impl Into<Bytes>, value: impl Into<Bytes>) -> Self {
        let name = name.into();
        let value = value.into();
        let size = ENTRY_OVERHEAD + name.len() + value.len();
        Self { name, value, size }
    }

    /// The sum of the name and value lengths (without Huffman encoding) and
    /// [`ENTRY_OVERHEAD`].
    #[inline]
    pub(crate) const fn size(&self) -> usize {
        self.size
    }

    #[inline]
    pub fn name(&self) -> &[u8] {
        &self.name
    }

    #[inline]
    pub fn value(&self) -> &[u8] {
        &self.value
    }

    /// Owned `Bytes` view of the name (a refcount bump, no copy).
    #[inline]
    pub(crate) const fn name_bytes(&self) -> &Bytes {
        &self.name
    }

    /// Owned `Bytes` view of the value (a refcount bump, no copy).
    #[inline]
    pub(crate) const fn value_bytes(&self) -> &Bytes {
        &self.value
    }
}
