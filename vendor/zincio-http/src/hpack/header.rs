//! The header field that both codecs take and return.

use bytes::Bytes;
use http::header::{HeaderName, HeaderValue, InvalidHeaderValue};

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
    never_indexed: bool,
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
        Self {
            name,
            value,
            size,
            never_indexed: false,
        }
    }

    /// A field of a message. A sensitive value is never indexed.
    #[inline]
    pub(crate) fn from_field(name: &HeaderName, value: &HeaderValue) -> Self {
        Self::new(
            Bytes::copy_from_slice(name.as_str().as_bytes()),
            Bytes::copy_from_slice(value.as_bytes()),
        )
        .with_never_indexed(value.is_sensitive())
    }

    /// The value for a message. That of a never-indexed field is sensitive, so
    /// that the field stays never-indexed when the message is forwarded.
    #[inline]
    pub(crate) fn field_value(&self) -> Result<HeaderValue, InvalidHeaderValue> {
        let mut value = HeaderValue::from_maybe_shared(self.value.clone())?;
        value.set_sensitive(self.never_indexed);
        Ok(value)
    }

    /// Sets whether the field may never enter the table of any hop (RFC 7541
    /// Section 7.1.3, RFC 9204 Section 7.1.3).
    #[inline]
    #[must_use]
    pub const fn with_never_indexed(mut self, never_indexed: bool) -> Self {
        self.never_indexed = never_indexed;
        self
    }

    /// Whether the field may never enter the table of any hop.
    #[inline]
    #[must_use]
    pub const fn is_never_indexed(&self) -> bool {
        self.never_indexed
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
