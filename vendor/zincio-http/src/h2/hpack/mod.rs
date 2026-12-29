//! HPACK (RFC 7541) header compression.
//!
//! Public surface: [`Decoder`], [`Encoder`], and [`Header`], re-exported at
//! [`crate::hpack`]. The shared primitives (Huffman coding, prefix integers)
//! live in the crate-level [`crate::hpack`] module, which QPACK also consumes.

pub(super) use crate::hpack::{huffman, integer};

pub(super) mod decode;
pub(super) mod encode;
pub(super) mod string;
pub(super) mod table;

pub(super) use crate::hpack::HpackError;
pub use decode::Decoder;
pub use encode::Encoder;
pub use table::Header;
