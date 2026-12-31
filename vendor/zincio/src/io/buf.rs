//! Buffer traits for async I/O operations.
//!
//! This module provides traits for working with buffers in async I/O:
//! - `IoBuf` and `IoBufMut`: traits for read/write buffers.
//! - `IoVectoredBuf` and `IoVectoredBufMut`: traits for vectored I/O buffers.
//!
//! # Buffer types
//!
//! `IoBuf` is implemented for:
//! - `Vec<u8>`
//! - `String`
//! - `&'static [u8]`
//! - `&'static str`
//! - `[u8; N]` for any size `N`
//! - `Box<[u8]>`
//!
//! `IoBufMut` is implemented for:
//! - `Vec<u8>`
//! - `[u8; N]` for any size `N`
//! - `Box<[u8]>`
//!
//! `IoVectoredBuf` and `IoVectoredBufMut` are implemented for a `Vec` of these buffers.
//!
//! # Examples
//!
//! ```ignore
//! use zincio::io::{AsyncRead, IoBufMut};
//!
//! async fn read_something<R: AsyncRead>(reader: &mut R) {
//!     let mut buf = vec![0u8; 1024];
//!     let (result, buf) = reader.read(buf).await;
//!     let bytes_read = result.unwrap_or(0);
//!     println!("Read {} bytes", bytes_read);
//! }
//! ```

use std::io::IoSlice;

/// Trait for read-only buffers.
///
/// This trait is implemented by types that can be used as buffers for
/// reading data in async I/O operations.
///
/// # Safety
///
/// An operation gives the pointer to the operating system, which can use it until the operation
/// drops or returns the buffer, also after the buffer has moved. Until then:
/// - `as_buf_ptr` is valid for reads of `buf_len` bytes, which are initialized, and lies in an
///   allocation that has `buf_capacity` bytes after it.
/// - If `would_box` returns `false`, the pointer stays valid when the buffer moves.
/// - The methods return the same values as long as nobody has changed the buffer, and nothing but
///   the operation changes its bytes.
///
/// ```compile_fail,E0200
/// struct Dangling;
/// impl zincio::io::IoBuf for Dangling {
///     fn as_buf_ptr(&self) -> *const u8 {
///         std::ptr::null()
///     }
///     fn buf_len(&self) -> usize {
///         1
///     }
///     fn buf_capacity(&self) -> usize {
///         1
///     }
/// }
/// ```
#[expect(
    unsafe_code,
    reason = "the system uses the memory after the call, so an implementation must keep a promise"
)]
pub unsafe trait IoBuf: Send + 'static {
    /// Returns a raw pointer to the inner buffer.
    fn as_buf_ptr(&self) -> *const u8;

    /// Returns the length of the initialized part of the buffer.
    fn buf_len(&self) -> usize;

    /// Returns the capacity of the buffer.
    fn buf_capacity(&self) -> usize;

    /// Returns whether the buffer would be heap-allocated if it were to be used as
    /// a `CompletionBuffer`.
    #[inline]
    fn would_box(&self) -> bool {
        true
    }
}

/// Trait for mutable buffers.
///
/// This trait extends `IoBuf` with mutable operations needed for writing.
///
/// A `String` is no such buffer, because what arrives may not be UTF-8:
///
/// ```compile_fail,E0277
/// fn read_into(_buffer: impl zincio::io::IoBufMut) {}
/// read_into(String::from("text"));
/// ```
///
/// # Safety
///
/// What [`IoBuf`] asks for `as_buf_ptr` holds for `as_buf_mut_ptr` too, which points to the same
/// place and is valid for writes of `buf_capacity` bytes. Any bytes are allowed there.
#[expect(
    unsafe_code,
    reason = "the system uses the memory after the call, so an implementation must keep a promise"
)]
pub unsafe trait IoBufMut: IoBuf {
    /// Returns a raw mutable pointer to the inner buffer.
    fn as_buf_mut_ptr(&mut self) -> *mut u8;

    /// Updates the length of the initialized part of the buffer.
    ///
    /// # Safety
    ///
    /// The caller must ensure that the given `len` does not exceed the capacity
    /// of the buffer, and that the elements up to `len` have been initialized.
    unsafe fn set_buf_init(&mut self, len: usize);
}

#[expect(
    unsafe_code,
    reason = "the operations need a promise about the memory of the buffer"
)]
// SAFETY: a `Vec` has `len` initialized bytes in an allocation that does not move with it.
unsafe impl IoBuf for Vec<u8> {
    #[inline]
    fn as_buf_ptr(&self) -> *const u8 {
        self.as_ptr()
    }

    #[inline]
    fn buf_len(&self) -> usize {
        self.len()
    }

    #[inline]
    fn buf_capacity(&self) -> usize {
        self.capacity()
    }

    #[inline]
    fn would_box(&self) -> bool {
        false
    }
}

#[expect(
    unsafe_code,
    reason = "the operations need a promise about the memory of the buffer"
)]
// SAFETY: as for `IoBuf`. The `Vec` owns the allocation, up to its capacity.
unsafe impl IoBufMut for Vec<u8> {
    #[inline]
    fn as_buf_mut_ptr(&mut self) -> *mut u8 {
        self.as_mut_ptr()
    }

    #[inline]
    unsafe fn set_buf_init(&mut self, len: usize) {
        // SAFETY: the caller initialized `len` bytes, which are within the capacity.
        unsafe { self.set_len(len) };
    }
}

#[expect(
    unsafe_code,
    reason = "the operations need a promise about the memory of the buffer"
)]
// SAFETY: a `String` has `len` initialized bytes in an allocation that does not move with it.
unsafe impl IoBuf for String {
    #[inline]
    fn as_buf_ptr(&self) -> *const u8 {
        self.as_ptr()
    }

    #[inline]
    fn buf_len(&self) -> usize {
        self.len()
    }

    #[inline]
    fn buf_capacity(&self) -> usize {
        self.capacity()
    }

    #[inline]
    fn would_box(&self) -> bool {
        false
    }
}

#[expect(
    unsafe_code,
    reason = "the operations need a promise about the memory of the buffer"
)]
// SAFETY: nothing changes or frees a `'static` slice.
unsafe impl IoBuf for &'static [u8] {
    #[inline]
    fn as_buf_ptr(&self) -> *const u8 {
        self.as_ptr()
    }

    #[inline]
    fn buf_len(&self) -> usize {
        self.len()
    }

    #[inline]
    fn buf_capacity(&self) -> usize {
        self.len()
    }

    #[inline]
    fn would_box(&self) -> bool {
        false
    }
}

#[expect(
    unsafe_code,
    reason = "the operations need a promise about the memory of the buffer"
)]
// SAFETY: nothing changes or frees a `'static` string.
unsafe impl IoBuf for &'static str {
    #[inline]
    fn as_buf_ptr(&self) -> *const u8 {
        self.as_bytes().as_ptr()
    }

    #[inline]
    fn buf_len(&self) -> usize {
        self.len()
    }

    #[inline]
    fn buf_capacity(&self) -> usize {
        self.len()
    }

    #[inline]
    fn would_box(&self) -> bool {
        false
    }
}

#[expect(
    unsafe_code,
    reason = "the operations need a promise about the memory of the buffer"
)]
// SAFETY: an array has `N` initialized bytes, and `would_box` says that they move with it.
unsafe impl<const N: usize> IoBuf for [u8; N] {
    #[inline]
    fn as_buf_ptr(&self) -> *const u8 {
        self.as_ptr()
    }

    #[inline]
    fn buf_len(&self) -> usize {
        N
    }

    #[inline]
    fn buf_capacity(&self) -> usize {
        N
    }

    #[inline]
    fn would_box(&self) -> bool {
        true
    }
}

#[expect(
    unsafe_code,
    reason = "the operations need a promise about the memory of the buffer"
)]
// SAFETY: as for `IoBuf`.
unsafe impl<const N: usize> IoBufMut for [u8; N] {
    #[inline]
    fn as_buf_mut_ptr(&mut self) -> *mut u8 {
        self.as_mut_ptr()
    }

    unsafe fn set_buf_init(&mut self, _len: usize) {}
}

#[expect(
    unsafe_code,
    reason = "the operations need a promise about the memory of the buffer"
)]
// SAFETY: a box has `len` initialized bytes in an allocation that does not move with it.
unsafe impl IoBuf for Box<[u8]> {
    #[inline]
    fn as_buf_ptr(&self) -> *const u8 {
        self.as_ptr()
    }

    #[inline]
    fn buf_len(&self) -> usize {
        self.len()
    }

    #[inline]
    fn buf_capacity(&self) -> usize {
        self.len()
    }

    #[inline]
    fn would_box(&self) -> bool {
        false
    }
}

#[expect(
    unsafe_code,
    reason = "the operations need a promise about the memory of the buffer"
)]
// SAFETY: as for `IoBuf`. The box owns the allocation.
unsafe impl IoBufMut for Box<[u8]> {
    #[inline]
    fn as_buf_mut_ptr(&mut self) -> *mut u8 {
        self.as_mut_ptr()
    }

    unsafe fn set_buf_init(&mut self, _len: usize) {}
}

/// A buffer wrapper with a cursor for tracking progress.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct IoBufWithCursor<I: IoBuf> {
    pub(crate) buf: I,
    pub(crate) cursor: usize,
}

impl<I: IoBuf> IoBufWithCursor<I> {
    /// Create a new `IoBufWithCursor` with the given buffer.
    #[inline]
    pub(crate) const fn new(buf: I) -> Self {
        Self { buf, cursor: 0 }
    }

    /// Advance the cursor by `n` bytes.
    ///
    /// # Panics
    /// Panics if there are fewer bytes after the cursor.
    #[inline]
    pub(crate) fn advance(&mut self, n: usize) {
        assert!(n <= self.buf_len(), "the cursor stays in the buffer");
        self.cursor += n;
    }

    /// Consume the wrapper and return the inner buffer.
    #[inline]
    pub(crate) fn into_inner(self) -> I {
        self.buf
    }
}

#[expect(
    unsafe_code,
    reason = "the operations need a promise about the memory of the buffer"
)]
// SAFETY: `advance` keeps the cursor within the initialized part of the buffer, and what is after
// the cursor is as valid as the whole.
unsafe impl<I: IoBuf> IoBuf for IoBufWithCursor<I> {
    #[inline]
    fn as_buf_ptr(&self) -> *const u8 {
        // SAFETY: the cursor is within the buffer.
        unsafe { self.buf.as_buf_ptr().add(self.cursor) }
    }

    #[inline]
    fn buf_len(&self) -> usize {
        self.buf.buf_len() - self.cursor
    }

    #[inline]
    fn buf_capacity(&self) -> usize {
        self.buf.buf_capacity() - self.cursor
    }

    #[inline]
    fn would_box(&self) -> bool {
        self.buf.would_box()
    }
}

#[expect(
    unsafe_code,
    reason = "the operations need a promise about the memory of the buffer"
)]
// SAFETY: as for `IoBuf`.
unsafe impl<I: IoBufMut> IoBufMut for IoBufWithCursor<I> {
    #[inline]
    fn as_buf_mut_ptr(&mut self) -> *mut u8 {
        // SAFETY: the cursor is within the buffer.
        unsafe { self.buf.as_buf_mut_ptr().add(self.cursor) }
    }

    unsafe fn set_buf_init(&mut self, len: usize) {
        // SAFETY: the bytes before the cursor are initialized, and the caller promises the same
        // for `len` bytes after it.
        unsafe { self.buf.set_buf_init(self.cursor + len) };
    }
}

/// A temporary buffer for polling operations.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct IoBufTemporaryPoll {
    ptr: *mut u8,
    len: usize,
}

impl IoBufTemporaryPoll {
    /// Create a new `IoBufTemporaryPoll` with the given pointer and length.
    ///
    /// # Safety
    ///
    /// Until this value is dropped, nothing else changes the `len` bytes at `ptr`. They are
    /// initialized and valid for reads, or valid for writes if the value is only read into.
    #[inline]
    #[expect(
        unsafe_code,
        reason = "the caller must keep the memory valid without a lifetime"
    )]
    pub(crate) const unsafe fn new(ptr: *mut u8, len: usize) -> Self {
        Self { ptr, len }
    }
}

#[expect(
    unsafe_code,
    reason = "the operations need a promise about the memory of the buffer"
)]
// SAFETY: the caller of `new` promises it.
unsafe impl IoBuf for IoBufTemporaryPoll {
    #[inline]
    fn as_buf_ptr(&self) -> *const u8 {
        self.ptr.cast_const()
    }

    #[inline]
    fn buf_len(&self) -> usize {
        self.len
    }

    #[inline]
    fn buf_capacity(&self) -> usize {
        self.len
    }

    #[inline]
    fn would_box(&self) -> bool {
        false
    }
}

#[expect(
    unsafe_code,
    reason = "the operations need a promise about the memory of the buffer"
)]
// SAFETY: the caller of `new` promises it.
unsafe impl IoBufMut for IoBufTemporaryPoll {
    #[inline]
    fn as_buf_mut_ptr(&mut self) -> *mut u8 {
        self.ptr
    }

    #[inline]
    unsafe fn set_buf_init(&mut self, _len: usize) {}
}

#[expect(
    unsafe_code,
    reason = "a raw pointer is not `Send`, but the caller vouches for its memory"
)]
// SAFETY: the pointer is only used by the operation, wherever that is.
unsafe impl Send for IoBufTemporaryPoll {}

/// A single I/O vector entry.
pub struct IoVec {
    /// Pointer to the data.
    pub ptr: *mut u8,
    /// Length of the data.
    pub len: usize,
}

/// Trait for vectored read buffers.
///
/// # Safety
///
/// Every entry of `as_iovecs` is valid for reads of its `len` initialized bytes until the
/// operation drops or returns the buffers, also after they have moved. Nothing but the operation
/// changes these bytes until then.
#[expect(
    unsafe_code,
    reason = "the system uses the memory after the call, so an implementation must keep a promise"
)]
pub unsafe trait IoVectoredBuf: 'static {
    /// Returns where the buffers are.
    fn as_iovecs(&self) -> Box<[IoVec]>;

    /// Returns `true` if the vectored buffer is empty.
    #[inline]
    fn is_empty(&self) -> bool {
        self.as_iovecs().is_empty()
    }
}

/// Trait for vectored write buffers.
///
/// # Safety
///
/// What [`IoVectoredBuf`] asks holds for the entries of `as_iovecs_mut`, which are valid for
/// writes too and do not overlap.
#[expect(
    unsafe_code,
    reason = "the system uses the memory after the call, so an implementation must keep a promise"
)]
pub unsafe trait IoVectoredBufMut: IoVectoredBuf {
    /// Returns where the buffers are, to write to them.
    fn as_iovecs_mut(&mut self) -> Box<[IoVec]>;
}

#[expect(
    unsafe_code,
    reason = "the operations need a promise about the memory of the buffer"
)]
// SAFETY: the buffers are in the allocation of the `Vec`, so a pointer stays valid when the `Vec`
// moves, even if it points into the buffer itself. For the rest, `IoBuf` promises the same.
unsafe impl<B: IoBuf> IoVectoredBuf for Vec<B> {
    #[inline]
    fn as_iovecs(&self) -> Box<[IoVec]> {
        self.iter()
            .map(|buf| IoVec {
                ptr: buf.as_buf_ptr().cast_mut(),
                len: buf.buf_len(),
            })
            .collect()
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.is_empty()
    }
}

#[expect(
    unsafe_code,
    reason = "the operations need a promise about the memory of the buffer"
)]
// SAFETY: as for `IoVectoredBuf`. The pointers come from `as_buf_mut_ptr`.
unsafe impl<B: IoBufMut> IoVectoredBufMut for Vec<B> {
    #[inline]
    fn as_iovecs_mut(&mut self) -> Box<[IoVec]> {
        self.iter_mut()
            .map(|buf| IoVec {
                ptr: buf.as_buf_mut_ptr(),
                len: buf.buf_len(),
            })
            .collect()
    }
}

/// A temporary vectored buffer for polling operations.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct IoVectoredBufTemporaryPoll {
    pub(crate) iovecs: Vec<(*mut u8, usize)>,
}

impl IoVectoredBufTemporaryPoll {
    /// Create a new `IoVectoredBufTemporaryPoll` from immutable slices.
    ///
    /// # Safety
    ///
    /// The slices outlive this value; it is only read.
    #[inline]
    #[expect(
        unsafe_code,
        reason = "the caller must keep the memory valid without a lifetime"
    )]
    pub(crate) unsafe fn new(iovecs: &[IoSlice<'_>]) -> Self {
        let iovecs = iovecs
            .iter()
            .map(|iovec| (iovec.as_ptr().cast_mut(), iovec.len()))
            .collect();
        Self { iovecs }
    }
}

#[expect(
    unsafe_code,
    reason = "the operations need a promise about the memory of the buffer"
)]
// SAFETY: the caller of `new` promises it.
unsafe impl IoVectoredBuf for IoVectoredBufTemporaryPoll {
    #[inline]
    fn as_iovecs(&self) -> Box<[IoVec]> {
        self.iovecs
            .iter()
            .map(|&(ptr, len)| IoVec { ptr, len })
            .collect()
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.iovecs.is_empty()
    }
}

#[cfg(any(feature = "fs", feature = "process", feature = "stdio"))]
#[inline]
#[expect(unsafe_code, reason = "a buffer gives its memory as a pointer")]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn iobuf_to_slice(buf: &impl IoBuf) -> &[u8] {
    // SAFETY: `IoBuf` promises it, and the slice borrows the buffer.
    unsafe { std::slice::from_raw_parts(buf.as_buf_ptr(), buf.buf_len()) }
}

#[cfg(any(feature = "fs", feature = "process", feature = "stdio"))]
#[inline]
#[expect(unsafe_code, reason = "a buffer gives its memory as a pointer")]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn iobufmut_to_slice(buf: &mut impl IoBufMut) -> &mut [u8] {
    // SAFETY: `IoBufMut` promises it, and the slice borrows the buffer.
    unsafe { std::slice::from_raw_parts_mut(buf.as_buf_mut_ptr(), buf.buf_len()) }
}
