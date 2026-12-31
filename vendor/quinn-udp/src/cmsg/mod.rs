//! Writing and reading the control messages of `sendmsg` and `recvmsg`.

use std::{ffi::c_int, io, marker::PhantomData, ptr};

#[cfg(unix)]
#[path = "unix.rs"]
mod imp;

#[cfg(windows)]
#[path = "windows.rs"]
mod imp;

/// A buffer with the alignment of a control message header.
#[derive(Copy, Clone)]
#[repr(align(8))]
pub(crate) struct Aligned<T>(pub(crate) T);

const _: () = assert!(
    align_of::<<imp::Header as MsgHdr>::ControlMessage>() <= align_of::<Aligned<[u8; 0]>>(),
    "a control message buffer would be misaligned"
);

/// The bytes that a control message with a `T` takes in a buffer, padding included.
pub(crate) const fn space<T: Payload>() -> usize {
    imp::space(size_of::<T>())
}

/// A plain value that a control message can carry.
///
/// # Safety
///
/// Every pattern of bits must be a valid value of the type.
#[expect(
    unsafe_code,
    reason = "`Received::decode` relies on the promise of the implementer"
)]
pub(crate) unsafe trait Payload: Copy {}

#[expect(unsafe_code, reason = "the trait has a promise to keep")]
// SAFETY: every pattern of bits is an integer.
unsafe impl Payload for u8 {}
#[expect(unsafe_code, reason = "the trait has a promise to keep")]
// SAFETY: as above.
unsafe impl Payload for u16 {}
#[expect(unsafe_code, reason = "the trait has a promise to keep")]
// SAFETY: as above.
unsafe impl Payload for u32 {}
#[expect(unsafe_code, reason = "the trait has a promise to keep")]
// SAFETY: as above.
unsafe impl Payload for c_int {}

/// Appends control messages to the buffer of a native message header.
///
/// The header is ready for a system call once the `Encoder` is dropped, which sets the length of
/// what was written.
pub(crate) struct Encoder<'a, M: MsgHdr> {
    hdr: &'a mut M,
    /// Where the next control message goes, or null if there is no more room.
    next: *mut M::ControlMessage,
    len: usize,
}

impl<'a, M: MsgHdr> Encoder<'a, M> {
    /// # Safety
    /// - `hdr` must point to an initialized buffer for control messages, aligned for their header
    ///   and as long as `hdr` says. It must stay valid for reads and writes, through this pointer
    ///   alone, for as long as the `Encoder` lives.
    /// - The `Encoder` must be dropped before `hdr` is passed to a system call, and must not be
    ///   leaked.
    #[expect(
        unsafe_code,
        reason = "only the caller knows the buffer behind the pointer in `hdr`"
    )]
    pub(crate) unsafe fn new(hdr: &'a mut M) -> Self {
        Self {
            next: hdr.first(),
            hdr,
            len: 0,
        }
    }

    /// Appends a control message to the buffer.
    ///
    /// # Errors
    ///
    /// Returns an error if the buffer has no room for it.
    #[expect(
        unsafe_code,
        reason = "control messages have no safe interface for writing"
    )]
    pub(crate) fn push<T: Payload>(&mut self, level: c_int, ty: c_int, value: T) -> io::Result<()> {
        let end = self.len + space::<T>();
        if self.next.is_null() || end > self.hdr.control_len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the buffer for control messages is too small",
            ));
        }
        let header = M::ControlMessage::new(level, ty, imp::len(size_of::<T>()));
        // SAFETY: `next` is `len` bytes into the buffer and aligned for a header. The buffer has
        // room for `space`, which covers the header.
        unsafe { ptr::write(self.next, header) };
        // SAFETY: `next` points to the header written above, in a buffer with room for the value.
        let data = unsafe { M::ControlMessage::data(self.next) };
        // SAFETY: `space` also covers the value after the header, and the buffer has room for it.
        unsafe { data.cast::<T>().write_unaligned(value) };
        self.len = end;
        // SAFETY: `next` points to the control message written above.
        self.next = unsafe { self.hdr.next(self.next) };
        Ok(())
    }
}

impl<M: MsgHdr> Drop for Encoder<'_, M> {
    fn drop(&mut self) {
        self.hdr.set_control_len(self.len);
    }
}

/// A control message that the system wrote.
pub(crate) struct Received<'a, C> {
    pub(crate) header: C,
    data: *const u8,
    buffer: PhantomData<&'a [u8]>,
}

impl<C: CMsgHdr> Received<'_, C> {
    /// The value of the message, or `None` if the message is too short for a `T`.
    pub(crate) fn decode<T: Payload>(&self) -> Option<T> {
        if self.header.len() < imp::len(size_of::<T>()) {
            return None;
        }
        #[expect(
            unsafe_code,
            reason = "the payload is only reachable through a pointer"
        )]
        // SAFETY: the system wrote as many bytes after the header as its length says, which is
        // enough for a `T`, and every pattern of bits is a valid `T`.
        let value = unsafe { self.data.cast::<T>().read_unaligned() };
        Some(value)
    }
}

/// The control messages that a system call wrote to the buffer of a native message header.
pub(crate) struct Iter<'a, M: MsgHdr> {
    hdr: &'a M,
    next: *const M::ControlMessage,
}

impl<'a, M: MsgHdr> Iter<'a, M> {
    /// # Safety
    ///
    /// `hdr` must point to a buffer that stays valid for reads for `'a`, to which the system wrote
    /// as many bytes of control messages as `hdr` says.
    #[expect(
        unsafe_code,
        reason = "only the caller knows the buffer behind the pointer in `hdr`"
    )]
    pub(crate) unsafe fn new(hdr: &'a M) -> Self {
        Self {
            hdr,
            next: hdr.first(),
        }
    }
}

impl<'a, M: MsgHdr> Iterator for Iter<'a, M> {
    type Item = Received<'a, M::ControlMessage>;

    #[expect(
        unsafe_code,
        reason = "control messages have no safe interface for reading"
    )]
    fn next(&mut self) -> Option<Self::Item> {
        let current = self.next;
        if current.is_null() {
            return None;
        }
        // SAFETY: a pointer from `first` or `next` that is not null points to a control message in
        // the buffer, which `new` asks to be valid and written by the system.
        self.next = unsafe { self.hdr.next(current) };
        // SAFETY: as above, `current` points to an initialized control message.
        let header = unsafe { *current };
        // SAFETY: as above.
        let data = unsafe { M::ControlMessage::data(current) };
        Some(Received {
            header,
            data,
            buffer: PhantomData,
        })
    }
}

/// A native message header, which points to a buffer with control messages.
pub(crate) trait MsgHdr {
    type ControlMessage: CMsgHdr;

    /// The place of the first control message, or null if the buffer is too short for one.
    fn first(&self) -> *mut Self::ControlMessage;

    /// The place of the control message after `cmsg`, or null if there is no room for one.
    ///
    /// # Safety
    ///
    /// `cmsg` must come from `first` or `next` and point to an initialized control message in the
    /// buffer.
    #[expect(unsafe_code, reason = "the implementations read through `cmsg`")]
    unsafe fn next(&self, cmsg: *const Self::ControlMessage) -> *mut Self::ControlMessage;

    /// Sets the number of bytes of control messages in the buffer.
    ///
    /// This is the last step of writing: [`control_len`](Self::control_len) no longer tells the
    /// size of the buffer after it.
    fn set_control_len(&mut self, len: usize);

    fn control_len(&self) -> usize;
}

/// The native header of a control message.
pub(crate) trait CMsgHdr: Copy {
    /// `len` counts the header and the value, without padding at the end.
    fn new(level: c_int, ty: c_int, len: usize) -> Self;

    /// The place of the value of the message.
    ///
    /// # Safety
    ///
    /// `this` must point into a buffer that has room for the header and the padding after it.
    #[expect(unsafe_code, reason = "the result is an offset from `this`")]
    unsafe fn data(this: *const Self) -> *mut u8;

    fn len(&self) -> usize;
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn header(buffer: &mut [u8]) -> libc::msghdr {
        #[expect(unsafe_code, reason = "a header has private fields on some systems")]
        // SAFETY: zeros are valid for a header, whose fields are integers and pointers.
        let mut header: libc::msghdr = unsafe { std::mem::zeroed() };
        header.msg_control = buffer.as_mut_ptr().cast();
        header.set_control_len(buffer.len());
        header
    }

    // Requirement: what is written to a buffer comes out again, also if the types have different
    // sizes, and a message that does not fit is refused and leaves the others alone.
    #[test]
    #[expect(unsafe_code, reason = "the header points to the buffer")]
    fn written_messages_can_be_read() {
        let mut buffer = Aligned([0; 64]);
        let mut header = header(&mut buffer.0);
        // SAFETY: the header points to `buffer`, which is initialized, aligned and outlives both.
        let mut encoder = unsafe { Encoder::new(&mut header) };
        encoder.push(1, 2, 3u8).unwrap();
        encoder.push(4, 5, 6_000_000u32).unwrap();
        while encoder.push(7, 8, 9u16).is_ok() {}
        drop(encoder);

        // SAFETY: as above; the encoder wrote the messages.
        let mut messages = unsafe { Iter::new(&header) };
        let first = messages.next().unwrap();
        assert_eq!((first.header.cmsg_level, first.header.cmsg_type), (1, 2));
        assert_eq!(first.decode::<u8>(), Some(3));
        assert_eq!(first.decode::<u32>(), None);
        assert_eq!(messages.next().unwrap().decode::<u32>(), Some(6_000_000));
        for message in messages {
            assert_eq!(message.decode::<u16>(), Some(9));
        }
    }
}
