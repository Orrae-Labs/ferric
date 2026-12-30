use std::ffi::{c_int, c_uint};

use super::{CMsgHdr, MsgHdr, Payload};
use crate::num::{from_usize, to_usize};

pub(super) type Header = libc::msghdr;

/// The size of a value, in the type that the macros of libc take it in.
#[expect(
    clippy::cast_possible_truncation,
    reason = "the payloads are small structures, and `try_from` is not const"
)]
const fn size(payload: usize) -> c_uint {
    assert!(payload <= u16::MAX as usize);
    payload as c_uint
}

#[expect(unsafe_code, reason = "libc declares the macro as unsafe")]
pub(super) const fn space(payload: usize) -> usize {
    // SAFETY: the function only computes a length.
    let space = unsafe { libc::CMSG_SPACE(size(payload)) };
    space as usize
}

#[expect(unsafe_code, reason = "libc declares the macro as unsafe")]
pub(super) const fn len(payload: usize) -> usize {
    // SAFETY: the function only computes a length.
    let len = unsafe { libc::CMSG_LEN(size(payload)) };
    len as usize
}

// SAFETY: it has only integers, for which every pattern of bits is valid.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[expect(unsafe_code, reason = "the trait has a promise to keep")]
unsafe impl Payload for libc::in_pktinfo {}
// SAFETY: as above.
#[cfg(not(target_os = "linux"))]
#[expect(unsafe_code, reason = "the trait has a promise to keep")]
unsafe impl Payload for libc::in_addr {}
// SAFETY: as above.
#[expect(unsafe_code, reason = "the trait has a promise to keep")]
unsafe impl Payload for libc::in6_pktinfo {}

impl MsgHdr for libc::msghdr {
    type ControlMessage = libc::cmsghdr;

    #[expect(unsafe_code, reason = "libc declares the macro as unsafe")]
    fn first(&self) -> *mut Self::ControlMessage {
        // SAFETY: the function reads the length and the pointer from a valid header.
        unsafe { libc::CMSG_FIRSTHDR(self) }
    }

    #[expect(unsafe_code, reason = "libc declares the macro as unsafe")]
    unsafe fn next(&self, cmsg: *const Self::ControlMessage) -> *mut Self::ControlMessage {
        // SAFETY: `self` is a valid header, and the caller gives a valid `cmsg`.
        unsafe { libc::CMSG_NXTHDR(self, cmsg) }
    }

    fn set_control_len(&mut self, len: usize) {
        self.msg_controllen = from_usize(len);
        if len == 0 {
            // The BSD kernels refuse a pointer to a buffer that is too short
            // for one control message.
            self.msg_control = std::ptr::null_mut();
        }
    }

    fn control_len(&self) -> usize {
        to_usize(self.msg_controllen)
    }
}

impl CMsgHdr for libc::cmsghdr {
    #[expect(
        unsafe_code,
        reason = "the structure has private padding on some targets"
    )]
    fn new(level: c_int, ty: c_int, len: usize) -> Self {
        // SAFETY: the structure has only integers, for which zero is valid.
        let mut header: Self = unsafe { std::mem::zeroed() };
        header.cmsg_level = level;
        header.cmsg_type = ty;
        header.cmsg_len = from_usize(len);
        header
    }

    #[expect(unsafe_code, reason = "libc declares the macro as unsafe")]
    unsafe fn data(this: *const Self) -> *mut u8 {
        // SAFETY: the caller promises room for the header and its padding.
        unsafe { libc::CMSG_DATA(this) }
    }

    fn len(&self) -> usize {
        to_usize(self.cmsg_len)
    }
}
