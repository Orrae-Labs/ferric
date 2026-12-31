use std::{ffi::c_int, ptr};

use windows_sys::Win32::Networking::WinSock;

use super::{CMsgHdr, MsgHdr, Payload};
use crate::num::{from_usize, to_usize};

pub(super) type Header = WinSock::WSAMSG;

// The functions for `WSAMSG` and `CMSGHDR` are based on C macros from
// https://github.com/microsoft/win32metadata/blob/main/generation/WinSDK/RecompiledIdlHeaders/shared/ws2def.h#L741
pub(super) const fn space(payload: usize) -> usize {
    align_data(size_of::<WinSock::CMSGHDR>() + align_header(payload))
}

pub(super) const fn len(payload: usize) -> usize {
    align_data(size_of::<WinSock::CMSGHDR>()) + payload
}

const fn align_header(length: usize) -> usize {
    length.next_multiple_of(align_of::<WinSock::CMSGHDR>())
}

const fn align_data(length: usize) -> usize {
    length.next_multiple_of(align_of::<usize>())
}

#[expect(unsafe_code, reason = "the trait has a promise to keep")]
// SAFETY: it has only integers, for which every pattern of bits is valid.
unsafe impl Payload for WinSock::IN_PKTINFO {}
#[expect(unsafe_code, reason = "the trait has a promise to keep")]
// SAFETY: as above.
unsafe impl Payload for WinSock::IN6_PKTINFO {}

// https://learn.microsoft.com/en-us/windows/win32/api/ws2def/ns-ws2def-wsamsg
// https://microsoft.github.io/windows-docs-rs/doc/windows/Win32/Networking/WinSock/struct.WSAMSG.html
impl MsgHdr for WinSock::WSAMSG {
    type ControlMessage = WinSock::CMSGHDR;

    fn first(&self) -> *mut Self::ControlMessage {
        if self.control_len() >= size_of::<WinSock::CMSGHDR>() {
            self.Control.buf.cast()
        } else {
            ptr::null_mut()
        }
    }

    #[expect(
        unsafe_code,
        reason = "the length is only reachable through the pointer"
    )]
    unsafe fn next(&self, cmsg: *const Self::ControlMessage) -> *mut Self::ControlMessage {
        // SAFETY: the caller gives a valid `cmsg`.
        let len = unsafe { (*cmsg).cmsg_len };
        if len < size_of::<WinSock::CMSGHDR>() {
            return ptr::null_mut();
        }
        let next = cmsg.cast_mut().wrapping_byte_add(align_header(len));
        let end = self.Control.buf.wrapping_add(self.control_len());
        if next.wrapping_add(1).addr() > end.addr() {
            ptr::null_mut()
        } else {
            next
        }
    }

    fn set_control_len(&mut self, len: usize) {
        self.Control.len = from_usize(len);
    }

    fn control_len(&self) -> usize {
        to_usize(self.Control.len)
    }
}

// https://learn.microsoft.com/en-us/windows/win32/api/ws2def/ns-ws2def-wsacmsghdr
// https://microsoft.github.io/windows-docs-rs/doc/windows/Win32/Networking/WinSock/struct.CMSGHDR.html
impl CMsgHdr for WinSock::CMSGHDR {
    fn new(level: c_int, ty: c_int, len: usize) -> Self {
        Self {
            cmsg_len: len,
            cmsg_level: level,
            cmsg_type: ty,
        }
    }

    #[expect(unsafe_code, reason = "the result is an offset from `this`")]
    unsafe fn data(this: *const Self) -> *mut u8 {
        // SAFETY: the caller promises room for the header and its padding.
        unsafe { this.byte_add(len(0)) }.cast_mut().cast()
    }

    fn len(&self) -> usize {
        self.cmsg_len
    }
}
