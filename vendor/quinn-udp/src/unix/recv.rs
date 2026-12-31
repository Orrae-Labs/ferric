use std::{
    ffi::c_int,
    io::{self, IoSliceMut},
    mem::MaybeUninit,
    net::{Ipv4Addr, Ipv6Addr},
    os::unix::io::AsRawFd,
};

use socket2::{SockAddr, SockAddrStorage, SockRef};

#[cfg(not(target_os = "macos"))]
use super::BATCH_SIZE;
use super::{CMSG_LEN, empty_header};
use crate::{
    EcnCodepoint, RecvMeta, cmsg,
    num::{from_usize, to_usize},
};

/// Receives up to `BATCH_SIZE` datagrams with one system call.
#[cfg(not(target_os = "macos"))]
#[expect(
    unsafe_code,
    reason = "system call through libc, which has no safe wrapper"
)]
pub(super) fn recv(
    socket: &SockRef<'_>,
    bufs: &mut [IoSliceMut<'_>],
    meta: &mut [RecvMeta],
) -> io::Result<usize> {
    let mut names = [const { MaybeUninit::<SockAddrStorage>::uninit() }; BATCH_SIZE];
    let mut controls = [cmsg::Aligned(MaybeUninit::<[u8; CMSG_LEN]>::uninit()); BATCH_SIZE];
    let mut hdrs = [libc::mmsghdr {
        msg_hdr: empty_header(),
        msg_len: 0,
    }; BATCH_SIZE];
    let max_msg_count = bufs.len().min(meta.len()).min(BATCH_SIZE);
    for (((hdr, buf), name), ctrl) in hdrs.iter_mut().zip(bufs).zip(&mut names).zip(&mut controls) {
        prepare_recv(
            buf,
            name.write(SockAddrStorage::zeroed()),
            ctrl,
            &mut hdr.msg_hdr,
        );
    }
    let msg_count = loop {
        // SAFETY: there are at least `max_msg_count` headers. Each of the first `max_msg_count`
        // has only pointers to its buffer, address and control messages, which outlive the call,
        // each with its length. A timeout may be null.
        let received = unsafe {
            libc::recvmmsg(
                socket.as_raw_fd(),
                hdrs.as_mut_ptr(),
                from_usize(max_msg_count),
                0,
                std::ptr::null_mut(),
            )
        };
        if received >= 0 {
            break to_usize(received);
        }

        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    };
    for (meta, hdr) in meta.iter_mut().zip(&hdrs).take(msg_count) {
        // SAFETY: the system filled the first `msg_count` headers, whose buffers still exist.
        *meta = unsafe { decode_recv(&hdr.msg_hdr, to_usize(hdr.msg_len)) };
    }
    Ok(msg_count)
}

#[cfg(target_os = "macos")]
pub(super) fn recv(
    socket: &SockRef<'_>,
    bufs: &mut [IoSliceMut<'_>],
    meta: &mut [RecvMeta],
) -> io::Result<usize> {
    recv_single(socket, bufs, meta)
}

/// Receives one datagram.
#[cfg(any(test, target_os = "macos"))]
#[expect(
    unsafe_code,
    reason = "system call through libc, which has no safe wrapper"
)]
pub(super) fn recv_single(
    socket: &SockRef<'_>,
    bufs: &mut [IoSliceMut<'_>],
    meta: &mut [RecvMeta],
) -> io::Result<usize> {
    let (Some(buf), Some(meta)) = (bufs.first_mut(), meta.first_mut()) else {
        return Ok(0);
    };
    let mut name = SockAddrStorage::zeroed();
    let mut ctrl = cmsg::Aligned(MaybeUninit::<[u8; CMSG_LEN]>::uninit());
    let mut hdr = empty_header();
    prepare_recv(buf, &mut name, &mut ctrl, &mut hdr);
    let len = loop {
        // SAFETY: the header has only pointers to the buffer, the address and the control
        // messages, which outlive the call, each with its length.
        let received = unsafe { libc::recvmsg(socket.as_raw_fd(), &raw mut hdr, 0) };
        if received >= 0 {
            break to_usize(received);
        }

        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    };
    // SAFETY: the system filled the header, whose buffers still exist.
    *meta = unsafe { decode_recv(&hdr, len) };
    Ok(1)
}

/// Points `hdr` to the places for a datagram, its sender and its control messages.
fn prepare_recv(
    buf: &mut IoSliceMut<'_>,
    name: &mut SockAddrStorage,
    ctrl: &mut cmsg::Aligned<MaybeUninit<[u8; CMSG_LEN]>>,
    hdr: &mut libc::msghdr,
) {
    hdr.msg_namelen = name.size_of();
    hdr.msg_name = std::ptr::from_mut(name).cast();
    // `IoSliceMut` has the layout of `iovec`, as its documentation promises.
    hdr.msg_iov = std::ptr::from_mut(buf).cast();
    hdr.msg_iovlen = 1;
    hdr.msg_control = ctrl.0.as_mut_ptr().cast();
    hdr.msg_controllen = from_usize(CMSG_LEN);
    hdr.msg_flags = 0;
}

/// Reads what the system wrote about a datagram of `len` bytes.
///
/// The result has the length 0 if the datagram was cut, as its buffer is too short, or if the
/// sender has no IP address.
///
/// # Safety
///
/// `hdr` must come from `prepare_recv` with an initialized `name`, and the system must have filled
/// it since. The address and the control messages behind its pointers must still exist.
#[expect(
    unsafe_code,
    reason = "the results are behind the pointers of a native header"
)]
unsafe fn decode_recv(hdr: &libc::msghdr, len: usize) -> RecvMeta {
    let mut ecn_bits = 0;
    let mut dst_ip = None;
    #[cfg(target_os = "linux")]
    let mut stride = len;
    #[cfg(not(target_os = "linux"))]
    let stride = len;

    // SAFETY: the caller promises that the system wrote the control messages.
    for message in unsafe { cmsg::Iter::new(hdr) } {
        match (message.header.cmsg_level, message.header.cmsg_type) {
            // FreeBSD uses IP_RECVTOS here, and we can be liberal because cmsgs are opt-in.
            (libc::IPPROTO_IP, libc::IP_TOS | libc::IP_RECVTOS) => {
                ecn_bits = message.decode::<u8>().unwrap_or(0);
            }
            (libc::IPPROTO_IPV6, libc::IPV6_TCLASS) => {
                // Some versions of macOS send one byte in place of an integer.
                // https://bugreport.apple.com/web/?problemID=48761855
                let [_, .., low] = message
                    .decode::<c_int>()
                    .or_else(|| message.decode::<u8>().map(c_int::from))
                    .unwrap_or(0)
                    .to_be_bytes();
                ecn_bits = low;
            }
            #[cfg(target_os = "linux")]
            (libc::IPPROTO_IP, libc::IP_PKTINFO) => {
                dst_ip = message
                    .decode::<libc::in_pktinfo>()
                    .map(|info| Ipv4Addr::from(info.ipi_addr.s_addr.to_ne_bytes()).into());
            }
            #[cfg(any(target_os = "freebsd", target_os = "macos"))]
            (libc::IPPROTO_IP, libc::IP_RECVDSTADDR) => {
                dst_ip = message
                    .decode::<libc::in_addr>()
                    .map(|addr| Ipv4Addr::from(addr.s_addr.to_ne_bytes()).into());
            }
            (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO) => {
                dst_ip = message
                    .decode::<libc::in6_pktinfo>()
                    .map(|info| Ipv6Addr::from(info.ipi6_addr.s6_addr).into());
            }
            #[cfg(target_os = "linux")]
            (libc::SOL_UDP, libc::UDP_GRO) => {
                stride = message
                    .decode::<c_int>()
                    .map(to_usize)
                    .filter(|stride| *stride > 0)
                    .unwrap_or(len);
            }
            _ => {}
        }
    }

    // SAFETY: `msg_name` points to an initialized `SockAddrStorage`.
    let name = unsafe { hdr.msg_name.cast::<SockAddrStorage>().read() };
    // SAFETY: the system wrote an address of `msg_namelen` bytes to it.
    let addr = unsafe { SockAddr::new(name, hdr.msg_namelen) };
    addr.as_socket()
        .filter(|_| hdr.msg_flags & libc::MSG_TRUNC == 0)
        .map_or_else(RecvMeta::default, |addr| RecvMeta {
            len,
            stride,
            addr,
            ecn: EcnCodepoint::from_bits(ecn_bits),
            dst_ip,
        })
}
