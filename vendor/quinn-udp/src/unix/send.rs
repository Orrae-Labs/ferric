use std::{ffi::c_int, io, net::IpAddr, os::unix::io::AsRawFd, sync::atomic::Ordering};

use socket2::{SockAddr, SockRef};

use super::{CMSG_LEN, UdpSocketState, empty_header};
use crate::{Transmit, cmsg, num::from_usize};
#[cfg(target_os = "linux")]
use crate::{gso_segment_size, num::checked_from_usize};

#[cfg(target_os = "freebsd")]
type IpTos = u8;
#[cfg(not(target_os = "freebsd"))]
type IpTos = c_int;

/// The source address to ask for. FreeBSD refuses one for IPv4 if the socket is bound to an
/// address.
#[cfg(target_os = "freebsd")]
fn source_address(socket: &SockRef<'_>, src_ip: Option<IpAddr>) -> io::Result<Option<IpAddr>> {
    let bound = socket.local_addr()?.as_socket_ipv4();
    let may_ask = bound.is_none_or(|bound| bound.ip().is_unspecified());
    Ok(src_ip.filter(|ip| may_ask || ip.is_ipv6()))
}

pub(super) fn send(
    state: &UdpSocketState,
    socket: &SockRef<'_>,
    transmit: &Transmit<'_>,
) -> io::Result<()> {
    let result = send_message(state, socket, transmit);
    // Some network adapters and drivers do not support GSO, which Linux tells only by EIO or EINVAL
    // for a datagram that needs it.
    #[cfg(target_os = "linux")]
    if let Err(error) = &result
        && let Some(libc::EIO | libc::EINVAL) = error.raw_os_error()
        && let Some(segment_size) = gso_segment_size(transmit)
    {
        return send_segments(state, socket, transmit, segment_size);
    }
    result
}

/// Sends each datagram of `transmit` on its own, after the system refused to split it.
///
/// The system also refuses an address that it cannot send to, which says nothing about others. So
/// segmentation is turned off only if the first datagram gets out without it.
#[cfg(target_os = "linux")]
fn send_segments(
    state: &UdpSocketState,
    socket: &SockRef<'_>,
    transmit: &Transmit<'_>,
    segment_size: usize,
) -> io::Result<()> {
    let mut results = transmit.contents.chunks(segment_size).map(|contents| {
        let segment = Transmit {
            contents,
            segment_size: None,
            ..transmit.clone()
        };
        send_message(state, socket, &segment)
    });
    results.next().unwrap_or(Ok(()))?;
    if state.max_gso_segments.swap(1, Ordering::Relaxed) > 1 {
        tracing::info!("the system cannot split datagrams; halting segmentation offload");
    }
    // The first datagram is out, so the caller must not send all of them again. A later one that
    // fails is lost, as it can be on the network.
    results.for_each(drop);
    Ok(())
}

/// What to do with the ECN bits of a datagram for an IPv4 address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ipv4Ecn {
    Send,
    /// For a system that refuses `IP_TOS` in a control message.
    Omit,
}

/// Sends `transmit` with one message, and again without `IP_TOS` if the system refuses that.
fn send_message(
    state: &UdpSocketState,
    socket: &SockRef<'_>,
    transmit: &Transmit<'_>,
) -> io::Result<()> {
    let ipv4_ecn = if state.tos_refused.load(Ordering::Relaxed) {
        Ipv4Ecn::Omit
    } else {
        Ipv4Ecn::Send
    };
    let result = sendmsg(socket, transmit, ipv4_ecn);
    if let Err(error) = &result
        && error.raw_os_error() == Some(libc::EINVAL)
        && ipv4_ecn == Ipv4Ecn::Send
        && has_ipv4_destination(transmit)
    {
        sendmsg(socket, transmit, Ipv4Ecn::Omit)?;
        // It was not the address or anything else that the system refused.
        state.tos_refused.store(true, Ordering::Relaxed);
        return Ok(());
    }
    result
}

/// True for IPv4 or IPv4-Mapped IPv6
const fn has_ipv4_destination(transmit: &Transmit<'_>) -> bool {
    transmit.destination.ip().to_canonical().is_ipv4()
}

#[expect(
    unsafe_code,
    reason = "system call through libc, which has no safe wrapper"
)]
fn sendmsg(socket: &SockRef<'_>, transmit: &Transmit<'_>, ipv4_ecn: Ipv4Ecn) -> io::Result<()> {
    #[cfg(target_os = "freebsd")]
    let src_ip = source_address(socket, transmit.src_ip)?;
    #[cfg(not(target_os = "freebsd"))]
    let src_ip = transmit.src_ip;
    let destination = SockAddr::from(transmit.destination);
    let mut iovec = libc::iovec {
        // `sendmsg` only reads the buffer, but shares the type with `recvmsg`.
        iov_base: transmit.contents.as_ptr().cast_mut().cast(),
        iov_len: transmit.contents.len(),
    };
    let mut cmsgs = cmsg::Aligned([0; CMSG_LEN]);
    let mut hdr = empty_header();
    // As above, `sendmsg` only reads the address.
    hdr.msg_name = destination.as_ptr().cast_mut().cast();
    hdr.msg_namelen = destination.len();
    hdr.msg_iov = &raw mut iovec;
    hdr.msg_iovlen = 1;
    encode_cmsgs(&mut hdr, &mut cmsgs, transmit, src_ip, ipv4_ecn)?;

    loop {
        // SAFETY: the header has only pointers to `destination`, `iovec` with the contents of the
        // datagram, and `cmsgs`, which outlive the call, each with its length.
        let sent = unsafe { libc::sendmsg(socket.as_raw_fd(), &raw const hdr, 0) };
        if sent >= 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

/// Writes the control messages for `transmit` to `ctrl`, and points `hdr` to them.
#[expect(
    unsafe_code,
    reason = "`cmsg` works on the pointers in a native header"
)]
fn encode_cmsgs(
    hdr: &mut libc::msghdr,
    ctrl: &mut cmsg::Aligned<[u8; CMSG_LEN]>,
    transmit: &Transmit<'_>,
    src_ip: Option<IpAddr>,
    ipv4_ecn: Ipv4Ecn,
) -> io::Result<()> {
    hdr.msg_control = ctrl.0.as_mut_ptr().cast();
    hdr.msg_controllen = from_usize(CMSG_LEN);
    // SAFETY: the header points to `ctrl`, which is initialized, aligned and borrowed for longer
    // than the encoder, which this function drops.
    let mut encoder = unsafe { cmsg::Encoder::new(hdr) };

    let ecn = transmit.ecn.map_or(0, |codepoint| codepoint as u8);
    if has_ipv4_destination(transmit) {
        if ipv4_ecn == Ipv4Ecn::Send {
            encoder.push(libc::IPPROTO_IP, libc::IP_TOS, IpTos::from(ecn))?;
        }
    } else {
        encoder.push(libc::IPPROTO_IPV6, libc::IPV6_TCLASS, c_int::from(ecn))?;
    }

    #[cfg(target_os = "linux")]
    if let Some(segment_size) = gso_segment_size(transmit) {
        encoder.push(
            libc::SOL_UDP,
            libc::UDP_SEGMENT,
            checked_from_usize::<u16>(segment_size)?,
        )?;
    }

    match src_ip {
        // macOS ignores `IP_RECVDSTADDR` here.
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        Some(IpAddr::V4(v4)) => {
            let pktinfo = libc::in_pktinfo {
                ipi_ifindex: 0,
                ipi_spec_dst: libc::in_addr {
                    s_addr: u32::from_ne_bytes(v4.octets()),
                },
                ipi_addr: libc::in_addr { s_addr: 0 },
            };
            encoder.push(libc::IPPROTO_IP, libc::IP_PKTINFO, pktinfo)?;
        }
        #[cfg(target_os = "freebsd")]
        Some(IpAddr::V4(v4)) => {
            let addr = libc::in_addr {
                s_addr: u32::from_ne_bytes(v4.octets()),
            };
            encoder.push(libc::IPPROTO_IP, libc::IP_RECVDSTADDR, addr)?;
        }
        Some(IpAddr::V6(v6)) => {
            let pktinfo = libc::in6_pktinfo {
                ipi6_ifindex: 0,
                ipi6_addr: libc::in6_addr {
                    s6_addr: v6.octets(),
                },
            };
            encoder.push(libc::IPPROTO_IPV6, libc::IPV6_PKTINFO, pktinfo)?;
        }
        None => {}
    }
    Ok(())
}
