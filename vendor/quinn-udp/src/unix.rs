use std::{
    ffi::c_int,
    io::{self, IoSliceMut},
    mem::MaybeUninit,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::unix::io::AsRawFd,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
};

use socket2::{SockAddr, SockAddrStorage, SockRef};

#[cfg(target_os = "linux")]
use super::gso_segment_size;
use super::{
    EcnCodepoint, RecvMeta, Transmit, UdpSockRef, cmsg,
    num::{from_usize, to_usize},
    send_error_log::SendErrorLog,
};

#[cfg(target_os = "freebsd")]
type IpTos = u8;
#[cfg(not(target_os = "freebsd"))]
type IpTos = c_int;

/// The state of a UDP socket that sends and receives with ECN and other specializations.
///
/// Unlike a standard UDP socket, this allows ECN bits to be read and written.
#[derive(Debug)]
pub struct UdpSocketState {
    send_error_log: SendErrorLog,
    max_gso_segments: AtomicUsize,
    gro_segments: usize,
    may_fragment: bool,

    /// Whether the system refuses `IP_TOS` in a control message, as Linux before 3.13 does
    tos_refused: AtomicBool,
}

impl UdpSocketState {
    /// Makes the socket non-blocking and turns on what it needs.
    ///
    /// # Errors
    ///
    /// Returns an error if the socket does not support a required option.
    pub fn new(socket: &UdpSockRef<'_>) -> io::Result<Self> {
        let socket = &socket.0;
        socket.set_nonblocking(true)?;

        let is_ipv4 = socket.local_addr()?.is_ipv4();

        // macOS does not support IP_RECVTOS on dual-stack sockets :(
        // older macos versions also don't have the flag and will error out if we don't ignore it
        if (is_ipv4 || !socket.only_v6()?)
            && let Err(error) =
                set_socket_option(&**socket, libc::IPPROTO_IP, libc::IP_RECVTOS, OPTION_ON)
        {
            tracing::debug!("Ignoring error setting IP_RECVTOS on socket: {error:?}");
        }

        // `true` if an option against fragmentation is not supported on the platform.
        let mut may_fragment = false;
        #[cfg(target_os = "linux")]
        {
            // opportunistically try to enable GRO. See gro::gro_segments().
            if let Err(error) =
                set_socket_option(&**socket, libc::SOL_UDP, libc::UDP_GRO, OPTION_ON)
            {
                tracing::debug!("Ignoring error setting UDP_GRO on socket: {error:?}");
            }

            // Forbid IPv4 fragmentation. Set even for IPv6 to account for IPv6 mapped IPv4 addresses.
            may_fragment |= !set_socket_option_supported(
                &**socket,
                libc::IPPROTO_IP,
                libc::IP_MTU_DISCOVER,
                libc::IP_PMTUDISC_PROBE,
            )?;

            if is_ipv4 {
                set_socket_option(&**socket, libc::IPPROTO_IP, libc::IP_PKTINFO, OPTION_ON)?;
            } else {
                may_fragment |= !set_socket_option_supported(
                    &**socket,
                    libc::IPPROTO_IPV6,
                    libc::IPV6_MTU_DISCOVER,
                    libc::IPV6_PMTUDISC_PROBE,
                )?;
            }
        }
        #[cfg(any(target_os = "freebsd", target_os = "macos"))]
        if is_ipv4 {
            may_fragment |= !set_socket_option_supported(
                &**socket,
                libc::IPPROTO_IP,
                libc::IP_DONTFRAG,
                OPTION_ON,
            )?;
            // IP_RECVDSTADDR == IP_SENDSRCADDR on FreeBSD
            // macOS uses only IP_RECVDSTADDR, no IP_SENDSRCADDR on macOS
            // macOS also supports IP_PKTINFO
            set_socket_option(&**socket, libc::IPPROTO_IP, libc::IP_RECVDSTADDR, OPTION_ON)?;
        }

        // Options standardized in RFC 3542
        if !is_ipv4 {
            set_socket_option(
                &**socket,
                libc::IPPROTO_IPV6,
                libc::IPV6_RECVPKTINFO,
                OPTION_ON,
            )?;
            set_socket_option(
                &**socket,
                libc::IPPROTO_IPV6,
                libc::IPV6_RECVTCLASS,
                OPTION_ON,
            )?;
            // Linux's IP_PMTUDISC_PROBE allows us to operate under interface MTU rather than the
            // kernel's path MTU guess, but actually disabling fragmentation requires this too. See
            // __ip6_append_data in ip6_output.c.
            may_fragment |= !set_socket_option_supported(
                &**socket,
                libc::IPPROTO_IPV6,
                libc::IPV6_DONTFRAG,
                OPTION_ON,
            )?;
        }

        Ok(Self {
            send_error_log: SendErrorLog::default(),
            max_gso_segments: AtomicUsize::new(gso::max_gso_segments()),
            gro_segments: gro::gro_segments(),
            may_fragment,
            tos_refused: AtomicBool::new(false),
        })
    }

    /// Sends a [`Transmit`] on the given socket.
    ///
    /// UDP transmission errors are considered non-fatal because higher-level protocols must
    /// employ retransmits and timeouts anyway in order to deal with UDP's unreliable nature.
    /// Thus, logging is most likely the only thing you can do with these errors.
    ///
    /// If you would like to handle these errors yourself, use [`UdpSocketState::try_send`]
    /// instead.
    ///
    /// # Errors
    ///
    /// This function will only ever return errors of kind [`io::ErrorKind::WouldBlock`].
    /// All other errors will be logged and converted to `Ok`.
    pub fn send(&self, socket: &UdpSockRef<'_>, transmit: &Transmit<'_>) -> io::Result<()> {
        match send(self, &socket.0, transmit) {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Err(error),
            // - EMSGSIZE is expected for MTU probes. Future work might be able to avoid
            //   these by automatically clamping the MTUD upper bound to the interface MTU.
            Err(error) if error.raw_os_error() != Some(libc::EMSGSIZE) => {
                self.send_error_log.report(&error, transmit);
                Ok(())
            }
            Ok(()) | Err(_) => Ok(()),
        }
    }

    /// Sends a [`Transmit`] on the given socket without any additional error handling.
    ///
    /// # Errors
    ///
    /// Returns the error of the system call.
    pub fn try_send(&self, socket: &UdpSockRef<'_>, transmit: &Transmit<'_>) -> io::Result<()> {
        send(self, &socket.0, transmit)
    }

    /// Receives datagrams, and returns how many of `bufs` and `meta` it filled.
    ///
    /// # Errors
    ///
    /// Returns the error of the system call.
    pub fn recv(
        &self,
        socket: &UdpSockRef<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> io::Result<usize> {
        recv(&socket.0, bufs, meta)
    }

    /// The maximum amount of segments which can be transmitted if a platform
    /// supports Generic Send Offload (GSO).
    ///
    /// This is 1 if the platform doesn't support GSO. Subject to change if errors are detected
    /// while using GSO.
    #[inline]
    pub fn max_gso_segments(&self) -> usize {
        self.max_gso_segments.load(Ordering::Relaxed)
    }

    /// The number of segments to read when GRO is enabled. Used as a factor to
    /// compute the receive buffer size.
    ///
    /// Returns 1 if the platform doesn't support GRO.
    #[inline]
    #[must_use]
    pub const fn gro_segments(&self) -> usize {
        self.gro_segments
    }

    /// Whether transmitted datagrams might get fragmented by the IP layer
    ///
    /// Returns `false` on targets which employ e.g. the `IPV6_DONTFRAG` socket option.
    #[inline]
    #[must_use]
    pub const fn may_fragment(&self) -> bool {
        self.may_fragment
    }
}

/// The source address to ask for. FreeBSD refuses one for IPv4 if the socket is bound to an
/// address.
#[cfg(target_os = "freebsd")]
fn source_address(socket: &SockRef<'_>, src_ip: Option<IpAddr>) -> io::Result<Option<IpAddr>> {
    let bound = socket.local_addr()?.as_socket_ipv4();
    let may_ask = bound.is_none_or(|bound| bound.ip().is_unspecified());
    Ok(src_ip.filter(|ip| may_ask || ip.is_ipv6()))
}

fn send(state: &UdpSocketState, socket: &SockRef<'_>, transmit: &Transmit<'_>) -> io::Result<()> {
    let result = send_message(state, socket, transmit);
    // Some network adapters and drivers do not support GSO. Unfortunately, Linux
    // offers no easy way for us to detect this short of an EIO or sometimes EINVAL
    // when we try to actually send datagrams using it.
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

/// Receives up to `BATCH_SIZE` datagrams with one system call.
#[cfg(not(target_os = "macos"))]
#[expect(
    unsafe_code,
    reason = "system call through libc, which has no safe wrapper"
)]
fn recv(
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
fn recv(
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
fn recv_single(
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

/// The room for the control messages of a datagram, which the assertion below checks for those that
/// are sent.
const CMSG_LEN: usize = 88;

const _: () = assert!(
    CMSG_LEN >= cmsg::space::<c_int>() + cmsg::space::<libc::in6_pktinfo>() + cmsg::space::<u16>(),
    "the control messages of a datagram would not fit"
);

/// A header without address, data and control messages
#[expect(
    unsafe_code,
    reason = "the structure has private padding on some targets"
)]
const fn empty_header() -> libc::msghdr {
    // SAFETY: the structure has only integers and pointers, for which zero is valid.
    unsafe { std::mem::zeroed() }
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
        let segment_size = u16::try_from(segment_size)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        encoder.push(libc::SOL_UDP, libc::UDP_SEGMENT, segment_size)?;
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

    // SAFETY: `msg_name` points to an initialized `SockAddrStorage`, in which the system wrote an
    // address of `msg_namelen` bytes.
    let addr = unsafe {
        let name = hdr.msg_name.cast::<SockAddrStorage>().read();
        SockAddr::new(name, hdr.msg_namelen)
    };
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

#[cfg(not(target_os = "macos"))]
// Chosen somewhat arbitrarily; might benefit from additional tuning.
pub(crate) const BATCH_SIZE: usize = 32;

#[cfg(target_os = "macos")]
pub(crate) const BATCH_SIZE: usize = 1;

/// A socket to try options on
#[cfg(target_os = "linux")]
fn probe_socket() -> io::Result<std::net::UdpSocket> {
    std::net::UdpSocket::bind("[::]:0")
        .or_else(|_| std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)))
}

#[cfg(target_os = "linux")]
mod gso {
    use std::{ffi::CStr, io, sync::LazyLock};

    use super::{probe_socket, set_socket_option};

    // Support for UDP GSO has been added to linux kernel in version 4.18
    // https://github.com/torvalds/linux/commit/cb586c63e3fc5b227c51fd8c4cb40b34d3750645
    const SUPPORTED_SINCE: KernelVersion = KernelVersion {
        version: 4,
        major_revision: 18,
    };

    /// `UDP_MAX_SEGMENTS` of the kernel, from `include/linux/udp.h`
    const UDP_MAX_SEGMENTS: usize = 64;

    /// Checks whether GSO support is available by checking the kernel version followed by setting
    /// the `UDP_SEGMENT` option on a socket
    pub(super) fn max_gso_segments() -> usize {
        // Any size will do, as the socket sends nothing.
        const GSO_SIZE: libc::c_int = 1500;

        if !*SUPPORTED_BY_CURRENT_KERNEL {
            return 1;
        }

        let Ok(socket) = probe_socket() else {
            return 1;
        };

        match set_socket_option(&socket, libc::SOL_UDP, libc::UDP_SEGMENT, GSO_SIZE) {
            Ok(()) => UDP_MAX_SEGMENTS,
            Err(error) => {
                tracing::debug!(
                    "failed to set `UDP_SEGMENT` socket option ({error}); setting `max_gso_segments = 1`"
                );

                1
            }
        }
    }

    // Avoid calling `supported_by_current_kernel` for each socket.
    static SUPPORTED_BY_CURRENT_KERNEL: LazyLock<bool> = LazyLock::new(supported_by_current_kernel);

    fn supported_by_current_kernel() -> bool {
        let kernel_version_string = match kernel_version_string() {
            Ok(kernel_version_string) => kernel_version_string,
            Err(error) => {
                tracing::warn!("GSO disabled: uname returned {error}");
                return false;
            }
        };

        let Some(kernel_version) = KernelVersion::parse(&kernel_version_string) else {
            tracing::warn!(
                "GSO disabled: failed to parse kernel version ({kernel_version_string})"
            );
            return false;
        };

        if kernel_version < SUPPORTED_SINCE {
            tracing::info!("GSO disabled: kernel too old ({kernel_version_string}); need 4.18+",);
            return false;
        }

        true
    }

    #[expect(
        unsafe_code,
        reason = "system call through libc, which has no safe wrapper"
    )]
    fn kernel_version_string() -> io::Result<String> {
        // SAFETY: the structure has only arrays of characters, for which zero is valid.
        let mut system: libc::utsname = unsafe { std::mem::zeroed() };
        // SAFETY: the pointer is valid for writes of the structure.
        if unsafe { libc::uname(&raw mut system) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the system ends the name with a zero byte in the array, which outlives the use.
        let release = unsafe { CStr::from_ptr(system.release.as_ptr()) };
        Ok(release.to_string_lossy().into_owned())
    }

    // https://www.linfo.org/kernel_version_numbering.html
    #[derive(Eq, PartialEq, Ord, PartialOrd, Debug)]
    struct KernelVersion {
        version: u8,
        major_revision: u8,
    }

    impl KernelVersion {
        fn parse(release: &str) -> Option<Self> {
            let mut numbers = release
                .split_once('-')
                .map_or(release, |(numbers, _build)| numbers)
                .split('.');

            let version = numbers.next()?.parse().ok()?;
            let major_revision = numbers.next()?.parse().ok()?;

            Some(Self {
                version,
                major_revision,
            })
        }
    }

    #[cfg(test)]
    mod test {
        use super::*;

        #[test]
        fn parse_current_kernel_version_release_string() {
            KernelVersion::parse(&kernel_version_string().unwrap()).unwrap();
        }

        #[test]
        fn parse_kernel_version_release_string() {
            // These are made up for the test
            assert_eq!(
                KernelVersion::parse("4.14"),
                Some(KernelVersion {
                    version: 4,
                    major_revision: 14
                })
            );
            assert_eq!(
                KernelVersion::parse("4.18"),
                Some(KernelVersion {
                    version: 4,
                    major_revision: 18
                })
            );
            // These were seen in the wild
            assert_eq!(
                KernelVersion::parse("4.14.186-27095505"),
                Some(KernelVersion {
                    version: 4,
                    major_revision: 14
                })
            );
            assert_eq!(
                KernelVersion::parse("6.8.0-59-generic"),
                Some(KernelVersion {
                    version: 6,
                    major_revision: 8
                })
            );
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod gso {
    pub(super) const fn max_gso_segments() -> usize {
        1
    }
}

#[cfg(target_os = "linux")]
mod gro {
    use super::{OPTION_ON, probe_socket, set_socket_option};

    /// `UDP_GRO_CNT_MAX` of the kernel, from `net/ipv4/udp_offload.c`
    ///
    /// The kernel cuts off what a buffer has no room for, so no lower number is safe.
    const UDP_GRO_CNT_MAX: usize = 64;

    pub(super) fn gro_segments() -> usize {
        let supported = probe_socket()
            .and_then(|socket| set_socket_option(&socket, libc::SOL_UDP, libc::UDP_GRO, OPTION_ON));
        if supported.is_ok() {
            UDP_GRO_CNT_MAX
        } else {
            1
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod gro {
    pub(super) const fn gro_segments() -> usize {
        1
    }
}

/// Returns whether the given socket option is supported on the current platform
///
/// Yields `Ok(true)` if the option was set successfully, `Ok(false)` if setting
/// the option raised an `ENOPROTOOPT` or `EOPNOTSUPP` error, and `Err` for any other error.
fn set_socket_option_supported(
    socket: &impl AsRawFd,
    level: c_int,
    name: c_int,
    value: c_int,
) -> io::Result<bool> {
    match set_socket_option(socket, level, name, value) {
        Ok(()) => Ok(true),
        Err(error)
            if matches!(
                error.raw_os_error(),
                Some(libc::ENOPROTOOPT | libc::EOPNOTSUPP)
            ) =>
        {
            Ok(false)
        }
        Err(error) => Err(error),
    }
}

#[expect(
    unsafe_code,
    reason = "system call through libc, which has no safe wrapper"
)]
fn set_socket_option(
    socket: &impl AsRawFd,
    level: c_int,
    name: c_int,
    value: c_int,
) -> io::Result<()> {
    // SAFETY: the pointer is valid for reads of the length given with it.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            level,
            name,
            (&raw const value).cast(),
            from_usize(size_of_val(&value)),
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

const OPTION_ON: c_int = 1;

#[cfg(test)]
mod tests {
    use std::{
        net::{SocketAddr, UdpSocket},
        os::{fd::AsFd, unix::net::UnixDatagram},
    };

    use super::*;

    type Receive = fn(&SockRef<'_>, &mut [IoSliceMut<'_>], &mut [RecvMeta]) -> io::Result<usize>;

    /// Receives with `receive` until there is no datagram left, and returns what each entry holds
    fn receive_all(socket: &impl AsFd, receive: Receive) -> Vec<Vec<u8>> {
        let mut received = Vec::new();
        loop {
            let mut buffers = [[0; 8]; BATCH_SIZE];
            let mut slices = buffers.each_mut().map(|buffer| IoSliceMut::new(buffer));
            let mut meta = [RecvMeta::default(); BATCH_SIZE];
            match receive(&SockRef::from(socket), &mut slices, &mut meta) {
                Ok(count) => {
                    let entries = buffers.iter().zip(&meta).take(count);
                    received.extend(entries.map(|(buffer, meta)| buffer[..meta.len].to_vec()));
                }
                Err(error) => {
                    assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
                    return received;
                }
            }
        }
    }

    // Requirement: a datagram that is longer than its buffer gives no data, as a part of a QUIC
    // packet is of no use, and does not affect the others.
    #[test]
    fn a_truncated_datagram_gives_no_data() {
        let receiver = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        receiver.set_nonblocking(true).unwrap();
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        for receive in [recv, recv_single] {
            for datagram in [&b"first"[..], &[0; 16], b"last"] {
                sender
                    .send_to(datagram, receiver.local_addr().unwrap())
                    .unwrap();
            }
            assert_eq!(
                receive_all(&receiver, receive),
                [&b"first"[..], b"", b"last"]
            );
        }
    }

    // Requirement: one datagram whose sender cannot be told must not fail the whole batch.
    #[test]
    fn a_datagram_without_an_ip_address_gives_no_data() {
        let (sender, receiver) = UnixDatagram::pair().unwrap();
        receiver.set_nonblocking(true).unwrap();
        for receive in [recv, recv_single] {
            sender.send(b"datagram").unwrap();
            assert_eq!(receive_all(&receiver, receive), [b""]);
        }
    }

    fn transmit(destination: SocketAddr) -> Transmit<'static> {
        Transmit {
            destination,
            ecn: Some(EcnCodepoint::Ect0),
            contents: b"datagram",
            segment_size: None,
            src_ip: None,
        }
    }

    // Requirement: an address that the system refuses to send to says nothing about the others,
    // which keep ECN and segmentation. Port 0 is one, and any packet can have it as its source.
    #[test]
    fn a_refused_address_turns_nothing_off() {
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let receiver = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let sender_state = UdpSocketState::new(&(&sender).into()).unwrap();
        let receiver_state = UdpSocketState::new(&(&receiver).into()).unwrap();
        receiver.set_nonblocking(false).unwrap();
        let max_gso_segments = sender_state.max_gso_segments();
        for segment_size in [None, Some(4)] {
            let refused = Transmit {
                segment_size,
                ..transmit((Ipv4Addr::LOCALHOST, 0).into())
            };
            sender_state
                .try_send(&(&sender).into(), &refused)
                .unwrap_err();
        }
        assert_eq!(sender_state.max_gso_segments(), max_gso_segments);

        sender_state
            .try_send(&(&sender).into(), &transmit(receiver.local_addr().unwrap()))
            .unwrap();
        let mut meta = [RecvMeta::default()];
        let mut buffer = [0; 64];
        receiver_state
            .recv(
                &(&receiver).into(),
                &mut [IoSliceMut::new(&mut buffer)],
                &mut meta,
            )
            .unwrap();
        assert_eq!(meta[0].ecn, Some(EcnCodepoint::Ect0));
    }

    // Requirement: if the system cannot split datagrams, they are sent one by one and none is lost.
    // Linux refuses to split into more than 128 datagrams.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_refused_segmentation_loses_no_datagram() {
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let receiver = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        receiver.set_nonblocking(true).unwrap();
        let state = UdpSocketState::new(&(&sender).into()).unwrap();
        let contents: [u8; 150] = std::array::from_fn(|index| u8::try_from(index).unwrap());
        let segmented = Transmit {
            contents: &contents,
            segment_size: Some(1),
            ..transmit(receiver.local_addr().unwrap())
        };
        state.try_send(&(&sender).into(), &segmented).unwrap();
        assert_eq!(state.max_gso_segments(), 1);
        assert_eq!(receive_all(&receiver, recv).concat(), contents);
    }
}
