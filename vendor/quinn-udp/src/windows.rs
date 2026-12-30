use std::{
    ffi::c_int,
    io::{self, IoSliceMut},
    mem::MaybeUninit,
    net::{IpAddr, Ipv4Addr},
    os::windows::io::AsRawSocket,
    ptr,
    sync::LazyLock,
};

use socket2::{SockAddr, SockAddrStorage};
use windows_sys::Win32::{Networking::WinSock, System::IO::OVERLAPPED};

use crate::{
    EcnCodepoint, RecvMeta, Transmit, UdpSockRef, cmsg, gso_segment_size,
    num::{checked_from_usize, from_usize, to_usize},
    send_error_log::SendErrorLog,
};

/// QUIC-friendly UDP socket for Windows
///
/// Unlike a standard Windows UDP socket, this allows ECN bits to be read and written.
#[derive(Debug)]
pub struct UdpSocketState {
    send_error_log: SendErrorLog,
    recv_msg: RecvMsg,
}

/// The type of `WSARecvMsg`
type RecvMsg = unsafe extern "system" fn(
    WinSock::SOCKET,
    *mut WinSock::WSAMSG,
    *mut u32,
    *mut OVERLAPPED,
    WinSock::LPWSAOVERLAPPED_COMPLETION_ROUTINE,
) -> i32;

impl UdpSocketState {
    /// Makes the socket non-blocking and turns on what it needs.
    ///
    /// # Errors
    ///
    /// Returns an error if the socket does not support a required option.
    pub fn new(socket: &UdpSockRef<'_>) -> io::Result<Self> {
        let socket = &socket.0;
        socket.set_nonblocking(true)?;
        let addr = socket.local_addr()?;
        let is_ipv6 = addr.is_ipv6();
        let is_ipv4 = addr.is_ipv4() || !socket.only_v6()?;

        if is_ipv4 {
            for option in [
                WinSock::IP_DONTFRAGMENT,
                WinSock::IP_PKTINFO,
                WinSock::IP_RECVECN,
            ] {
                set_socket_option(&**socket, WinSock::IPPROTO_IP, option, OPTION_ON)?;
            }
        }

        if is_ipv6 {
            for option in [
                WinSock::IPV6_DONTFRAG,
                WinSock::IPV6_PKTINFO,
                WinSock::IPV6_RECVECN,
            ] {
                set_socket_option(&**socket, WinSock::IPPROTO_IPV6, option, OPTION_ON)?;
            }
        }

        Ok(Self {
            send_error_log: SendErrorLog::default(),
            recv_msg: recvmsg_pointer(&**socket)?,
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
        match send(socket, transmit) {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Err(error),
            // This is expected for MTU probes.
            Err(error) if error.raw_os_error() != Some(WinSock::WSAEMSGSIZE) => {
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
        send(socket, transmit)
    }

    /// Receives datagrams, and returns how many of `bufs` and `meta` it filled.
    ///
    /// # Errors
    ///
    /// Returns the error of the system call.
    #[expect(
        unsafe_code,
        reason = "system call through windows-sys, which has no safe wrapper"
    )]
    pub fn recv(
        &self,
        socket: &UdpSockRef<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> io::Result<usize> {
        let (Some(buf), Some(meta)) = (bufs.first_mut(), meta.first_mut()) else {
            return Ok(0);
        };

        // we cannot use [`socket2::MsgHdrMut`] as we do not have access to inner field which holds the WSAMSG
        let mut ctrl_buf = cmsg::Aligned(MaybeUninit::<[u8; CMSG_LEN]>::uninit());
        let mut source = SockAddrStorage::zeroed();
        let mut data = WinSock::WSABUF {
            buf: buf.as_mut_ptr(),
            len: from_usize(buf.len()),
        };
        let mut wsa_msg = WinSock::WSAMSG {
            name: (&raw mut source).cast(),
            namelen: source.size_of(),
            lpBuffers: &raw mut data,
            Control: WinSock::WSABUF {
                buf: ctrl_buf.0.as_mut_ptr().cast(),
                len: from_usize(CMSG_LEN),
            },
            dwBufferCount: 1,
            dwFlags: 0,
        };

        let mut len = 0;
        // SAFETY: the message has only pointers to the address, the buffer and the control
        // messages, which outlive the call, each with its length. The last two may be null.
        let result = unsafe {
            (self.recv_msg)(
                raw_socket(&*socket.0),
                &raw mut wsa_msg,
                &raw mut len,
                ptr::null_mut(),
                None,
            )
        };
        if result == WinSock::SOCKET_ERROR {
            let error = io::Error::last_os_error();
            return match error.raw_os_error() {
                // The datagram is longer than the buffer, or the system passes on an ICMP message
                // about one that was sent before. Neither says anything about the socket.
                Some(WinSock::WSAEMSGSIZE | WinSock::WSAECONNRESET | WinSock::WSAENETRESET) => {
                    *meta = RecvMeta::default();
                    Ok(1)
                }
                _ => Err(error),
            };
        }

        // SAFETY: the system wrote an address of `namelen` bytes to the storage.
        let addr = unsafe { SockAddr::new(source, wsa_msg.namelen) };

        // Decode control messages (PKTINFO and ECN)
        let mut ecn_bits = 0;
        let mut dst_ip = None;
        let mut stride = len;

        // SAFETY: the system wrote the control messages to `ctrl_buf`, which still exists.
        for message in unsafe { cmsg::Iter::new(&wsa_msg) } {
            const UDP_COALESCED_INFO: i32 = WinSock::UDP_COALESCED_INFO.cast_signed();
            // [header (len)][data][padding(len + sizeof(data))] -> [header][data][padding]
            match (message.header.cmsg_level, message.header.cmsg_type) {
                (WinSock::IPPROTO_IP, WinSock::IP_PKTINFO) => {
                    dst_ip = message.decode::<WinSock::IN_PKTINFO>().map(|info| {
                        // SAFETY: every pattern of bits is valid for each field of the union.
                        let address = unsafe { info.ipi_addr.S_un.S_addr };
                        Ipv4Addr::from(address.to_ne_bytes()).into()
                    });
                }
                (WinSock::IPPROTO_IPV6, WinSock::IPV6_PKTINFO) => {
                    dst_ip = message.decode::<WinSock::IN6_PKTINFO>().map(|info| {
                        // SAFETY: as above.
                        IpAddr::from(unsafe { info.ipi6_addr.u.Byte })
                    });
                }
                (WinSock::IPPROTO_IP, WinSock::IP_ECN)
                | (WinSock::IPPROTO_IPV6, WinSock::IPV6_ECN) => {
                    // ECN is a C integer https://learn.microsoft.com/en-us/windows/win32/winsock/winsock-ecn
                    [_, .., ecn_bits] = message.decode::<c_int>().unwrap_or(0).to_be_bytes();
                }
                (WinSock::IPPROTO_UDP, UDP_COALESCED_INFO) => {
                    // Has type u32 (aka DWORD) per
                    // https://learn.microsoft.com/en-us/windows/win32/winsock/ipproto-udp-socket-options
                    stride = message.decode::<u32>().unwrap_or(len);
                }
                _ => {}
            }
        }

        *meta = addr
            .as_socket()
            .map_or_else(RecvMeta::default, |addr| RecvMeta {
                len: to_usize(len),
                stride: to_usize(if stride == 0 { len } else { stride }),
                addr,
                ecn: EcnCodepoint::from_bits(ecn_bits),
                dst_ip,
            });
        Ok(1)
    }

    /// The maximum amount of segments which can be transmitted if a platform
    /// supports Generic Send Offload (GSO).
    ///
    /// This is 1 if the platform doesn't support GSO. Subject to change if errors are detected
    /// while using GSO.
    #[inline]
    #[must_use]
    pub fn max_gso_segments(&self) -> usize {
        *MAX_GSO_SEGMENTS
    }

    /// The number of segments to read when GRO is enabled. Used as a factor to
    /// compute the receive buffer size.
    ///
    /// Windows coalesces no datagrams unless it is asked to, but it fails to receive a datagram
    /// that is longer than the buffer. So the buffer must have room for the longest one.
    #[inline]
    #[must_use]
    pub const fn gro_segments(&self) -> usize {
        MAX_COALESCED_DATAGRAMS
    }

    /// Whether transmitted datagrams might get fragmented by the IP layer
    #[inline]
    #[must_use]
    pub const fn may_fragment(&self) -> bool {
        false
    }
}

/// The handle of a socket, in the type that Windows calls take it in.
fn raw_socket(socket: &impl AsRawSocket) -> WinSock::SOCKET {
    to_usize(socket.as_raw_socket())
}

#[expect(
    unsafe_code,
    reason = "system call through windows-sys, which has no safe wrapper"
)]
fn send(socket: &UdpSockRef<'_>, transmit: &Transmit<'_>) -> io::Result<()> {
    // we cannot use [`socket2::sendmsg()`] and [`socket2::MsgHdr`] as we do not have access
    // to the inner field which holds the WSAMSG
    let mut ctrl_buf = cmsg::Aligned([0; CMSG_LEN]);
    let destination = SockAddr::from(transmit.destination);

    // `WSASendMsg` only reads the buffer and the address, but shares the types with `WSARecvMsg`.
    let mut data = WinSock::WSABUF {
        buf: transmit.contents.as_ptr().cast_mut(),
        len: checked_from_usize(transmit.contents.len())?,
    };
    let mut wsa_msg = WinSock::WSAMSG {
        name: destination.as_ptr().cast_mut().cast(),
        namelen: destination.len(),
        lpBuffers: &raw mut data,
        // `encode_cmsgs` sets it.
        Control: WinSock::WSABUF::default(),
        dwBufferCount: 1,
        dwFlags: 0,
    };
    encode_cmsgs(&mut wsa_msg, &mut ctrl_buf, transmit)?;

    let mut len = 0;
    // SAFETY: the message has only pointers to the address, the buffer and the control messages,
    // which outlive the call, each with its length. The last two may be null.
    let result = unsafe {
        WinSock::WSASendMsg(
            raw_socket(&*socket.0),
            &raw const wsa_msg,
            0,
            &raw mut len,
            ptr::null_mut(),
            None,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Writes the control messages (ECN and PKTINFO) for `transmit` to `ctrl`, and points `msg` to
/// them.
#[expect(
    unsafe_code,
    reason = "`cmsg` works on the pointers in a native header"
)]
fn encode_cmsgs(
    msg: &mut WinSock::WSAMSG,
    ctrl: &mut cmsg::Aligned<[u8; CMSG_LEN]>,
    transmit: &Transmit<'_>,
) -> io::Result<()> {
    msg.Control = WinSock::WSABUF {
        buf: ctrl.0.as_mut_ptr(),
        len: from_usize(CMSG_LEN),
    };
    // SAFETY: the header points to `ctrl`, which is initialized, aligned and borrowed for longer
    // than the encoder, which this function drops.
    let mut encoder = unsafe { cmsg::Encoder::new(msg) };

    match transmit.src_ip {
        Some(IpAddr::V4(ip)) => {
            let pktinfo = WinSock::IN_PKTINFO {
                ipi_addr: WinSock::IN_ADDR {
                    S_un: WinSock::IN_ADDR_0 {
                        S_addr: u32::from_ne_bytes(ip.octets()),
                    },
                },
                ipi_ifindex: 0,
            };
            encoder.push(WinSock::IPPROTO_IP, WinSock::IP_PKTINFO, pktinfo)?;
        }
        Some(IpAddr::V6(ip)) => {
            let pktinfo = WinSock::IN6_PKTINFO {
                ipi6_addr: WinSock::IN6_ADDR {
                    u: WinSock::IN6_ADDR_0 { Byte: ip.octets() },
                },
                ipi6_ifindex: 0,
            };
            encoder.push(WinSock::IPPROTO_IPV6, WinSock::IPV6_PKTINFO, pktinfo)?;
        }
        None => {}
    }

    // ECN is a C integer https://learn.microsoft.com/en-us/windows/win32/winsock/winsock-ecn
    let ecn = c_int::from(transmit.ecn.map_or(0, |codepoint| codepoint as u8));
    // True for IPv4 or IPv4-Mapped IPv6
    if transmit.destination.ip().to_canonical().is_ipv4() {
        encoder.push(WinSock::IPPROTO_IP, WinSock::IP_ECN, ecn)?;
    } else {
        encoder.push(WinSock::IPPROTO_IPV6, WinSock::IPV6_ECN, ecn)?;
    }

    // Segment size is a u32 https://learn.microsoft.com/en-us/windows/win32/api/ws2tcpip/nf-ws2tcpip-wsasetudpsendmessagesize
    if let Some(segment_size) = gso_segment_size(transmit) {
        encoder.push(
            WinSock::IPPROTO_UDP,
            WinSock::UDP_SEND_MSG_SIZE,
            checked_from_usize::<u32>(segment_size)?,
        )?;
    }
    Ok(())
}

#[expect(
    unsafe_code,
    reason = "system call through windows-sys, which has no safe wrapper"
)]
fn set_socket_option(
    socket: &impl AsRawSocket,
    level: i32,
    name: i32,
    value: u32,
) -> io::Result<()> {
    // SAFETY: the pointer is valid for reads of the length given with it.
    let result = unsafe {
        WinSock::setsockopt(
            raw_socket(socket),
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

pub(crate) const BATCH_SIZE: usize = 1;

/// How many datagrams a buffer has room for. Windows has no limit of its own; Linux and msquic use
/// this one.
const MAX_COALESCED_DATAGRAMS: usize = 64;

/// How many segments Windows takes at once, as found by trying on Windows 11 x64.
const MAX_SENT_SEGMENTS: usize = 512;

// Enough to store max(IP_PKTINFO + IP_ECN, IPV6_PKTINFO + IPV6_ECN) + max(UDP_SEND_MSG_SIZE, UDP_COALESCED_INFO) bytes (header + data) and some extra margin
const CMSG_LEN: usize = 128;
const OPTION_ON: u32 = 1;

const _: () = assert!(
    CMSG_LEN
        >= cmsg::space::<WinSock::IN6_PKTINFO>() + cmsg::space::<c_int>() + cmsg::space::<u32>(),
    "the control messages of a datagram would not fit"
);

/// Asks for the `WSARecvMsg` of `socket`, based on
/// <https://github.com/Azure/mio-uds-windows/blob/a3c97df82018086add96d8821edb4aa85ec1b42b/src/stdnet/ext.rs#L601>
///
/// Each provider of sockets has a function of its own, which takes no socket of another one.
#[expect(
    unsafe_code,
    reason = "system call through windows-sys, which has no safe wrapper"
)]
fn recvmsg_pointer(socket: &impl AsRawSocket) -> io::Result<RecvMsg> {
    let guid = WinSock::WSAID_WSARECVMSG;
    let mut pointer: WinSock::LPFN_WSARECVMSG = None;
    let mut len = 0;

    // SAFETY: both pointers are valid for the length given with them. The system writes the
    // pointer to the function with this identifier, which has the type of `pointer`, or null,
    // which is `None`.
    let result = unsafe {
        WinSock::WSAIoctl(
            raw_socket(socket),
            WinSock::SIO_GET_EXTENSION_FUNCTION_POINTER,
            (&raw const guid).cast(),
            from_usize(size_of_val(&guid)),
            (&raw mut pointer).cast(),
            from_usize(size_of_val(&pointer)),
            &raw mut len,
            ptr::null_mut(),
            None,
        )
    };
    if result == WinSock::SOCKET_ERROR {
        return Err(io::Error::last_os_error());
    }
    if to_usize(len) != size_of_val(&pointer) {
        return Err(io::Error::other("pointer size mismatch"));
    }
    pointer.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::Unsupported,
            "network stack does not support WSARecvMsg function",
        )
    })
}

static MAX_GSO_SEGMENTS: LazyLock<usize> = LazyLock::new(|| {
    // Any size will do, as the socket sends nothing.
    const GSO_SIZE: u32 = 1500;
    let supported = std::net::UdpSocket::bind("[::]:0")
        .or_else(|_| std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)))
        .and_then(|socket| {
            set_socket_option(
                &socket,
                WinSock::IPPROTO_UDP,
                WinSock::UDP_SEND_MSG_SIZE,
                GSO_SIZE,
            )
        });
    if supported.is_ok() {
        MAX_SENT_SEGMENTS
    } else {
        1
    }
});
