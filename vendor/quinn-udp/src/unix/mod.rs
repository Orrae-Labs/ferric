use std::{
    ffi::c_int,
    io::{self, IoSliceMut},
    os::unix::io::AsRawFd,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
};

use crate::{RecvMeta, Transmit, UdpSockRef, cmsg, num::from_usize, send_error_log::SendErrorLog};

#[cfg(target_os = "linux")]
mod offload;
#[cfg(not(target_os = "linux"))]
mod offload {
    pub(super) const fn max_gso_segments() -> usize {
        1
    }

    pub(super) const fn gro_segments() -> usize {
        1
    }
}
mod recv;
mod send;

#[cfg(test)]
mod tests;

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

        // macOS refuses it for a dual-stack socket.
        if (is_ipv4 || !socket.only_v6()?)
            && let Err(error) =
                set_socket_option(&**socket, libc::IPPROTO_IP, libc::IP_RECVTOS, OPTION_ON)
        {
            tracing::debug!("cannot receive ECN bits over IPv4: {error}");
        }

        let mut may_fragment = false;
        #[cfg(target_os = "linux")]
        {
            if let Err(error) =
                set_socket_option(&**socket, libc::SOL_UDP, libc::UDP_GRO, OPTION_ON)
            {
                tracing::debug!("cannot receive several datagrams in one buffer: {error}");
            }

            // An IPv6 socket can also send to IPv4 addresses, as mapped ones.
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
            // On Linux, `IPV6_PMTUDISC_PROBE` lets datagrams be as long as the interface permits,
            // whatever the kernel thinks of the path. It fragments longer ones without this option;
            // see `__ip6_append_data` in `net/ipv6/ip6_output.c`.
            may_fragment |= !set_socket_option_supported(
                &**socket,
                libc::IPPROTO_IPV6,
                libc::IPV6_DONTFRAG,
                OPTION_ON,
            )?;
        }

        Ok(Self {
            send_error_log: SendErrorLog::default(),
            max_gso_segments: AtomicUsize::new(offload::max_gso_segments()),
            gro_segments: offload::gro_segments(),
            may_fragment,
            tos_refused: AtomicBool::new(false),
        })
    }

    /// Sends a [`Transmit`] on the given socket.
    ///
    /// An error that the system reports counts as a lost datagram, for which protocols over UDP are
    /// made. It is logged, and [`UdpSocketState::try_send`] returns it instead.
    ///
    /// # Errors
    ///
    /// Returns only an error of the kind [`io::ErrorKind::WouldBlock`].
    pub fn send(&self, socket: &UdpSockRef<'_>, transmit: &Transmit<'_>) -> io::Result<()> {
        match send::send(self, &socket.0, transmit) {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Err(error),
            // A probe for a greater MTU is expected to fail with EMSGSIZE.
            Err(error) if error.raw_os_error() != Some(libc::EMSGSIZE) => {
                self.send_error_log.report(&error, transmit);
                Ok(())
            }
            Ok(()) | Err(_) => Ok(()),
        }
    }

    /// Sends a [`Transmit`] on the given socket, and reports every error.
    ///
    /// # Errors
    ///
    /// Returns the error of the system call.
    pub fn try_send(&self, socket: &UdpSockRef<'_>, transmit: &Transmit<'_>) -> io::Result<()> {
        send::send(self, &socket.0, transmit)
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
        recv::recv(&socket.0, bufs, meta)
    }

    /// How many datagrams one [`Transmit`] may hold, with Generic Segmentation Offload (GSO).
    ///
    /// This is 1 if the system cannot split datagrams. It becomes 1 when the system refuses to split
    /// some.
    #[inline]
    pub fn max_gso_segments(&self) -> usize {
        self.max_gso_segments.load(Ordering::Relaxed)
    }

    /// How many datagrams of the greatest size a buffer to receive in needs room for.
    ///
    /// This is 1 if the system does not coalesce datagrams (GRO).
    #[inline]
    #[must_use]
    pub const fn gro_segments(&self) -> usize {
        self.gro_segments
    }

    /// Whether the system can split a datagram that is too long for the path into fragments
    #[inline]
    #[must_use]
    pub const fn may_fragment(&self) -> bool {
        self.may_fragment
    }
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

/// How many datagrams `recvmmsg` returns at most. This is a choice, not a limit of the system.
#[cfg(not(target_os = "macos"))]
pub(crate) const BATCH_SIZE: usize = 32;

#[cfg(target_os = "macos")]
pub(crate) const BATCH_SIZE: usize = 1;

/// Sets an option, or returns `false` if the system does not know it.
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
