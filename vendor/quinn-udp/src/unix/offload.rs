//! What the kernel offers to send and receive several datagrams at once.

use std::{
    ffi::CStr,
    io,
    net::{Ipv4Addr, UdpSocket},
    sync::LazyLock,
};

use super::{OPTION_ON, set_socket_option};

/// The first version of Linux with `UDP_SEGMENT`
const SUPPORTED_SINCE: KernelVersion = KernelVersion {
    version: 4,
    major_revision: 18,
};

/// `UDP_MAX_SEGMENTS` of the kernel, from `include/linux/udp.h`
const UDP_MAX_SEGMENTS: usize = 64;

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
            tracing::debug!("the system cannot split datagrams: {error}");

            1
        }
    }
}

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
        tracing::warn!("GSO disabled: failed to parse kernel version ({kernel_version_string})");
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

/// A socket to try options on
fn probe_socket() -> io::Result<UdpSocket> {
    UdpSocket::bind("[::]:0").or_else(|_| UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)))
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
