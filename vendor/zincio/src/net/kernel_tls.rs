//! TLS records that the kernel encrypts, so that a file can go to an encrypted connection without
//! a copy in user space.
//!
//! The program does the handshake, and then gives the keys of the sending direction to the kernel
//! with [`attach`] and [`set_send_keys`]. After that, whatever it writes to the socket, or sends
//! with `sendfile`, goes out as TLS 1.3 records with application data. [`send_record`] sends the
//! other types of records. What arrives is not decrypted.
//!
//! See <https://docs.kernel.org/networking/tls.html>.

use std::io;
use std::os::fd::{AsFd, AsRawFd};

use zeroize::Zeroizing;

/// The algorithm that encrypts the records.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TlsCipher {
    /// `TLS_AES_128_GCM_SHA256`
    Aes128Gcm,
    /// `TLS_AES_256_GCM_SHA384`
    Aes256Gcm,
    /// `TLS_CHACHA20_POLY1305_SHA256`
    Chacha20Poly1305,
}

impl TlsCipher {
    const fn number(self) -> u16 {
        match self {
            Self::Aes128Gcm => libc::TLS_CIPHER_AES_GCM_128,
            Self::Aes256Gcm => libc::TLS_CIPHER_AES_GCM_256,
            Self::Chacha20Poly1305 => libc::TLS_CIPHER_CHACHA20_POLY1305,
        }
    }

    /// The length of the key in bytes.
    #[must_use]
    pub const fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::Chacha20Poly1305 => 32,
        }
    }

    /// How many of the first bytes of the nonce the kernel calls the salt.
    const fn salt_len(self) -> usize {
        match self {
            Self::Aes128Gcm | Self::Aes256Gcm => 4,
            Self::Chacha20Poly1305 => 0,
        }
    }

    /// The size of the structure that has the keys: the version and the cipher, the rest of the
    /// nonce, the key, the salt, and the sequence number.
    const fn info_len(self) -> usize {
        HEADER_LEN + NONCE_LEN + self.key_len() + SEQUENCE_LEN
    }
}

const HEADER_LEN: usize = 4;
const NONCE_LEN: usize = 12;
const SEQUENCE_LEN: usize = 8;
/// What a TLS 1.3 record has besides its content: the header, the type and the tag.
pub const RECORD_OVERHEAD: u64 = 5 + 1 + 16;

const _: () = {
    assert!(TlsCipher::Aes128Gcm.info_len() == size_of::<libc::tls12_crypto_info_aes_gcm_128>());
    assert!(TlsCipher::Aes256Gcm.info_len() == size_of::<libc::tls12_crypto_info_aes_gcm_256>());
    assert!(
        TlsCipher::Chacha20Poly1305.info_len()
            == size_of::<libc::tls12_crypto_info_chacha20_poly1305>()
    );
};

/// What encrypts the records that a socket sends.
pub struct TlsSendKeys<'a> {
    /// The algorithm.
    pub cipher: TlsCipher,
    /// The key, as long as the algorithm needs it.
    pub key: &'a [u8],
    /// The value that gives a nonce together with the sequence number of a record.
    pub iv: [u8; NONCE_LEN],
    /// The sequence number of the next record.
    pub sequence: u64,
}

impl TlsSendKeys<'_> {
    /// The structure that the kernel takes, which has no gaps.
    fn to_info(&self) -> io::Result<Zeroizing<Vec<u8>>> {
        if self.key.len() != self.cipher.key_len() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let (salt, rest_of_nonce) = self.iv.split_at(self.cipher.salt_len());
        // With its full capacity from the start, no copy of the key stays behind.
        let mut info = Zeroizing::new(Vec::with_capacity(self.cipher.info_len()));
        info.extend(libc::TLS_1_3_VERSION.to_ne_bytes());
        info.extend(self.cipher.number().to_ne_bytes());
        info.extend(rest_of_nonce);
        info.extend(self.key);
        info.extend(salt);
        info.extend(self.sequence.to_be_bytes());
        Ok(info)
    }
}

#[expect(
    unsafe_code,
    reason = "system call through libc, which has no safe wrapper"
)]
fn set_option(
    socket: impl AsFd,
    level: libc::c_int,
    option: libc::c_int,
    value: &[u8],
) -> io::Result<()> {
    let len = libc::socklen_t::try_from(value.len()).map_err(io::Error::other)?;
    // SAFETY: `value` is valid for reads of `len` bytes, and the descriptor is open.
    let result = unsafe {
        libc::setsockopt(
            socket.as_fd().as_raw_fd(),
            level,
            option,
            value.as_ptr().cast(),
            len,
        )
    };
    if result == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Reads an option into `value`, and returns how many bytes it has.
#[expect(
    unsafe_code,
    reason = "system call through libc, which has no safe wrapper"
)]
fn get_option(
    socket: impl AsFd,
    level: libc::c_int,
    option: libc::c_int,
    value: &mut [u8],
) -> io::Result<usize> {
    let mut len = libc::socklen_t::try_from(value.len()).map_err(io::Error::other)?;
    // SAFETY: `value` is valid for writes of `len` bytes, `len` is a live local, and the descriptor
    // is open.
    let result = unsafe {
        libc::getsockopt(
            socket.as_fd().as_raw_fd(),
            level,
            option,
            value.as_mut_ptr().cast(),
            &raw mut len,
        )
    };
    if result == -1 {
        return Err(io::Error::last_os_error());
    }
    usize::try_from(len).map_err(io::Error::other)
}

/// Prepares a connected TCP socket for TLS in the kernel. Until it has keys, nothing changes.
///
/// # Errors
///
/// Returns [`io::ErrorKind::NotFound`] if the kernel has no TLS, or its module is not loaded, or
/// the error of the system.
pub fn attach(socket: impl AsFd) -> io::Result<()> {
    set_option(socket, libc::IPPROTO_TCP, libc::TCP_ULP, b"tls")
}

/// Has the kernel encrypt what the socket sends from now on, or use new keys for that.
///
/// # Errors
///
/// Returns [`io::ErrorKind::InvalidInput`] if the key does not have the length that the algorithm
/// needs, [`io::ErrorKind::ResourceBusy`] if the socket has keys and the kernel cannot replace
/// them, which it can since Linux 6.14, or another error of the system.
pub fn set_send_keys(socket: impl AsFd, keys: &TlsSendKeys<'_>) -> io::Result<()> {
    set_option(socket, libc::SOL_TLS, libc::TLS_TX, &keys.to_info()?)
}

/// The sequence number of the next record that the kernel encrypts.
///
/// # Errors
///
/// Returns the error of the system, for example if the socket has no keys for `cipher`.
pub fn next_sequence(socket: impl AsFd, cipher: TlsCipher) -> io::Result<u64> {
    // The kernel fills in the rest. With its full capacity from the start, no copy of the key
    // stays behind.
    let mut info = Zeroizing::new(Vec::with_capacity(cipher.info_len()));
    info.extend(libc::TLS_1_3_VERSION.to_ne_bytes());
    info.extend(cipher.number().to_ne_bytes());
    info.resize(cipher.info_len(), 0);
    let len = get_option(socket, libc::SOL_TLS, libc::TLS_TX, &mut info)?;
    let sequence = info
        .get(..len)
        .and_then(|info| info.last_chunk())
        .ok_or(io::ErrorKind::InvalidData)?;
    Ok(u64::from_be_bytes(*sequence))
}

/// A control message with one byte, as `CMSG_SPACE` and `CMSG_DATA` place it.
#[repr(C)]
struct RecordType {
    header: libc::cmsghdr,
    value: u8,
}

#[expect(
    unsafe_code,
    reason = "`CMSG_SPACE` and `CMSG_LEN` are `unsafe` in libc, but only compute"
)]
const _: () = {
    // SAFETY: neither takes a pointer.
    assert!(size_of::<RecordType>() == unsafe { libc::CMSG_SPACE(1) } as usize);
    // SAFETY: as above.
    assert!(std::mem::offset_of!(RecordType, value) + 1 == unsafe { libc::CMSG_LEN(1) } as usize);
};

/// Sends `payload` as a record with the content type `record_type`, and returns how many bytes of
/// it the kernel took. It takes all of a short one, or none.
///
/// Call this only for a socket with keys. Another one sends the payload as it is.
///
/// # Errors
///
/// Returns the error of the system, such as [`io::ErrorKind::WouldBlock`].
#[expect(
    unsafe_code,
    reason = "system call through libc, which has no safe wrapper"
)]
pub fn send_record(socket: impl AsFd, record_type: u8, payload: &[u8]) -> io::Result<usize> {
    let mut control = RecordType {
        // SAFETY: the structure only has integers, for which zero is a value.
        header: unsafe { std::mem::zeroed() },
        value: record_type,
    };
    control.header.cmsg_level = libc::SOL_TLS;
    control.header.cmsg_type = libc::TLS_SET_RECORD_TYPE;
    // SAFETY: this takes no pointer.
    control.header.cmsg_len = unsafe { libc::CMSG_LEN(1) } as _;

    let mut payload = libc::iovec {
        // The call only reads it.
        iov_base: payload.as_ptr().cast_mut().cast(),
        iov_len: payload.len(),
    };
    // SAFETY: the structure only has integers and pointers, for which zero is a value.
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_iov = &raw mut payload;
    message.msg_iovlen = 1;
    message.msg_control = (&raw mut control).cast();
    message.msg_controllen = size_of::<RecordType>() as _;
    // SAFETY: `message` points to one buffer and one control message, which are live locals that
    // are as long as it says, and the buffer points to `payload`. The descriptor is open.
    let sent = unsafe {
        libc::sendmsg(
            socket.as_fd().as_raw_fd(),
            &raw const message,
            libc::MSG_NOSIGNAL,
        )
    };
    usize::try_from(sent).map_err(|_| io::Error::last_os_error())
}

/// What `TCP_INFO` starts with, up to the bytes that the peer has confirmed.
const TCP_INFO_LEN: usize = 128;
const CONFIRMED_AT: usize = 120;
/// `TCP_CLOSE`, the state of a connection that is over.
const CLOSED: u8 = 7;

/// How many bytes the connection has got to send so far, records included.
///
/// The kernel can hold back a record that it has encrypted, if the socket is full. The end of the
/// connection would lose it. Such a record does not count here, so compare this with what the
/// records must have.
///
/// The number does not start at zero. `None` means that the connection is over.
///
/// # Errors
///
/// Returns the error of the system, or [`io::ErrorKind::InvalidData`] if it does not tell this.
pub fn tcp_bytes_queued(socket: impl AsFd) -> io::Result<Option<u64>> {
    let confirmed = || {
        let mut info = [0; TCP_INFO_LEN];
        let len = get_option(&socket, libc::IPPROTO_TCP, libc::TCP_INFO, &mut info)?;
        let bytes = info
            .get(CONFIRMED_AT..len)
            .and_then(|bytes| bytes.first_chunk())
            .ok_or(io::ErrorKind::InvalidData)?;
        io::Result::Ok((info[0], u64::from_ne_bytes(*bytes)))
    };
    loop {
        let (state, before) = confirmed()?;
        if state == CLOSED {
            return Ok(None);
        }
        let unconfirmed = super::unsent_bytes(socket.as_fd())? as u64;
        // Both numbers must be from the same moment.
        if confirmed()?.1 == before {
            return Ok(Some(before + unconfirmed));
        }
    }
}

/// Finds out whether the kernel can encrypt for TLS, with a connection to this machine.
///
/// # Errors
///
/// Returns the error of [`attach`] or [`set_send_keys`], which also says whether keys can be
/// replaced, or an error of making the connection.
pub fn probe() -> io::Result<()> {
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
    let socket = std::net::TcpStream::connect(listener.local_addr()?)?;
    attach(&socket)?;
    let keys = TlsSendKeys {
        cipher: TlsCipher::Aes128Gcm,
        key: &[0; 16],
        iv: [0; NONCE_LEN],
        sequence: 0,
    };
    set_send_keys(&socket, &keys)?;
    set_send_keys(&socket, &keys)
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::net::{TcpListener, TcpStream};

    use super::*;

    fn connection() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        (client, listener.accept().unwrap().0)
    }

    // Requirement: the kernel gets every part of the keys where it expects it.
    #[test]
    fn keys_have_the_layout_of_the_kernel() {
        let iv = *b"nonce-with12";
        let info = |cipher, key: &[u8]| {
            let keys = TlsSendKeys {
                cipher,
                key,
                iv,
                sequence: 0x0102,
            };
            keys.to_info().map(|info| info.to_vec())
        };
        let gcm = info(TlsCipher::Aes128Gcm, b"0123456789abcdef").unwrap();
        assert_eq!(
            gcm[4..],
            *b"e-with120123456789abcdefnonc\0\0\0\0\0\0\x01\x02"
        );
        let chacha = info(TlsCipher::Chacha20Poly1305, &[b'k'; 32]).unwrap();
        assert_eq!(chacha[4..16], iv);
        assert_eq!(chacha[16..48], [b'k'; 32]);
        assert_eq!(chacha[48..], [0, 0, 0, 0, 0, 0, 1, 2]);
        for len in [0, 15, 17, 32] {
            let error = info(TlsCipher::Aes128Gcm, &vec![0; len]).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        }
    }

    // Requirement: the count grows with what is written, whether or not the peer has confirmed it.
    #[test]
    fn bytes_count_once_they_are_queued() {
        let (mut client, server) = connection();
        let start = tcp_bytes_queued(&client).unwrap().unwrap();
        for written in 1..=100 {
            client.write_all(&[0; 1000]).unwrap();
            assert_eq!(
                tcp_bytes_queued(&client).unwrap(),
                Some(start + written * 1000)
            );
        }
        // The unread data makes this a reset.
        drop(server);
        while tcp_bytes_queued(&client).unwrap().is_some() {
            std::thread::yield_now();
        }
    }

    // Requirement: the probe says the same as a connection.
    #[test]
    fn a_probe_finds_what_connections_can_do() {
        let (client, _server) = connection();
        match probe() {
            Ok(()) => attach(&client).unwrap(),
            Err(error) if error.kind() == io::ErrorKind::ResourceBusy => attach(&client).unwrap(),
            Err(error) => {
                let refused = attach(&client).unwrap_err();
                assert_eq!(refused.raw_os_error(), error.raw_os_error());
            }
        }
    }
}
