#![expect(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "a failed step must fail the test"
)]

use std::{
    io::IoSliceMut,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket},
    slice,
};

use quinn_udp::{EcnCodepoint, RecvMeta, Transmit, UdpSocketState};
use socket2::{Domain, Protocol, Socket, Type};

#[test]
fn a_datagram_arrives() {
    let [send, recv] = [bind_local(), bind_local()];
    check_arrival(
        &send,
        &recv,
        &Transmit {
            destination: address(&recv),
            ecn: None,
            contents: b"hello",
            segment_size: None,
            src_ip: None,
        },
    );
}

#[test]
fn the_own_address_can_be_the_source() {
    let [send, recv] = [bind_local(), bind_local()];
    let src_ip = address(&send).ip();
    check_arrival(
        &send,
        &recv,
        &Transmit {
            destination: address(&recv),
            ecn: None,
            contents: b"hello",
            segment_size: None,
            src_ip: Some(src_ip),
        },
    );
}

#[test]
fn ecn_v6() {
    let send = Socket::from(UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).unwrap());
    let recv = Socket::from(UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).unwrap());
    for codepoint in [EcnCodepoint::Ect0, EcnCodepoint::Ect1] {
        check_arrival(
            &send,
            &recv,
            &Transmit {
                destination: address(&recv),
                ecn: Some(codepoint),
                contents: b"hello",
                segment_size: None,
                src_ip: None,
            },
        );
    }
}

#[test]
fn ecn_v4() {
    let send = Socket::from(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap());
    let recv = Socket::from(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap());
    for codepoint in [EcnCodepoint::Ect0, EcnCodepoint::Ect1] {
        check_arrival(
            &send,
            &recv,
            &Transmit {
                destination: address(&recv),
                ecn: Some(codepoint),
                contents: b"hello",
                segment_size: None,
                src_ip: None,
            },
        );
    }
}

#[test]
fn ecn_v6_dualstack() {
    let recv = bind_dual_stack();
    let recv_v6 = SocketAddr::V6(SocketAddrV6::new(
        Ipv6Addr::LOCALHOST,
        address(&recv).port(),
        0,
        0,
    ));
    let recv_v4 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, recv_v6.port()));
    for (src, dst) in [
        (SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0), recv_v6),
        (SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0), recv_v4),
    ] {
        let send = Socket::from(UdpSocket::bind(src).unwrap());
        for codepoint in [EcnCodepoint::Ect0, EcnCodepoint::Ect1] {
            check_arrival(
                &send,
                &recv,
                &Transmit {
                    destination: dst,
                    ecn: Some(codepoint),
                    contents: b"hello",
                    segment_size: None,
                    src_ip: None,
                },
            );
        }
    }
}

#[test]
fn ecn_v4_mapped_v6() {
    let send = bind_dual_stack();

    let recv = Socket::from(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap());
    let recv_v4_mapped_v6 = SocketAddr::V6(SocketAddrV6::new(
        Ipv4Addr::LOCALHOST.to_ipv6_mapped(),
        address(&recv).port(),
        0,
        0,
    ));

    for codepoint in [EcnCodepoint::Ect0, EcnCodepoint::Ect1] {
        check_arrival(
            &send,
            &recv,
            &Transmit {
                destination: recv_v4_mapped_v6,
                ecn: Some(codepoint),
                contents: b"hello",
                segment_size: None,
                src_ip: None,
            },
        );
    }
}

#[test]
#[cfg_attr(
    not(any(target_os = "linux", target_os = "windows")),
    ignore = "needs segmentation offload"
)]
fn a_batch_arrives_in_segments() {
    const SEGMENT_SIZE: usize = 128;
    let [send, recv] = [bind_local(), bind_local()];
    let max_segments = UdpSocketState::new(&(&send).into())
        .unwrap()
        .max_gso_segments();
    // Each datagram has a number, so that one in the wrong place is noticed.
    let msg: Vec<u8> = (0..max_segments)
        .flat_map(|segment| [u8::try_from(segment % 251).unwrap(); SEGMENT_SIZE])
        .collect();
    check_arrival(
        &send,
        &recv,
        &Transmit {
            destination: address(&recv),
            ecn: None,
            contents: &msg,
            segment_size: Some(SEGMENT_SIZE),
            src_ip: None,
        },
    );
}

// Requirement: a datagram leaves from the address that the caller names, so that an answer comes
// from where the peer sent its request. Linux has all of 127.0.0.0/8 on its loopback interface.
#[cfg(target_os = "linux")]
#[test]
fn a_datagram_leaves_from_the_requested_address() {
    let send = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
    let recv = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
    let [send_state, recv_state] =
        [&send, &recv].map(|socket| UdpSocketState::new(&socket.into()).unwrap());
    recv.set_nonblocking(false).unwrap();
    let source = Ipv4Addr::new(127, 0, 0, 2);
    let destination = Ipv4Addr::new(127, 0, 0, 3);
    send_state
        .try_send(
            &(&send).into(),
            &Transmit {
                destination: (destination, recv.local_addr().unwrap().port()).into(),
                ecn: None,
                contents: b"hello",
                segment_size: None,
                src_ip: Some(source.into()),
            },
        )
        .unwrap();
    let mut buffer = [0; 8];
    let mut meta = RecvMeta::default();
    recv_state
        .recv(
            &(&recv).into(),
            &mut [IoSliceMut::new(&mut buffer)],
            slice::from_mut(&mut meta),
        )
        .unwrap();
    assert_eq!(meta.addr.ip(), source);
    assert_eq!(meta.dst_ip, Some(destination.into()));
}

// Requirement: neither a datagram that is longer than its buffer, nor an answer that nobody listens
// at a destination, fails to receive. Windows reports both as errors of the receiving socket.
#[test]
fn nothing_that_a_peer_does_fails_to_receive() {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let state = UdpSocketState::new(&(&socket).into()).unwrap();
    socket.set_nonblocking(false).unwrap();
    let closed = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap();
    socket.send_to(b"nobody", closed).unwrap();
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    for datagram in [&[0; 16][..], b"last"] {
        peer.send_to(datagram, socket.local_addr().unwrap())
            .unwrap();
    }

    let mut buffer = [0; 8];
    let mut meta = RecvMeta::default();
    while meta.len == 0 {
        state
            .recv(
                &(&socket).into(),
                &mut [IoSliceMut::new(&mut buffer)],
                slice::from_mut(&mut meta),
            )
            .unwrap();
    }
    assert_eq!(&buffer[..meta.len], b"last");
}

/// A socket on the loopback interface, for IPv6 if the system has it
fn bind_local() -> Socket {
    UdpSocket::bind((Ipv6Addr::LOCALHOST, 0))
        .or_else(|_| UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)))
        .unwrap()
        .into()
}

/// A socket for IPv6 and IPv4, which only the unspecified address makes possible
fn bind_dual_stack() -> Socket {
    let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)).unwrap();
    socket.set_only_v6(false).unwrap();
    socket
        .bind(&SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)).into())
        .unwrap();
    socket
}

fn address(socket: &Socket) -> SocketAddr {
    socket.local_addr().unwrap().as_socket().unwrap()
}

/// Sends `transmit`, and checks that `recv` gets it with all that is to be told about it
fn check_arrival(send: &Socket, recv: &Socket, transmit: &Transmit<'_>) {
    let send_state = UdpSocketState::new(&send.into()).unwrap();
    let recv_state = UdpSocketState::new(&recv.into()).unwrap();

    // `UdpSocketState` made it non-blocking, but the datagram may take a while to arrive.
    recv.set_nonblocking(false).unwrap();

    send_state.try_send(&send.into(), transmit).unwrap();

    let mut buf = vec![0; usize::from(u16::MAX)];
    let mut meta = RecvMeta::default();
    let segment_size = transmit.segment_size.unwrap_or(transmit.contents.len());
    let expected_datagrams = transmit.contents.len() / segment_size;
    let mut datagrams = 0;
    while datagrams < expected_datagrams {
        let count = recv_state
            .recv(
                &recv.into(),
                &mut [IoSliceMut::new(&mut buf)],
                slice::from_mut(&mut meta),
            )
            .unwrap();
        assert_eq!(count, 1);
        let segments = meta.len / meta.stride;
        assert_eq!(meta.stride, segment_size);
        assert_eq!(
            buf[..meta.len],
            transmit.contents[datagrams * segment_size..][..meta.len]
        );
        datagrams += segments;

        assert_eq!(meta.addr.port(), address(send).port());
        let send_v6 = address(send).is_ipv6();
        let recv_v6 = address(recv).is_ipv6();
        for addr in [meta.addr.ip(), meta.dst_ip.unwrap()] {
            match (send_v6, recv_v6) {
                (_, false) => assert_eq!(addr, Ipv4Addr::LOCALHOST),
                // Windows gives the IPv4 address itself, Unix the mapped one.
                (false, true) => assert_eq!(addr.to_canonical(), Ipv4Addr::LOCALHOST),
                (true, true) => assert!(
                    addr == Ipv6Addr::LOCALHOST || addr == Ipv4Addr::LOCALHOST.to_ipv6_mapped()
                ),
            }
        }

        assert_eq!(meta.ecn, transmit.ecn);
    }
    assert_eq!(datagrams, expected_datagrams);
}
