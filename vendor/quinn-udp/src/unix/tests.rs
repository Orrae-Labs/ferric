use std::{
    net::{Ipv4Addr, SocketAddr, UdpSocket},
    os::{fd::AsFd, unix::net::UnixDatagram},
};

use socket2::SockRef;

use super::{
    recv::{recv, recv_single},
    *,
};
use crate::EcnCodepoint;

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
