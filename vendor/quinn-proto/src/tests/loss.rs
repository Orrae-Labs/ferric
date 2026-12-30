use std::any::Any;

use parking_lot::Mutex;

use super::*;
use crate::{
    congestion::{Controller, ControllerFactory, SendState},
    connection::RttEstimator,
};

#[test]
fn congestion() {
    const TARGET: u64 = 2048;

    let _guard = subscribe();
    let mut pair = Pair::default();
    let (client_ch, _) = pair.connect();

    assert!(pair.client_conn_mut(client_ch).congestion_window() > TARGET);
    let s = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    // Send data without receiving ACKs until the congestion state falls below target
    while pair.client_conn_mut(client_ch).congestion_window() > TARGET {
        let n = pair.client_send(client_ch, s).write(&[42; 1024]).unwrap();
        assert_eq!(n, 1024);
        pair.drive_client();
    }
    // Ensure that the congestion state recovers after receiving the ACKs
    pair.drive();
    assert!(pair.client_conn_mut(client_ch).congestion_window() >= TARGET);
    pair.client_send(client_ch, s).write(&[42; 1024]).unwrap();
}

/// RFC 9002 section 7: packets may fill the congestion window, not only stay below it.
#[test]
fn full_initial_window() {
    let _guard = subscribe();
    let mut transport = TransportConfig::default();
    // The initial window is a multiple of the size of the packets then
    transport.mtu_discovery_config(None);
    let mut config = client_config();
    config.transport_config(Arc::new(transport));
    let mut pair = Pair::default();
    let (client_ch, _) = pair.connect_with(config);
    let conn = pair.client_conn_mut(client_ch);
    assert_eq!(conn.bytes_in_flight(), 0);
    let window = conn.congestion_window();
    assert_eq!(window % 1200, 0);
    let stream = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    let data = vec![42; to_usize(2 * window)];
    let written = pair.client_send(client_ch, stream).write(&data);
    assert_eq!(written, Ok(data.len()));
    pair.client.drive(pair.time, pair.server.addr);
    assert_eq!(pair.client_conn_mut(client_ch).bytes_in_flight(), window);
}

// Ensure we can recover from loss of tail packets when the congestion window is full
#[test]
fn congested_tail_loss() {
    const TARGET: u64 = 2048;

    let _guard = subscribe();
    let mut pair = Pair::default();
    let (client_ch, _) = pair.connect();

    assert!(pair.client_conn_mut(client_ch).congestion_window() > TARGET);
    let s = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    // Send data without receiving ACKs until the congestion state falls below target
    while pair.client_conn_mut(client_ch).congestion_window() > TARGET {
        let n = pair.client_send(client_ch, s).write(&[42; 1024]).unwrap();
        assert_eq!(n, 1024);
        pair.drive_client();
    }
    assert!(!pair.server.inbound.is_empty());
    pair.server.inbound.clear();
    // Ensure that the congestion state recovers after retransmits occur and are ACKed
    info!("recovering");
    pair.drive();
    assert!(pair.client_conn_mut(client_ch).congestion_window() > TARGET);
    pair.client_send(client_ch, s).write(&[42; 1024]).unwrap();
}

// Send a tail-loss probe when GSO segment_size is less than INITIAL_MTU
#[test]
fn tail_loss_small_segment_size() {
    const DGRAM_LEN: usize = 1000; // Below INITIAL_MTU after packet overhead.
    const DGRAM_NUM: u64 = 5; // Enough to build a GSO batch.

    info!("Sending an ack-eliciting datagram");

    let _guard = subscribe();
    let mut pair = Pair::default();
    let (client_ch, server_ch) = pair.connect();

    // No datagrams frames received in the handshake.
    let server_stats = pair.server_conn_mut(server_ch).stats();
    assert_eq!(server_stats.frame_rx.datagram, 0);

    pair.client_conn_mut(client_ch).ping();
    pair.drive_client();

    // Drop these packets on the server side.
    assert!(!pair.server.inbound.is_empty());
    pair.server.inbound.clear();

    // Doing one step makes the client advance time to the PTO fire time.
    info!("stepping forward to PTO");
    pair.step();

    // Still no datagrams frames received by the server.
    let server_stats = pair.server_conn_mut(server_ch).stats();
    assert_eq!(server_stats.frame_rx.datagram, 0);

    // Now we can send another batch of datagrams, so the PTO can send them instead of
    // sending a ping.  These are small enough that the segment_size is less than the
    // INITIAL_MTU.
    info!("Sending datagram batch");
    for _ in 0..DGRAM_NUM {
        pair.client_datagrams(client_ch)
            .send(vec![0; DGRAM_LEN].into(), false)
            .unwrap();
    }

    // If this succeeds the datagrams are received by the server and the client did not
    // crash.
    pair.drive();

    // Finally the server should have received some datagrams.
    let server_stats = pair.server_conn_mut(server_ch).stats();
    assert_eq!(server_stats.frame_rx.datagram, DGRAM_NUM);
}

// Respect max_datagrams when TLP happens
#[test]
fn tail_loss_respect_max_datagrams() {
    const DGRAM_LEN: usize = 1000; // High enough so GSO batch could be built
    const DGRAM_NUM: u64 = 5; // Enough to build a GSO batch.

    info!("Sending an ack-eliciting datagram");

    let _guard = subscribe();
    let client_config = {
        let mut c_config = client_config();
        let mut t_config = TransportConfig::default();
        //Disabling GSO, so only a single segment should be sent per iops
        t_config.enable_segmentation_offload(false);
        c_config.transport_config(t_config.into());
        c_config
    };
    let mut pair = Pair::default();
    let (client_ch, _) = pair.connect_with(client_config);

    pair.client_conn_mut(client_ch).ping();
    pair.drive_client();

    // Drop these packets on the server side.
    assert!(!pair.server.inbound.is_empty());
    pair.server.inbound.clear();

    // Doing one step makes the client advance time to the PTO fire time.
    info!("stepping forward to PTO");
    pair.step();

    // start sending datagram batches but the first should be a TLP
    info!("Sending datagram batch");
    for _ in 0..DGRAM_NUM {
        pair.client_datagrams(client_ch)
            .send(vec![0; DGRAM_LEN].into(), false)
            .unwrap();
    }

    pair.drive();

    // Finally checking the number of sent udp datagrams match the number of iops
    let client_stats = pair.client_conn_mut(client_ch).stats();
    assert_eq!(client_stats.udp_tx.ios, client_stats.udp_tx.datagrams);
}

#[test]
fn loss_probe_requests_immediate_ack() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let (client_ch, _) = pair.connect();
    pair.drive();

    let stats_after_connect = pair.client_conn_mut(client_ch).stats();

    // Lose a ping
    let default_mtu = mem::replace(&mut pair.mtu, 0);
    pair.client_conn_mut(client_ch).ping();
    pair.drive_client();
    pair.mtu = default_mtu;

    // Drive the connection further so a loss probe is sent
    pair.drive();

    // Assert that two IMMEDIATE_ACKs were sent (two loss probes)
    let stats_after_recovery = pair.client_conn_mut(client_ch).stats();
    assert_eq!(
        stats_after_recovery.frame_tx.immediate_ack - stats_after_connect.frame_tx.immediate_ack,
        2
    );
}

/// The delivery rate of draft-cheng-iccrg-delivery-rate-estimation needs to know what is in flight
/// when a packet is sent, and when the sender runs out of data (section 3.4).
#[test]
fn controller_hears_of_every_packet_and_of_missing_data() {
    #[derive(Clone, Default)]
    struct Recorder(Arc<Mutex<Vec<Event>>>);

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Event {
        Sent { in_flight: u64 },
        OutOfData { in_flight: u64 },
        Acknowledged { bytes: u64 },
    }

    impl Controller for Recorder {
        fn on_sent(&mut self, _now: Instant, _packet_number: u64, in_flight: u64) -> SendState {
            self.0.lock().push(Event::Sent { in_flight });
            SendState::default()
        }

        fn on_app_limited(&mut self, in_flight: u64) {
            self.0.lock().push(Event::OutOfData { in_flight });
        }

        fn on_ack(
            &mut self,
            _now: Instant,
            _sent: Instant,
            bytes: u64,
            _app_limited: bool,
            _rtt: &RttEstimator,
            _send_state: SendState,
        ) {
            self.0.lock().push(Event::Acknowledged { bytes });
        }

        fn on_congestion_event(&mut self, _: Instant, _: Instant, _: bool, _: u64) {}

        fn on_mtu_update(&mut self, _new_mtu: u16) {}

        fn window(&self) -> u64 {
            WINDOW
        }

        fn clone_box(&self) -> Box<dyn Controller> {
            Box::new(self.clone())
        }

        fn initial_window(&self) -> u64 {
            WINDOW
        }

        fn into_any(self: Box<Self>) -> Box<dyn Any> {
            self
        }
    }

    impl ControllerFactory for Recorder {
        fn build(self: Arc<Self>, _now: Instant, _current_mtu: u16) -> Box<dyn Controller> {
            self.clone_box()
        }
    }

    const WINDOW: u64 = 3600;

    let _guard = subscribe();
    let recorder = Recorder::default();
    let mut transport = TransportConfig::default();
    transport.mtu_discovery_config(None);
    transport.congestion_controller_factory(Arc::new(recorder.clone()));
    let mut config = client_config();
    config.transport_config(Arc::new(transport));
    let mut pair = Pair::default();
    let (client_ch, _) = pair.connect_with(config);
    pair.drive();
    recorder.0.lock().clear();

    // Four packets, of which three fit into the window
    let stream = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    let written = pair.client_send(client_ch, stream).write(&[42; 4000]);
    assert_eq!(written, Ok(4000));
    pair.drive();
    let events = mem::take(&mut *recorder.0.lock());
    assert_eq!(
        events.get(..4),
        Some(
            &[
                Event::Sent { in_flight: 0 },
                Event::Sent { in_flight: 1200 },
                Event::Sent { in_flight: 2400 },
                // The window was the limit until now
                Event::Acknowledged { bytes: 1200 },
            ][..]
        )
    );
    assert_eq!(events.last(), Some(&Event::OutOfData { in_flight: 0 }));
}
