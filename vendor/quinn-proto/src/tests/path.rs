use super::*;

#[test]
fn migration() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let (client_ch, server_ch) = pair.connect();
    pair.drive();

    let client_stats_after_connect = pair.client_conn_mut(client_ch).stats();

    pair.client.addr = SocketAddr::new(
        Ipv4Addr::LOCALHOST.into(),
        CLIENT_PORTS.lock().next().unwrap(),
    );
    pair.client_conn_mut(client_ch).ping();

    // Assert that just receiving the ping message is accounted into the servers
    // anti-amplification budget
    pair.drive_client();
    pair.drive_server();
    assert_ne!(pair.server_conn_mut(server_ch).total_recvd(), 0);

    pair.drive();
    assert_matches!(pair.client_conn_mut(client_ch).poll(), None);
    assert_eq!(
        pair.server_conn_mut(server_ch).remote_address(),
        pair.client.addr
    );

    // Assert that the client's response to the PATH_CHALLENGE was an IMMEDIATE_ACK, instead of a
    // second ping. There are two, because the ping was too small for a PATH_CHALLENGE of full size.
    let client_stats_after_migrate = pair.client_conn_mut(client_ch).stats();
    assert_eq!(
        client_stats_after_migrate.frame_tx.ping - client_stats_after_connect.frame_tx.ping,
        1
    );
    assert_eq!(
        client_stats_after_migrate.frame_tx.immediate_ack
            - client_stats_after_connect.frame_tx.immediate_ack,
        2
    );
}

#[test]
fn cid_rotation() {
    const CID_TIMEOUT: Duration = Duration::from_secs(2);
    use crate::LOC_CID_COUNT;
    use crate::cid_queue::CidQueue;

    let _guard = subscribe();

    let cid_generator_factory: fn() -> Box<dyn ConnectionIdGenerator> =
        || Box::new(*RandomConnectionIdGenerator::new(8).set_lifetime(CID_TIMEOUT));

    // Only test cid rotation on server side to have a clear output trace
    let server = Endpoint::new(
        Arc::new(EndpointConfig {
            connection_id_generator_factory: Arc::new(cid_generator_factory),
            ..EndpointConfig::default()
        }),
        Some(Arc::new(server_config())),
        true,
    );
    let client = Endpoint::new(Arc::new(EndpointConfig::default()), None, true);

    let mut pair = Pair::new_from_endpoint(client, server);
    let (_, server_ch) = pair.connect();

    let mut round: u64 = 1;
    let mut stop = pair.time;
    let end = pair.time + 5 * CID_TIMEOUT;

    let mut active_cid_num = CidQueue::LEN as u64;
    active_cid_num = active_cid_num.min(LOC_CID_COUNT);
    let mut left_bound = 0;
    let mut right_bound = active_cid_num - 1;

    while pair.time < end {
        stop += CID_TIMEOUT;
        // Run a while until PushNewCID timer fires
        while pair.time < stop {
            if !pair.step()
                && let Some(time) = min_opt(pair.client.next_wakeup(), pair.server.next_wakeup())
            {
                pair.time = time;
            }
        }
        info!(
            "Checking active cid sequence range before {:?} seconds",
            round * CID_TIMEOUT.as_secs()
        );
        assert_eq!(
            pair.server_conn_mut(server_ch).active_local_cid_seq(),
            (left_bound, right_bound)
        );
        round += 1;
        left_bound += active_cid_num;
        right_bound += active_cid_num;
        pair.drive_server();
    }
}

#[test]
fn cid_retirement() {
    use crate::LOC_CID_COUNT;
    use crate::cid_queue::CidQueue;

    let _guard = subscribe();
    let mut pair = Pair::default();
    let (client_ch, server_ch) = pair.connect();

    // Server retires current active remote CIDs
    pair.server_conn_mut(server_ch)
        .rotate_local_cid(1, Instant::now());
    pair.drive();
    // Any unexpected behavior may trigger TransportError::CONNECTION_ID_LIMIT_ERROR
    assert!(!pair.client_conn_mut(client_ch).is_closed());
    assert!(!pair.server_conn_mut(server_ch).is_closed());
    assert_matches!(pair.client_conn_mut(client_ch).active_rem_cid_seq(), 1);

    let mut active_cid_num = CidQueue::LEN as u64;
    active_cid_num = active_cid_num.min(LOC_CID_COUNT);

    let next_retire_prior_to = active_cid_num + 1;
    pair.client_conn_mut(client_ch).ping();
    // Server retires all valid remote CIDs
    pair.server_conn_mut(server_ch)
        .rotate_local_cid(next_retire_prior_to, Instant::now());
    pair.drive();
    assert!(!pair.client_conn_mut(client_ch).is_closed());
    assert!(!pair.server_conn_mut(server_ch).is_closed());

    assert_eq!(
        pair.client_conn_mut(client_ch).active_rem_cid_seq(),
        next_retire_prior_to,
    );
}

use std::any::Any;

use parking_lot::Mutex;

use crate::{
    congestion::{Controller, ControllerFactory, SendState},
    connection::RttEstimator,
};

/// A congestion controller that only records which packets it is told were acknowledged, by the
/// time each was sent.
#[derive(Clone, Default)]
struct AckRecorder(Arc<Mutex<Vec<Instant>>>);

impl AckRecorder {
    fn acks(&self) -> usize {
        self.0.lock().len()
    }
}

const RECORDER_WINDOW: u64 = 1_000_000;

impl Controller for AckRecorder {
    fn on_ack(
        &mut self,
        _now: Instant,
        sent: Instant,
        _bytes: u64,
        _app_limited: bool,
        _rtt: &RttEstimator,
        _send_state: SendState,
    ) {
        self.0.lock().push(sent);
    }

    fn on_congestion_event(&mut self, _: Instant, _: Instant, _: bool, _: u64) {}

    fn on_mtu_update(&mut self, _new_mtu: u16) {}

    fn window(&self) -> u64 {
        RECORDER_WINDOW
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        RECORDER_WINDOW
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

impl ControllerFactory for AckRecorder {
    fn build(self: Arc<Self>, _now: Instant, _current_mtu: u16) -> Box<dyn Controller> {
        self.clone_box()
    }
}

fn server_with_recorder() -> (Pair, ConnectionHandle, ConnectionHandle, AckRecorder) {
    let recorder = AckRecorder::default();
    let mut transport = TransportConfig::default();
    transport.congestion_controller_factory(Arc::new(recorder.clone()));
    let mut server_cfg = server_config();
    server_cfg.transport = Arc::new(transport);
    let mut pair = Pair::new(Arc::default(), server_cfg);
    let (client_ch, server_ch) = pair.connect();
    pair.drive();
    (pair, client_ch, server_ch, recorder)
}

/// RFC 9000 section 9.3: after a failed migration the connection reverts to the previous path. A
/// late acknowledgment of a packet sent while probing the abandoned path must not reach the
/// congestion controller, which measures delivery against the counter of the path it returned to;
/// counting it inflates the bandwidth estimate.
#[test]
fn abandoned_path_acks_do_not_reach_the_controller() {
    let _guard = subscribe();
    let (mut pair, client_ch, server_ch, recorder) = server_with_recorder();
    let old_addr = pair.client.addr;

    // The client migrates to a new address; the server starts validating the new path.
    pair.client.addr = SocketAddr::new(
        Ipv4Addr::LOCALHOST.into(),
        CLIENT_PORTS.lock().next().unwrap(),
    );
    pair.client_conn_mut(client_ch).ping();
    pair.drive_client();
    let mut buf = Vec::new();
    while let Some((recv, ecn, packet)) = pair.server.inbound.pop_front() {
        if let Some(DatagramEvent::ConnectionEvent(ch, event)) =
            pair.server
                .handle(recv, pair.client.addr, None, ecn, packet, &mut buf)
        {
            pair.server_conn_mut(ch).handle_event(event);
        }
    }
    assert_eq!(
        pair.server_conn_mut(server_ch).remote_address(),
        pair.client.addr,
        "the server should have migrated to the new path"
    );

    // Deliver the server's PATH_CHALLENGE so the client answers, then hold the answer. The answer
    // acknowledges the ack-eliciting challenge packet, which was sent on the new path.
    pair.drive_server();
    pair.client.drive(pair.time, pair.server.addr);
    let held: Vec<_> = pair.client.outbound.drain(..).collect();
    assert!(!held.is_empty(), "the client should answer the challenge");

    // The new path is never validated, so the server gives up and returns to the old path.
    while pair.server_conn_mut(server_ch).remote_address() != old_addr {
        let t = pair
            .server_conn_mut(server_ch)
            .poll_timeout()
            .expect("the server should have a timer pending");
        pair.time = t;
        let now = pair.time;
        pair.server_conn_mut(server_ch).handle_timeout(now);
    }

    // The held acknowledgments arrive now, after the controller of the old path has returned. They
    // come from the old address, as a client that gave up the new path would send them.
    let before = recorder.acks();
    for (_, buffer) in held {
        let mut buf = Vec::new();
        if let Some(DatagramEvent::ConnectionEvent(ch, event)) = pair.server.handle(
            pair.time,
            old_addr,
            None,
            None,
            buffer.as_ref().into(),
            &mut buf,
        ) {
            pair.server_conn_mut(ch).handle_event(event);
        }
    }
    assert_eq!(
        recorder.acks(),
        before,
        "an acknowledgment of a packet sent on the abandoned path reached the controller"
    );
}

/// RFC 9000 section 9.3.1: a NAT rebind keeps the path, so once the new address is validated its
/// acknowledgments must still reach the controller and keep measuring the path.
#[test]
fn nat_rebind_still_feeds_the_controller() {
    let _guard = subscribe();
    let (mut pair, client_ch, server_ch, recorder) = server_with_recorder();

    // The client's address changes but the path is the same; the rebind validates normally.
    pair.client.addr = SocketAddr::new(
        Ipv4Addr::LOCALHOST.into(),
        CLIENT_PORTS.lock().next().unwrap(),
    );
    pair.client_conn_mut(client_ch).ping();
    pair.drive();
    assert_eq!(
        pair.server_conn_mut(server_ch).remote_address(),
        pair.client.addr,
        "the rebind should have validated"
    );

    // Data sent after the rebind is acknowledged on the validated path and must be counted.
    let before = recorder.acks();
    let stream = pair.server_streams(server_ch).open(Dir::Uni).unwrap();
    let payload = vec![0u8; 20_000];
    assert_eq!(
        pair.server_send(server_ch, stream).write(&payload),
        Ok(20_000)
    );
    pair.drive();
    assert!(
        recorder.acks() > before,
        "acknowledgments after a NAT rebind should reach the controller"
    );
}
