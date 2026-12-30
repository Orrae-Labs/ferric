//! Logic for controlling the rate at which data is sent

use crate::Instant;
use crate::connection::RttEstimator;
use std::any::Any;
use std::sync::Arc;

mod bbr;
mod cubic;

pub use bbr::{Bbr, BbrConfig};
pub use cubic::{Cubic, CubicConfig};

/// Common interface for different congestion controllers
pub trait Controller: Send + Sync {
    /// A packet that counts as in flight is about to be sent
    ///
    /// `in_flight` is the number of bytes in flight without it. The connection keeps the result, and
    /// returns it with the acknowledgment of the packet.
    #[expect(
        unused_variables,
        reason = "the names tell an implementor what the arguments are"
    )]
    fn on_sent(&mut self, now: Instant, packet_number: u64, in_flight: u64) -> SendState {
        SendState::default()
    }

    /// The connection could send more, but has nothing to send
    #[expect(
        unused_variables,
        reason = "the names tell an implementor what the arguments are"
    )]
    fn on_app_limited(&mut self, in_flight: u64) {}

    /// Packet deliveries were confirmed
    ///
    /// `app_limited` indicates whether the connection was blocked on outgoing
    /// application data prior to receiving these acknowledgements.
    /// `send_state` is what [`Self::on_sent`] returned for the packet.
    #[expect(
        unused_variables,
        reason = "the names tell an implementor what the arguments are"
    )]
    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
        send_state: SendState,
    ) {
    }

    /// Packets are acked in batches, all with the same `now` argument. This indicates one of those batches has completed.
    #[expect(
        unused_variables,
        reason = "the names tell an implementor what the arguments are"
    )]
    fn on_end_acks(&mut self, now: Instant, in_flight: u64, largest_packet_num_acked: Option<u64>) {
    }

    /// Packets were deemed lost or marked congested
    ///
    /// `is_persistent_congestion` indicates whether all packets sent within the persistent
    /// congestion threshold period ending when the most recent packet in this batch was sent were
    /// lost.
    /// `lost_bytes` indicates how many bytes were lost. This value will be 0 for ECN triggers.
    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    );

    /// The known MTU for the current network path has been updated
    fn on_mtu_update(&mut self, new_mtu: u16);

    /// Number of ack-eliciting bytes that may be in flight
    fn window(&self) -> u64;

    /// The bytes per second to send with, or `None` to spread the window over a round trip
    fn pacing_rate(&self) -> Option<u64> {
        None
    }

    /// Duplicate the controller's state
    fn clone_box(&self) -> Box<dyn Controller>;

    /// Initial congestion window
    fn initial_window(&self) -> u64;

    /// Returns Self for use in down-casting to extract implementation details
    fn into_any(self: Box<Self>) -> Box<dyn Any>;
}

/// What a [`Controller`] has to know about the time a packet was sent when it is acknowledged
///
/// The times are short to keep the state of a sent packet small.
#[derive(Debug, Default, Copy, Clone)]
pub struct SendState {
    /// The bytes that had been acknowledged by then
    delivered: u64,
    /// The time since the last of these acknowledgments, rounded up
    micros_since_delivery: u32,
    /// The time since the newest packet of that acknowledgment was sent, rounded up
    micros_since_first_sent: u32,
    /// Whether the connection had run out of data within the round trip before
    is_app_limited: bool,
}

/// Constructs controllers on demand
pub trait ControllerFactory {
    /// Construct a fresh `Controller`
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller>;
}

const BASE_DATAGRAM_SIZE: u64 = 1200;
