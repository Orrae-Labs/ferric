//! What the tests of several stages use.

use std::sync::{Arc, mpsc};

use ferric_observability::{CompositeEventSink, Event, EventSink, LogEvent};

struct Log(mpsc::Sender<LogEvent>);

impl EventSink for Log {
    fn emit(&self, event: Event) {
        if let Event::Log(log) = event {
            self.0.send(log).unwrap();
        }
    }
}

/// A sink for events, and the logs that it got.
pub(super) fn recorded_logs() -> (CompositeEventSink, mpsc::Receiver<LogEvent>) {
    let (sender, log) = mpsc::channel();
    (CompositeEventSink::new(vec![Arc::new(Log(sender))]), log)
}
