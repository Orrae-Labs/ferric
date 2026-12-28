//! `intercept_errors`, which replaces the error responses of a backend.

use super::support::{RawBackend, get};
use super::{Lab, upstream};

/// The status of each response to a client, and the backend connection that
/// its request used.
fn two_requests(response: &'static str) -> Vec<(u16, usize)> {
    let lab = Lab::new();
    let backend = RawBackend::start("127.0.0.1:0", &lab.ca, &lab.server, response);
    let (port, _edge) = lab.edge(&format!(
        "intercept_errors\n{}",
        upstream(
            &format!("https://{}", backend.address),
            &lab.ca,
            &lab.ca.client("edge"),
            "limit 1",
        )
    ));
    (0..2)
        .map(|_| {
            let response = get(port, "app.example", &[]);
            assert!(!response.text.contains("details"), "{response:?}");
            let connection = backend
                .take_seen()
                .last()
                .map_or(usize::MAX, |s| s.connection);
            (response.status, connection)
        })
        .collect()
}

#[test]
fn a_connection_is_used_again_after_a_replaced_response() {
    for response in [
        "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 7\r\n\r\ndetails",
        "HTTP/1.1 500 Internal Server Error\r\nTransfer-Encoding: chunked\r\n\r\n\
         7\r\ndetails\r\n0\r\n\r\n",
    ] {
        assert_eq!(two_requests(response), [(500, 0), (500, 0)], "{response}");
    }
}

#[test]
fn a_replaced_response_without_an_end_does_not_keep_its_connection() {
    for response in [
        "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 99\r\n\r\ndetails",
        "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 99999999999\r\n\r\ndetails",
    ] {
        assert_eq!(two_requests(response), [(500, 0), (500, 1)], "{response}");
    }
}
