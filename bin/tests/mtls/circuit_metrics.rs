//! The metrics that count circuits by state.

use std::io::{BufRead as _, BufReader, Write as _};
use std::net::{SocketAddr, TcpListener};
use std::path::Path;
use std::time::Duration;

use super::support::{Ferric, free_port, get, get_path, wait_until, whole_value};
use super::{GLOBAL, Lab};

/// Answers every request to `listener` on a connection of its own.
#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
fn serve(listener: TcpListener) {
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut reader = BufReader::new(stream.unwrap());
            let mut line = String::new();
            while line != "\r\n" {
                line.clear();
                if reader.read_line(&mut line).unwrap() == 0 {
                    break;
                }
            }
            let _is_gone = reader
                .get_mut()
                .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok");
        }
    });
}

struct Edge {
    port: u16,
    metrics: u16,
    config: String,
    ferric: Ferric,
}

impl Edge {
    fn start(dir: &Path, proxy: &str) -> Self {
        let (port, metrics) = (free_port(), free_port());
        let config = format!(
            "{GLOBAL}\n*:{port} {{\nconsole_log\nobservability {{\nprovider prometheus\n\
             endpoint_listen \"127.0.0.1:{metrics}\"\n}}\nproxy {{\n{proxy}\n}}\n}}\n"
        );
        let ferric = Ferric::start(dir, "edge", port, &config);
        Self {
            port,
            metrics,
            config,
            ferric,
        }
    }

    /// How many circuits the metrics count in `state`, or `None` if the
    /// endpoint does not answer. No gauge may be negative.
    #[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
    fn circuits(&self, state: &str) -> Option<i64> {
        let response = get_path(self.metrics, "/metrics").ok()?;
        let mut count = 0;
        for line in response.text.lines() {
            if !line.starts_with("ferric_proxy_circuit_partial_state{")
                && !line.starts_with("ferric_proxy_circuit_open_total{")
            {
                continue;
            }
            let value: i64 = whole_value(line).unwrap();
            assert!(value >= 0, "{line}");
            if line.contains(&format!("=\"{state}\"")) {
                count += value;
            }
        }
        Some(count)
    }
}

// Requirement: a circuit from before a reload does not make the metrics of the
// new configuration wrong.
#[test]
fn circuits_stay_right_in_the_metrics_after_a_reload() {
    let lab = Lab::new();
    // Nothing listens on the port at first.
    let address = SocketAddr::from(([127, 0, 0, 1], free_port()));
    let edge = Edge::start(
        lab.path(),
        &format!(
            "circuit_breaker {{\nmax_fails 1\nopen_duration \"1s\"\n}}\nupstream \"http://{address}\""
        ),
    );
    assert_ne!(get(edge.port, "app.example", &[]).status, 200);
    wait_until("the circuit counts as open", || {
        edge.circuits("open") == Some(1)
    });

    let config = edge
        .config
        .replacen("proxy {", "header X-Config second\nproxy {", 1);
    edge.ferric.reload_with(&config);
    wait_until("the new configuration is in use", || {
        get(edge.port, "app.example", &[])
            .text
            .to_lowercase()
            .contains("x-config: second")
    });
    serve(TcpListener::bind(address).unwrap());
    wait_until("the circuit counts as closed", || {
        get(edge.port, "app.example", &[]);
        edge.circuits("closed") == Some(1)
    });
    assert_eq!(edge.circuits("open"), Some(0));
    assert_eq!(edge.circuits("half_open"), Some(0));
}

// Requirement: a circuit that stays as it is during a reload is in the metrics
// of the new configuration, also if it is open.
#[test]
fn circuits_stay_in_the_metrics_after_a_reload() {
    let lab = Lab::new();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let healthy = listener.local_addr().unwrap();
    serve(listener);
    let closed_port = free_port();
    let edge = Edge::start(
        lab.path(),
        &format!(
            "circuit_breaker {{\nmax_fails 1\nopen_duration \"1h\"\n}}\n\
             upstream \"http://{healthy}\"\nupstream \"http://127.0.0.1:{closed_port}\""
        ),
    );
    let is_counted = || {
        get(edge.port, "app.example", &[]);
        edge.circuits("open") == Some(1) && edge.circuits("closed") == Some(1)
    };
    wait_until("one circuit is open and one closed", is_counted);

    let config = edge
        .config
        .replacen("proxy {", "header X-Config second\nproxy {", 1);
    edge.ferric.reload_with(&config);
    wait_until("the new configuration is in use", || {
        get(edge.port, "app.example", &[])
            .text
            .to_lowercase()
            .contains("x-config: second")
    });
    wait_until("the circuits count again", is_counted);
}

// Requirement: a backend that a reload removes leaves the metrics of an endpoint
// that stays, about a minute later. An endpoint that the reload adds has the
// circuits of the present backends.
#[test]
fn metrics_are_right_after_a_reload_that_changes_backends_and_endpoints() {
    let lab = Lab::new();
    let [kept, removed] = [(); 2].map(|()| free_port());
    let upstream = |port| format!("upstream \"http://127.0.0.1:{port}\"");
    let breaker = "circuit_breaker {\nmax_fails 1\nopen_duration \"1h\"\n}";
    let mut edge = Edge::start(
        lab.path(),
        &format!("{breaker}\n{}\n{}", upstream(kept), upstream(removed)),
    );
    let request = |edge: &Edge| {
        get(edge.port, "app.example", &[]);
        edge.circuits("open")
    };
    wait_until("both circuits are open", || request(&edge) == Some(2));

    let added = free_port();
    let endpoint = format!(
        "observability {{\nprovider prometheus\nendpoint_listen \"127.0.0.1:{added}\"\n}}\n"
    );
    edge.config = edge.config.replacen(&upstream(removed), "", 1).replacen(
        "proxy {",
        &format!("{endpoint}proxy {{"),
        1,
    );
    edge.ferric.reload_with(&edge.config);
    let old = edge.metrics;
    wait_until("the new endpoint answers", || {
        get_path(added, "/metrics").is_ok()
    });
    assert_eq!(edge.circuits("open"), Some(2));
    edge.metrics = added;
    wait_until("the new endpoint has the circuit", || {
        request(&edge) == Some(1)
    });
    std::thread::sleep(Duration::from_secs(62));
    assert_eq!(edge.circuits("open"), Some(1));
    edge.metrics = old;
    assert_eq!(request(&edge), Some(1));
}

// Requirement: an endpoint that a reload adds or moves has the present memory use
// of the process, not the change since the reload.
#[test]
fn a_new_endpoint_has_the_levels_of_the_process() {
    let lab = Lab::new();
    let port = free_port();
    let config = |metrics| {
        let endpoint = format!(
            "observability {{\nprovider prometheus\nendpoint_listen \"127.0.0.1:{metrics}\"\n}}\n}}"
        );
        let global = GLOBAL.trim_end().strip_suffix('}').unwrap();
        format!("{global}\n{endpoint}\n*:{port} {{\nstatus 200\n}}\n")
    };
    let memory = |metrics| -> Option<u64> {
        let response = get_path(metrics, "/metrics").ok()?;
        let is_memory = |line: &&str| line.starts_with("process_memory_usage_bytes ");
        whole_value(response.text.lines().find(is_memory)?)
    };
    let [first, second] = [(); 2].map(|()| free_port());
    let ferric = Ferric::start(lab.path(), "edge", port, &config(first));
    let is_whole = |bytes| bytes > 4 << 20;
    wait_until("the memory use is known", || {
        memory(first).is_some_and(is_whole)
    });
    ferric.reload_with(&config(second));
    wait_until("the new endpoint has it", || memory(second).is_some());
    assert!(memory(second).is_some_and(is_whole));
}

// Requirement: backends that Ferric has forgotten are no longer in the metrics.
// It forgets them after a minute, so the test takes longer than that.
#[test]
fn forgotten_circuits_leave_the_metrics() {
    let lab = Lab::new();
    let listener = TcpListener::bind("0.0.0.0:0").unwrap();
    let backend = listener.local_addr().unwrap().port();
    serve(listener);
    let edge = Edge::start(
        lab.path(),
        &format!("upstream \"http://127.{{{{request.header.x-backend}}}}:{backend}\""),
    );
    let request = |index: i64| {
        let address = format!("1.{}.{}", index / 200, index % 200 + 1);
        let response = get(edge.port, "app.example", &[("X-Backend", &address)]);
        assert_eq!(response.status, 200, "{address}");
    };
    let count = 1100;
    (0..count).for_each(request);
    wait_until("the circuits count as closed", || {
        edge.circuits("closed") == Some(count)
    });

    std::thread::sleep(Duration::from_secs(62));
    wait_until("the unused circuits are gone", || {
        request(0);
        edge.circuits("closed") == Some(1)
    });
}
