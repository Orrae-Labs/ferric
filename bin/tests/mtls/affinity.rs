//! Session affinity with several `priority` tiers of mutual TLS backends.

use std::collections::HashSet;

use crate::support::{Ca, Ferric, Identity, free_port, get, wait_until};
use crate::{Lab, backend_config, hosts_config};

const CLIENTS: usize = 40;

/// One client: the host whose affinity it uses, and the header that names it.
struct Client {
    host: &'static str,
    header: (&'static str, String),
}

/// 40 clients for each type of affinity.
#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
fn clients(edge_port: u16) -> Vec<Client> {
    let cookie = |_| {
        let answer = get(edge_port, "cookie.example", &[]).text;
        let (_, cookie) = answer.split_once("ferric_sticky=").unwrap();
        let (value, _) = cookie.split_once(';').unwrap();
        ("cookie.example", "Cookie", format!("ferric_sticky={value}"))
    };
    let header = |id| ("header.example", "X-Tenant", format!("tenant-{id}"));
    let ip = |id| ("ip.example", "X-Forwarded-For", format!("192.0.2.{id}"));
    (0..CLIENTS)
        .map(cookie)
        .chain((0..CLIENTS).map(header))
        .chain((0..CLIENTS).map(ip))
        .map(|(host, name, value)| Client {
            host,
            header: (name, value),
        })
        .collect()
}

/// The backend that answers each of the clients.
#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
fn backends_of(edge_port: u16, clients: &[Client]) -> Vec<String> {
    let backend = |client: &Client| {
        let (name, value) = &client.header;
        let response = get(edge_port, client.host, &[(name, value)]);
        assert_eq!(response.status, 200, "{response:?}");
        let (_, backend) = response.text.split_once("backend-").unwrap();
        backend.trim().to_owned()
    };
    clients.iter().map(backend).collect()
}

/// The `proxy` block of the edge, without the affinity: the backends at `ports`
/// with their tiers.
fn tiers(ports: &[(u16, u16)], ca: &Ca, identity: &Identity) -> String {
    let upstream = |(port, priority): &(u16, u16)| {
        format!(
            "upstream \"https://localhost:{port}\" {{\ncert \"{}\"\nkey \"{}\"\npriority {priority}\n}}\n",
            identity.cert.display(),
            identity.key.display(),
        )
    };
    format!(
        "ca \"{}\"\nmax_retries_per_upstream 0\n\
         circuit_breaker {{\nmax_fails 2\nopen_duration \"1s\"\n}}\n{}",
        ca.cert.display(),
        ports.iter().map(upstream).collect::<String>(),
    )
}

// Requirement: a client keeps its backend while that and its tier are
// available, sticks within the next tier otherwise, and then returns. A backend
// whose certificate is refused is not available.
#[test]
fn clients_stick_to_a_backend_of_the_tier_in_use() {
    let lab = Lab::new();
    let other_server = Ca::new(lab.path(), "other-ca").server();
    let start = |name: &str, port: u16, server: &Identity| {
        let body = format!("status 200 {{\nbody \"backend-{name}\"\n}}");
        let config = backend_config(port, server, &lab.ca, &body);
        Ferric::start(lab.path(), name, port, &config)
    };
    let ports = [(); 5].map(|()| free_port());
    let [a, b, refused, d, e] = ports;
    let backend_a = start("a", a, &lab.server);
    let backend_b = start("b", b, &lab.server);
    let _refused = start("refused", refused, &other_server);
    let _d = start("d", d, &lab.server);
    let _e = start("e", e, &lab.server);

    let proxy = tiers(
        &[(a, 0), (b, 0), (refused, 0), (d, 1), (e, 1)],
        &lab.ca,
        &lab.ca.client("edge"),
    );
    let hosts = [
        ("cookie.example", format!("{proxy}affinity cookie")),
        (
            "header.example",
            format!("{proxy}affinity header {{\nname X-Tenant\n}}"),
        ),
        ("ip.example", format!("{proxy}affinity ip")),
    ];
    let edge_port = free_port();
    let config = hosts_config(edge_port, "first", &hosts).replace(
        "console_log\n",
        "console_log\nclient_ip_from_header x-forwarded-for {\ntrusted_proxy \"127.0.0.1\"\n}\n",
    );
    let _edge = Ferric::start(lab.path(), "edge", edge_port, &config);
    let clients = clients(edge_port);
    // Each type of affinity has to use every backend of the tier.
    let assert_spread = |backends: &[String], tier: [&str; 2]| {
        for used in backends.chunks(CLIENTS) {
            let used: HashSet<_> = used.iter().map(String::as_str).collect();
            assert_eq!(used, HashSet::from(tier));
        }
    };

    let normal = backends_of(edge_port, &clients);
    assert_spread(&normal, ["a", "b"]);
    for _ in 0..3 {
        assert_eq!(backends_of(edge_port, &clients), normal);
    }

    drop(backend_a);
    assert_eq!(
        backends_of(edge_port, &clients),
        vec!["b"; clients.len()],
        "the tier still has a backend"
    );

    drop(backend_b);
    let failed_over = backends_of(edge_port, &clients);
    assert_spread(&failed_over, ["d", "e"]);
    for _ in 0..3 {
        assert_eq!(backends_of(edge_port, &clients), failed_over);
    }

    let _a = start("a", a, &lab.server);
    let _b = start("b", b, &lab.server);
    wait_until("the clients are back", || {
        backends_of(edge_port, &clients) == normal
    });
    for _ in 0..3 {
        assert_eq!(backends_of(edge_port, &clients), normal);
    }
}
