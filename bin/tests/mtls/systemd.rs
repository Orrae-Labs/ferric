//! What a server tells systemd that runs as a service of the type `notify`.

use std::collections::HashMap;
use std::ffi::OsString;
use std::os::linux::net::SocketAddrExt as _;
use std::os::unix::net::{SocketAddr, UnixDatagram};
use std::time::Duration;

use crate::stop::start_without_configuration;
use crate::support::{Ferric, free_port, get_path};
use crate::{GLOBAL, Lab};

/// The variables in the next message to `manager`.
#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
fn next_message(manager: &UnixDatagram, ferric: &Ferric) -> HashMap<String, String> {
    let mut message = [0; 4096];
    let received = manager.recv(&mut message);
    assert!(received.is_ok(), "{received:?}\n{}", ferric.log());
    let length = received.unwrap();
    std::str::from_utf8(message.get(..length).unwrap())
        .unwrap()
        .lines()
        .map(|line| {
            let (name, value) = line.split_once('=').unwrap();
            (name.to_owned(), value.to_owned())
        })
        .collect()
}

// Requirement: sd_notify(3) and systemd.service(5). The server is ready once it serves clients. It
// says when it reloads, with the time, and is ready again after that, also if it refuses the
// configuration. It says when it stops, and how long it needs for that. `NOTIFY_SOCKET` is a path
// or, with `@`, an abstract address.
#[test]
fn a_service_tells_systemd_about_its_state() {
    for is_abstract in [false, true] {
        let lab = Lab::new();
        let path = lab.path().join("notify.sock");
        let (address, variable) = if is_abstract {
            let name = path.to_str().unwrap();
            (
                SocketAddr::from_abstract_name(name).unwrap(),
                OsString::from(format!("@{name}")),
            )
        } else {
            (SocketAddr::from_pathname(&path).unwrap(), path.into())
        };
        let manager = UnixDatagram::bind_addr(&address).unwrap();
        manager
            .set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();

        let port = free_port();
        let config = |status| {
            let global = GLOBAL.replacen('{', "{\nshutdown_timeout \"2m\"", 1);
            format!("{global}\n*:{port} {{\nstatus {status}\n}}\n")
        };
        let config_path = lab.path().join("service.conf");
        std::fs::write(&config_path, config("200")).unwrap();
        let mut ferric = Ferric::spawn_with(
            lab.path(),
            "service",
            &config_path,
            Some(("NOTIFY_SOCKET", &variable)),
        );
        let ready = next_message(&manager, &ferric);
        assert_eq!(ready["READY"], "1");
        assert_eq!(get_path(port, "/").unwrap().status, 200);

        for (status, is_refused) in [("201", false), ("nonsense", true)] {
            ferric.reload_with(&config(status));
            let reloading = next_message(&manager, &ferric);
            assert_eq!(reloading["RELOADING"], "1");
            assert!(reloading["MONOTONIC_USEC"].parse::<u64>().unwrap() > 0);
            let ready = next_message(&manager, &ferric);
            assert_eq!(ready["READY"], "1");
            assert_eq!(ready["STATUS"].contains("failed"), is_refused, "{ready:?}");
            assert_eq!(get_path(port, "/").unwrap().status, 201);
        }

        ferric.stop();
        let stopping = next_message(&manager, &ferric);
        assert_eq!(stopping["STOPPING"], "1");
        assert_eq!(stopping["EXTEND_TIMEOUT_USEC"], "125000000");
        assert_eq!(ferric.exit_status().code(), Some(0));
    }
}

// Requirement: systemd learns of the stop at once, also if the server is loading a configuration.
// Otherwise it could end the server before the clients have had their time.
#[test]
fn systemd_learns_of_a_stop_during_a_load() {
    let lab = Lab::new();
    let path = lab.path().join("notify.sock");
    let manager = UnixDatagram::bind(&path).unwrap();
    manager
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    let variable = ("NOTIFY_SOCKET", path.as_os_str());
    let (mut ferric, _config) = start_without_configuration(&lab, Some(variable));
    ferric.stop();
    let stopping = next_message(&manager, &ferric);
    assert_eq!(stopping["STOPPING"], "1");
    assert_eq!(stopping["EXTEND_TIMEOUT_USEC"], "10000000");
    assert!(!ferric.has_ended());
    ferric.stop();
    assert_eq!(ferric.exit_status().code(), Some(1), "{}", ferric.log());
}
