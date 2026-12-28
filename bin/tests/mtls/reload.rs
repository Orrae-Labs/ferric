//! What stays in use when a reload is refused.

use std::io::{BufRead as _, BufReader};
use std::net::TcpListener;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;

use crate::support::{Ferron, free_port, get, get_path, get_unix, wait_until};
use crate::{GLOBAL, Lab, assert_ok, hosts_config};

/// A host that Ferron can only refuse, after it has set up all other hosts.
fn unusable_host(lab: &Lab) -> String {
    let absent = lab.path().join("absent");
    let (absent, port) = (absent.display(), free_port());
    format!("unusable.example:{port} {{\ntls \"{absent}\" \"{absent}\"\n}}\n")
}

/// Makes `ferron` load `config`, which it refuses for the `refusals`th time.
fn refuse_reload(ferron: &Ferron, config: &str, refusals: usize) {
    ferron.reload_with(config);
    wait_until("the log reports the refused reload", || {
        ferron.log().matches("reload was refused").count() == refusals
    });
}

#[test]
fn a_refused_reload_does_not_stop_the_metrics() {
    let lab = Lab::new();
    let (port, metrics_port) = (free_port(), free_port());
    let config = |page: &str| {
        let observability = format!(
            "observability {{\nprovider prometheus\nendpoint_listen \"127.0.0.1:{metrics_port}\"\n}}"
        );
        hosts_config(port, page, &[]).replacen(
            "status 200",
            &format!("{observability}\nstatus 200"),
            1,
        )
    };
    let ferron = Ferron::start(lab.path(), "edge", port, &config("first"));
    let served = || {
        for _ in 0..5 {
            assert_ok(&get(port, "load.example", &[]), "first");
        }
    };
    let wait_for_requests = |count: u32| {
        wait_until(&format!("the metrics show {count} requests"), || {
            requests_in_metrics(metrics_port) == Some(count)
        });
    };
    served();
    wait_for_requests(5);

    refuse_reload(&ferron, &(config("second") + &unusable_host(&lab)), 1);
    served();
    wait_for_requests(10);

    // A reload that succeeds starts the metrics again.
    ferron.reload_with(&config("third"));
    wait_until("the new configuration is loaded", || {
        get(port, "load.example", &[]).text.contains("third")
    });
    wait_until("the metrics start again", || {
        get(port, "load.example", &[]);
        requests_in_metrics(metrics_port).is_some_and(|count| count > 0)
    });
}

/// The number of requests that the Prometheus endpoint reports.
fn requests_in_metrics(port: u16) -> Option<u32> {
    let metrics = get_path(port, "/metrics").ok()?;
    metrics
        .text
        .lines()
        .filter(|line| line.starts_with("ferron_http_server_request_count_total"))
        .map(|line| line.rsplit(' ').next()?.parse::<u32>().ok())
        .sum()
}

#[test]
fn a_refused_reload_does_not_stop_the_certificate_polling() {
    let lab = Lab::new();
    let endpoint = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", endpoint.local_addr().unwrap());
    let polls = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&polls);
    std::thread::spawn(move || {
        for stream in endpoint.incoming() {
            let mut line = String::new();
            BufReader::new(stream.unwrap())
                .read_line(&mut line)
                .unwrap();
            log.lock().push(line);
        }
    });
    let polled = |path: &str| polls.lock().iter().any(|line| line.contains(path));

    let (port, tls_port) = (free_port(), free_port());
    let config = |path: &str| {
        format!(
            "{GLOBAL}\n*:{port} {{\nstatus 200\n}}\n\
             tls.example:{tls_port} {{\ntls {{\nprovider http\nurl \"{url}{path}\"\n\
             refresh_interval \"0.1s\"\n}}\n}}\n"
        )
    };
    let ferron = Ferron::start(lab.path(), "edge", port, &config("/first"));
    wait_until("the certificate is polled", || polled("/first"));

    refuse_reload(&ferron, &(config("/refused") + &unusable_host(&lab)), 1);
    std::thread::sleep(Duration::from_millis(300));
    polls.lock().clear();
    wait_until("the polling goes on", || polls.lock().len() > 5);
    assert!(!polled("/refused"), "{:?}", polls.lock());

    ferron.reload_with(&config("/second"));
    wait_until("the new certificate is polled", || polled("/second"));
    std::thread::sleep(Duration::from_millis(300));
    polls.lock().clear();
    wait_until("the polling goes on", || polls.lock().len() > 5);
    assert!(!polled("/first"), "{:?}", polls.lock());
}

/// A page on the Unix socket `socket`.
fn unix_config(socket: &Path, page: &str) -> String {
    format!(
        "{{\nunix \"{}\"\n}}\n{}",
        socket.display(),
        page_config(8080, page)
    )
}

/// A page on `port`.
fn tcp_config(port: u16, page: &str) -> String {
    format!("{GLOBAL}\n{}", page_config(port, page))
}

fn page_config(port: u16, page: &str) -> String {
    format!("*:{port} {{\nstatus 200 {{\nbody \"<{page}>\"\n}}\n}}\n")
}

#[test]
fn a_refused_reload_keeps_the_unix_listener() {
    let lab = Lab::new();
    let socket = lab.path().join("ferron.sock");
    let port = free_port();
    let unusable = unusable_host(&lab);
    let on_unix = |page| get_unix(&socket, "localhost").is_ok_and(|r| r.text.contains(page));
    let on_tcp = |page| get_path(port, "/").is_ok_and(|r| r.text.contains(page));

    let first = unix_config(&socket, "first");
    let ferron = Ferron::start_unix(lab.path(), "edge", &socket, &first);
    assert!(on_unix("first"));
    refuse_reload(&ferron, &(unix_config(&socket, "refused") + &unusable), 1);
    assert!(on_unix("first"));
    refuse_reload(&ferron, &(tcp_config(port, "refused") + &unusable), 2);
    assert!(on_unix("first"));

    ferron.reload_with(&tcp_config(port, "tcp"));
    wait_until("the TCP listener replaces the Unix one", || on_tcp("tcp"));
    wait_until("the socket file is removed", || !socket.exists());
    refuse_reload(&ferron, &(unix_config(&socket, "refused") + &unusable), 3);
    assert!(on_tcp("tcp"));

    ferron.reload_with(&unix_config(&socket, "unix"));
    wait_until("the Unix listener replaces the TCP one", || on_unix("unix"));
    wait_until("the port is closed", || get_path(port, "/").is_err());
}

#[test]
fn a_reload_replaces_a_unix_listener_only_if_it_has_to() {
    let lab = Lab::new();
    let socket = lab.path().join("ferron.sock");
    let page = || get_unix(&socket, "localhost").map(|response| response.text);
    let ferron = Ferron::start_unix(lab.path(), "edge", &socket, &unix_config(&socket, "start"));
    let reload = |config: &str, text: &str| {
        ferron.reload_with(config);
        wait_until(&format!("the reload to {text} is done"), || {
            page().is_ok_and(|page| page.contains(text))
        });
    };
    let inode = || std::fs::metadata(&socket).unwrap().ino();

    let first = inode();
    reload(&unix_config(&socket, "first"), "first");
    #[cfg(target_os = "linux")]
    let open_files = ferron.open_files();
    for index in 0..10 {
        let page = format!("again-{index}");
        reload(&unix_config(&socket, &page), &page);
    }
    assert_eq!(inode(), first);
    #[cfg(target_os = "linux")]
    wait_until("no reload leaves files open", || {
        ferron.open_files() <= open_files
    });

    let private = |page| {
        let global = format!("unix \"{}\"", socket.display());
        unix_config(&socket, page).replacen(&global, &format!("{global} {{\nmode \"0600\"\n}}"), 1)
    };
    reload(&private("private"), "private");
    wait_until("the socket has the new mode", || {
        std::fs::metadata(&socket).is_ok_and(|file| file.mode() & 0o777 == 0o600)
    });
    reload(&private("still-private"), "still-private");
    assert!(page().is_ok());

    std::fs::remove_file(&socket).unwrap();
    reload(&private("restored"), "restored");
}
