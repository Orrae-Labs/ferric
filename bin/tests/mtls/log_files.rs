//! What happens to log files that another program moves, such as logrotate.

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use crate::support::{Ferric, free_port, get_path, wait_until};
use crate::{GLOBAL, Lab};

const ROTATIONS: usize = 5;

/// The number of the request that a line of the access log is about.
#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
fn request_of(line: &str) -> usize {
    let (_, path) = line.split_once("GET /request/").unwrap();
    path.split_once(' ').unwrap().0.parse().unwrap()
}

/// Moves the log away and waits until the server writes to a new one.
#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
fn rotate(ferric: &Ferric, log: &Path, moved: &Path) -> u64 {
    std::fs::rename(log, moved).unwrap();
    ferric.signal("-USR1");
    wait_until("there is a new log file", || log.exists());
    std::fs::metadata(moved).unwrap().len()
}

// Requirement: after `SIGUSR1`, the server writes to new files at the paths of its logs. Each
// request is in one of the files, also those under way at that time, and a file that was moved does
// not change once there is a new one, so that it can be compressed.
#[test]
fn a_moved_log_is_reopened_under_load() {
    let lab = Lab::new();
    let port = free_port();
    let unused_port = free_port();
    let access_log = lab.path().join("logs/access.log");
    let error_log = lab.path().join("logs/error.log");
    let config = format!(
        "{GLOBAL}\n*:{port} {{\nlog \"{}\"\nerror_log \"{}\"\n\
         location \"/request\" {{\nstatus 200\n}}\n\
         location \"/broken\" {{\nproxy \"http://127.0.0.1:{unused_port}\"\n}}\n}}\n",
        access_log.display(),
        error_log.display(),
    );
    let mut ferric = Ferric::start(lab.path(), "edge", port, &config);
    let has_lines = |log: &Path| std::fs::metadata(log).is_ok_and(|log| log.len() > 0);

    let is_done = AtomicBool::new(false);
    let sent = AtomicUsize::new(0);
    let moved_logs = std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                while !is_done.load(Ordering::Relaxed) {
                    let request = sent.fetch_add(1, Ordering::Relaxed);
                    let response = get_path(port, &format!("/request/{request}")).unwrap();
                    assert_eq!(response.status, 200);
                }
            });
        }
        let moved_logs: Vec<_> = (0..ROTATIONS)
            .map(|rotation| {
                wait_until("the log has lines", || has_lines(&access_log));
                let moved = lab.path().join(format!("logs/access.log.{rotation}"));
                (rotate(&ferric, &access_log, &moved), moved)
            })
            .collect();
        is_done.store(true, Ordering::Relaxed);
        moved_logs
    });
    assert_eq!(get_path(port, "/broken").unwrap().status, 502);
    wait_until("the error log has lines", || has_lines(&error_log));
    rotate(&ferric, &error_log, &lab.path().join("logs/error.log.0"));
    ferric.stop();
    assert_eq!(ferric.exit_status().code(), Some(0), "{}", ferric.log());

    let mut lines: HashMap<_, usize> = HashMap::new();
    let logs = moved_logs.iter().map(|(_, log)| log).chain([&access_log]);
    for log in logs {
        let log = std::fs::read_to_string(log).unwrap();
        for line in log.lines().filter(|line| line.contains("/request/")) {
            *lines.entry(request_of(line)).or_default() += 1;
        }
    }
    assert_eq!(lines.len(), sent.into_inner());
    assert!(lines.values().all(|count| *count == 1));
    for (length, log) in moved_logs {
        assert_eq!(std::fs::metadata(log).unwrap().len(), length);
    }
}
