//! How `ferric-serve` runs `ferric`.

#![cfg(unix)]

use std::io::{BufRead, BufReader};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

// Requirement: the end of `ferric-serve`, even by SIGKILL, is the end of the server, and the
// configuration, which can have password hashes, does not stay behind.
#[test]
fn nothing_is_left_of_a_killed_server() {
    let dir = tempfile::tempdir().unwrap();
    let program = dir.path().join("ferric-serve");
    std::fs::copy(env!("CARGO_BIN_EXE_ferric-serve"), &program).unwrap();
    // Tells its process, its arguments and whether it can read the configuration.
    let ferric = dir.path().join("ferric");
    let script = "#!/bin/sh\necho $$ $1 $2 $3\ngrep -c forward_proxy \"$3\"\nexec sleep 60\n";
    std::fs::write(&ferric, script).unwrap();
    std::fs::set_permissions(&ferric, std::fs::Permissions::from_mode(0o755)).unwrap();

    let mut serve = Command::new(&program)
        .arg("--forward-proxy")
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(serve.stdout.take().unwrap()).lines();
    let started = lines.next().unwrap().unwrap();
    let config = started
        .strip_prefix(&format!("{} run -c ", serve.id()))
        .expect("the server is not the process that was started");
    assert_eq!(lines.next().unwrap().unwrap(), "1");
    assert!(Path::new(config).exists());

    serve.kill().unwrap();
    serve.wait().unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while Path::new(config).exists() {
        assert!(Instant::now() < deadline, "{config} is still there");
        std::thread::sleep(Duration::from_millis(10));
    }
}
