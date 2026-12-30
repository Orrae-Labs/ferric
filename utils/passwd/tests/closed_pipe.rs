//! What `ferric-passwd` does when nobody reads its output.

use std::io::Write;
use std::process::{Command, Stdio};

// Requirement: a reader that stops, such as `head -1`, is no error and no crash.
#[test]
fn a_reader_that_stops_ends_the_output() {
    let mut passwd = Command::new(env!("CARGO_BIN_EXE_ferric-passwd"))
        .arg("--stdin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(passwd.stdout.take());
    passwd.stdin.take().unwrap().write_all(b"one\n").unwrap();
    let output = passwd.wait_with_output().unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(String::from_utf8_lossy(&output.stderr), "");
}
