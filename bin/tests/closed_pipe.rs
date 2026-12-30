//! What `ferric` does when nobody reads its output.

#![cfg(unix)]

use std::process::{Command, Stdio};

// Requirement: a reader that stops, such as `head -1`, is no error and no crash. The log, too,
// goes on without a reader.
#[test]
fn a_reader_that_stops_ends_the_output() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("ferric.conf");
    std::fs::write(&config, "* {\n    status 200\n}\n").unwrap();
    let config = config.to_str().unwrap();
    for args in [
        &["directives"][..],
        &["version"],
        &["adapt", "-c", config],
        &["validate", "--json", "-c", config],
        &["validate", "-c", config],
    ] {
        let mut ferric = Command::new(env!("CARGO_BIN_EXE_ferric"))
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        drop(ferric.stdout.take());
        let output = ferric.wait_with_output().unwrap();
        assert!(output.status.success(), "{args:?} {output:?}");
        assert_eq!(String::from_utf8_lossy(&output.stderr), "", "{args:?}");
    }
}
