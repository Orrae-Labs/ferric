use std::io::{ErrorKind, Write};
use std::process::{Command, Output, Stdio};

fn run_with_stdin(input: &[u8]) -> std::io::Result<Output> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_ferron-passwd"))
        .arg("--stdin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    child
        .stdin
        .take()
        .ok_or(ErrorKind::BrokenPipe)?
        .write_all(input)?;
    child.wait_with_output()
}

// Requirement: input that cannot be read, or that is blank, gives an error and
// no hash. A hash of an empty password would let everyone log in.
#[test]
fn unreadable_and_blank_passwords_give_no_hash() {
    for input in [b"\xff\n".as_slice(), b"\n", b"\r\n", b" \t\n"] {
        let output = run_with_stdin(input).unwrap();
        assert_eq!(output.status.code(), Some(1), "{input:?}");
        assert!(output.stdout.is_empty(), "{input:?}");
        assert!(!output.stderr.is_empty(), "{input:?}");
    }
}

#[test]
fn each_line_gives_one_hash() {
    let output = run_with_stdin(b"first\nsecond\n").unwrap();
    assert!(output.status.success());
    let hashes = String::from_utf8(output.stdout).unwrap();
    assert_eq!(hashes.lines().count(), 2);
    assert!(hashes.lines().all(|hash| hash.starts_with('$')), "{hashes}");
}
