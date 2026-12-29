use std::io::{ErrorKind, Write};
use std::process::{Command, Output, Stdio};

fn run_with_stdin(input: &[u8]) -> std::io::Result<Output> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_ferric-passwd"))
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

#[cfg(not(feature = "fips"))]
fn verify(password: &str, hash: &str) -> Result<(), Box<dyn std::error::Error>> {
    Ok(password_auth::verify_password(password, hash)?)
}

#[cfg(feature = "fips")]
fn verify(password: &str, hash: &str) -> Result<(), Box<dyn std::error::Error>> {
    use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};

    let fields = hash.split('$').collect::<Vec<_>>();
    let ["", "pbkdf2-sha256", iterations, salt, derived] = fields[..] else {
        return Err("not a PBKDF2 hash".into());
    };
    Ok(aws_lc_rs::pbkdf2::verify(
        aws_lc_rs::pbkdf2::PBKDF2_HMAC_SHA256,
        iterations.parse()?,
        &STANDARD_NO_PAD.decode(salt)?,
        password.as_bytes(),
        &STANDARD_NO_PAD.decode(derived)?,
    )?)
}

// Requirement: each line is one password, without its newline, and gives the
// hash of that password.
#[test]
fn each_line_gives_one_hash() {
    let output = run_with_stdin(b"first\nsecond\n").unwrap();
    assert!(output.status.success());
    let hashes = String::from_utf8(output.stdout).unwrap();
    let hashes: Vec<&str> = hashes.lines().collect();
    assert_eq!(hashes.len(), 2);
    for (password, hash) in ["first", "second"].into_iter().zip(hashes) {
        verify(password, hash).unwrap();
    }
}
