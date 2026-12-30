#![forbid(unsafe_code)]

#[cfg(feature = "fips")]
mod password_auth_fips;

use clap::Parser;
#[cfg(feature = "fips")]
use password_auth_fips::generate_hash as hash_password;
use rpassword::prompt_password;
use std::io::{ErrorKind, Write};
use std::process::ExitCode;

/// A password tool for Ferric
#[derive(Parser, Debug)]
#[command(version, about, long_about = None)]
struct Args {
    /// Read passwords from stdin (one password per line) instead of prompting the user.
    #[arg(short, long)]
    stdin: bool,
}

/// Hash `password` with the default (non-FIPS) algorithm.
#[cfg(not(feature = "fips"))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "matches the fallible FIPS `generate_hash`, so `main` handles both builds the same way"
)]
fn hash_password(password: String) -> std::io::Result<String> {
    Ok(password_auth::generate_hash(password))
}

/// Why no hash, or not every hash, was printed.
enum Failure {
    /// The reader has seen enough, such as `head`.
    ReaderGone,
    Message(String),
}

impl Failure {
    fn new(message: &str) -> impl FnOnce(std::io::Error) -> Self {
        move |error| Self::Message(format!("{message}: {error}"))
    }
}

fn print(text: &str) -> Result<(), Failure> {
    writeln!(std::io::stdout(), "{text}").map_err(|error| {
        if error.kind() == ErrorKind::BrokenPipe {
            Failure::ReaderGone
        } else {
            Failure::new("Error writing the hash")(error)
        }
    })
}

fn hash_lines_of_stdin() -> Result<(), Failure> {
    for password in std::io::stdin().lines() {
        let password = password.map_err(Failure::new("Error reading password"))?;
        if password.trim().is_empty() {
            let message = "Error reading password: the password is blank";
            return Err(Failure::Message(message.to_owned()));
        }
        print(&hash_password(password).map_err(Failure::new("Error hashing password"))?)?;
    }
    Ok(())
}

fn hash_prompted_password() -> Result<(), Failure> {
    let password = prompt_password("Password: ").map_err(Failure::new("Error reading password"))?;
    let confirmation = prompt_password("Confirm password: ")
        .map_err(Failure::new("Error reading password confirmation"))?;
    if password != confirmation {
        return Err(Failure::Message("Passwords don't match!".to_owned()));
    }
    let hash = hash_password(password).map_err(Failure::new("Error hashing password"))?;
    print(&format!(
        "The generated password hash: {hash}\n\
         Refer to the Ferric configuration documentation for information on how to configure \
         the users with passwords"
    ))
}

fn main() -> ExitCode {
    let result = if Args::parse().stdin {
        hash_lines_of_stdin()
    } else {
        hash_prompted_password()
    };
    match result {
        Ok(()) | Err(Failure::ReaderGone) => ExitCode::SUCCESS,
        Err(Failure::Message(message)) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}
