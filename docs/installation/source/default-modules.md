---
title: "Building Ferric 3 from source (default modules)"
description: "How to build Ferric 3 from source using Cargo (with default modules)."
---

Build Ferric 3 from source with the default module set.

## Prerequisites

- Rust toolchain with `cargo`. Install it from [rustup.rs](https://rustup.rs/).
- Git, to clone the repository.

## Building from source

Clone the Ferric repository and check out the `develop-3.x` branch:

```sh
git clone https://github.com/Orrae-Labs/ferric -b develop-3.x
cd ferric
```

Build the whole workspace:

```sh
cargo build -r --workspace
```

The build compiles every crate in the workspace, including the `ferric` binary and all module crates.

## Building with FIPS-certified cryptography

To compile Ferric with only FIPS-approved cryptographic algorithms, enable the `fips` feature for the `ferric` binary:

```sh
cargo build -r -p ferric --features=fips
```

A FIPS build restricts the cryptography that Ferric uses:

- OCSP stapling disables SHA1, Ed25519, and secp256k1 algorithms.
- TLS cipher suites and key exchange groups are filtered to FIPS-approved algorithms.
- HTTP basic auth password verification accepts only PBKDF2 hashes. Argon2, bcrypt, and scrypt hashes are rejected because those algorithms are not FIPS-approved.

> [!note]
> Use a FIPS build when you must run Ferric in a FIPS-compliant environment. The default build supports more algorithms and is not FIPS-certified.

Run `ferric version` to confirm a FIPS build. It prints `This build is configured to use FIPS-certified cryptography.`.

> [!note]
> The first build takes longer because Cargo downloads and compiles all dependencies. Later builds are faster.

## Running the server

Run Ferric through Cargo after the build:

```sh
cargo run -r -p ferric -- run -c ferric.conf
```

For debug-level logging:

```sh
cargo run -r -p ferric -- run -c ferric.conf --verbose
```

### Other CLI commands

```sh
cargo run -r -p ferric -- validate -c ferric.conf   # validate configuration without starting
cargo run -r -p ferric -- adapt -c ferric.conf      # output configuration as JSON
```

### Run as a daemon (Unix)

Run Ferric as a background daemon with a PID file:

```sh
cargo run -r -p ferric -- daemon -c ferric.conf --pid-file /var/run/ferric.pid
```

Reload the daemon through its PID file:

```sh
kill -HUP $(cat /var/run/ferric.pid)
```

## Running tests and checks

Run the full test suite and code checks before you submit changes or when you suspect an issue:

```sh
cargo test --workspace                              # run all workspace tests
cargo fmt --all --check                             # verify code formatting
cargo clippy --workspace --all-targets -- -D warnings  # run linter with warnings as errors
```
