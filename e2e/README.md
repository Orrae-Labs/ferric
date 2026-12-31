# Ferric E2E test suite

This directory contains the end-to-end test suite for the Ferric web server, written in Rust. It uses [Testcontainers](https://testcontainers.com/) to spin up Ferric and helper services (like backends or databases) in Docker containers and verifies their behavior using standard Rust testing tools.

## Prerequisites

- **Docker**: the tests rely on Docker to run Ferric and auxiliary services. Make sure the Docker daemon is running and accessible by the user running the tests.
- **Rust**: you need a standard Rust toolchain installed (Cargo).
- **`protoc`**: the tests use the `prost-build` crate to generate Rust code from Protocol Buffers definitions. Make sure `protoc` is installed and available in your `PATH`.

## How to run tests?

To run the entire suite, execute the following command in the repository. It builds the image of Ferric first:

```bash
cargo xtask e2e
```

To run a specific test file (e.g., `acme`):

```bash
cargo xtask e2e --test acme
```

## Rebuilding the Ferric test image

`cargo xtask e2e` builds the image of Ferric (`e2e-test-ferric`) from the local source code on each run. `cargo test` in this directory uses the image that exists, which might not have the latest changes, and builds one only if there is none.

## How to write tests?

Tests are located in the `tests/` directory. Each test file is typically defined as a separate integration test in `Cargo.toml`.

To add a new test suite:

1.  Create a new Rust source file in `tests/` (e.g., `tests/my_new_feature.rs`).
2.  Register the test in `Cargo.toml`:

    ```toml
    [[test]]
    name = "my_new_feature"
    path = "tests/my_new_feature.rs"
    ```

3.  Implement your tests using `testcontainers` to spawn Ferric and `reqwest` (or other clients) to verify behavior. See existing tests like `tests/static.rs` or `tests/rproxy.rs` for examples of setting up the environment and writing configuration files dynamically.
