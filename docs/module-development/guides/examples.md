---
title: "Example modules"
description: "Runnable Ferric 3 module examples that cover each extension point, with links to the example repository."
---

The Ferron project maintains a repository of runnable example modules. Each crate is small (about 150 lines), has inline comments, and covers one extension point.

## Repository

- GitHub: `https://github.com/ferronweb/ferron3-example-modules`
- Branch: `main`
- Workspace: `members = ["modules/*"]` and `exclude = ["e2e", "fixture"]`.

The example modules are made for Ferron 3. To build them with Ferric, change `ferron` to `ferric` in the names of the dependencies and imports, and use `https://github.com/Orrae-Labs/ferron` with the branch `develop-3.x`.

Clone and build:

```bash
git clone https://github.com/ferronweb/ferron3-example-modules
cd ferron3-example-modules
cargo build --workspace
cargo test --workspace
```

## What each example shows

| Crate                         | Extension point                    | Config                              |
| ----------------------------- | ---------------------------------- | ----------------------------------- |
| `ferron-http-header-append`   | `Stage<HttpContext>`               | `example_header <value>`            |
| `ferron-http-hello`           | `Stage<HttpContext>` short-circuit | `hello_path`, `hello_message`       |
| `ferron-echo-server`          | `Module` + `Runtime`               | `echo_server { listen <addr> }`     |
| `ferron-observability-memory` | `Provider<ObservabilityContext>`   | `observability { provider memory }` |
| `ferron-tls-selfsigned`       | `Provider<TlsContext>`             | `tls { provider selfsigned }`       |
| `ferron-dns-memory`           | `Provider<DnsContext>`             | `dns { provider memory }`           |
| `ferron-config-toml`          | `ConfigurationAdapter`             | `--config-adapter toml`             |
| `ferron-logformat-csv`        | `Provider<LogFormatterContext>`    | `format csv`                        |

Each `src/lib.rs` starts with a doc comment that shows the `ferric` config block, explains the flow, and points to the related Ferric source file.

## Fixture binary

`fixture/` builds a Ferric binary that wires all examples plus the default profile:

```bash
cargo run -p ferric-example-fixture -- run -c configs/ferric.conf
cargo run -p ferric-example-fixture -- validate -c configs/ferric.conf
cargo run -p ferric-example-fixture -- directives | jq .
```

The fixture `Cargo.toml` depends on `ferric-entrypoint` through git:

```toml
ferric-entrypoint = { git = "https://github.com/Orrae-Labs/ferron", branch = "develop-3.x", features = ["profile-default"] }
```

When the example repository lives inside the upstream checkout for local development, the parent `Cargo.toml` patches git dependencies to the local path, so builds work offline.

## End-to-end tests

`e2e/` sends real HTTP requests to Ferric in Docker through `testcontainers`:

```bash
docker build -f e2e/Dockerfile.test -t e2e-test-ferric-example:latest .
cd e2e && cargo test
```

See `e2e/Dockerfile.test` and `e2e/tests/` for the pattern. The tests are `#[ignore]`-ready placeholders that you can extend for your own modules.

## Using an example as a starting point

1. Copy the crate directory: `cp -r modules/http-hello my-module`.
2. Rename the package and the `name()` strings.
3. Adjust the directive and validator.
4. Add the crate to your custom binary. See [Creating a module](/docs/module-development/guides/creating-a-module).
5. Run `ferric validate`, `ferric directives`, and the unit tests.

> [!tip]
> Start with `ferric-http-header-append` or `ferric-http-hello`. They are the shortest examples and cover validation, directives, and stage ordering.
