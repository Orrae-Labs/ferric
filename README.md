<picture>
  <source media="(prefers-color-scheme: dark)" srcset="wwwroot/assets/logodark.svg">
  <img alt="Ferric logo" src="wwwroot/assets/logo.svg" width="192">
</picture>

# **Ferric** - a fast, modern web server built for production debugging.

Ferric is a fork of [Ferron](https://github.com/ferronweb/ferron) 3 and is not affiliated with the Ferron project. If you come from Ferron 3, see the [migration guide](docs/migration/from-ferron-3.md).

English | [Polski](./README.pl.md)

## Why Ferric?

Built to set up quickly, behave predictably, and hold up reliably in production.

- **Readable configuration**: set up websites and reverse proxies with a clear, compact config that avoids sprawl and hidden surprises.
- **Automatic TLS**: certificates are issued and renewed automatically. You get clear signals when it works (or doesn't).
- **First-class observability**: see exactly what happened with any request, even without having to do much configuration. Traces cover every layer and link directly to the relevant logs. You can even search for trace IDs inside log files to see what happened in each request.
- **Predictable performance**: fast and consistent under load, right out of the box. No runtime tuning required.
- **Memory-safe**: entire categories of memory-related security holes simply don't exist in Ferric (it's built with [Rust](https://rust-lang.org/)).
- **Reliable in production**: handles messy real-world traffic, upstream failures, and protocol edge cases predictably.

> [!tip]
> Ferric is designed around two core principles: **ease of setup** (get a working config in minutes) and **ease of debugging** (when something goes wrong, find the root cause fast).

## Configuration examples

### Static file serving

```ferric
example.com {
    root "/var/www/html"

    # If uncommented, directory listing is enabled.
    #directory_listing
}
```

### Reverse proxy

```ferric
api.example.com {
    proxy http://localhost:8080
}
```

More examples are available in the [configuration documentation](docs/configuration/fundamentals/syntax.md).

## Installing Ferric

There are no published packages. Build one from the source code: see the guides for [Debian/Ubuntu](docs/installation/linux/debian-ubuntu.md), [RHEL/Fedora](docs/installation/linux/rhel-fedora.md), [Docker](docs/installation/docker.md) and [other systems](docs/index.md).

## Building from source

```sh
git clone https://github.com/Orrae-Labs/ferron -b develop-3.x
cd ferron
git submodule update --init --recursive
cargo build --workspace
```

Run the server:

```sh
cargo run -p ferric -- run -c ferric.conf
cargo run -p ferric -- run -c ferric.conf --verbose  # with debug logging
```

Other CLI commands:

```sh
cargo run -p ferric -- validate -c ferric.conf   # validate without starting
cargo run -p ferric -- adapt -c ferric.conf      # output config as JSON
cargo run -p ferric -- daemon -c ferric.conf --pid-file /var/run/ferric.pid  # Unix daemon
```

Run tests and checks:

```sh
cargo test --workspace
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
```

Package Ferric for distribution (requires `just`):

```sh
just package # Archive (.zip for Windows, .tar.gz for Unix)
just package-deb # Debian package
just package-rpm # RPM package
just package-windows # Windows installer
just installer # Linux installer
```

Cross-build optimized binaries for Ferric (see [README for the build files](./cross-build/README.md); available on Linux only):

```sh
just cross-build
```

## Configuration

The full directive reference is in [docs/configuration/](docs/configuration).

## Contributing

Feedback, bug reports, and testing are welcome. When reporting issues, include your configuration file, `--verbose` output, and steps to reproduce. See [CONTRIBUTING.md](./CONTRIBUTING.md) for setup, checks, and guidelines.

## License

MIT. See `LICENSE` for details, including the copyright of the Ferron project.
